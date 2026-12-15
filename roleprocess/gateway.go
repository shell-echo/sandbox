package roleprocess

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/internaltls"
	"github.com/shell-echo/sandbox-runtime/internal/rolematerials"
	"github.com/shell-echo/sandbox-runtime/internal/secretfile"
	"github.com/shell-echo/sandbox-runtime/internal/secretref"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/telemetry"
	"github.com/shell-echo/sandbox-runtime/internal/tlsmaterial"
	"github.com/shell-echo/sandbox-runtime/product"
	productgateway "github.com/shell-echo/sandbox-runtime/product/adapter/gateway"
	productpostgres "github.com/shell-echo/sandbox-runtime/product/adapter/postgres"
)

const (
	gatewayAuthorityVersion   = 2
	gatewayAuthorityVersionV3 = 3
	gatewayAuthorityVersionV4 = 4
	maxGatewayAuthoritySize   = 64 << 10
	maxGatewayDSNSize         = 8 << 10

	gatewayCapabilityEnabled              = "enabled"
	gatewayCapabilityAuthorityUnavailable = "authority_unavailable"
	gatewayDeferredAuthorityReason        = "phase6-slice5-6-authority-required"
)

var gatewayDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// GatewayCredentialAuthority is the private role-owned input for the Product
// grant repository and the Provider handoff client. It contains paths, never
// inline secrets or Provider DTOs.
type GatewayCredentialAuthority struct {
	Version                            int    `json:"version"`
	Role                               string `json:"role"`
	ProductRuntimeDSNFile              string `json:"product_runtime_dsn_file"`
	GrantKeyID                         string `json:"grant_key_id"`
	GrantKeyFile                       string `json:"grant_key_file"`
	ProviderOrigin                     string `json:"provider_origin"`
	ProviderCABundleFile               string `json:"provider_ca_bundle_file"`
	ProviderClientCertificateFile      string `json:"provider_client_certificate_file"`
	ProviderClientPrivateKeyFile       string `json:"provider_client_private_key_file"`
	ProductRuntimeDSNBindingID         string `json:"product_runtime_dsn_binding_id"`
	PostgresRuntimeRole                string `json:"postgres_runtime_role,omitempty"`
	PostgresMaxConnections             int32  `json:"postgres_max_connections,omitempty"`
	PostgresClientAgentSocket          string `json:"postgres_client_agent_socket,omitempty"`
	PostgresClientAgentUID             uint32 `json:"postgres_client_agent_uid,omitempty"`
	PostgresClientAgentGID             uint32 `json:"postgres_client_agent_gid,omitempty"`
	PostgresPeerCRLRoleFile            string `json:"postgres_peer_crl_role_file,omitempty"`
	PostgresPeerCRLRoleDigest          string `json:"postgres_peer_crl_role_digest,omitempty"`
	PostgresPeerCRLSourceMappingDigest string `json:"postgres_peer_crl_source_mapping_digest,omitempty"`
	GrantKeyBindingID                  string `json:"grant_key_binding_id"`
	ProviderCABundleBindingID          string `json:"provider_ca_bundle_binding_id"`
	ProviderClientCertificateBindingID string `json:"provider_client_certificate_binding_id"`
	ProviderClientPrivateKeyBindingID  string `json:"provider_client_private_key_binding_id"`
}

type GatewayDependencyAuthority struct {
	Version                  int      `json:"version"`
	Role                     string   `json:"role"`
	OperationTimeoutMillis   int      `json:"operation_timeout_millis"`
	MaxConnections           int      `json:"max_connections"`
	MaxConnectionsPerSession int      `json:"max_connections_per_session"`
	OriginPatterns           []string `json:"origin_patterns"`
}

type GatewayPolicyAuthority struct {
	Version                 int    `json:"version"`
	Role                    string `json:"role"`
	Terminal                string `json:"terminal"`
	BrowserAutomation       string `json:"browser_automation"`
	BrowserLive             string `json:"browser_live"`
	DesktopLive             string `json:"desktop_live"`
	DeferredAuthorityReason string `json:"deferred_authority_reason"`
}

type GatewayAuthority struct {
	Credential GatewayCredentialAuthority
	Dependency GatewayDependencyAuthority
	Policy     GatewayPolicyAuthority
}

// LoadGatewayAuthority validates the complete Gateway-owned authority graph.
// Every file is bounded, private, non-symlinked and strict JSON; no
// Provider-local repository or engine is accepted here.
func LoadGatewayAuthority(cfg *config.DataPlaneProcessConfig) (GatewayAuthority, error) {
	if cfg == nil || cfg.Role != config.DataPlaneGateway || !cfg.Enabled {
		return GatewayAuthority{}, errors.New("enabled Gateway configuration is required")
	}
	if err := cfg.Validate(); err != nil {
		return GatewayAuthority{}, err
	}
	var credential GatewayCredentialAuthority
	var dependency GatewayDependencyAuthority
	var policy GatewayPolicyAuthority
	if err := readAuthority(cfg.Authority.CredentialFile, &credential); err != nil {
		return GatewayAuthority{}, fmt.Errorf("load Gateway credential authority: %w", err)
	}
	if err := readAuthority(cfg.Authority.DependencyFile, &dependency); err != nil {
		return GatewayAuthority{}, fmt.Errorf("load Gateway dependency authority: %w", err)
	}
	if err := readAuthority(cfg.Authority.PolicyFile, &policy); err != nil {
		return GatewayAuthority{}, fmt.Errorf("load Gateway policy authority: %w", err)
	}
	productionV3 := cfg.SchemaVersion == config.DataPlaneProductionSchemaV3
	production := cfg.SchemaVersion == config.DataPlaneProductionSchemaV2 || productionV3
	expectedVersion := gatewayAuthorityVersion
	if productionV3 {
		expectedVersion = gatewayAuthorityVersionV4
	} else if production {
		expectedVersion = gatewayAuthorityVersionV3
	}
	if credential.Version != expectedVersion || credential.Role != string(config.DataPlaneGateway) || credential.GrantKeyID == "" || !validProviderOrigin(credential.ProviderOrigin) {
		return GatewayAuthority{}, errors.New("invalid Gateway credential authority")
	}
	if productionV3 {
		if credential.ProductRuntimeDSNFile != "" || credential.GrantKeyFile != "" || credential.ProviderCABundleFile != "" ||
			credential.ProviderClientCertificateFile != "" || credential.ProviderClientPrivateKeyFile != "" ||
			credential.ProductRuntimeDSNBindingID == "" || credential.GrantKeyBindingID == "" ||
			credential.PostgresRuntimeRole != "product_gateway" ||
			credential.PostgresMaxConnections < 1 || credential.PostgresMaxConnections > 64 ||
			!absoluteAuthorityPath(credential.PostgresClientAgentSocket) ||
			credential.PostgresClientAgentUID == 0 || credential.PostgresClientAgentGID == 0 ||
			!absoluteAuthorityPath(credential.PostgresPeerCRLRoleFile) ||
			!gatewayDigestPattern.MatchString(credential.PostgresPeerCRLRoleDigest) ||
			!gatewayDigestPattern.MatchString(credential.PostgresPeerCRLSourceMappingDigest) ||
			credential.PostgresClientAgentSocket == cfg.TLS.AgentSocket ||
			credential.PostgresClientAgentSocket == credential.PostgresPeerCRLRoleFile ||
			credential.PostgresPeerCRLRoleFile == cfg.TLS.PeerCRLRoleFile ||
			credential.ProviderCABundleBindingID != "" || credential.ProviderClientCertificateBindingID != "" ||
			credential.ProviderClientPrivateKeyBindingID != "" {
			return GatewayAuthority{}, errors.New("invalid Gateway v3 credential authority")
		}
	} else if production {
		if credential.PostgresRuntimeRole != "" || credential.PostgresMaxConnections != 0 || credential.PostgresClientAgentSocket != "" ||
			credential.PostgresClientAgentUID != 0 || credential.PostgresClientAgentGID != 0 ||
			credential.PostgresPeerCRLRoleFile != "" || credential.PostgresPeerCRLRoleDigest != "" ||
			credential.PostgresPeerCRLSourceMappingDigest != "" {
			return GatewayAuthority{}, errors.New("Gateway v2 cannot select a PostgreSQL-purpose signer")
		}
		if credential.ProductRuntimeDSNFile != "" || credential.GrantKeyFile != "" || credential.ProviderCABundleFile != "" || credential.ProviderClientCertificateFile != "" || credential.ProviderClientPrivateKeyFile != "" ||
			credential.ProductRuntimeDSNBindingID == "" || credential.GrantKeyBindingID == "" || credential.ProviderCABundleBindingID == "" || credential.ProviderClientCertificateBindingID == "" || credential.ProviderClientPrivateKeyBindingID == "" {
			return GatewayAuthority{}, errors.New("invalid Gateway credential authority")
		}
	} else if !absoluteAuthorityPath(credential.ProductRuntimeDSNFile) || !absoluteAuthorityPath(credential.GrantKeyFile) ||
		!absoluteAuthorityPath(credential.ProviderCABundleFile) || !absoluteAuthorityPath(credential.ProviderClientCertificateFile) || !absoluteAuthorityPath(credential.ProviderClientPrivateKeyFile) ||
		credential.ProductRuntimeDSNBindingID != "" || credential.GrantKeyBindingID != "" || credential.ProviderCABundleBindingID != "" || credential.ProviderClientCertificateBindingID != "" || credential.ProviderClientPrivateKeyBindingID != "" ||
		credential.PostgresRuntimeRole != "" || credential.PostgresMaxConnections != 0 || credential.PostgresClientAgentSocket != "" ||
		credential.PostgresClientAgentUID != 0 || credential.PostgresClientAgentGID != 0 ||
		credential.PostgresPeerCRLRoleFile != "" || credential.PostgresPeerCRLRoleDigest != "" ||
		credential.PostgresPeerCRLSourceMappingDigest != "" {
		return GatewayAuthority{}, errors.New("invalid Gateway credential authority")
	}
	if dependency.Version != gatewayAuthorityVersion || dependency.Role != string(config.DataPlaneGateway) ||
		dependency.OperationTimeoutMillis < 10 || dependency.OperationTimeoutMillis > 30_000 ||
		dependency.MaxConnections < 1 || dependency.MaxConnections > 10_000 || dependency.MaxConnectionsPerSession < 1 || dependency.MaxConnectionsPerSession > dependency.MaxConnections || len(dependency.OriginPatterns) > 32 {
		return GatewayAuthority{}, errors.New("invalid Gateway dependency authority")
	}
	for _, pattern := range dependency.OriginPatterns {
		if strings.TrimSpace(pattern) != pattern || pattern == "" || len(pattern) > 512 || strings.ContainsAny(pattern, "\r\n") {
			return GatewayAuthority{}, errors.New("invalid Gateway origin policy")
		}
	}
	if policy.Version != gatewayAuthorityVersion || policy.Role != string(config.DataPlaneGateway) ||
		policy.Terminal != gatewayCapabilityEnabled || policy.BrowserAutomation != gatewayCapabilityAuthorityUnavailable ||
		policy.BrowserLive != gatewayCapabilityAuthorityUnavailable || policy.DesktopLive != gatewayCapabilityAuthorityUnavailable ||
		policy.DeferredAuthorityReason != gatewayDeferredAuthorityReason {
		return GatewayAuthority{}, errors.New("invalid Gateway policy authority")
	}
	return GatewayAuthority{Credential: credential, Dependency: dependency, Policy: policy}, nil
}

// NewGatewayApplicationGraph constructs the public Gateway with Product-owned
// grant/audit repositories and the private opaque Provider handoff adapter.
func NewGatewayApplicationGraph(ctx context.Context, cfg *config.DataPlaneProcessConfig) (ApplicationGraph, error) {
	if ctx == nil {
		return ApplicationGraph{}, errors.New("Gateway construction context is required")
	}
	authority, err := LoadGatewayAuthority(cfg)
	if err != nil {
		return ApplicationGraph{}, err
	}
	var securityProfile securityprofile.Profile
	var securityProfileV2 *securityprofile.ProfileV2
	if cfg.SchemaVersion == config.DataPlaneProductionSchemaV3 {
		if isRoleProfileV2File(cfg.TLS.SecurityProfilePath) {
			p2, p2Err := preflightGatewayV3PostgresV2(cfg, authority.Credential)
			if p2Err != nil {
				return ApplicationGraph{}, p2Err
			}
			securityProfileV2 = &p2
		} else {
			securityProfile, err = preflightGatewayV3Postgres(cfg, authority.Credential)
			if err != nil {
				return ApplicationGraph{}, err
			}
		}
	}
	var registry *secretref.Registry
	var transportTLS *tls.Config
	var tlsProbe func(context.Context) error
	var peerCRLGuard *internaltls.PeerCRLGuard
	var dsn string
	var grantKey []byte
	var providerClient *http.Client
	graphCreated := false
	defer func() {
		if !graphCreated {
			if peerCRLGuard != nil {
				peerCRLGuard.Close()
			}
			if registry != nil {
				registry.Close()
			}
		}
	}()
	if cfg.SchemaVersion == config.DataPlaneProductionSchemaV2 || cfg.SchemaVersion == config.DataPlaneProductionSchemaV3 {
		v3 := cfg.SchemaVersion == config.DataPlaneProductionSchemaV3
		purposes := []secretref.Purpose{secretref.PurposePostgresRuntimeDSN, secretref.PurposeGatewayGrantKey}
		if !v3 {
			purposes = append(purposes, secretref.PurposeTLSCertificate, secretref.PurposeTLSPrivateKey, secretref.PurposeCABundle)
		}
		if v3 {
			if securityProfileV2 != nil {
				registry, err = rolematerials.NewSlice6ForDeploymentV2(cfg.Materials, "gateway-runtime",
					*securityProfileV2, secretref.RoleGateway, purposes, true, time.Now)
			} else {
				registry, err = rolematerials.NewSlice6ForDeployment(cfg.Materials, "gateway-runtime",
					securityProfile, secretref.RoleGateway, purposes, true, time.Now)
			}
		} else {
			registry, err = rolematerials.New(cfg.Materials, secretref.RoleGateway, purposes, true, time.Now)
		}
		if err != nil {
			return ApplicationGraph{}, errors.New("construct Gateway material registry")
		}
		bindings, decodeErr := cfg.Materials.DecodeBindings(secretref.RoleGateway)
		expectedBindings := 7
		if v3 {
			expectedBindings = 2
		}
		if decodeErr != nil || len(bindings) != expectedBindings {
			return ApplicationGraph{}, errors.New("Gateway material registry has an unexpected authority set")
		}
		var peerCRLRole securityprofile.PeerCRLRoleDocument
		if v3 {
			pubAuth := internaltls.PublicServerAuthority{
				ListenerID: "gateway-public", ListenAddress: cfg.Public.Addr(), Port: cfg.Public.Port,
				AgentSocket: cfg.TLS.AgentSocket, AgentUID: cfg.TLS.AgentUID, AgentGID: cfg.TLS.AgentGID,
				OperationTimeout: time.Duration(cfg.TLS.OperationTimeoutMillis) * time.Millisecond}
			if securityProfileV2 != nil {
				peerCRLRole, err = securityprofile.VerifySlice6PeerCRLRoleForDeploymentV2(cfg.TLS.PeerCRLRoleFile, "gateway-runtime",
					securityprofile.Slice6PeerCRLRoleFile, *securityProfileV2,
					cfg.TLS.PeerCRLSourceMappingDigest, cfg.TLS.PeerCRLRoleDigest)
				if err != nil {
					return ApplicationGraph{}, errors.New("Gateway peer CRL role binding mismatch")
				}
				transportTLS, tlsProbe, err = internaltls.PublicServerV2(*securityProfileV2, pubAuth)
			} else {
				peerCRLRole, err = securityprofile.VerifyPeerCRLRoleFile(cfg.TLS.PeerCRLRoleFile, securityProfile,
					cfg.TLS.PeerCRLSourceMappingDigest, cfg.TLS.PeerCRLRoleDigest)
				if err != nil {
					return ApplicationGraph{}, errors.New("Gateway peer CRL role binding mismatch")
				}
				transportTLS, tlsProbe, err = internaltls.PublicServer(securityProfile, pubAuth)
			}
		} else {
			transportTLS, err = tlsmaterial.ResolveServer(ctx, registry, cfg.TLS.CertificateBindingID,
				cfg.TLS.PrivateKeyBindingID, cfg.TLS.ExpectedServerName, time.Now)
		}
		if err != nil {
			return ApplicationGraph{}, errors.New("load Gateway public TLS identity")
		}
		if !v3 {
			dsnMaterial, resolveErr := registry.Resolve(ctx, authority.Credential.ProductRuntimeDSNBindingID, secretref.PurposePostgresRuntimeDSN, secretref.SystemTenant)
			if resolveErr != nil {
				dsnMaterial.Destroy()
				return ApplicationGraph{}, errors.New("load Gateway Product database material")
			}
			dsn, err = parseGatewayDSN(dsnMaterial.Bytes)
			dsnMaterial.Destroy()
			if err != nil {
				return ApplicationGraph{}, err
			}
		}
		grantMaterial, resolveErr := registry.Resolve(ctx, authority.Credential.GrantKeyBindingID, secretref.PurposeGatewayGrantKey, secretref.SystemTenant)
		if resolveErr != nil {
			grantMaterial.Destroy()
			return ApplicationGraph{}, errors.New("load Gateway grant key material")
		}
		grantKey = append([]byte(nil), grantMaterial.Bytes...)
		grantMaterial.Destroy()
		var clientTransport *http.Transport
		var tlsErr error
		if v3 {
			gwAuth := internaltls.GatewayProviderClientAuthority{
				Origin: authority.Credential.ProviderOrigin, AgentSocket: cfg.TLS.AgentSocket,
				PeerCRLRole: peerCRLRole,
				AgentUID:    cfg.TLS.AgentUID, AgentGID: cfg.TLS.AgentGID,
				OperationTimeout: time.Duration(cfg.TLS.OperationTimeoutMillis) * time.Millisecond}
			if securityProfileV2 != nil {
				clientTransport, peerCRLGuard, tlsErr = internaltls.GatewayProviderClientV2(*securityProfileV2, gwAuth,
					cfg.TLS.PeerCRLSourceMappingDigest, cfg.TLS.PeerCRLRoleDigest)
			} else {
				clientTransport, peerCRLGuard, tlsErr = internaltls.GatewayProviderClient(securityProfile, gwAuth)
			}
		} else {
			parsed, _ := url.Parse(authority.Credential.ProviderOrigin)
			clientTLS, resolveErr := tlsmaterial.ResolveClient(ctx, registry,
				authority.Credential.ProviderCABundleBindingID, authority.Credential.ProviderClientCertificateBindingID,
				authority.Credential.ProviderClientPrivateKeyBindingID, parsed.Hostname(), time.Now)
			tlsErr = resolveErr
			if tlsErr == nil {
				clientTransport = &http.Transport{TLSClientConfig: clientTLS}
			}
		}
		if tlsErr != nil {
			clear(grantKey)
			return ApplicationGraph{}, errors.New("load Gateway Provider TLS material")
		}
		providerClient = &http.Client{Transport: clientTransport, Timeout: time.Duration(cfg.Drain.DependencyTimeouts) * time.Second,
			CheckRedirect: rejectPrivateRedirect}
	} else {
		dsn, err = readGatewayDSN(authority.Credential.ProductRuntimeDSNFile)
		if err != nil {
			return ApplicationGraph{}, err
		}
		grantKey, err = secretfile.Read(authority.Credential.GrantKeyFile, 32)
		if err != nil {
			clear(grantKey)
			return ApplicationGraph{}, errors.New("load Gateway grant key")
		}
		providerClient, err = gatewayProviderHTTPClient(cfg, authority.Credential)
		if err != nil {
			clear(grantKey)
			return ApplicationGraph{}, err
		}
	}
	var pool *pgxpool.Pool
	var closePool func()
	if cfg.SchemaVersion == config.DataPlaneProductionSchemaV3 {
		if securityProfileV2 != nil {
			pool, closePool, err = openGatewayV3PostgresV2(ctx, cfg, authority.Credential, *securityProfileV2, registry)
		} else {
			pool, closePool, err = openGatewayV3Postgres(ctx, cfg, authority.Credential, securityProfile, registry)
		}
	} else {
		var poolConfig *pgxpool.Config
		poolConfig, err = pgxpool.ParseConfig(dsn)
		if err == nil {
			poolConfig.MaxConns = int32(authority.Dependency.MaxConnections)
			poolConfig.MinConns = 0
			poolConfig.MaxConnLifetime = 30 * time.Minute
			poolConfig.MaxConnIdleTime = 5 * time.Minute
			pool, err = pgxpool.NewWithConfig(ctx, poolConfig)
			if err == nil {
				closePool = pool.Close
			}
		}
	}
	if err != nil {
		clear(grantKey)
		return ApplicationGraph{}, errors.New("open Gateway Product database")
	}
	store, err := productpostgres.New(pool, time.Duration(authority.Dependency.OperationTimeoutMillis)*time.Millisecond)
	if err != nil {
		closePool()
		return ApplicationGraph{}, fmt.Errorf("construct Gateway Product store: %w", err)
	}
	if len(grantKey) != 32 {
		closePool()
		clear(grantKey)
		return ApplicationGraph{}, errors.New("load Gateway grant key")
	}
	grantRepository, err := productpostgres.NewGrantRepository(store, authority.Credential.GrantKeyID, grantKey)
	clear(grantKey)
	if err != nil {
		closePool()
		return ApplicationGraph{}, fmt.Errorf("construct Gateway grant repository: %w", err)
	}
	audit, err := productpostgres.NewGatewayAuditRepository(store, product.CryptoIDGenerator{})
	if err != nil {
		closePool()
		return ApplicationGraph{}, fmt.Errorf("construct Gateway audit repository: %w", err)
	}
	resolver, err := productgateway.NewPrivateTerminalResolver(productgateway.PrivateTerminalResolverOptions{Origin: authority.Credential.ProviderOrigin, HTTPClient: providerClient})
	if err != nil {
		closePool()
		return ApplicationGraph{}, fmt.Errorf("construct Gateway Provider handoff adapter: %w", err)
	}
	terminal, err := productgateway.NewHandler(productgateway.Options{
		Grants: grantRepository, BoundResolver: resolver, Audit: audit,
		OriginPatterns: authority.Dependency.OriginPatterns,
		MaxConnections: authority.Dependency.MaxConnections, MaxConnectionsPerSession: authority.Dependency.MaxConnectionsPerSession,
	})
	if err != nil {
		closePool()
		return ApplicationGraph{}, fmt.Errorf("construct Gateway public handler: %w", err)
	}
	handler := newGatewayPublicHandler(terminal, authority.Policy)
	stopPeerPoll := func() {}
	if peerCRLGuard != nil {
		stopPeerPoll, err = peerCRLGuard.StartPolling(ctx)
		if err != nil {
			closePool()
			return ApplicationGraph{}, errors.New("start Gateway peer revocation monitor")
		}
	}
	graphCreated = true
	return ApplicationGraph{
		Public: handler,
		TLS:    transportTLS,
		Ready: func(checkContext context.Context) error {
			if checkContext == nil {
				return errors.New("Gateway readiness context is required")
			}
			if err := pool.Ping(checkContext); err != nil {
				return err
			}
			if registry != nil {
				if err := verifyGatewayMaterials(checkContext, registry, cfg, authority.Credential); err != nil {
					return err
				}
			}
			if tlsProbe != nil {
				if err := tlsProbe(checkContext); err != nil {
					return err
				}
			}
			if cfg.SchemaVersion == config.DataPlaneProductionSchemaV3 {
				if peerCRLGuard == nil || peerCRLGuard.Bootstrap(checkContext) != nil || !peerCRLGuard.Ready() {
					return internaltls.ErrPeerCRLUnavailable
				}
			}
			return gatewayProviderReachable(checkContext, providerClient, authority.Credential.ProviderOrigin)
		},
		Shutdown: func(context.Context) error {
			stopPeerPoll()
			if peerCRLGuard != nil {
				peerCRLGuard.Close()
			}
			if providerClient != nil {
				providerClient.CloseIdleConnections()
			}
			closePool()
			if registry != nil {
				registry.Close()
			}
			return nil
		},
	}, nil
}

func verifyGatewayMaterials(ctx context.Context, registry *secretref.Registry, cfg *config.DataPlaneProcessConfig, credential GatewayCredentialAuthority) error {
	type materialCheck struct {
		id      string
		purpose secretref.Purpose
	}
	checks := []materialCheck{
		{credential.ProductRuntimeDSNBindingID, secretref.PurposePostgresRuntimeDSN},
		{credential.GrantKeyBindingID, secretref.PurposeGatewayGrantKey},
	}
	if cfg.SchemaVersion == config.DataPlaneProductionSchemaV2 {
		checks = append(checks,
			materialCheck{cfg.TLS.CertificateBindingID, secretref.PurposeTLSCertificate},
			materialCheck{cfg.TLS.PrivateKeyBindingID, secretref.PurposeTLSPrivateKey},
			materialCheck{credential.ProviderCABundleBindingID, secretref.PurposeCABundle},
			materialCheck{credential.ProviderClientCertificateBindingID, secretref.PurposeTLSCertificate},
			materialCheck{credential.ProviderClientPrivateKeyBindingID, secretref.PurposeTLSPrivateKey})
	}
	for _, check := range checks {
		material, err := registry.Resolve(ctx, check.id, check.purpose, secretref.SystemTenant)
		material.Destroy()
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			return errors.New("Gateway material dependency is unavailable")
		}
	}
	return nil
}

type gatewayCapabilityProjection struct {
	SchemaVersion     string `json:"schema_version"`
	Terminal          string `json:"terminal"`
	BrowserAutomation string `json:"browser_automation"`
	BrowserLive       string `json:"browser_live"`
	DesktopLive       string `json:"desktop_live"`
	Reason            string `json:"reason"`
}

// GatewayOptionalHandlers carries composed optional Browser/Desktop streaming
// handlers for the public gateway mux. Any nil handler fails closed with 503.
type GatewayOptionalHandlers struct {
	BrowserAutomation http.Handler
	BrowserLive       http.Handler
	DesktopLive       http.Handler
}

func newGatewayPublicHandler(terminal http.Handler, policy GatewayPolicyAuthority) http.Handler {
	return newGatewayPublicHandlerWithOptional(terminal, GatewayOptionalHandlers{}, policy)
}

func newGatewayPublicHandlerWithOptional(terminal http.Handler, optional GatewayOptionalHandlers, policy GatewayPolicyAuthority) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/terminal/connect", terminal)
	unavailable := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Type", "application/problem+json")
		writer.WriteHeader(http.StatusServiceUnavailable)
		_, _ = writer.Write([]byte(`{"code":"PRODUCT_CAPABILITY_UNAVAILABLE","message":"capability authority is unavailable"}`))
	})
	mountOrUnavailable := func(path string, handler http.Handler) {
		if handler != nil {
			mux.Handle(path, handler)
			return
		}
		mux.Handle(path, unavailable)
	}
	mountOrUnavailable("/browser/automation", optional.BrowserAutomation)
	mountOrUnavailable("/browser/live", optional.BrowserLive)
	mountOrUnavailable("/desktop/connect", optional.DesktopLive)
	mux.HandleFunc("/capabilities", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		if request == nil || request.Method != http.MethodGet {
			http.Error(writer, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(gatewayCapabilityProjection{
			SchemaVersion: "sandbox-runtime.gateway-capabilities.v1", Terminal: policy.Terminal,
			BrowserAutomation: policy.BrowserAutomation, BrowserLive: policy.BrowserLive,
			DesktopLive: policy.DesktopLive, Reason: policy.DeferredAuthorityReason,
		})
	})
	metricsRegistry, err := telemetry.New([]telemetry.Metric{
		{Name: "sandbox_runtime_gateway_requests_total"},
		{Name: "sandbox_runtime_gateway_errors_total"},
	})
	if err != nil {
		return mux
	}
	mux.Handle("/metrics", telemetry.MetricsHandler(metricsRegistry))
	return telemetry.HTTPMiddleware(
		metricsRegistry,
		"sandbox_runtime_gateway_requests_total",
		"sandbox_runtime_gateway_errors_total",
	)(mux)
}

func gatewayProviderReachable(ctx context.Context, client *http.Client, origin string) error {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "wss" {
		return errors.New("Gateway Provider dependency is invalid")
	}
	parsed.Scheme = "https"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return errors.New("Gateway Provider dependency is invalid")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("Gateway Provider dependency is unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusInternalServerError {
		return errors.New("Gateway Provider dependency is unavailable")
	}
	return nil
}

func readGatewayDSN(path string) (string, error) {
	document, err := secretfile.Read(path, maxGatewayDSNSize)
	if err != nil {
		return "", errors.New("load Gateway Product database authority")
	}
	defer clear(document)
	return parseGatewayDSN(document)
}

func parseGatewayDSN(document []byte) (string, error) {
	if len(document) == 0 || len(document) > maxGatewayDSNSize {
		return "", errors.New("invalid Gateway Product database authority")
	}
	dsn := strings.TrimSuffix(string(document), "\n")
	parsed, err := url.Parse(dsn)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Host == "" || parsed.User == nil || strings.TrimSpace(dsn) != dsn || strings.ContainsAny(dsn, "\x00\r\n") {
		return "", errors.New("invalid Gateway Product database authority")
	}
	return dsn, nil
}

func gatewayProviderHTTPClient(cfg *config.DataPlaneProcessConfig, authority GatewayCredentialAuthority) (*http.Client, error) {
	caDocument, err := secretfile.Read(authority.ProviderCABundleFile, 256<<10)
	if err != nil {
		return nil, errors.New("load Gateway Provider trust bundle")
	}
	defer clear(caDocument)
	pool := x509.NewCertPool()
	remaining := bytes.TrimSpace(caDocument)
	count := 0
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid Gateway Provider trust bundle")
		}
		certificate, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil || !certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, errors.New("invalid Gateway Provider CA certificate")
		}
		pool.AddCert(certificate)
		count++
		remaining = bytes.TrimSpace(rest)
	}
	if count == 0 {
		return nil, errors.New("Gateway Provider trust bundle is empty")
	}
	certificatePEM, err := secretfile.Read(authority.ProviderClientCertificateFile, 64<<10)
	if err != nil {
		return nil, errors.New("load Gateway Provider client certificate")
	}
	defer clear(certificatePEM)
	privateKeyPEM, err := secretfile.Read(authority.ProviderClientPrivateKeyFile, 64<<10)
	if err != nil {
		return nil, errors.New("load Gateway Provider client key")
	}
	defer clear(privateKeyPEM)
	certificate, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil {
		return nil, errors.New("load Gateway Provider client identity")
	}
	parsed, err := url.Parse(authority.ProviderOrigin)
	if err != nil || parsed.Hostname() == "" {
		return nil, errors.New("invalid Gateway Provider origin")
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{certificate}, ServerName: parsed.Hostname()}}, Timeout: time.Duration(cfg.Drain.DependencyTimeouts) * time.Second}, nil
}

func validProviderOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "wss" && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.Path != "" && parsed.String() == value && strings.TrimSpace(value) == value
}

func absoluteAuthorityPath(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n") && filepath.IsAbs(value) && filepath.Clean(value) == value
}
