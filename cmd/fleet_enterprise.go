//go:build !nofleet

package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/federation"
	"github.com/shell-echo/sandbox/internal/secretfile"
	"github.com/shell-echo/sandbox/logger"
	"github.com/shell-echo/sandbox/server"
	fleetserver "github.com/shell-echo/sandbox/server/fleet"
	"github.com/shell-echo/sandbox/server/fleet/redissession"
)

const maxFleetTLSBundleBytes = 1 << 20 // 1 MiB

// reloadableAuthenticator is implemented by Enterprise authenticators that
// support atomic hot reload (OIDC JWKS, mTLS policy, bearer_file).
type reloadableAuthenticator interface {
	Reload() error
}

// EnterpriseFleetAssembly groups the running Enterprise HTTPS Fleet Console
// server, optional dedicated low-cardinality Prometheus /metrics server,
// background read-only projection, durable hash-chained audit ledger, and
// cryptographic Break-Glass verifier (ADR 0064).
type EnterpriseFleetAssembly struct {
	ConsoleServer *fleetserver.Server
	MetricsServer *fleetserver.MetricsServer
	Projection    *fleet.Projection
	AuditLedger   *fleet.AuditLedger
	Metrics       *fleet.Metrics
	reloader      reloadableAuthenticator
	closeFn       func() error
}

// ReloadAuth atomically reloads the configured Enterprise administrator
// authentication material (OIDC JWKS, mTLS policy, or bearer_file) and
// immediately purges affected browser sessions & bound resources (H-05).
func (a *EnterpriseFleetAssembly) ReloadAuth() error {
	if a == nil || a.reloader == nil {
		return nil
	}
	return a.reloader.Reload()
}

// Servers returns the runnable server.Server map for server.RunE.
func (a *EnterpriseFleetAssembly) Servers() map[string]server.Server {
	out := make(map[string]server.Server, 2)
	if a == nil {
		return out
	}
	if a.ConsoleServer != nil {
		out["fleet"] = a.ConsoleServer
	}
	if a.MetricsServer != nil {
		out["fleet-metrics"] = a.MetricsServer
	}
	return out
}

// Close releases all background goroutines and file descriptors cleanly,
// aggregating any persistence close errors via errors.Join (M-05).
func (a *EnterpriseFleetAssembly) Close() error {
	if a == nil || a.closeFn == nil {
		return nil
	}
	return a.closeFn()
}

// EnterpriseFleetOptions supplies optional Enterprise capability ports and
// extra read-only inventory sources (e.g., PostgreSQL/Valkey cluster views or
// an ADR 0054 BreakGlassVerifier) for composition roots.
type EnterpriseFleetOptions struct {
	FleetConfig  config.FleetConfig
	K8sConfig    config.RuntimeKubernetesConfig
	ExtraSources []fleet.InventorySource
	ExtraWriters []fleetserver.MetricsWriter
	Ops          fleet.OpsController
	Frames       fleet.FramePreviewer
	Live         fleet.LiveController
	Recordings   fleet.RecordingController
	BreakGlass   fleet.BreakGlassVerifier // optional override (e.g. ADR 0054 adapter; mandatory in ha_replica_mode with sensitive capabilities)
	Sessions     fleetserver.SessionStore
	SessionRepo  fleetserver.SessionRepository
}

// LoadFleetTLSConfig builds a hardened TLS 1.2+ server tls.Config from
// FleetTLSConfig, enforcing non-empty ClientCAFile when mTLS is active (ADR 0064).
func LoadFleetTLSConfig(cfg config.FleetTLSConfig, requireClientCert bool) (*tls.Config, error) {
	if !cfg.Enabled {
		return nil, errors.New("enterprise fleet TLS must be enabled")
	}
	certPEM, err := readBoundedPEMFile(cfg.CertFile, maxFleetTLSBundleBytes)
	if err != nil {
		return nil, errors.New("load fleet TLS certificate failed")
	}
	// N06: Enforce mode-0600 regular file + owner verification on TLS private key.
	keyPEM, err := secretfile.Read(cfg.KeyFile, maxFleetTLSBundleBytes)
	if err != nil {
		return nil, errors.New("load fleet TLS private key failed: must be mode-0600 regular file")
	}
	defer clear(keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, errors.New("load fleet TLS certificate/key pair failed")
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
	if cfg.ClientCAFile != "" {
		caPEM, err := readBoundedPEMFile(cfg.ClientCAFile, maxFleetTLSBundleBytes)
		if err != nil {
			return nil, errors.New("read fleet tls.client_ca_file failed")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("fleet tls.client_ca_file contains no valid PEM certificates")
		}
		tlsCfg.ClientCAs = pool
		if requireClientCert {
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	} else if requireClientCert {
		return nil, errors.New("fleet mTLS requires tls.client_ca_file")
	}
	return tlsCfg, nil
}

func readBoundedPEMFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("file must be a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d byte limit", maxBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("PEM file is empty")
	}
	return raw, nil
}

// validateEnterpriseFleetFileSeparation enforces that distinct Enterprise
// security/persistence file roles never alias one another via path equality,
// symlinks, or hardlinks (M-06 / H12).
func validateEnterpriseFleetFileSeparation(cfg config.FleetConfig, k8sCfg config.RuntimeKubernetesConfig) error {
	named := []struct {
		role string
		path string
	}{
		{"tls.cert_file", cfg.TLS.CertFile},
		{"tls.key_file", cfg.TLS.KeyFile},
		{"tls.client_ca_file", cfg.TLS.ClientCAFile},
		{"auth.credentials_file", cfg.Auth.CredentialsFile},
		{"auth.oidc_jwks_file", cfg.Auth.OIDCJWKSFile},
		{"audit_log_file", cfg.AuditLogFile},
		{"breakglass.keyring_file", cfg.BreakGlass.KeyringFile},
		{"breakglass.consumed_file", cfg.BreakGlass.ConsumedFile},
		{"redaction_key_file", cfg.RedactionKeyFile},
		{"delegation_key_file", cfg.DelegationKeyFile},
		{"session_store.redis_password_file", cfg.SessionStore.RedisPasswordFile},
		{"session_store.redis_ca_file", cfg.SessionStore.RedisCAFile},
		{"session_store.redis_client_cert_file", cfg.SessionStore.RedisClientCertFile},
		{"session_store.redis_client_key_file", cfg.SessionStore.RedisClientKeyFile},
	}
	if cfg.EnterpriseSource.KubernetesEnabled && k8sCfg.BearerTokenFile != "" {
		// H12: Include legacy runtime.kubernetes.bearer_token_file in core file separation.
		named = append(named, struct {
			role string
			path string
		}{"runtime.kubernetes.bearer_token_file", k8sCfg.BearerTokenFile})
	}
	if cfg.AuditLogFile != "" {
		// M-02: Also include the derived atomic `.head` checkpoint sidecar path.
		named = append(named, struct {
			role string
			path string
		}{"audit_log_file.head", cfg.AuditLogFile + ".head"})
	}
	for i := 0; i < len(named); i++ {
		if named[i].path == "" {
			continue
		}
		for j := i + 1; j < len(named); j++ {
			if named[j].path == "" {
				continue
			}
			if err := fleet.CheckDistinctCredentialsFile(named[i].path, named[j].path); err != nil {
				return fmt.Errorf("enterprise fleet %s and %s must be distinct files", named[i].role, named[j].role)
			}
		}
	}
	// H12: Centralize cross-source role separation so every distinct secret role
	// (core Hub files, peer mTLS client keys, peer client certs, peer bearer tokens,
	// and Kubernetes cluster bearer tokens) never aliases another role via path
	// equality, symlinks, or hardlinks. Shared Hub mTLS client key/cert across
	// multiple peers is explicitly permitted; cross-role aliasing is always rejected.
	type fileRoleEntry struct {
		group string // same group may share (e.g. "peer_client_key", "peer_client_cert"); different groups MUST be distinct
		role  string
		path  string
	}
	var sourceRoles []fileRoleEntry
	for i, p := range cfg.EnterpriseSource.Peers {
		if p.ClientKeyFile != "" {
			sourceRoles = append(sourceRoles, fileRoleEntry{"peer_client_key", fmt.Sprintf("peers[%d].client_key_file", i), p.ClientKeyFile})
		}
		if p.ClientCertFile != "" {
			sourceRoles = append(sourceRoles, fileRoleEntry{"peer_client_cert", fmt.Sprintf("peers[%d].client_cert_file", i), p.ClientCertFile})
		}
		if p.BearerTokenFile != "" {
			sourceRoles = append(sourceRoles, fileRoleEntry{fmt.Sprintf("peer_bearer_%d", i), fmt.Sprintf("peers[%d].bearer_token_file", i), p.BearerTokenFile})
		}
	}
	for i, kc := range cfg.EnterpriseSource.KubernetesClusters {
		if kc.BearerTokenFile != "" {
			sourceRoles = append(sourceRoles, fileRoleEntry{fmt.Sprintf("k8s_bearer_%d", i), fmt.Sprintf("kubernetes_clusters[%d].bearer_token_file", i), kc.BearerTokenFile})
		}
	}
	// Every source file role must be distinct from every core Hub file role.
	for _, sr := range sourceRoles {
		for _, core := range named {
			if core.path == "" {
				continue
			}
			if err := fleet.CheckDistinctCredentialsFile(sr.path, core.path); err != nil {
				return fmt.Errorf("enterprise fleet %s and %s must be distinct files", sr.role, core.role)
			}
		}
	}
	// Every pair of source files in distinct role groups (e.g., peer client_key vs
	// any peer/k8s bearer token, peer client_key vs client_cert, distinct bearer
	// tokens across peers and K8s clusters) must be distinct files.
	for i := 0; i < len(sourceRoles); i++ {
		for j := i + 1; j < len(sourceRoles); j++ {
			if sourceRoles[i].group == sourceRoles[j].group {
				continue
			}
			if err := fleet.CheckDistinctCredentialsFile(sourceRoles[i].path, sourceRoles[j].path); err != nil {
				return fmt.Errorf("enterprise fleet %s and %s must be distinct files", sourceRoles[i].role, sourceRoles[j].role)
			}
		}
	}
	return nil
}

// NewEnterpriseFleetAssembly constructs a complete, fail-closed Enterprise
// production HTTPS Fleet Console with independent read-only Enterprise
// inventory sources, OIDC/mTLS/bearer authentication, hash-chained fsynced
// audit ledger, cryptographic dual-approval Break-Glass verification, and
// optional low-cardinality Prometheus /metrics server (ADR 0064).
//
// It NEVER initializes a Local Composable Manager, Local Live Authority, or
// UDS Gateway.
func NewEnterpriseFleetAssembly(ctx context.Context, opts EnterpriseFleetOptions) (*EnterpriseFleetAssembly, error) {
	cfg := opts.FleetConfig
	if !cfg.Enabled || cfg.EffectiveMode() != config.FleetModeEnterprise {
		return nil, errors.New("enterprise fleet assembly requires fleet.enabled=true and fleet.mode=\"enterprise\"")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate enterprise fleet config: %w", err)
	}
	if err := validateEnterpriseFleetFileSeparation(cfg, opts.K8sConfig); err != nil {
		return nil, err
	}
	// ADR 0065 C1.1 / H09: In multi-replica HA mode, node-local flock Break-Glass
	// replay files cannot prevent cross-replica replay; fail closed unless an
	// explicit DistributedBreakGlassVerifier is injected (rejecting single-node verifiers too).
	if cfg.HAReplicaMode && cfg.AnySensitiveCapabilityEnabled() {
		distBG, ok := opts.BreakGlass.(fleet.DistributedBreakGlassVerifier)
		if !ok || !distBG.IsDistributedBreakGlass() {
			return nil, errors.New("fleet.ha_replica_mode=true with sensitive capabilities requires a DistributedBreakGlassVerifier rather than a single-node verifier")
		}
	}

	var cleanupFns []func() error
	committed := false
	defer func() {
		if committed {
			return
		}
		for i := len(cleanupFns) - 1; i >= 0; i-- {
			_ = cleanupFns[i]()
		}
	}()

	// 1. Load hardened TLS / mTLS configuration.
	requireClientCert := cfg.Auth.Mode == config.FleetAuthMTLS
	tlsCfg, err := LoadFleetTLSConfig(cfg.TLS, requireClientCert)
	if err != nil {
		return nil, err
	}

	// 2. Load dedicated Enterprise administrator authenticator with hot-reload handle (H-05).
	var (
		auth     fleetserver.AdminIdentityVerifier
		reloader reloadableAuthenticator
	)
	switch cfg.Auth.Mode {
	case config.FleetAuthOIDCJWT:
		a, aErr := fleet.NewOIDCAdminAuthenticator(fleet.OIDCAuthenticatorConfig{
			Issuer:         cfg.Auth.OIDCIssuer,
			Audience:       cfg.Auth.OIDCAudience,
			JWKSFile:       cfg.Auth.OIDCJWKSFile,
			PolicyRevision: cfg.PolicyRevision,
			ClockSkew:      time.Duration(cfg.Auth.OIDCClockSkewSecs) * time.Second,
		})
		if aErr != nil {
			return nil, fmt.Errorf("initialize enterprise oidc authenticator: %w", aErr)
		}
		auth = a
		reloader = a
	case config.FleetAuthMTLS:
		a, aErr := fleet.LoadMTLSAdminAuthenticator(cfg.Auth.CredentialsFile)
		if aErr != nil {
			return nil, fmt.Errorf("initialize enterprise mtls authenticator: %w", aErr)
		}
		if cfg.PolicyRevision > 0 {
			a.SetPolicyRevision(cfg.PolicyRevision)
		}
		auth = a
		reloader = a
	case config.FleetAuthBearerFile:
		a, aErr := fleet.LoadAdminAuthenticator(cfg.Auth.CredentialsFile)
		if aErr != nil {
			return nil, fmt.Errorf("initialize enterprise bearer authenticator: %w", aErr)
		}
		if cfg.HAReplicaMode || cfg.PolicyRevision > 0 {
			a.EnableDeterministicHA(cfg.PolicyRevision)
		}
		auth = a
		reloader = a
	default:
		return nil, fmt.Errorf("unsupported enterprise fleet auth mode %q", cfg.Auth.Mode)
	}

	// 3. Assemble independent Enterprise read-only inventory sources (legacy
	// single K8s, multi-cluster K8s, and HTTPS/mTLS federation peers).
	sources := make([]fleet.InventorySource, 0, len(opts.ExtraSources)+len(cfg.EnterpriseSource.KubernetesClusters)+len(cfg.EnterpriseSource.Peers)+1)
	if cfg.EnterpriseSource.KubernetesEnabled {
		k8sDrv, _, err := NewKubernetesDriverFromConfig(ctx, opts.K8sConfig)
		if err != nil {
			return nil, errors.New("initialize enterprise kubernetes fleet source driver failed")
		}
		k8sSrc, err := NewKubernetesFleetSource(k8sDrv, opts.K8sConfig)
		if err != nil {
			return nil, errors.New("initialize enterprise kubernetes fleet source failed")
		}
		sources = append(sources, k8sSrc)
	}
	for _, kc := range cfg.EnterpriseSource.KubernetesClusters {
		clusterCfg := opts.K8sConfig
		clusterCfg.InCluster = kc.InCluster
		clusterCfg.APIBaseURL = kc.APIBaseURL
		clusterCfg.BearerTokenFile = kc.BearerTokenFile
		clusterCfg.CACertFile = kc.CACertFile
		clusterCfg.Namespace = kc.Namespace
		clusterCfg.ControllerID = kc.ControllerID
		if kc.HardenedRuntimeClass != "" {
			clusterCfg.HardenedRuntimeClass = kc.HardenedRuntimeClass
		}
		if kc.MicroVMRuntimeClass != "" {
			clusterCfg.MicroVMRuntimeClass = kc.MicroVMRuntimeClass
		}
		k8sDrv, _, err := NewKubernetesDriverFromConfig(ctx, clusterCfg)
		if err != nil {
			return nil, fmt.Errorf("initialize enterprise kubernetes cluster %q driver failed", kc.ID)
		}
		k8sSrc, err := NewNamedKubernetesFleetSource(k8sDrv, clusterCfg, kc.ID, kc.ClusterAlias)
		if err != nil {
			return nil, fmt.Errorf("initialize enterprise kubernetes cluster %q source: %w", kc.ID, err)
		}
		sources = append(sources, k8sSrc)
	}

	peerClients, peerSources, anyPeerCap, err := buildFederationPeers(cfg)
	if err != nil {
		return nil, err
	}
	sources = append(sources, peerSources...)

	for _, extra := range opts.ExtraSources {
		if extra != nil {
			sources = append(sources, extra)
		}
	}
	if len(sources) == 0 {
		return nil, errors.New("enterprise fleet console requires at least one independent read-only inventory source (e.g. kubernetes_enabled, kubernetes_clusters, or peers)")
	}

	sanitizedErrLog := func(category string) {
		logger.Errorf("enterprise fleet console internal fault category=%s", category)
	}

	var redactor *fleet.Redactor
	if cfg.RedactionKeyFile != "" {
		redactor, err = fleet.LoadRedactionKeyFile(cfg.RedactionKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load enterprise fleet redaction key: %w", err)
		}
	} else {
		redactor, err = fleet.NewRedactor(nil)
		if err != nil {
			return nil, err
		}
	}
	metrics := fleet.NewMetrics()
	proj, err := fleet.NewProjection(fleet.ProjectionConfig{
		SyncInterval:   time.Duration(cfg.SyncIntervalSeconds) * time.Second,
		MinSyncGap:     time.Duration(cfg.MinSyncIntervalMs) * time.Millisecond,
		StaleAfter:     time.Duration(cfg.StaleAfterSeconds) * time.Second,
		MaxWorkspaces:  cfg.MaxWorkspaces,
		MaxInstances:   512,
		MaxQuarantined: cfg.MaxQuarantined,
		MaxEventQueue:  cfg.MaxEventQueue,
		OnError:        sanitizedErrLog,
	}, sources, redactor, metrics)
	if err != nil {
		return nil, err
	}
	proj.Start(ctx)
	cleanupFns = append(cleanupFns, func() error { proj.Close(); return nil })

	// 3B. Optional distributed Redis/Valkey HA SessionRepository (ADR 0065).
	sessionRepo := opts.SessionRepo
	var ownedRedisStore *redissession.Store
	if sessionRepo == nil && cfg.SessionStore.Mode == config.FleetSessionStoreRedis {
		redisStore, rErr := buildRedisSessionStore(ctx, cfg, sanitizedErrLog)
		if rErr != nil {
			return nil, rErr
		}
		ownedRedisStore = redisStore
		sessionRepo = redisStore
		cleanupFns = append(cleanupFns, redisStore.Close)
	}

	// 3C. Optional Hub Federation Router for cross-node remote capabilities (ADR 0065).
	var consoleSrvRef atomic.Pointer[fleetserver.Server]
	var router *federation.Router
	if len(peerClients) > 0 && (anyPeerCap || cfg.DelegationKeyFile != "") {
		privKey, kErr := federation.LoadEd25519PrivateKeyFile(cfg.DelegationKeyFile)
		if kErr != nil {
			return nil, fmt.Errorf("load enterprise fleet delegation key: %w", kErr)
		}
		signer, sErr := federation.NewDelegationSigner(cfg.DelegationIssuer, privKey, 30*time.Second, nil)
		if sErr != nil {
			return nil, fmt.Errorf("initialize enterprise fleet delegation signer: %w", sErr)
		}
		router, err = federation.NewRouter(federation.RouterOptions{
			Resolver: proj,
			Redactor: redactor,
			Signer:   signer,
			Peers:    peerClients,
			SessionLiveness: func(checkCtx context.Context, fleetSessionID string) bool {
				if srv := consoleSrvRef.Load(); srv != nil {
					return srv.IsSessionKeyActive(checkCtx, fleetSessionID)
				}
				return false
			},
			OnStateMutated:   func() { proj.NotifyChange("federation") },
			DefaultTicketTTL: cfg.Capabilities.Live.MaxTicketTTLSeconds,
			DefaultLeaseTTL:  cfg.Capabilities.Live.ControlLeaseTTLSeconds,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize enterprise fleet federation router: %w", err)
		}
	}

	opsCtrl := opts.Ops
	if opsCtrl == nil && router != nil && router.HasOpsCapability() {
		opsCtrl = router
	}
	frameCtrl := opts.Frames
	if frameCtrl == nil && router != nil && router.HasFrameCapability() {
		frameCtrl = router
	}
	liveCtrl := opts.Live
	if liveCtrl == nil && router != nil && len(router.SupportedProtocols()) > 0 {
		liveCtrl = router
	}
	recCtrl := opts.Recordings
	if recCtrl == nil && router != nil && router.HasRecordingCapability() {
		recCtrl = router
	}

	// M-01: Fail closed if an optional Enterprise capability is toggled on in
	// config without a backing Enterprise or federated controller.
	if cfg.Capabilities.Ops.Enabled && opsCtrl == nil {
		return nil, errors.New("fleet.capabilities.ops.enabled requires an Enterprise OpsController or federation peer with enable_ops=true")
	}
	if cfg.Capabilities.FramePreview.Enabled && frameCtrl == nil {
		return nil, errors.New("fleet.capabilities.frame_preview.enabled requires an Enterprise FramePreviewer or federation peer with enable_frame_preview=true")
	}
	if cfg.Capabilities.Live.Enabled && liveCtrl == nil {
		return nil, errors.New("fleet.capabilities.live.enabled requires an Enterprise LiveController or federation peer with enable_live=true")
	}
	if cfg.Capabilities.Playback.Enabled && recCtrl == nil {
		return nil, errors.New("fleet.capabilities.playback.enabled requires an Enterprise RecordingController or federation peer with enable_playback=true")
	}

	// 4. Durable hash-chained fsynced AuditLedger with .head checkpoint sidecar.
	var auditLog *fleet.AuditLedger
	if cfg.AnyOptionalCapabilityEnabled() || cfg.AuditLogFile != "" {
		auditLog, err = fleet.NewAuditLedger(fleet.AuditLedgerConfig{
			MaxEntries: cfg.AuditMaxEntries,
			FilePath:   cfg.AuditLogFile,
			ReplicaID:  cfg.ReplicaID,
			SyncWrites: true,
			OnError:    sanitizedErrLog,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize enterprise fleet audit ledger: %w", err)
		}
		cleanupFns = append(cleanupFns, auditLog.Close)
	}

	// 5. Cryptographic Break-Glass verifier (single-writer flock + fsync).
	bgVerifier := opts.BreakGlass
	if bgVerifier == nil && cfg.BreakGlass.Mode == config.FleetBreakGlassDualEd25519 {
		v, bgErr := fleet.NewDualApprovalBreakGlassVerifier(fleet.DualApprovalVerifierConfig{
			KeyringFile:  cfg.BreakGlass.KeyringFile,
			ConsumedFile: cfg.BreakGlass.ConsumedFile,
			MaxTicketTTL: time.Duration(cfg.BreakGlass.MaxTicketTTLSecs) * time.Second,
		})
		if bgErr != nil {
			return nil, fmt.Errorf("initialize enterprise fleet break-glass verifier: %w", bgErr)
		}
		bgVerifier = v
		cleanupFns = append(cleanupFns, v.Close)
	}

	// 6. Enterprise HTTPS Console server (__Host- Secure cookie, HSTS, strict HTTPS origins).
	consoleSrv, err := fleetserver.New(fleetserver.Options{
		Host:           cfg.Host,
		Port:           cfg.Port,
		AllowedOrigins: cfg.EffectiveAllowedOrigins(),
		TLSMode:        true,
		TLSConfig:      tlsCfg,
		Authenticator:  auth,
		Projection:     proj,
		Capabilities: fleetserver.CapabilityOptions{
			OpsEnabled:                cfg.Capabilities.Ops.Enabled,
			FramePreviewEnabled:       cfg.Capabilities.FramePreview.Enabled,
			FrameRequireBreakGlass:    cfg.Capabilities.FramePreview.RequireBreakGlassTicket,
			LiveEnabled:               cfg.Capabilities.Live.Enabled,
			LiveAllowTakeover:         cfg.Capabilities.Live.AllowTakeover,
			LiveRequireBreakGlass:     cfg.Capabilities.Live.RequireBreakGlassTicket,
			PlaybackEnabled:           cfg.Capabilities.Playback.Enabled,
			PlaybackAllowControl:      cfg.Capabilities.Playback.AllowControl,
			PlaybackRequireBreakGlass: cfg.Capabilities.Playback.RequireBreakGlassTicket,
		},
		Ops:                   opsCtrl,
		Frames:                frameCtrl,
		Live:                  liveCtrl,
		Recordings:            recCtrl,
		BreakGlass:            bgVerifier,
		Audit:                 auditLog,
		Metrics:               metrics,
		Sessions:              opts.Sessions,
		SessionRepo:           sessionRepo,
		OnError:               sanitizedErrLog,
		SessionTTL:            time.Duration(cfg.SessionTTLSeconds) * time.Second,
		IdleTTL:               time.Duration(cfg.IdleTTLSeconds) * time.Second,
		MaxSessions:           cfg.MaxSessions,
		MaxConcurrentRequests: cfg.MaxConcurrentRequests,
	})
	if err != nil {
		return nil, err
	}
	consoleSrvRef.Store(consoleSrv)
	// H13: After Redis Pub/Sub reconnects, immediately re-verify all active local
	// streams/grants so any revocations missed during disconnect are enforced.
	if ownedRedisStore != nil {
		ownedRedisStore.SetOnReconnect(func() {
			reverifyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			consoleSrv.ReverifyActiveSessions(reverifyCtx)
		})
	}

	// 7. Optional dedicated low-cardinality Prometheus /metrics server.
	// H-06: Pass TLSConfig automatically when binding a non-loopback address.
	var metricsSrv *fleetserver.MetricsServer
	if cfg.Metrics.Enabled {
		var metricsTLS *tls.Config
		if ip := net.ParseIP(cfg.Metrics.Host); ip != nil && !ip.IsLoopback() {
			metricsTLS = tlsCfg.Clone()
			metricsTLS.ClientAuth = tls.NoClientCert
		}
		metricsSrv, err = fleetserver.NewMetricsServer(fleetserver.MetricsServerOptions{
			Host:         cfg.Metrics.Host,
			Port:         cfg.Metrics.Port,
			TLSConfig:    metricsTLS,
			AllowedHosts: cfg.Metrics.AllowedHosts,
			Metrics:      metrics,
			ExtraWriters: opts.ExtraWriters,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize enterprise fleet metrics server: %w", err)
		}
	}

	committed = true
	return &EnterpriseFleetAssembly{
		ConsoleServer: consoleSrv,
		MetricsServer: metricsSrv,
		Projection:    proj,
		AuditLedger:   auditLog,
		Metrics:       metrics,
		reloader:      reloader,
		closeFn: func() error {
			var errs []error
			for i := len(cleanupFns) - 1; i >= 0; i-- {
				if cErr := cleanupFns[i](); cErr != nil {
					errs = append(errs, cErr)
				}
			}
			return errors.Join(errs...)
		},
	}, nil
}
