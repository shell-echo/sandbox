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
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/logger"
	"github.com/shell-echo/sandbox/server"
	fleetserver "github.com/shell-echo/sandbox/server/fleet"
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
	Ops          fleet.OpsController
	Frames       fleet.FramePreviewer
	Live         fleet.LiveController
	Recordings   fleet.RecordingController
	BreakGlass   fleet.BreakGlassVerifier // optional override (e.g. ADR 0054 adapter)
	Sessions     fleetserver.SessionStore
}

// LoadFleetTLSConfig builds a hardened TLS 1.2+ server tls.Config from
// FleetTLSConfig, enforcing non-empty ClientCAFile when mTLS is active (ADR 0064).
func LoadFleetTLSConfig(cfg config.FleetTLSConfig, requireClientCert bool) (*tls.Config, error) {
	if !cfg.Enabled {
		return nil, errors.New("enterprise fleet TLS must be enabled")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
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
// symlinks, or hardlinks (M-06).
func validateEnterpriseFleetFileSeparation(cfg config.FleetConfig) error {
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
	if err := validateEnterpriseFleetFileSeparation(cfg); err != nil {
		return nil, err
	}
	// M-01: Fail closed if an optional Enterprise capability is toggled on in
	// config without a backing Enterprise capability controller wired in opts.
	if cfg.Capabilities.Ops.Enabled && opts.Ops == nil {
		return nil, errors.New("fleet.capabilities.ops.enabled requires an Enterprise OpsController implementation")
	}
	if cfg.Capabilities.FramePreview.Enabled && opts.Frames == nil {
		return nil, errors.New("fleet.capabilities.frame_preview.enabled requires an Enterprise FramePreviewer implementation")
	}
	if cfg.Capabilities.Live.Enabled && opts.Live == nil {
		return nil, errors.New("fleet.capabilities.live.enabled requires an Enterprise LiveController implementation")
	}
	if cfg.Capabilities.Playback.Enabled && opts.Recordings == nil {
		return nil, errors.New("fleet.capabilities.playback.enabled requires an Enterprise RecordingController implementation")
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
			Issuer:    cfg.Auth.OIDCIssuer,
			Audience:  cfg.Auth.OIDCAudience,
			JWKSFile:  cfg.Auth.OIDCJWKSFile,
			ClockSkew: time.Duration(cfg.Auth.OIDCClockSkewSecs) * time.Second,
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
		auth = a
		reloader = a
	case config.FleetAuthBearerFile:
		a, aErr := fleet.LoadAdminAuthenticator(cfg.Auth.CredentialsFile)
		if aErr != nil {
			return nil, fmt.Errorf("initialize enterprise bearer authenticator: %w", aErr)
		}
		auth = a
		reloader = a
	default:
		return nil, fmt.Errorf("unsupported enterprise fleet auth mode %q", cfg.Auth.Mode)
	}

	// 3. Assemble independent Enterprise read-only inventory sources.
	sources := make([]fleet.InventorySource, 0, len(opts.ExtraSources)+1)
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
	for _, extra := range opts.ExtraSources {
		if extra != nil {
			sources = append(sources, extra)
		}
	}
	if len(sources) == 0 {
		return nil, errors.New("enterprise fleet console requires at least one independent read-only inventory source (e.g. fleet.enterprise_source.kubernetes_enabled=true)")
	}

	sanitizedErrLog := func(category string) {
		logger.Errorf("enterprise fleet console internal fault category=%s", category)
	}

	redactor, err := fleet.NewRedactor(nil)
	if err != nil {
		return nil, err
	}
	metrics := fleet.NewMetrics()
	proj, err := fleet.NewProjection(fleet.ProjectionConfig{
		SyncInterval:   time.Duration(cfg.SyncIntervalSeconds) * time.Second,
		MinSyncGap:     time.Duration(cfg.MinSyncIntervalMs) * time.Millisecond,
		StaleAfter:     time.Duration(cfg.StaleAfterSeconds) * time.Second,
		MaxWorkspaces:  cfg.MaxWorkspaces,
		MaxQuarantined: cfg.MaxQuarantined,
		MaxEventQueue:  cfg.MaxEventQueue,
		OnError:        sanitizedErrLog,
	}, sources, redactor, metrics)
	if err != nil {
		return nil, err
	}
	proj.Start(ctx)
	cleanupFns = append(cleanupFns, func() error { proj.Close(); return nil })

	// 4. Durable hash-chained fsynced AuditLedger with .head checkpoint sidecar.
	var auditLog *fleet.AuditLedger
	if cfg.AnyOptionalCapabilityEnabled() || cfg.AuditLogFile != "" {
		auditLog, err = fleet.NewAuditLedger(fleet.AuditLedgerConfig{
			MaxEntries: cfg.AuditMaxEntries,
			FilePath:   cfg.AuditLogFile,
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
		Ops:                   opts.Ops,
		Frames:                opts.Frames,
		Live:                  opts.Live,
		Recordings:            opts.Recordings,
		BreakGlass:            bgVerifier,
		Audit:                 auditLog,
		Metrics:               metrics,
		Sessions:              opts.Sessions,
		OnError:               sanitizedErrLog,
		SessionTTL:            time.Duration(cfg.SessionTTLSeconds) * time.Second,
		IdleTTL:               time.Duration(cfg.IdleTTLSeconds) * time.Second,
		MaxSessions:           cfg.MaxSessions,
		MaxConcurrentRequests: cfg.MaxConcurrentRequests,
	})
	if err != nil {
		return nil, err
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
