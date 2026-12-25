//go:build !nofleet

package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/solocontrol"
	"github.com/shell-echo/sandbox/internal/fleet/solosource"
	"github.com/shell-echo/sandbox/logger"
	"github.com/shell-echo/sandbox/server"
	"github.com/shell-echo/sandbox/server/api/middleware"
	fleetserver "github.com/shell-echo/sandbox/server/fleet"
)

func noOpFleetClose() error { return nil }

// fleetPreparedStartup holds pre-validated, pre-bound Fleet startup resources
// created BEFORE runtime drivers or persisted stores mutate host state (M2).
type fleetPreparedStartup struct {
	auth     *fleet.AdminAuthenticator
	listener net.Listener
}

func (p *fleetPreparedStartup) CloseUnused() error {
	if p == nil || p.listener == nil {
		return nil
	}
	err := p.listener.Close()
	p.listener = nil
	return err
}

func validateFleetServePrecheck(
	appCfg *config.ApplicationConfig,
	serverCfg *config.ServerConfig,
	compCfg *config.ComposableConfig,
	capsCfg map[string]config.CapabilityConfig,
	fleetCfg *config.FleetConfig,
) error {
	_, err := loadAndValidateFleetAuth(appCfg, serverCfg, compCfg, capsCfg, fleetCfg)
	return err
}

func loadAndValidateFleetAuth(
	appCfg *config.ApplicationConfig,
	serverCfg *config.ServerConfig,
	compCfg *config.ComposableConfig,
	capsCfg map[string]config.CapabilityConfig,
	fleetCfg *config.FleetConfig,
) (*fleet.AdminAuthenticator, error) {
	if fleetCfg != nil && fleetCfg.Enabled && fleetCfg.EffectiveMode() == config.FleetModeEnterprise {
		return nil, errors.New("fleet.mode=\"enterprise\" requires the independent `fleet serve` command")
	}
	if appCfg != nil && appCfg.Mode == config.ApplicationProductionMode {
		if fleetCfg != nil && (fleetCfg.Enabled || fleetCfg.IsNonDefault()) {
			return nil, errors.New("production mode rejects Local Solo Fleet Console configuration; deploy an independent Enterprise read-only Fleet source once qualified")
		}
		return nil, nil
	}
	if fleetCfg == nil || !fleetCfg.Enabled {
		return nil, nil
	}
	if err := fleetCfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate fleet configuration: %w", err)
	}
	if compCfg == nil || !compCfg.Enabled {
		return nil, errors.New("fleet.enabled in Solo mode requires composable.enabled=true as its read-only inventory source")
	}
	// H3: Solo Fleet requires Composable, which mandates Local bearer_file auth;
	// validate Local auth upfront BEFORE any runtime/store mutation occurs.
	if serverCfg == nil || serverCfg.APIAuth.Mode != config.LocalAPIAuthBearerFile || serverCfg.APIAuth.CredentialsFile == "" {
		return nil, errors.New("fleet.enabled in Solo mode requires server.api_auth.mode=\"bearer_file\" with a valid credentials_file")
	}
	if fleetCfg.Port == serverCfg.API.Port {
		return nil, errors.New("fleet.port must differ from server.api.port")
	}
	if serverCfg.Provider.Transport.Enabled && fleetCfg.Port == serverCfg.Provider.Transport.Address.Port {
		return nil, errors.New("fleet.port must differ from server.provider port")
	}
	if err := fleet.CheckDistinctCredentialsFile(fleetCfg.Auth.CredentialsFile, serverCfg.APIAuth.CredentialsFile); err != nil {
		return nil, err
	}
	// H6: Reject audit_log_file aliasing either Fleet or Local credentials files
	// BEFORE any runtime/store mutation occurs.
	if fleetCfg.AuditLogFile != "" {
		if err := fleet.CheckDistinctCredentialsFile(fleetCfg.AuditLogFile, fleetCfg.Auth.CredentialsFile); err != nil {
			return nil, fmt.Errorf("fleet.audit_log_file must not alias fleet.auth.credentials_file: %w", err)
		}
		if err := fleet.CheckDistinctCredentialsFile(fleetCfg.AuditLogFile, serverCfg.APIAuth.CredentialsFile); err != nil {
			return nil, fmt.Errorf("fleet.audit_log_file must not alias server.api_auth.credentials_file: %w", err)
		}
	}
	webEnabled := compCfg.Gateway.Enabled
	for id, c := range capsCfg {
		if c.Enabled != nil && *c.Enabled && (id == "vscode" || id == "jupyter" || c.Adapter == "web-http" || c.Adapter == "web-vscode" || c.Adapter == "web-jupyter") {
			webEnabled = true
			break
		}
	}
	if webEnabled && fleetCfg.Port == compCfg.Gateway.Port {
		return nil, errors.New("fleet.port must differ from composable.gateway.port")
	}
	if compCfg.Live.Enabled && fleetCfg.Port == compCfg.Live.Port {
		return nil, errors.New("fleet.port must differ from composable.live.port")
	}
	adminAuth, err := fleet.LoadAdminAuthenticator(fleetCfg.Auth.CredentialsFile)
	if err != nil {
		return nil, fmt.Errorf("validate fleet admin credentials: %w", err)
	}
	// M1: Enforce disjoint token digests across Local API and Fleet admin domains.
	localAuth, localErr := middleware.LoadLocalAuthenticator(serverCfg.APIAuth.CredentialsFile)
	if localErr != nil {
		return nil, fmt.Errorf("validate local api_auth credentials for fleet domain separation: %w", localErr)
	}
	if adminAuth.HasAnyTokenHash(localAuth.TokenHashes()) {
		return nil, errors.New("fleet.auth.credentials_file must not share any token_sha256 with server.api_auth.credentials_file")
	}
	return adminAuth, nil
}

// prepareFleetStartup validates credentials once and pre-binds the Fleet
// loopback listener BEFORE runtime drivers or persisted stores mutate state.
func prepareFleetStartup(
	ctx context.Context,
	appCfg *config.ApplicationConfig,
	serverCfg *config.ServerConfig,
	compCfg *config.ComposableConfig,
	capsCfg map[string]config.CapabilityConfig,
	fleetCfg *config.FleetConfig,
) (*fleetPreparedStartup, error) {
	adminAuth, err := loadAndValidateFleetAuth(appCfg, serverCfg, compCfg, capsCfg, fleetCfg)
	if err != nil || adminAuth == nil {
		return nil, err
	}
	addr := net.JoinHostPort(fleetCfg.Host, strconv.Itoa(fleetCfg.Port))
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("pre-bind fleet console listener on %s: %w", addr, err)
	}
	return &fleetPreparedStartup{auth: adminAuth, listener: ln}, nil
}

func newFleetServer(
	ctx context.Context,
	appCfg *config.ApplicationConfig,
	serverCfg *config.ServerConfig,
	runtimeCfg *config.RuntimeConfig,
	compCfg *config.ComposableConfig,
	capsCfg map[string]config.CapabilityConfig,
	fleetCfg *config.FleetConfig,
	composableRT *composableAssembly,
	prepared *fleetPreparedStartup,
) (server.Server, func() error, error) {
	if fleetCfg == nil || !fleetCfg.Enabled {
		if appCfg != nil && appCfg.Mode == config.ApplicationProductionMode && fleetCfg != nil && fleetCfg.IsNonDefault() {
			return nil, noOpFleetClose, errors.New("production mode rejects Local Solo Fleet Console configuration; deploy an independent Enterprise read-only Fleet source once qualified")
		}
		return nil, noOpFleetClose, nil
	}

	var adminAuth *fleet.AdminAuthenticator
	var listener net.Listener
	if prepared != nil && prepared.auth != nil {
		adminAuth = prepared.auth
		listener = prepared.listener
		prepared.listener = nil // ownership transferred here
	} else {
		var err error
		adminAuth, err = loadAndValidateFleetAuth(appCfg, serverCfg, compCfg, capsCfg, fleetCfg)
		if err != nil {
			return nil, noOpFleetClose, err
		}
	}

	// Single unified failure cleanup for resource ownership transfer (R6).
	committed := false
	var cleanupFns []func()
	defer func() {
		if committed {
			return
		}
		for i := len(cleanupFns) - 1; i >= 0; i-- {
			cleanupFns[i]()
		}
		if listener != nil {
			_ = listener.Close()
		}
	}()

	if composableRT == nil || composableRT.deps == nil || composableRT.deps.Manager == nil {
		return nil, noOpFleetClose, errors.New("fleet console requires an initialized Solo composable manager")
	}

	// H1: Re-check live Local authenticator disjointness AND install a pre-commit
	// reload validator so SIGHUP Local Auth reloads can never introduce a token
	// digest that collides with an active Fleet admin token!
	if composableRT.auth != nil {
		if adminAuth.HasAnyTokenHash(composableRT.auth.TokenHashes()) {
			return nil, noOpFleetClose, errors.New("fleet.auth.credentials_file must not share any token_sha256 with server.api_auth.credentials_file")
		}
		composableRT.auth.SetReloadValidator(func(candidateHashes [][32]byte) error {
			if adminAuth.HasAnyTokenHash(candidateHashes) {
				return errors.New("local api_auth reload rejected: token_sha256 collides with active fleet admin credentials")
			}
			return nil
		})
		adminAuth.SetReloadValidator(func(candidateHashes [][32]byte) error {
			localHashes := composableRT.auth.TokenHashes()
			localSet := make(map[[32]byte]struct{}, len(localHashes))
			for _, h := range localHashes {
				localSet[h] = struct{}{}
			}
			for _, h := range candidateHashes {
				if _, dup := localSet[h]; dup {
					return errors.New("fleet admin auth reload rejected: token_sha256 collides with active local api_auth credentials")
				}
			}
			return nil
		})
		cleanupFns = append(cleanupFns, func() {
			composableRT.auth.SetReloadValidator(nil)
			adminAuth.SetReloadValidator(nil)
		})
	}

	redactor, err := fleet.NewRedactor(nil)
	if err != nil {
		return nil, noOpFleetClose, err
	}

	var runtimeDriver, ociRuntime string
	if runtimeCfg != nil {
		runtimeDriver = string(runtimeCfg.Driver)
		ociRuntime = runtimeCfg.Docker.OCIRuntime
	}
	var warmObserver solosource.WarmPoolObserver
	if composableRT.allocator != nil {
		warmObserver = composableRT.allocator
	}
	source, err := solosource.New(solosource.Options{
		Name:          solosource.DefaultSourceName,
		Manager:       composableRT.deps.Manager,
		WarmPool:      warmObserver,
		RuntimeDriver: runtimeDriver,
		OCIRuntime:    ociRuntime,
	})
	if err != nil {
		return nil, noOpFleetClose, err
	}

	sanitizedErrLog := func(category string) {
		logger.Errorf("fleet console internal fault category=%s", category)
	}

	proj, err := fleet.NewProjection(fleet.ProjectionConfig{
		SyncInterval:   time.Duration(fleetCfg.SyncIntervalSeconds) * time.Second,
		MinSyncGap:     time.Duration(fleetCfg.MinSyncIntervalMs) * time.Millisecond,
		StaleAfter:     time.Duration(fleetCfg.StaleAfterSeconds) * time.Second,
		MaxWorkspaces:  fleetCfg.MaxWorkspaces,
		MaxQuarantined: fleetCfg.MaxQuarantined,
		MaxEventQueue:  fleetCfg.MaxEventQueue,
		OnError:        sanitizedErrLog,
	}, []fleet.InventorySource{source}, redactor, fleet.NewMetrics())
	if err != nil {
		return nil, noOpFleetClose, err
	}

	mgr := composableRT.deps.Manager
	mgr.SetStateChangeObserver(func() {
		proj.NotifyChange(solosource.DefaultSourceName)
	})
	cleanupFns = append(cleanupFns, func() { mgr.SetStateChangeObserver(nil) })

	proj.Start(ctx)
	cleanupFns = append(cleanupFns, proj.Close)

	// Phase 2 optional capabilities: instantiate solocontrol and audit ledger
	// ONLY when explicitly enabled in [fleet.capabilities.*] (ADR 0060).
	var (
		opsPort   fleet.OpsController
		framePort fleet.FramePreviewer
		livePort  fleet.LiveController
		recPort   fleet.RecordingController
		auditLog  *fleet.AuditLedger
	)
	if fleetCfg.AnyOptionalCapabilityEnabled() || fleetCfg.AuditLogFile != "" {
		auditLog, err = fleet.NewAuditLedger(fleet.AuditLedgerConfig{
			MaxEntries: fleetCfg.AuditMaxEntries,
			FilePath:   fleetCfg.AuditLogFile,
			OnError:    sanitizedErrLog,
		})
		if err != nil {
			return nil, noOpFleetClose, fmt.Errorf("initialize fleet audit ledger: %w", err)
		}
		cleanupFns = append(cleanupFns, func() { _ = auditLog.Close() })
	}
	if fleetCfg.AnyOptionalCapabilityEnabled() {
		ctrl, ctrlErr := solocontrol.New(solocontrol.Options{
			Manager:          mgr,
			Redactor:         redactor,
			Gateway:          composableRT.gatewaySrv,
			Live:             composableRT.liveSrv,
			Recordings:       composableRT.recordingSvc,
			OnStateMutated:   func() { proj.NotifyChange(solosource.DefaultSourceName) },
			DefaultTicketTTL: fleetCfg.Capabilities.Live.MaxTicketTTLSeconds,
			DefaultLeaseTTL:  fleetCfg.Capabilities.Live.ControlLeaseTTLSeconds,
		})
		if ctrlErr != nil {
			return nil, noOpFleetClose, fmt.Errorf("initialize fleet solo control adapter: %w", ctrlErr)
		}
		if fleetCfg.Capabilities.Ops.Enabled {
			opsPort = ctrl
		}
		// H7: Honestly check real Manager.SupportsFrameCapture() rather than config alone!
		if fleetCfg.Capabilities.FramePreview.Enabled && mgr.SupportsFrameCapture() {
			framePort = ctrl
		}
		if fleetCfg.Capabilities.Live.Enabled && ctrl.SupportsLive() {
			livePort = ctrl
		}
		if fleetCfg.Capabilities.Playback.Enabled && ctrl.SupportsRecordings() {
			recPort = ctrl
		}
	}

	srv, err := fleetserver.New(fleetserver.Options{
		Host:           fleetCfg.Host,
		Port:           fleetCfg.Port,
		Listener:       listener,
		AllowedOrigins: fleetCfg.EffectiveAllowedOrigins(),
		TLSMode:        false,
		Authenticator:  adminAuth,
		Projection:     proj,
		Capabilities: fleetserver.CapabilityOptions{
			OpsEnabled:                fleetCfg.Capabilities.Ops.Enabled,
			FramePreviewEnabled:       fleetCfg.Capabilities.FramePreview.Enabled,
			FrameRequireBreakGlass:    fleetCfg.Capabilities.FramePreview.RequireBreakGlassTicket,
			LiveEnabled:               fleetCfg.Capabilities.Live.Enabled,
			LiveAllowTakeover:         fleetCfg.Capabilities.Live.AllowTakeover,
			LiveRequireBreakGlass:     fleetCfg.Capabilities.Live.RequireBreakGlassTicket,
			PlaybackEnabled:           fleetCfg.Capabilities.Playback.Enabled,
			PlaybackAllowControl:      fleetCfg.Capabilities.Playback.AllowControl,
			PlaybackRequireBreakGlass: fleetCfg.Capabilities.Playback.RequireBreakGlassTicket,
		},
		Ops:                   opsPort,
		Frames:                framePort,
		Live:                  livePort,
		Recordings:            recPort,
		Audit:                 auditLog,
		OnError:               sanitizedErrLog,
		SessionTTL:            time.Duration(fleetCfg.SessionTTLSeconds) * time.Second,
		IdleTTL:               time.Duration(fleetCfg.IdleTTLSeconds) * time.Second,
		MaxSessions:           fleetCfg.MaxSessions,
		MaxConcurrentRequests: fleetCfg.MaxConcurrentRequests,
	})
	if err != nil {
		return nil, noOpFleetClose, err
	}

	committed = true
	composableRT.reloadFleetAuth = adminAuth.Reload
	closeFn := func() error {
		composableRT.reloadFleetAuth = nil
		if composableRT.auth != nil {
			composableRT.auth.SetReloadValidator(nil)
		}
		adminAuth.SetReloadValidator(nil)
		mgr.SetStateChangeObserver(nil)
		proj.Close()
		if auditLog != nil {
			_ = auditLog.Close()
		}
		return nil
	}
	return srv, closeFn, nil
}
