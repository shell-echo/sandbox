package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/handoff"
	"github.com/shell-echo/sandbox/internal/internaltls"
	"github.com/shell-echo/sandbox/internal/rolematerials"
	"github.com/shell-echo/sandbox/internal/secretfile"
	"github.com/shell-echo/sandbox/internal/secretref"
	"github.com/shell-echo/sandbox/internal/securityprofile"
	"github.com/shell-echo/sandbox/internal/tlsmaterial"
	"github.com/shell-echo/sandbox/provider"
	providerpostgres "github.com/shell-echo/sandbox/provider/adapter/postgres"
	"github.com/shell-echo/sandbox/provider/admission"
	admissionfile "github.com/shell-echo/sandbox/provider/admission/file"
	artifactapplication "github.com/shell-echo/sandbox/provider/artifact/application"
	artifactstaging "github.com/shell-echo/sandbox/provider/artifact/staging"
	providerexec "github.com/shell-echo/sandbox/provider/exec"
	execapplication "github.com/shell-echo/sandbox/provider/exec/application"
	execcoordinator "github.com/shell-echo/sandbox/provider/exec/coordinator"
	lifecycleapplication "github.com/shell-echo/sandbox/provider/lifecycle/application"
	lifecycledocker "github.com/shell-echo/sandbox/provider/lifecycle/driver/docker"
	restricteddocker "github.com/shell-echo/sandbox/provider/network/restricted/docker"
	provideroperation "github.com/shell-echo/sandbox/provider/operation"
	sessionapplication "github.com/shell-echo/sandbox/provider/session/application"
	sessionreference "github.com/shell-echo/sandbox/provider/session/reference"
	terminalgateway "github.com/shell-echo/sandbox/provider/terminal/gateway"
	"github.com/shell-echo/sandbox/provider/usage"
	usageapplication "github.com/shell-echo/sandbox/provider/usage/application"
	"github.com/shell-echo/sandbox/providerapi"
	providerprocess "github.com/shell-echo/sandbox/providerapi/process"
	"github.com/shell-echo/sandbox/server"
	"github.com/spf13/cobra"
)

const maxProviderPostgresDSNBytes int64 = 8 << 10

var providerCmd = &cobra.Command{Use: "provider", Short: "Operate the independent Provider process"}
var providerServeCmd = &cobra.Command{Use: "serve", Short: "Start the independent Provider control plane", SilenceUsage: true, RunE: runProviderServe}
var providerMigrateCmd = &cobra.Command{Use: "migrate", Short: "Run the one-shot Provider database migration process", SilenceUsage: true, RunE: runProviderMigrate}

func runProviderServe(cmd *cobra.Command, _ []string) (result error) {
	providerConfig := config.ProviderProcess
	if err := validateProviderServeStartup(
		config.Application, providerConfig, config.ProductProcess,
		config.ProductMigration, config.ProviderMigration, config.Fleet, config.Server,
	); err != nil {
		return err
	}
	if providerConfig.SchemaVersion == config.ProviderProductionSchemaV3 && providerConfig.Profile == config.ProviderProcessCodingShellProfile {
		return runProviderCodingV3(cmd.Context(), providerConfig)
	}
	var securityProfile securityprofile.Profile
	var securityProfileV2 *securityprofile.ProfileV2
	if providerConfig.SchemaVersion == config.ProviderProductionSchemaV3 &&
		(providerConfig.Profile == config.ProviderProcessBrowserProfile || providerConfig.Profile == config.ProviderProcessDesktopProfile) {
		if isPhase6ProfileV2File(providerConfig.Transport.SecurityProfilePath) {
			p2, err := preflightProviderV3ServeV2(providerConfig)
			if err != nil {
				return err
			}
			securityProfileV2 = &p2
		} else {
			var err error
			securityProfile, err = preflightProviderV3Serve(providerConfig)
			if err != nil {
				return err
			}
		}
	}
	startupContext, cancelStartup := context.WithTimeout(cmd.Context(), time.Duration(providerConfig.Postgres.StartupTimeoutSeconds)*time.Second)
	defer cancelStartup()
	var materialRegistry *secretref.Registry
	var err error
	if securityProfileV2 != nil {
		materialRegistry, err = newProviderRuntimeMaterialRegistryV2(providerConfig, *securityProfileV2)
	} else {
		materialRegistry, err = newProviderRuntimeMaterialRegistry(providerConfig, securityProfile)
	}
	if err != nil {
		return err
	}
	defer materialRegistry.Close()
	var runtimePool *pgxpool.Pool
	var poolClose func()
	var databaseAuthority providerV3DatabaseAuthority
	if providerConfig.SchemaVersion == config.ProviderProductionSchemaV3 &&
		(providerConfig.Profile == config.ProviderProcessBrowserProfile || providerConfig.Profile == config.ProviderProcessDesktopProfile) {
		if securityProfileV2 != nil {
			runtimePool, poolClose, databaseAuthority, err = openProviderV3PostgresV2(startupContext, cmd.Context(), providerConfig, *securityProfileV2, materialRegistry)
		} else {
			runtimePool, poolClose, databaseAuthority, err = openProviderV3Postgres(startupContext, cmd.Context(), providerConfig, securityProfile, materialRegistry)
		}
	} else {
		runtimePool, err = openProviderPostgresRegistry(startupContext, materialRegistry, providerConfig.Postgres.RuntimeDSNBindingID, secretref.PurposePostgresRuntimeDSN, providerConfig.Postgres.MaxConnections, providerConfig.Postgres.MinConnections)
		if err == nil {
			poolClose = runtimePool.Close
		}
	}
	if err != nil {
		return fmt.Errorf("open Provider runtime database: %w", err)
	}
	defer poolClose()
	if err := runtimePool.Ping(startupContext); err != nil {
		return errors.New("Provider runtime database is unavailable at startup")
	}
	if err := providerpostgres.VerifyRuntimeRole(startupContext, runtimePool, providerConfig.Postgres.RuntimeRole); err != nil {
		return fmt.Errorf("verify Provider database authority: %w", err)
	}
	if err := providerpostgres.VerifySchemaCompatibility(startupContext, runtimePool); err != nil {
		return fmt.Errorf("verify Provider database schema: %w", err)
	}
	state, err := providerpostgres.New(runtimePool, time.Duration(providerConfig.Postgres.OperationTimeoutSeconds)*time.Second)
	if err != nil {
		return errors.New("construct Provider transactional state")
	}
	if databaseAuthority.owner != "" {
		if err := verifyProviderV3IdentityState(startupContext, state, databaseAuthority); err != nil {
			return err
		}
	}
	composition, err := newProductionProvider(cmd.Context(), providerConfig, state, runtimePool, materialRegistry)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, composition.close()) }()
	servers := map[string]server.Server{
		"provider":                composition.provider,
		"provider-probe":          composition.probe,
		"provider-reconciliation": composition.reconciler,
	}
	if composition.private != nil {
		servers["provider-private"] = composition.private
	}
	if composition.brokerMux != nil {
		servers["provider-desktop-broker-mux"] = composition.brokerMux
	}
	return server.RunE(servers)
}

func providerServeSchemaAllowed(cfg *config.ProviderProcessConfig) bool {
	if cfg == nil {
		return false
	}
	if cfg.SchemaVersion == config.ProviderProductionSchemaV2 {
		return true
	}
	return cfg.SchemaVersion == config.ProviderProductionSchemaV3 &&
		(((cfg.Profile == config.ProviderProcessCodingShellProfile || cfg.Profile == config.ProviderProcessBrowserProfile) &&
			cfg.DeploymentLevel == config.ProviderProductionLevel) ||
			(cfg.Profile == config.ProviderProcessDesktopProfile && cfg.DeploymentLevel == config.ProviderLocalCandidateLevel))
}

// The coding v3 route selects its own typed v2 dependency composition.
// Any configuration missing the complete Security Profile v2, private scanner,
// and Docker-control composition remains fail-closed ahead of material,
// PostgreSQL, and Docker side effects.
func rejectUncomposedCodingV3(cfg *config.ProviderProcessConfig) error {
	if cfg != nil && cfg.SchemaVersion == config.ProviderProductionSchemaV3 &&
		cfg.Profile == config.ProviderProcessCodingShellProfile {
		if !cfg.Enabled ||
			cfg.Transport.SecurityProfilePath == "" ||
			cfg.Transport.SecurityProfileDigest == "" ||
			cfg.Transport.PeerCRLRoleFile == "" ||
			!isPhase6ProfileV2File(cfg.Transport.SecurityProfilePath) ||
			cfg.Coding.PrivateServices == nil ||
			cfg.Coding.PrivateServices.ControlAddress == "" ||
			cfg.Coding.PrivateServices.ScannerAddress == "" ||
			cfg.Coding.PrivateServices.ReceiptBindingJSON == "" {
			return errors.New("coding Provider v3 requires the complete Security Profile v2, private scanner, and Docker-control composition")
		}
	}
	return nil
}

type productionProviderComposition struct {
	provider   server.Server
	private    server.Server
	brokerMux  server.Server
	probe      server.Server
	reconciler server.Server
	close      func() error
}

func newProductionProvider(ctx context.Context, cfg *config.ProviderProcessConfig, state *providerpostgres.Store, pool *pgxpool.Pool, registry *secretref.Registry) (*productionProviderComposition, error) {
	if cfg == nil {
		return nil, errors.New("Provider profile is unavailable")
	}
	switch cfg.Profile {
	case config.ProviderProcessDesktopProfile:
		return newProductionDesktopProvider(ctx, cfg, state, pool, registry)
	case config.ProviderProcessCodingShellProfile:
		return newProductionCodingProvider(ctx, cfg, state, pool, registry)
	case config.ProviderProcessBrowserProfile:
		return newProductionBrowserProvider(ctx, cfg, state, pool, registry)
	default:
		return nil, errors.New("Provider profile is unsupported")
	}
}

type noopProviderReconciler struct{}

func (noopProviderReconciler) Startup(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func (noopProviderReconciler) Shutdown(context.Context) error { return nil }

// newProductionDaemonFreeProfileV2Provider composes the daemon-free ProfileV2
// Provider transport and readiness probe for Browser/Desktop Provider v3
// deployments where ProfileV2 intentionally omits Docker daemon socket access.
func newProductionDaemonFreeProfileV2Provider(ctx context.Context, cfg *config.ProviderProcessConfig, state *providerpostgres.Store, pool *pgxpool.Pool, registry *secretref.Registry) (*productionProviderComposition, error) {
	startup, cancel := context.WithTimeout(ctx, time.Duration(cfg.Postgres.StartupTimeoutSeconds)*time.Second)
	defer cancel()
	protected, err := newProductionProviderAdmission(startup, cfg, state, registry)
	if err != nil {
		return nil, err
	}
	readiness := providerCapabilityReadiness{
		ProtectedAdmission:   true,
		MutationGuard:        true,
		LifecyclePersistence: true,
		ContentChecks:        true,
	}
	source, err := newProviderCapabilitySource(providerProcessCapability(cfg, false), readiness)
	if err != nil {
		return nil, err
	}
	providerServer, contractTLSProbe, err := newProductionProviderTransport(ctx, cfg, protected, source, registry)
	if err != nil {
		return nil, err
	}
	checker := providerReadinessChecker{
		state:     state,
		pool:      pool,
		registry:  registry,
		config:    cfg,
		tlsProbes: []func(context.Context) error{contractTLSProbe},
	}
	probe, err := providerprocess.NewServer(cfg.Probe, checker)
	if err != nil {
		return nil, err
	}
	return &productionProviderComposition{
		provider:   providerServer,
		probe:      probe,
		reconciler: noopProviderReconciler{},
		close:      func() error { return nil },
	}, nil
}

type providerCloseStack struct{ closers []func() error }

func closeComposedProviderServer(component server.Server) func() error {
	return func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return component.Shutdown(ctx)
	}
}

func (s *providerCloseStack) add(closer func() error) {
	if closer != nil {
		s.closers = append(s.closers, closer)
	}
}
func (s *providerCloseStack) close() error {
	var result error
	for index := len(s.closers) - 1; index >= 0; index-- {
		result = errors.Join(result, s.closers[index]())
	}
	return result
}

func newProductionCodingProvider(ctx context.Context, cfg *config.ProviderProcessConfig, state *providerpostgres.Store, pool *pgxpool.Pool, registry *secretref.Registry) (*productionProviderComposition, error) { //nolint:cyclop
	if cfg == nil {
		return nil, errors.New("coding Provider configuration is unavailable")
	}
	if err := rejectUncomposedCodingV3(cfg); err != nil {
		return nil, err
	}
	stack := &providerCloseStack{}
	fail := func(err error) (*productionProviderComposition, error) { return nil, errors.Join(err, stack.close()) }
	lifecycleRepo, err := providerpostgres.NewLifecycleRepository(state)
	if err != nil {
		return fail(err)
	}
	dockerConfig := cfg.Coding.Lifecycle
	effectiveArch := config.EffectiveCodingArchitecture(dockerConfig.Architecture)
	var codingRestrictedNet lifecycledocker.RestrictedNetwork
	var allowedCodingPolicies []string
	if cfg.Coding.RestrictedNetwork != nil {
		netCfg := cfg.Coding.RestrictedNetwork
		netProv, netErr := restricteddocker.NewCoding(ctx, restricteddocker.Options{
			Host:                    netCfg.Host,
			GatewayImage:            netCfg.GatewayImage,
			UplinkNetwork:           netCfg.UplinkNetwork,
			Supernet:                netCfg.Supernet,
			Namespace:               netCfg.Namespace,
			ControllerID:            netCfg.ControllerID,
			Policies:                netCfg.ToRestrictedPolicies(),
			MemoryBytes:             netCfg.MemoryBytes,
			NanoCPUs:                netCfg.NanoCPUs,
			PidsLimit:               netCfg.PidsLimit,
			OperationTimeoutSeconds: netCfg.OperationTimeoutSeconds,
			StopTimeoutSeconds:      netCfg.StopTimeoutSeconds,
		})
		if netErr != nil {
			return fail(fmt.Errorf("construct production Coding restricted network: %w", netErr))
		}
		stack.add(netProv.Close)
		codingRestrictedNet = &codingRestrictedNetworkAdapter{core: netProv}
		allowedCodingPolicies = netCfg.PolicyReferences()
	}
	runtime, err := lifecycledocker.New(ctx, lifecycledocker.Options{
		Host: dockerConfig.Host, Image: dockerConfig.Image,
		Architecture: effectiveArch,
		PullPolicy:   lifecycledocker.PullPolicy(dockerConfig.PullPolicy),
		MemoryBytes:  dockerConfig.MemoryBytes, NanoCPUs: dockerConfig.NanoCPUs, PidsLimit: dockerConfig.PidsLimit, TmpfsBytes: dockerConfig.TmpfsBytes,
		OperationTimeoutSeconds: dockerConfig.OperationTimeoutSeconds, PullTimeoutSeconds: dockerConfig.PullTimeoutSeconds, StopTimeoutSeconds: dockerConfig.StopTimeoutSeconds,
		User: dockerConfig.User, Command: append([]string(nil), dockerConfig.Command...), DataRoot: dockerConfig.DataRoot,
		Namespace: dockerConfig.Namespace, ControllerID: dockerConfig.ControllerID,
		RestrictedNetwork: codingRestrictedNet, AllowedNetworkPolicies: allowedCodingPolicies,
	})
	if err != nil {
		return fail(fmt.Errorf("construct production Provider lifecycle runtime: %w", err))
	}
	stack.add(runtime.Close)
	lifecycleApp, err := lifecycleapplication.New(lifecycleRepo, runtime, systemAdmissionClock{})
	if err != nil {
		return fail(err)
	}
	stack.add(lifecycleApp.Close)
	if err := lifecycleApp.Recover(ctx); err != nil {
		return fail(fmt.Errorf("recover production Provider lifecycle: %w", err))
	}
	usageRepo, err := providerpostgres.NewUsageRepository(state, systemAdmissionClock{})
	if err != nil {
		return fail(err)
	}
	usageCollector, err := usageapplication.NewResultCollector(usageRepo, systemAdmissionClock{})
	if err != nil {
		return fail(err)
	}
	execRepo, err := providerpostgres.NewExecRepository(state)
	if err != nil {
		return fail(err)
	}
	execCoordinator, err := execcoordinator.NewWithRuntimeAndResultObserver(execRepo, runtime, runtime, runtime, runtime, usageCollector, systemAdmissionClock{})
	if err != nil {
		return fail(err)
	}
	execApp, err := execapplication.NewVerticalWithSupport(execCoordinator, lifecycleApp, runtime, systemAdmissionClock{})
	if err != nil {
		return fail(err)
	}
	if err := execApp.Recover(ctx); err != nil {
		return fail(fmt.Errorf("recover production Provider exec: %w", err))
	}
	terminalApp, err := newProductionProviderTerminal(ctx, cfg.Coding.Terminal, state, lifecycleApp, runtime)
	if err != nil {
		return fail(err)
	}
	stack.add(terminalApp.Close)
	artifactApp, err := newProductionProviderArtifact(ctx, cfg.Coding.Artifact, state, lifecycleApp, runtime)
	if err != nil {
		return fail(err)
	}
	stack.add(artifactApp.Close)
	usageReader, err := usageapplication.NewReader(usageRepo, execApp, usageCollector)
	if err != nil {
		return fail(err)
	}
	protected, err := newProductionProviderAdmission(ctx, cfg, state, registry)
	if err != nil {
		return fail(err)
	}
	protected.Application = lifecycleApp
	protected.ExecApplication = execApp
	protected.SessionApplication = terminalApp
	protected.SessionConnector = terminalApp
	protected.ArtifactApplication = artifactApp
	protected.UsageEvidenceReader = usageReader
	operationReader, err := newProviderOperationReader(lifecycleApp, execApp, terminalApp, artifactApp, nil)
	if err != nil {
		return fail(err)
	}
	protected.OperationReader = operationReader
	protected.CodingCreateSpecPin = &providerapi.CodingCreateSpecPin{
		ImageReference:         dockerConfig.Image,
		Architecture:           effectiveArch,
		NanoCPUs:               dockerConfig.NanoCPUs,
		MemoryBytes:            dockerConfig.MemoryBytes,
		PIDsLimit:              dockerConfig.PidsLimit,
		AllowedNetworkPolicies: allowedCodingPolicies,
	}
	readiness := providerCapabilityReadiness{
		ProtectedAdmission: true, MutationGuard: true, LifecyclePersistence: true, RuntimeLifecycle: true,
		LifecycleControl: true, LeaseExpiry: true, LifecycleEventReads: true, StableMounts: true,
		ExecAcceptance: true, ExecExecutor: true, ExecCancellation: true, ExecResultRetention: true, ExecReconciliation: true,
		UsageCollection: true, TerminalAuthority: true, TerminalAllocator: true, OpaqueHandoff: true, TerminalControl: true, TerminalWebSocket: true,
		ArtifactAcceptance: true, OutputStaging: true, ContentChecks: true, RetainedEvidence: true, OperationAggregation: true,
	}
	source, err := newProviderCapabilitySource(providerProcessCapability(cfg, true), readiness)
	if err != nil {
		return fail(err)
	}
	providerServer, contractTLSProbe, err := newProductionProviderTransport(ctx, cfg, protected, source, registry)
	if err != nil {
		return fail(err)
	}
	privateServer, privateTLSProbe, err := newProductionProviderPrivateTerminalServer(ctx, cfg, terminalApp, registry)
	if err != nil {
		return fail(err)
	}
	reconciler, err := providerprocess.NewReconciler(time.Duration(cfg.Reconciliation.IntervalSeconds)*time.Second, time.Duration(cfg.Reconciliation.TimeoutSeconds)*time.Second,
		func(runCtx context.Context) error { return lifecycleApp.Recover(runCtx) },
		func(runCtx context.Context) error { return execApp.Recover(runCtx) },
		func(runCtx context.Context) error { _, err := terminalApp.vertical.Recover(runCtx); return err },
		func(runCtx context.Context) error { _, err := artifactApp.Recover(runCtx); return err },
	)
	if err != nil {
		return fail(err)
	}
	checker := providerReadinessChecker{state: state, pool: pool, reconciler: reconciler, registry: registry, config: cfg,
		tlsProbes: []func(context.Context) error{contractTLSProbe, privateTLSProbe}}
	probe, err := providerprocess.NewServer(cfg.Probe, checker)
	if err != nil {
		return fail(err)
	}
	return &productionProviderComposition{provider: providerServer, private: privateServer, probe: probe, reconciler: reconciler, close: stack.close}, nil
}

type codingRestrictedNetworkAdapter struct {
	core *restricteddocker.Provisioner
}

func (a *codingRestrictedNetworkAdapter) Ready(ctx context.Context, policyReference string) error {
	return a.core.Ready(ctx, policyReference)
}

func (a *codingRestrictedNetworkAdapter) Acquire(ctx context.Context, req lifecycledocker.CodingNetworkRequest) (lifecycledocker.CodingNetworkAttachment, error) {
	att, err := a.core.Acquire(ctx, restricteddocker.Request{
		SandboxID:       req.SandboxID,
		SessionID:       req.AllocationID,
		Namespace:       req.Namespace,
		ControllerID:    req.ControllerID,
		PolicyReference: req.PolicyReference,
		Generation:      req.Generation,
		Fence:           req.Fence,
	})
	if err != nil {
		return lifecycledocker.CodingNetworkAttachment{}, err
	}
	return lifecycledocker.CodingNetworkAttachment{
		AllocationID:           req.AllocationID,
		DockerName:             att.DockerName,
		GatewayContainer:       att.GatewayContainer,
		GatewayAddress:         att.GatewayAddress,
		LeaseID:                att.LeaseID,
		PolicyReference:        att.PolicyReference,
		PolicyDigest:           att.PolicyDigest,
		WorkloadIdentityDigest: att.WorkloadIdentityDigest,
		Generation:             req.Generation,
		Fence:                  req.Fence,
		EgressGateway:          att.EgressGateway,
		Public:                 att.Public,
	}, nil
}

func (a *codingRestrictedNetworkAdapter) Inspect(ctx context.Context, att lifecycledocker.CodingNetworkAttachment) error {
	return a.core.Inspect(ctx, restricteddocker.Attachment{
		DockerName:             att.DockerName,
		GatewayContainer:       att.GatewayContainer,
		GatewayAddress:         att.GatewayAddress,
		LeaseID:                att.LeaseID,
		PolicyReference:        att.PolicyReference,
		PolicyDigest:           att.PolicyDigest,
		WorkloadIdentityDigest: att.WorkloadIdentityDigest,
		EgressGateway:          att.EgressGateway,
		Public:                 att.Public,
	})
}

func (a *codingRestrictedNetworkAdapter) Release(ctx context.Context, att lifecycledocker.CodingNetworkAttachment) error {
	return a.core.Release(ctx, restricteddocker.Attachment{
		DockerName:             att.DockerName,
		GatewayContainer:       att.GatewayContainer,
		GatewayAddress:         att.GatewayAddress,
		LeaseID:                att.LeaseID,
		PolicyReference:        att.PolicyReference,
		PolicyDigest:           att.PolicyDigest,
		WorkloadIdentityDigest: att.WorkloadIdentityDigest,
		EgressGateway:          att.EgressGateway,
		Public:                 att.Public,
	})
}

func newProductionProviderPrivateTerminalServer(ctx context.Context, cfg *config.ProviderProcessConfig, application *providerTerminalApplication, registry *secretref.Registry) (server.Server, func(context.Context) error, error) {
	if cfg == nil || !cfg.Transport.Private.Enabled {
		return nil, nil, nil
	}
	if application == nil || application.resolver == nil {
		return nil, nil, errors.New("Provider private terminal listener requires a composed terminal resolver")
	}
	allowed := false
	for _, route := range cfg.Transport.Private.RoutePolicy {
		if route == config.ProviderPrivateRouteTerminal {
			allowed = true
		}
	}
	if !allowed {
		return nil, nil, errors.New("Provider private transport route policy does not authorize terminal")
	}
	handler, err := terminalgateway.New(terminalgateway.Options{
		Resolver: application.resolver, PeerAuthorizer: providerPrivatePeerAuthorizer{},
		TenantAuthorizer: providerPrivateBindingAuthorizer{}, MaxMessageBytes: cfg.Transport.Private.MaxBodyBytes,
		OperationTimeout: time.Duration(cfg.Transport.Private.ReadTimeoutMillis) * time.Millisecond,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("construct Provider private terminal handler: %w", err)
	}
	private := cfg.Transport.Private
	var tlsConfig *tls.Config
	var tlsProbe func(context.Context) error
	var peerMonitor *internaltls.PeerCRLGuard
	var connectionMaxAge time.Duration
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		profile, profileErr := loadProviderSecurityProfile(cfg)
		if profileErr != nil {
			return nil, nil, profileErr
		}
		roleDocument, roleErr := securityprofile.VerifyPeerCRLRoleFile(cfg.Transport.PeerCRLRoleFile, profile,
			cfg.Transport.PeerCRLSourceMappingDigest, cfg.Transport.PeerCRLRoleDigest)
		if roleErr != nil {
			return nil, nil, errors.New("Provider peer CRL role binding mismatch")
		}
		edge, _, _, _, _, boundaryErr := profile.GatewayProviderBoundary("wss://" + private.Address.Addr() + "/private/terminal")
		if boundaryErr != nil {
			return nil, nil, errors.New("Provider private connection boundary does not match profile")
		}
		connectionMaxAge = time.Duration(edge.MaxConnectionSeconds) * time.Second
		var peerURI string
		tlsConfig, tlsProbe, peerURI, peerMonitor, err = internaltls.ProviderServer(profile, internaltls.ProviderServerAuthority{
			EdgeID: securityprofile.GatewayProviderPrivateEdgeID, ListenAddress: private.Address.Addr(),
			PeerCRLRole: roleDocument,
			AgentSocket: cfg.Transport.AgentSocket, AgentUID: cfg.Transport.AgentUID, AgentGID: cfg.Transport.AgentGID,
			OperationTimeout: time.Duration(cfg.Transport.OperationTimeoutMillis) * time.Millisecond})
		if err == nil && !slices.Equal(private.AllowedClientURIIdentities, []string{peerURI}) {
			err = errors.New("Provider private peer allowlist does not match profile")
		}
	} else if cfg.SchemaVersion == config.ProviderProductionSchemaV2 {
		tlsConfig, err = tlsmaterial.ResolveMutualServer(ctx, registry,
			private.ServerCertificateBindingID, private.ServerPrivateKeyBindingID, private.ClientCABundleBindingID,
			private.ExpectedServerName, private.AllowedClientURIIdentities, time.Now)
	} else {
		return nil, nil, errors.New("unsupported Provider private TLS schema")
	}
	if err != nil {
		if peerMonitor != nil {
			peerMonitor.Close()
		}
		return nil, nil, errors.New("load Provider private terminal TLS material")
	}
	var privateHandler http.Handler = handler
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		privateHandler = exactProviderPrivateTerminalRoute(handler, "/private/terminal")
	}
	var revocationMonitor providerapi.PeerRevocationMonitor
	if peerMonitor != nil {
		revocationMonitor = peerMonitor
	}
	result, err := providerapi.NewPrivateServer(ctx, providerapi.PrivateTransportOptions{
		Address: private.Address, TLSConfig: tlsConfig,
		PeerRevocationMonitor:      revocationMonitor,
		AllowedClientURIIdentities: append([]string(nil), private.AllowedClientURIIdentities...), Handler: privateHandler,
		ReadHeaderTimeout: time.Duration(private.ReadHeaderTimeoutMillis) * time.Millisecond, ReadTimeout: time.Duration(private.ReadTimeoutMillis) * time.Millisecond,
		WriteTimeout: time.Duration(private.WriteTimeoutMillis) * time.Millisecond, IdleTimeout: time.Duration(private.IdleTimeoutMillis) * time.Millisecond,
		MaxHeaderBytes: private.MaxHeaderBytes, MaxBodyBytes: private.MaxBodyBytes, ConnectionMaxAge: connectionMaxAge,
	})
	if err != nil && peerMonitor != nil {
		peerMonitor.Close()
	}
	return result, tlsProbe, err
}

func exactProviderPrivateTerminalRoute(next http.Handler, route string) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request == nil || request.URL == nil || request.URL.Path != route ||
			request.URL.EscapedPath() != route || request.URL.RawQuery != "" {
			http.NotFound(writer, request)
			return
		}
		next.ServeHTTP(writer, request)
	})
}

type providerPrivatePeerAuthorizer struct{}

func (providerPrivatePeerAuthorizer) AuthorizePeer(_ context.Context, state tls.ConnectionState) error {
	if !state.HandshakeComplete || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return errors.New("private peer identity is unavailable")
	}
	return nil
}

type providerPrivateBindingAuthorizer struct{}

func (providerPrivateBindingAuthorizer) AuthorizeHandoff(_ context.Context, request handoff.OpenRequest) error {
	if handoff.ValidateTenantBindingDigest(request.TenantBindingDigest) != nil {
		return errors.New("private tenant binding is unavailable")
	}
	return nil
}

func newProductionProviderTerminal(ctx context.Context, terminalConfig config.ProviderTerminalConfig, state *providerpostgres.Store, lifecycleApp *lifecycleapplication.Application, runtime *lifecycledocker.Driver) (*providerTerminalApplication, error) {
	sessions, err := providerpostgres.NewSessionRepository(state)
	if err != nil {
		return nil, err
	}
	references, err := providerpostgres.NewSessionReferenceStore(state)
	if err != nil {
		return nil, err
	}
	terminalRuntime, err := lifecycledocker.NewTerminalRuntime(runtime, lifecycledocker.TerminalOptions{BrokerPath: terminalConfig.BrokerPath, ShellPath: terminalConfig.ShellPath, MaxSessionsPerSandbox: terminalConfig.MaxSessionsPerSandbox, MaxSessionsPerController: terminalConfig.MaxSessionsPerController, Clock: systemAdmissionClock{}})
	if err != nil {
		return nil, err
	}
	registrar, err := sessionreference.NewRegistrar(references, systemAdmissionClock{}, nil)
	if err != nil {
		return nil, err
	}
	handoff := providerTerminalHandoffRegistrar{registrar: registrar, store: references}
	vertical, err := sessionapplication.NewVerticalWithHandoffLifecycle(sessions, terminalRuntime, lifecycleApp, sessionapplication.TerminalProfile{RuntimeProfileID: config.ProviderCodingShellRuntimeProfileID, CapabilityProfileID: config.ProviderCodingShellTerminalProfileID, WorkingDirectory: "/workspace"}, handoff, handoff, systemAdmissionClock{})
	if err != nil {
		return nil, err
	}
	resolver, err := sessionreference.NewResolver(references, sessions, terminalRuntime, systemAdmissionClock{})
	if err != nil {
		return nil, err
	}
	application := &providerTerminalApplication{vertical: vertical, resolver: resolver, authority: sessions, runtime: terminalRuntime, references: references, clock: systemAdmissionClock{}, shutdownCleanup: time.Duration(terminalConfig.ShutdownCleanupSeconds) * time.Second, closeSession: sessions.Close, closeReferences: func() error { return nil }}
	if _, err := vertical.Recover(ctx); err != nil {
		return nil, errors.Join(err, application.Close())
	}
	return application, nil
}

func newProductionProviderArtifact(ctx context.Context, artifactConfig config.ProviderArtifactConfig, state *providerpostgres.Store, lifecycleApp *lifecycleapplication.Application, runtime *lifecycledocker.Driver) (*artifactapplication.Vertical, error) {
	repository, err := providerpostgres.NewArtifactRepository(state)
	if err != nil {
		return nil, err
	}
	activeContent, err := validateProductionArtifactScanner(artifactConfig.ActiveContentCommand)
	if err != nil {
		return nil, err
	}
	malware, err := validateProductionArtifactScanner(artifactConfig.MalwareCommand)
	if err != nil {
		return nil, err
	}
	stager, err := artifactstaging.New(runtime, providerArtifactTenantChecker{sandboxes: lifecycleApp, clock: systemAdmissionClock{}}, activeContent, malware, artifactConfig.StagingRoot, systemAdmissionClock{})
	if err != nil {
		return nil, err
	}
	application, err := artifactapplication.NewVertical(repository, stager, lifecycleApp, stager, systemAdmissionClock{})
	if err != nil {
		return nil, err
	}
	if _, err := application.Recover(ctx); err != nil {
		return nil, errors.Join(err, application.Close())
	}
	return application, nil
}

func newProductionProviderAdmission(ctx context.Context, cfg *config.ProviderProcessConfig, state *providerpostgres.Store, registry *secretref.Registry) (*providerapi.ProtectedTransportOptions, error) {
	authority, err := admission.NewAdmissionAuthority(cfg.ProtectedAdmission.Issuer, cfg.Capability.ProviderRevisionID, cfg.ProtectedAdmission.ProviderInstanceAudience)
	if err != nil {
		return nil, err
	}
	materials := make([]admissionfile.TrustedKeyMaterial, 0, len(cfg.ProtectedAdmission.TrustedVerificationKeys))
	for index, key := range cfg.ProtectedAdmission.TrustedVerificationKeys {
		material, resolveErr := registry.Resolve(ctx, key.PublicKeyBindingID, secretref.PurposeAdmissionVerification, secretref.SystemTenant)
		if resolveErr != nil {
			material.Destroy()
			for materialIndex := range materials {
				clear(materials[materialIndex].PEM)
			}
			return nil, fmt.Errorf("load production Provider verification key %d", index)
		}
		materials = append(materials, admissionfile.TrustedKeyMaterial{ID: admission.KeyID(key.ID), Algorithm: admission.Algorithm(key.Algorithm), PEM: append([]byte(nil), material.Bytes...)})
		material.Destroy()
	}
	keys, err := admissionfile.LoadTrustedKeySourceMaterial(materials)
	for index := range materials {
		clear(materials[index].PEM)
	}
	if err != nil {
		return nil, fmt.Errorf("load production Provider verification keys: %w", err)
	}
	guard, err := providerpostgres.NewAdmissionGuard(state, systemAdmissionClock{})
	if err != nil {
		return nil, err
	}
	gate, err := admission.NewProtectedOperationGate(keys, authority, systemAdmissionClock{}, guard)
	if err != nil {
		return nil, err
	}
	return &providerapi.ProtectedTransportOptions{Gate: gate}, nil
}

func providerProcessCapability(cfg *config.ProviderProcessConfig, coding bool) config.ProviderCapabilityConfig {
	return config.ProviderCapabilityConfig{
		CodingShellEnabled:      coding,
		CodingArchitecture:      config.EffectiveCodingArchitecture(cfg.Coding.Lifecycle.Architecture),
		ProviderRevisionID:      cfg.Capability.ProviderRevisionID,
		Limits:                  cfg.Capability.Limits,
		SnapshotRestoreProfiles: append([]config.ProviderCompatibilityProfile(nil), cfg.Capability.SnapshotRestoreProfiles...),
	}
}

func newProductionProviderTransport(ctx context.Context, cfg *config.ProviderProcessConfig, protected *providerapi.ProtectedTransportOptions, source provider.CapabilityReader, registry *secretref.Registry) (*providerapi.Server, func(context.Context) error, error) {
	transport := cfg.Transport
	var tlsConfig *tls.Config
	var tlsProbe func(context.Context) error
	var peerMonitor *internaltls.PeerCRLGuard
	var connectionMaxAge time.Duration
	var err error
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		if isPhase6ProfileV2File(transport.SecurityProfilePath) {
			profile, profileErr := loadProviderSecurityProfileV2(cfg)
			if profileErr != nil {
				return nil, nil, profileErr
			}
			providerName, edgeID := providerContractSelection(cfg.Profile)
			roleDocument, roleErr := securityprofile.VerifySlice6PeerCRLRoleForDeploymentV2(transport.PeerCRLRoleFile, providerName,
				securityprofile.Slice6PeerCRLRoleFile, profile,
				transport.PeerCRLSourceMappingDigest, transport.PeerCRLRoleDigest)
			if roleErr != nil {
				return nil, nil, errors.New("Provider peer CRL role binding mismatch")
			}
			edge, _, _, _, _, boundaryErr := profile.ProductProviderInstanceBoundary(providerName)
			if boundaryErr != nil || edge.TargetAddress != transport.Address.Addr() {
				return nil, nil, errors.New("Provider Contract connection boundary does not match profile")
			}
			connectionMaxAge = time.Duration(edge.MaxConnectionSeconds) * time.Second
			var peerURI string
			tlsConfig, tlsProbe, peerURI, peerMonitor, err = internaltls.ProviderServerV2(profile, internaltls.ProviderServerAuthority{
				EdgeID: edgeID, ListenAddress: transport.Address.Addr(),
				PeerCRLRole: roleDocument,
				AgentSocket: transport.AgentSocket, AgentUID: transport.AgentUID, AgentGID: transport.AgentGID,
				OperationTimeout: time.Duration(transport.OperationTimeoutMillis) * time.Millisecond},
				transport.PeerCRLSourceMappingDigest, transport.PeerCRLRoleDigest)
			if err == nil && !slices.Equal(transport.AllowedClientURIIdentities, []string{peerURI}) {
				err = errors.New("Provider Contract peer allowlist does not match profile")
			}
		} else {
			profile, profileErr := loadProviderSecurityProfile(cfg)
			if profileErr != nil {
				return nil, nil, profileErr
			}
			roleDocument, roleErr := securityprofile.VerifyPeerCRLRoleFile(transport.PeerCRLRoleFile, profile,
				transport.PeerCRLSourceMappingDigest, transport.PeerCRLRoleDigest)
			if roleErr != nil {
				return nil, nil, errors.New("Provider peer CRL role binding mismatch")
			}
			providerName, edgeID := providerContractSelection(cfg.Profile)
			edge, _, _, _, _, boundaryErr := profile.ProductProviderInstanceBoundary(providerName)
			if boundaryErr != nil || edge.TargetAddress != transport.Address.Addr() {
				return nil, nil, errors.New("Provider Contract connection boundary does not match profile")
			}
			connectionMaxAge = time.Duration(edge.MaxConnectionSeconds) * time.Second
			var peerURI string
			tlsConfig, tlsProbe, peerURI, peerMonitor, err = internaltls.ProviderServer(profile, internaltls.ProviderServerAuthority{
				EdgeID: edgeID, ListenAddress: transport.Address.Addr(),
				PeerCRLRole: roleDocument,
				AgentSocket: transport.AgentSocket, AgentUID: transport.AgentUID, AgentGID: transport.AgentGID,
				OperationTimeout: time.Duration(transport.OperationTimeoutMillis) * time.Millisecond})
			if err == nil && !slices.Equal(transport.AllowedClientURIIdentities, []string{peerURI}) {
				err = errors.New("Provider Contract peer allowlist does not match profile")
			}
		}
	} else if cfg.SchemaVersion == config.ProviderProductionSchemaV2 {
		tlsConfig, err = tlsmaterial.ResolveMutualServer(ctx, registry,
			transport.ServerCertificateBindingID, transport.ServerPrivateKeyBindingID, transport.ClientCABundleBindingID,
			transport.ExpectedServerName, transport.AllowedClientURIIdentities, time.Now)
	} else {
		return nil, nil, errors.New("unsupported Provider Contract TLS schema")
	}
	if err != nil {
		if peerMonitor != nil {
			peerMonitor.Close()
		}
		return nil, nil, errors.New("load Provider Contract TLS material")
	}
	var revocationMonitor providerapi.PeerRevocationMonitor
	if peerMonitor != nil {
		revocationMonitor = peerMonitor
	}
	result, err := providerapi.NewServer(ctx, providerapi.TransportOptions{Address: transport.Address, TLSConfig: tlsConfig,
		PeerRevocationMonitor:      revocationMonitor,
		AllowedClientURIIdentities: append([]string(nil), transport.AllowedClientURIIdentities...), Protected: protected,
		ConnectionMaxAge: connectionMaxAge}, source)
	if err != nil && peerMonitor != nil {
		peerMonitor.Close()
	}
	return result, tlsProbe, err
}

func providerContractSelection(profile config.ProviderProcessProfile) (string, string) {
	switch profile {
	case config.ProviderProcessBrowserProfile:
		return "provider-browser-runtime", securityprofile.ProductProviderBrowserContractEdgeID
	case config.ProviderProcessDesktopProfile:
		return "provider-desktop-runtime", securityprofile.ProductProviderDesktopContractEdgeID
	case config.ProviderProcessCodingShellProfile:
		return "provider-runtime", securityprofile.ProductProviderContractEdgeID
	default:
		return "", ""
	}
}

func loadProviderSecurityProfile(cfg *config.ProviderProcessConfig) (securityprofile.Profile, error) {
	var profile securityprofile.Profile
	var err error
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		deployment, _ := providerContractSelection(cfg.Profile)
		profile, err = securityprofile.VerifySlice6ProfileForDeployment(cfg.Transport.SecurityProfilePath, deployment)
	} else {
		profile, err = securityprofile.VerifyFile(cfg.Transport.SecurityProfilePath)
	}
	if err != nil || profile.ProfileDigest != cfg.Transport.SecurityProfileDigest {
		return securityprofile.Profile{}, errors.New("Provider security profile mismatch")
	}
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		deployment, _ := providerContractSelection(cfg.Profile)
		if securityprofile.VerifySlice6PrivateConfigPath(profile, deployment,
			securityprofile.Slice6PeerCRLRoleFile, cfg.Transport.PeerCRLRoleFile) != nil ||
			securityprofile.VerifySlice6PrivateConfigPath(profile, deployment,
				securityprofile.Slice6PostgresPeerCRLRoleFile, cfg.Postgres.PeerCRLRoleFile) != nil {
			return securityprofile.Profile{}, errors.New("Provider private peer role paths mismatch")
		}
	}
	return profile, nil
}

type providerReadinessChecker struct {
	state            *providerpostgres.Store
	pool             *pgxpool.Pool
	reconciler       interface{ Ready(context.Context) error }
	registry         *secretref.Registry
	config           *config.ProviderProcessConfig
	tlsProbes        []func(context.Context) error
	dependencyProbes []func(context.Context) error
}

// A v3 protected listener can be constructed before its executor/mux server
// starts, but no admitted request may cross that still-unbound dependency.
type providerAdmissionReadiness struct {
	mu    sync.RWMutex
	check func(context.Context) error
}

func (r *providerAdmissionReadiness) Bind(check func(context.Context) error) error {
	if r == nil || check == nil {
		return errors.New("Provider admission readiness is unavailable")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.check != nil {
		return errors.New("Provider admission readiness was already bound")
	}
	r.check = check
	return nil
}

func (r *providerAdmissionReadiness) Ready(ctx context.Context) error {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("Provider admission readiness is unavailable")
	}
	r.mu.RLock()
	check := r.check
	r.mu.RUnlock()
	if check == nil {
		return errors.New("Provider admission readiness is unavailable")
	}
	return check(ctx)
}

func (c providerReadinessChecker) Ready(ctx context.Context) error {
	if c.state == nil || c.pool == nil || c.reconciler == nil {
		return providerpostgres.ErrUnavailable
	}
	if err := c.state.Ping(ctx); err != nil {
		return err
	}
	if err := providerpostgres.VerifySchemaCompatibility(ctx, c.pool); err != nil {
		return err
	}
	if c.config != nil && (c.config.SchemaVersion == config.ProviderProductionSchemaV2 || c.config.SchemaVersion == config.ProviderProductionSchemaV3) {
		if err := verifyProviderMaterialDependencies(ctx, c.registry, c.config); err != nil {
			return err
		}
	}
	if c.config != nil && c.config.SchemaVersion == config.ProviderProductionSchemaV3 {
		expectedProbes := 2
		if c.config.Profile == config.ProviderProcessDesktopProfile || c.config.Profile == config.ProviderProcessBrowserProfile {
			expectedProbes = 3
		}
		if len(c.tlsProbes) != expectedProbes {
			return errors.New("Provider live TLS readiness is incomplete")
		}
		for _, probe := range c.tlsProbes {
			if probe == nil || probe(ctx) != nil {
				return errors.New("Provider live TLS signer is unavailable")
			}
		}
	}
	for _, probe := range c.dependencyProbes {
		if probe == nil || probe(ctx) != nil {
			return errors.New("Provider runtime dependency is unavailable")
		}
	}
	return c.reconciler.Ready(ctx)
}

func probeProviderExecutorBackend(ctx context.Context, client *http.Client, endpoint string, timeout time.Duration) error {
	if ctx == nil || client == nil || timeout <= 0 {
		return errors.New("Provider executor backend is unavailable")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "wss" || parsed.Path != "/executor" || parsed.EscapedPath() != "/executor" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != endpoint {
		return errors.New("Provider executor backend is unavailable")
	}
	if _, err := netip.ParseAddrPort(parsed.Host); err != nil {
		return errors.New("Provider executor backend is unavailable")
	}
	parsed.Scheme, parsed.Path, parsed.RawPath = "https", "/readyz", ""
	probeContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(probeContext, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return errors.New("Provider executor backend is unavailable")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("Provider executor backend is unavailable")
	}
	defer response.Body.Close()
	if response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != parsed.String() ||
		response.StatusCode != http.StatusNoContent || response.TLS == nil || !response.TLS.HandshakeComplete ||
		len(response.TLS.VerifiedChains) == 0 {
		return errors.New("Provider executor backend is unavailable")
	}
	return nil
}

func verifyProviderMaterialDependencies(ctx context.Context, registry *secretref.Registry, cfg *config.ProviderProcessConfig) error {
	if registry == nil || cfg == nil {
		return errors.New("Provider material dependencies are unavailable")
	}
	bindings, err := cfg.Materials.DecodeBindings(secretref.RoleProvider)
	if err != nil {
		return errors.New("Provider material dependencies are unavailable")
	}
	for id, binding := range bindings {
		material, resolveErr := registry.Resolve(ctx, id, binding.Purpose, secretref.SystemTenant)
		material.Destroy()
		if resolveErr != nil {
			if errors.Is(resolveErr, context.Canceled) || errors.Is(resolveErr, context.DeadlineExceeded) {
				return resolveErr
			}
			return errors.New("Provider material dependency is unavailable")
		}
	}
	return nil
}

func openProviderPostgresFile(ctx context.Context, path string, maxConnections, minConnections int32) (*pgxpool.Pool, error) {
	raw, err := secretfile.Read(path, maxProviderPostgresDSNBytes)
	if err != nil {
		return nil, errors.New("load Provider PostgreSQL connection secret")
	}
	defer clear(raw)
	return openProviderPostgresMaterial(ctx, raw, maxConnections, minConnections)
}

func openProviderPostgresRegistry(ctx context.Context, registry *secretref.Registry, bindingID string, purpose secretref.Purpose, maxConnections, minConnections int32) (*pgxpool.Pool, error) {
	material, err := registry.Resolve(ctx, bindingID, purpose, secretref.SystemTenant)
	if err != nil {
		material.Destroy()
		return nil, errors.New("load Provider PostgreSQL connection material")
	}
	defer material.Destroy()
	return openProviderPostgresMaterial(ctx, material.Bytes, maxConnections, minConnections)
}

func openProviderPostgresMaterial(ctx context.Context, raw []byte, maxConnections, minConnections int32) (*pgxpool.Pool, error) {
	if len(raw) == 0 || int64(len(raw)) > maxProviderPostgresDSNBytes {
		return nil, errors.New("invalid Provider PostgreSQL connection secret")
	}
	dsn := strings.TrimSuffix(string(raw), "\n")
	if dsn == "" || strings.TrimSpace(dsn) != dsn || strings.ContainsAny(dsn, "\x00\r\n") {
		return nil, errors.New("invalid Provider PostgreSQL connection secret")
	}
	parsed, err := url.Parse(dsn)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Host == "" || parsed.User == nil {
		return nil, errors.New("invalid Provider PostgreSQL connection secret")
	}
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid Provider PostgreSQL connection secret")
	}
	poolConfig.MaxConns, poolConfig.MinConns = maxConnections, minConnections
	poolConfig.MaxConnLifetime, poolConfig.MaxConnIdleTime, poolConfig.HealthCheckPeriod = 30*time.Minute, 5*time.Minute, 30*time.Second
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, errors.New("open Provider PostgreSQL pool")
	}
	return pool, nil
}

func newProviderRuntimeMaterialRegistry(cfg *config.ProviderProcessConfig,
	profile securityprofile.Profile) (*secretref.Registry, error) {
	if cfg == nil {
		return nil, errors.New("Provider runtime material schema is unavailable")
	}
	materials, schema := cfg.Materials, cfg.SchemaVersion
	allowed := []secretref.Purpose{secretref.PurposePostgresRuntimeDSN, secretref.PurposeAdmissionVerification}
	switch schema {
	case config.ProviderProductionSchemaV2:
		allowed = append(allowed, secretref.PurposeTLSCertificate, secretref.PurposeTLSPrivateKey,
			secretref.PurposeCABundle, secretref.PurposeExecutorClientKey, secretref.PurposeExecutorBridgeKey)
	case config.ProviderProductionSchemaV3:
		owner := ""
		switch cfg.Profile {
		case config.ProviderProcessCodingShellProfile:
			return nil, errors.New("Coding v3 requires the typed v2 material composition")
		case config.ProviderProcessBrowserProfile:
			owner = "provider-browser-runtime"
		case config.ProviderProcessDesktopProfile:
			owner = "provider-desktop-runtime"
			allowed = append(allowed, secretref.PurposeExecutorBridgeKey)
		default:
			return nil, errors.New("unsupported Provider v3 material owner")
		}
		return rolematerials.NewSlice6ForDeployment(materials, owner, profile,
			secretref.RoleProvider, allowed, true, time.Now)
	default:
		return nil, errors.New("unsupported Provider runtime material schema")
	}
	return rolematerials.New(materials, secretref.RoleProvider, allowed, true, time.Now)
}

func newProviderMigrationMaterialRegistry(materials config.RoleMaterialsConfig) (*secretref.Registry, error) {
	return rolematerials.New(materials, secretref.RoleProvider, []secretref.Purpose{secretref.PurposePostgresMigrationDSN}, false, time.Now)
}

func runProviderMigrate(cmd *cobra.Command, _ []string) error {
	migrationConfig := config.ProviderMigration
	if err := validateProviderMigrateStartup(
		config.Application, migrationConfig, config.ProviderProcess,
		config.ProductProcess, config.ProductMigration, config.Fleet,
	); err != nil {
		return err
	}
	if migrationConfig.SchemaVersion == config.ProviderMigrationSchemaV2 {
		return runProviderMigrationV2(cmd.Context(), migrationConfig)
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), time.Duration(migrationConfig.Postgres.StartupTimeoutSeconds)*time.Second)
	defer cancel()
	registry, err := newProviderMigrationMaterialRegistry(migrationConfig.Materials)
	if err != nil {
		return errors.New("construct Provider migration material registry")
	}
	defer registry.Close()
	pool, err := openProviderPostgresRegistry(ctx, registry, migrationConfig.Postgres.DSNBindingID, secretref.PurposePostgresMigrationDSN, migrationConfig.Postgres.MaxConnections, 0)
	if err != nil {
		return fmt.Errorf("open Provider migration database: %w", err)
	}
	defer pool.Close()
	if err := providerpostgres.ApplyMigrations(ctx, pool); err != nil {
		return fmt.Errorf("apply Provider database migrations: %w", err)
	}
	if err := providerpostgres.VerifyMigrationRole(ctx, pool, migrationConfig.Postgres.Role); err != nil {
		return fmt.Errorf("verify Provider migration database authority: %w", err)
	}
	pool.Close()
	registry.Close()
	return nil
}

func init() {
	providerCmd.AddCommand(providerServeCmd, providerMigrateCmd)
	rootCmd.AddCommand(providerCmd)
}

var _ providerexec.ResultObserver = (*usageapplication.ResultCollector)(nil)
var _ usage.Store = (*providerpostgres.UsageRepository)(nil)
var _ provideroperation.Reader = (*execapplication.Vertical)(nil)
