package cmd

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/driver/applecontainer"
	dockerdriver "github.com/shell-echo/sandbox/driver/docker"
	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	instancefile "github.com/shell-echo/sandbox/instance/file"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/provider"
	"github.com/shell-echo/sandbox/provider/admission"
	admissionfile "github.com/shell-echo/sandbox/provider/admission/file"
	"github.com/shell-echo/sandbox/provider/artifact"
	artifactapplication "github.com/shell-echo/sandbox/provider/artifact/application"
	artifactfile "github.com/shell-echo/sandbox/provider/artifact/repository/file"
	artifactstaging "github.com/shell-echo/sandbox/provider/artifact/staging"
	providerbrowser "github.com/shell-echo/sandbox/provider/browser"
	browserapplication "github.com/shell-echo/sandbox/provider/browser/application"
	browserdocker "github.com/shell-echo/sandbox/provider/browser/driver/docker"
	browserremote "github.com/shell-echo/sandbox/provider/browser/driver/remote"
	browserlifecycle "github.com/shell-echo/sandbox/provider/browser/lifecycle"
	browsernetworkdocker "github.com/shell-echo/sandbox/provider/browser/network/docker"
	browserprovenance "github.com/shell-echo/sandbox/provider/browser/provenance/ghcli"
	browserreference "github.com/shell-echo/sandbox/provider/browser/reference"
	browserreferencefile "github.com/shell-echo/sandbox/provider/browser/reference/repository/file"
	browserfile "github.com/shell-echo/sandbox/provider/browser/repository/file"
	browserusage "github.com/shell-echo/sandbox/provider/browser/usage"
	providerexec "github.com/shell-echo/sandbox/provider/exec"
	execapplication "github.com/shell-echo/sandbox/provider/exec/application"
	execcoordinator "github.com/shell-echo/sandbox/provider/exec/coordinator"
	execrepository "github.com/shell-echo/sandbox/provider/exec/repository"
	execfile "github.com/shell-echo/sandbox/provider/exec/repository/file"
	"github.com/shell-echo/sandbox/provider/lifecycle"
	lifecycleapplication "github.com/shell-echo/sandbox/provider/lifecycle/application"
	lifecyclecoordinator "github.com/shell-echo/sandbox/provider/lifecycle/coordinator"
	lifecycledocker "github.com/shell-echo/sandbox/provider/lifecycle/driver/docker"
	lifecyclefake "github.com/shell-echo/sandbox/provider/lifecycle/driver/fake"
	lifecyclerepository "github.com/shell-echo/sandbox/provider/lifecycle/repository"
	lifecyclefile "github.com/shell-echo/sandbox/provider/lifecycle/repository/file"
	lifecyclememory "github.com/shell-echo/sandbox/provider/lifecycle/repository/memory"
	provideroperation "github.com/shell-echo/sandbox/provider/operation"
	"github.com/shell-echo/sandbox/provider/session"
	sessionapplication "github.com/shell-echo/sandbox/provider/session/application"
	sessionreference "github.com/shell-echo/sandbox/provider/session/reference"
	sessionreferencefile "github.com/shell-echo/sandbox/provider/session/reference/repository/file"
	sessionfile "github.com/shell-echo/sandbox/provider/session/repository/file"
	providerterminal "github.com/shell-echo/sandbox/provider/terminal"
	"github.com/shell-echo/sandbox/provider/usage"
	usageapplication "github.com/shell-echo/sandbox/provider/usage/application"
	usagefile "github.com/shell-echo/sandbox/provider/usage/repository/file"
	"github.com/shell-echo/sandbox/providerapi"
	"github.com/shell-echo/sandbox/server"
	"github.com/shell-echo/sandbox/server/api"
	"github.com/spf13/cobra"
)

// serveCmd starts the long-running servers. Configuration and the logger have
// already been initialised by the root command's PersistentPreRunE.
var serveCmd = &cobra.Command{
	Use:          "serve",
	Short:        "Start the server",
	SilenceUsage: true,
	RunE:         runServe,
}

// fleetRuntimeDeps carries optional read-only runtime handles and metrics
// recorders from the composition root into Fleet wiring without importing
// Fleet packages into core serve.go (keeping -tags nofleet clean).
type fleetRuntimeDeps struct {
	instances            instance.Service
	runtimeDriver        instance.Driver
	workspaceCoordinator instance.WorkspaceCoordinator
	statsCache           instance.ContainerStatsDriver
	runtimeMetrics       *telemetry.RuntimeMetricsRecorder
}

func deriveIsolationProfile(runtimeCfg *config.RuntimeConfig) string {
	if runtimeCfg == nil {
		return "unknown"
	}
	switch runtimeCfg.Driver {
	case config.RuntimeAppleContainerDriver:
		return "microvm"
	case config.RuntimeDockerDriver:
		oci := strings.ToLower(strings.TrimSpace(runtimeCfg.Docker.OCIRuntime))
		switch {
		case oci == "" || oci == "runc" || oci == "sysbox-runc":
			return "standard"
		case oci == "runsc":
			return "hardened"
		case strings.HasPrefix(oci, "kata"):
			return "microvm"
		default:
			return "unknown"
		}
	case config.RuntimeKubernetesDriver:
		if p := strings.ToLower(strings.TrimSpace(runtimeCfg.Kubernetes.DefaultIsolationProfile)); p != "" {
			return p
		}
		return "hardened"
	case config.RuntimeFakeDriver:
		return "standard"
	default:
		return "unknown"
	}
}

func deriveEffectiveProjectedMountPath(runtimeCfg *config.RuntimeConfig) string {
	if runtimeCfg == nil {
		return config.DefaultRuntimeProjectedMountPath
	}
	switch runtimeCfg.Driver {
	case config.RuntimeAppleContainerDriver:
		return runtimeCfg.AppleContainer.EffectiveProjectedMountPath()
	default:
		return runtimeCfg.Docker.EffectiveProjectedMountPath()
	}
}

func deriveInstanceObserveMetadata(runtimeCfg *config.RuntimeConfig) (storageBackend, projectedMode string, projectedBytes int64) {
	if runtimeCfg == nil {
		return "ephemeral", "disabled", 0
	}
	switch runtimeCfg.Driver {
	case config.RuntimeDockerDriver:
		storageBackend = string(runtimeCfg.Docker.WorkspaceStorage.EffectiveMode())
		projectedBytes = runtimeCfg.Docker.ProjectedTmpfsBytes
		if projectedBytes > 0 {
			projectedMode = "rw"
		} else {
			projectedMode = "disabled"
		}
	case config.RuntimeAppleContainerDriver:
		storageBackend = "ephemeral"
		projectedBytes = runtimeCfg.AppleContainer.ProjectedTmpfsBytes
		if projectedBytes > 0 {
			projectedMode = "rw"
		} else {
			projectedMode = "disabled"
		}
	case config.RuntimeKubernetesDriver:
		storageBackend = "pvc"
		projectedMode = "ro"
	default:
		storageBackend = "ephemeral"
		projectedBytes = runtimeCfg.Docker.ProjectedTmpfsBytes
		if projectedBytes > 0 {
			projectedMode = "rw"
		} else {
			projectedMode = "disabled"
		}
	}
	return storageBackend, projectedMode, projectedBytes
}

func runServe(cmd *cobra.Command, _ []string) (result error) {
	if config.ProductProcess != nil && config.ProductProcess.Enabled {
		return errors.New("product_process.enabled requires the independent `product serve` command")
	}
	if config.ProviderProcess != nil && config.ProviderProcess.Enabled {
		return errors.New("provider_process.enabled requires the independent `provider serve` command")
	}
	if config.ComposableHA != nil && config.ComposableHA.Enabled {
		return errors.New("composable_ha.enabled requires the independent `composable serve` command")
	}
	if err := validateServeConfiguration(config.Application, config.Server, config.Runtime, config.Repository); err != nil {
		return err
	}
	capsCfg := config.CloneCapabilities()
	if err := validateProductionComposablePrecheck(config.Application, config.Repository, config.Composable, capsCfg); err != nil {
		return err
	}
	fleetPrepared, err := prepareFleetStartup(cmd.Context(), config.Application, config.Server, config.Composable, capsCfg, config.Fleet)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, fleetPrepared.CloseUnused()) }()
	providerServer, closeProvider, err := newProviderServer(cmd.Context(), config.Server.Provider)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeProvider()) }()
	isProd := config.Application != nil && config.Application.Mode == config.ApplicationProductionMode
	runtimeDriver, closeRuntime, err := newRuntimeDriverForMode(cmd.Context(), config.Runtime, isProd)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeRuntime()) }()

	statsCache, closeStatsCache := newFleetContainerStatsCache(cmd.Context(), config.Fleet, runtimeDriver)
	defer closeStatsCache()

	runtimeMetrics := telemetry.NewRuntimeMetricsRecorder()
	egressMetrics := telemetry.NewEgressMetricsRecorder()
	if config.Runtime != nil {
		rk := string(config.Runtime.Driver)
		runtimeMetrics.SetRuntimeInfo(rk, deriveIsolationProfile(config.Runtime))
		runtimeMetrics.SetRuntimeHealthy(rk, true)
	}

	repository, err := newInstanceRepository(config.Repository)
	if err != nil {
		return err
	}
	if closer, ok := repository.(interface{ Close() error }); ok {
		defer func() { result = errors.Join(result, closer.Close()) }()
	}
	workspaceCoordinator, closeWorkspace, err := newWorkspaceCoordinator(config.Application, config.Runtime, config.Repository)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeWorkspace()) }()

	storageBackend, projectedMode, projectedBytes := deriveInstanceObserveMetadata(config.Runtime)
	projectedMountPath := deriveEffectiveProjectedMountPath(config.Runtime)
	serviceOptions := []instance.ServiceOption{
		instance.WithObserveMetadata(storageBackend, projectedMode, projectedBytes),
		instance.WithProjectedMountPath(projectedMountPath),
	}
	if workspaceCoordinator != nil {
		serviceOptions = append(serviceOptions, instance.WithWorkspaceCoordinator(workspaceCoordinator))
	}
	if statsCache != nil {
		serviceOptions = append(serviceOptions, instance.WithContainerStatsObserver(statsCache))
	}
	instances, err := instance.NewService(repository, runtimeDriver, serviceOptions...)
	if err != nil {
		return err
	}
	if err := instances.Recover(cmd.Context()); err != nil {
		return fmt.Errorf("recover instances: %w", err)
	}
	composableRT, closeComposable, err := newComposableRuntimeWithTelemetry(
		cmd.Context(),
		config.Application,
		config.Server,
		config.Runtime,
		config.Repository,
		config.Deployment,
		config.DeploymentWarmPoolExplicit,
		capsCfg,
		config.Composable,
		runtimeDriver,
		workspaceCoordinator,
		composableTelemetryDeps{
			runtimeMetrics: runtimeMetrics,
			egressMetrics:  egressMetrics,
		},
	)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeComposable()) }()

	extraMetrics := []telemetry.PrometheusWriter{runtimeMetrics, egressMetrics}
	if composableRT.platformMetrics != nil {
		extraMetrics = append(extraMetrics, composableRT.platformMetrics)
	}
	apiOpts := []api.ServerOption{
		api.WithExtraMetrics(extraMetrics...),
	}
	if composableRT.auth != nil {
		apiOpts = append(apiOpts, api.WithLocalAuthenticator(composableRT.auth))
	}
	if composableRT.deps != nil {
		apiOpts = append(apiOpts, api.WithComposableAPI(composableRT.deps))
	}
	apiServer, err := api.NewServer(config.Application.IsDevelopment(), config.Server.API, instances, apiOpts...)
	if err != nil {
		return err
	}

	// Assemble Fleet BEFORE starting the SIGHUP Local Auth reload watcher so
	// Fleet's disjoint-digest reload validator is always installed first (H1).
	fleetServer, closeFleet, err := newFleetServer(
		cmd.Context(),
		config.Application,
		config.Server,
		config.Runtime,
		config.Composable,
		capsCfg,
		config.Fleet,
		composableRT,
		fleetPrepared,
		fleetRuntimeDeps{
			instances:            instances,
			runtimeDriver:        runtimeDriver,
			workspaceCoordinator: workspaceCoordinator,
			statsCache:           statsCache,
			runtimeMetrics:       runtimeMetrics,
		},
	)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeFleet()) }()

	if composableRT.auth != nil || composableRT.reload != nil || composableRT.reloadFleetAuth != nil {
		stopReload := startLocalAuthReloadWatcher(composableRT.auth, composableRT.reload, composableRT.reloadFleetAuth)
		defer stopReload()
	}

	servers := enabledServers(apiServer, providerServer)
	if composableRT.gateway != nil {
		servers["composable-gateway"] = composableRT.gateway
	}
	if composableRT.live != nil {
		servers["composable-live"] = composableRT.live
	}
	if fleetServer != nil {
		servers["fleet"] = fleetServer
	}
	return server.RunE(servers)
}

func enabledServers(apiServer, providerServer server.Server) map[string]server.Server {
	servers := map[string]server.Server{"api": apiServer}
	if providerServer != nil {
		servers["provider"] = providerServer
	}
	return servers
}

func newProviderServer(ctx context.Context, providerConfig config.ProviderConfig) (server.Server, func() error, error) {
	if !providerConfig.Transport.Enabled {
		return nil, noOpProviderClose, nil
	}
	if err := providerConfig.Validate(); err != nil {
		return nil, noOpProviderClose, fmt.Errorf("validate Provider configuration: %w", err)
	}
	browserRuntime, err := newProviderBrowserRuntime(ctx, providerConfig.Browser)
	if err != nil {
		return nil, noOpProviderClose, err
	}
	var browserLifecycleDriver lifecyclecoordinator.Driver
	if browserRuntime != nil {
		browserLifecycleDriver = browserRuntime.lifecycle
	}
	lifecycleApp, execRuntime, closeLifecycle, err := newProviderLifecycleRuntimeWithDriver(ctx, providerConfig.Lifecycle, browserLifecycleDriver)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(err, closeProviderBrowserRuntime(browserRuntime))
	}

	protected, closeProtected, err := newProviderProtectedTransportOptions(providerConfig.ProtectedAdmission, providerConfig.Capability.ProviderRevisionID, systemAdmissionClock{})
	if err != nil {
		return nil, noOpProviderClose, errors.Join(err, closeLifecycle(), closeProviderBrowserRuntime(browserRuntime))
	}
	usageStore, usageCollector, closeUsage, err := newProviderUsageCollector(providerConfig.Usage)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(err, closeProtected(), closeLifecycle(), closeProviderBrowserRuntime(browserRuntime))
	}
	execApp, closeExec, err := newProviderExecApplication(ctx, providerConfig.Exec, lifecycleApp, execRuntime, usageCollector)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(err, closeUsage(), closeProtected(), closeLifecycle(), closeProviderBrowserRuntime(browserRuntime))
	}
	terminalApp, closeTerminal, err := newProviderTerminalApplication(ctx, providerConfig.Terminal, lifecycleApp, execRuntime)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(err, closeExec(), closeUsage(), closeProtected(), closeLifecycle(), closeProviderBrowserRuntime(browserRuntime))
	}
	artifactApp, closeArtifact, err := newProviderArtifactApplication(ctx, providerConfig.Artifact, lifecycleApp, execRuntime)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(err, closeTerminal(), closeExec(), closeUsage(), closeProtected(), closeLifecycle(), closeProviderBrowserRuntime(browserRuntime))
	}
	browserApp, closeBrowser, err := newProviderBrowserApplication(ctx, providerConfig.Browser, browserRuntime, lifecycleApp, usageStore)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(err, closeArtifact(), closeTerminal(), closeExec(), closeUsage(), closeProtected(), closeLifecycle())
	}
	usageReader, err := newProviderUsageReader(providerConfig.Usage, usageStore, usageCollector, execApp, browserApp)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(err, closeBrowser(), closeArtifact(), closeTerminal(), closeExec(), closeUsage(), closeProtected(), closeLifecycle())
	}
	var operationReader provideroperation.Reader
	var readerErr error
	if protected != nil {
		protected.Application = lifecycleApp
		protected.ExecApplication = execApp
		protected.SessionApplication = terminalApp
		if providerConfig.Terminal.ConnectEnabled {
			protected.SessionConnector = terminalApp
		}
		protected.ArtifactApplication = artifactApp
		protected.BrowserApplication = browserApp
		protected.UsageEvidenceReader = usageReader
		operationReader, readerErr = newProviderOperationReader(lifecycleApp, execApp, terminalApp, artifactApp, browserApp)
		if readerErr != nil {
			return nil, noOpProviderClose, errors.Join(readerErr, closeBrowser(), closeArtifact(), closeTerminal(), closeExec(), closeUsage(), closeProtected(), closeLifecycle())
		}
		protected.OperationReader = operationReader
	}
	readiness := providerCapabilityReadiness{
		ProtectedAdmission:   protected != nil && protected.Gate != nil,
		MutationGuard:        protected != nil && protected.Gate != nil,
		LifecyclePersistence: lifecycleApp != nil && providerConfig.Lifecycle.Repository.Driver == config.ProviderLifecycleFileRepository,
		RuntimeLifecycle:     execRuntime != nil,
		LifecycleControl:     lifecycleApp != nil && execRuntime != nil,
		LeaseExpiry:          lifecycleApp != nil,
		LifecycleEventReads:  lifecycleApp != nil,
		StableMounts:         execRuntime != nil,
		ExecAcceptance:       execApp != nil,
		ExecExecutor:         execApp != nil && execRuntime != nil,
		ExecCancellation:     execApp != nil,
		ExecResultRetention:  execApp != nil,
		ExecReconciliation:   execApp != nil,
		UsageCollection:      usageCollector != nil && usageReader != nil,
		TerminalAuthority:    terminalApp != nil,
		TerminalAllocator:    terminalApp != nil,
		OpaqueHandoff:        terminalApp != nil,
		TerminalControl:      terminalApp != nil,
		TerminalWebSocket:    terminalApp != nil && providerConfig.Terminal.ConnectEnabled,
		ArtifactAcceptance:   artifactApp != nil,
		OutputStaging:        artifactApp != nil && execRuntime != nil,
		ContentChecks:        artifactApp != nil,
		RetainedEvidence:     artifactApp != nil && usageReader != nil,
		OperationAggregation: operationReader != nil,
	}
	capabilityConfig := providerConfig.Capability
	if providerConfig.Lifecycle.Driver == config.ProviderLifecycleDockerDriver {
		capabilityConfig.CodingArchitecture = config.EffectiveCodingArchitecture(providerConfig.Lifecycle.Docker.Architecture)
		if protected != nil {
			protected.CodingCreateSpecPin = &providerapi.CodingCreateSpecPin{
				ImageReference: providerConfig.Lifecycle.Docker.Image,
				Architecture:   capabilityConfig.CodingArchitecture,
				NanoCPUs:       providerConfig.Lifecycle.Docker.NanoCPUs,
				MemoryBytes:    providerConfig.Lifecycle.Docker.MemoryBytes,
				PIDsLimit:      providerConfig.Lifecycle.Docker.PidsLimit,
			}
		}
	}
	source, err := newProviderCapabilitySource(capabilityConfig, readiness)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(err, closeBrowser(), closeArtifact(), closeTerminal(), closeExec(), closeUsage(), closeProtected(), closeLifecycle())
	}
	transport := providerConfig.Transport
	providerServer, err := providerapi.NewServer(ctx, providerapi.TransportOptions{
		Address:                    transport.Address,
		ServerCertificateFile:      transport.ServerCertificateFile,
		ServerPrivateKeyFile:       transport.ServerPrivateKeyFile,
		ClientCABundleFile:         transport.ClientCABundleFile,
		AllowedClientURIIdentities: append([]string(nil), transport.AllowedClientURIIdentities...),
		Protected:                  protected,
	}, source)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("construct Provider API server: %w", err), closeBrowser(), closeArtifact(), closeTerminal(), closeExec(), closeUsage(), closeProtected(), closeLifecycle())
	}
	return providerServer, func() error {
		return errors.Join(closeBrowser(), closeArtifact(), closeTerminal(), closeExec(), closeUsage(), closeProtected(), closeLifecycle())
	}, nil
}

// newProviderOperationReader composes only the operation families whose
// application boundaries were explicitly injected. Usage evidence remains a
// read sidecar correlated to exec operations rather than a separate operation
// family.
func newProviderOperationReader(lifecycleApp providerapi.LifecycleApplication, execApp provideroperation.Reader, sessionApp *providerTerminalApplication, artifactApp providerapi.ArtifactApplication, browserApp *providerBrowserApplication) (provideroperation.Reader, error) {
	readers := make([]provideroperation.Reader, 0, 5)
	if lifecycleApp != nil {
		reader, err := provideroperation.NewLifecycleReader(lifecycleApp)
		if err != nil {
			return nil, err
		}
		readers = append(readers, reader)
	}
	if execApp != nil {
		readers = append(readers, execApp)
	}
	if sessionApp != nil {
		reader, err := provideroperation.NewSessionReader(sessionApp)
		if err != nil {
			return nil, err
		}
		readers = append(readers, reader)
	}
	if artifactApp != nil {
		reader, err := provideroperation.NewArtifactReader(artifactApp)
		if err != nil {
			return nil, err
		}
		readers = append(readers, reader)
	}
	if browserApp != nil {
		reader, err := provideroperation.NewBrowserSessionReader(browserApp)
		if err != nil {
			return nil, err
		}
		readers = append(readers, reader)
	}
	if len(readers) == 0 {
		return nil, nil
	}
	return provideroperation.NewAggregator(readers...)
}

func newProviderLifecycleApplication(ctx context.Context, lifecycleConfig config.ProviderLifecycleConfig) (*lifecycleapplication.Application, func() error, error) {
	application, _, closeApplication, err := newProviderLifecycleRuntime(ctx, lifecycleConfig)
	return application, closeApplication, err
}

func newProviderLifecycleRuntime(ctx context.Context, lifecycleConfig config.ProviderLifecycleConfig) (*lifecycleapplication.Application, *lifecycledocker.Driver, func() error, error) {
	return newProviderLifecycleRuntimeWithDriver(ctx, lifecycleConfig, nil)
}

func newProviderLifecycleRuntimeWithDriver(ctx context.Context, lifecycleConfig config.ProviderLifecycleConfig, browserDriver lifecyclecoordinator.Driver) (*lifecycleapplication.Application, *lifecycledocker.Driver, func() error, error) {
	if !lifecycleConfig.Enabled {
		return nil, nil, noOpProviderClose, nil
	}
	if err := lifecycleConfig.Validate(); err != nil {
		return nil, nil, noOpProviderClose, fmt.Errorf("validate Provider lifecycle configuration: %w", err)
	}
	var lifecycleRepo lifecyclerepository.Repository
	switch lifecycleConfig.Repository.Driver {
	case config.ProviderLifecycleMemoryRepository:
		lifecycleRepo = lifecyclememory.NewRepository()
	case config.ProviderLifecycleFileRepository:
		repo, err := lifecyclefile.NewRepository(lifecycleConfig.Repository.File.Path)
		if err != nil {
			return nil, nil, noOpProviderClose, fmt.Errorf("open Provider lifecycle repository: %w", err)
		}
		lifecycleRepo = repo
	default:
		return nil, nil, noOpProviderClose, fmt.Errorf("unsupported Provider lifecycle repository %q", lifecycleConfig.Repository.Driver)
	}
	var driver lifecyclecoordinator.Driver
	var execRuntime *lifecycledocker.Driver
	closeDriver := noOpProviderClose
	switch lifecycleConfig.Driver {
	case config.ProviderLifecycleFakeDriver:
		driver = lifecyclefake.New()
	case config.ProviderLifecycleDockerDriver:
		cfg := lifecycleConfig.Docker
		dockerDriver, err := lifecycledocker.New(ctx, lifecycledocker.Options{
			Host: cfg.Host, Image: cfg.Image,
			Architecture: config.EffectiveCodingArchitecture(cfg.Architecture),
			PullPolicy:   lifecycledocker.PullPolicy(cfg.PullPolicy),
			MemoryBytes:  cfg.MemoryBytes, NanoCPUs: cfg.NanoCPUs, PidsLimit: cfg.PidsLimit,
			TmpfsBytes: cfg.TmpfsBytes, OperationTimeoutSeconds: cfg.OperationTimeoutSeconds,
			PullTimeoutSeconds: cfg.PullTimeoutSeconds, StopTimeoutSeconds: cfg.StopTimeoutSeconds,
			User: cfg.User, Command: append([]string(nil), cfg.Command...), DataRoot: cfg.DataRoot,
			Namespace: cfg.Namespace, ControllerID: cfg.ControllerID,
		})
		if err != nil {
			_ = lifecycleRepo.Close()
			return nil, nil, noOpProviderClose, fmt.Errorf("construct Provider Docker lifecycle driver: %w", err)
		}
		driver = dockerDriver
		execRuntime = dockerDriver
		closeDriver = dockerDriver.Close
	case config.ProviderLifecycleBrowserDriver:
		if browserDriver == nil {
			_ = lifecycleRepo.Close()
			return nil, nil, noOpProviderClose, errors.New("Provider Browser lifecycle requires a composed Browser runtime readiness driver")
		}
		driver = browserDriver
	default:
		_ = lifecycleRepo.Close()
		return nil, nil, noOpProviderClose, fmt.Errorf("unsupported Provider lifecycle driver %q", lifecycleConfig.Driver)
	}
	application, err := lifecycleapplication.New(lifecycleRepo, driver, systemAdmissionClock{})
	if err != nil {
		_ = errors.Join(closeDriver(), lifecycleRepo.Close())
		return nil, nil, noOpProviderClose, fmt.Errorf("construct Provider lifecycle application: %w", err)
	}
	if err := application.Recover(ctx); err != nil {
		return nil, nil, noOpProviderClose, errors.Join(fmt.Errorf("recover Provider lifecycle: %w", err), application.Close(), closeDriver(), lifecycleRepo.Close())
	}
	return application, execRuntime, func() error { return errors.Join(application.Close(), closeDriver(), lifecycleRepo.Close()) }, nil
}

func newProviderExecApplication(ctx context.Context, execConfig config.ProviderExecConfig, lifecycleApp *lifecycleapplication.Application, runtime *lifecycledocker.Driver, resultSink providerexec.ResultObserver) (*execapplication.Vertical, func() error, error) {
	if !execConfig.Enabled {
		return nil, noOpProviderClose, nil
	}
	if err := execConfig.Validate(); err != nil {
		return nil, noOpProviderClose, fmt.Errorf("validate Provider exec configuration: %w", err)
	}
	if lifecycleApp == nil || runtime == nil {
		return nil, noOpProviderClose, errors.New("Provider exec requires a composed Docker lifecycle runtime")
	}
	repo, err := execfile.NewRepository(execConfig.RepositoryFile)
	if err != nil {
		return nil, noOpProviderClose, fmt.Errorf("open Provider exec repository: %w", err)
	}
	var repository execrepository.Repository = repo
	coordinator, err := execcoordinator.NewWithRuntimeAndResultObserver(repository, runtime, runtime, runtime, runtime, resultSink, systemAdmissionClock{})
	if err != nil {
		_ = repo.Close()
		return nil, noOpProviderClose, fmt.Errorf("construct Provider exec coordinator: %w", err)
	}
	application, err := execapplication.NewVerticalWithSupport(coordinator, lifecycleApp, runtime, systemAdmissionClock{})
	if err != nil {
		_ = repo.Close()
		return nil, noOpProviderClose, fmt.Errorf("construct Provider exec application: %w", err)
	}
	if err := application.Recover(ctx); err != nil {
		_ = repo.Close()
		return nil, noOpProviderClose, fmt.Errorf("recover Provider exec operations: %w", err)
	}
	return application, repo.Close, nil
}

func newProviderUsageCollector(usageConfig config.ProviderUsageConfig) (usage.Store, *usageapplication.ResultCollector, func() error, error) {
	if !usageConfig.Enabled {
		return nil, nil, noOpProviderClose, nil
	}
	if err := usageConfig.Validate(); err != nil {
		return nil, nil, noOpProviderClose, fmt.Errorf("validate Provider usage configuration: %w", err)
	}
	repository, err := usagefile.NewRepository(usageConfig.RepositoryFile, systemAdmissionClock{})
	if err != nil {
		return nil, nil, noOpProviderClose, fmt.Errorf("open Provider usage repository: %w", err)
	}
	collector, err := usageapplication.NewResultCollector(repository, systemAdmissionClock{})
	if err != nil {
		_ = repository.Close()
		return nil, nil, noOpProviderClose, fmt.Errorf("construct Provider usage collector: %w", err)
	}
	return repository, collector, repository.Close, nil
}

func newProviderUsageReader(usageConfig config.ProviderUsageConfig, store usage.Store, collector *usageapplication.ResultCollector, execApp *execapplication.Vertical, browserApp *providerBrowserApplication) (usage.EvidenceReader, error) {
	if !usageConfig.Enabled {
		return nil, nil
	}
	if store == nil || collector == nil {
		return nil, errors.New("Provider usage requires a composed durable store and collector")
	}
	readers := make([]usage.EvidenceReader, 0, 2)
	if execApp != nil {
		reader, err := usageapplication.NewReader(store, execApp, collector)
		if err != nil {
			return nil, fmt.Errorf("construct Provider exec usage reader: %w", err)
		}
		readers = append(readers, reader)
	}
	if browserApp != nil && browserApp.usage != nil {
		readers = append(readers, browserApp.usage)
	}
	if len(readers) == 0 {
		return nil, errors.New("Provider usage requires a composed evidence source")
	}
	if len(readers) == 1 {
		return readers[0], nil
	}
	aggregator, err := usage.NewAggregator(readers...)
	if err != nil {
		return nil, fmt.Errorf("construct Provider usage aggregator: %w", err)
	}
	return aggregator, nil
}

type providerArtifactTenantChecker struct {
	sandboxes *lifecycleapplication.Application
	clock     systemAdmissionClock
}

func (c providerArtifactTenantChecker) CheckTenantBinding(ctx context.Context, request artifact.Request) (artifact.CheckStatus, error) {
	if c.sandboxes == nil {
		return artifact.CheckNotRun, artifact.ErrUnsupportedChecks
	}
	sandbox, err := c.sandboxes.GetSandbox(ctx, request.SandboxID)
	if err != nil {
		return artifact.CheckNotRun, err
	}
	if err := sandbox.Validate(); err != nil || sandbox.ID != request.SandboxID || sandbox.Generation > math.MaxInt64 || int64(sandbox.Generation) != request.ExpectedGeneration {
		return artifact.CheckNotRun, artifact.ErrGenerationConflict
	}
	if sandbox.TenantID != request.TenantID {
		return artifact.CheckFailed, nil
	}
	if sandbox.DesiredState != lifecycle.DesiredReady || sandbox.ObservedState != lifecycle.ObservedReady || sandbox.ObservedGeneration != sandbox.Generation || !sandbox.LeaseExpiresAt.After(c.clock.Now()) {
		return artifact.CheckNotRun, artifact.ErrSandboxNotReady
	}
	return artifact.CheckPassed, nil
}

func newProviderArtifactApplication(ctx context.Context, artifactConfig config.ProviderArtifactConfig, lifecycleApp *lifecycleapplication.Application, runtime *lifecycledocker.Driver) (*artifactapplication.Vertical, func() error, error) {
	if !artifactConfig.Enabled {
		return nil, noOpProviderClose, nil
	}
	if err := artifactConfig.Validate(); err != nil {
		return nil, noOpProviderClose, fmt.Errorf("validate Provider artifact configuration: %w", err)
	}
	if lifecycleApp == nil || runtime == nil {
		return nil, noOpProviderClose, errors.New("Provider artifact staging requires a composed Docker lifecycle runtime")
	}
	repository, err := artifactfile.NewRepository(artifactConfig.RepositoryFile)
	if err != nil {
		return nil, noOpProviderClose, fmt.Errorf("open Provider artifact repository: %w", err)
	}
	activeContent, err := artifactstaging.NewCommandChecker(artifactConfig.ActiveContentCommand)
	if err != nil {
		_ = repository.Close()
		return nil, noOpProviderClose, fmt.Errorf("construct Provider active-content checker: %w", err)
	}
	malware, err := artifactstaging.NewCommandChecker(artifactConfig.MalwareCommand)
	if err != nil {
		_ = repository.Close()
		return nil, noOpProviderClose, fmt.Errorf("construct Provider malware checker: %w", err)
	}
	tenant := providerArtifactTenantChecker{sandboxes: lifecycleApp, clock: systemAdmissionClock{}}
	stager, err := artifactstaging.New(runtime, tenant, activeContent, malware, artifactConfig.StagingRoot, systemAdmissionClock{})
	if err != nil {
		_ = repository.Close()
		return nil, noOpProviderClose, fmt.Errorf("construct Provider artifact stager: %w", err)
	}
	application, err := artifactapplication.NewVertical(repository, stager, lifecycleApp, stager, systemAdmissionClock{})
	if err != nil {
		_ = repository.Close()
		return nil, noOpProviderClose, fmt.Errorf("construct Provider artifact application: %w", err)
	}
	if _, err := application.Recover(ctx); err != nil {
		_ = errors.Join(application.Close(), repository.Close())
		return nil, noOpProviderClose, fmt.Errorf("recover Provider artifact operations: %w", err)
	}
	return application, func() error { return errors.Join(application.Close(), repository.Close()) }, nil
}

// providerBrowserRuntime owns the Provider-local Browser adapters and durable
// stores. The public caller Gateway is intentionally not part of this graph.
type providerBrowserRuntime struct {
	authority  providerbrowser.CoordinationAuthority
	runtime    providerbrowser.Runtime
	references browserreference.Store
	resolver   *browserreference.Resolver
	lifecycle  *browserlifecycle.Driver

	closeAuthority  func() error
	closeReferences func() error
	closeRuntime    func() error
	closeNetwork    func() error
	closeOnce       sync.Once
	closeErr        error
}

func newProviderBrowserRuntime(ctx context.Context, browserConfig config.ProviderBrowserConfig) (*providerBrowserRuntime, error) {
	if !browserConfig.Enabled {
		return nil, nil
	}
	if err := browserConfig.Validate(); err != nil {
		return nil, fmt.Errorf("validate Provider Browser configuration: %w", err)
	}
	sessions, err := browserfile.NewRepository(browserConfig.SessionRepositoryFile)
	if err != nil {
		return nil, fmt.Errorf("open Provider Browser session repository: %w", err)
	}
	references, err := browserreferencefile.NewRegistry(browserConfig.ReferenceRegistryFile)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open Provider Browser reference registry: %w", err), sessions.Close())
	}
	verifier, err := browserprovenance.New(browserprovenance.Options{
		ExecutablePath: browserConfig.Provenance.ExecutablePath, ExecutableDigest: browserConfig.Provenance.ExecutableDigest,
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("construct Provider Browser provenance verifier: %w", err), references.Close(), sessions.Close())
	}
	networkConfig := browserConfig.RestrictedNetwork
	policies := networkConfig.ToRestrictedPolicies()
	network, err := browsernetworkdocker.New(ctx, browsernetworkdocker.Options{
		Host: networkConfig.Host, GatewayImage: networkConfig.GatewayImage, UplinkNetwork: networkConfig.UplinkNetwork,
		Supernet: networkConfig.Supernet, Namespace: networkConfig.Namespace, ControllerID: networkConfig.ControllerID, Policies: policies,
		MemoryBytes: networkConfig.MemoryBytes, NanoCPUs: networkConfig.NanoCPUs, PidsLimit: networkConfig.PidsLimit,
		OperationTimeoutSeconds: networkConfig.OperationTimeoutSeconds, StopTimeoutSeconds: networkConfig.StopTimeoutSeconds,
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("construct Provider Browser restricted network: %w", err), references.Close(), sessions.Close())
	}
	manifestPath, err := filepath.Abs(browserConfig.Docker.ManifestPath)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("resolve Provider Browser manifest path: %w", err), network.Close(), references.Close(), sessions.Close())
	}
	seccompPath, err := filepath.Abs(browserConfig.Docker.SeccompPath)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("resolve Provider Browser seccomp path: %w", err), network.Close(), references.Close(), sessions.Close())
	}
	dockerConfig := browserConfig.Docker
	runtime, err := browserdocker.New(ctx, browserdocker.Options{
		Host: dockerConfig.Host, Image: dockerConfig.Image, PullPolicy: browserdocker.PullPolicy(dockerConfig.PullPolicy),
		MemoryBytes: dockerConfig.MemoryBytes, NanoCPUs: dockerConfig.NanoCPUs, PidsLimit: dockerConfig.PidsLimit,
		InputsBytes: dockerConfig.InputsBytes, TmpfsBytes: dockerConfig.TmpfsBytes,
		WorkspaceBytes: dockerConfig.WorkspaceBytes, OutputsBytes: dockerConfig.OutputsBytes,
		OperationTimeoutSeconds: dockerConfig.OperationTimeoutSeconds, ProvenanceTimeoutSeconds: dockerConfig.ProvenanceTimeoutSeconds,
		PullTimeoutSeconds: dockerConfig.PullTimeoutSeconds, StopTimeoutSeconds: dockerConfig.StopTimeoutSeconds,
		DataRoot: dockerConfig.DataRoot, ManifestPath: manifestPath, SeccompPath: seccompPath,
		Namespace: dockerConfig.Namespace, ControllerID: dockerConfig.ControllerID,
		NetworkPolicyReference:         dockerConfig.NetworkPolicyReference,
		AllowedNetworkPolicyReferences: networkConfig.PolicyReferences(),
		MaxSessionsPerSandbox:          dockerConfig.MaxSessionsPerSandbox, MaxSessionsPerController: dockerConfig.MaxSessionsPerController,
		Clock: systemAdmissionClock{},
	}, verifier, network)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("construct Provider Browser Docker runtime: %w", err), network.Close(), references.Close(), sessions.Close())
	}
	var attacher providerbrowser.Attacher = runtime
	if browserConfig.ExecutorURL != "" {
		executorClient, clientErr := browserremote.NewHTTPClient(browserConfig.ExecutorURL, browserConfig.ExecutorCABundleFile, browserConfig.ExecutorCertificateFile, browserConfig.ExecutorPrivateKeyFile)
		if clientErr != nil {
			return nil, errors.Join(fmt.Errorf("construct Provider Browser executor client: %w", clientErr), runtime.Close(), network.Close(), references.Close(), sessions.Close())
		}
		executorAttacher, remoteErr := browserremote.New(browserremote.Options{URL: browserConfig.ExecutorURL, HTTPClient: executorClient, OperationTimeout: time.Duration(browserConfig.Docker.OperationTimeoutSeconds) * time.Second})
		if remoteErr != nil {
			return nil, errors.Join(fmt.Errorf("construct Provider Browser executor adapter: %w", remoteErr), runtime.Close(), network.Close(), references.Close(), sessions.Close())
		}
		attacher = executorAttacher
	}
	resolver, err := browserreference.NewResolver(references, sessions, attacher, systemAdmissionClock{})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("construct Provider Browser reference resolver: %w", err), runtime.Close(), network.Close(), references.Close(), sessions.Close())
	}
	readiness, err := browserlifecycle.NewWithPolicies(runtime, networkConfig.PolicyReferences()...)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("construct Provider Browser lifecycle readiness: %w", err), runtime.Close(), network.Close(), references.Close(), sessions.Close())
	}
	return &providerBrowserRuntime{
		authority: sessions, runtime: runtime, references: references, resolver: resolver, lifecycle: readiness,
		closeAuthority: sessions.Close, closeReferences: references.Close, closeRuntime: runtime.Close, closeNetwork: network.Close,
	}, nil
}

func (r *providerBrowserRuntime) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		r.closeErr = errors.Join(r.closeRuntime(), r.closeNetwork(), r.closeReferences(), r.closeAuthority())
	})
	return r.closeErr
}

func closeProviderBrowserRuntime(runtime *providerBrowserRuntime) error {
	if runtime == nil {
		return nil
	}
	return runtime.Close()
}

type providerBrowserApplication struct {
	vertical *browserapplication.Vertical
	runtime  *providerBrowserRuntime
	usage    usage.EvidenceReader
	clock    systemAdmissionClock

	shutdownCleanup time.Duration
	closeOnce       sync.Once
	closeErr        error
}

type providerBrowserHandoffRegistrar struct{ registrar *browserreference.Registrar }

func (r providerBrowserHandoffRegistrar) RegisterHandoff(ctx context.Context, source providerbrowser.Record) (providerbrowser.EndpointEvidence, error) {
	if r.registrar == nil {
		return providerbrowser.EndpointEvidence{}, browserreference.ErrUnavailable
	}
	registration, err := r.registrar.Register(ctx, source)
	if err != nil {
		return providerbrowser.EndpointEvidence{}, err
	}
	return registration.Evidence, nil
}

func newProviderBrowserApplication(ctx context.Context, browserConfig config.ProviderBrowserConfig, runtime *providerBrowserRuntime, lifecycleApp *lifecycleapplication.Application, usageStore usage.Store) (*providerBrowserApplication, func() error, error) {
	if !browserConfig.Enabled {
		return nil, noOpProviderClose, nil
	}
	if runtime == nil || lifecycleApp == nil || usageStore == nil {
		return nil, noOpProviderClose, errors.Join(errors.New("Provider Browser requires runtime, lifecycle, and usage dependencies"), closeProviderBrowserRuntime(runtime))
	}
	registrar, err := browserreference.NewRegistrar(runtime.references, systemAdmissionClock{}, nil)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("construct Provider Browser handoff registrar: %w", err), runtime.Close())
	}
	vertical, err := browserapplication.NewVerticalWithHandoffRegistrar(
		runtime.authority, runtime.runtime, lifecycleApp,
		browserapplication.BrowserProfile{RuntimeProfileID: lifecycle.BrowserRuntimeProfile, CapabilityProfileID: providerbrowser.CapabilityProfileID},
		providerBrowserHandoffRegistrar{registrar: registrar}, systemAdmissionClock{},
	)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("construct Provider Browser application: %w", err), runtime.Close())
	}
	usageReader, err := browserusage.NewReader(runtime.authority, usageStore, time.Duration(browserConfig.UsageRetentionSeconds)*time.Second)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("construct Provider Browser usage reader: %w", err), runtime.Close())
	}
	application := &providerBrowserApplication{
		vertical: vertical, runtime: runtime, usage: usageReader, clock: systemAdmissionClock{},
		shutdownCleanup: time.Duration(browserConfig.ShutdownCleanupSeconds) * time.Second,
	}
	if _, err := vertical.Recover(ctx); err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("recover Provider Browser sessions: %w", err), application.Close())
	}
	return application, application.Close, nil
}

func (a *providerBrowserApplication) Open(ctx context.Context, request providerbrowser.OpenRequest) (browserapplication.Operation, error) {
	if a == nil || a.vertical == nil {
		return browserapplication.Operation{}, browserapplication.ErrInvalidApplication
	}
	return a.vertical.Open(ctx, request)
}

func (a *providerBrowserApplication) GetHandoff(ctx context.Context, operationID string) (browserapplication.Handoff, error) {
	if a == nil || a.vertical == nil {
		return browserapplication.Handoff{}, browserapplication.ErrInvalidApplication
	}
	return a.vertical.GetHandoff(ctx, operationID)
}

func (a *providerBrowserApplication) GetOperation(ctx context.Context, operationID string) (browserapplication.Operation, error) {
	if a == nil || a.vertical == nil {
		return browserapplication.Operation{}, browserapplication.ErrInvalidApplication
	}
	return a.vertical.GetOperation(ctx, operationID)
}

func (a *providerBrowserApplication) Resolver() *browserreference.Resolver {
	if a == nil || a.runtime == nil {
		return nil
	}
	return a.runtime.resolver
}

func (a *providerBrowserApplication) Close() error {
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() { a.closeErr = a.shutdown() })
	return a.closeErr
}

func (a *providerBrowserApplication) shutdown() error {
	if a.runtime == nil {
		return browserapplication.ErrInvalidApplication
	}
	cleanupContext, cancel := context.WithTimeout(context.Background(), a.shutdownCleanup)
	defer cancel()
	var result error
	records, err := a.runtime.authority.ListOpen(cleanupContext)
	if err != nil {
		result = errors.Join(result, fmt.Errorf("list Provider Browser sessions for shutdown: %w", err))
	} else {
		now := a.clock.Now()
		for _, record := range records {
			if record.Allocation == nil || !browserRecordNeedsShutdownCleanup(record, now) {
				continue
			}
			if revokeErr := revokeProviderBrowserHandoff(cleanupContext, a.runtime.references, record, now); revokeErr != nil {
				result = errors.Join(result, revokeErr)
			}
			if cleanupErr := a.runtime.runtime.Cleanup(cleanupContext, record.Allocation.Receipt); cleanupErr != nil {
				result = errors.Join(result, fmt.Errorf("cleanup Provider Browser allocation: %w", cleanupErr))
			}
		}
	}
	return errors.Join(result, a.runtime.Close())
}

func revokeProviderBrowserHandoff(ctx context.Context, references browserreference.Store, record providerbrowser.Record, now time.Time) error {
	if record.Handoff != nil {
		if err := references.Revoke(ctx, record.Handoff.InternalEndpointReference, now); err != nil && !errors.Is(err, browserreference.ErrNotFound) {
			return fmt.Errorf("revoke Provider Browser handoff: %w", err)
		}
		return nil
	}
	if record.Status != providerbrowser.StatusRunning {
		return nil
	}
	registration, err := references.FindRunning(ctx, record)
	if errors.Is(err, browserreference.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find Provider Browser handoff for shutdown: %w", err)
	}
	if err := references.Revoke(ctx, registration.Reference, now); err != nil && !errors.Is(err, browserreference.ErrNotFound) {
		return fmt.Errorf("revoke Provider Browser handoff: %w", err)
	}
	return nil
}

func browserRecordNeedsShutdownCleanup(record providerbrowser.Record, now time.Time) bool {
	switch record.Status {
	case providerbrowser.StatusSucceeded:
		return !now.Before(record.Request.ExpiresAt)
	case providerbrowser.StatusAccepted:
		return false
	default:
		return true
	}
}

// providerTerminalApplication owns development-only process composition around
// the otherwise provider-neutral session vertical. It is intentionally not a
// Gateway: no caller authorization, public listener, or capability
// advertisement is supplied here.
type providerTerminalApplication struct {
	vertical   *sessionapplication.Vertical
	resolver   *sessionreference.Resolver
	authority  session.CoordinationAuthority
	runtime    providerterminal.Runtime
	references sessionreference.Store
	clock      systemAdmissionClock

	shutdownCleanup time.Duration
	closeSession    func() error
	closeReferences func() error
	closeOnce       sync.Once
	closeErr        error
}

type providerTerminalHandoffRegistrar struct {
	registrar *sessionreference.Registrar
	store     sessionreference.Store
}

func (r providerTerminalHandoffRegistrar) RegisterHandoff(ctx context.Context, source session.Record) (session.EndpointEvidence, error) {
	if r.registrar == nil {
		return session.EndpointEvidence{}, sessionreference.ErrUnavailable
	}
	registration, err := r.registrar.Register(ctx, source)
	if err != nil {
		return session.EndpointEvidence{}, err
	}
	return registration.Evidence, nil
}

func (r providerTerminalHandoffRegistrar) RevokeHandoff(ctx context.Context, source session.Record, now time.Time) error {
	return sessionreference.RevokeSucceededHandoff(ctx, r.store, source, now)
}

func newProviderTerminalApplication(ctx context.Context, terminalConfig config.ProviderTerminalConfig, lifecycleApp *lifecycleapplication.Application, runtime *lifecycledocker.Driver) (*providerTerminalApplication, func() error, error) {
	if !terminalConfig.Enabled {
		return nil, noOpProviderClose, nil
	}
	if err := terminalConfig.Validate(); err != nil {
		return nil, noOpProviderClose, fmt.Errorf("validate Provider terminal configuration: %w", err)
	}
	if lifecycleApp == nil || runtime == nil {
		return nil, noOpProviderClose, errors.New("Provider terminal requires a composed Docker lifecycle runtime")
	}
	sessions, err := sessionfile.NewRepository(terminalConfig.SessionRepositoryFile)
	if err != nil {
		return nil, noOpProviderClose, fmt.Errorf("open Provider terminal session repository: %w", err)
	}
	references, err := sessionreferencefile.NewRegistry(terminalConfig.ReferenceRegistryFile)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("open Provider terminal reference registry: %w", err), sessions.Close())
	}
	terminalRuntime, err := lifecycledocker.NewTerminalRuntime(runtime, lifecycledocker.TerminalOptions{
		BrokerPath: terminalConfig.BrokerPath, ShellPath: terminalConfig.ShellPath,
		MaxSessionsPerSandbox: terminalConfig.MaxSessionsPerSandbox, MaxSessionsPerController: terminalConfig.MaxSessionsPerController,
		Clock: systemAdmissionClock{},
	})
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("construct Provider Docker terminal runtime: %w", err), references.Close(), sessions.Close())
	}
	registrar, err := sessionreference.NewRegistrar(references, systemAdmissionClock{}, nil)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("construct Provider terminal handoff registrar: %w", err), references.Close(), sessions.Close())
	}
	handoffLifecycle := providerTerminalHandoffRegistrar{registrar: registrar, store: references}
	vertical, err := sessionapplication.NewVerticalWithHandoffLifecycle(
		sessions, terminalRuntime, lifecycleApp,
		sessionapplication.TerminalProfile{RuntimeProfileID: terminalConfig.RuntimeProfileID, CapabilityProfileID: terminalConfig.CapabilityProfileID, WorkingDirectory: "/workspace"},
		handoffLifecycle, handoffLifecycle, systemAdmissionClock{},
	)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("construct Provider terminal application: %w", err), references.Close(), sessions.Close())
	}
	resolver, err := sessionreference.NewResolver(references, sessions, terminalRuntime, systemAdmissionClock{})
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("construct Provider terminal resolver: %w", err), references.Close(), sessions.Close())
	}
	application := &providerTerminalApplication{
		vertical: vertical, resolver: resolver, authority: sessions, runtime: terminalRuntime, references: references, clock: systemAdmissionClock{},
		shutdownCleanup: time.Duration(terminalConfig.ShutdownCleanupSeconds) * time.Second,
		closeSession:    sessions.Close, closeReferences: references.Close,
	}
	if _, err := application.vertical.Recover(ctx); err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("recover Provider terminal sessions: %w", err), application.Close())
	}
	return application, application.Close, nil
}

func (a *providerTerminalApplication) Open(ctx context.Context, request session.OpenRequest) (sessionapplication.Operation, error) {
	if a == nil || a.vertical == nil {
		return sessionapplication.Operation{}, sessionapplication.ErrInvalidApplication
	}
	return a.vertical.Open(ctx, request)
}

func (a *providerTerminalApplication) GetHandoff(ctx context.Context, operationID string) (sessionapplication.Handoff, error) {
	if a == nil || a.vertical == nil {
		return sessionapplication.Handoff{}, sessionapplication.ErrInvalidApplication
	}
	return a.vertical.GetHandoff(ctx, operationID)
}

func (a *providerTerminalApplication) GetOperation(ctx context.Context, operationID string) (sessionapplication.Operation, error) {
	if a == nil || a.vertical == nil {
		return sessionapplication.Operation{}, sessionapplication.ErrInvalidApplication
	}
	return a.vertical.GetOperation(ctx, operationID)
}

func (a *providerTerminalApplication) CloseRuntimeSession(ctx context.Context, request session.CloseRequest) (sessionapplication.Operation, error) {
	if a == nil || a.vertical == nil {
		return sessionapplication.Operation{}, sessionapplication.ErrInvalidApplication
	}
	return a.vertical.CloseRuntimeSession(ctx, request)
}

func (a *providerTerminalApplication) ConnectRuntimeSession(ctx context.Context, requested sessionapplication.Handoff) (providerterminal.Stream, error) {
	if a == nil || a.vertical == nil || a.resolver == nil {
		return nil, providerapi.ErrRuntimeSessionConnectUnavailable
	}
	retained, err := a.vertical.GetHandoff(ctx, requested.OperationID)
	if err != nil {
		return nil, mapProviderTerminalConnectError(err)
	}
	if !sameProviderTerminalHandoff(retained, requested) {
		return nil, providerapi.ErrRuntimeSessionConnectConflict
	}
	endpoint, err := a.resolver.Resolve(ctx, requested.InternalEndpointReference)
	if err != nil {
		return nil, mapProviderTerminalConnectError(err)
	}
	if endpoint.Reference != requested.InternalEndpointReference || endpoint.SandboxID != requested.SandboxID ||
		endpoint.RuntimeSessionID != requested.RuntimeSessionID || endpoint.CapabilityProfileID != requested.CapabilityProfileID ||
		endpoint.ConnectionGeneration != requested.ConnectionGeneration || !endpoint.ExpiresAt.Equal(requested.ExpiresAt) || endpoint.Dial == nil {
		return nil, providerapi.ErrRuntimeSessionConnectConflict
	}
	stream, err := endpoint.Dial(ctx)
	if err != nil {
		return nil, mapProviderTerminalConnectError(err)
	}
	if stream == nil {
		return nil, providerapi.ErrRuntimeSessionConnectUnavailable
	}
	return stream, nil
}

func sameProviderTerminalHandoff(left, right sessionapplication.Handoff) bool {
	return left.OperationID == right.OperationID && left.AttemptID == right.AttemptID && left.FencingToken == right.FencingToken &&
		left.SandboxID == right.SandboxID && left.RuntimeSessionID == right.RuntimeSessionID && left.RuntimeType == right.RuntimeType &&
		left.CapabilityProfileID == right.CapabilityProfileID && left.Protocol == right.Protocol &&
		left.InternalEndpointReference == right.InternalEndpointReference && left.ConnectionGeneration == right.ConnectionGeneration &&
		left.ExpiresAt.Equal(right.ExpiresAt)
}

func mapProviderTerminalConnectError(err error) error {
	switch {
	case errors.Is(err, session.ErrNotFound), errors.Is(err, session.ErrHandoffUnavailable), errors.Is(err, sessionreference.ErrNotFound):
		return providerapi.ErrRuntimeSessionConnectUnknown
	case errors.Is(err, session.ErrHandoffExpired), errors.Is(err, sessionreference.ErrExpired), errors.Is(err, sessionreference.ErrRevoked), errors.Is(err, providerterminal.ErrTerminalExpired):
		return providerapi.ErrRuntimeSessionConnectGone
	case errors.Is(err, session.ErrConflict), errors.Is(err, session.ErrGenerationConflict), errors.Is(err, session.ErrStaleFencingToken),
		errors.Is(err, sessionreference.ErrConflict), errors.Is(err, sessionreference.ErrStale), errors.Is(err, providerterminal.ErrTerminalConflict):
		return providerapi.ErrRuntimeSessionConnectConflict
	case errors.Is(err, providerterminal.ErrTerminalCapacity):
		return providerapi.ErrRuntimeSessionConnectCapacity
	case errors.Is(err, session.ErrCapabilityUnsupported), errors.Is(err, providerterminal.ErrTerminalUnsupported):
		return providerapi.ErrRuntimeSessionConnectUnsupported
	default:
		return providerapi.ErrRuntimeSessionConnectUnavailable
	}
}

// Close runs after server.RunE has stopped the Provider listener. It revokes
// any registered running handoff before identity-bound broker cleanup, so a
// concurrent resolver cannot attach while the terminal is being removed.
func (a *providerTerminalApplication) Close() error {
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() {
		a.closeErr = a.shutdown()
	})
	return a.closeErr
}

func (a *providerTerminalApplication) shutdown() error {
	var result error
	cleanupContext, cancel := context.WithTimeout(context.Background(), a.shutdownCleanup)
	defer cancel()
	if a.authority == nil || a.runtime == nil || a.references == nil || a.clock.Now().IsZero() {
		result = errors.Join(result, sessionapplication.ErrInvalidApplication)
	} else {
		records, err := a.authority.ListOpen(cleanupContext)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("list Provider terminal sessions for shutdown: %w", err))
		} else {
			for _, record := range records {
				if record.Status != session.StatusRunning || record.Allocation == nil {
					continue
				}
				registration, findErr := a.references.FindRunning(cleanupContext, record)
				if findErr == nil {
					if revokeErr := a.references.Revoke(cleanupContext, registration.Reference, a.clock.Now()); revokeErr != nil {
						result = errors.Join(result, fmt.Errorf("revoke Provider terminal handoff: %w", revokeErr))
					}
				} else if !errors.Is(findErr, sessionreference.ErrNotFound) {
					result = errors.Join(result, fmt.Errorf("find Provider terminal handoff for shutdown: %w", findErr))
				}
				if cleanupErr := a.runtime.Cleanup(cleanupContext, providerTerminalReceipt(record.Allocation.Receipt)); cleanupErr != nil {
					result = errors.Join(result, fmt.Errorf("cleanup Provider terminal allocation: %w", cleanupErr))
				}
			}
		}
	}
	if a.closeReferences != nil {
		result = errors.Join(result, a.closeReferences())
	}
	if a.closeSession != nil {
		result = errors.Join(result, a.closeSession())
	}
	return result
}

func providerTerminalReceipt(receipt session.AllocationReceipt) providerterminal.Receipt {
	return providerterminal.Receipt{
		Reference: providerterminal.Reference(receipt.Reference), SandboxID: receipt.SandboxID,
		RuntimeSessionID: receipt.RuntimeSessionID, OperationID: receipt.OperationID, AttemptID: receipt.AttemptID,
		FencingToken: receipt.FencingToken, ExpectedGeneration: receipt.ExpectedGeneration,
		ConnectionGeneration: receipt.ConnectionGeneration, AllocatedAt: receipt.AllocatedAt.UTC(), ExpiresAt: receipt.ExpiresAt.UTC(),
	}
}

func noOpProviderClose() error { return nil }

// systemAdmissionClock is chosen at the process composition boundary. The
// admission package still receives only its narrow Clock port.
type systemAdmissionClock struct{}

func (systemAdmissionClock) Now() time.Time { return time.Now().UTC() }

func newProviderProtectedTransportOptions(protectedConfig config.ProviderProtectedAdmissionConfig, providerRevisionID string, clock admission.Clock) (*providerapi.ProtectedTransportOptions, func() error, error) {
	if !protectedConfig.Enabled {
		return nil, noOpProviderClose, nil
	}
	authority, err := admission.NewAdmissionAuthority(protectedConfig.Issuer, providerRevisionID, protectedConfig.ProviderInstanceAudience)
	if err != nil {
		return nil, noOpProviderClose, fmt.Errorf("construct Provider admission authority: %w", err)
	}

	files := make([]admissionfile.TrustedKeyFile, len(protectedConfig.TrustedVerificationKeys))
	for index, key := range protectedConfig.TrustedVerificationKeys {
		files[index] = admissionfile.TrustedKeyFile{
			ID:        admission.KeyID(key.ID),
			Algorithm: admission.Algorithm(key.Algorithm),
			Path:      key.PublicKeyFile,
		}
	}
	keys, err := admissionfile.LoadTrustedKeySource(files)
	if err != nil {
		return nil, noOpProviderClose, fmt.Errorf("load Provider trusted verification keys: %w", err)
	}
	guard, err := admissionfile.NewGuard(protectedConfig.GuardStateFile, clock)
	if err != nil {
		return nil, noOpProviderClose, fmt.Errorf("open Provider admission guard: %w", err)
	}
	gate, err := admission.NewProtectedOperationGate(keys, authority, clock, guard)
	if err != nil {
		return nil, noOpProviderClose, errors.Join(fmt.Errorf("construct Provider admission gate: %w", err), guard.Close())
	}
	return &providerapi.ProtectedTransportOptions{Gate: gate}, guard.Close, nil
}

// providerCapabilityReadiness is the command-root dependency graph for the
// canonical coding/shell profile. A configured capability is not advertised
// until every node is backed by a composed application or adapter.
type providerCapabilityReadiness struct {
	ProtectedAdmission   bool
	MutationGuard        bool
	LifecyclePersistence bool
	RuntimeLifecycle     bool
	LifecycleControl     bool
	LeaseExpiry          bool
	LifecycleEventReads  bool
	StableMounts         bool
	ExecAcceptance       bool
	ExecExecutor         bool
	ExecCancellation     bool
	ExecResultRetention  bool
	ExecReconciliation   bool
	UsageCollection      bool
	TerminalAuthority    bool
	TerminalAllocator    bool
	OpaqueHandoff        bool
	TerminalControl      bool
	TerminalWebSocket    bool
	ArtifactAcceptance   bool
	OutputStaging        bool
	ContentChecks        bool
	RetainedEvidence     bool
	OperationAggregation bool
}

func (r providerCapabilityReadiness) missingDependencies() []string {
	checks := []struct {
		name  string
		ready bool
	}{
		{"protected mTLS/JWS admission", r.ProtectedAdmission},
		{"durable mutation guard", r.MutationGuard},
		{"lifecycle persistence", r.LifecyclePersistence},
		{"real runtime lifecycle adapter", r.RuntimeLifecycle},
		{"lifecycle control reconciliation", r.LifecycleControl},
		{"lease-expiry reconciliation", r.LeaseExpiry},
		{"bounded lifecycle event reads", r.LifecycleEventReads},
		{"stable /inputs,/workspace,/outputs,/tmp mounts", r.StableMounts},
		{"durable exec acceptance", r.ExecAcceptance},
		{"exec executor", r.ExecExecutor},
		{"exec cancellation", r.ExecCancellation},
		{"exec result retention", r.ExecResultRetention},
		{"exec reconciliation", r.ExecReconciliation},
		{"usage collection", r.UsageCollection},
		{"terminal authority", r.TerminalAuthority},
		{"terminal allocator", r.TerminalAllocator},
		{"opaque terminal handoff", r.OpaqueHandoff},
		{"runtime-session close control", r.TerminalControl},
		{"artifact acceptance", r.ArtifactAcceptance},
		{"real output staging", r.OutputStaging},
		{"bounded artifact content checks", r.ContentChecks},
		{"retained artifact/usage evidence", r.RetainedEvidence},
		{"operation-family aggregation", r.OperationAggregation},
	}
	missing := make([]string, 0)
	for _, check := range checks {
		if !check.ready {
			missing = append(missing, check.name)
		}
	}
	return missing
}

// newProviderCapabilitySource derives the immutable startup advertisement
// from the composed dependency graph. The optional argument keeps the helper
// useful for the pre-readiness empty snapshot tests; command startup always
// supplies the graph explicitly.
func newProviderCapabilitySource(capability config.ProviderCapabilityConfig, graph ...providerCapabilityReadiness) (*provider.StaticCapabilitySource, error) {
	if len(graph) > 1 {
		return nil, errors.New("construct Provider capability source: at most one readiness graph is allowed")
	}
	var readiness providerCapabilityReadiness
	if len(graph) == 1 {
		readiness = graph[0]
	}
	profiles := make([]provider.SnapshotRestoreProfile, len(capability.SnapshotRestoreProfiles))
	for index, profile := range capability.SnapshotRestoreProfiles {
		profiles[index] = provider.SnapshotRestoreProfile{
			ProfileID:    profile.ProfileID,
			Level:        provider.SnapshotLevel(profile.Level),
			SuiteID:      provider.CompatibilitySuiteID(profile.SuiteID),
			SuiteVersion: profile.SuiteVersion,
			SuiteDigest:  provider.SHA256Digest(profile.SuiteDigest),
		}
	}
	var capabilities []provider.Capability
	var runtimeProfiles []provider.RuntimeProfile
	if capability.CodingShellEnabled {
		if missing := readiness.missingDependencies(); len(missing) != 0 {
			return nil, fmt.Errorf("coding/shell profile enabled but dependency graph is incomplete: %s", strings.Join(missing, ", "))
		}
		capabilities = []provider.Capability{
			{ID: "sandbox.exec", Versions: []string{config.ProviderCodingShellCapabilityVersion}, Profiles: []string{config.ProviderCodingShellExecProfileID}},
			{ID: "sandbox.terminal", Versions: []string{config.ProviderCodingShellCapabilityVersion}, Profiles: []string{config.ProviderCodingShellTerminalProfileID}},
			{ID: config.ProviderLifecycleControlCapabilityID, Versions: []string{config.ProviderCodingShellCapabilityVersion}, Profiles: []string{config.ProviderLifecycleControlProfileID}},
			{ID: config.ProviderTerminalControlCapabilityID, Versions: []string{config.ProviderCodingShellCapabilityVersion}, Profiles: []string{config.ProviderTerminalControlProfileID}},
		}
		capabilityProfiles := []string{config.ProviderCodingShellExecProfileID, config.ProviderCodingShellTerminalProfileID, config.ProviderLifecycleControlProfileID, config.ProviderTerminalControlProfileID}
		if readiness.TerminalWebSocket {
			capabilities = append(capabilities, provider.Capability{
				ID: config.ProviderTerminalConnectCapabilityID, Versions: []string{config.ProviderCodingShellCapabilityVersion}, Profiles: []string{config.ProviderTerminalConnectProfileID},
			})
			capabilityProfiles = append(capabilityProfiles, config.ProviderTerminalConnectProfileID)
		}
		runtimeProfiles = []provider.RuntimeProfile{{
			ID:                   config.ProviderCodingShellRuntimeProfileID,
			IsolationClass:       "container",
			RuntimeClassName:     config.ProviderCodingShellRuntimeClassName,
			Architecture:         []string{config.EffectiveCodingArchitecture(capability.CodingArchitecture)},
			CapabilityProfileIDs: capabilityProfiles,
		}}
	}
	snapshot, err := provider.NewCapabilitySnapshotWithAdvertisements(capability.ProviderRevisionID, provider.Limits{
		MaxCPUMillis:             capability.Limits.MaxCPUMillis,
		MaxMemoryBytes:           capability.Limits.MaxMemoryBytes,
		MaxEphemeralStorageBytes: capability.Limits.MaxEphemeralStorageBytes,
		MaxWorkspaceBytes:        cloneOptionalInt64(capability.Limits.MaxWorkspaceBytes),
		MaxGPUCount:              cloneOptionalInt64(capability.Limits.MaxGPUCount),
		MaxLeaseSeconds:          capability.Limits.MaxLeaseSeconds,
		MaxExecSeconds:           capability.Limits.MaxExecSeconds,
	}, capabilities, runtimeProfiles, profiles)
	if err != nil {
		return nil, fmt.Errorf("construct Provider capability snapshot: %w", err)
	}
	source, err := provider.NewStaticCapabilitySource(snapshot)
	if err != nil {
		return nil, fmt.Errorf("construct Provider capability source: %w", err)
	}
	return source, nil
}

func cloneOptionalInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func validateServeConfiguration(application *config.ApplicationConfig, serverConfig *config.ServerConfig, runtimeConfig *config.RuntimeConfig, repositoryConfig *config.RepositoryConfig) error {
	if application == nil || serverConfig == nil || runtimeConfig == nil || repositoryConfig == nil {
		return errors.New("application, server, runtime, and repository configuration are required")
	}
	if err := serverConfig.Provider.Validate(); err != nil {
		return fmt.Errorf("validate Provider configuration: %w", err)
	}
	if serverConfig.Provider.Transport.Enabled && serverConfig.API.Port == serverConfig.Provider.Transport.Address.Port {
		return errors.New("server.api and server.provider transport must use different ports")
	}
	if application.Mode == config.ApplicationProductionMode && runtimeConfig.Driver == config.RuntimeFakeDriver {
		return errors.New("production mode requires a real runtime driver")
	}
	if application.Mode == config.ApplicationProductionMode && runtimeConfig.Driver == config.RuntimeAppleContainerDriver {
		return errors.New("production mode rejects development-only runtime.driver=\"apple_container\" (ADR 0047)")
	}
	if application.Mode == config.ApplicationProductionMode && repositoryConfig.Driver == config.RepositoryMemoryDriver {
		return errors.New("production mode requires a persistent repository")
	}
	if application.Mode == config.ApplicationProductionMode && (serverConfig.Provider.Lifecycle.Enabled || serverConfig.Provider.Exec.Enabled || serverConfig.Provider.Terminal.Enabled || serverConfig.Provider.Artifact.Enabled || serverConfig.Provider.Usage.Enabled || serverConfig.Provider.Browser.Enabled) {
		return errors.New("production mode rejects Provider lifecycle, exec, terminal, artifact, usage, and Browser drivers until production-capable adapters pass their release gates")
	}
	if runtimeConfig.Driver == config.RuntimeDockerDriver && repositoryConfig.Driver == config.RepositoryMemoryDriver {
		return errors.New("docker runtime requires a persistent repository")
	}
	if err := validateWorkspaceStorageTopology(application, runtimeConfig, repositoryConfig); err != nil {
		return err
	}
	if application.Mode == config.ApplicationProductionMode {
		if !isLoopbackHost(serverConfig.API.Host) {
			return errors.New("production mode requires server.api.host to be a loopback address until API authentication is implemented")
		}
		if runtimeConfig.Driver == config.RuntimeDockerDriver {
			if !isSHA256PinnedImage(runtimeConfig.Docker.Image) {
				return errors.New("production mode requires runtime.docker.image pinned by sha256 digest")
			}
			effectiveHost, _ := dockerdriver.ResolveEffectiveDockerHost(runtimeConfig.Docker.Host, true)
			if err := validateProductionDockerHost(effectiveHost); err != nil {
				return err
			}
		}
	}
	return nil
}

func isSHA256PinnedImage(image string) bool {
	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return false
	}
	digested, ok := named.(reference.Digested)
	return ok && digested.Digest().Algorithm() == digest.SHA256 && digested.Digest().Validate() == nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateProductionDockerHost(configuredHost string) error {
	host := configuredHost
	if host == "" {
		host = os.Getenv("DOCKER_HOST")
	}
	if host == "" || strings.HasPrefix(host, "unix://") {
		return nil
	}
	if strings.HasPrefix(host, "https://") || strings.HasPrefix(host, "ssh://") {
		return nil
	}
	if strings.HasPrefix(host, "tcp://") && os.Getenv("DOCKER_TLS_VERIFY") != "" && os.Getenv("DOCKER_CERT_PATH") != "" {
		return nil
	}
	return fmt.Errorf("production mode rejects Docker host %q without an authenticated encrypted transport", host)
}

func newRuntimeDriver(ctx context.Context, runtimeConfig *config.RuntimeConfig) (instance.Driver, func() error, error) {
	return newRuntimeDriverForMode(ctx, runtimeConfig, false)
}

func newRuntimeDriverForMode(ctx context.Context, runtimeConfig *config.RuntimeConfig, productionMode bool) (instance.Driver, func() error, error) {
	if runtimeConfig == nil {
		return nil, nil, errors.New("runtime config is required")
	}
	switch runtimeConfig.Driver {
	case config.RuntimeFakeDriver:
		drv := fake.NewDriver()
		drv.SetProjectedMountPath(runtimeConfig.Docker.EffectiveProjectedMountPath())
		drv.SetProjectedWritable(runtimeConfig.Docker.ProjectedTmpfsBytes > 0)
		return drv, func() error { return nil }, nil
	case config.RuntimeDockerDriver:
		cfg := runtimeConfig.Docker
		driver, err := dockerdriver.New(ctx, dockerdriver.Options{
			Host:                    cfg.Host,
			OCIRuntime:              cfg.OCIRuntime,
			Image:                   cfg.Image,
			PullPolicy:              dockerdriver.PullPolicy(cfg.PullPolicy),
			MemoryBytes:             cfg.MemoryBytes,
			NanoCPUs:                cfg.NanoCPUs,
			PidsLimit:               cfg.PidsLimit,
			OperationTimeoutSeconds: cfg.OperationTimeoutSeconds,
			PullTimeoutSeconds:      cfg.PullTimeoutSeconds,
			StopTimeoutSeconds:      cfg.StopTimeoutSeconds,
			User:                    cfg.User,
			Command:                 append([]string(nil), cfg.Command...),
			Namespace:               cfg.Namespace,
			ControllerID:            cfg.ControllerID,
			ProjectedTmpfsBytes:     cfg.ProjectedTmpfsBytes,
			ProjectedMountPath:      cfg.EffectiveProjectedMountPath(),
		},
			dockerdriver.WithExecBrokerBinary(cfg.ExecBrokerBinary),
			dockerdriver.WithProductionMode(productionMode),
			dockerdriver.WithAutoDetectSocket(cfg.EffectiveAutoDetectSocket()),
		)
		if err != nil {
			return nil, nil, err
		}
		return driver, driver.Close, nil
	case config.RuntimeAppleContainerDriver:
		if productionMode {
			return nil, nil, errors.New("production mode rejects development-only runtime.driver=\"apple_container\" (ADR 0047)")
		}
		cfg := runtimeConfig.AppleContainer
		driver, err := applecontainer.New(ctx, applecontainer.Config{
			BinaryPath:              cfg.BinaryPath,
			Image:                   cfg.Image,
			PullPolicy:              applecontainer.PullPolicy(cfg.PullPolicy),
			CPUs:                    cfg.CPUs,
			MemoryBytes:             cfg.MemoryBytes,
			PIDsLimit:               cfg.PidsLimit,
			User:                    cfg.User,
			Command:                 append([]string(nil), cfg.Command...),
			Arch:                    cfg.Arch,
			Rosetta:                 cfg.Rosetta,
			Namespace:               cfg.Namespace,
			ControllerID:            cfg.ControllerID,
			ProjectedTmpfsBytes:     cfg.ProjectedTmpfsBytes,
			ProjectedMountPath:      cfg.EffectiveProjectedMountPath(),
			ProjectedBackingRoot:    cfg.ProjectedBackingRoot,
			SlotShimBinary:          cfg.SlotShimBinary,
			ExecBrokerBinary:        cfg.ExecBrokerBinary,
			NetworkMode:             cfg.NetworkMode,
			OperationTimeoutSeconds: cfg.OperationTimeoutSeconds,
			PullTimeoutSeconds:      cfg.PullTimeoutSeconds,
			StopTimeoutSeconds:      cfg.StopTimeoutSeconds,
		})
		if err != nil {
			return nil, nil, err
		}
		return driver, driver.Close, nil
	default:
		return nil, nil, errors.New("unsupported runtime driver")
	}
}

func newInstanceRepository(repositoryConfig *config.RepositoryConfig) (instance.Repository, error) {
	if repositoryConfig == nil {
		return nil, errors.New("repository config is required")
	}
	switch repositoryConfig.Driver {
	case config.RepositoryMemoryDriver:
		return memory.NewRepository(), nil
	case config.RepositoryFileDriver:
		repository, err := instancefile.NewRepository(repositoryConfig.File.Path)
		if err != nil {
			return nil, fmt.Errorf("open instance repository: %w", err)
		}
		return repository, nil
	default:
		return nil, errors.New("unsupported repository driver")
	}
}

func init() {
	rootCmd.AddCommand(serveCmd)
}
