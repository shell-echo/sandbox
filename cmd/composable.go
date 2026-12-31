package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/blocks"
	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/driver/applecontainer"
	dockerdriver "github.com/shell-echo/sandbox/driver/docker"
	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/egress"
	"github.com/shell-echo/sandbox/internal/composable/gateway"
	"github.com/shell-echo/sandbox/internal/composable/live"
	"github.com/shell-echo/sandbox/internal/composable/recording"
	"github.com/shell-echo/sandbox/internal/composable/uds"
	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/slottransport"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/internal/warmpool"
	"github.com/shell-echo/sandbox/profiles"
	"github.com/shell-echo/sandbox/server"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
	"github.com/shell-echo/sandbox/storage/workspace"
)

type composableAssembly struct {
	auth            *middleware.LocalAuthenticator
	deps            *router.ComposableDeps
	allocator       *composable.DualSlotAllocator
	gateway         server.Server
	gatewaySrv      *gateway.Server
	live            server.Server
	liveSrv         *live.Server
	recordingSvc    *recording.Service
	platformMetrics *telemetry.PlatformMetricsRecorder
	reload          func(ctx context.Context) error
	reloadFleetAuth func() error
}

type composableTelemetryDeps struct {
	runtimeMetrics *telemetry.RuntimeMetricsRecorder
	egressMetrics  *telemetry.EgressMetricsRecorder
}

func noOpComposableClose() error { return nil }

// validateProductionComposablePrecheck enforces fail-closed production checks
// BEFORE runtime drivers, workspace registries, or instance recovery mutate
// local state (P0/P1 pre-mutation guard).
func validateProductionComposablePrecheck(
	appCfg *config.ApplicationConfig,
	repoCfg *config.RepositoryConfig,
	compCfg *config.ComposableConfig,
	capsCfg map[string]config.CapabilityConfig,
) error {
	if appCfg == nil || appCfg.Mode != config.ApplicationProductionMode {
		return nil
	}
	if compCfg != nil && (compCfg.Enabled || compCfg.Gateway.Enabled || compCfg.Gateway.SlotShimBinary != "" || compCfg.EgressGateway.Enabled || compCfg.Live.Enabled || compCfg.Recording.Enabled || compCfg.Recording.StorageDir != "" || compCfg.Quota.Enabled || compCfg.Metering.Enabled || compCfg.Hibernation.Enabled || compCfg.Erasure.Enabled || compCfg.BlocksDir != "" || compCfg.PluginsDir != "" || len(compCfg.EnabledPlugins) > 0 || len(compCfg.NetworkPolicies) > 0 || compCfg.UDS.EgressSocketRoot != "" || compCfg.UDS.EgressBridgeBinary != "" || compCfg.UDS.EgressBridgePort != 0 || (compCfg.FrameCapture.Enabled != nil && *compCfg.FrameCapture.Enabled)) {
		return errors.New("production mode rejects Local Composable / Web IDE / Live / Egress / plugin runtime until production release gates pass")
	}
	for id, capCfg := range capsCfg {
		if capCfg.Enabled != nil && *capCfg.Enabled {
			return fmt.Errorf("production mode rejects enabled local capability %q until production release gates pass", id)
		}
	}
	if repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
		storePath := filepath.Clean(repoCfg.File.Path) + ".composable-state.json"
		exists, probeErr := probeComposableStateFile(storePath)
		if probeErr != nil {
			return fmt.Errorf("production mode failed to verify absence of local composable state: %w", probeErr)
		}
		if exists {
			return errors.New("production mode detected persisted local composable state; clean up outside production before startup")
		}
	}
	return nil
}

func newComposableRuntime(
	ctx context.Context,
	appCfg *config.ApplicationConfig,
	serverCfg *config.ServerConfig,
	runtimeCfg *config.RuntimeConfig,
	repoCfg *config.RepositoryConfig,
	deployCfg *config.DeploymentConfig,
	deployExplicit map[string]bool,
	capsCfg map[string]config.CapabilityConfig,
	compCfg *config.ComposableConfig,
	runtimeDriver instance.Driver,
	wsCoordinator instance.WorkspaceCoordinator,
) (*composableAssembly, func() error, error) {
	return newComposableRuntimeWithTelemetry(
		ctx,
		appCfg,
		serverCfg,
		runtimeCfg,
		repoCfg,
		deployCfg,
		deployExplicit,
		capsCfg,
		compCfg,
		runtimeDriver,
		wsCoordinator,
		composableTelemetryDeps{},
	)
}

func newComposableRuntimeWithTelemetry(
	ctx context.Context,
	appCfg *config.ApplicationConfig,
	serverCfg *config.ServerConfig,
	runtimeCfg *config.RuntimeConfig,
	repoCfg *config.RepositoryConfig,
	deployCfg *config.DeploymentConfig,
	deployExplicit map[string]bool,
	capsCfg map[string]config.CapabilityConfig,
	compCfg *config.ComposableConfig,
	runtimeDriver instance.Driver,
	wsCoordinator instance.WorkspaceCoordinator,
	telDeps composableTelemetryDeps,
) (*composableAssembly, func() error, error) {
	var localAuth *middleware.LocalAuthenticator
	if serverCfg != nil && serverCfg.APIAuth.Mode == config.LocalAPIAuthBearerFile {
		auth, err := middleware.LoadLocalAuthenticator(serverCfg.APIAuth.CredentialsFile)
		if err != nil {
			return nil, noOpComposableClose, err
		}
		localAuth = auth
	}

	storePath := ""
	if repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
		storePath = filepath.Clean(repoCfg.File.Path) + ".composable-state.json"
	}

	// Phase 1 fail-closed production guard (P1-G, P0-01): evaluate BEFORE any
	// historical recovery so production mode never performs unapproved Local
	// Composable container/filesystem mutations at startup. Also verify no
	// persisted WorkspaceSessions or live composable/warm Docker containers remain.
	if appCfg != nil && appCfg.Mode == config.ApplicationProductionMode {
		if err := validateProductionComposablePrecheck(appCfg, repoCfg, compCfg, capsCfg); err != nil {
			return nil, noOpComposableClose, err
		}
		if wsMgr, ok := wsCoordinator.(*workspace.Manager); ok && wsMgr != nil {
			if sessions := wsMgr.Registry().ListSessions(); len(sessions) > 0 {
				return nil, noOpComposableClose, fmt.Errorf("production mode detected %d persisted local composable workspace session(s); clean up outside production before startup", len(sessions))
			}
		}
		if dockerDrv, ok := runtimeDriver.(*dockerdriver.Driver); ok && dockerDrv != nil {
			compSlots, err := dockerDrv.ListComposableSlots(ctx)
			if err != nil {
				return nil, noOpComposableClose, fmt.Errorf("production mode failed to verify absence of composable containers: %w", err)
			}
			warmSlots, err := dockerDrv.ListWarmIdleSlots(ctx)
			if err != nil {
				return nil, noOpComposableClose, fmt.Errorf("production mode failed to verify absence of warm-idle containers: %w", err)
			}
			if len(compSlots) > 0 || len(warmSlots) > 0 {
				return nil, noOpComposableClose, fmt.Errorf("production mode detected %d leftover local composable/warm container(s); clean up outside production before startup", len(compSlots)+len(warmSlots))
			}
		}
		return &composableAssembly{auth: localAuth}, noOpComposableClose, nil
	}

	if compCfg == nil || !compCfg.Enabled {
		// P0-6 / P0-01: Even when Composable is disabled across a restart, probe
		// strictly with Lstat; any non-ErrNotExist/symlink error fails closed, and
		// any present historical store runs controlled recovery & teardown.
		if storePath != "" {
			exists, probeErr := probeComposableStateFile(storePath)
			if probeErr != nil {
				return nil, noOpComposableClose, fmt.Errorf("probe historical composable state while disabled: %w", probeErr)
			}
			if exists {
				if err := recoverDisabledComposableState(ctx, storePath, compCfg, runtimeDriver, wsCoordinator); err != nil {
					return nil, noOpComposableClose, fmt.Errorf("recover historical composable state while disabled: %w", err)
				}
			}
		}
		return &composableAssembly{auth: localAuth}, noOpComposableClose, nil
	}

	// P0-03: Enabling Composable or Web IDE requires full Local control-plane auth
	// covering both /instances and /composable.
	if localAuth == nil {
		return nil, noOpComposableClose, errors.New("composable.enabled requires server.api_auth.mode=\"bearer_file\" with a valid credentials_file")
	}

	// P1-05: When POSIX workspace storage is active, verify Composable's unified
	// workload user matches runtime.docker.user so directory initialization aligns.
	if runtimeCfg != nil && runtimeCfg.Driver == config.RuntimeDockerDriver &&
		runtimeCfg.Docker.WorkspaceStorage.EffectiveMode() == config.WorkspaceStoragePOSIX &&
		compCfg.DefaultWorkloadUser != runtimeCfg.Docker.User {
		return nil, noOpComposableClose, fmt.Errorf("composable.default_workload_user %q must match runtime.docker.user %q when workspace_storage.mode=\"posix\"",
			compCfg.DefaultWorkloadUser, runtimeCfg.Docker.User)
	}

	reloadConfigPath := strings.TrimSpace(configPath)
	if reloadConfigPath == "" {
		reloadConfigPath = strings.TrimSpace(config.LoadedConfigPath())
	}
	compileRegistry := func(loadCtx context.Context, reloadFromDisk bool) (*composable.Registry, error) {
		effectiveCaps := capsCfg
		effectiveEnabledPlugins := compCfg.EnabledPlugins
		if reloadFromDisk && reloadConfigPath != "" {
			info, statErr := os.Lstat(reloadConfigPath)
			if statErr != nil {
				return nil, fmt.Errorf("%w: stat config file: %v", composable.ErrInvalidRegistry, statErr)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 1<<20 {
				return nil, fmt.Errorf("%w: config file must be a bounded regular file", composable.ErrInvalidRegistry)
			}
			rawTOML, readErr := os.ReadFile(reloadConfigPath)
			if readErr != nil {
				return nil, fmt.Errorf("%w: read config file: %v", composable.ErrInvalidRegistry, readErr)
			}
			reloadedPlugins, pErr := config.ParseComposableEnabledPluginsTOML(rawTOML)
			if pErr != nil {
				return nil, fmt.Errorf("%w: %v", composable.ErrInvalidRegistry, pErr)
			}
			reloadedCaps, cErr := config.ParseCapabilitiesTOML(rawTOML)
			if cErr != nil {
				return nil, fmt.Errorf("%w: %v", composable.ErrInvalidRegistry, cErr)
			}
			effectiveEnabledPlugins = reloadedPlugins
			effectiveCaps = reloadedCaps
		}
		var blockReg *blocks.Registry
		if compCfg.BlocksDir != "" {
			loaded, err := blocks.LoadDir(loadCtx, compCfg.BlocksDir)
			if err != nil {
				return nil, fmt.Errorf("%w: load composable blocks_dir: %v", composable.ErrInvalidRegistry, err)
			}
			blockReg = loaded
		}
		var pluginCat *capabilities.Catalog
		if compCfg.PluginsDir != "" {
			loaded, err := capabilities.LoadDir(loadCtx, compCfg.PluginsDir)
			if err != nil {
				return nil, fmt.Errorf("%w: load composable plugins_dir: %v", composable.ErrInvalidRegistry, err)
			}
			pluginCat = loaded
		}
		var legacyWP config.WarmPoolConfig
		if deployCfg != nil {
			legacyWP = deployCfg.WarmPool
		}
		projectedMountPath := deriveEffectiveProjectedMountPath(runtimeCfg)
		policy := composable.PolicyFromConfig(compCfg)
		policy.AllowProjectedMountPath(projectedMountPath)
		return composable.Compile(composable.CompileInput{
			Overrides:              effectiveCaps,
			LegacyWarmPool:         legacyWP,
			LegacyWarmPoolExplicit: deployExplicit,
			Blocks:                 blockReg,
			Plugins:                pluginCat,
			EnabledPlugins:         effectiveEnabledPlugins,
			Policy:                 policy,
		})
	}

	reg, err := compileRegistry(ctx, false)
	if err != nil {
		return nil, noOpComposableClose, fmt.Errorf("compile capability registry: %w", err)
	}

	needWeb := reg.HasEnabledWebCapabilities() || compCfg.Gateway.Enabled
	gatewayTransport := compCfg.Gateway.EffectiveTransport()
	useExecMux := needWeb && gatewayTransport == config.GatewayTransportDockerExecMux
	needUDS := (reg.HasEnabledUDSCapabilities() || compCfg.Gateway.Enabled) && !useExecMux

	if reg.HasEnabledWebCapabilities() && !compCfg.Gateway.Enabled {
		return nil, noOpComposableClose, errors.New("enabled web capabilities (vscode/jupyter) require composable.gateway.enabled=true")
	}

	dockerDrv, isDocker := runtimeDriver.(*dockerdriver.Driver)
	appleDrv, isApple := runtimeDriver.(*applecontainer.Driver)
	var udsMgr *uds.DirManager
	var slotShimHostPath string
	var execMuxTransport *slottransport.ExecMuxTransport
	closeExecMux := func() error {
		if execMuxTransport != nil {
			return execMuxTransport.Close()
		}
		return nil
	}
	assemblyCommitted := false
	defer func() {
		if !assemblyCommitted {
			_ = closeExecMux()
		}
	}()

	if compCfg.Live.Enabled && serverCfg != nil {
		if compCfg.Live.Port == serverCfg.API.Port {
			return nil, noOpComposableClose, errors.New("composable.live.port must differ from server.api.port")
		}
		if serverCfg.Provider.Transport.Enabled && compCfg.Live.Port == serverCfg.Provider.Transport.Address.Port {
			return nil, noOpComposableClose, errors.New("composable.live.port must differ from server.provider port")
		}
	}

	if (needWeb || needUDS) && serverCfg != nil {
		if compCfg.Gateway.Port == serverCfg.API.Port {
			return nil, noOpComposableClose, errors.New("composable.gateway.port must differ from server.api.port for origin isolation")
		}
		if serverCfg.Provider.Transport.Enabled && compCfg.Gateway.Port == serverCfg.Provider.Transport.Address.Port {
			return nil, noOpComposableClose, errors.New("composable.gateway.port must differ from server.provider port")
		}
	}

	if useExecMux {
		if !isDocker && !isApple {
			return nil, noOpComposableClose, errors.New("composable gateway docker_exec_mux transport requires runtime.driver=\"docker\" or \"apple_container\"")
		}
		if strings.TrimSpace(compCfg.Gateway.SlotShimBinary) == "" {
			return nil, noOpComposableClose, errors.New("composable.gateway.slot_shim_binary is required when composable.gateway.transport=\"docker_exec_mux\"")
		}
		if err := egress.ValidateBridgeBinaryELF(compCfg.Gateway.SlotShimBinary); err != nil {
			return nil, noOpComposableClose, fmt.Errorf("validate composable gateway slot_shim_binary: %w", err)
		}
		slotShimHostPath = compCfg.Gateway.SlotShimBinary
		// If socket_root is still configured after migrating from linux_uds to
		// docker_exec_mux, keep DirManager initialized so Recover() can tear
		// down and remove historical SocketRelDir directories cleanly.
		if compCfg.UDS.SocketRoot != "" {
			if err := validateSocketRootNonOverlap(compCfg.UDS.SocketRoot, repoCfg, runtimeCfg); err != nil {
				return nil, noOpComposableClose, err
			}
			udsMgr, err = uds.NewDirManager(compCfg.UDS.SocketRoot, compCfg.DefaultWorkloadUser)
			if err != nil {
				return nil, noOpComposableClose, err
			}
		}
		// Reserve headroom for http.Transport's 16 idle keep-alive connections
		// in addition to MaxConnectionsPerSlot WebSockets so keep-alive pooling
		// cannot starve WebSocket upgrades under low MaxConnectionsPerSlot values.
		maxMuxStreams := compCfg.Gateway.MaxConnectionsPerSlot + 16
		if maxMuxStreams < 32 {
			maxMuxStreams = 32
		}
		if maxMuxStreams > 256 {
			maxMuxStreams = 256
		}
		execMuxTransport, err = slottransport.NewExecMuxTransport(slottransport.ExecMuxConfig{
			Opener: func(openCtx context.Context, ep slottransport.Target) (io.ReadWriteCloser, error) {
				if isApple {
					return appleDrv.OpenComposableSlotMuxWithLimit(openCtx, ep.SlotID, ep.ResourceKind, ep.SlotGeneration, ep.ServiceTarget, maxMuxStreams)
				}
				return dockerDrv.OpenComposableSlotMuxWithLimit(openCtx, ep.SlotID, ep.ResourceKind, ep.SlotGeneration, ep.ServiceTarget, maxMuxStreams)
			},
			MaxStreamsPerSlot: maxMuxStreams,
		})
		if err != nil {
			return nil, noOpComposableClose, fmt.Errorf("initialize composable exec_mux transport: %w", err)
		}
	} else if needUDS {
		if compCfg.UDS.SocketRoot == "" {
			return nil, noOpComposableClose, errors.New("composable.uds.socket_root is required when web/UDS capabilities are enabled")
		}
		if err := validateSocketRootNonOverlap(compCfg.UDS.SocketRoot, repoCfg, runtimeCfg); err != nil {
			return nil, noOpComposableClose, err
		}
		if runtimeCfg != nil && runtimeCfg.Driver == config.RuntimeDockerDriver && config.IsIsolatedDockerOCIRuntime(runtimeCfg.Docker.OCIRuntime) {
			return nil, noOpComposableClose, fmt.Errorf("composable UDS web capabilities require host-kernel PID namespace matching (runc) for SO_PEERCRED verification and cannot run with runtime.docker.oci_runtime=%q", runtimeCfg.Docker.OCIRuntime)
		}
		if !isDocker {
			return nil, noOpComposableClose, errors.New("composable UDS web capabilities require runtime.driver=\"docker\" on native Linux")
		}
		if config.IsIsolatedDockerOCIRuntime(dockerDrv.OCIRuntime()) {
			return nil, noOpComposableClose, fmt.Errorf("composable UDS web capabilities require host-kernel PID namespace matching (runc) for SO_PEERCRED verification and cannot run with runtime.docker.oci_runtime=%q", dockerDrv.OCIRuntime())
		}
		pInfo, err := dockerDrv.InspectPlatformInfo(ctx)
		if err != nil {
			return nil, noOpComposableClose, fmt.Errorf("inspect Docker platform info for UDS boundary: %w", err)
		}
		if err := uds.CheckPlatformSupport(runtimeCfg.Docker.Host, uds.DockerEnginePlatformInfo{
			OSType:          pInfo.OSType,
			OperatingSystem: pInfo.OperatingSystem,
			SecurityOptions: pInfo.SecurityOptions,
		}); err != nil {
			return nil, noOpComposableClose, err
		}
		udsMgr, err = uds.NewDirManager(compCfg.UDS.SocketRoot, compCfg.DefaultWorkloadUser)
		if err != nil {
			return nil, noOpComposableClose, err
		}
	} else if compCfg.UDS.SocketRoot != "" {
		// P0-6: When Web/Gateway are disabled across a restart but socket_root is
		// still configured, initialize DirManager solely so Recover can cleanly
		// delete any historical SocketRelDir without panicking or leaking.
		if err := validateSocketRootNonOverlap(compCfg.UDS.SocketRoot, repoCfg, runtimeCfg); err != nil {
			return nil, noOpComposableClose, err
		}
		udsMgr, err = uds.NewDirManager(compCfg.UDS.SocketRoot, compCfg.DefaultWorkloadUser)
		if err != nil {
			return nil, noOpComposableClose, err
		}
	}

	var directDriver composable.DirectSlotDriver
	var memDirectDriver *memoryDirectSlotDriver
	var warmFactory composable.WarmPoolFactory
	if isDocker {
		directDriver = &dockerSlotDriverAdapter{drv: dockerDrv}
		warmFactory = func(specs []composable.CapabilitySpec) (*warmpool.Pool, error) {
			profiles := make(map[string]dockerdriver.WarmPoolProfileSpec, len(specs))
			poolConfigs := make([]warmpool.ProfileConfig, 0, len(specs))
			for _, s := range specs {
				defaultMode := s.DefaultAccessMode
				if !defaultMode.IsValid() {
					defaultMode = composable.AccessModeControl
				}
				profiles[s.ID] = dockerdriver.WarmPoolProfileSpec{
					Image:            s.Image,
					Command:          append([]string(nil), s.Command...),
					Env:              s.BuildContainerEnv(defaultMode),
					WorkingDirectory: s.WorkingDirectory,
					User:             s.User,
					MemoryBytes:      s.MemoryBytes,
					NanoCPUs:         s.NanoCPUs,
					PidsLimit:        s.PidsLimit,
					Tmpfs:            s.Clone().Tmpfs,
					SpecDigest:       s.SpecDigest,
				}
				poolConfigs = append(poolConfigs, warmpool.ProfileConfig{
					Profile:  s.ID,
					MinReady: s.WarmMinReady,
					MaxIdle:  s.WarmMaxIdle,
					MaxAge:   s.WarmMaxAge,
				})
			}
			backend, err := dockerdriver.NewWarmPoolBackend(dockerDrv, profiles)
			if err != nil {
				return nil, err
			}
			return warmpool.New(warmpool.Config{Profiles: poolConfigs, DeferStart: true}, backend)
		}
	} else if isApple {
		appleSlotTransport := ""
		if useExecMux || needWeb || needUDS {
			appleSlotTransport = gatewayTransport
		}
		directDriver = &appleSlotDriverAdapter{drv: appleDrv, slotTransport: appleSlotTransport}
	} else {
		memDirectDriver = newMemoryDirectSlotDriverWithProjectedPath(deriveEffectiveProjectedMountPath(runtimeCfg))
		directDriver = memDirectDriver
	}

	var (
		sessionHook         composable.WorkspaceSessionHook
		sessionMembers      composable.SessionMemberCoordinator
		snapshotter         composable.WorkspaceSnapshotter
		snapshotStore       *composable.SnapshotStore
		slotExecutor        composable.SlotExecutor
		slotStreamExec      composable.SlotStreamExecutor
		slotFileTransfer    composable.SlotFileTransferDriver
		slotInteractiveExec composable.SlotInteractiveExecutor
		slotFrameCapturer   composable.SlotFrameCapturer
		slotFrameProber     composable.FrameSurfaceReadinessProber
		slotPTYOpener       composable.SlotPTYOpener
		slotRFBOpener       composable.SlotRFBOpener
		slotLiveMedia       composable.SlotLiveMediaDriver
		slotRecordingSource composable.RecordingSource
	)
	if isDocker {
		adapter := &dockerSlotExecutorAdapter{driver: dockerDrv}
		slotExecutor = adapter
		slotStreamExec = adapter
		slotFileTransfer = adapter
		slotInteractiveExec = adapter
		slotFrameCapturer = adapter
		if composable.FrameCapturePolicyFromConfig(compCfg).Enabled {
			slotFrameProber = adapter
		}
		slotPTYOpener = adapter
		slotRFBOpener = adapter
		slotLiveMedia = adapter
		slotRecordingSource = adapter
	} else if isApple {
		adapter := &appleSlotExecutorAdapter{driver: appleDrv}
		slotExecutor = adapter
		slotStreamExec = adapter
		slotFileTransfer = adapter
		slotInteractiveExec = adapter
	} else if memDirectDriver != nil {
		slotExecutor = memDirectDriver
		slotFileTransfer = memDirectDriver
	}
	if wsMgr, ok := wsCoordinator.(*workspace.Manager); ok {
		sessionHook = &workspaceSessionHookAdapter{mgr: wsMgr}
		sessionMembers = wsMgr
		if wsMgr.SupportsSnapshots() {
			snapDir := ""
			if repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
				snapDir = filepath.Clean(repoCfg.File.Path) + ".composable-snapshots"
			}
			ss, err := composable.OpenSnapshotStore(snapDir)
			if err != nil {
				return nil, noOpComposableClose, fmt.Errorf("open composable snapshot store: %w", err)
			}
			snapshotter = &workspaceSnapshotterAdapter{mgr: wsMgr}
			snapshotStore = ss
		}
	}

	var egressMgr *egress.SocketManager
	var egressGWProv *dockerdriver.EgressGatewayProvisioner
	var networkPolicySummaries []composable.NetworkPolicySummary
	egressEnabled := false
	egressEvents := composable.NewEgressEventStore()
	if compCfg.EgressGateway.Enabled {
		if !isDocker {
			return nil, noOpComposableClose, errors.New("composable.egress_gateway.enabled requires runtime.driver=\"docker\"")
		}
		compiledPolicies, policyMounts, summaries, err := compileGatewayNetworkPolicies(compCfg.NetworkPolicies)
		if err != nil {
			return nil, noOpComposableClose, fmt.Errorf("compile composable egress_gateway network_policies: %w", err)
		}
		networkPolicySummaries = summaries
		var dockerHost, dockerNS, dockerCtrl string
		var pullPol dockerdriver.PullPolicy
		if runtimeCfg != nil {
			dockerHost = runtimeCfg.Docker.Host
			dockerNS = runtimeCfg.Docker.Namespace
			dockerCtrl = runtimeCfg.Docker.ControllerID
			pullPol = dockerdriver.PullPolicy(runtimeCfg.Docker.PullPolicy)
		}
		prov, err := dockerdriver.NewEgressGatewayProvisioner(ctx, dockerdriver.EgressGatewayOptions{
			DockerHost:          dockerHost,
			GatewayImage:        compCfg.EgressGateway.Image,
			PullPolicy:          pullPol,
			UplinkNetwork:       compCfg.EgressGateway.UplinkNetwork,
			Supernet:            compCfg.EgressGateway.Supernet,
			Namespace:           dockerNS,
			ControllerID:        dockerCtrl,
			MemoryBytes:         compCfg.EgressGateway.MemoryBytes,
			NanoCPUs:            compCfg.EgressGateway.NanoCPUs,
			PidsLimit:           compCfg.EgressGateway.PidsLimit,
			DrainTimeoutSeconds: compCfg.EgressGateway.DrainTimeoutSeconds,
			Policies:            compiledPolicies,
			PolicyMounts:        policyMounts,
			AuditSink:           egressEvents,
		})
		if err != nil {
			return nil, noOpComposableClose, fmt.Errorf("initialize composable transparent egress gateway provisioner: %w", err)
		}
		egressGWProv = prov
		egressEnabled = len(compiledPolicies) > 0
	} else if len(compCfg.NetworkPolicies) > 0 {
		cat, err := egress.CompileCatalog(compCfg.NetworkPolicies)
		if err != nil {
			return nil, noOpComposableClose, fmt.Errorf("compile composable network_policies: %w", err)
		}
		for _, s := range cat.Summaries() {
			networkPolicySummaries = append(networkPolicySummaries, composable.NetworkPolicySummary{
				Ref:                      s.Ref,
				Transport:                s.Transport,
				Mode:                     s.Mode,
				AllowedHosts:             s.AllowedHosts,
				DeniedHosts:              s.DeniedHosts,
				AllowedPorts:             s.AllowedPorts,
				AllowRedirects:           s.AllowRedirects,
				Digest:                   s.Digest,
				MaxTunnelsPerSlot:        s.MaxTunnelsPerSlot,
				MaxTunnelBytesTotal:      s.MaxTunnelBytesTotal,
				MaxSlotBytesTotal:        s.MaxSlotBytesTotal,
				MaxDNSQPS:                s.MaxDNSQPS,
				MaxConnectQPS:            s.MaxConnectQPS,
				IdleTimeoutSeconds:       s.IdleTimeoutSeconds,
				MaxTunnelDurationSeconds: s.MaxTunnelDurationSeconds,
			})
		}
		if compCfg.UDS.EgressSocketRoot != "" {
			if err := validateSocketRootNonOverlap(compCfg.UDS.EgressSocketRoot, repoCfg, runtimeCfg); err != nil {
				return nil, noOpComposableClose, err
			}
			if isDocker {
				pInfo, err := dockerDrv.InspectPlatformInfo(ctx)
				if err != nil {
					return nil, noOpComposableClose, fmt.Errorf("inspect Docker platform info for egress UDS boundary: %w", err)
				}
				dockerHost := ""
				if runtimeCfg != nil {
					dockerHost = runtimeCfg.Docker.Host
				}
				if err := uds.CheckEgressSocketPlatformSupport(dockerHost, uds.DockerEnginePlatformInfo{
					OSType:          pInfo.OSType,
					OperatingSystem: pInfo.OperatingSystem,
					SecurityOptions: pInfo.SecurityOptions,
				}); err != nil {
					return nil, noOpComposableClose, err
				}
			}
			em, err := egress.NewSocketManager(compCfg.UDS.EgressSocketRoot, cat)
			if err != nil {
				return nil, noOpComposableClose, fmt.Errorf("initialize composable egress UDS manager: %w", err)
			}
			em.SetAuditSink(egressEvents)
			if telDeps.egressMetrics != nil {
				em.SetMetrics(telDeps.egressMetrics)
			}
			egressMgr = em
			egressEnabled = true
		}
	} else if compCfg.UDS.EgressSocketRoot != "" {
		// Initialize a cleanup-only SocketManager when policies were disabled across
		// restart so Recover can remove any historical EgressSocketRelDir cleanly.
		if err := validateSocketRootNonOverlap(compCfg.UDS.EgressSocketRoot, repoCfg, runtimeCfg); err != nil {
			return nil, noOpComposableClose, err
		}
		em, err := egress.NewSocketManager(compCfg.UDS.EgressSocketRoot, nil)
		if err != nil {
			return nil, noOpComposableClose, fmt.Errorf("initialize composable egress UDS cleaner: %w", err)
		}
		egressMgr = em
	}

	// P0-6: Avoid Go typed-nil interface bug! Only assign concrete *uds.DirManager
	// to interface fields when udsMgr != nil.
	var socketDirs composable.SocketDirProvisioner
	var webProber composable.WebReadinessProber
	var slotWebProber composable.SlotWebReadinessProber
	if udsMgr != nil {
		socketDirs = udsMgr
		if needUDS {
			webProber = &udsWebProber{mgr: udsMgr}
		}
	}
	if useExecMux && execMuxTransport != nil {
		slotWebProber = &slotTransportWebProber{transport: execMuxTransport}
	}
	var egressProvisioner composable.EgressProvisioner
	if egressMgr != nil {
		egressProvisioner = egressMgr
	}
	var gatewayEgressProvisioner composable.GatewayEgressProvisioner
	if egressGWProv != nil {
		gatewayEgressProvisioner = &dockerEgressGatewayAdapter{prov: egressGWProv}
	}

	var egressBridgeHostPath string
	var egressBridgePort int
	if compCfg.UDS.EgressBridgeBinary != "" {
		if err := egress.ValidateBridgeBinaryELF(compCfg.UDS.EgressBridgeBinary); err != nil {
			_ = closeExecMux()
			_ = egressMgr.Close()
			_ = egressGWProv.Close()
			return nil, noOpComposableClose, fmt.Errorf("validate composable egress_bridge_binary: %w", err)
		}
		egressBridgeHostPath = compCfg.UDS.EgressBridgeBinary
		egressBridgePort = compCfg.UDS.EffectiveEgressBridgePort()
	}

	allocator, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
		Registry:             reg,
		DirectDriver:         directDriver,
		SessionMembers:       sessionMembers,
		SocketDirs:           socketDirs,
		SlotTransport:        gatewayTransport,
		SlotShimHostPath:     slotShimHostPath,
		Egress:               egressProvisioner,
		GatewayEgress:        gatewayEgressProvisioner,
		EgressBridgeHostPath: egressBridgeHostPath,
		EgressBridgePort:     egressBridgePort,
		WebProber:            webProber,
		SlotWebProber:        slotWebProber,
		FrameProber:          slotFrameProber,
		WarmPoolFactory:      warmFactory,
	})
	if err != nil {
		_ = closeExecMux()
		_ = egressMgr.Close()
		_ = egressGWProv.Close()
		return nil, noOpComposableClose, err
	}

	store, err := composable.OpenStore(storePath)
	if err != nil {
		_ = closeExecMux()
		_ = egressMgr.Close()
		_ = allocator.Close(context.Background())
		return nil, noOpComposableClose, fmt.Errorf("open composable state store: %w", err)
	}
	// P0-03: Never allow an in-memory/fake runtime driver to reconcile or clear
	// persisted historical workspaces or quarantined container records.
	if !isDocker && !isApple && (len(store.ListWorkspaces()) > 0 || len(store.ListQuarantined()) > 0) {
		_ = store.Close()
		_ = closeExecMux()
		_ = egressMgr.Close()
		_ = allocator.Close(context.Background())
		return nil, noOpComposableClose, errors.New("persisted composable state cannot be reconciled without a real container runtime driver")
	}

	var (
		gwServer      *gateway.Server
		gwResolver    *managerGatewayResolver
		liveServer    *live.Server
		liveVerify    *managerLiveVerifier
		recSvc        *recording.Service
		recVerify     *managerRecordingVerifier
		stopRecReaper = func() {}
		mgrOpts       []composable.ManagerOption
	)
	runtimeKind := "unknown"
	if runtimeCfg != nil {
		runtimeKind = string(runtimeCfg.Driver)
	}
	mgrOpts = append(mgrOpts,
		composable.WithRegistry(reg),
		composable.WithIsolationProfile(deriveIsolationProfile(runtimeCfg)),
		composable.WithRuntimeKind(runtimeKind),
		composable.WithStartupGatewayFlags(needWeb && compCfg.Gateway.Enabled, needUDS || useExecMux),
		composable.WithStore(store),
		composable.WithRichAllocator(allocator),
		composable.WithRuntimeReconciler(allocator),
		composable.WithSessionHook(sessionHook),
		composable.WithSnapshotSupport(snapshotter, snapshotStore),
		composable.WithSlotExecutor(slotExecutor),
		composable.WithSlotStreamExecutor(slotStreamExec),
		composable.WithSlotFileTransfer(slotFileTransfer),
		composable.WithProjectedMountPath(deriveEffectiveProjectedMountPath(runtimeCfg)),
		composable.WithSlotInteractiveExecutor(slotInteractiveExec),
		composable.WithSlotFrameCapturer(slotFrameCapturer),
		composable.WithSlotPTYOpener(slotPTYOpener),
		composable.WithSlotRFBOpener(slotRFBOpener),
		composable.WithNetworkPolicies(networkPolicySummaries, egressEnabled),
		composable.WithEgressEvents(egressEvents),
		composable.WithFrameCapturePolicy(composable.FrameCapturePolicyFromConfig(compCfg)),
		composable.WithRequireRecovery(true),
	)

	if needWeb && compCfg.Gateway.Enabled {
		mgrOpts = append(mgrOpts, composable.WithStartupWebTransport(gatewayTransport))
		gwResolver = &managerGatewayResolver{direct: directDriver, requirePID: !useExecMux}
		dialSlot := func(dCtx context.Context, ep gateway.SlotEndpoint) (net.Conn, error) {
			return uds.SafeDial(dCtx, uds.DialTarget{
				SocketRoot:           udsMgr.Root(),
				RelDir:               ep.SocketRelDir,
				ExpectedUID:          ep.ExpectedUID,
				ExpectedGID:          ep.ExpectedGID,
				ExpectedContainerPID: ep.ContainerPID,
			})
		}
		var onRevokeSlot func(slotID string, slotGen uint64)
		if useExecMux && execMuxTransport != nil {
			dialSlot = func(dCtx context.Context, ep gateway.SlotEndpoint) (net.Conn, error) {
				return execMuxTransport.DialStream(dCtx, slottransport.Target{
					SlotID:         ep.SlotID,
					SlotGeneration: ep.SlotGeneration,
					CapabilityID:   ep.CapabilityID,
					ResourceKind:   composable.ResourceKindComposableSlot,
					ServiceTarget:  slottransport.DefaultContainerWebSocketPath,
				})
			}
			onRevokeSlot = execMuxTransport.RevokeSlot
		}
		gw, err := gateway.NewServer(gateway.ServerConfig{
			Host:                  compCfg.Gateway.Host,
			Port:                  compCfg.Gateway.Port,
			BaseDomain:            compCfg.Gateway.BaseDomain,
			GrantTTL:              time.Duration(compCfg.Gateway.GrantTTLSeconds) * time.Second,
			SessionTTL:            time.Duration(compCfg.Gateway.SessionTTLSeconds) * time.Second,
			MaxRequestBodyBytes:   compCfg.Gateway.MaxRequestBodyBytes,
			MaxConnectionsPerSlot: compCfg.Gateway.MaxConnectionsPerSlot,
			IdleTimeout:           time.Duration(compCfg.Gateway.IdleTimeoutSeconds) * time.Second,
			Resolver:              gwResolver,
			DialSlot:              dialSlot,
			OnRevokeSlot:          onRevokeSlot,
		})
		if err != nil {
			_ = store.Close()
			_ = closeExecMux()
			_ = egressMgr.Close()
			_ = allocator.Close(context.Background())
			return nil, noOpComposableClose, err
		}
		gwServer = gw
		mgrOpts = append(mgrOpts,
			composable.WithSlotActivityProbe(gwServer.HasActiveSlot),
			composable.WithOnSlotRevoke(func(_, slotID string, slotGen uint64) {
				gwServer.RevokeSlot(slotID, slotGen)
			}),
		)
	}

	if compCfg.Live.Enabled {
		liveVerify = &managerLiveVerifier{}
		ls, err := live.NewServer(live.ServerConfig{
			Host:            compCfg.Live.Host,
			Port:            compCfg.Live.Port,
			RFBEnabled:      compCfg.Live.EffectiveRFBEnabled(),
			WebRTCEnabled:   compCfg.Live.WebRTCEnabled,
			WebRTCMaxFPS:    compCfg.Live.WebRTCMaxFPS,
			AllowedOrigins:  append([]string(nil), compCfg.Live.AllowedOrigins...),
			TicketTTL:       time.Duration(compCfg.Live.TicketTTLSeconds) * time.Second,
			ControlLeaseTTL: time.Duration(compCfg.Live.ControlLeaseTTLSeconds) * time.Second,
			MaxConnsPerSlot: compCfg.Live.MaxConnectionsPerSlot,
			MaxTotalConns:   compCfg.Live.MaxTotalConnections,
			IdleTimeout:     time.Duration(compCfg.Live.IdleTimeoutSeconds) * time.Second,
			Verifier:        liveVerify,
			PTYOpener:       slotPTYOpener,
			RFBOpener:       slotRFBOpener,
			MediaDriver:     slotLiveMedia,
		})
		if err != nil {
			_ = store.Close()
			_ = egressMgr.Close()
			_ = allocator.Close(context.Background())
			return nil, noOpComposableClose, err
		}
		liveServer = ls
		deskWebRTC, browWebRTC := liveServer.SupportsWebRTC()
		mgrOpts = append(mgrOpts,
			composable.WithLiveFeatureFlags(composable.LiveFeatureFlags{
				TerminalStream: liveServer.SupportsTerminal(),
				RFB:            liveServer.SupportsRFB(),
				WebRTCDesktop:  deskWebRTC,
				WebRTCBrowser:  browWebRTC,
			}),
			composable.WithSlotActivityProbe(liveServer.HasActiveSlot),
			composable.WithOnSlotRevoke(liveServer.RevokeSlot),
		)
	}

	if compCfg.Recording.Enabled {
		recDir := strings.TrimSpace(compCfg.Recording.StorageDir)
		if recDir == "" && repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
			absPath, absErr := filepath.Abs(filepath.Clean(repoCfg.File.Path) + ".composable-recordings")
			if absErr != nil {
				_ = store.Close()
				_ = egressMgr.Close()
				_ = egressGWProv.Close()
				_ = allocator.Close(context.Background())
				return nil, noOpComposableClose, fmt.Errorf("resolve default composable recording storage_dir: %w", absErr)
			}
			recDir = absPath
		}
		if recDir == "" {
			_ = store.Close()
			_ = egressMgr.Close()
			_ = egressGWProv.Close()
			_ = allocator.Close(context.Background())
			return nil, noOpComposableClose, errors.New("composable.recording.enabled requires composable.recording.storage_dir or repository.file.path")
		}
		if err := validateRecordingDirNonOverlap(recDir, compCfg, runtimeCfg); err != nil {
			_ = store.Close()
			_ = egressMgr.Close()
			_ = egressGWProv.Close()
			_ = allocator.Close(context.Background())
			return nil, noOpComposableClose, err
		}
		recStore, err := recording.OpenLocalStore(recDir)
		if err != nil {
			_ = store.Close()
			_ = egressMgr.Close()
			_ = egressGWProv.Close()
			_ = allocator.Close(context.Background())
			return nil, noOpComposableClose, fmt.Errorf("open composable recording store: %w", err)
		}
		recVerify = &managerRecordingVerifier{}
		svc, err := recording.NewService(recording.ServiceConfig{
			Policy:   recording.PolicyFromConfig(compCfg),
			Source:   slotRecordingSource,
			Store:    recStore,
			Verifier: recVerify,
		})
		if err != nil {
			_ = recStore.Close()
			_ = store.Close()
			_ = egressMgr.Close()
			_ = egressGWProv.Close()
			_ = allocator.Close(context.Background())
			return nil, noOpComposableClose, fmt.Errorf("initialize composable recording service: %w", err)
		}
		recSvc = svc
		mgrOpts = append(mgrOpts,
			composable.WithRecordingFeatures(recSvc.FeatureFlags()),
			composable.WithSlotActivityProbe(recSvc.HasActiveSlot),
			composable.WithOnSlotRevoke(recSvc.RevokeSlot),
		)
	}

	quotaLedger, usageMeter, platformMetrics, qmErr := initComposableQuotaAndMetering(ctx, compCfg, repoCfg, serverCfg, config.Fleet)
	if qmErr != nil {
		if recSvc != nil {
			_ = recSvc.Close(context.Background())
		}
		_ = store.Close()
		_ = egressMgr.Close()
		_ = egressGWProv.Close()
		_ = allocator.Close(context.Background())
		return nil, noOpComposableClose, qmErr
	}
	closeQuotaMeter := func() {
		if usageMeter != nil {
			_ = usageMeter.Close()
		}
		if quotaLedger != nil {
			_ = quotaLedger.Close()
		}
	}
	if quotaLedger != nil {
		mgrOpts = append(mgrOpts, composable.WithQuotaController(&quotaLedgerAdapter{ledger: quotaLedger}))
	}
	if usageMeter != nil {
		mgrOpts = append(mgrOpts, composable.WithUsageSink(&usageMeterAdapter{meter: usageMeter}))
	}
	if platformMetrics != nil {
		mgrOpts = append(mgrOpts, composable.WithLifecycleMetrics(platformMetrics))
	}
	if telDeps.runtimeMetrics != nil {
		mgrOpts = append(mgrOpts, composable.WithFileSecurityMetricsSink(telDeps.runtimeMetrics))
		seedCapabilitiesLoadedMetrics(telDeps.runtimeMetrics, reg)
	}

	mgr, err := composable.NewManager(nil, mgrOpts...)
	if err != nil {
		closeQuotaMeter()
		if recSvc != nil {
			_ = recSvc.Close(context.Background())
		}
		_ = store.Close()
		_ = egressMgr.Close()
		_ = egressGWProv.Close()
		_ = allocator.Close(context.Background())
		return nil, noOpComposableClose, err
	}
	if gwResolver != nil {
		gwResolver.manager = mgr
	}
	if liveVerify != nil {
		liveVerify.manager = mgr
	}
	if recVerify != nil {
		recVerify.manager = mgr
	}
	if isDocker {
		if sweepErr := dockerDrv.SweepOrphanedVolumePrepContainers(ctx); sweepErr != nil {
			closeQuotaMeter()
			if recSvc != nil {
				_ = recSvc.Close(context.Background())
			}
			_ = store.Close()
			_ = egressMgr.Close()
			_ = egressGWProv.Close()
			_ = allocator.Close(context.Background())
			return nil, noOpComposableClose, fmt.Errorf("sweep orphaned volume-prep containers: %w", sweepErr)
		}
	}
	if err := mgr.Recover(ctx); err != nil {
		closeQuotaMeter()
		if recSvc != nil {
			_ = recSvc.Close(context.Background())
		}
		_ = store.Close()
		_ = egressMgr.Close()
		_ = egressGWProv.Close()
		_ = allocator.Close(context.Background())
		return nil, noOpComposableClose, fmt.Errorf("recover composable workspaces: %w", err)
	}
	if recSvc != nil {
		if err := recSvc.Recover(ctx); err != nil {
			closeQuotaMeter()
			_ = recSvc.Close(context.Background())
			_ = store.Close()
			_ = egressMgr.Close()
			_ = egressGWProv.Close()
			_ = allocator.Close(context.Background())
			return nil, noOpComposableClose, fmt.Errorf("recover composable recordings: %w", err)
		}
		stopRecReaper = recSvc.StartRetentionReaper(context.Background())
	}
	if egressGWProv != nil {
		activeLeases := mgr.ActiveEgressGatewayLeaseIDs()
		if _, _, sweepErr := egressGWProv.SweepOrphanedGateways(ctx, activeLeases); sweepErr != nil {
			stopRecReaper()
			closeQuotaMeter()
			if recSvc != nil {
				_ = recSvc.Close(context.Background())
			}
			_ = store.Close()
			_ = egressMgr.Close()
			_ = egressGWProv.Close()
			_ = allocator.Close(context.Background())
			return nil, noOpComposableClose, fmt.Errorf("sweep orphaned egress gateways: %w", sweepErr)
		}
	}
	allocator.StartWarmPool()
	stopReaper := startConfiguredIdleReaper(mgr, compCfg)
	reloadFn := func(rCtx context.Context) error {
		nextReg, rErr := compileRegistry(rCtx, true)
		if rErr != nil {
			if telDeps.runtimeMetrics != nil {
				telDeps.runtimeMetrics.RecordCapabilityReload("error")
			}
			return rErr
		}
		if err := mgr.ReloadRegistry(nextReg); err != nil {
			if telDeps.runtimeMetrics != nil {
				telDeps.runtimeMetrics.RecordCapabilityReload("error")
			}
			return err
		}
		return nil
	}

	var storagePurger WorkspaceStoragePurger
	if wsMgr, ok := wsCoordinator.(*workspace.Manager); ok && wsMgr != nil {
		storagePurger = wsMgr
	}
	lifecycleRT, lifeErr := initComposableLifecycle(ctx, compCfg, repoCfg, runtimeCfg, serverCfg, config.Fleet, mgr, storagePurger)
	if lifeErr != nil {
		stopReaper()
		stopRecReaper()
		closeQuotaMeter()
		if recSvc != nil {
			_ = recSvc.Close(context.Background())
		}
		_ = store.Close()
		_ = egressMgr.Close()
		_ = egressGWProv.Close()
		_ = allocator.Close(context.Background())
		return nil, noOpComposableClose, lifeErr
	}

	deps := &router.ComposableDeps{Manager: mgr, ReloadCapabilities: reloadFn}
	if usageMeter != nil {
		deps.Metering = &usageMeterAdapter{meter: usageMeter}
	}
	if lifecycleRT != nil {
		deps.Hibernation = lifecycleRT.hibSvc
		deps.Erasure = lifecycleRT.erasureSvc
	}
	asm := &composableAssembly{
		auth:            localAuth,
		deps:            deps,
		allocator:       allocator,
		platformMetrics: platformMetrics,
		reload:          reloadFn,
	}
	if gwServer != nil {
		deps.Grants = gwServer
		asm.gateway = gwServer
		asm.gatewaySrv = gwServer
	}
	if liveServer != nil {
		deps.Live = liveServer
		asm.live = liveServer
		asm.liveSrv = liveServer
	}
	if recSvc != nil {
		deps.Recordings = recSvc
		asm.recordingSvc = recSvc
	}
	assemblyCommitted = true
	return asm, func() error {
		stopReaper()
		stopRecReaper()
		var recCloseErr, quotaCloseErr, meterCloseErr, lifeCloseErr error
		if lifecycleRT != nil {
			lifeCloseErr = lifecycleRT.Close()
		}
		if recSvc != nil {
			recCloseErr = recSvc.Close(context.Background())
		}
		if usageMeter != nil {
			meterCloseErr = usageMeter.Close()
		}
		if quotaLedger != nil {
			quotaCloseErr = quotaLedger.Close()
		}
		mgr.CancelExecJobs()
		mgr.CloseCodeContexts()
		return errors.Join(lifeCloseErr, recCloseErr, meterCloseErr, quotaCloseErr, closeExecMux(), egressMgr.Close(), egressGWProv.Close(), allocator.Close(context.Background()), store.Close())
	}, nil
}

// recoverDisabledComposableState cleans up historical containers, sessions, and
// UDS dirs persisted before composable.enabled was turned off (P0-6).
func recoverDisabledComposableState(
	ctx context.Context,
	storePath string,
	compCfg *config.ComposableConfig,
	runtimeDriver instance.Driver,
	wsCoordinator instance.WorkspaceCoordinator,
) error {
	// Compile an empty all-disabled registry so Recover tears down every
	// historical slot regardless of which built-in presets or plugins exist.
	reg, err := composable.Compile(composable.CompileInput{
		Presets: map[string]composable.CapabilitySpec{},
		Policy:  composable.PolicyFromConfig(compCfg),
	})
	if err != nil {
		return err
	}

	store, err := composable.OpenStore(storePath)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	// P0-C / P0-03: Never fall back to an empty in-memory driver when historical
	// workspaces OR quarantined container records exist on disk — doing so could
	// falsely delete container or quarantine evidence.
	var directDriver composable.DirectSlotDriver
	if dockerDrv, ok := runtimeDriver.(*dockerdriver.Driver); ok {
		directDriver = &dockerSlotDriverAdapter{drv: dockerDrv}
	} else if appleDrv, ok := runtimeDriver.(*applecontainer.Driver); ok {
		directDriver = &appleSlotDriverAdapter{drv: appleDrv}
	} else if len(store.ListWorkspaces()) > 0 || len(store.ListQuarantined()) > 0 {
		return errors.New("historical composable state cannot be cleaned up without a real container runtime driver")
	} else {
		directDriver = newMemoryDirectSlotDriver()
	}

	var (
		sessionHook    composable.WorkspaceSessionHook
		sessionMembers composable.SessionMemberCoordinator
	)
	if wsMgr, ok := wsCoordinator.(*workspace.Manager); ok {
		sessionHook = &workspaceSessionHookAdapter{mgr: wsMgr}
		sessionMembers = wsMgr
	}

	var socketDirs composable.SocketDirProvisioner
	if compCfg != nil && compCfg.UDS.SocketRoot != "" {
		user := compCfg.DefaultWorkloadUser
		if user == "" {
			user = "1000:1000"
		}
		dm, dmErr := uds.NewDirManager(compCfg.UDS.SocketRoot, user)
		if dmErr != nil {
			return fmt.Errorf("initialize UDS directory cleaner for disabled composable recovery: %w", dmErr)
		}
		socketDirs = dm
	}

	var egressCleaner composable.EgressProvisioner
	if compCfg != nil && compCfg.UDS.EgressSocketRoot != "" {
		em, emErr := egress.NewSocketManager(compCfg.UDS.EgressSocketRoot, nil)
		if emErr != nil {
			return fmt.Errorf("initialize egress UDS directory cleaner for disabled composable recovery: %w", emErr)
		}
		defer func() { _ = em.Close() }()
		egressCleaner = em
	}

	allocator, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
		Registry:       reg,
		DirectDriver:   directDriver,
		SessionMembers: sessionMembers,
		SocketDirs:     socketDirs,
		Egress:         egressCleaner,
	})
	if err != nil {
		return err
	}
	defer func() { _ = allocator.Close(context.Background()) }()

	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStore(store),
		composable.WithRichAllocator(allocator),
		composable.WithRuntimeReconciler(allocator),
		composable.WithSessionHook(sessionHook),
		composable.WithRequireRecovery(true),
	)
	if err != nil {
		return err
	}
	if err := mgr.Recover(ctx); err != nil {
		return err
	}
	// Release any remaining empty historical workspaces & WorkspaceSessions now
	// that all disabled slots have been torn down cleanly.
	for _, ws := range store.ListWorkspaces() {
		if err := mgr.DestroyWorkspaceForTenant(ctx, ws.TenantID, ws.ID, ws.Generation); err != nil {
			return err
		}
	}
	return nil
}

func probeComposableStateFile(storePath string) (exists bool, err error) {
	info, statErr := os.Lstat(storePath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return false, nil
		}
		return false, statErr
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true, errors.New("composable state path must not be a symlink")
	}
	return true, nil
}

func validateRecordingDirNonOverlap(recDir string, compCfg *config.ComposableConfig, runtimeCfg *config.RuntimeConfig) error {
	if compCfg != nil {
		if compCfg.UDS.SocketRoot != "" && dirOverlaps(recDir, compCfg.UDS.SocketRoot) {
			return errors.New("composable.recording.storage_dir must not overlap with composable.uds.socket_root")
		}
		if compCfg.UDS.EgressSocketRoot != "" && dirOverlaps(recDir, compCfg.UDS.EgressSocketRoot) {
			return errors.New("composable.recording.storage_dir must not overlap with composable.uds.egress_socket_root")
		}
	}
	if runtimeCfg != nil && runtimeCfg.Driver == config.RuntimeDockerDriver {
		ws := runtimeCfg.Docker.WorkspaceStorage
		if ws.POSIX.Root != "" && dirOverlaps(recDir, ws.POSIX.Root) {
			return errors.New("composable.recording.storage_dir must not overlap with workspace_storage.posix.root")
		}
		if ws.S3.ScratchRoot != "" && dirOverlaps(recDir, ws.S3.ScratchRoot) {
			return errors.New("composable.recording.storage_dir must not overlap with workspace_storage.s3.scratch_root")
		}
	}
	return nil
}

func validateSocketRootNonOverlap(socketRoot string, repoCfg *config.RepositoryConfig, runtimeCfg *config.RuntimeConfig) error {
	if repoCfg != nil && repoCfg.Driver == config.RepositoryFileDriver && repoCfg.File.Path != "" {
		repoPath, err := filepath.Abs(repoCfg.File.Path)
		if err == nil && dirOverlaps(socketRoot, filepath.Dir(repoPath)) {
			return errors.New("composable.uds.socket_root must not overlap with repository.file.path directory")
		}
	}
	if runtimeCfg != nil && runtimeCfg.Driver == config.RuntimeDockerDriver {
		ws := runtimeCfg.Docker.WorkspaceStorage
		if ws.POSIX.Root != "" && dirOverlaps(socketRoot, ws.POSIX.Root) {
			return errors.New("composable.uds.socket_root must not overlap with workspace_storage.posix.root")
		}
		if ws.S3.ScratchRoot != "" && dirOverlaps(socketRoot, ws.S3.ScratchRoot) {
			return errors.New("composable.uds.socket_root must not overlap with workspace_storage.s3.scratch_root")
		}
	}
	return nil
}

// --- Thin composition adapters (keeping inner packages decoupled) ---

type udsWebProber struct {
	mgr *uds.DirManager
}

func (p *udsWebProber) ProbeReady(ctx context.Context, relDir, workloadUser string, containerPID int) error {
	return p.mgr.ProbeHTTPReady(ctx, relDir, workloadUser, containerPID)
}

type slotTransportWebProber struct {
	transport slottransport.SlotTransport
}

func (p *slotTransportWebProber) ProbeSlotReady(ctx context.Context, slotID string, slotGen uint64, _ string, _ string, _ int) error {
	if p == nil || p.transport == nil {
		return errors.New("slot transport prober unavailable")
	}
	conn, err := p.transport.DialStream(ctx, slottransport.Target{
		SlotID:         slotID,
		SlotGeneration: slotGen,
		ResourceKind:   composable.ResourceKindComposableSlot,
		ServiceTarget:  slottransport.DefaultContainerWebSocketPath,
	})
	if err != nil {
		return err
	}
	defer conn.Close()

	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

	deadline := time.Now().Add(3 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}
	_ = conn.SetDeadline(deadline)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/", nil)
	if err != nil {
		return err
	}
	if err := req.Write(conn); err != nil {
		return fmt.Errorf("write slot transport readiness probe request: %w", err)
	}
	limited := io.LimitReader(conn, 64<<10)
	resp, err := http.ReadResponse(bufio.NewReaderSize(limited, 8<<10), req)
	if err != nil {
		return fmt.Errorf("read slot transport readiness probe response: %w", err)
	}
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("web capability not ready: HTTP status %d", resp.StatusCode)
	}
	return nil
}

type workspaceSessionHookAdapter struct {
	mgr *workspace.Manager
}

func (a *workspaceSessionHookAdapter) OpenSession(ctx context.Context, workspaceID, ownerSubject, tenantID string) (string, string, error) {
	sess, err := a.mgr.OpenSession(ctx, workspaceID, ownerSubject, tenantID)
	if err != nil {
		return "", "", err
	}
	return sess.SessionID, sess.VolumeName, nil
}

func (a *workspaceSessionHookAdapter) CloseSession(ctx context.Context, sessionID string) error {
	return a.mgr.CloseSession(ctx, sessionID)
}

func (a *workspaceSessionHookAdapter) FlushSession(ctx context.Context, sessionID string) error {
	return a.mgr.FlushSession(ctx, sessionID)
}

func (a *workspaceSessionHookAdapter) ListActiveSessions() []composable.WorkspaceSessionSummary {
	all := a.mgr.Registry().ListSessions()
	out := make([]composable.WorkspaceSessionSummary, 0, len(all))
	for _, s := range all {
		if s.State == workspace.SessionReleased {
			continue
		}
		activeCount := 0
		for _, mem := range s.Members {
			if mem.State != workspace.MemberRemoved {
				activeCount++
			}
		}
		out = append(out, composable.WorkspaceSessionSummary{
			SessionID:         s.SessionID,
			LogicalID:         s.LogicalID,
			TenantID:          s.TenantID,
			ActiveMemberCount: activeCount,
		})
	}
	return out
}

type dockerSlotDriverAdapter struct {
	drv *dockerdriver.Driver
}

func (a *dockerSlotDriverAdapter) CreateSlot(ctx context.Context, req composable.DirectSlotCreateRequest) error {
	seccompJSON := ""
	if slotNeedsChromiumSeccomp(req.CapabilityID, req.Env) {
		var err error
		seccompJSON, err = profiles.ChromiumSeccompProfileJSON()
		if err != nil {
			return fmt.Errorf("load chromium seccomp profile: %w", err)
		}
	}
	return a.drv.CreateComposableSlot(ctx, dockerdriver.SlotCreatePlan{
		SlotID:                req.SlotID,
		WorkspaceKeyHash:      req.WorkspaceKeyHash,
		SessionID:             req.SessionID,
		SlotGeneration:        req.SlotGeneration,
		CapabilityID:          req.CapabilityID,
		SpecDigest:            req.SpecDigest,
		Image:                 req.Image,
		Command:               req.Command,
		Env:                   req.Env,
		WorkingDirectory:      req.WorkingDirectory,
		User:                  req.User,
		MemoryBytes:           req.MemoryBytes,
		NanoCPUs:              req.NanoCPUs,
		PidsLimit:             req.PidsLimit,
		Tmpfs:                 req.Tmpfs,
		WorkspaceMount:        req.WorkspaceMount,
		SocketHostDir:         req.SocketHostDir,
		SlotShimHostPath:      req.SlotShimHostPath,
		EgressSocketHostDir:   req.EgressSocketHostDir,
		EgressBridgeHostPath:  req.EgressBridgeHostPath,
		EgressBridgePort:      req.EgressBridgePort,
		RestrictedNetworkName: req.RestrictedNetworkName,
		RestrictedNetworkDNS:  req.RestrictedNetworkDNS,
		RestrictedNetworkIP:   req.RestrictedNetworkIP,
		SeccompProfile:        seccompJSON,
	})
}

func slotNeedsChromiumSeccomp(capabilityID string, env []string) bool {
	if capabilityID == composable.PresetBrowser {
		return true
	}
	if capabilityID == composable.PresetDesktop {
		for _, kv := range env {
			if kv == "DESKTOP_ENABLE_BROWSER=0" {
				return false
			}
		}
		return true
	}
	if capabilityID == composable.PresetFull {
		for _, kv := range env {
			if kv == "FULL_ENABLE_CDP=1" || kv == "SANDBOX_FULL_ENABLE_CDP=1" {
				return true
			}
		}
	}
	return false
}

type dockerEgressGatewayAdapter struct {
	prov *dockerdriver.EgressGatewayProvisioner
}

func (a *dockerEgressGatewayAdapter) StartSlotGateway(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, policyRef string) (composable.SlotGatewayAttachment, error) {
	att, err := a.prov.StartSlotGateway(ctx, dockerdriver.SlotGatewayRequest{
		SlotID:         slotID,
		SlotGeneration: slotGen,
		TenantID:       tenantID,
		WorkspaceID:    workspaceID,
		PolicyRef:      policyRef,
	})
	if err != nil {
		return composable.SlotGatewayAttachment{}, err
	}
	return composable.SlotGatewayAttachment{
		NetworkName:      att.NetworkName,
		GatewayContainer: att.GatewayContainer,
		GatewayAddress:   att.GatewayAddress,
		WorkloadAddress:  att.WorkloadAddress,
		Subnet:           att.Subnet,
		LeaseID:          att.LeaseID,
		PolicyRef:        att.PolicyRef,
		PolicyDigest:     att.PolicyDigest,
	}, nil
}

func (a *dockerEgressGatewayAdapter) StopSlotGateway(ctx context.Context, att composable.SlotGatewayAttachment) error {
	return a.prov.StopSlotGateway(ctx, dockerdriver.SlotGatewayAttachment{
		NetworkName:      att.NetworkName,
		GatewayContainer: att.GatewayContainer,
		GatewayAddress:   att.GatewayAddress,
		WorkloadAddress:  att.WorkloadAddress,
		Subnet:           att.Subnet,
		LeaseID:          att.LeaseID,
		PolicyRef:        att.PolicyRef,
		PolicyDigest:     att.PolicyDigest,
	})
}

func compileGatewayNetworkPolicies(raw map[string]config.ComposableNetworkPolicyConfig) (map[string]egresscore.CompiledPolicy, map[string]dockerdriver.EgressPolicySecretMounts, []composable.NetworkPolicySummary, error) {
	compiled := make(map[string]egresscore.CompiledPolicy, len(raw))
	policyMounts := make(map[string]dockerdriver.EgressPolicySecretMounts)
	summaries := make([]composable.NetworkPolicySummary, 0, len(raw))
	for ref, cfg := range raw {
		pol, err := config.CompileComposableNetworkPolicy(ref, cfg, egresscore.TransportRestrictedGateway)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("policy %q: %w", ref, err)
		}
		compiled[ref] = pol
		if strings.TrimSpace(cfg.UpstreamProxyCredentialsFile) != "" || strings.TrimSpace(cfg.UpstreamProxyCAFile) != "" {
			policyMounts[ref] = dockerdriver.EgressPolicySecretMounts{
				UpstreamCredentialsFile: strings.TrimSpace(cfg.UpstreamProxyCredentialsFile),
				UpstreamCAFile:          strings.TrimSpace(cfg.UpstreamProxyCAFile),
			}
		}
		s := pol.Summary()
		limits := pol.Limits()
		intPorts := make([]int, 0, len(s.AllowedPorts))
		for _, p := range s.AllowedPorts {
			intPorts = append(intPorts, int(p))
		}
		deniedSummary := append([]string(nil), cfg.DeniedHosts...)
		slices.Sort(deniedSummary)
		summaries = append(summaries, composable.NetworkPolicySummary{
			Ref:                      s.Ref,
			Transport:                string(egresscore.TransportRestrictedGateway),
			Mode:                     s.Mode,
			AllowedHosts:             s.AllowedHosts,
			DeniedHosts:              deniedSummary,
			AllowedPorts:             intPorts,
			AllowRedirects:           s.AllowRedirects,
			Digest:                   s.Digest,
			MaxTunnelsPerSlot:        limits.MaxTunnelsPerSlot,
			MaxTunnelBytesTotal:      limits.MaxTunnelBytesTotal,
			MaxSlotBytesTotal:        limits.MaxSlotBytesTotal,
			MaxDNSQPS:                limits.MaxDNSQPS,
			MaxConnectQPS:            limits.MaxConnectQPS,
			IdleTimeoutSeconds:       int(limits.IdleTimeout.Seconds()),
			MaxTunnelDurationSeconds: int(limits.MaxTunnelDuration.Seconds()),
		})
	}
	return compiled, policyMounts, summaries, nil
}

func (a *dockerSlotDriverAdapter) InspectSlot(ctx context.Context, slotID string) (composable.DirectSlotObservation, error) {
	return a.InspectSlotByKind(ctx, slotID, composable.ResourceKindComposableSlot)
}

func (a *dockerSlotDriverAdapter) InspectSlotByKind(ctx context.Context, slotID, resourceKind string) (composable.DirectSlotObservation, error) {
	obs, err := a.drv.InspectSlotByKind(ctx, slotID, resourceKind)
	if err != nil {
		return composable.DirectSlotObservation{}, err
	}
	slotGen, _ := strconv.ParseUint(obs.Labels[dockerdriver.LabelComposableSlotGen], 10, 64)
	return composable.DirectSlotObservation{
		SlotID:            obs.SlotID,
		ResourceKind:      resourceKind,
		Present:           obs.Present,
		Running:           obs.Running,
		ContainerPID:      obs.ContainerPID,
		WorkspaceKeyHash:  obs.Labels[dockerdriver.LabelComposableWorkspaceHash],
		SessionID:         obs.Labels[dockerdriver.LabelComposableSessionID],
		SlotGeneration:    slotGen,
		CapabilityID:      obs.Labels[dockerdriver.LabelComposableCapabilityID],
		SpecDigest:        obs.Labels[dockerdriver.LabelComposableSpecDigest],
		WorkspaceEvidence: obs.WorkspaceEvidence,
	}, nil
}

func (a *dockerSlotDriverAdapter) StopAndRemoveSlot(ctx context.Context, slotID string) error {
	return a.StopAndRemoveSlotByKind(ctx, slotID, composable.ResourceKindComposableSlot)
}

func (a *dockerSlotDriverAdapter) StopAndRemoveSlotByKind(ctx context.Context, slotID, resourceKind string) error {
	return a.drv.StopAndRemoveSlotByKind(ctx, slotID, resourceKind)
}

func (a *dockerSlotDriverAdapter) ListSlots(ctx context.Context) ([]composable.RuntimeSlotInfo, error) {
	compList, err := a.drv.ListComposableSlots(ctx)
	if err != nil {
		return nil, err
	}
	warmList, err := a.drv.ListWarmIdleSlots(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]composable.RuntimeSlotInfo, 0, len(compList)+len(warmList))
	for _, item := range append(compList, warmList...) {
		out = append(out, composable.RuntimeSlotInfo{
			SlotID:           item.SlotID,
			ResourceKind:     item.ResourceKind,
			Present:          true,
			Running:          item.Running,
			WorkspaceKeyHash: item.WorkspaceKeyHash,
			SessionID:        item.SessionID,
			SlotGeneration:   item.SlotGeneration,
			CapabilityID:     item.CapabilityID,
			SpecDigest:       item.SpecDigest,
		})
	}
	return out, nil
}

type managerGatewayResolver struct {
	manager    *composable.Manager
	direct     composable.DirectSlotDriver
	requirePID bool
}

func (r *managerGatewayResolver) ResolveLiveSlot(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64) (gateway.SlotEndpoint, error) {
	if r.manager == nil {
		return gateway.SlotEndpoint{}, gateway.ErrSlotUnavailable
	}
	ws, err := r.manager.SnapshotForTenant(tenantID, workspaceID)
	if err != nil || ws.State != composable.WorkspaceReady {
		return gateway.SlotEndpoint{}, gateway.ErrSlotUnavailable
	}
	for _, slot := range ws.Slots {
		if slot.SlotID == slotID && slot.SlotGeneration == slotGen && slot.State == composable.SlotReady {
			spec, err := r.manager.Registry().GetEnabled(string(slot.Capability))
			if err != nil || !spec.Adapter.IsWeb() {
				return gateway.SlotEndpoint{}, gateway.ErrSlotUnavailable
			}
			uid, gid, err := uds.ParseNumericUser(spec.User)
			if err != nil {
				return gateway.SlotEndpoint{}, gateway.ErrSlotUnavailable
			}
			obs, err := r.direct.InspectSlot(ctx, slotID)
			if err != nil || !obs.Present || !obs.Running || (r.requirePID && obs.ContainerPID <= 0) {
				return gateway.SlotEndpoint{}, gateway.ErrSlotUnavailable
			}
			if obs.SlotGeneration == 0 || obs.SlotGeneration != slotGen {
				return gateway.SlotEndpoint{}, gateway.ErrSlotUnavailable
			}
			r.manager.TouchSlotActivity(ws.TenantID, ws.ID, slot.Capability)
			return gateway.SlotEndpoint{
				WorkspaceID:    workspaceID,
				SlotID:         slot.SlotID,
				SlotGeneration: slot.SlotGeneration,
				CapabilityID:   spec.ID,
				AdapterKind:    spec.Adapter,
				SocketRelDir:   slot.SocketRelDir,
				ExpectedUID:    uid,
				ExpectedGID:    gid,
				ContainerPID:   obs.ContainerPID,
			}, nil
		}
	}
	return gateway.SlotEndpoint{}, gateway.ErrSlotUnavailable
}

type memoryDirectSlotDriver struct {
	mu                 sync.Mutex
	slots              map[string]composable.DirectSlotCreateRequest
	vfs                *fake.Driver
	projectedMountPath string
}

func newMemoryDirectSlotDriver() *memoryDirectSlotDriver {
	return newMemoryDirectSlotDriverWithProjectedPath(instance.DefaultProjectedTargetPath)
}

func newMemoryDirectSlotDriverWithProjectedPath(mountPath string) *memoryDirectSlotDriver {
	eff := instance.EffectiveProjectedMountPath(mountPath)
	vfs := fake.NewDriver()
	vfs.SetProjectedMountPath(eff)
	return &memoryDirectSlotDriver{
		slots:              make(map[string]composable.DirectSlotCreateRequest),
		vfs:                vfs,
		projectedMountPath: eff,
	}
}

func (d *memoryDirectSlotDriver) CreateSlot(ctx context.Context, req composable.DirectSlotCreateRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.slots[req.SlotID] = req
	if d.vfs != nil {
		_ = d.vfs.Remove(ctx, req.SlotID)
		if err := d.vfs.Create(ctx, req.SlotID, instance.Spec{Name: req.CapabilityID, Workload: instance.WorkloadShell}); err == nil {
			projectedPath := instance.EffectiveProjectedMountPath(d.projectedMountPath)
			_, projectedMounted := req.Tmpfs[projectedPath]
			if !projectedMounted {
				_, projectedMounted = req.Tmpfs[instance.DefaultProjectedTargetPath]
			}
			_ = d.vfs.SetInstanceProjectedWritable(req.SlotID, projectedMounted)
			_ = d.vfs.Start(ctx, req.SlotID)
		}
	}
	return nil
}

func (d *memoryDirectSlotDriver) InspectSlot(_ context.Context, slotID string) (composable.DirectSlotObservation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	req, ok := d.slots[slotID]
	if !ok {
		return composable.DirectSlotObservation{SlotID: slotID, Present: false}, nil
	}
	return composable.DirectSlotObservation{
		SlotID:         req.SlotID,
		ResourceKind:   composable.ResourceKindComposableSlot,
		Present:        true,
		Running:        true,
		SessionID:      req.SessionID,
		SlotGeneration: req.SlotGeneration,
		CapabilityID:   req.CapabilityID,
		SpecDigest:     req.SpecDigest,
	}, nil
}

func (d *memoryDirectSlotDriver) StopAndRemoveSlot(ctx context.Context, slotID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.slots, slotID)
	if d.vfs != nil {
		_ = d.vfs.Remove(ctx, slotID)
	}
	return nil
}

func (d *memoryDirectSlotDriver) ExecInSlot(ctx context.Context, slotID, _ string, req instance.ExecRequest) (instance.ExecResult, error) {
	return d.vfs.Exec(ctx, slotID, req)
}

func (d *memoryDirectSlotDriver) ReadSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	return d.vfs.ReadSlotFile(ctx, slotID, resourceKind, req, dst)
}

func (d *memoryDirectSlotDriver) WriteSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	return d.vfs.WriteSlotFile(ctx, slotID, resourceKind, req, src)
}

func (d *memoryDirectSlotDriver) DeleteSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	return d.vfs.DeleteSlotFile(ctx, slotID, resourceKind, req)
}

func (d *memoryDirectSlotDriver) ExtractSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	return d.vfs.ExtractSlotArchive(ctx, slotID, resourceKind, req, tarStream)
}

func (d *memoryDirectSlotDriver) PackSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	return d.vfs.PackSlotArchive(ctx, slotID, resourceKind, req, dst)
}

func (d *memoryDirectSlotDriver) ListSlots(_ context.Context) ([]composable.RuntimeSlotInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]composable.RuntimeSlotInfo, 0, len(d.slots))
	for _, req := range d.slots {
		out = append(out, composable.RuntimeSlotInfo{
			SlotID:         req.SlotID,
			ResourceKind:   composable.ResourceKindComposableSlot,
			Present:        true,
			Running:        true,
			SessionID:      req.SessionID,
			SlotGeneration: req.SlotGeneration,
			CapabilityID:   req.CapabilityID,
			SpecDigest:     req.SpecDigest,
		})
	}
	return out, nil
}

type workspaceSnapshotterAdapter struct {
	mgr *workspace.Manager
}

func (a *workspaceSnapshotterAdapter) ArchiveSession(ctx context.Context, sessionID string, dst io.Writer) (composable.SnapshotArchiveStats, error) {
	stats, err := a.mgr.ArchiveSession(ctx, sessionID, dst)
	if err != nil {
		return composable.SnapshotArchiveStats{}, err
	}
	return composable.SnapshotArchiveStats{
		EntryCount:    stats.EntryCount,
		ExpandedBytes: stats.ExpandedBytes,
		ArchiveBytes:  stats.ArchiveBytes,
		SHA256:        stats.ArchiveSHA256,
	}, nil
}

func (a *workspaceSnapshotterAdapter) RestoreSession(ctx context.Context, sessionID string, src io.Reader) error {
	_, err := a.mgr.RestoreSession(ctx, sessionID, src)
	return err
}

type dockerSlotExecutorAdapter struct {
	driver *dockerdriver.Driver
}

func (a *dockerSlotExecutorAdapter) ExecInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.ExecResult, error) {
	return a.driver.ExecComposableSlot(ctx, slotID, resourceKind, req)
}

func (a *dockerSlotExecutorAdapter) ExecStreamInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	return a.driver.ExecComposableSlotStream(ctx, slotID, resourceKind, req, stdout, stderr)
}

func (a *dockerSlotExecutorAdapter) ReadSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	return a.driver.ReadComposableSlotFile(ctx, slotID, resourceKind, req, dst)
}

func (a *dockerSlotExecutorAdapter) WriteSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	return a.driver.WriteComposableSlotFile(ctx, slotID, resourceKind, req, src)
}

func (a *dockerSlotExecutorAdapter) DeleteSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	return a.driver.DeleteComposableSlotFile(ctx, slotID, resourceKind, req)
}

func (a *dockerSlotExecutorAdapter) ExtractSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	return a.driver.ExtractComposableSlotArchive(ctx, slotID, resourceKind, req, tarStream)
}

func (a *dockerSlotExecutorAdapter) PackSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	return a.driver.PackComposableSlotArchive(ctx, slotID, resourceKind, req, dst)
}

func (a *dockerSlotExecutorAdapter) StartInteractiveInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	return a.driver.StartInteractiveComposableSlot(ctx, slotID, resourceKind, req)
}

func (a *dockerSlotExecutorAdapter) CaptureSlotFrame(ctx context.Context, slotID, resourceKind string, req composable.DriverFrameCaptureRequest) (composable.DriverFrameCaptureResult, error) {
	res, err := a.driver.CaptureComposableSlotFrame(ctx, slotID, resourceKind, dockerdriver.SlotFrameCaptureRequest{
		Adapter:              string(req.Adapter),
		Surface:              dockerdriver.FrameSurface(req.Surface),
		AllowBrowserFallback: req.AllowBrowserFallback,
		Format:               dockerdriver.FrameFormat(req.Format),
		MaxWidth:             req.MaxWidth,
		MaxBytes:             req.MaxBytes,
		Timeout:              req.Timeout,
		Display:              req.Display,
		TargetID:             req.TargetID,
	})
	if err != nil {
		switch {
		case errors.Is(err, dockerdriver.ErrFrameCaptureUnsupported):
			return composable.DriverFrameCaptureResult{}, composable.ErrFrameCaptureUnsupported
		case errors.Is(err, dockerdriver.ErrFrameTargetNotFound):
			return composable.DriverFrameCaptureResult{}, composable.ErrFrameTargetNotFound
		case errors.Is(err, dockerdriver.ErrFrameTooLarge):
			return composable.DriverFrameCaptureResult{}, composable.ErrFrameTooLarge
		case errors.Is(err, dockerdriver.ErrFrameSurfaceUnavailable), errors.Is(err, dockerdriver.ErrFrameInvalidImage):
			return composable.DriverFrameCaptureResult{}, composable.ErrFrameSurfaceUnavailable
		default:
			return composable.DriverFrameCaptureResult{}, err
		}
	}
	return composable.DriverFrameCaptureResult{
		Data:        res.Data,
		Format:      string(res.Format),
		ContentType: res.ContentType,
		Surface:     string(res.Surface),
		Width:       res.Width,
		Height:      res.Height,
		TargetID:    res.TargetID,
	}, nil
}

func (a *dockerSlotExecutorAdapter) ProbeFrameSurfaces(ctx context.Context, slotID string, spec composable.CapabilitySpec, surfaces []string) error {
	driverSurfaces := make([]dockerdriver.FrameSurface, 0, len(surfaces))
	for _, s := range surfaces {
		driverSurfaces = append(driverSurfaces, dockerdriver.FrameSurface(s))
	}
	err := a.driver.ProbeComposableSlotFrameSurfaces(ctx, slotID, dockerdriver.ResourceKindComposableSlot, dockerdriver.SlotFrameProbeRequest{
		Surfaces: driverSurfaces,
		Display:  strings.TrimSpace(spec.Env["DISPLAY"]),
		Timeout:  3 * time.Second,
	})
	if err != nil {
		switch {
		case errors.Is(err, dockerdriver.ErrFrameCaptureUnsupported):
			return composable.ErrFrameCaptureUnsupported
		case errors.Is(err, dockerdriver.ErrFrameSurfaceUnavailable), errors.Is(err, dockerdriver.ErrFrameTargetNotFound):
			return composable.ErrFrameSurfaceUnavailable
		default:
			return err
		}
	}
	return nil
}

func (a *dockerSlotExecutorAdapter) OpenSlotPTY(ctx context.Context, slotID, resourceKind string, opts composable.SlotPTYOptions) (composable.SlotPTYProcess, error) {
	return a.driver.OpenComposableSlotPTY(ctx, slotID, resourceKind, dockerdriver.SlotPTYOptions{
		Command: opts.Command,
		Cwd:     opts.Cwd,
		Env:     opts.Env,
		Cols:    opts.Cols,
		Rows:    opts.Rows,
	})
}

func (a *dockerSlotExecutorAdapter) OpenSlotRFB(ctx context.Context, slotID, resourceKind string, opts composable.SlotRFBOptions) (composable.SlotRFBStream, error) {
	return a.driver.OpenComposableSlotRFB(ctx, slotID, resourceKind, dockerdriver.SlotRFBOptions{
		Display: opts.Display,
		Port:    opts.Port,
		Socket:  opts.Socket,
	})
}

func (a *dockerSlotExecutorAdapter) OpenSlotVideoStream(ctx context.Context, slotID, resourceKind string, opts composable.SlotVideoOptions) (composable.SlotVideoStream, error) {
	return a.driver.OpenComposableSlotVideoStream(ctx, slotID, resourceKind, dockerdriver.SlotVideoOptions{
		Display:        opts.Display,
		Width:          opts.Width,
		Height:         opts.Height,
		MaxFPS:         opts.MaxFPS,
		MaxBitrateKbps: opts.MaxBitrateKbps,
		EncoderThreads: 2, // Live VP8 only. Recording has its own encoder budget.
	})
}

func (a *dockerSlotExecutorAdapter) OpenRecordingVideoStream(ctx context.Context, slotID, resourceKind string, opts composable.SlotRecordingVideoOptions) (composable.SlotVideoStream, error) {
	return a.driver.OpenComposableSlotVideoStream(ctx, slotID, resourceKind, dockerdriver.SlotVideoOptions{
		Display:                 opts.Display,
		Width:                   opts.Width,
		Height:                  opts.Height,
		MaxFPS:                  opts.MaxFPS,
		MaxBitrateKbps:          opts.MaxBitrateKbps,
		KeyframeIntervalSeconds: opts.KeyframeIntervalSeconds,
		EncoderThreads:          opts.EncoderThreads,
	})
}

func toDockerLiveInputAction(action composable.SlotLiveInputAction) dockerdriver.SlotLiveInputAction {
	return dockerdriver.SlotLiveInputAction{
		Kind:      action.Kind,
		Event:     action.Event,
		HasCoords: action.HasCoords,
		X:         action.X,
		Y:         action.Y,
		Button:    action.Button,
		DeltaX:    action.DeltaX,
		DeltaY:    action.DeltaY,
		Key:       action.Key,
		Modifiers: action.Modifiers,
		Text:      action.Text,
	}
}

func (a *dockerSlotExecutorAdapter) DispatchSlotDesktopInput(ctx context.Context, slotID, resourceKind, display string, action composable.SlotLiveInputAction) error {
	return a.driver.DispatchComposableSlotDesktopInput(ctx, slotID, resourceKind, display, toDockerLiveInputAction(action))
}

type dockerDesktopInputSessionAdapter struct {
	sess *dockerdriver.DesktopInputSession
}

func (d *dockerDesktopInputSessionAdapter) Dispatch(ctx context.Context, action composable.SlotLiveInputAction) error {
	return d.sess.Dispatch(ctx, toDockerLiveInputAction(action))
}

func (d *dockerDesktopInputSessionAdapter) Close() error {
	return d.sess.Close()
}

func (a *dockerSlotExecutorAdapter) OpenSlotDesktopInputSession(ctx context.Context, slotID, resourceKind, display string) (composable.SlotDesktopInputSession, error) {
	sess, err := a.driver.OpenComposableSlotDesktopInputSession(ctx, slotID, resourceKind, display)
	if err != nil {
		return nil, err
	}
	return &dockerDesktopInputSessionAdapter{sess: sess}, nil
}

func (a *dockerSlotExecutorAdapter) QuerySlotDisplaySize(ctx context.Context, slotID, resourceKind, display string) (int, int, error) {
	return a.driver.QueryComposableSlotDisplaySize(ctx, slotID, resourceKind, display)
}

type dockerBrowserLiveSessionAdapter struct {
	sess *dockerdriver.BrowserLiveSession
}

func (b *dockerBrowserLiveSessionAdapter) VideoStream() composable.SlotVideoStream {
	return b.sess.VideoStream()
}

func (b *dockerBrowserLiveSessionAdapter) SourceSize() (int, int) {
	return b.sess.SourceSize()
}

func (b *dockerBrowserLiveSessionAdapter) DispatchInput(ctx context.Context, action composable.SlotLiveInputAction) error {
	return b.sess.DispatchInput(ctx, toDockerLiveInputAction(action))
}

func (b *dockerBrowserLiveSessionAdapter) RequestResync(ctx context.Context) error {
	return b.sess.RequestResync(ctx)
}

func (b *dockerBrowserLiveSessionAdapter) Close() error {
	return b.sess.Close()
}

func (a *dockerSlotExecutorAdapter) OpenSlotBrowserLiveSession(ctx context.Context, slotID, resourceKind string, opts composable.SlotBrowserLiveOptions) (composable.SlotBrowserLiveSession, error) {
	sess, err := a.driver.OpenComposableSlotBrowserLiveSession(ctx, slotID, resourceKind, dockerdriver.SlotBrowserLiveOptions{
		CDPPort:        opts.CDPPort,
		TargetID:       opts.TargetID,
		Width:          opts.Width,
		Height:         opts.Height,
		MaxFPS:         opts.MaxFPS,
		MaxBitrateKbps: opts.MaxBitrateKbps,
	})
	if err != nil {
		return nil, err
	}
	return &dockerBrowserLiveSessionAdapter{sess: sess}, nil
}

type managerLiveVerifier struct {
	manager *composable.Manager
}

func (v *managerLiveVerifier) VerifyLiveSlot(
	_ context.Context,
	tenantID, workspaceID string,
	workspaceGen uint64,
	capID composable.Capability,
	slotID string,
	slotGen uint64,
) (live.SlotBinding, error) {
	if v == nil || v.manager == nil {
		return live.SlotBinding{}, live.ErrSlotUnavailable
	}
	ws, err := v.manager.SnapshotForTenant(tenantID, workspaceID)
	if err != nil || ws.State != composable.WorkspaceReady || ws.Generation != workspaceGen {
		return live.SlotBinding{}, live.ErrSlotUnavailable
	}
	slot, ok := ws.Slots[capID]
	if !ok || slot.State != composable.SlotReady || slot.SlotID != slotID || slot.SlotGeneration != slotGen {
		return live.SlotBinding{}, live.ErrSlotUnavailable
	}
	spec, err := v.manager.Registry().GetEnabled(string(capID))
	if err != nil {
		return live.SlotBinding{}, live.ErrSlotUnavailable
	}
	slotMode := slot.AccessMode
	if !slotMode.IsValid() {
		slotMode = composable.AccessModeControl
	}
	return live.SlotBinding{
		TenantID:            ws.TenantID,
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		Capability:          capID,
		SlotID:              slot.SlotID,
		ResourceKind:        slot.ResourceKind,
		SlotGeneration:      slot.SlotGeneration,
		WorkingDir:          spec.WorkingDirectory,
		AdapterKind:         spec.Adapter,
		Display:             strings.TrimSpace(spec.Env["DISPLAY"]),
		CDPPort:             9222,
		RFBPort:             5900,
		SupportsControl:     spec.SupportsAccessMode(composable.AccessModeControl) && slotMode != composable.AccessModeView,
	}, nil
}

func (v *managerLiveVerifier) TouchSlotActivity(tenantID, workspaceID string, capID composable.Capability) {
	if v != nil && v.manager != nil {
		v.manager.TouchSlotActivity(tenantID, workspaceID, capID)
	}
}

type managerRecordingVerifier struct {
	manager *composable.Manager
}

func (v *managerRecordingVerifier) VerifyRecordingSlot(
	_ context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capID composable.Capability,
	expectedSlotGen uint64,
) (recording.SlotBinding, error) {
	if v == nil || v.manager == nil {
		return recording.SlotBinding{}, recording.ErrSlotUnavailable
	}
	ws, err := v.manager.SnapshotForTenant(tenantID, workspaceID)
	if err != nil || ws.State != composable.WorkspaceReady {
		return recording.SlotBinding{}, recording.ErrSlotUnavailable
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return recording.SlotBinding{}, recording.ErrStaleGeneration
	}
	slot, ok := ws.Slots[capID]
	if !ok || slot.State != composable.SlotReady {
		return recording.SlotBinding{}, recording.ErrSlotUnavailable
	}
	if expectedSlotGen != 0 && slot.SlotGeneration != expectedSlotGen {
		return recording.SlotBinding{}, recording.ErrStaleGeneration
	}
	spec, err := v.manager.Registry().GetEnabled(string(capID))
	if err != nil {
		return recording.SlotBinding{}, recording.ErrSlotUnavailable
	}
	// P1-05: Reject slots whose running SpecDigest no longer matches the active
	// registry after a hot capability reload.
	if slot.SpecDigest != "" && spec.SpecDigest != "" && slot.SpecDigest != spec.SpecDigest {
		return recording.SlotBinding{}, recording.ErrStaleGeneration
	}
	surfaces := composable.DeclaredFrameSurfaces(spec)
	supportsDesktop := false
	for _, s := range surfaces {
		if s == composable.FrameSurfaceDesktopDisplay {
			supportsDesktop = true
			break
		}
	}
	display := strings.TrimSpace(spec.Env["DISPLAY"])
	if display == "" {
		display = ":99"
	}
	return recording.SlotBinding{
		TenantID:            ws.TenantID,
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		Capability:          capID,
		SlotID:              slot.SlotID,
		ResourceKind:        slot.ResourceKind,
		SlotGeneration:      slot.SlotGeneration,
		SpecDigest:          slot.SpecDigest,
		Display:             display,
		SupportsDesktop:     supportsDesktop,
	}, nil
}

func (v *managerRecordingVerifier) PinSlot(slotID string) func() {
	if v == nil || v.manager == nil {
		return func() {}
	}
	return v.manager.PinSlot(slotID)
}

func (v *managerRecordingVerifier) TouchSlotActivity(tenantID, workspaceID string, capID composable.Capability) {
	if v != nil && v.manager != nil {
		v.manager.TouchSlotActivity(tenantID, workspaceID, capID)
	}
}

func configuredIdleReaperInterval(reg *composable.Registry, idleTTL time.Duration, protected []composable.Capability) time.Duration {
	if idleTTL <= 0 {
		return 0
	}
	protectedSet := make(map[string]struct{}, len(protected))
	for _, capID := range protected {
		protectedSet[string(capID)] = struct{}{}
	}
	minTTL := idleTTL
	if reg != nil {
		for _, spec := range reg.ListEnabled() {
			if _, isProtected := protectedSet[spec.ID]; isProtected {
				continue
			}
			if spec.IdleDetachTTL > 0 && spec.IdleDetachTTL < minTTL {
				minTTL = spec.IdleDetachTTL
			}
		}
	}
	return max(5*time.Second, min(minTTL/4, 60*time.Second))
}

func startConfiguredIdleReaper(mgr *composable.Manager, compCfg *config.ComposableConfig) func() {
	if mgr == nil || compCfg == nil || compCfg.SlotIdleTTLSeconds <= 0 {
		return func() {}
	}
	idleTTL := time.Duration(compCfg.SlotIdleTTLSeconds) * time.Second
	rawProtected := compCfg.EffectiveSlotIdleProtectedCapabilities()
	protected := make([]composable.Capability, 0, len(rawProtected))
	for _, c := range rawProtected {
		protected = append(protected, composable.Capability(c))
	}
	return mgr.StartAdaptiveIdleReaper(context.Background(), idleTTL, protected, func(reg *composable.Registry, defaultTTL time.Duration) time.Duration {
		return configuredIdleReaperInterval(reg, defaultTTL, protected)
	})
}

type appleSlotDriverAdapter struct {
	drv           *applecontainer.Driver
	slotTransport string
}

func (a *appleSlotDriverAdapter) CreateSlot(ctx context.Context, req composable.DirectSlotCreateRequest) error {
	return a.drv.CreateComposableSlot(ctx, applecontainer.SlotCreatePlan{
		SlotID:                req.SlotID,
		WorkspaceKeyHash:      req.WorkspaceKeyHash,
		SessionID:             req.SessionID,
		SlotGeneration:        req.SlotGeneration,
		CapabilityID:          req.CapabilityID,
		SpecDigest:            req.SpecDigest,
		Image:                 req.Image,
		Command:               req.Command,
		Env:                   req.Env,
		WorkingDirectory:      req.WorkingDirectory,
		User:                  req.User,
		MemoryBytes:           req.MemoryBytes,
		NanoCPUs:              req.NanoCPUs,
		PidsLimit:             req.PidsLimit,
		Tmpfs:                 req.Tmpfs,
		WorkspaceMount:        req.WorkspaceMount,
		SlotTransport:         a.slotTransport,
		SocketHostDir:         req.SocketHostDir,
		SlotShimHostPath:      req.SlotShimHostPath,
		EgressSocketHostDir:   req.EgressSocketHostDir,
		EgressBridgeHostPath:  req.EgressBridgeHostPath,
		EgressBridgePort:      req.EgressBridgePort,
		RestrictedNetworkName: req.RestrictedNetworkName,
		RestrictedNetworkDNS:  req.RestrictedNetworkDNS,
		RestrictedNetworkIP:   req.RestrictedNetworkIP,
	})
}

func (a *appleSlotDriverAdapter) InspectSlot(ctx context.Context, slotID string) (composable.DirectSlotObservation, error) {
	return a.InspectSlotByKind(ctx, slotID, composable.ResourceKindComposableSlot)
}

func (a *appleSlotDriverAdapter) InspectSlotByKind(ctx context.Context, slotID, resourceKind string) (composable.DirectSlotObservation, error) {
	obs, err := a.drv.InspectSlotByKind(ctx, slotID, resourceKind)
	if err != nil {
		return composable.DirectSlotObservation{}, err
	}
	slotGen, _ := strconv.ParseUint(obs.Labels[applecontainer.LabelComposableSlotGen], 10, 64)
	return composable.DirectSlotObservation{
		SlotID:            obs.SlotID,
		ResourceKind:      resourceKind,
		Present:           obs.Present,
		Running:           obs.Running,
		ContainerPID:      obs.ContainerPID,
		WorkspaceKeyHash:  obs.Labels[applecontainer.LabelComposableWorkspaceHash],
		SessionID:         obs.Labels[applecontainer.LabelComposableSessionID],
		SlotGeneration:    slotGen,
		CapabilityID:      obs.Labels[applecontainer.LabelComposableCapabilityID],
		SpecDigest:        obs.Labels[applecontainer.LabelComposableSpecDigest],
		WorkspaceEvidence: obs.WorkspaceEvidence,
	}, nil
}

func (a *appleSlotDriverAdapter) StopAndRemoveSlot(ctx context.Context, slotID string) error {
	return a.StopAndRemoveSlotByKind(ctx, slotID, composable.ResourceKindComposableSlot)
}

func (a *appleSlotDriverAdapter) StopAndRemoveSlotByKind(ctx context.Context, slotID, resourceKind string) error {
	return a.drv.StopAndRemoveSlotByKind(ctx, slotID, resourceKind)
}

func (a *appleSlotDriverAdapter) ListSlots(ctx context.Context) ([]composable.RuntimeSlotInfo, error) {
	compList, err := a.drv.ListComposableSlots(ctx)
	if err != nil {
		return nil, err
	}
	warmList, err := a.drv.ListWarmIdleSlots(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]composable.RuntimeSlotInfo, 0, len(compList)+len(warmList))
	for _, item := range append(compList, warmList...) {
		out = append(out, composable.RuntimeSlotInfo{
			SlotID:           item.SlotID,
			ResourceKind:     item.ResourceKind,
			Present:          true,
			Running:          item.Running,
			WorkspaceKeyHash: item.WorkspaceKeyHash,
			SessionID:        item.SessionID,
			SlotGeneration:   item.SlotGeneration,
			CapabilityID:     item.CapabilityID,
			SpecDigest:       item.SpecDigest,
		})
	}
	return out, nil
}

type appleSlotExecutorAdapter struct {
	driver *applecontainer.Driver
}

func (a *appleSlotExecutorAdapter) ExecInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.ExecResult, error) {
	return a.driver.ExecComposableSlot(ctx, slotID, resourceKind, req)
}

func (a *appleSlotExecutorAdapter) ExecStreamInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	return a.driver.ExecComposableSlotStream(ctx, slotID, resourceKind, req, stdout, stderr)
}

func (a *appleSlotExecutorAdapter) ReadSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	return a.driver.ReadComposableSlotFile(ctx, slotID, resourceKind, req, dst)
}

func (a *appleSlotExecutorAdapter) WriteSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	return a.driver.WriteComposableSlotFile(ctx, slotID, resourceKind, req, src)
}

func (a *appleSlotExecutorAdapter) DeleteSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	return a.driver.DeleteComposableSlotFile(ctx, slotID, resourceKind, req)
}

func (a *appleSlotExecutorAdapter) ExtractSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	return a.driver.ExtractComposableSlotArchive(ctx, slotID, resourceKind, req, tarStream)
}

func (a *appleSlotExecutorAdapter) PackSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	return a.driver.PackComposableSlotArchive(ctx, slotID, resourceKind, req, dst)
}

func (a *appleSlotExecutorAdapter) StartInteractiveInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	return a.driver.StartInteractiveComposableSlot(ctx, slotID, resourceKind, req)
}

var (
	_ composable.TypedDirectSlotDriver         = (*dockerSlotDriverAdapter)(nil)
	_ composable.TypedDirectSlotDriver         = (*appleSlotDriverAdapter)(nil)
	_ composable.WorkspaceSessionReconciler    = (*workspaceSessionHookAdapter)(nil)
	_ composable.WorkspaceSessionFlusher       = (*workspaceSessionHookAdapter)(nil)
	_ composable.WorkspaceSnapshotter          = (*workspaceSnapshotterAdapter)(nil)
	_ composable.SlotExecutor                  = (*dockerSlotExecutorAdapter)(nil)
	_ composable.SlotStreamExecutor            = (*dockerSlotExecutorAdapter)(nil)
	_ composable.SlotFileTransferDriver        = (*dockerSlotExecutorAdapter)(nil)
	_ composable.SlotExecutor                  = (*appleSlotExecutorAdapter)(nil)
	_ composable.SlotStreamExecutor            = (*appleSlotExecutorAdapter)(nil)
	_ composable.SlotFileTransferDriver        = (*appleSlotExecutorAdapter)(nil)
	_ composable.SlotInteractiveExecutor       = (*appleSlotExecutorAdapter)(nil)
	_ composable.SlotExecutor                  = (*memoryDirectSlotDriver)(nil)
	_ composable.SlotFileTransferDriver        = (*memoryDirectSlotDriver)(nil)
	_ composable.SlotInteractiveExecutor       = (*dockerSlotExecutorAdapter)(nil)
	_ composable.SlotFrameCapturer             = (*dockerSlotExecutorAdapter)(nil)
	_ composable.FrameSurfaceReadinessProber   = (*dockerSlotExecutorAdapter)(nil)
	_ composable.SlotPTYOpener                 = (*dockerSlotExecutorAdapter)(nil)
	_ composable.SlotRFBOpener                 = (*dockerSlotExecutorAdapter)(nil)
	_ composable.SlotLiveMediaDriver           = (*dockerSlotExecutorAdapter)(nil)
	_ composable.RecordingSource               = (*dockerSlotExecutorAdapter)(nil)
	_ composable.SlotDesktopInputSessionOpener = (*dockerSlotExecutorAdapter)(nil)
	_ composable.SlotBrowserLiveOpener         = (*dockerSlotExecutorAdapter)(nil)
)
