package composable

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/warmpool"
)

const defaultWebReadinessTimeout = 20 * time.Second

// DirectSlotCreateRequest is the runtime-neutral plan handed to the concrete
// container runtime driver (e.g., driver/docker) by DualSlotAllocator.
type DirectSlotCreateRequest struct {
	SlotID                string
	WorkspaceKeyHash      string
	SessionID             string
	SlotGeneration        uint64
	CapabilityID          string
	SpecDigest            string
	Image                 string
	Command               []string
	Env                   []string
	WorkingDirectory      string
	User                  string
	MemoryBytes           int64
	NanoCPUs              int64
	PidsLimit             int64
	Tmpfs                 map[string]string
	WorkspaceMount        *instance.WorkspaceMountPlan
	SocketHostDir         string
	EgressSocketHostDir   string
	EgressBridgeHostPath  string
	EgressBridgePort      int
	RestrictedNetworkName string
	RestrictedNetworkDNS  string
	RestrictedNetworkIP   string
}

// DirectSlotObservation is returned by DirectSlotDriver.InspectSlot for mount
// evidence verification, readiness checks, and startup recovery.
type DirectSlotObservation struct {
	SlotID            string
	ResourceKind      string
	Present           bool
	Running           bool
	ContainerPID      int
	WorkspaceKeyHash  string
	SessionID         string
	SlotGeneration    uint64
	CapabilityID      string
	SpecDigest        string
	WorkspaceEvidence instance.WorkspaceMountEvidence
}

// DirectSlotDriver abstracts focused Docker slot lifecycle operations across
// both composable-slot and warm-idle resource kinds (P0-7).
type DirectSlotDriver interface {
	CreateSlot(ctx context.Context, req DirectSlotCreateRequest) error
	InspectSlot(ctx context.Context, slotID string) (DirectSlotObservation, error)
	StopAndRemoveSlot(ctx context.Context, slotID string) error
	ListSlots(ctx context.Context) ([]RuntimeSlotInfo, error)
}

// TypedDirectSlotDriver optionally supports resource-kind-aware inspect and
// teardown so warm-idle slots recovered across restart work even when the
// warm pool is disabled (P0-7).
type TypedDirectSlotDriver interface {
	InspectSlotByKind(ctx context.Context, slotID, resourceKind string) (DirectSlotObservation, error)
	StopAndRemoveSlotByKind(ctx context.Context, slotID, resourceKind string) error
}

// SessionMemberCoordinator coordinates per-slot workspace mount planning and
// mount evidence verification against a persistent WorkspaceSession.
type SessionMemberCoordinator interface {
	AttachSessionMember(ctx context.Context, sessionID, slotID, capabilityID string, slotGen uint64, readOnly bool) (instance.WorkspaceMountPlan, error)
	ConfirmSessionMemberActive(ctx context.Context, sessionID, slotID string, evidence instance.WorkspaceMountEvidence) error
	MarkSessionMemberUnknown(ctx context.Context, sessionID, slotID string) error
	DetachSessionMember(ctx context.Context, sessionID, slotID string) error
}

// SocketDirProvisioner manages host-controlled per-slot-generation UDS
// directories.
type SocketDirProvisioner interface {
	PrepareSlotDir(slotID string, slotGen uint64) (hostDir string, relDir string, err error)
	CleanupSlotDir(relDir string) error
}

// EgressProvisioner manages isolated per-slot-generation UDS egress forward
// proxies bound to operator-preconfigured network policies while keeping slot
// containers strictly NetworkMode="none".
type EgressProvisioner interface {
	StartSlotEgress(slotID string, slotGen uint64, policyRef string) (hostDir string, relDir string, err error)
	StopSlotEgress(relDir string) error
}

// MetadataEgressProvisioner is optionally implemented by EgressProvisioner
// backends to tag emitted egress audit events with tenant and workspace IDs.
type MetadataEgressProvisioner interface {
	StartSlotEgressWithMeta(tenantID, workspaceID, slotID string, slotGen uint64, policyRef string) (hostDir string, relDir string, err error)
}

// GatewayEgressProvisioner manages per-slot /29 internal=true Docker bridges
// and unprivileged transparent egress gateway containers (ADR 0056).
type GatewayEgressProvisioner interface {
	StartSlotGateway(ctx context.Context, tenantID, workspaceID, slotID string, slotGen uint64, policyRef string) (SlotGatewayAttachment, error)
	StopSlotGateway(ctx context.Context, attachment SlotGatewayAttachment) error
}

// WebReadinessProber verifies that a newly started UDS Web capability is
// genuinely listening on its pinned UDS with expected peer identity and PID
// namespace before the slot can be marked Ready (P0-11).
type WebReadinessProber interface {
	ProbeReady(ctx context.Context, relDir string, workloadUser string, containerPID int) error
}

// FrameSurfaceReadinessProber verifies that a freshly started graphical slot's
// declared display or browser CDP surfaces are ready before transitioning to Ready.
type FrameSurfaceReadinessProber interface {
	ProbeFrameSurfaces(ctx context.Context, slotID string, spec CapabilitySpec, surfaces []string) error
}

// WarmPoolFactory optionally constructs a warmpool.Pool ONLY when one or more
// enabled capabilities in the Registry are eligible for stateless warm pooling.
type WarmPoolFactory func(specs []CapabilitySpec) (*warmpool.Pool, error)

// DualSlotAllocatorConfig wires the Direct and optional Warm allocation paths.
type DualSlotAllocatorConfig struct {
	Registry             *Registry
	DirectDriver         DirectSlotDriver
	SessionMembers       SessionMemberCoordinator
	SocketDirs           SocketDirProvisioner
	Egress               EgressProvisioner
	GatewayEgress        GatewayEgressProvisioner
	EgressBridgeHostPath string
	EgressBridgePort     int
	WebProber            WebReadinessProber
	FrameProber          FrameSurfaceReadinessProber
	ReadinessTimeout     time.Duration
	WarmPoolFactory      WarmPoolFactory
}

// DualSlotAllocator separates direct on-demand allocation from optional
// stateless warm-pool allocation.
type DualSlotAllocator struct {
	registry             atomic.Pointer[Registry]
	reloadMu             sync.Mutex
	warmSpecs            map[string]string // startup warm-pooled capability ID -> SpecDigest
	direct               DirectSlotDriver
	sessionMembers       SessionMemberCoordinator
	socketDirs           SocketDirProvisioner
	egress               EgressProvisioner
	gatewayEgress        GatewayEgressProvisioner
	egressBridgeHostPath string
	egressBridgePort     int
	webProber            WebReadinessProber
	frameProber          FrameSurfaceReadinessProber
	readinessTimeout     time.Duration
	warmPool             *warmpool.Pool
}

// NewDualSlotAllocator builds a DualSlotAllocator from a compiled Registry.
func NewDualSlotAllocator(cfg DualSlotAllocatorConfig) (*DualSlotAllocator, error) {
	if cfg.Registry == nil {
		return nil, errors.New("capability registry is required")
	}
	if cfg.DirectDriver == nil {
		return nil, errors.New("direct slot driver is required")
	}

	var warmEligible []CapabilitySpec
	warmSpecs := make(map[string]string)
	for _, spec := range cfg.Registry.ListEnabled() {
		if spec.CanWarmPool() {
			warmEligible = append(warmEligible, spec)
			warmSpecs[spec.ID] = spec.SpecDigest
		}
	}

	var pool *warmpool.Pool
	if len(warmEligible) > 0 && cfg.WarmPoolFactory != nil {
		var err error
		pool, err = cfg.WarmPoolFactory(warmEligible)
		if err != nil {
			return nil, fmt.Errorf("initialize warm pool: %w", err)
		}
	}
	timeout := cfg.ReadinessTimeout
	if timeout <= 0 {
		timeout = defaultWebReadinessTimeout
	}

	bridgePort := cfg.EgressBridgePort
	if cfg.EgressBridgeHostPath != "" && bridgePort <= 0 {
		bridgePort = 18080
	}
	alloc := &DualSlotAllocator{
		warmSpecs:            warmSpecs,
		direct:               cfg.DirectDriver,
		sessionMembers:       cfg.SessionMembers,
		socketDirs:           cfg.SocketDirs,
		egress:               cfg.Egress,
		gatewayEgress:        cfg.GatewayEgress,
		egressBridgeHostPath: cfg.EgressBridgeHostPath,
		egressBridgePort:     bridgePort,
		webProber:            cfg.WebProber,
		frameProber:          cfg.FrameProber,
		readinessTimeout:     timeout,
		warmPool:             pool,
	}
	alloc.registry.Store(cfg.Registry)
	return alloc, nil
}

// ReloadRegistry atomically swaps the allocator's Registry snapshot after
// verifying that no warm-poolable capability's eligibility or compiled
// SpecDigest changed (warm pool topology changes require a restart).
func (a *DualSlotAllocator) ReloadRegistry(next *Registry) error {
	if next == nil {
		return errors.New("next capability registry is required")
	}
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	nextWarm := make(map[string]string)
	for _, spec := range next.ListEnabled() {
		if spec.CanWarmPool() {
			nextWarm[spec.ID] = spec.SpecDigest
		}
	}
	if len(nextWarm) != len(a.warmSpecs) {
		return fmt.Errorf("%w: warm-pool capability set changed; restart required", ErrInvalidRegistry)
	}
	for id, digest := range a.warmSpecs {
		if nextDigest, ok := nextWarm[id]; !ok || nextDigest != digest {
			return fmt.Errorf("%w: warm-pool capability %q spec changed; restart required", ErrInvalidRegistry, id)
		}
	}
	a.registry.Store(next)
	return nil
}

// HasWarmPool reports whether any background warm pool was constructed.
func (a *DualSlotAllocator) HasWarmPool() bool {
	return a.warmPool != nil
}

// WarmPoolStats returns a point-in-time read-only snapshot of warm-pool
// counters when a warm pool is active.
func (a *DualSlotAllocator) WarmPoolStats() (warmpool.Stats, bool) {
	if a == nil || a.warmPool == nil {
		return warmpool.Stats{}, false
	}
	return a.warmPool.Stats(), true
}

// StartWarmPool starts any deferred background warm-pool replenish loop after
// startup recovery completes cleanly.
func (a *DualSlotAllocator) StartWarmPool() {
	if a.warmPool != nil {
		a.warmPool.Start()
	}
}

// Close shuts down the optional warm pool (if one was created).
func (a *DualSlotAllocator) Close(ctx context.Context) error {
	if a.warmPool == nil {
		return nil
	}
	return a.warmPool.Close(ctx)
}

// Allocate routes eligible stateless capabilities to the Warm Pool and all
// mounted, UDS, or pure on-demand (0/0) capabilities straight to DirectDriver.
func (a *DualSlotAllocator) Allocate(ctx context.Context, req AllocationRequest) (AllocationResult, error) {
	reg := a.registry.Load()
	spec, err := reg.GetEnabled(req.Spec.ID)
	if err != nil {
		return AllocationResult{}, err
	}
	// Fail closed if a concurrent ReloadRegistry swapped the capability's
	// compiled SpecDigest between Manager reservation/persistence and Docker
	// creation, preventing memory-ceiling or UDS/digest split-brain.
	if req.Spec.SpecDigest != "" && spec.SpecDigest != req.Spec.SpecDigest {
		return AllocationResult{}, fmt.Errorf("%w: capability %q spec changed concurrently during allocation", ErrStaleGeneration, spec.ID)
	}

	effectiveMode := req.AccessMode
	if !effectiveMode.IsValid() {
		effectiveMode = spec.DefaultAccessMode
		if !effectiveMode.IsValid() {
			effectiveMode = AccessModeControl
		}
	}

	// Path A: Stateless tenant-free warm pool (mount=none, !RequiresUDS, max_idle>0).
	// Never claim a warm container when a workspace requests a network_policy_ref
	// (so policy-scoped egress sockets never cross-contaminate stateless pools)
	// or requests a non-default access mode.
	defaultMode := spec.DefaultAccessMode
	if !defaultMode.IsValid() {
		defaultMode = AccessModeControl
	}
	if spec.CanWarmPool() && a.warmPool != nil && effectiveMode == defaultMode && req.NetworkPolicyRef == "" {
		claimed, err := a.warmPool.Claim(ctx, spec.ID, warmpool.TenantBinding{
			TenantID:  req.TenantID,
			SandboxID: req.SlotID,
			NetworkID: req.NetworkID,
		})
		if err != nil {
			return AllocationResult{}, err
		}
		return AllocationResult{
			SlotID:       claimed.ID,
			ResourceKind: ResourceKindWarmIdle,
			WarmHit:      claimed.WarmHit,
		}, nil
	}

	readOnlyMount := spec.WorkspaceMountMode == MountRO || effectiveMode == AccessModeView

	// Path B: Direct on-demand allocation with creation-time Workspace & UDS mount plans.
	var mountPlan *instance.WorkspaceMountPlan
	attachedSession := false
	if spec.WorkspaceMountMode != MountNone {
		if a.sessionMembers == nil || req.SessionID == "" {
			return AllocationResult{}, errors.New("workspace session coordinator is required for mounted capabilities")
		}
		plan, err := a.sessionMembers.AttachSessionMember(
			ctx,
			req.SessionID,
			req.SlotID,
			spec.ID,
			req.SlotGeneration,
			readOnlyMount,
		)
		if err != nil {
			return AllocationResult{}, fmt.Errorf("prepare workspace session mount: %w", err)
		}
		mountPlan = &plan
		attachedSession = true
	}

	var hostSocketDir, relSocketDir string
	if spec.RequiresUDS {
		if a.socketDirs == nil {
			if attachedSession {
				_ = a.sessionMembers.DetachSessionMember(context.WithoutCancel(ctx), req.SessionID, req.SlotID)
			}
			return AllocationResult{}, errors.New("UDS socket directory provisioner is required for web capabilities")
		}
		hostDir, relDir, err := a.socketDirs.PrepareSlotDir(req.SlotID, req.SlotGeneration)
		if err != nil {
			if attachedSession {
				_ = a.sessionMembers.DetachSessionMember(context.WithoutCancel(ctx), req.SessionID, req.SlotID)
			}
			return AllocationResult{}, fmt.Errorf("prepare UDS slot directory: %w", err)
		}
		hostSocketDir = hostDir
		relSocketDir = relDir
	}

	var hostEgressDir, relEgressDir, egressBridgePath string
	var egressBridgePort int
	var gwAttachment *SlotGatewayAttachment
	containerEnv := spec.BuildContainerEnv(effectiveMode)
	if req.NetworkPolicyRef != "" {
		switch {
		case a.gatewayEgress != nil:
			att, err := a.gatewayEgress.StartSlotGateway(ctx, req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration, req.NetworkPolicyRef)
			if err != nil {
				if attachedSession {
					_ = a.sessionMembers.DetachSessionMember(context.WithoutCancel(ctx), req.SessionID, req.SlotID)
				}
				if relSocketDir != "" && a.socketDirs != nil {
					_ = a.socketDirs.CleanupSlotDir(relSocketDir)
				}
				return AllocationResult{}, fmt.Errorf("prepare slot transparent egress gateway: %w", err)
			}
			gwAttachment = &att
		case a.egress != nil:
			var eHost, eRel string
			var err error
			if metaProv, ok := a.egress.(MetadataEgressProvisioner); ok {
				eHost, eRel, err = metaProv.StartSlotEgressWithMeta(req.TenantID, req.WorkspaceID, req.SlotID, req.SlotGeneration, req.NetworkPolicyRef)
			} else {
				eHost, eRel, err = a.egress.StartSlotEgress(req.SlotID, req.SlotGeneration, req.NetworkPolicyRef)
			}
			if err != nil {
				if attachedSession {
					_ = a.sessionMembers.DetachSessionMember(context.WithoutCancel(ctx), req.SessionID, req.SlotID)
				}
				if relSocketDir != "" && a.socketDirs != nil {
					_ = a.socketDirs.CleanupSlotDir(relSocketDir)
				}
				return AllocationResult{}, fmt.Errorf("prepare slot egress proxy: %w", err)
			}
			hostEgressDir = eHost
			relEgressDir = eRel
			containerEnv = append(containerEnv, "SANDBOX_EGRESS_SOCKET=/run/sandbox-egress/egress.sock")
			if a.egressBridgeHostPath != "" {
				egressBridgePath = a.egressBridgeHostPath
				egressBridgePort = a.egressBridgePort
				proxyURL := fmt.Sprintf("http://127.0.0.1:%d", egressBridgePort)
				containerEnv = append(containerEnv,
					"HTTP_PROXY="+proxyURL,
					"HTTPS_PROXY="+proxyURL,
					"http_proxy="+proxyURL,
					"https_proxy="+proxyURL,
					"NO_PROXY=localhost,127.0.0.1,::1",
					"no_proxy=localhost,127.0.0.1,::1",
				)
			}
		default:
			if attachedSession {
				_ = a.sessionMembers.DetachSessionMember(context.WithoutCancel(ctx), req.SessionID, req.SlotID)
			}
			if relSocketDir != "" && a.socketDirs != nil {
				_ = a.socketDirs.CleanupSlotDir(relSocketDir)
			}
			return AllocationResult{}, ErrNetworkPolicyUnsupported
		}
	}

	var restrictedNetName, restrictedNetDNS, restrictedNetIP string
	if gwAttachment != nil {
		restrictedNetName = gwAttachment.NetworkName
		restrictedNetDNS = gwAttachment.GatewayAddress
		restrictedNetIP = gwAttachment.WorkloadAddress
	}

	createErr := a.direct.CreateSlot(ctx, DirectSlotCreateRequest{
		SlotID:                req.SlotID,
		WorkspaceKeyHash:      req.WorkspaceKeyHash,
		SessionID:             req.SessionID,
		SlotGeneration:        req.SlotGeneration,
		CapabilityID:          spec.ID,
		SpecDigest:            spec.SpecDigest,
		Image:                 spec.Image,
		Command:               append([]string(nil), spec.Command...),
		Env:                   containerEnv,
		WorkingDirectory:      spec.WorkingDirectory,
		User:                  spec.User,
		MemoryBytes:           spec.MemoryBytes,
		NanoCPUs:              spec.NanoCPUs,
		PidsLimit:             spec.PidsLimit,
		Tmpfs:                 spec.Clone().Tmpfs,
		WorkspaceMount:        mountPlan,
		SocketHostDir:         hostSocketDir,
		EgressSocketHostDir:   hostEgressDir,
		EgressBridgeHostPath:  egressBridgePath,
		EgressBridgePort:      egressBridgePort,
		RestrictedNetworkName: restrictedNetName,
		RestrictedNetworkDNS:  restrictedNetDNS,
		RestrictedNetworkIP:   restrictedNetIP,
	})
	if createErr != nil {
		a.compensateFailedDirectCreate(ctx, req.SessionID, req.SlotID, attachedSession, relSocketDir, relEgressDir, gwAttachment)
		return AllocationResult{}, createErr
	}

	// P0-11: Always inspect container to verify it is genuinely Present & Running
	// (preventing false Ready when an entrypoint exits immediately!).
	obs, err := a.direct.InspectSlot(ctx, req.SlotID)
	if err != nil || !obs.Present || !obs.Running {
		a.compensateFailedDirectCreate(ctx, req.SessionID, req.SlotID, attachedSession, relSocketDir, relEgressDir, gwAttachment)
		if err != nil {
			return AllocationResult{}, fmt.Errorf("inspect started slot: %w", err)
		}
		return AllocationResult{}, errors.New("slot container exited before reaching ready state")
	}

	if attachedSession {
		if err := a.sessionMembers.ConfirmSessionMemberActive(ctx, req.SessionID, req.SlotID, obs.WorkspaceEvidence); err != nil {
			a.compensateFailedDirectCreate(ctx, req.SessionID, req.SlotID, attachedSession, relSocketDir, relEgressDir, gwAttachment)
			return AllocationResult{}, fmt.Errorf("verify slot workspace mount evidence: %w", err)
		}
	}

	// P0-11 / P1-D: For Web/UDS capabilities, a WebReadinessProber MUST be wired
	// so we verify real UDS socket + peer identity + app readiness before
	// promoting the slot to Ready (never silently skip readiness checks).
	if spec.RequiresUDS {
		if a.webProber == nil {
			a.compensateFailedDirectCreate(ctx, req.SessionID, req.SlotID, attachedSession, relSocketDir, relEgressDir, gwAttachment)
			return AllocationResult{}, errors.New("web capability readiness prober is required for UDS capabilities")
		}
		if err := a.waitForWebReady(ctx, req.SlotID, relSocketDir, spec.User); err != nil {
			a.compensateFailedDirectCreate(ctx, req.SessionID, req.SlotID, attachedSession, relSocketDir, relEgressDir, gwAttachment)
			return AllocationResult{}, fmt.Errorf("web capability readiness check failed: %w", err)
		}
	}

	if a.frameProber != nil {
		if surfaces := DeclaredFrameSurfaces(spec); len(surfaces) > 0 {
			if err := a.waitForFrameSurfacesReady(ctx, req.SlotID, spec, surfaces); err != nil {
				a.compensateFailedDirectCreate(ctx, req.SessionID, req.SlotID, attachedSession, relSocketDir, relEgressDir, gwAttachment)
				return AllocationResult{}, fmt.Errorf("graphical frame surface readiness check failed: %w", err)
			}
		}
	}

	return AllocationResult{
		SlotID:             req.SlotID,
		ResourceKind:       ResourceKindComposableSlot,
		WarmHit:            false,
		SocketRelDir:       relSocketDir,
		EgressSocketRelDir: relEgressDir,
		EgressGateway:      cloneSlotGateway(gwAttachment),
	}, nil
}

func (a *DualSlotAllocator) waitForWebReady(ctx context.Context, slotID, relDir, workloadUser string) error {
	probeCtx, cancel := context.WithTimeout(ctx, a.readinessTimeout)
	defer cancel()

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	var lastErr error
	for {
		obs, err := a.direct.InspectSlot(probeCtx, slotID)
		if err != nil {
			return err
		}
		if !obs.Present || !obs.Running {
			return errors.New("web capability container exited during startup")
		}
		if err := a.webProber.ProbeReady(probeCtx, relDir, workloadUser, obs.ContainerPID); err == nil {
			return nil
		} else {
			lastErr = err
		}
		select {
		case <-probeCtx.Done():
			if lastErr != nil {
				return fmt.Errorf("timed out waiting for web slot UDS readiness: %w", lastErr)
			}
			return probeCtx.Err()
		case <-ticker.C:
		}
	}
}

func (a *DualSlotAllocator) waitForFrameSurfacesReady(ctx context.Context, slotID string, spec CapabilitySpec, surfaces []string) error {
	probeCtx, cancel := context.WithTimeout(ctx, a.readinessTimeout)
	defer cancel()

	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	var lastErr error
	for {
		obs, err := a.direct.InspectSlot(probeCtx, slotID)
		if err != nil {
			return err
		}
		if !obs.Present || !obs.Running {
			return errors.New("graphical slot container exited during startup")
		}
		attemptCtx, attemptCancel := context.WithTimeout(probeCtx, 3*time.Second)
		probeErr := a.frameProber.ProbeFrameSurfaces(attemptCtx, slotID, spec, surfaces)
		attemptCancel()
		if probeErr == nil {
			return nil
		}
		if errors.Is(probeErr, ErrFrameCaptureUnsupported) {
			return probeErr
		}
		lastErr = probeErr

		select {
		case <-probeCtx.Done():
			if lastErr != nil {
				return fmt.Errorf("timed out waiting for frame surfaces %v readiness: %w", surfaces, lastErr)
			}
			return probeCtx.Err()
		case <-ticker.C:
		}
	}
}

func (a *DualSlotAllocator) compensateFailedDirectCreate(ctx context.Context, sessionID, slotID string, attachedSession bool, relSocketDir, relEgressDir string, gwAttachment *SlotGatewayAttachment) {
	compCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()

	// Always sever gateway container & uplink FIRST so a stuck workload cannot
	// retain outbound internet connectivity even if workload removal fails.
	if gwAttachment != nil && a.gatewayEgress != nil && gwAttachment.GatewayContainer != "" {
		_ = a.gatewayEgress.StopSlotGateway(compCtx, SlotGatewayAttachment{
			GatewayContainer: gwAttachment.GatewayContainer,
			LeaseID:          gwAttachment.LeaseID,
			PolicyDigest:     gwAttachment.PolicyDigest,
		})
	}

	removeErr := a.direct.StopAndRemoveSlot(compCtx, slotID)
	if attachedSession && a.sessionMembers != nil {
		if removeErr != nil {
			_ = a.sessionMembers.MarkSessionMemberUnknown(compCtx, sessionID, slotID)
		} else {
			_ = a.sessionMembers.DetachSessionMember(compCtx, sessionID, slotID)
		}
	}
	if removeErr == nil && relSocketDir != "" && a.socketDirs != nil {
		_ = a.socketDirs.CleanupSlotDir(relSocketDir)
	}
	if removeErr == nil && relEgressDir != "" && a.egress != nil {
		_ = a.egress.StopSlotEgress(relEgressDir)
	}
	if removeErr == nil && gwAttachment != nil && a.gatewayEgress != nil {
		_ = a.gatewayEgress.StopSlotGateway(compCtx, *gwAttachment)
	}
}

// DestroySlot stops and removes the container using its persisted ResourceKind
// (handling warm-idle even when warmPool == nil, P0-7), detaches session
// membership (or marks unknown on failure), and cleans up the UDS directory.
func (a *DualSlotAllocator) DestroySlot(ctx context.Context, slotID string, req DestroySlotRequest) error {
	kind := req.ResourceKind
	if kind == "" {
		if strings.HasPrefix(slotID, "warm-") {
			kind = ResourceKindWarmIdle
		} else {
			kind = ResourceKindComposableSlot
		}
	}

	// Cut outbound egress FIRST before removing the workload so that even if
	// workload removal fails, the slot cannot continue talking to the internet.
	var preCutErr error
	if req.EgressGateway != nil && a.gatewayEgress != nil && req.EgressGateway.GatewayContainer != "" {
		preCutErr = a.gatewayEgress.StopSlotGateway(context.WithoutCancel(ctx), SlotGatewayAttachment{
			GatewayContainer: req.EgressGateway.GatewayContainer,
			LeaseID:          req.EgressGateway.LeaseID,
			PolicyDigest:     req.EgressGateway.PolicyDigest,
		})
	}

	var removeErr error
	if kind == ResourceKindWarmIdle {
		if a.warmPool != nil {
			removeErr = a.warmPool.Destroy(ctx, slotID)
		} else if typed, ok := a.direct.(TypedDirectSlotDriver); ok {
			removeErr = typed.StopAndRemoveSlotByKind(ctx, slotID, ResourceKindWarmIdle)
		} else {
			removeErr = a.direct.StopAndRemoveSlot(ctx, slotID)
		}
	} else {
		if typed, ok := a.direct.(TypedDirectSlotDriver); ok {
			removeErr = typed.StopAndRemoveSlotByKind(ctx, slotID, ResourceKindComposableSlot)
		} else {
			removeErr = a.direct.StopAndRemoveSlot(ctx, slotID)
		}
	}

	if removeErr != nil {
		if a.sessionMembers != nil && req.SessionID != "" {
			_ = a.sessionMembers.MarkSessionMemberUnknown(context.WithoutCancel(ctx), req.SessionID, slotID)
		}
		if preCutErr != nil {
			return errors.Join(preCutErr, removeErr)
		}
		return removeErr
	}

	var errs []error
	if preCutErr != nil {
		errs = append(errs, preCutErr)
	}
	if a.sessionMembers != nil && req.SessionID != "" {
		if err := a.sessionMembers.DetachSessionMember(context.WithoutCancel(ctx), req.SessionID, slotID); err != nil {
			errs = append(errs, err)
		}
	}
	if req.SocketRelDir != "" {
		if a.socketDirs == nil {
			errs = append(errs, errors.New("UDS directory cleaner unavailable for slot with socket_rel_dir"))
		} else if err := a.socketDirs.CleanupSlotDir(req.SocketRelDir); err != nil {
			errs = append(errs, err)
		}
	}
	if req.EgressSocketRelDir != "" {
		if a.egress == nil {
			errs = append(errs, errors.New("egress UDS cleaner unavailable for slot with egress_socket_rel_dir"))
		} else if err := a.egress.StopSlotEgress(req.EgressSocketRelDir); err != nil {
			errs = append(errs, err)
		}
	}
	if req.EgressGateway != nil {
		if a.gatewayEgress == nil {
			errs = append(errs, errors.New("egress gateway cleaner unavailable for slot with egress_gateway"))
		} else if err := a.gatewayEgress.StopSlotGateway(context.WithoutCancel(ctx), *req.EgressGateway); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// VerifyMountedSlot re-validates observed mount evidence against the active
// WorkspaceSession during startup recovery (P0-8, P0-A). Fails closed when the
// session coordinator or session ID is missing.
func (a *DualSlotAllocator) VerifyMountedSlot(ctx context.Context, sessionID, slotID string, evidence instance.WorkspaceMountEvidence) error {
	if a.sessionMembers == nil {
		return errors.New("workspace session coordinator unavailable for mounted slot verification")
	}
	if sessionID == "" {
		return fmt.Errorf("%w: missing workspace session id for mounted slot %q", instance.ErrOwnershipMismatch, slotID)
	}
	return a.sessionMembers.ConfirmSessionMemberActive(ctx, sessionID, slotID, evidence)
}

// ListLiveSlots delegates to DirectSlotDriver for startup recovery (includes
// both composable-slot and warm-idle containers, P0-7).
func (a *DualSlotAllocator) ListLiveSlots(ctx context.Context) ([]RuntimeSlotInfo, error) {
	return a.direct.ListSlots(ctx)
}

// InspectLiveSlot delegates to DirectSlotDriver for startup recovery.
func (a *DualSlotAllocator) InspectLiveSlot(ctx context.Context, slotID string) (RuntimeSlotInfo, error) {
	return a.InspectLiveSlotByKind(ctx, slotID, ResourceKindComposableSlot)
}

// InspectLiveSlotByKind inspects a slot using its persisted ResourceKind (P0-7).
func (a *DualSlotAllocator) InspectLiveSlotByKind(ctx context.Context, slotID, resourceKind string) (RuntimeSlotInfo, error) {
	var (
		obs DirectSlotObservation
		err error
	)
	if typed, ok := a.direct.(TypedDirectSlotDriver); ok && resourceKind != "" {
		obs, err = typed.InspectSlotByKind(ctx, slotID, resourceKind)
	} else {
		obs, err = a.direct.InspectSlot(ctx, slotID)
	}
	if err != nil {
		return RuntimeSlotInfo{}, err
	}
	return RuntimeSlotInfo{
		SlotID:            obs.SlotID,
		ResourceKind:      obs.ResourceKind,
		Present:           obs.Present,
		Running:           obs.Running,
		WorkspaceKeyHash:  obs.WorkspaceKeyHash,
		SessionID:         obs.SessionID,
		SlotGeneration:    obs.SlotGeneration,
		CapabilityID:      obs.CapabilityID,
		SpecDigest:        obs.SpecDigest,
		WorkspaceEvidence: obs.WorkspaceEvidence,
	}, nil
}

var (
	_ RichSlotAllocator      = (*DualSlotAllocator)(nil)
	_ RuntimeReconciler      = (*DualSlotAllocator)(nil)
	_ TypedRuntimeReconciler = (*DualSlotAllocator)(nil)
	_ MountedSlotVerifier    = (*DualSlotAllocator)(nil)
)
