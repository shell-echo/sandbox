// Package composable orchestrates Workspace-centric composable sandbox slots.
// Capability definitions, policies, and composite routing are driven strictly
// by a compiled Capability Registry, with durable Workspace/Slot state
// transitions, 5-tuple generation fencing, in-flight allocation barriers before
// session release, single-flight attach idempotency, unified slot teardown, and
// bidirectional crash-safe startup recovery.
package composable

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/warmpool"
)

const compensationTimeout = 30 * time.Second

// Capability identifies a declarative capability compiled into the Registry.
type Capability string

const (
	CapabilityCoding  Capability = PresetCoding
	CapabilityBrowser Capability = PresetBrowser
	CapabilityDesktop Capability = PresetDesktop
	CapabilityFull    Capability = PresetFull
	CapabilityVSCode  Capability = PresetVSCode
	CapabilityJupyter Capability = PresetJupyter
)

// Validate checks only identifier syntax; whether a capability exists and is
// enabled is enforced by the compiled Registry.
func (c Capability) Validate() error {
	if !config.IsValidCapabilityID(string(c)) {
		return fmt.Errorf("invalid capability identifier %q", c)
	}
	return nil
}

var (
	ErrInvalidWorkspace         = errors.New("invalid composable workspace request")
	ErrWorkspaceExists          = errors.New("workspace already exists")
	ErrWorkspaceMissing         = errors.New("workspace not found")
	ErrWorkspaceBusy            = errors.New("workspace is not in ready state")
	ErrSlotMissing              = errors.New("capability slot not attached")
	ErrStaleGeneration          = errors.New("workspace or slot generation superseded")
	ErrCapacityExceeded         = errors.New("composable resource capacity exceeded")
	ErrNotRecovered             = errors.New("composable manager startup recovery has not completed")
	ErrUnauthorized             = errors.New("caller is not authorized for this workspace")
	ErrNetworkPolicyUnsupported = errors.New("predefined outbound network policy egress is not enabled on this host")
)

// NetworkPolicySummary is a safe public summary of one server-preconfigured
// outbound network policy. It omits upstream proxy topology and credentials.
type NetworkPolicySummary struct {
	Ref                      string   `json:"ref"`
	Transport                string   `json:"transport,omitempty"`
	Mode                     string   `json:"mode"`
	AllowedHosts             []string `json:"allowed_hosts"`
	DeniedHosts              []string `json:"denied_hosts,omitempty"`
	AllowedPorts             []int    `json:"allowed_ports"`
	AllowRedirects           bool     `json:"allow_redirects"`
	Digest                   string   `json:"digest,omitempty"`
	MaxTunnelsPerSlot        int      `json:"max_tunnels_per_slot,omitempty"`
	MaxTunnelBytesTotal      int64    `json:"max_tunnel_bytes_total,omitempty"`
	MaxSlotBytesTotal        int64    `json:"max_slot_bytes_total,omitempty"`
	MaxDNSQPS                int      `json:"max_dns_qps,omitempty"`
	MaxConnectQPS            int      `json:"max_connect_qps,omitempty"`
	IdleTimeoutSeconds       int      `json:"idle_timeout_seconds,omitempty"`
	MaxTunnelDurationSeconds int      `json:"max_tunnel_duration_seconds,omitempty"`
}

// WorkspaceSpec declares initial capability composition for one Workspace.
type WorkspaceSpec struct {
	ID               string
	OwnerSubject     string
	TenantID         string
	Capabilities     []Capability
	SharedVolume     string
	NetworkID        string
	NetworkPolicyRef string
}

// Validate checks workspace identity, shared volume name, and capability syntax.
func (s WorkspaceSpec) Validate() error {
	if err := instance.ValidateID(s.ID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	if s.TenantID == "" {
		return fmt.Errorf("%w: tenant_id is required", ErrInvalidWorkspace)
	}
	if len(s.Capabilities) == 0 {
		return fmt.Errorf("%w: at least one capability is required", ErrInvalidWorkspace)
	}
	for _, capName := range s.Capabilities {
		if err := capName.Validate(); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
		}
	}
	if s.SharedVolume != "" {
		if err := instance.ValidateVolumeName(s.SharedVolume); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
		}
	}
	if s.NetworkPolicyRef != "" && !config.IsValidCapabilityID(s.NetworkPolicyRef) {
		return fmt.Errorf("%w: invalid network_policy_ref %q", ErrInvalidWorkspace, s.NetworkPolicyRef)
	}
	return nil
}

// Slot records one attached execution container bound to a Workspace.
type Slot struct {
	Capability         Capability
	SlotID             string
	ResourceKind       string
	SlotGeneration     uint64
	AccessMode         AccessMode
	State              SlotLifecycleState
	WarmHit            bool
	SpecDigest         string
	SocketRelDir       string
	EgressSocketRelDir string
	EgressGateway      *SlotGatewayAttachment
	RuntimeRef         *RuntimeRef
	CreatedAt          time.Time
}

// WorkspaceState is a safe snapshot of a Workspace and its attached Slots.
type WorkspaceState struct {
	ID               string
	OwnerSubject     string
	TenantID         string
	Generation       uint64
	SessionID        string
	SharedVolume     string
	NetworkPolicyRef string
	State            WorkspaceLifecycleState
	Slots            map[Capability]Slot
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// SlotAllocator abstracts legacy Warm Pool (or simple runtime) slot allocation.
type SlotAllocator interface {
	Claim(ctx context.Context, profile string, binding warmpool.TenantBinding) (warmpool.ClaimedSlot, error)
	Destroy(ctx context.Context, id string) error
}

// AllocationRequest carries the compiled capability spec, ownership metadata,
// and server-assigned slot identity for direct or warm allocation.
type AllocationRequest struct {
	WorkspaceID         string
	WorkspaceGeneration uint64
	WorkspaceKeyHash    string
	OwnerSubject        string
	TenantID            string
	SessionID           string
	SlotID              string
	SlotGeneration      uint64
	SharedVolume        string
	NetworkID           string
	NetworkPolicyRef    string
	SocketRelDir        string
	AccessMode          AccessMode
	Spec                CapabilitySpec
}

// AllocationResult returns the concrete runtime handle and optional UDS sub-dir.
type AllocationResult struct {
	SlotID             string
	ResourceKind       string
	WarmHit            bool
	SocketRelDir       string
	EgressSocketRelDir string
	EgressGateway      *SlotGatewayAttachment
	RuntimeRef         *RuntimeRef
}

// DestroySlotRequest supplies context for tearing down a slot container,
// releasing its WorkspaceSession membership, and cleaning its UDS directory.
type DestroySlotRequest struct {
	WorkspaceID        string
	SessionID          string
	CapabilityID       string
	ResourceKind       string
	SlotGen            uint64
	SocketRelDir       string
	EgressSocketRelDir string
	EgressGateway      *SlotGatewayAttachment
	RuntimeRef         *RuntimeRef
}

// RichSlotAllocator is the full allocation interface consuming compiled specs
// and server-assigned slot IDs.
type RichSlotAllocator interface {
	Allocate(ctx context.Context, req AllocationRequest) (AllocationResult, error)
	DestroySlot(ctx context.Context, slotID string, req DestroySlotRequest) error
}

// RuntimeSlotInfo captures an observed live container for startup recovery.
type RuntimeSlotInfo struct {
	SlotID            string
	ResourceKind      string
	Present           bool
	Running           bool
	WorkspaceKeyHash  string
	SessionID         string
	SlotGeneration    uint64
	CapabilityID      string
	SpecDigest        string
	WorkspaceEvidence instance.WorkspaceMountEvidence
}

// RuntimeReconciler enumerates and inspects live composable and warm-idle containers.
type RuntimeReconciler interface {
	ListLiveSlots(ctx context.Context) ([]RuntimeSlotInfo, error)
	InspectLiveSlot(ctx context.Context, slotID string) (RuntimeSlotInfo, error)
}

// TypedRuntimeReconciler optionally inspects a slot knowing its ResourceKind
// (composable-slot vs warm-idle) so recovered warm slots never hit an
// ownership-mismatch error (P0-7).
type TypedRuntimeReconciler interface {
	InspectLiveSlotByKind(ctx context.Context, slotID, resourceKind string) (RuntimeSlotInfo, error)
}

// MountedSlotVerifier optionally re-validates observed runtime workspace mount
// evidence against the persistent WorkspaceSession during Recover (P0-8).
type MountedSlotVerifier interface {
	VerifyMountedSlot(ctx context.Context, sessionID, slotID string, evidence instance.WorkspaceMountEvidence) error
}

// WorkspaceSessionSummary summarizes an active WorkspaceSession in the storage
// registry for bidirectional crash recovery (P0-4).
type WorkspaceSessionSummary struct {
	SessionID         string
	LogicalID         string
	TenantID          string
	ActiveMemberCount int
}

// WorkspaceSessionHook coordinates persistent storage ownership (WorkspaceSession)
// with Composable Workspace lifecycle transitions.
type WorkspaceSessionHook interface {
	OpenSession(ctx context.Context, workspaceID, ownerSubject, tenantID string) (sessionID string, physicalVolume string, err error)
	CloseSession(ctx context.Context, sessionID string) error
}

// WorkspaceSessionReconciler optionally enumerates active sessions from the
// Workspace Registry so Recover can reconcile orphaned sessions (P0-4).
type WorkspaceSessionReconciler interface {
	ListActiveSessions() []WorkspaceSessionSummary
}

// WorkspaceSessionFlusher optionally flushes a multi-slot cloud-backed
// WorkspaceSession (such as S3 incremental delta sync) without tearing down
// attached slots.
type WorkspaceSessionFlusher interface {
	FlushSession(ctx context.Context, sessionID string) error
}

// SlotRevokeFunc is invoked whenever a slot is draining/detaching or its
// workspace is destroyed so active Gateway connections are terminated immediately.
type SlotRevokeFunc func(workspaceID, slotID string, slotGen uint64)

type legacyAllocatorAdapter struct {
	inner SlotAllocator
}

func (a legacyAllocatorAdapter) Allocate(ctx context.Context, req AllocationRequest) (AllocationResult, error) {
	claimed, err := a.inner.Claim(ctx, req.Spec.ID, warmpool.TenantBinding{
		TenantID:  req.TenantID,
		SandboxID: fmt.Sprintf("%s-%s", req.WorkspaceID, req.Spec.ID),
		NetworkID: req.NetworkID,
		ConfigRef: req.SharedVolume,
	})
	if err != nil {
		return AllocationResult{}, err
	}
	kind := ResourceKindComposableSlot
	if claimed.WarmHit || strings.HasPrefix(claimed.ID, "warm-") {
		kind = ResourceKindWarmIdle
	}
	return AllocationResult{SlotID: claimed.ID, ResourceKind: kind, WarmHit: claimed.WarmHit}, nil
}

func (a legacyAllocatorAdapter) DestroySlot(ctx context.Context, slotID string, _ DestroySlotRequest) error {
	return a.inner.Destroy(ctx, slotID)
}

type attachKey struct {
	tenantID    string
	workspaceID string
	wsGen       uint64
	capID       string
}

type inflightAttach struct {
	done chan struct{}
	slot Slot
	err  error
}

type wsAllocKey struct {
	tenantID    string
	workspaceID string
	wsGen       uint64
}

type wsSessionLock struct {
	mu   sync.Mutex
	refs int
}

type inflightAllocHandle struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// RegistryReloadableAllocator is optionally implemented by RichSlotAllocator
// backends (such as DualSlotAllocator) that maintain their own compiled
// Registry snapshot and must stay synchronized on hot reload.
type RegistryReloadableAllocator interface {
	ReloadRegistry(next *Registry) error
}

// Manager coordinates Workspace lifecycles, hot-attach/detach, Registry-driven
// routing, persistent state transitions, generation fencing, and recovery.
type Manager struct {
	registry                 atomic.Pointer[Registry]
	store                    StateStore
	allocator                RichSlotAllocator
	reconciler               RuntimeReconciler
	sessionHook              WorkspaceSessionHook
	snapshotter              WorkspaceSnapshotter
	snapshots                *SnapshotStore
	snapshotPolicy           SnapshotSecurityPolicy
	slotExec                 SlotExecutor
	slotStreamExec           SlotStreamExecutor
	slotFiles                SlotFileTransferDriver
	projectedMountPath       string
	execJobs                 *composableExecJobManager
	slotInteractive          *slotInteractiveBridge
	codePool                 *instance.CodeKernelPool
	frameCapturer            SlotFrameCapturer
	framePolicy              FrameCapturePolicy
	framePolicySet           bool
	frameCoord               *frameCaptureCoordinator
	ptyOpener                SlotPTYOpener
	rfbOpener                SlotRFBOpener
	liveFeatures             LiveFeatureFlags
	recordingFeatures        RecordingFeatureFlags
	networkPolicies          map[string]NetworkPolicySummary
	networkPolicyOrder       []string
	egressEnabled            bool
	egressEvents             *EgressEventStore
	quotaCtrl                QuotaController
	usageSink                UsageSink
	lifecycleMetrics         LifecycleMetrics
	lifecycleSummaryObserver LifecycleSummaryObserver
	previewBroker            *PreviewBroker
	haCoord                  HACoordinator
	slotActiveProbe          func(slotID string, slotGen uint64) bool
	onSlotRevoke             SlotRevokeFunc
	requireRecovery          bool
	gatewayEnabled           bool
	udsEnabled               bool
	webTransport             string
	clock                    func() time.Time

	mu                   sync.Mutex
	recoverMu            sync.Mutex
	reloadMu             sync.Mutex
	reapMu               sync.Mutex
	recovered            bool
	inflight             map[attachKey]*inflightAttach
	activeAlloc          map[wsAllocKey]map[*inflightAllocHandle]struct{}
	slotActivity         map[string]time.Time
	slotPins             map[string]int
	reapingSlots         map[string]struct{}
	reloadNotify         map[chan struct{}]struct{}
	codeBindings         map[string]slotCodeBinding
	lifecycleOwners      map[string]string
	lifecycleShared      map[string]int
	pendingQuotaReleases map[string]struct{}
	sessionLocksMu       sync.Mutex
	sessionLocks         map[string]*wsSessionLock

	// Optional test-only synchronization hooks for deterministic concurrency tests.
	testHookBeforeIdleDecision func(capID Capability)
	testHookBeforeEnsureReuse  func(capID Capability)
}

// ManagerOption customizes Manager construction.
type ManagerOption func(*Manager)

// WithRegistry binds an explicitly compiled Capability Registry snapshot.
func WithRegistry(registry *Registry) ManagerOption {
	return func(m *Manager) {
		if registry != nil {
			m.registry.Store(registry)
		}
	}
}

// WithStartupGatewayFlags records whether the Web Gateway and UDS runtime
// boundary were initialized at startup so hot reloads fail closed if a newly
// enabled plugin requires Web/UDS infrastructure that was not started.
func WithStartupGatewayFlags(gatewayEnabled, udsEnabled bool) ManagerOption {
	return func(m *Manager) {
		m.gatewayEnabled = gatewayEnabled
		m.udsEnabled = udsEnabled
	}
}

// WithStartupWebTransport records the active Web Gateway slot transport backend
// ("linux_uds" or "docker_exec_mux") so Recover() deterministically tears down
// persisted Web slots created under an incompatible transport after a restart.
func WithStartupWebTransport(transport string) ManagerOption {
	return func(m *Manager) {
		m.webTransport = strings.TrimSpace(transport)
	}
}

// WithStore binds a persistent file-backed *Store (in-memory if nil/omitted).
func WithStore(store *Store) ManagerOption {
	return func(m *Manager) {
		if store != nil {
			m.store = store
		}
	}
}

// WithRichAllocator replaces the allocator with a spec-aware RichSlotAllocator.
func WithRichAllocator(allocator RichSlotAllocator) ManagerOption {
	return func(m *Manager) {
		if allocator != nil {
			m.allocator = allocator
		}
	}
}

// WithRuntimeReconciler wires live runtime discovery/inspection for Recover().
func WithRuntimeReconciler(reconciler RuntimeReconciler) ManagerOption {
	return func(m *Manager) {
		m.reconciler = reconciler
	}
}

// WithSessionHook wires persistent WorkspaceSession ownership coordination.
func WithSessionHook(hook WorkspaceSessionHook) ManagerOption {
	return func(m *Manager) {
		m.sessionHook = hook
	}
}

// WithSnapshotSupport enables first-class point-in-time Workspace Snapshots
// backed by snapshotter and store.
func WithSnapshotSupport(snapshotter WorkspaceSnapshotter, store *SnapshotStore) ManagerOption {
	return func(m *Manager) {
		if snapshotter != nil && store != nil {
			m.snapshotter = snapshotter
			m.snapshots = store
		}
	}
}

// WithNetworkPolicies configures the operator-preconfigured outbound network
// policies available for workspace network_policy_ref references and records
// whether the host UDS egress proxy runtime is active.
func WithNetworkPolicies(policies []NetworkPolicySummary, egressEnabled bool) ManagerOption {
	return func(m *Manager) {
		m.egressEnabled = egressEnabled
		if len(policies) == 0 {
			return
		}
		m.networkPolicies = make(map[string]NetworkPolicySummary, len(policies))
		m.networkPolicyOrder = make([]string, 0, len(policies))
		for _, p := range policies {
			if p.Ref == "" {
				continue
			}
			cp := NetworkPolicySummary{
				Ref:                      p.Ref,
				Transport:                p.Transport,
				Mode:                     p.Mode,
				AllowedHosts:             append([]string(nil), p.AllowedHosts...),
				DeniedHosts:              append([]string(nil), p.DeniedHosts...),
				AllowedPorts:             append([]int(nil), p.AllowedPorts...),
				AllowRedirects:           p.AllowRedirects,
				Digest:                   p.Digest,
				MaxTunnelsPerSlot:        p.MaxTunnelsPerSlot,
				MaxTunnelBytesTotal:      p.MaxTunnelBytesTotal,
				MaxSlotBytesTotal:        p.MaxSlotBytesTotal,
				MaxDNSQPS:                p.MaxDNSQPS,
				MaxConnectQPS:            p.MaxConnectQPS,
				IdleTimeoutSeconds:       p.IdleTimeoutSeconds,
				MaxTunnelDurationSeconds: p.MaxTunnelDurationSeconds,
			}
			m.networkPolicies[p.Ref] = cp
			m.networkPolicyOrder = append(m.networkPolicyOrder, p.Ref)
		}
		slices.Sort(m.networkPolicyOrder)
	}
}

// WithEgressEvents attaches a bounded per-workspace egress audit event store.
func WithEgressEvents(store *EgressEventStore) ManagerOption {
	return func(m *Manager) {
		m.egressEvents = store
	}
}

// ListWorkspaceEgressEventsForTenant verifies tenant ownership of workspaceID
// and returns up to limit recent sanitized outbound egress audit events.
func (m *Manager) ListWorkspaceEgressEventsForTenant(tenantID, workspaceID string, limit int) (WorkspaceEgressEvents, error) {
	if _, err := m.SnapshotForTenant(tenantID, workspaceID); err != nil {
		return WorkspaceEgressEvents{}, err
	}
	if m.egressEvents == nil {
		return WorkspaceEgressEvents{
			WorkspaceID: workspaceID,
			Events:      []egresscore.AuditEvent{},
		}, nil
	}
	return m.egressEvents.List(tenantID, workspaceID, limit), nil
}

// ListNetworkPolicies returns safe summaries of all operator-preconfigured
// outbound network policies (empty when none are configured or egress is off).
func (m *Manager) ListNetworkPolicies() []NetworkPolicySummary {
	if m == nil || !m.egressEnabled || len(m.networkPolicyOrder) == 0 {
		return []NetworkPolicySummary{}
	}
	out := make([]NetworkPolicySummary, 0, len(m.networkPolicyOrder))
	for _, ref := range m.networkPolicyOrder {
		p := m.networkPolicies[ref]
		mode := p.Mode
		if mode == "" {
			mode = config.NetworkPolicyModeAllowlist
		}
		out = append(out, NetworkPolicySummary{
			Ref:                      p.Ref,
			Transport:                p.Transport,
			Mode:                     mode,
			AllowedHosts:             append([]string(nil), p.AllowedHosts...),
			DeniedHosts:              append([]string(nil), p.DeniedHosts...),
			AllowedPorts:             append([]int(nil), p.AllowedPorts...),
			AllowRedirects:           p.AllowRedirects,
			Digest:                   p.Digest,
			MaxTunnelsPerSlot:        p.MaxTunnelsPerSlot,
			MaxTunnelBytesTotal:      p.MaxTunnelBytesTotal,
			MaxSlotBytesTotal:        p.MaxSlotBytesTotal,
			MaxDNSQPS:                p.MaxDNSQPS,
			MaxConnectQPS:            p.MaxConnectQPS,
			IdleTimeoutSeconds:       p.IdleTimeoutSeconds,
			MaxTunnelDurationSeconds: p.MaxTunnelDurationSeconds,
		})
	}
	return out
}

// WithOnSlotRevoke registers a callback invoked before detaching or destroying a slot.
// Multiple WithOnSlotRevoke options are chained in registration order.
func WithOnSlotRevoke(fn SlotRevokeFunc) ManagerOption {
	return func(m *Manager) {
		if fn == nil {
			return
		}
		if m.onSlotRevoke == nil {
			m.onSlotRevoke = fn
			return
		}
		prev := m.onSlotRevoke
		m.onSlotRevoke = func(workspaceID, slotID string, slotGen uint64) {
			prev(workspaceID, slotID, slotGen)
			fn(workspaceID, slotID, slotGen)
		}
	}
}

// WithRequireRecovery enforces that Recover() must succeed before serving mutations.
func WithRequireRecovery(required bool) ManagerOption {
	return func(m *Manager) {
		m.requireRecovery = required
	}
}

// WithClock overrides the clock (useful in deterministic tests).
func WithClock(clock func() time.Time) ManagerOption {
	return func(m *Manager) {
		if clock != nil {
			m.clock = clock
		}
	}
}

// NewManager creates a composable Workspace manager backed by a legacy
// SlotAllocator (or RichSlotAllocator via WithRichAllocator) and compiled Registry.
func NewManager(allocator SlotAllocator, opts ...ManagerOption) (*Manager, error) {
	m := &Manager{
		projectedMountPath: instance.DefaultProjectedTargetPath,
		clock:              func() time.Time { return time.Now().UTC() },
		frameCoord:         newFrameCaptureCoordinator(),
		execJobs:           newComposableExecJobManager(),
		inflight:           make(map[attachKey]*inflightAttach),
		activeAlloc:        make(map[wsAllocKey]map[*inflightAllocHandle]struct{}),
		slotActivity:       make(map[string]time.Time),
		slotPins:           make(map[string]int),
		codeBindings:       make(map[string]slotCodeBinding),
		sessionLocks:       make(map[string]*wsSessionLock),
	}
	if allocator != nil {
		if rich, ok := allocator.(RichSlotAllocator); ok {
			m.allocator = rich
		} else {
			m.allocator = legacyAllocatorAdapter{inner: allocator}
		}
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	WithOnSlotRevoke(func(_ string, slotID string, slotGen uint64) {
		m.cancelExecJobsForSlot(slotID, slotGen)
	})(m)
	if m.allocator == nil {
		return nil, errors.New("slot allocator is required")
	}
	if m.registry.Load() == nil {
		reg, err := Compile(CompileInput{})
		if err != nil {
			return nil, fmt.Errorf("compile default capability registry: %w", err)
		}
		m.registry.Store(reg)
	}
	if m.store == nil {
		st, err := OpenStore("")
		if err != nil {
			return nil, err
		}
		m.store = st
	}
	if !m.requireRecovery {
		m.recovered = true
	}
	return m, nil
}

// Registry returns the current compiled Capability Registry snapshot governing
// this Manager. Callers within a multi-step operation should capture it once.
func (m *Manager) Registry() *Registry {
	return m.registry.Load()
}

// ReloadRegistry atomically swaps the live Capability Registry snapshot after
// enforcing fail-closed startup invariants:
//   - next must be non-nil and preserve the exact startup RuntimePolicy ceilings
//   - next must not enable Web/UDS capabilities unless Gateway/UDS were wired at startup
//   - warm-pool capability topology/digests must remain unchanged
//
// On any failure, the previous Registry remains active untouched.
func (m *Manager) ReloadRegistry(next *Registry) error {
	if next == nil {
		return errors.New("next capability registry is required")
	}
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	m.recoverMu.Lock()
	defer m.recoverMu.Unlock()

	cur := m.registry.Load()
	if cur != nil && !cur.Policy().Equal(next.Policy()) {
		return fmt.Errorf("%w: runtime policy changed on reload; restart required", ErrPolicyCeilingExceeds)
	}
	if next.HasEnabledWebCapabilities() && !m.gatewayEnabled {
		return fmt.Errorf("%w: cannot hot-enable web capabilities when Web Gateway was not started", ErrInvalidRegistry)
	}
	if next.HasEnabledUDSCapabilities() && !m.udsEnabled {
		return fmt.Errorf("%w: cannot hot-enable UDS capabilities when UDS transport was not started", ErrInvalidRegistry)
	}
	if reloader, ok := m.allocator.(RegistryReloadableAllocator); ok {
		if err := reloader.ReloadRegistry(next); err != nil {
			return err
		}
	}
	// Linearize Registry publication with idle-reaper TTL/admission checks under
	// leaf lock m.mu and wake any adaptive idle reapers to recompute sweep intervals.
	m.mu.Lock()
	m.registry.Store(next)
	for ch := range m.reloadNotify {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	m.mu.Unlock()

	// Revoke active Gateway streams/sessions for any live slot whose capability
	// was disabled or whose compiled SpecDigest/Adapter/ViewPolicy changed on
	// reload, so tightened view_policy or disabled Web plugins take effect
	// immediately on open WebSocket tunnels and cached browser sessions.
	for _, ws := range m.store.ListWorkspaces() {
		for _, slot := range ws.Slots {
			if slot.SlotID == "" {
				continue
			}
			nextSpec, nextErr := next.GetEnabled(slot.CapabilityID)
			if nextErr != nil {
				if m.onSlotRevoke != nil {
					m.onSlotRevoke(ws.ID, slot.SlotID, slot.SlotGeneration)
				}
				m.clearFrameStateForSlot(slot.SlotID)
				continue
			}
			if cur != nil {
				if curSpec, ok := cur.Get(slot.CapabilityID); !ok ||
					curSpec.SpecDigest != nextSpec.SpecDigest ||
					curSpec.Adapter != nextSpec.Adapter {
					if m.onSlotRevoke != nil {
						m.onSlotRevoke(ws.ID, slot.SlotID, slot.SlotGeneration)
					}
					m.clearFrameStateForSlot(slot.SlotID)
				}
			}
		}
	}
	m.RecordCatalogReload(m.clock().UTC())
	return nil
}

// FlushWorkspaceSessionForTenant triggers an explicit durable delta flush for
// a workspace's active WorkspaceSession when the wired WorkspaceSessionHook
// implements WorkspaceSessionFlusher (no-op on local backends or workspaces
// without an active storage session).
func (m *Manager) FlushWorkspaceSessionForTenant(ctx context.Context, tenantID, workspaceID string) error {
	if err := m.checkRecovered(); err != nil {
		return err
	}
	ws, err := m.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		return err
	}
	if ws.State != WorkspaceReady {
		return fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if ws.SessionID == "" || m.sessionHook == nil {
		return nil
	}
	flusher, ok := m.sessionHook.(WorkspaceSessionFlusher)
	if !ok {
		return nil
	}
	return flusher.FlushSession(ctx, ws.SessionID)
}

func (m *Manager) checkRecovered() error {
	if m.store.NeedsRecovery() {
		return ErrNotRecovered
	}
	m.mu.Lock()
	ok := m.recovered
	m.mu.Unlock()
	if !ok {
		return ErrNotRecovered
	}
	return nil
}

// ResolveForAction returns the active Ready Slot handling capName for workspaceID.
func (m *Manager) ResolveForAction(ctx context.Context, workspaceID string, capName Capability, lazyAttach bool) (Slot, error) {
	return m.ResolveForActionForTenant(ctx, "", workspaceID, capName, lazyAttach)
}

// ResolveForActionForTenant resolves capName scoped to tenantID.
func (m *Manager) ResolveForActionForTenant(ctx context.Context, tenantID, workspaceID string, capName Capability, lazyAttach bool) (Slot, error) {
	if err := m.checkRecovered(); err != nil {
		return Slot{}, err
	}
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return Slot{}, err
	}
	defer releaseOp()
	reg := m.Registry()
	if _, err := reg.GetEnabled(string(capName)); err != nil {
		return Slot{}, err
	}
	ws, ok, err := m.store.GetWorkspaceExactIfHealthy(tenantID, workspaceID)
	if err != nil {
		return Slot{}, err
	}
	if !ok || ws.TenantID != tenantID {
		return Slot{}, ErrWorkspaceMissing
	}
	if ws.State != WorkspaceReady {
		return Slot{}, fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	readySlots := make(map[string]string, len(ws.Slots))
	for k, v := range ws.Slots {
		if v.State == SlotReady {
			readySlots[k] = v.SlotID
		}
	}
	providerCap, _, resolveErr := reg.ResolveActiveSlot(string(capName), readySlots)
	if resolveErr == nil {
		return slotFromPersisted(ws.Slots[providerCap]), nil
	}
	if !errors.Is(resolveErr, ErrSlotMissing) {
		return Slot{}, resolveErr
	}
	if !lazyAttach {
		return Slot{}, ErrSlotMissing
	}
	return m.AttachSlotForTenant(ctx, tenantID, workspaceID, ws.Generation, capName)
}

// Snapshot returns an isolated copy of a Workspace and its attached slots.
func (m *Manager) Snapshot(workspaceID string) (WorkspaceState, error) {
	return m.SnapshotForTenant("", workspaceID)
}

func (m *Manager) snapshotExactForTenant(tenantID, workspaceID string) (WorkspaceState, error) {
	if err := m.checkRecovered(); err != nil {
		return WorkspaceState{}, err
	}
	ws, ok, err := m.store.GetWorkspaceExactIfHealthy(tenantID, workspaceID)
	if err != nil {
		return WorkspaceState{}, err
	}
	if !ok || ws.TenantID != tenantID {
		return WorkspaceState{}, ErrWorkspaceMissing
	}
	return workspaceStateFromPersisted(ws), nil
}

// SnapshotForTenant returns a workspace snapshot only if recovered/healthy and
// owned by tenantID (P1-03: needsRecovery and snapshot copy occur under one RLock).
func (m *Manager) SnapshotForTenant(tenantID, workspaceID string) (WorkspaceState, error) {
	if err := m.checkRecovered(); err != nil {
		return WorkspaceState{}, err
	}
	ws, ok, err := m.store.GetWorkspaceForTenantIfHealthy(tenantID, workspaceID)
	if err != nil {
		return WorkspaceState{}, err
	}
	if !ok || (tenantID != "" && ws.TenantID != tenantID) {
		return WorkspaceState{}, ErrWorkspaceMissing
	}
	return workspaceStateFromPersisted(ws), nil
}

// ListWorkspaces returns snapshots of all workspaces (filtered by tenantID when
// non-empty), failing closed with ErrNotRecovered whenever recovery is required
// or a post-commit durability error is active (P1-03).
func (m *Manager) ListWorkspaces(tenantID string) ([]WorkspaceState, error) {
	if err := m.checkRecovered(); err != nil {
		return nil, err
	}
	all, err := m.store.ListWorkspacesIfHealthy()
	if err != nil {
		return nil, err
	}
	out := make([]WorkspaceState, 0, len(all))
	for _, ws := range all {
		if tenantID != "" && ws.TenantID != tenantID {
			continue
		}
		out = append(out, workspaceStateFromPersisted(ws))
	}
	return out, nil
}

// lookupWorkspaceExactLocked resolves ONLY the exact (tenantID, workspaceID)
// store key without wildcard empty-tenant scanning, guaranteeing that a
// transaction never mutates a tenant other than the one locked by
// enterWorkspaceOperation.
func lookupWorkspaceExactLocked(wss map[string]*PersistedWorkspace, tenantID, workspaceID string) (string, *PersistedWorkspace, bool) {
	k := WorkspaceStoreKey(tenantID, workspaceID)
	ws, ok := wss[k]
	return k, ws, ok
}

func workspaceUsage(ws *PersistedWorkspace) (slots int, mem int64) {
	for _, s := range ws.Slots {
		if s.State == SlotRemoved {
			continue
		}
		slots++
		mem += s.MemoryBytes
	}
	return slots, mem
}

func aggregateUsage(wss map[string]*PersistedWorkspace, quarantinedCount int) (slots int, mem int64) {
	slots = quarantinedCount
	for _, ws := range wss {
		s, m := workspaceUsage(ws)
		slots += s
		mem += m
	}
	return slots, mem
}

func slotFromPersisted(p *PersistedSlot) Slot {
	return Slot{
		Capability:         Capability(p.CapabilityID),
		SlotID:             p.SlotID,
		ResourceKind:       p.EffectiveResourceKind(),
		SlotGeneration:     p.SlotGeneration,
		AccessMode:         p.EffectiveAccessMode(),
		State:              p.State,
		WarmHit:            p.WarmHit,
		SpecDigest:         p.SpecDigest,
		SocketRelDir:       p.SocketRelDir,
		EgressSocketRelDir: p.EgressSocketRelDir,
		EgressGateway:      cloneSlotGateway(p.EgressGateway),
		RuntimeRef:         p.RuntimeRef.Clone(),
		CreatedAt:          p.CreatedAt,
	}
}

func workspaceStateFromPersisted(ws *PersistedWorkspace) WorkspaceState {
	slots := make(map[Capability]Slot, len(ws.Slots))
	for k, v := range ws.Slots {
		slots[Capability(k)] = slotFromPersisted(v)
	}
	return WorkspaceState{
		ID:               ws.ID,
		OwnerSubject:     ws.OwnerSubject,
		TenantID:         ws.TenantID,
		Generation:       ws.Generation,
		SessionID:        ws.SessionID,
		SharedVolume:     ws.SharedVolume,
		NetworkPolicyRef: ws.NetworkPolicyRef,
		State:            ws.State,
		Slots:            slots,
		CreatedAt:        ws.CreatedAt,
		UpdatedAt:        ws.UpdatedAt,
	}
}

// WorkspaceKeyHash computes the canonical deterministic SHA-256 identity hash
// binding runtime containers/Pods to a (tenantID, workspaceID) pair.
func WorkspaceKeyHash(tenantID, workspaceID string) string {
	return workspaceKeyHash(tenantID, workspaceID)
}

func workspaceKeyHash(tenantID, workspaceID string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("v1:%d:%s:%d:%s", len(tenantID), tenantID, len(workspaceID), workspaceID)))
	return hex.EncodeToString(sum[:])
}

func randomSlotID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "slot-" + hex.EncodeToString(raw[:]), nil
}
