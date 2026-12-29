// Package composable orchestrates Workspace-centric composable sandbox slots.
// Capability definitions, policies, and composite routing are driven strictly
// by a startup-compiled, runtime-immutable Capability Registry, with durable
// Workspace/Slot state transitions, 5-tuple generation fencing, in-flight
// allocation barriers before session release, single-flight attach idempotency,
// and bidirectional crash-safe startup recovery.
package composable

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable/uds"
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

// MountedSlotVerifier optionally re-validates observed Docker workspace mount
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
	store                    *Store
	allocator                RichSlotAllocator
	reconciler               RuntimeReconciler
	sessionHook              WorkspaceSessionHook
	snapshotter              WorkspaceSnapshotter
	snapshots                *SnapshotStore
	snapshotPolicy           SnapshotSecurityPolicy
	slotExec                 SlotExecutor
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
	slotActiveProbe          func(slotID string, slotGen uint64) bool
	onSlotRevoke             SlotRevokeFunc
	requireRecovery          bool
	gatewayEnabled           bool
	udsEnabled               bool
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
	codeBindings         map[string]slotCodeBinding
	lifecycleOwners      map[string]string
	lifecycleShared      map[string]int
	pendingQuotaReleases map[string]struct{}
	sessionLocksMu       sync.Mutex
	sessionLocks         map[string]*wsSessionLock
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

// WithStore binds a persistent Store (in-memory if nil/omitted).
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
		clock:        func() time.Time { return time.Now().UTC() },
		frameCoord:   newFrameCaptureCoordinator(),
		inflight:     make(map[attachKey]*inflightAttach),
		activeAlloc:  make(map[wsAllocKey]map[*inflightAllocHandle]struct{}),
		slotActivity: make(map[string]time.Time),
		slotPins:     make(map[string]int),
		codeBindings: make(map[string]slotCodeBinding),
		sessionLocks: make(map[string]*wsSessionLock),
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
	m.registry.Store(next)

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
	return nil
}

// QuarantinedSlots returns durably persisted live runtime slots discovered
// during Recover() that had no matching persisted ownership record.
func (m *Manager) QuarantinedSlots() []RuntimeSlotInfo {
	records := m.store.ListQuarantined()
	out := make([]RuntimeSlotInfo, 0, len(records))
	for _, r := range records {
		out = append(out, RuntimeSlotInfo{
			SlotID:           r.SlotID,
			ResourceKind:     r.ResourceKind,
			Present:          true,
			Running:          r.Running,
			WorkspaceKeyHash: r.WorkspaceKeyHash,
			SessionID:        r.SessionID,
			SlotGeneration:   r.SlotGeneration,
			CapabilityID:     r.CapabilityID,
			SpecDigest:       r.SpecDigest,
		})
	}
	return out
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

func (m *Manager) lockWorkspaceSession(key string) func() {
	m.sessionLocksMu.Lock()
	lk := m.sessionLocks[key]
	if lk == nil {
		lk = &wsSessionLock{}
		m.sessionLocks[key] = lk
	}
	lk.refs++
	m.sessionLocksMu.Unlock()

	lk.mu.Lock()
	return func() {
		lk.mu.Unlock()
		m.sessionLocksMu.Lock()
		lk.refs--
		if lk.refs == 0 {
			delete(m.sessionLocks, key)
		}
		m.sessionLocksMu.Unlock()
	}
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

func (m *Manager) registerInFlightAlloc(tenantID, wsID string, wsGen uint64, parent context.Context) (context.Context, func()) {
	allocCtx, cancel := context.WithCancel(parent)
	h := &inflightAllocHandle{cancel: cancel, done: make(chan struct{})}
	key := wsAllocKey{tenantID: tenantID, workspaceID: wsID, wsGen: wsGen}

	m.mu.Lock()
	if m.activeAlloc[key] == nil {
		m.activeAlloc[key] = make(map[*inflightAllocHandle]struct{})
	}
	m.activeAlloc[key][h] = struct{}{}
	m.mu.Unlock()

	return allocCtx, func() {
		cancel()
		m.mu.Lock()
		if set := m.activeAlloc[key]; set != nil {
			delete(set, h)
			if len(set) == 0 {
				delete(m.activeAlloc, key)
			}
		}
		m.mu.Unlock()
		close(h.done)
	}
}

func (m *Manager) cancelAndWaitInFlightAllocs(tenantID, wsID string, wsGen uint64) {
	key := wsAllocKey{tenantID: tenantID, workspaceID: wsID, wsGen: wsGen}
	m.mu.Lock()
	var handles []*inflightAllocHandle
	if set := m.activeAlloc[key]; set != nil {
		for h := range set {
			handles = append(handles, h)
		}
	}
	m.mu.Unlock()

	for _, h := range handles {
		h.cancel()
	}
	for _, h := range handles {
		<-h.done
	}
}

// ActiveEgressGatewayLeaseIDs returns the set of egress gateway lease IDs
// currently referenced by persisted slots across all tenants. Used by startup
// orphan-gateway sweeping after Recover completes.
func (m *Manager) ActiveEgressGatewayLeaseIDs() map[string]struct{} {
	leases := make(map[string]struct{})
	if m == nil || m.store == nil {
		return leases
	}
	for _, ws := range m.store.ListWorkspaces() {
		for _, slot := range ws.Slots {
			if slot.State == SlotRemoved || slot.EgressGateway == nil || slot.EgressGateway.LeaseID == "" {
				continue
			}
			leases[slot.EgressGateway.LeaseID] = struct{}{}
		}
	}
	return leases
}

// Recover performs bidirectional startup reconciliation across Composable Store,
// Workspace Session Registry, and live Docker containers (composable-slot AND
// warm-idle). All persistence errors are aggregated and block recovered=true
// (P0-4, P0-7, P0-8, P1-06, P1-15).
func (m *Manager) Recover(ctx context.Context) error {
	if ctx == nil {
		return errors.New("recovery context is required")
	}
	m.recoverMu.Lock()
	defer m.recoverMu.Unlock()

	// P1-C: Reset recovered=false at entry so a failed re-recovery never leaves
	// stale recovered=true state.
	m.mu.Lock()
	m.recovered = false
	m.mu.Unlock()

	var recErrs []error

	trackedSlotIDs := make(map[string]struct{})
	trackedSessionIDs := make(map[string]struct{})
	workspaces := m.store.ListWorkspaces()

	for _, ws := range workspaces {
		if ws.SessionID != "" {
			trackedSessionIDs[ws.SessionID] = struct{}{}
		}
		switch ws.State {
		case WorkspaceCreating, WorkspaceDestroying, WorkspaceOutcomeUnknown:
			allCleaned := true
			for _, slot := range ws.Slots {
				if slot.State == SlotRemoved {
					continue
				}
				trackedSlotIDs[slot.SlotID] = struct{}{}
				proceed, stampErr := m.stampRecoveredSlotTeardownStart(ctx, ws, slot)
				if stampErr != nil {
					allCleaned = false
					recErrs = append(recErrs, fmt.Errorf("recover workspace %s slot %s stamp teardown: %w", ws.ID, slot.SlotID, stampErr))
					continue
				}
				if !proceed {
					continue
				}
				if err := m.allocator.DestroySlot(ctx, slot.SlotID, DestroySlotRequest{
					WorkspaceID:        ws.ID,
					SessionID:          ws.SessionID,
					CapabilityID:       slot.CapabilityID,
					ResourceKind:       slot.EffectiveResourceKind(),
					SlotGen:            slot.SlotGeneration,
					SocketRelDir:       slot.SocketRelDir,
					EgressSocketRelDir: slot.EgressSocketRelDir,
					EgressGateway:      cloneSlotGateway(slot.EgressGateway),
				}); err != nil {
					allCleaned = false
					recErrs = append(recErrs, fmt.Errorf("recover workspace %s slot %s cleanup: %w", ws.ID, slot.SlotID, err))
					if mErr := m.markSlotOutcomeUnknown(ctx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, "recover_cleanup_failed"); mErr != nil {
						recErrs = append(recErrs, mErr)
					}
					continue
				}
				if fErr := m.finalizeRecoveredSlotRemoval(ctx, ws, slot, fmt.Sprintf("recover workspace %s slot %s", ws.ID, slot.SlotID)); fErr != nil {
					allCleaned = false
					recErrs = append(recErrs, fErr)
				}
			}
			if allCleaned {
				if m.sessionHook != nil && ws.SessionID != "" {
					if err := m.sessionHook.CloseSession(ctx, ws.SessionID); err != nil {
						recErrs = append(recErrs, fmt.Errorf("recover workspace %s close session: %w", ws.ID, err))
						continue
					}
				}
				wsKey := WorkspaceStoreKey(ws.TenantID, ws.ID)
				if err := m.store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
					if cur, ok := wss[wsKey]; ok && cur.Generation == ws.Generation {
						delete(wss, wsKey)
					}
					return nil
				}); err != nil {
					recErrs = append(recErrs, fmt.Errorf("recover workspace %s delete record: %w", ws.ID, err))
				}
			}

		case WorkspaceRestoring:
			// A process restart while in WorkspaceRestoring means the prior
			// in-flight RestoreSession died before completing; quarantine the
			// workspace as WorkspaceRestoreFailed so normal slot/exec paths
			// stay fail-closed and workspace data is NOT auto-deleted on
			// restart, while retry restore, Destroy, and Erasure work.
			wsKey := WorkspaceStoreKey(ws.TenantID, ws.ID)
			if err := m.store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
				if cur, ok := wss[wsKey]; ok && cur.Generation == ws.Generation && cur.State == WorkspaceRestoring {
					cur.State = WorkspaceRestoreFailed
					cur.UpdatedAt = m.clock()
				}
				return nil
			}); err != nil {
				recErrs = append(recErrs, fmt.Errorf("recover workspace %s quarantine interrupted restore: %w", ws.ID, err))
			}
			for _, slot := range ws.Slots {
				trackedSlotIDs[slot.SlotID] = struct{}{}
			}

		case WorkspaceRestoreFailed:
			// Preserve quarantined failed-restore workspaces across restarts so
			// operators/callers can either retry RestoreSnapshot or explicitly
			// Destroy/Erase them.
			for _, slot := range ws.Slots {
				trackedSlotIDs[slot.SlotID] = struct{}{}
			}

		case WorkspaceReady:
			for _, slot := range ws.Slots {
				trackedSlotIDs[slot.SlotID] = struct{}{}
				switch slot.State {
				case SlotPending, SlotCreating, SlotDraining, SlotRemoving, SlotOutcomeUnknown, SlotFailed:
					// P0-C: Include SlotFailed in recovery teardown so disabled or
					// previously-failed slots never linger with containers/UDS dirs.
					proceed, stampErr := m.stampRecoveredSlotTeardownStart(ctx, ws, slot)
					if stampErr != nil {
						recErrs = append(recErrs, fmt.Errorf("recover slot %s stamp teardown: %w", slot.SlotID, stampErr))
						continue
					}
					if !proceed {
						continue
					}
					if err := m.allocator.DestroySlot(ctx, slot.SlotID, DestroySlotRequest{
						WorkspaceID:        ws.ID,
						SessionID:          ws.SessionID,
						CapabilityID:       slot.CapabilityID,
						ResourceKind:       slot.EffectiveResourceKind(),
						SlotGen:            slot.SlotGeneration,
						SocketRelDir:       slot.SocketRelDir,
						EgressSocketRelDir: slot.EgressSocketRelDir,
						EgressGateway:      cloneSlotGateway(slot.EgressGateway),
					}); err != nil {
						recErrs = append(recErrs, fmt.Errorf("recover slot %s cleanup: %w", slot.SlotID, err))
						if mErr := m.markSlotOutcomeUnknown(ctx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, "recover_cleanup_failed"); mErr != nil {
							recErrs = append(recErrs, mErr)
						}
						continue
					}
					if fErr := m.finalizeRecoveredSlotRemoval(ctx, ws, slot, fmt.Sprintf("recover slot %s", slot.SlotID)); fErr != nil {
						recErrs = append(recErrs, fErr)
					}

				case SlotReady:
					compiledSpec, enabledErr := m.Registry().GetEnabled(slot.CapabilityID)
					if enabledErr != nil {
						// Capability disabled or removed across restart: tear down cleanly.
						proceed, stampErr := m.stampRecoveredSlotTeardownStart(ctx, ws, slot)
						if stampErr != nil {
							recErrs = append(recErrs, fmt.Errorf("recover disabled capability slot %s stamp teardown: %w", slot.SlotID, stampErr))
							continue
						}
						if !proceed {
							continue
						}
						if err := m.allocator.DestroySlot(ctx, slot.SlotID, DestroySlotRequest{
							WorkspaceID:        ws.ID,
							SessionID:          ws.SessionID,
							CapabilityID:       slot.CapabilityID,
							ResourceKind:       slot.EffectiveResourceKind(),
							SlotGen:            slot.SlotGeneration,
							SocketRelDir:       slot.SocketRelDir,
							EgressSocketRelDir: slot.EgressSocketRelDir,
							EgressGateway:      cloneSlotGateway(slot.EgressGateway),
						}); err != nil {
							recErrs = append(recErrs, fmt.Errorf("recover disabled capability slot %s cleanup: %w", slot.SlotID, err))
							if mErr := m.markSlotOutcomeUnknown(ctx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, "disabled_cleanup_failed"); mErr != nil {
								recErrs = append(recErrs, mErr)
							}
							continue
						}
						if fErr := m.finalizeRecoveredSlotRemoval(ctx, ws, slot, fmt.Sprintf("recover disabled capability slot %s", slot.SlotID)); fErr != nil {
							recErrs = append(recErrs, fErr)
						}
						continue
					}

					// P0-8: Config tightening / SpecDigest drift check. If the capability's
					// compiled spec changed (e.g., rw -> ro, image/user/tmpfs/limits tightened),
					// tear down the stale container rather than serving with old permissions!
					if slot.SpecDigest != compiledSpec.SpecDigest {
						proceed, stampErr := m.stampRecoveredSlotTeardownStart(ctx, ws, slot)
						if stampErr != nil {
							recErrs = append(recErrs, fmt.Errorf("recover spec-drift slot %s stamp teardown: %w", slot.SlotID, stampErr))
							continue
						}
						if !proceed {
							continue
						}
						if err := m.allocator.DestroySlot(ctx, slot.SlotID, DestroySlotRequest{
							WorkspaceID:        ws.ID,
							SessionID:          ws.SessionID,
							CapabilityID:       slot.CapabilityID,
							ResourceKind:       slot.EffectiveResourceKind(),
							SlotGen:            slot.SlotGeneration,
							SocketRelDir:       slot.SocketRelDir,
							EgressSocketRelDir: slot.EgressSocketRelDir,
							EgressGateway:      cloneSlotGateway(slot.EgressGateway),
						}); err != nil {
							recErrs = append(recErrs, fmt.Errorf("recover spec-drift slot %s cleanup: %w", slot.SlotID, err))
							if mErr := m.markSlotOutcomeUnknown(ctx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, "spec_drift_cleanup_failed"); mErr != nil {
								recErrs = append(recErrs, mErr)
							}
							continue
						}
						if fErr := m.finalizeRecoveredSlotRemoval(ctx, ws, slot, fmt.Sprintf("recover spec-drift slot %s", slot.SlotID)); fErr != nil {
							recErrs = append(recErrs, fErr)
						}
						continue
					}

					if m.reconciler != nil {
						info, err := m.inspectLiveSlot(ctx, slot.SlotID, slot.EffectiveResourceKind())
						if err != nil {
							recErrs = append(recErrs, fmt.Errorf("inspect ready slot %s: %w", slot.SlotID, err))
							if mErr := m.markSlotOutcomeUnknown(ctx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, "inspect_failed"); mErr != nil {
								recErrs = append(recErrs, mErr)
							}
							continue
						}

						identityValid := info.Present && info.Running
						if identityValid {
							switch slot.EffectiveResourceKind() {
							case ResourceKindComposableSlot:
								// P0-A: Direct slots MUST carry all required non-empty runtime
								// identity labels matching persisted & compiled state.
								expectedKeyHash := workspaceKeyHash(ws.TenantID, ws.ID)
								if info.SlotGeneration == 0 || info.SlotGeneration != slot.SlotGeneration ||
									info.CapabilityID == "" || info.CapabilityID != slot.CapabilityID ||
									info.SpecDigest == "" || info.SpecDigest != compiledSpec.SpecDigest ||
									info.WorkspaceKeyHash == "" || info.WorkspaceKeyHash != expectedKeyHash {
									identityValid = false
								}
							case ResourceKindWarmIdle:
								// P0-02: Warm slots are only valid for stateless non-UDS
								// capabilities and MUST carry non-empty exact CapabilityID AND
								// SpecDigest labels matching compiled state.
								if compiledSpec.WorkspaceMountMode != MountNone || compiledSpec.RequiresUDS ||
									info.CapabilityID == "" || info.CapabilityID != slot.CapabilityID ||
									info.SpecDigest == "" || info.SpecDigest != compiledSpec.SpecDigest {
									identityValid = false
								}
							default:
								identityValid = false
							}
						}

						// P0-A / P0-02 / P1-C: ALWAYS verify WorkspaceSession and mount
						// evidence for mounted capabilities — never skip when dependencies
						// are missing; distinguish confirmed identity/mount mismatch from
						// storage/verifier errors.
						if identityValid && compiledSpec.WorkspaceMountMode != MountNone {
							verifier, hasVerifier := m.allocator.(MountedSlotVerifier)
							if ws.SessionID == "" || info.SessionID != ws.SessionID {
								identityValid = false
							} else if !hasVerifier {
								recErrs = append(recErrs, fmt.Errorf("mounted slot %s cannot verify mount evidence: allocator missing MountedSlotVerifier", slot.SlotID))
								if mErr := m.markSlotOutcomeUnknown(ctx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, "mount_verifier_unavailable"); mErr != nil {
									recErrs = append(recErrs, mErr)
								}
								continue
							} else if vErr := verifier.VerifyMountedSlot(ctx, ws.SessionID, slot.SlotID, info.WorkspaceEvidence); vErr != nil {
								if errors.Is(vErr, instance.ErrNotFound) || errors.Is(vErr, instance.ErrOwnershipMismatch) {
									identityValid = false
								} else {
									recErrs = append(recErrs, fmt.Errorf("verify mounted slot %s: %w", slot.SlotID, vErr))
									if mErr := m.markSlotOutcomeUnknown(ctx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, "mount_verify_error"); mErr != nil {
										recErrs = append(recErrs, mErr)
									}
									continue
								}
							} else if slot.EffectiveAccessMode() == AccessModeView && info.WorkspaceEvidence.ReadWrite {
								// Fail-closed: a persisted read-only view slot MUST NOT recover if
								// the observed runtime mount is writable.
								identityValid = false
							}
						}

						if !identityValid {
							// Fail-closed teardown: immediately stop/remove any invalid, drifted,
							// or illegally writable view container, clean its UDS dir, and detach
							// its session member instead of leaving it running until a second restart.
							proceed, stampErr := m.stampRecoveredSlotTeardownStart(ctx, ws, slot)
							if stampErr != nil {
								recErrs = append(recErrs, fmt.Errorf("recover invalid slot %s stamp teardown: %w", slot.SlotID, stampErr))
								continue
							}
							if !proceed {
								continue
							}
							if err := m.allocator.DestroySlot(ctx, slot.SlotID, DestroySlotRequest{
								WorkspaceID:        ws.ID,
								SessionID:          ws.SessionID,
								CapabilityID:       slot.CapabilityID,
								ResourceKind:       slot.EffectiveResourceKind(),
								SlotGen:            slot.SlotGeneration,
								SocketRelDir:       slot.SocketRelDir,
								EgressSocketRelDir: slot.EgressSocketRelDir,
								EgressGateway:      cloneSlotGateway(slot.EgressGateway),
							}); err != nil {
								recErrs = append(recErrs, fmt.Errorf("recover invalid slot %s cleanup: %w", slot.SlotID, err))
								if mErr := m.markSlotOutcomeUnknown(ctx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, "runtime_identity_cleanup_failed"); mErr != nil {
									recErrs = append(recErrs, mErr)
								}
								continue
							}
							if fErr := m.finalizeRecoveredSlotRemoval(ctx, ws, slot, fmt.Sprintf("recover invalid slot %s", slot.SlotID)); fErr != nil {
								recErrs = append(recErrs, fErr)
							}
						}
					}
				}
			}
		}
	}

	// Discover untracked live composable/warm containers and persist quarantined
	// evidence (P0-7, P1-15) without auto-adopting or auto-deleting.
	var liveSlots []RuntimeSlotInfo
	var quarantinedRecords []QuarantinedSlotRecord
	runtimeInventoryComplete := false
	if m.reconciler != nil {
		live, err := m.reconciler.ListLiveSlots(ctx)
		if err != nil {
			recErrs = append(recErrs, fmt.Errorf("list live composable slots: %w", err))
		} else {
			runtimeInventoryComplete = true
			liveSlots = live
			now := m.clock()
			for _, item := range live {
				if _, known := trackedSlotIDs[item.SlotID]; !known {
					quarantinedRecords = append(quarantinedRecords, QuarantinedSlotRecord{
						SlotID:           item.SlotID,
						ResourceKind:     item.ResourceKind,
						Running:          item.Running,
						WorkspaceKeyHash: item.WorkspaceKeyHash,
						SessionID:        item.SessionID,
						SlotGeneration:   item.SlotGeneration,
						CapabilityID:     item.CapabilityID,
						SpecDigest:       item.SpecDigest,
						ObservedAt:       now,
					})
				}
			}
			if err := m.store.SetQuarantined(ctx, quarantinedRecords); err != nil {
				recErrs = append(recErrs, fmt.Errorf("persist quarantined slots: %w", err))
			}
		}
	}

	// P0-4 / P0-B: Bidirectional crash recovery against Workspace Session Registry.
	// Release an orphaned session ONLY when runtimeInventoryComplete is true AND
	// both active member count and observed live containers are zero.
	if sessRec, ok := m.sessionHook.(WorkspaceSessionReconciler); ok && m.sessionHook != nil {
		liveBySession := make(map[string]int)
		for _, item := range liveSlots {
			if item.SessionID != "" {
				liveBySession[item.SessionID]++
			}
		}
		for _, sess := range sessRec.ListActiveSessions() {
			if _, tracked := trackedSessionIDs[sess.SessionID]; tracked {
				continue
			}
			if !runtimeInventoryComplete {
				recErrs = append(recErrs, fmt.Errorf("orphaned workspace session %q cannot be released while runtime container inventory is incomplete; ownership preserved", sess.SessionID))
				continue
			}
			if sess.ActiveMemberCount > 0 || liveBySession[sess.SessionID] > 0 {
				recErrs = append(recErrs, fmt.Errorf("orphaned workspace session %q still has %d active members and %d live containers; ownership preserved",
					sess.SessionID, sess.ActiveMemberCount, liveBySession[sess.SessionID]))
				continue
			}
			if err := m.sessionHook.CloseSession(ctx, sess.SessionID); err != nil {
				recErrs = append(recErrs, fmt.Errorf("release orphaned empty workspace session %q: %w", sess.SessionID, err))
			}
		}
	}

	if qErr := m.reconcileQuotaOnRecovery(ctx); qErr != nil {
		recErrs = append(recErrs, fmt.Errorf("reconcile persisted quota ledger: %w", qErr))
	}

	// Clear store recovery flag BEFORE acquiring m.mu so we preserve strict
	// Store.mu -> Manager.mu lock ordering across the package (H-02).
	if len(recErrs) == 0 {
		m.store.ClearNeedsRecovery()
		m.mu.Lock()
		m.recovered = true
		m.mu.Unlock()
	}
	return errors.Join(recErrs...)
}

func (m *Manager) inspectLiveSlot(ctx context.Context, slotID, resourceKind string) (RuntimeSlotInfo, error) {
	if typed, ok := m.reconciler.(TypedRuntimeReconciler); ok {
		return typed.InspectLiveSlotByKind(ctx, slotID, resourceKind)
	}
	return m.reconciler.InspectLiveSlot(ctx, slotID)
}

// CreateWorkspace creates a durable Workspace, persists Creating intent FIRST
// (before acquiring any WorkspaceSession), lazily opens a WorkspaceSession ONLY
// if any capability requires a workspace mount (P0-4, P1-03), allocates all
// requested initial slots, and publishes WorkspaceReady only after all succeed.
func (m *Manager) CreateWorkspace(ctx context.Context, spec WorkspaceSpec) (WorkspaceState, error) {
	if err := m.checkRecovered(); err != nil {
		return WorkspaceState{}, err
	}
	if err := spec.Validate(); err != nil {
		return WorkspaceState{}, err
	}
	resolvedTenant, releaseOp, err := m.enterWorkspaceOperation(ctx, spec.TenantID, spec.ID)
	if err != nil {
		return WorkspaceState{}, err
	}
	defer releaseOp()
	spec.TenantID = resolvedTenant
	if spec.NetworkPolicyRef != "" {
		if _, ok := m.networkPolicies[spec.NetworkPolicyRef]; !ok {
			return WorkspaceState{}, fmt.Errorf("%w: unknown network_policy_ref %q", ErrInvalidWorkspace, spec.NetworkPolicyRef)
		}
		if !m.egressEnabled {
			return WorkspaceState{}, ErrNetworkPolicyUnsupported
		}
	}

	reg := m.Registry()
	policy := reg.Policy()
	seen := make(map[Capability]struct{}, len(spec.Capabilities))
	var uniqueSpecs []CapabilitySpec
	var requestedMem int64
	needsStorageMount := false
	for _, capName := range spec.Capabilities {
		if _, dup := seen[capName]; dup {
			continue
		}
		seen[capName] = struct{}{}
		compiled, err := reg.GetEnabled(string(capName))
		if err != nil {
			return WorkspaceState{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
		}
		uniqueSpecs = append(uniqueSpecs, compiled)
		requestedMem += compiled.MemoryBytes
		if compiled.WorkspaceMountMode != MountNone {
			needsStorageMount = true
		}
	}
	if len(uniqueSpecs) > policy.MaxWorkspaceSlots {
		return WorkspaceState{}, fmt.Errorf("%w: initial slot count %d exceeds workspace ceiling %d", ErrCapacityExceeded, len(uniqueSpecs), policy.MaxWorkspaceSlots)
	}
	if requestedMem > policy.MaxWorkspaceMemoryBytes {
		return WorkspaceState{}, fmt.Errorf("%w: initial memory %d exceeds workspace ceiling %d", ErrCapacityExceeded, requestedMem, policy.MaxWorkspaceMemoryBytes)
	}

	vol := spec.SharedVolume
	if m.sessionHook == nil && vol == "" {
		vol = "ws-" + spec.ID
	}

	// Step 1: Persist WorkspaceCreating FIRST before opening any storage Session (P0-4).
	now := m.clock()
	wsKey := WorkspaceStoreKey(spec.TenantID, spec.ID)
	var wsGen uint64
	err = m.store.TransactFullIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, nextGen map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error {
		if _, exists := wss[wsKey]; exists {
			return ErrWorkspaceExists
		}
		totalSlots, totalMem := aggregateUsage(wss, len(quarantined))
		if totalSlots+len(uniqueSpecs) > policy.MaxTotalSlots {
			return fmt.Errorf("%w: total slot ceiling %d exceeded", ErrCapacityExceeded, policy.MaxTotalSlots)
		}
		if totalMem+requestedMem > policy.MaxTotalMemoryBytes {
			return fmt.Errorf("%w: total memory ceiling %d exceeded", ErrCapacityExceeded, policy.MaxTotalMemoryBytes)
		}
		prevGen := nextGen[wsKey]
		if legacyGen := nextGen[spec.ID]; legacyGen > prevGen {
			prevGen = legacyGen
		}
		if prevGen == math.MaxUint64 {
			return fmt.Errorf("%w: workspace generation overflow", ErrWorkspaceBusy)
		}
		wsGen = prevGen + 1
		nextGen[wsKey] = wsGen
		wss[wsKey] = &PersistedWorkspace{
			ID:                 spec.ID,
			OwnerSubject:       spec.OwnerSubject,
			TenantID:           spec.TenantID,
			Generation:         wsGen,
			SharedVolume:       vol,
			NetworkID:          spec.NetworkID,
			NetworkPolicyRef:   spec.NetworkPolicyRef,
			QuotaReservationID: workspaceQuotaReservationID(spec.TenantID, spec.ID, wsGen),
			State:              WorkspaceCreating,
			NextSlotGen:        0,
			Slots:              make(map[string]*PersistedSlot, len(uniqueSpecs)),
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		return nil
	})
	if err != nil {
		return WorkspaceState{}, err
	}

	// Reserve workspace-tier quota before opening storage or runtime slots (ADR 0061).
	if qErr := m.reserveWorkspaceQuota(ctx, spec.TenantID, spec.OwnerSubject, spec.ID, wsGen); qErr != nil {
		compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
		return WorkspaceState{}, errors.Join(qErr, compErr)
	}

	// Step 2: Open WorkspaceSession lazily ONLY if an initial capability mounts the workspace (P1-03).
	if needsStorageMount {
		sessCtx, unregisterSess := m.registerInFlightAlloc(spec.TenantID, spec.ID, wsGen, ctx)
		_, _, sessErr := m.ensureWorkspaceSession(sessCtx, spec.TenantID, spec.ID, wsGen, true)
		unregisterSess()
		if sessErr != nil {
			compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
			return WorkspaceState{}, errors.Join(fmt.Errorf("open workspace session: %w", sessErr), compErr)
		}
	}

	// Step 3: Allocate every initial slot.
	for _, capSpec := range uniqueSpecs {
		if _, err := m.allocateSlotForWorkspace(ctx, spec.TenantID, spec.ID, wsGen, capSpec, capSpec.DefaultAccessMode, true); err != nil {
			compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
			return WorkspaceState{}, errors.Join(fmt.Errorf("attach initial %s slot: %w", capSpec.ID, err), compErr)
		}
	}

	// H1: Commit workspace quota BEFORE publishing WorkspaceReady so expired
	// reservations or store failures fail closed and roll back cleanly!
	if qErr := m.commitWorkspaceQuota(ctx, spec.TenantID, spec.ID, wsGen); qErr != nil {
		compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
		return WorkspaceState{}, errors.Join(fmt.Errorf("commit workspace quota: %w", qErr), compErr)
	}

	// Step 4: Publish WorkspaceReady only after ALL initial slots and quota commit succeed.
	if err := m.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		cur, exists := wss[wsKey]
		if !exists || cur.Generation != wsGen || cur.State != WorkspaceCreating {
			return ErrStaleGeneration
		}
		cur.State = WorkspaceReady
		cur.UpdatedAt = m.clock()
		return nil
	}); err != nil {
		compErr := m.rollbackCreatingWorkspace(ctx, spec.TenantID, spec.ID, wsGen)
		return WorkspaceState{}, errors.Join(err, compErr)
	}
	m.observeWorkspaceActivated()

	return m.snapshotExactForTenant(spec.TenantID, spec.ID)
}

func (m *Manager) ensureWorkspaceSession(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, allowCreating bool) (string, string, error) {
	if m.sessionHook == nil {
		ws, ok, err := m.store.GetWorkspaceExactIfHealthy(tenantID, workspaceID)
		if err != nil {
			return "", "", err
		}
		if !ok || ws.TenantID != tenantID || ws.Generation != expectedWSGen {
			return "", "", ErrStaleGeneration
		}
		return "", ws.SharedVolume, nil
	}

	wsInit, ok, err := m.store.GetWorkspaceExactIfHealthy(tenantID, workspaceID)
	if err != nil {
		return "", "", err
	}
	if !ok || wsInit.TenantID != tenantID {
		return "", "", ErrWorkspaceMissing
	}
	wsKey := WorkspaceStoreKey(wsInit.TenantID, workspaceID)
	unlockSession := m.lockWorkspaceSession(wsKey)
	defer unlockSession()

	ws, ok, err := m.store.GetWorkspaceExactIfHealthy(wsInit.TenantID, workspaceID)
	if err != nil {
		return "", "", err
	}
	if !ok || ws.TenantID != tenantID {
		return "", "", ErrWorkspaceMissing
	}
	if ws.Generation != expectedWSGen {
		return "", "", ErrStaleGeneration
	}
	if ws.State != WorkspaceReady && !(allowCreating && ws.State == WorkspaceCreating) {
		return "", "", fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if ws.SessionID != "" {
		return ws.SessionID, ws.SharedVolume, nil
	}

	sessID, physVol, err := m.sessionHook.OpenSession(ctx, ws.ID, ws.OwnerSubject, ws.TenantID)
	if err != nil {
		return "", "", err
	}

	err = m.store.TransactIfHealthy(context.WithoutCancel(ctx), func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		cur, exists := wss[wsKey]
		if !exists || cur.Generation != expectedWSGen || (tenantID != "" && cur.TenantID != tenantID) {
			return ErrStaleGeneration
		}
		if cur.State != WorkspaceReady && !(allowCreating && cur.State == WorkspaceCreating) {
			return ErrStaleGeneration
		}
		if cur.SessionID != "" {
			return ErrStaleGeneration
		}
		cur.SessionID = sessID
		cur.SharedVolume = physVol
		cur.UpdatedAt = m.clock()
		return nil
	})
	if err != nil {
		compCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), compensationTimeout)
		_ = m.sessionHook.CloseSession(compCtx, sessID)
		cancel()
		return "", "", err
	}
	return sessID, physVol, nil
}

func (m *Manager) rollbackCreatingWorkspace(ctx context.Context, tenantID, workspaceID string, wsGen uint64) error {
	compCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), compensationTimeout)
	defer cancel()

	wsKey := WorkspaceStoreKey(tenantID, workspaceID)
	var errs []error
	// Transition to Destroying FIRST and wait for any in-flight allocations to drain (P0-3, P1-B).
	if err := m.store.Transact(compCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		cur, exists := wss[wsKey]
		if !exists || cur.Generation != wsGen {
			return nil
		}
		cur.State = WorkspaceDestroying
		cur.UpdatedAt = m.clock()
		return nil
	}); err != nil {
		errs = append(errs, fmt.Errorf("rollback transition destroying: %w", err))
	}

	m.cancelAndWaitInFlightAllocs(tenantID, workspaceID, wsGen)

	var (
		sessionID    string
		slotsToClean []*PersistedSlot
	)
	ws, exists := m.store.GetWorkspaceExact(tenantID, workspaceID)
	if !exists || ws.Generation != wsGen {
		return errors.Join(errs...)
	}
	sessionID = ws.SessionID
	for _, s := range ws.Slots {
		if s.State != SlotRemoved {
			slotsToClean = append(slotsToClean, cloneSlot(s))
		}
	}

	for _, s := range slotsToClean {
		if m.onSlotRevoke != nil {
			m.onSlotRevoke(workspaceID, s.SlotID, s.SlotGeneration)
		}
		m.clearFrameStateForSlot(s.SlotID)
		if err := m.allocator.DestroySlot(compCtx, s.SlotID, DestroySlotRequest{
			WorkspaceID:        workspaceID,
			SessionID:          sessionID,
			CapabilityID:       s.CapabilityID,
			ResourceKind:       s.EffectiveResourceKind(),
			SlotGen:            s.SlotGeneration,
			SocketRelDir:       s.SocketRelDir,
			EgressSocketRelDir: s.EgressSocketRelDir,
			EgressGateway:      cloneSlotGateway(s.EgressGateway),
		}); err != nil {
			errs = append(errs, fmt.Errorf("rollback slot %s: %w", s.SlotID, err))
			if mErr := m.markSlotOutcomeUnknown(compCtx, tenantID, workspaceID, wsGen, s.CapabilityID, s.SlotID, s.SlotGeneration, "rollback_destroy_failed"); mErr != nil {
				errs = append(errs, mErr)
			}
			continue
		}
		if dErr := m.deleteSlotRecord(compCtx, tenantID, workspaceID, wsGen, s.CapabilityID, s.SlotID, s.SlotGeneration); dErr != nil {
			errs = append(errs, dErr)
		} else {
			_ = m.releaseSlotQuota(compCtx, tenantID, workspaceID, wsGen, s.CapabilityID, s.SlotGeneration, s.State == SlotReady)
		}
	}
	if len(errs) > 0 {
		if tErr := m.store.Transact(compCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
			if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
				cur.State = WorkspaceOutcomeUnknown
				cur.UpdatedAt = m.clock()
			}
			return nil
		}); tErr != nil {
			errs = append(errs, tErr)
		}
		return errors.Join(errs...)
	}
	if m.sessionHook != nil && sessionID != "" {
		if err := m.sessionHook.CloseSession(compCtx, sessionID); err != nil {
			errs = append(errs, fmt.Errorf("rollback close session: %w", err))
			if tErr := m.store.Transact(compCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
				if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
					cur.State = WorkspaceOutcomeUnknown
					cur.UpdatedAt = m.clock()
				}
				return nil
			}); tErr != nil {
				errs = append(errs, tErr)
			}
			return errors.Join(errs...)
		}
	}
	if err := m.store.Transact(compCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
			delete(wss, wsKey)
		}
		return nil
	}); err != nil {
		return err
	}
	_ = m.releaseWorkspaceQuota(compCtx, tenantID, workspaceID, wsGen, false)
	return nil
}

// AttachSlot hot-attaches an enabled capability to a Ready Workspace.
func (m *Manager) AttachSlot(ctx context.Context, workspaceID string, capName Capability) (Slot, error) {
	return m.AttachSlotForTenant(ctx, "", workspaceID, 0, capName)
}

// AttachSlotForTenant enforces tenant ownership and optional expected Workspace
// generation atomically inside the Store transaction (P0-2).
func (m *Manager) AttachSlotForTenant(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capName Capability) (Slot, error) {
	return m.AttachSlotWithAccessMode(ctx, tenantID, workspaceID, expectedWSGen, capName, "")
}

// AttachSlotWithAccessMode attaches capName using the requested accessMode
// ("view" or "control", or empty to inherit the capability's default_access_mode).
// When accessMode is "view", the container mounts /mnt/user-data read-only and
// receives SANDBOX_ACCESS_MODE=view automatically.
func (m *Manager) AttachSlotWithAccessMode(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capName Capability, requestedMode AccessMode) (Slot, error) {
	if err := m.checkRecovered(); err != nil {
		return Slot{}, err
	}
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return Slot{}, err
	}
	defer releaseOp()
	reg := m.Registry()
	capSpec, err := reg.GetEnabled(string(capName))
	if err != nil {
		return Slot{}, err
	}

	resolvedMode := requestedMode
	if resolvedMode == "" {
		resolvedMode = capSpec.DefaultAccessMode
		if !resolvedMode.IsValid() {
			resolvedMode = AccessModeControl
		}
	}
	if !resolvedMode.IsValid() {
		return Slot{}, fmt.Errorf("%w: invalid access_mode %q (must be view or control)", ErrInvalidWorkspace, resolvedMode)
	}
	if !capSpec.SupportsAccessMode(resolvedMode) {
		return Slot{}, fmt.Errorf("%w: capability %q does not support access_mode %q", ErrInvalidWorkspace, capSpec.ID, resolvedMode)
	}

	ws, exists, err := m.store.GetWorkspaceExactIfHealthy(tenantID, workspaceID)
	if err != nil {
		return Slot{}, err
	}
	if !exists || ws.TenantID != tenantID {
		return Slot{}, ErrWorkspaceMissing
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return Slot{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceReady {
		return Slot{}, fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if existing, ok := ws.Slots[capSpec.ID]; ok && existing.State == SlotReady {
		if existing.EffectiveAccessMode() != resolvedMode {
			return Slot{}, fmt.Errorf("%w: slot %q is already attached in access_mode=%s (detach before switching to %s)", ErrWorkspaceBusy, capSpec.ID, existing.EffectiveAccessMode(), resolvedMode)
		}
		return slotFromPersisted(existing), nil
	}

	targetTenant := ws.TenantID
	targetGen := ws.Generation
	// Single-flight coalescing keyed by (tenantID, workspaceID, wsGen, capID) (P0-2).
	key := attachKey{tenantID: targetTenant, workspaceID: workspaceID, wsGen: targetGen, capID: capSpec.ID}
	m.mu.Lock()
	if flight, busy := m.inflight[key]; busy {
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return Slot{}, ctx.Err()
		case <-flight.done:
			if flight.err == nil && flight.slot.AccessMode != resolvedMode {
				return Slot{}, fmt.Errorf("%w: slot %q attached concurrently in access_mode=%s", ErrWorkspaceBusy, capSpec.ID, flight.slot.AccessMode)
			}
			return flight.slot, flight.err
		}
	}
	flight := &inflightAttach{done: make(chan struct{})}
	m.inflight[key] = flight
	m.mu.Unlock()

	var (
		slot      Slot
		attachErr error
	)
	defer func() {
		if r := recover(); r != nil {
			m.mu.Lock()
			flight.err = fmt.Errorf("panic during slot attach: %v", r)
			close(flight.done)
			delete(m.inflight, key)
			m.mu.Unlock()
			panic(r)
		}
		m.mu.Lock()
		flight.slot = slot
		flight.err = attachErr
		close(flight.done)
		delete(m.inflight, key)
		m.mu.Unlock()
	}()

	// Register in-flight barrier BEFORE lazy OpenSession so concurrent DestroyWorkspace
	// cancels and awaits both session opening and slot allocation.
	allocCtx, unregisterAlloc := m.registerInFlightAlloc(targetTenant, workspaceID, targetGen, ctx)
	defer unregisterAlloc()

	if capSpec.WorkspaceMountMode != MountNone {
		if _, _, sessErr := m.ensureWorkspaceSession(allocCtx, targetTenant, workspaceID, targetGen, false); sessErr != nil {
			attachErr = sessErr
		}
	}
	if attachErr == nil {
		slot, attachErr = m.allocateSlotForWorkspace(allocCtx, targetTenant, workspaceID, targetGen, capSpec, resolvedMode, false)
	}

	return slot, attachErr
}

func (m *Manager) allocateSlotForWorkspace(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capSpec CapabilitySpec, accessMode AccessMode, allowCreatingWS bool) (Slot, error) {
	if !accessMode.IsValid() {
		accessMode = capSpec.DefaultAccessMode
		if !accessMode.IsValid() {
			accessMode = AccessModeControl
		}
	}
	slotID, err := randomSlotID()
	if err != nil {
		return Slot{}, fmt.Errorf("generate slot id: %w", err)
	}

	policy := m.Registry().Policy()
	var (
		slotGen          uint64
		ownerSubject     string
		wsTenantID       string
		sessionID        string
		sharedVolume     string
		networkID        string
		networkPolicyRef string
		socketRelDir     string
		existingSlot     *PersistedSlot
	)

	// Register in-flight allocation barrier BEFORE releasing transaction so Destroy
	// cannot race ahead and close the WorkspaceSession while Allocate is active (P0-3).
	allocCtx, unregisterAlloc := m.registerInFlightAlloc(tenantID, workspaceID, expectedWSGen, ctx)
	defer unregisterAlloc()

	// Step 1: Atomically verify tenant + generation + state + ceilings and persist
	// SlotCreating (including deterministic SocketRelDir for UDS crash cleanup, P1-16).
	err = m.store.TransactFullIfHealthy(allocCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.TenantID != tenantID {
			return ErrWorkspaceMissing
		}
		if ws.Generation != expectedWSGen {
			return ErrStaleGeneration
		}
		if ws.State != WorkspaceReady && !(allowCreatingWS && ws.State == WorkspaceCreating) {
			return fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
		}
		if cur, exists := ws.Slots[capSpec.ID]; exists {
			if cur.State == SlotReady {
				if cur.EffectiveAccessMode() != accessMode {
					return fmt.Errorf("%w: slot %q is already attached in access_mode=%s (detach before switching to %s)", ErrWorkspaceBusy, capSpec.ID, cur.EffectiveAccessMode(), accessMode)
				}
				existingSlot = cloneSlot(cur)
				return nil
			}
			return fmt.Errorf("%w: slot %q is currently %s", ErrWorkspaceBusy, capSpec.ID, cur.State)
		}

		wsSlots, wsMem := workspaceUsage(ws)
		if wsSlots+1 > policy.MaxWorkspaceSlots {
			return fmt.Errorf("%w: workspace slot ceiling %d reached", ErrCapacityExceeded, policy.MaxWorkspaceSlots)
		}
		if wsMem+capSpec.MemoryBytes > policy.MaxWorkspaceMemoryBytes {
			return fmt.Errorf("%w: workspace memory ceiling %d exceeded", ErrCapacityExceeded, policy.MaxWorkspaceMemoryBytes)
		}
		totalSlots, totalMem := aggregateUsage(wss, len(quarantined))
		if totalSlots+1 > policy.MaxTotalSlots {
			return fmt.Errorf("%w: total slot ceiling %d reached", ErrCapacityExceeded, policy.MaxTotalSlots)
		}
		if totalMem+capSpec.MemoryBytes > policy.MaxTotalMemoryBytes {
			return fmt.Errorf("%w: total memory ceiling %d exceeded", ErrCapacityExceeded, policy.MaxTotalMemoryBytes)
		}

		ws.NextSlotGen++
		slotGen = ws.NextSlotGen
		if capSpec.RequiresUDS {
			rel, relErr := uds.SlotRelDir(slotID, slotGen)
			if relErr != nil {
				return relErr
			}
			socketRelDir = rel
		}
		ownerSubject = ws.OwnerSubject
		wsTenantID = ws.TenantID
		sessionID = ws.SessionID
		sharedVolume = ws.SharedVolume
		networkID = ws.NetworkID
		networkPolicyRef = ws.NetworkPolicyRef
		now := m.clock()
		ws.Slots[capSpec.ID] = &PersistedSlot{
			SlotID:              slotID,
			ResourceKind:        ResourceKindComposableSlot,
			CapabilityID:        capSpec.ID,
			WorkspaceID:         workspaceID,
			WorkspaceGeneration: expectedWSGen,
			SlotGeneration:      slotGen,
			SessionID:           sessionID,
			SpecDigest:          capSpec.SpecDigest,
			AccessMode:          accessMode,
			State:               SlotCreating,
			NanoCPUs:            capSpec.NanoCPUs,
			MemoryBytes:         capSpec.MemoryBytes,
			SocketRelDir:        socketRelDir,
			QuotaReservationID:  slotQuotaReservationID(wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotGen),
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		ws.UpdatedAt = now
		return nil
	})
	if err != nil {
		return Slot{}, err
	}
	if existingSlot != nil {
		return slotFromPersisted(existingSlot), nil
	}

	// Reserve slot-tier four-tier quota BEFORE invoking runtime allocator (ADR 0061).
	if qErr := m.reserveSlotQuota(allocCtx, wsTenantID, ownerSubject, workspaceID, expectedWSGen, capSpec, slotGen); qErr != nil {
		_ = m.deleteSlotRecord(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotID, slotGen)
		return Slot{}, qErr
	}

	// Step 2: Invoke runtime allocator outside store lock (bound to allocCtx so
	// concurrent Destroy cancels and awaits this goroutine before closing Session).
	res, allocErr := m.allocator.Allocate(allocCtx, AllocationRequest{
		WorkspaceID:         workspaceID,
		WorkspaceGeneration: expectedWSGen,
		WorkspaceKeyHash:    workspaceKeyHash(wsTenantID, workspaceID),
		OwnerSubject:        ownerSubject,
		TenantID:            wsTenantID,
		SessionID:           sessionID,
		SlotID:              slotID,
		SlotGeneration:      slotGen,
		SharedVolume:        sharedVolume,
		NetworkID:           networkID,
		NetworkPolicyRef:    networkPolicyRef,
		SocketRelDir:        socketRelDir,
		AccessMode:          accessMode,
		Spec:                capSpec.Clone(),
	})
	if allocErr != nil {
		compCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), compensationTimeout)
		destroyErr := m.allocator.DestroySlot(compCtx, slotID, DestroySlotRequest{
			WorkspaceID:  workspaceID,
			SessionID:    sessionID,
			CapabilityID: capSpec.ID,
			ResourceKind: ResourceKindComposableSlot,
			SlotGen:      slotGen,
			SocketRelDir: socketRelDir,
		})
		cancel()
		if destroyErr != nil {
			// P0-3 / P0-5 / M2: 5-tuple fenced outcome_unknown prevents premature session release
			// AND adopts the surviving slot into Committed quota even if reservation TTL expired!
			adoptErr := m.adoptCommittedSlotQuota(context.Background(), wsTenantID, ownerSubject, workspaceID, expectedWSGen, capSpec, slotGen)
			markErr := m.markSlotOutcomeUnknown(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotID, slotGen, "allocate_abort_destroy_failed")
			return Slot{}, errors.Join(fmt.Errorf("hot-attach %s slot: %w", capSpec.ID, allocErr), destroyErr, adoptErr, markErr)
		} else {
			_ = m.deleteSlotRecord(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotID, slotGen)
			_ = m.releaseSlotQuota(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotGen, false)
		}
		return Slot{}, fmt.Errorf("hot-attach %s slot: %w", capSpec.ID, allocErr)
	}

	actualSlotID := res.SlotID
	if actualSlotID == "" {
		actualSlotID = slotID
	}
	actualKind := res.ResourceKind
	if actualKind == "" {
		if res.WarmHit || strings.HasPrefix(actualSlotID, "warm-") {
			actualKind = ResourceKindWarmIdle
		} else {
			actualKind = ResourceKindComposableSlot
		}
	}
	actualRelDir := res.SocketRelDir
	if actualRelDir == "" {
		actualRelDir = socketRelDir
	}

	// Step 3: Commit slot quota BEFORE publishing SlotReady so expired TTL or
	// persistence errors fail closed and trigger runtime compensation (H1).
	var committed *PersistedSlot
	wsKey := WorkspaceStoreKey(wsTenantID, workspaceID)
	commitErr := m.commitSlotQuota(context.WithoutCancel(ctx), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotGen)
	if commitErr == nil {
		commitErr = m.store.TransactIfHealthy(context.WithoutCancel(ctx), func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
			ws, ok := wss[wsKey]
			if !ok || ws.Generation != expectedWSGen || (tenantID != "" && ws.TenantID != tenantID) {
				return ErrStaleGeneration
			}
			if ws.State != WorkspaceReady && !(allowCreatingWS && ws.State == WorkspaceCreating) {
				return ErrStaleGeneration
			}
			cur, exists := ws.Slots[capSpec.ID]
			if !exists || cur.SlotID != slotID || cur.SlotGeneration != slotGen || cur.State != SlotCreating {
				return ErrStaleGeneration
			}
			nowReady := m.clock()
			cur.SlotID = actualSlotID
			cur.ResourceKind = actualKind
			cur.WarmHit = res.WarmHit
			cur.SocketRelDir = actualRelDir
			cur.EgressSocketRelDir = res.EgressSocketRelDir
			cur.EgressGateway = cloneSlotGateway(res.EgressGateway)
			cur.State = SlotReady
			cur.ReadyAt = nowReady
			cur.UpdatedAt = nowReady
			ws.UpdatedAt = nowReady
			committed = cloneSlot(cur)
			return nil
		})
	}
	if commitErr != nil {
		compCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), compensationTimeout)
		destroyErr := m.allocator.DestroySlot(compCtx, actualSlotID, DestroySlotRequest{
			WorkspaceID:        workspaceID,
			SessionID:          sessionID,
			CapabilityID:       capSpec.ID,
			ResourceKind:       actualKind,
			SlotGen:            slotGen,
			SocketRelDir:       actualRelDir,
			EgressSocketRelDir: res.EgressSocketRelDir,
			EgressGateway:      cloneSlotGateway(res.EgressGateway),
		})
		cancel()

		persistedSlotID := slotID
		if curWS, ok := m.store.GetWorkspaceExact(wsTenantID, workspaceID); ok && curWS.Generation == expectedWSGen {
			if curSlot, exists := curWS.Slots[capSpec.ID]; exists && curSlot.SlotGeneration == slotGen &&
				(curSlot.SlotID == slotID || curSlot.SlotID == actualSlotID) {
				persistedSlotID = curSlot.SlotID
			}
		}

		var persistErr error
		if destroyErr != nil {
			adoptErr := m.adoptCommittedSlotQuota(context.Background(), wsTenantID, ownerSubject, workspaceID, expectedWSGen, capSpec, slotGen)
			markErr := m.markSlotOutcomeUnknownWithRuntime(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, persistedSlotID, slotGen, actualSlotID, actualKind, actualRelDir, res.EgressSocketRelDir, res.EgressGateway, "stale_commit_destroy_failed")
			persistErr = errors.Join(adoptErr, markErr)
		} else {
			persistErr = m.deleteSlotRecord(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, persistedSlotID, slotGen)
			_ = m.releaseSlotQuota(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotGen, false)
		}
		return Slot{}, errors.Join(commitErr, destroyErr, persistErr)
	}
	m.observeSlotActivated(capSpec.ID)
	return slotFromPersisted(committed), nil
}

// DetachSlot removes and destroys a single capability slot from a Workspace.
func (m *Manager) DetachSlot(ctx context.Context, workspaceID string, capName Capability) error {
	return m.DetachSlotForTenant(ctx, "", workspaceID, 0, capName)
}

// DetachSlotForTenant atomically checks tenant ownership and workspace
// generation inside the Store transaction before transitioning SlotRemoving (P0-2).
func (m *Manager) DetachSlotForTenant(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capName Capability) error {
	return m.DetachSlotExactForTenant(ctx, tenantID, workspaceID, expectedWSGen, capName, "", 0)
}

// DetachSlotExactForTenant atomically verifies tenant ownership, workspace
// generation, capability name, and optional exact (slotID, slotGeneration)
// inside the Store transaction before transitioning SlotRemoving (C1).
func (m *Manager) DetachSlotExactForTenant(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capName Capability, expectedSlotID string, expectedSlotGen uint64) error {
	if err := m.checkRecovered(); err != nil {
		return err
	}
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return err
	}
	defer releaseOp()
	capID := string(capName)
	var (
		target       *PersistedSlot
		wsTenantID   string
		wsOwner      string
		wsGen        uint64
		sessID       string
		wasReadySlot bool
	)
	err = m.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.TenantID != tenantID {
			return ErrWorkspaceMissing
		}
		if expectedWSGen != 0 && ws.Generation != expectedWSGen {
			return ErrStaleGeneration
		}
		if ws.State != WorkspaceReady {
			return fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
		}
		slot, exists := ws.Slots[capID]
		if !exists {
			return ErrSlotMissing
		}
		if expectedSlotID != "" && slot.SlotID != expectedSlotID {
			return ErrStaleGeneration
		}
		if expectedSlotGen != 0 && slot.SlotGeneration != expectedSlotGen {
			return ErrStaleGeneration
		}
		switch slot.State {
		case SlotReady, SlotFailed, SlotOutcomeUnknown:
		default:
			return fmt.Errorf("%w: slot %q is currently %s", ErrWorkspaceBusy, capID, slot.State)
		}
		wasReadySlot = slot.State == SlotReady
		wsTenantID = ws.TenantID
		wsOwner = ws.OwnerSubject
		wsGen = ws.Generation
		sessID = ws.SessionID
		now := m.clock().UTC()
		slot.State = SlotRemoving
		if slot.TeardownStartedAt.IsZero() {
			slot.TeardownStartedAt = now
		}
		slot.UpdatedAt = now
		ws.UpdatedAt = now
		target = cloneSlot(slot)
		return nil
	})
	if err != nil {
		return err
	}

	teardownAt := target.EffectiveTeardownAt(m.clock().UTC())
	if m.onSlotRevoke != nil {
		m.onSlotRevoke(workspaceID, target.SlotID, target.SlotGeneration)
	}
	m.clearFrameStateForSlot(target.SlotID)
	m.closeCodeContextsForSlot(target.SlotID)

	if err := m.allocator.DestroySlot(ctx, target.SlotID, DestroySlotRequest{
		WorkspaceID:        workspaceID,
		SessionID:          sessID,
		CapabilityID:       capID,
		ResourceKind:       target.EffectiveResourceKind(),
		SlotGen:            target.SlotGeneration,
		SocketRelDir:       target.SocketRelDir,
		EgressSocketRelDir: target.EgressSocketRelDir,
		EgressGateway:      cloneSlotGateway(target.EgressGateway),
	}); err != nil {
		_ = m.markSlotOutcomeUnknown(context.WithoutCancel(ctx), wsTenantID, workspaceID, wsGen, capID, target.SlotID, target.SlotGeneration, "detach_destroy_failed")
		return fmt.Errorf("detach %s slot: %w", capID, err)
	}

	return m.finalizeDestroyedSlot(context.WithoutCancel(ctx), wsTenantID, wsOwner, workspaceID, wsGen, capName, target, teardownAt, wasReadySlot)
}

// finalizeDestroyedSlot records active-window usage BEFORE deleting the slot
// record and releases the four-tier quota hold, keeping manual detach and idle
// reaper accounting strictly identical.
func (m *Manager) finalizeDestroyedSlot(
	ctx context.Context,
	wsTenantID, wsOwner, workspaceID string,
	wsGen uint64,
	capName Capability,
	target *PersistedSlot,
	teardownAt time.Time,
	wasReadySlot bool,
) error {
	capID := string(capName)
	m.clearSlotActivity(wsTenantID, workspaceID, capName)
	if uErr := m.emitSlotUsage(wsTenantID, wsOwner, workspaceID, wsGen, target, teardownAt); uErr != nil {
		_ = m.markSlotOutcomeUnknown(ctx, wsTenantID, workspaceID, wsGen, capID, target.SlotID, target.SlotGeneration, "usage_meter_failed")
		return fmt.Errorf("record usage for detached %s slot: %w", capID, uErr)
	}
	deleted, err := m.deleteSlotRecordTracked(ctx, wsTenantID, workspaceID, wsGen, capID, target.SlotID, target.SlotGeneration)
	if err != nil {
		return err
	}
	if deleted {
		if rErr := m.releaseSlotQuotaByID(ctx, wsTenantID, workspaceID, wsGen, capID, target.SlotGeneration, target.QuotaReservationID, wasReadySlot); rErr != nil {
			return fmt.Errorf("release quota for detached %s slot: %w", capID, rErr)
		}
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

// DestroyWorkspaceOptions tunes workspace teardown behavior.
type DestroyWorkspaceOptions struct {
	// PreserveSnapshots keeps verified workspace snapshots intact during compute
	// teardown even when CascadeDeleteOnWorkspaceDestroy is enabled (used by
	// single-generation cold hibernation, ADR 0062).
	PreserveSnapshots bool
}

// DestroyWorkspace tears down every attached slot and closes the WorkspaceSession.
func (m *Manager) DestroyWorkspace(ctx context.Context, workspaceID string) error {
	return m.DestroyWorkspaceForTenant(ctx, "", workspaceID, 0)
}

// DestroyWorkspaceForTenant atomically checks tenant ownership and expected
// generation, blocks new allocations, cancels and WAITS for every in-flight
// allocation to complete (P0-3), tears down all remaining slots, and releases
// the WorkspaceSession ONLY when zero non-removed slots remain.
func (m *Manager) DestroyWorkspaceForTenant(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64) error {
	return m.DestroyWorkspaceWithOptions(ctx, tenantID, workspaceID, expectedWSGen, DestroyWorkspaceOptions{})
}

// DestroyWorkspaceWithOptions executes DestroyWorkspaceForTenant with optional
// teardown flags such as PreserveSnapshots for cold hibernation (ADR 0062).
func (m *Manager) DestroyWorkspaceWithOptions(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, opts DestroyWorkspaceOptions) error {
	if err := m.checkRecovered(); err != nil {
		return err
	}
	callerTenant := tenantID
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return err
	}
	defer releaseOp()
	var (
		wsKey      string
		wsTenantID string
		wsOwner    string
		wsGen      uint64
		wsQuotaID  string
		wasReadyWS bool
	)
	err = m.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		key, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.TenantID != tenantID {
			if callerTenant != "" {
				return ErrWorkspaceMissing
			}
			return nil
		}
		if expectedWSGen != 0 && ws.Generation != expectedWSGen {
			return ErrStaleGeneration
		}
		if ws.State == WorkspaceDestroying || ws.State == WorkspaceRestoring {
			return fmt.Errorf("%w: workspace %q is currently %s", ErrWorkspaceBusy, workspaceID, ws.State)
		}
		wasReadyWS = ws.State == WorkspaceReady
		now := m.clock().UTC()
		ws.State = WorkspaceDestroying
		ws.UpdatedAt = now
		for _, s := range ws.Slots {
			if s.State != SlotRemoved && s.TeardownStartedAt.IsZero() {
				s.TeardownStartedAt = now
			}
		}
		wsKey = key
		wsTenantID = ws.TenantID
		wsOwner = ws.OwnerSubject
		wsGen = ws.Generation
		wsQuotaID = ws.QuotaReservationID
		return nil
	})
	if err != nil {
		return err
	}
	if wsGen == 0 {
		return nil
	}

	// P0-3 barrier: cancel AND wait for all in-flight Allocate calls (including
	// their Docker calls & compensation) BEFORE tearing down or closing Session!
	m.cancelAndWaitInFlightAllocs(wsTenantID, workspaceID, wsGen)

	// Once WorkspaceDestroying is committed, bound external I/O with destroyCtx
	// while keeping store state commits/fallbacks on storeCtx (WithoutCancel) so
	// an external timeout at 30s can still persist OutcomeUnknown for retry.
	storeCtx := context.WithoutCancel(ctx)
	destroyCtx, destroyCancel := context.WithTimeout(storeCtx, 30*time.Second)
	defer destroyCancel()

	// Re-snapshot remaining slots after all in-flight allocations settled.
	var (
		sessID string
		slots  []*PersistedSlot
	)
	err = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		ws, ok := wss[wsKey]
		if !ok || ws.Generation != wsGen {
			return nil
		}
		sessID = ws.SessionID
		now := m.clock().UTC()
		for _, s := range ws.Slots {
			if s.State != SlotRemoved {
				s.State = SlotRemoving
				if s.TeardownStartedAt.IsZero() {
					s.TeardownStartedAt = now
				}
				s.UpdatedAt = now
				slots = append(slots, cloneSlot(s))
			}
		}
		ws.UpdatedAt = now
		return nil
	})
	if err != nil {
		_ = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
			if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen && cur.State == WorkspaceDestroying {
				cur.State = WorkspaceOutcomeUnknown
				cur.UpdatedAt = m.clock()
			}
			return nil
		})
		return err
	}
	slices.SortFunc(slots, func(a, b *PersistedSlot) int { return strings.Compare(a.CapabilityID, b.CapabilityID) })

	teardownAt := m.clock().UTC()
	var errs []error
	for _, s := range slots {
		if m.onSlotRevoke != nil {
			m.onSlotRevoke(workspaceID, s.SlotID, s.SlotGeneration)
		}
		m.clearFrameStateForSlot(s.SlotID)
		m.closeCodeContextsForSlot(s.SlotID)
		if err := m.allocator.DestroySlot(destroyCtx, s.SlotID, DestroySlotRequest{
			WorkspaceID:        workspaceID,
			SessionID:          sessID,
			CapabilityID:       s.CapabilityID,
			ResourceKind:       s.EffectiveResourceKind(),
			SlotGen:            s.SlotGeneration,
			SocketRelDir:       s.SocketRelDir,
			EgressSocketRelDir: s.EgressSocketRelDir,
			EgressGateway:      cloneSlotGateway(s.EgressGateway),
		}); err != nil {
			errs = append(errs, fmt.Errorf("destroy slot %s (%s): %w", s.SlotID, s.CapabilityID, err))
			_ = m.markSlotOutcomeUnknown(storeCtx, wsTenantID, workspaceID, wsGen, s.CapabilityID, s.SlotID, s.SlotGeneration, "destroy_workspace_slot_failed")
			continue
		}
		// H2: Persist slot usage BEFORE removing slot record so metering errors fail visibly.
		if uErr := m.emitSlotUsage(wsTenantID, wsOwner, workspaceID, wsGen, s, s.EffectiveTeardownAt(teardownAt)); uErr != nil {
			errs = append(errs, fmt.Errorf("record usage for slot %s (%s): %w", s.SlotID, s.CapabilityID, uErr))
			_ = m.markSlotOutcomeUnknown(storeCtx, wsTenantID, workspaceID, wsGen, s.CapabilityID, s.SlotID, s.SlotGeneration, "usage_meter_failed")
			continue
		}
		deleted, dErr := m.deleteSlotRecordTracked(storeCtx, wsTenantID, workspaceID, wsGen, s.CapabilityID, s.SlotID, s.SlotGeneration)
		if dErr != nil {
			errs = append(errs, dErr)
		} else if deleted {
			if rErr := m.releaseSlotQuotaByID(storeCtx, wsTenantID, workspaceID, wsGen, s.CapabilityID, s.SlotGeneration, s.QuotaReservationID, !s.ReadyAt.IsZero()); rErr != nil {
				errs = append(errs, fmt.Errorf("release quota for slot %s (%s): %w", s.SlotID, s.CapabilityID, rErr))
			}
		}
	}

	// Verify ZERO non-removed slots remain before closing Session!
	if curWS, ok := m.store.GetWorkspaceExact(wsTenantID, workspaceID); ok && curWS.Generation == wsGen {
		for _, s := range curWS.Slots {
			if s.State != SlotRemoved {
				errs = append(errs, fmt.Errorf("slot %s (%s) still in state %s", s.SlotID, s.CapabilityID, s.State))
			}
		}
	}

	if len(errs) > 0 {
		_ = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
			if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
				cur.State = WorkspaceOutcomeUnknown
				cur.UpdatedAt = m.clock()
			}
			return nil
		})
		return errors.Join(errs...)
	}

	if m.sessionHook != nil && sessID != "" {
		if err := m.sessionHook.CloseSession(destroyCtx, sessID); err != nil {
			_ = m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
				if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
					cur.State = WorkspaceOutcomeUnknown
					cur.UpdatedAt = m.clock()
				}
				return nil
			})
			return fmt.Errorf("close workspace session: %w", err)
		}
	}

	m.closeCodeContextsForWorkspace(wsTenantID, workspaceID)
	m.clearWorkspaceActivity(wsTenantID, workspaceID)
	if m.egressEvents != nil {
		m.egressEvents.ClearWorkspace(wsTenantID, workspaceID)
	}
	if m.snapshotPolicy.CascadeDeleteOnWorkspaceDestroy && !opts.PreserveSnapshots {
		m.DeleteWorkspaceSnapshotsForTenant(wsTenantID, workspaceID)
	}
	if err := m.store.Transact(storeCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		if cur, ok := wss[wsKey]; ok && cur.Generation == wsGen {
			delete(wss, wsKey)
		}
		return nil
	}); err != nil {
		return err
	}
	if rErr := m.releaseWorkspaceQuotaByID(storeCtx, wsTenantID, workspaceID, wsGen, wsQuotaID, wasReadyWS); rErr != nil {
		return fmt.Errorf("release workspace quota: %w", rErr)
	}
	return nil
}

// stampRecoveredSlotTeardownStart durably validates the exact 5-tuple
// generation fence and persists an immutable TeardownStartedAt timestamp BEFORE
// recovery invokes DestroySlot. Returns matched=false when the persisted slot
// was concurrently superseded or removed, preventing stale-snapshot destruction
// and billing. For legacy pre-upgrade non-ready records lacking TeardownStartedAt,
// preserves their historical UpdatedAt cutoff rather than billing downtime
// (H-R02-A, H-R02-B, M-01).
func (m *Manager) stampRecoveredSlotTeardownStart(ctx context.Context, ws *PersistedWorkspace, slot *PersistedSlot) (bool, error) {
	now := m.clock().UTC()
	var (
		matched     bool
		persistedAt time.Time
		persistedSt SlotLifecycleState
	)
	if err := m.store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, curWS, ok := lookupWorkspaceExactLocked(wss, ws.TenantID, ws.ID)
		if !ok || curWS.Generation != ws.Generation {
			return nil
		}
		cur, exists := curWS.Slots[slot.CapabilityID]
		if !exists || cur.SlotID != slot.SlotID || cur.SlotGeneration != slot.SlotGeneration {
			return nil
		}
		matched = true
		changed := false
		if cur.TeardownStartedAt.IsZero() {
			// Legacy pre-upgrade non-ready records (e.g. SlotRemoving / SlotDraining /
			// SlotOutcomeUnknown) carry their teardown timestamp in UpdatedAt; preserve
			// that historical cutoff instead of billing downtime elapsed before restart.
			if cur.State != SlotReady && !cur.UpdatedAt.IsZero() && (cur.ReadyAt.IsZero() || !cur.UpdatedAt.Before(cur.ReadyAt)) {
				cur.TeardownStartedAt = cur.UpdatedAt.UTC()
			} else {
				cur.TeardownStartedAt = now
			}
			changed = true
		}
		if cur.State == SlotReady {
			cur.State = SlotRemoving
			changed = true
		}
		persistedAt = cur.TeardownStartedAt
		persistedSt = cur.State
		if changed {
			cur.UpdatedAt = now
			curWS.UpdatedAt = now
		}
		return nil
	}); err != nil {
		return false, err
	}
	if !matched {
		return false, nil
	}
	if !persistedAt.IsZero() {
		slot.TeardownStartedAt = persistedAt
	}
	slot.State = persistedSt
	return true, nil
}

// finalizeRecoveredSlotRemoval records idempotent final active-window usage
// BEFORE deleting the persisted slot record so restarts across config changes,
// spec drift, runtime identity mismatches, or interrupted teardowns never lose
// metering evidence (H-01, H-R03, M-01).
func (m *Manager) finalizeRecoveredSlotRemoval(ctx context.Context, ws *PersistedWorkspace, slot *PersistedSlot, errPrefix string) error {
	storeCtx := context.WithoutCancel(ctx)
	if !slot.ReadyAt.IsZero() {
		endAt := slot.EffectiveTeardownAt(m.clock().UTC())
		if uErr := m.emitSlotUsage(ws.TenantID, ws.OwnerSubject, ws.ID, ws.Generation, slot, endAt); uErr != nil {
			mErr := m.markSlotOutcomeUnknown(storeCtx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, "recover_usage_meter_failed")
			if mErr != nil {
				return errors.Join(fmt.Errorf("%s usage emit: %w", errPrefix, uErr), fmt.Errorf("%s mark outcome_unknown: %w", errPrefix, mErr))
			}
			return fmt.Errorf("%s usage emit: %w", errPrefix, uErr)
		}
	}
	return m.deleteSlotRecord(storeCtx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration)
}
func (m *Manager) markSlotOutcomeUnknown(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64, errCode string) error {
	return m.markSlotOutcomeUnknownWithRuntime(ctx, tenantID, workspaceID, wsGen, capID, slotID, slotGen, "", "", "", "", nil, errCode)
}

// markSlotOutcomeUnknownWithRuntime atomically marks a slot outcome_unknown
// under the exact 5-tuple fence and optionally replaces placeholder runtime
// identity with the actual allocated container ID/kind/UDS dirs (e.g. warm-idle, P0-D).
func (m *Manager) markSlotOutcomeUnknownWithRuntime(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, origSlotID string, slotGen uint64, actualSlotID, actualKind, actualRelDir, actualEgressRelDir string, actualGateway *SlotGatewayAttachment, errCode string) error {
	return m.store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.Generation != wsGen {
			return nil
		}
		if cur, exists := ws.Slots[capID]; exists && cur.SlotID == origSlotID && cur.SlotGeneration == slotGen {
			if actualSlotID != "" {
				cur.SlotID = actualSlotID
			}
			if actualKind != "" {
				cur.ResourceKind = actualKind
			}
			if actualRelDir != "" {
				cur.SocketRelDir = actualRelDir
			}
			if actualEgressRelDir != "" {
				cur.EgressSocketRelDir = actualEgressRelDir
			}
			if actualGateway != nil {
				cur.EgressGateway = cloneSlotGateway(actualGateway)
			}
			cur.State = SlotOutcomeUnknown
			cur.LastErrorCode = errCode
			cur.UpdatedAt = m.clock()
			ws.UpdatedAt = cur.UpdatedAt
		}
		return nil
	})
}

func (m *Manager) markSlotFailed(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64, errCode string) error {
	return m.store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.Generation != wsGen {
			return nil
		}
		if cur, exists := ws.Slots[capID]; exists && cur.SlotID == slotID && cur.SlotGeneration == slotGen {
			cur.State = SlotFailed
			cur.LastErrorCode = errCode
			cur.UpdatedAt = m.clock()
			ws.UpdatedAt = cur.UpdatedAt
		}
		return nil
	})
}

func (m *Manager) deleteSlotRecord(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64) error {
	_, err := m.deleteSlotRecordTracked(ctx, tenantID, workspaceID, wsGen, capID, slotID, slotGen)
	return err
}

// deleteSlotRecordTracked removes the exact 5-tuple slot record and reports
// whether it actually existed so concurrent teardown paths never double-decrement
// lifecycle metrics (L3).
func (m *Manager) deleteSlotRecordTracked(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64) (bool, error) {
	deleted := false
	err := m.store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.Generation != wsGen {
			return nil
		}
		if cur, exists := ws.Slots[capID]; exists && cur.SlotID == slotID && cur.SlotGeneration == slotGen {
			delete(ws.Slots, capID)
			ws.UpdatedAt = m.clock()
			deleted = true
		}
		return nil
	})
	return deleted, err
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
