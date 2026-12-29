package composable

import (
	"context"
	"time"

	"github.com/shell-echo/sandbox/internal/composable/lifecycle"
)

// SlotStateUpdate specifies an atomic 5-tuple-fenced slot state transition and
// optional runtime identity update applied by StateStore.MarkSlotStateFenced.
type SlotStateUpdate struct {
	State              SlotLifecycleState
	LastErrorCode      string
	ActualSlotID       string
	ActualResourceKind string
	ActualSocketRelDir string
	ActualEgressRelDir string
	ActualGateway      *SlotGatewayAttachment
	ActualRuntimeRef   *RuntimeRef
	Now                time.Time
}

// StateStore abstracts durable persistence for composable Workspaces, Slots,
// monotonic generation counters, and quarantined orphan evidence (ADR 0066).
// Solo mode uses the zero-dependency JSON+flock *Store; HA production deployments
// inject a PostgreSQL-backed leaf adapter (internal/composable/pgstore) from cmd/.
type StateStore interface {
	GetWorkspace(id string) (*PersistedWorkspace, bool)
	GetWorkspaceForTenant(tenantID, id string) (*PersistedWorkspace, bool)
	GetWorkspaceExact(tenantID, id string) (*PersistedWorkspace, bool)
	GetWorkspaceIfHealthy(id string) (*PersistedWorkspace, bool, error)
	GetWorkspaceForTenantIfHealthy(tenantID, id string) (*PersistedWorkspace, bool, error)
	GetWorkspaceExactIfHealthy(tenantID, id string) (*PersistedWorkspace, bool, error)
	ListWorkspaces() []*PersistedWorkspace
	ListWorkspacesIfHealthy() ([]*PersistedWorkspace, error)
	ListQuarantined() []QuarantinedSlotRecord
	ObserveAtomic() (workspaces []*PersistedWorkspace, quarantined []QuarantinedSlotRecord, needsRecovery bool)
	SetQuarantined(ctx context.Context, records []QuarantinedSlotRecord) error

	Transact(ctx context.Context, fn func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64) error) error
	TransactIfHealthy(ctx context.Context, fn func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64) error) error
	TransactFull(ctx context.Context, fn func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error) error
	TransactFullIfHealthy(ctx context.Context, fn func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error) error

	// Fenced slot-level intent primitives used by SlotTeardownPipeline so
	// future database-backed StateStores can execute targeted row-level CAS.
	MarkSlotStateFenced(ctx context.Context, fence lifecycle.SlotFence, update SlotStateUpdate) error
	DeleteSlotFenced(ctx context.Context, fence lifecycle.SlotFence, now time.Time) (deleted bool, err error)

	NeedsRecovery() bool
	ClearNeedsRecovery()
	SetOnCommit(fn func())
	Close() error
}

// ErrorAwareStateReader is optionally implemented by remote StateStore
// backends (such as PostgreSQL) whose read/recovery paths can experience
// transient I/O errors and must fail closed instead of returning empty slices
// or treating errors as not-found (ADR 0066 C-5).
type ErrorAwareStateReader interface {
	ListWorkspacesContext(ctx context.Context) ([]*PersistedWorkspace, error)
	ObserveAtomicContext(ctx context.Context) (workspaces []*PersistedWorkspace, quarantined []QuarantinedSlotRecord, needsRecovery bool, err error)
	GetWorkspaceExactContext(ctx context.Context, tenantID, id string) (*PersistedWorkspace, bool, error)
}

// HALease represents an exclusive fenced ownership lease on a Workspace held
// in the single-authority HA coordination backend (PostgreSQL).
type HALease struct {
	TenantID    string
	WorkspaceID string
	OwnerToken  string
	Fence       int64
	LeaseUntil  time.Time
}

// HAOperation represents a single-flight in-flight capability operation
// tracked across HA replicas.
type HAOperation struct {
	OperationID         string
	TenantID            string
	WorkspaceID         string
	WorkspaceGeneration uint64
	CapabilityID        string
	IdempotencyKey      string
	OwnerID             string
	Fence               int64
}

// HACoordinator is the focused optional multi-replica coordination port
// implemented by internal/composable/pgstore and injected from cmd/. Solo
// deployments leave it nil and rely on in-process guards.
type HACoordinator interface {
	AcquireWorkspaceLease(ctx context.Context, tenantID, workspaceID string, ttl time.Duration) (HALease, error)
	ReleaseWorkspaceLease(ctx context.Context, lease HALease) error
	StartSingleFlightOp(ctx context.Context, op HAOperation, ttl time.Duration) (HAOperation, error)
	CompleteSingleFlightOp(ctx context.Context, op HAOperation, finalStatus string) error
	RequestCancelWorkspaceOps(ctx context.Context, tenantID, workspaceID string, wsGen uint64) (int, error)
	CountActiveWorkspaceOps(ctx context.Context, tenantID, workspaceID string, wsGen uint64) (int, error)
	AcquireSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string, ttl time.Duration) error
	ReleaseSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string) error
	HasActiveSlotPins(ctx context.Context, slotID string, slotGen uint64) (bool, error)
}

// WithStateStore binds an abstract StateStore implementation (e.g., *Store in
// Solo mode or a PostgreSQL CAS adapter in HA mode).
func WithStateStore(store StateStore) ManagerOption {
	return func(m *Manager) {
		if store != nil {
			m.store = store
		}
	}
}

// WithHACoordinator binds a multi-replica single-authority HACoordinator
// (implemented by internal/composable/pgstore) into Manager lifecycle,
// recovery, single-flight attach, destroy barriers, and idle-reaper pins.
func WithHACoordinator(coord HACoordinator) ManagerOption {
	return func(m *Manager) {
		if coord != nil {
			m.haCoord = coord
		}
	}
}

var _ StateStore = (*Store)(nil)
