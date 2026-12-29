package pgstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/lifecycle"
)

const (
	defaultStoreKey         = "default"
	defaultOperationTimeout = 10 * time.Second
	defaultLeaseDuration    = 30 * time.Second
)

var (
	ErrLeaseConflict        = errors.New("workspace lifecycle lease held by another active replica")
	ErrStaleFence           = errors.New("stale coordination fencing token rejected")
	ErrOperationInFlight    = errors.New("single-flight capability operation already running")
	ErrDuplicateOperationID = errors.New("operation_id already exists")
	ErrActiveSlotPinned     = errors.New("slot has active non-expired pin leases")
	ErrInFlightOpsPresent   = errors.New("workspace has active in-flight allocation barriers")
	ErrStoreClosed          = errors.New("pgstore is closed")
)

// PersistedSnapshot is the durable versioned document committed atomically
// inside PostgreSQL under an advisory transaction lock.
type PersistedSnapshot struct {
	Version        int                                         `json:"version"`
	Workspaces     map[string]*composable.PersistedWorkspace   `json:"workspaces"`
	NextGeneration map[string]uint64                           `json:"next_generation"`
	Quarantined    map[string]composable.QuarantinedSlotRecord `json:"quarantined"`
}

// WorkspaceLease represents an active fenced ownership lease on a Workspace.
type WorkspaceLease struct {
	TenantID    string
	WorkspaceID string
	OwnerToken  string
	Fence       int64
	LeaseUntil  time.Time
}

// OperationRecord tracks one single-flight in-flight capability operation
// (replacing Manager.inflight and Manager.activeAlloc in multi-replica HA).
type OperationRecord struct {
	OperationID         string
	TenantID            string
	WorkspaceID         string
	WorkspaceGeneration uint64
	CapabilityID        string
	IdempotencyKey      string
	OwnerID             string
	Fence               int64
	Status              string // "running" | "completed" | "aborted"
	CancelRequested     bool
	LeaseUntil          time.Time
}

// OutboxItem represents one transactional compensation/metering job durably
// enqueued with a state mutation and consumed via FOR UPDATE SKIP LOCKED.
type OutboxItem struct {
	ID          int64
	Kind        string
	DedupeKey   string
	Payload     json.RawMessage
	Attempts    int
	AvailableAt time.Time
}

// Backend abstracts the transactional SQL primitives executed by Store.
// Production uses PGXBackend (*pgxpool.Pool); deterministic multi-replica
// chaos tests can inject MemoryBackend sharing one transactional state across
// multiple Store replicas.
type Backend interface {
	EnsureSchema(ctx context.Context) error
	LoadSnapshot(ctx context.Context, storeKey string) (PersistedSnapshot, int64, error)
	TransactSnapshot(ctx context.Context, storeKey string, fn func(snap *PersistedSnapshot) error) (PersistedSnapshot, int64, error)

	AcquireWorkspaceLease(ctx context.Context, tenantID, wsID, ownerToken string, ttl time.Duration, now time.Time) (WorkspaceLease, error)
	RenewWorkspaceLease(ctx context.Context, lease WorkspaceLease, ttl time.Duration, now time.Time) (WorkspaceLease, error)
	ReleaseWorkspaceLease(ctx context.Context, lease WorkspaceLease) error

	StartOperation(ctx context.Context, op OperationRecord, ttl time.Duration, now time.Time) (OperationRecord, error)
	CompleteOperation(ctx context.Context, operationID, ownerID string, fence int64, finalStatus string, now time.Time) error
	RequestCancelWorkspaceOps(ctx context.Context, tenantID, wsID string, wsGen uint64, now time.Time) (activeCount int, err error)
	CountActiveWorkspaceOps(ctx context.Context, tenantID, wsID string, wsGen uint64, now time.Time) (int, error)
	IsOperationCancelRequested(ctx context.Context, operationID string) (bool, error)

	AcquireSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string, ttl time.Duration, now time.Time) error
	ReleaseSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string) error
	HasActiveSlotPins(ctx context.Context, slotID string, slotGen uint64, now time.Time) (bool, error)

	EnqueueOutbox(ctx context.Context, kind, dedupeKey string, payload json.RawMessage, now time.Time) error
	ClaimOutboxBatch(ctx context.Context, limit int, lease time.Duration, now time.Time) ([]OutboxItem, error)
	CompleteOutboxItem(ctx context.Context, id int64, claimAttempts int, now time.Time) error

	Close() error
}

// Config configures pgstore.Store.
type Config struct {
	StoreKey         string
	ReplicaID        string
	OperationTimeout time.Duration
	DefaultLeaseTTL  time.Duration
	Clock            func() time.Time
}

// Store implements composable.StateStore AND HA single-authority coordination
// primitives (leases, single-flight operations, cancellation barriers, slot
// pins, and transactional compensation outbox) on top of PostgreSQL.
type Store struct {
	backend   Backend
	storeKey  string
	replicaID string
	opTimeout time.Duration
	leaseTTL  time.Duration
	clock     func() time.Time

	closed        atomic.Bool
	needsRecovery atomic.Bool

	mu       sync.RWMutex
	onCommit func()
}

// NewWithBackend constructs a Store over any Backend implementation.
func NewWithBackend(backend Backend, cfg Config) (*Store, error) {
	if backend == nil {
		return nil, errors.New("pgstore backend is required")
	}
	storeKey := strings.TrimSpace(cfg.StoreKey)
	if storeKey == "" {
		storeKey = defaultStoreKey
	}
	replicaID := strings.TrimSpace(cfg.ReplicaID)
	if replicaID == "" {
		replicaID = "replica-default"
	}
	opTimeout := cfg.OperationTimeout
	if opTimeout <= 0 {
		opTimeout = defaultOperationTimeout
	}
	leaseTTL := cfg.DefaultLeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = defaultLeaseDuration
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	s := &Store{
		backend:   backend,
		storeKey:  storeKey,
		replicaID: replicaID,
		opTimeout: opTimeout,
		leaseTTL:  leaseTTL,
		clock:     clk,
	}
	return s, nil
}

// EnsureSchema applies the idempotent PostgreSQL DDL.
func (s *Store) EnsureSchema(ctx context.Context) error {
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.EnsureSchema(opCtx)
}

func (s *Store) opContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, s.opTimeout)
}

func (s *Store) loadSnapshot(ctx context.Context) (PersistedSnapshot, error) {
	if s.closed.Load() {
		return PersistedSnapshot{}, ErrStoreClosed
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	if err := opCtx.Err(); err != nil {
		return PersistedSnapshot{}, err
	}
	snap, _, err := s.backend.LoadSnapshot(opCtx, s.storeKey)
	if err != nil {
		return PersistedSnapshot{}, err
	}
	normalizeSnapshot(&snap)
	return snap, nil
}

func normalizeSnapshot(snap *PersistedSnapshot) {
	if snap.Version == 0 {
		snap.Version = 1
	}
	if snap.Workspaces == nil {
		snap.Workspaces = make(map[string]*composable.PersistedWorkspace)
	}
	if snap.NextGeneration == nil {
		snap.NextGeneration = make(map[string]uint64)
	}
	if snap.Quarantined == nil {
		snap.Quarantined = make(map[string]composable.QuarantinedSlotRecord)
	}
}

func (s *Store) notifyCommit() {
	s.mu.RLock()
	fn := s.onCommit
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// --- composable.StateStore & ErrorAwareStateReader implementation ---

func (s *Store) GetWorkspace(id string) (*composable.PersistedWorkspace, bool) {
	ws, ok, err := s.getWorkspaceContext(context.Background(), id)
	if err != nil {
		return nil, false
	}
	return ws, ok
}

func (s *Store) getWorkspaceContext(ctx context.Context, id string) (*composable.PersistedWorkspace, bool, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return nil, false, err
	}
	if ws, ok := snap.Workspaces[id]; ok {
		return clonePersistedWorkspace(ws), true, nil
	}
	var match *composable.PersistedWorkspace
	for _, ws := range snap.Workspaces {
		if ws.ID == id {
			if match != nil {
				return nil, false, nil
			}
			match = ws
		}
	}
	if match == nil {
		return nil, false, nil
	}
	return clonePersistedWorkspace(match), true, nil
}

func (s *Store) GetWorkspaceIfHealthy(id string) (*composable.PersistedWorkspace, bool, error) {
	if s.needsRecovery.Load() {
		return nil, false, composable.ErrNotRecovered
	}
	return s.getWorkspaceContext(context.Background(), id)
}

func (s *Store) GetWorkspaceForTenant(tenantID, id string) (*composable.PersistedWorkspace, bool) {
	if tenantID == "" {
		return s.GetWorkspace(id)
	}
	return s.GetWorkspaceExact(tenantID, id)
}

func (s *Store) GetWorkspaceForTenantIfHealthy(tenantID, id string) (*composable.PersistedWorkspace, bool, error) {
	if s.needsRecovery.Load() {
		return nil, false, composable.ErrNotRecovered
	}
	if tenantID == "" {
		return s.getWorkspaceContext(context.Background(), id)
	}
	return s.GetWorkspaceExactContext(context.Background(), tenantID, id)
}

func (s *Store) GetWorkspaceExact(tenantID, id string) (*composable.PersistedWorkspace, bool) {
	ws, ok, err := s.GetWorkspaceExactContext(context.Background(), tenantID, id)
	if err != nil {
		return nil, false
	}
	return ws, ok
}

func (s *Store) GetWorkspaceExactContext(ctx context.Context, tenantID, id string) (*composable.PersistedWorkspace, bool, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return nil, false, err
	}
	key := composable.WorkspaceStoreKey(tenantID, id)
	if ws, ok := snap.Workspaces[key]; ok {
		return clonePersistedWorkspace(ws), true, nil
	}
	if tenantID == "" {
		if ws, ok := snap.Workspaces[id]; ok && ws.TenantID == "" {
			return clonePersistedWorkspace(ws), true, nil
		}
	}
	return nil, false, nil
}

func (s *Store) GetWorkspaceExactIfHealthy(tenantID, id string) (*composable.PersistedWorkspace, bool, error) {
	if s.needsRecovery.Load() {
		return nil, false, composable.ErrNotRecovered
	}
	return s.GetWorkspaceExactContext(context.Background(), tenantID, id)
}

func (s *Store) ListWorkspaces() []*composable.PersistedWorkspace {
	list, err := s.ListWorkspacesContext(context.Background())
	if err != nil {
		return nil
	}
	return list
}

func (s *Store) ListWorkspacesContext(ctx context.Context) ([]*composable.PersistedWorkspace, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*composable.PersistedWorkspace, 0, len(snap.Workspaces))
	for _, ws := range snap.Workspaces {
		out = append(out, clonePersistedWorkspace(ws))
	}
	slices.SortFunc(out, func(a, b *composable.PersistedWorkspace) int {
		if c := strings.Compare(a.TenantID, b.TenantID); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (s *Store) ListWorkspacesIfHealthy() ([]*composable.PersistedWorkspace, error) {
	if s.needsRecovery.Load() {
		return nil, composable.ErrNotRecovered
	}
	return s.ListWorkspacesContext(context.Background())
}

func (s *Store) ListQuarantined() []composable.QuarantinedSlotRecord {
	snap, err := s.loadSnapshot(context.Background())
	if err != nil {
		return nil
	}
	out := make([]composable.QuarantinedSlotRecord, 0, len(snap.Quarantined))
	for _, q := range snap.Quarantined {
		out = append(out, q)
	}
	slices.SortFunc(out, func(a, b composable.QuarantinedSlotRecord) int {
		return strings.Compare(a.SlotID, b.SlotID)
	})
	return out
}

func (s *Store) ObserveAtomicContext(ctx context.Context) ([]*composable.PersistedWorkspace, []composable.QuarantinedSlotRecord, bool, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return nil, nil, true, err
	}
	wss := make([]*composable.PersistedWorkspace, 0, len(snap.Workspaces))
	for _, ws := range snap.Workspaces {
		wss = append(wss, clonePersistedWorkspace(ws))
	}
	qs := make([]composable.QuarantinedSlotRecord, 0, len(snap.Quarantined))
	for _, q := range snap.Quarantined {
		qs = append(qs, q)
	}
	return wss, qs, s.needsRecovery.Load(), nil
}

func (s *Store) ObserveAtomic() ([]*composable.PersistedWorkspace, []composable.QuarantinedSlotRecord, bool) {
	wss, qs, needs, err := s.ObserveAtomicContext(context.Background())
	if err != nil {
		return nil, nil, true
	}
	return wss, qs, needs
}

func (s *Store) SetQuarantined(ctx context.Context, records []composable.QuarantinedSlotRecord) error {
	return s.TransactFull(ctx, func(_ map[string]*composable.PersistedWorkspace, _ map[string]uint64, q map[string]composable.QuarantinedSlotRecord) error {
		clear(q)
		for _, r := range records {
			q[r.SlotID] = r
		}
		return nil
	})
}

func (s *Store) Transact(ctx context.Context, fn func(workspaces map[string]*composable.PersistedWorkspace, nextGen map[string]uint64) error) error {
	return s.TransactFull(ctx, func(wss map[string]*composable.PersistedWorkspace, nextGen map[string]uint64, _ map[string]composable.QuarantinedSlotRecord) error {
		return fn(wss, nextGen)
	})
}

func (s *Store) TransactIfHealthy(ctx context.Context, fn func(workspaces map[string]*composable.PersistedWorkspace, nextGen map[string]uint64) error) error {
	if s.needsRecovery.Load() {
		return composable.ErrNotRecovered
	}
	return s.Transact(ctx, fn)
}

func (s *Store) TransactFullIfHealthy(ctx context.Context, fn func(workspaces map[string]*composable.PersistedWorkspace, nextGen map[string]uint64, quarantined map[string]composable.QuarantinedSlotRecord) error) error {
	if s.needsRecovery.Load() {
		return composable.ErrNotRecovered
	}
	return s.TransactFull(ctx, fn)
}

func (s *Store) TransactFull(ctx context.Context, fn func(workspaces map[string]*composable.PersistedWorkspace, nextGen map[string]uint64, quarantined map[string]composable.QuarantinedSlotRecord) error) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	_, _, err := s.backend.TransactSnapshot(opCtx, s.storeKey, func(snap *PersistedSnapshot) error {
		normalizeSnapshot(snap)
		if err := fn(snap.Workspaces, snap.NextGeneration, snap.Quarantined); err != nil {
			return err
		}
		return composable.ValidatePersistedWorkspaces(snap.Workspaces)
	})
	if err != nil {
		return err
	}
	s.notifyCommit()
	return nil
}

// MarkSlotStateFenced atomically updates a slot ONLY when the full 5-tuple
// SlotFence matches the authoritative PostgreSQL state. Matches Solo *Store
// idempotency: a fence miss (already superseded or removed) is a clean no-op
// returning nil without mutating the slot (ADR 0066 L-2).
func (s *Store) MarkSlotStateFenced(ctx context.Context, fence lifecycle.SlotFence, update composable.SlotStateUpdate) error {
	return s.Transact(ctx, func(wss map[string]*composable.PersistedWorkspace, _ map[string]uint64) error {
		wsKey := composable.WorkspaceStoreKey(fence.TenantID, fence.WorkspaceID)
		ws, ok := wss[wsKey]
		if !ok || ws.Generation != fence.WorkspaceGeneration {
			return nil
		}
		cur, exists := ws.Slots[fence.CapabilityID]
		if !exists || !fence.Matches(ws.TenantID, ws.ID, ws.Generation, cur.CapabilityID, cur.SlotID, cur.SlotGeneration) {
			return nil
		}
		if err := lifecycle.CanTransitionSlot(string(cur.State), string(update.State)); err != nil {
			return err
		}
		now := update.Now
		if now.IsZero() {
			now = s.clock()
		}
		cur.State = update.State
		cur.LastErrorCode = update.LastErrorCode
		if update.ActualSlotID != "" {
			cur.SlotID = update.ActualSlotID
		}
		if update.ActualResourceKind != "" {
			cur.ResourceKind = update.ActualResourceKind
		}
		if update.ActualSocketRelDir != "" {
			cur.SocketRelDir = update.ActualSocketRelDir
		}
		if update.ActualEgressRelDir != "" {
			cur.EgressSocketRelDir = update.ActualEgressRelDir
		}
		if update.ActualGateway != nil {
			cp := *update.ActualGateway
			cur.EgressGateway = &cp
		}
		if update.ActualRuntimeRef != nil {
			cur.RuntimeRef = update.ActualRuntimeRef.Clone()
		}
		cur.UpdatedAt = now
		ws.UpdatedAt = now
		return nil
	})
}

// DeleteSlotFenced atomically deletes a slot ONLY when the 5-tuple SlotFence
// matches, returning deleted=true iff this call removed the record.
func (s *Store) DeleteSlotFenced(ctx context.Context, fence lifecycle.SlotFence, now time.Time) (bool, error) {
	deleted := false
	err := s.Transact(ctx, func(wss map[string]*composable.PersistedWorkspace, _ map[string]uint64) error {
		wsKey := composable.WorkspaceStoreKey(fence.TenantID, fence.WorkspaceID)
		ws, ok := wss[wsKey]
		if !ok || ws.Generation != fence.WorkspaceGeneration {
			return nil
		}
		cur, exists := ws.Slots[fence.CapabilityID]
		if !exists || cur.SlotID != fence.SlotID || cur.SlotGeneration != fence.SlotGeneration {
			return nil
		}
		delete(ws.Slots, fence.CapabilityID)
		if now.IsZero() {
			now = s.clock()
		}
		ws.UpdatedAt = now
		deleted = true
		return nil
	})
	return deleted, err
}

func (s *Store) NeedsRecovery() bool { return s.needsRecovery.Load() }

func (s *Store) ClearNeedsRecovery() { s.needsRecovery.Store(false) }

func (s *Store) SetOnCommit(fn func()) {
	s.mu.Lock()
	s.onCommit = fn
	s.mu.Unlock()
}

func (s *Store) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	return s.backend.Close()
}

// --- HA Coordination Primitives (PG Single Authority) ---

func newLeaseOwnerToken(replicaID string) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate lease owner token: %w", err)
	}
	return replicaID + ":" + hex.EncodeToString(rnd[:]), nil
}

func (s *Store) AcquireWorkspaceLease(ctx context.Context, tenantID, workspaceID string, ttl time.Duration) (WorkspaceLease, error) {
	if s.closed.Load() {
		return WorkspaceLease{}, ErrStoreClosed
	}
	if ttl <= 0 {
		ttl = s.leaseTTL
	}
	ownerToken, err := newLeaseOwnerToken(s.replicaID)
	if err != nil {
		return WorkspaceLease{}, err
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.AcquireWorkspaceLease(opCtx, tenantID, workspaceID, ownerToken, ttl, s.clock())
}

func (s *Store) RenewWorkspaceLease(ctx context.Context, lease WorkspaceLease, ttl time.Duration) (WorkspaceLease, error) {
	if s.closed.Load() {
		return WorkspaceLease{}, ErrStoreClosed
	}
	if ttl <= 0 {
		ttl = s.leaseTTL
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.RenewWorkspaceLease(opCtx, lease, ttl, s.clock())
}

func (s *Store) ReleaseWorkspaceLease(ctx context.Context, lease WorkspaceLease) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.ReleaseWorkspaceLease(opCtx, lease)
}

func (s *Store) StartSingleFlightOp(ctx context.Context, op OperationRecord, ttl time.Duration) (OperationRecord, error) {
	if s.closed.Load() {
		return OperationRecord{}, ErrStoreClosed
	}
	if strings.TrimSpace(op.OperationID) == "" {
		return OperationRecord{}, errors.New("operation_id is required")
	}
	if strings.TrimSpace(op.WorkspaceID) == "" || strings.TrimSpace(op.CapabilityID) == "" {
		return OperationRecord{}, errors.New("workspace_id and capability_id are required")
	}
	if ttl <= 0 {
		ttl = s.leaseTTL
	}
	if op.OwnerID == "" {
		op.OwnerID = s.replicaID
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.StartOperation(opCtx, op, ttl, s.clock())
}

func (s *Store) CompleteSingleFlightOp(ctx context.Context, op OperationRecord, finalStatus string) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.CompleteOperation(opCtx, op.OperationID, op.OwnerID, op.Fence, finalStatus, s.clock())
}

func (s *Store) RequestCancelWorkspaceOps(ctx context.Context, tenantID, workspaceID string, wsGen uint64) (int, error) {
	if s.closed.Load() {
		return 0, ErrStoreClosed
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.RequestCancelWorkspaceOps(opCtx, tenantID, workspaceID, wsGen, s.clock())
}

func (s *Store) CountActiveWorkspaceOps(ctx context.Context, tenantID, workspaceID string, wsGen uint64) (int, error) {
	if s.closed.Load() {
		return 0, ErrStoreClosed
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.CountActiveWorkspaceOps(opCtx, tenantID, workspaceID, wsGen, s.clock())
}

func (s *Store) IsOperationCancelRequested(ctx context.Context, operationID string) (bool, error) {
	if s.closed.Load() {
		return false, ErrStoreClosed
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.IsOperationCancelRequested(opCtx, operationID)
}

func (s *Store) AcquireSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string, ttl time.Duration) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	if strings.TrimSpace(slotID) == "" || strings.TrimSpace(holderID) == "" {
		return errors.New("slot_id and holder_id are required")
	}
	if ttl <= 0 {
		ttl = s.leaseTTL
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.AcquireSlotPin(opCtx, slotID, slotGen, holderID, ttl, s.clock())
}

func (s *Store) ReleaseSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	if strings.TrimSpace(slotID) == "" || strings.TrimSpace(holderID) == "" {
		return errors.New("slot_id and holder_id are required")
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.ReleaseSlotPin(opCtx, slotID, slotGen, holderID)
}

func (s *Store) HasActiveSlotPins(ctx context.Context, slotID string, slotGen uint64) (bool, error) {
	if s.closed.Load() {
		return false, ErrStoreClosed
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.HasActiveSlotPins(opCtx, slotID, slotGen, s.clock())
}

func (s *Store) EnqueueCompensation(ctx context.Context, kind, dedupeKey string, payload any) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal compensation payload: %w", err)
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.EnqueueOutbox(opCtx, kind, dedupeKey, raw, s.clock())
}

func (s *Store) ClaimCompensations(ctx context.Context, limit int, lease time.Duration) ([]OutboxItem, error) {
	if s.closed.Load() {
		return nil, ErrStoreClosed
	}
	if limit <= 0 {
		limit = 32
	}
	if lease <= 0 {
		lease = s.leaseTTL
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.ClaimOutboxBatch(opCtx, limit, lease, s.clock())
}

// CompleteCompensation marks a claimed outbox item completed ONLY when
// claimAttempts matches the current claim attempt and its claim lease is still
// active (ADR 0066 M03).
func (s *Store) CompleteCompensation(ctx context.Context, id int64, claimAttempts int) error {
	if s.closed.Load() {
		return ErrStoreClosed
	}
	opCtx, cancel := s.opContext(ctx)
	defer cancel()
	return s.backend.CompleteOutboxItem(opCtx, id, claimAttempts, s.clock())
}

// HACoordinator returns a composable.HACoordinator adapter backed by this
// Store for wiring into composable.Manager via composable.WithHACoordinator.
func (s *Store) HACoordinator() composable.HACoordinator {
	return &haCoordAdapter{s: s}
}

type haCoordAdapter struct {
	s *Store
}

func (a *haCoordAdapter) AcquireWorkspaceLease(ctx context.Context, tenantID, workspaceID string, ttl time.Duration) (composable.HALease, error) {
	lease, err := a.s.AcquireWorkspaceLease(ctx, tenantID, workspaceID, ttl)
	if err != nil {
		if errors.Is(err, ErrLeaseConflict) {
			return composable.HALease{}, fmt.Errorf("%w: %v", composable.ErrWorkspaceBusy, err)
		}
		return composable.HALease{}, err
	}
	return composable.HALease{
		TenantID:    lease.TenantID,
		WorkspaceID: lease.WorkspaceID,
		OwnerToken:  lease.OwnerToken,
		Fence:       lease.Fence,
		LeaseUntil:  lease.LeaseUntil,
	}, nil
}

func (a *haCoordAdapter) ReleaseWorkspaceLease(ctx context.Context, lease composable.HALease) error {
	return a.s.ReleaseWorkspaceLease(ctx, WorkspaceLease{
		TenantID:    lease.TenantID,
		WorkspaceID: lease.WorkspaceID,
		OwnerToken:  lease.OwnerToken,
		Fence:       lease.Fence,
		LeaseUntil:  lease.LeaseUntil,
	})
}

func (a *haCoordAdapter) StartSingleFlightOp(ctx context.Context, op composable.HAOperation, ttl time.Duration) (composable.HAOperation, error) {
	started, err := a.s.StartSingleFlightOp(ctx, OperationRecord{
		OperationID:         op.OperationID,
		TenantID:            op.TenantID,
		WorkspaceID:         op.WorkspaceID,
		WorkspaceGeneration: op.WorkspaceGeneration,
		CapabilityID:        op.CapabilityID,
		IdempotencyKey:      op.IdempotencyKey,
		OwnerID:             op.OwnerID,
		Fence:               op.Fence,
	}, ttl)
	if err != nil {
		if errors.Is(err, ErrOperationInFlight) {
			return composable.HAOperation{}, fmt.Errorf("%w: %v", composable.ErrWorkspaceBusy, err)
		}
		return composable.HAOperation{}, err
	}
	return composable.HAOperation{
		OperationID:         started.OperationID,
		TenantID:            started.TenantID,
		WorkspaceID:         started.WorkspaceID,
		WorkspaceGeneration: started.WorkspaceGeneration,
		CapabilityID:        started.CapabilityID,
		IdempotencyKey:      started.IdempotencyKey,
		OwnerID:             started.OwnerID,
		Fence:               started.Fence,
	}, nil
}

func (a *haCoordAdapter) CompleteSingleFlightOp(ctx context.Context, op composable.HAOperation, finalStatus string) error {
	return a.s.CompleteSingleFlightOp(ctx, OperationRecord{
		OperationID: op.OperationID,
		OwnerID:     op.OwnerID,
		Fence:       op.Fence,
	}, finalStatus)
}

func (a *haCoordAdapter) RequestCancelWorkspaceOps(ctx context.Context, tenantID, workspaceID string, wsGen uint64) (int, error) {
	return a.s.RequestCancelWorkspaceOps(ctx, tenantID, workspaceID, wsGen)
}

func (a *haCoordAdapter) CountActiveWorkspaceOps(ctx context.Context, tenantID, workspaceID string, wsGen uint64) (int, error) {
	return a.s.CountActiveWorkspaceOps(ctx, tenantID, workspaceID, wsGen)
}

func (a *haCoordAdapter) AcquireSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string, ttl time.Duration) error {
	return a.s.AcquireSlotPin(ctx, slotID, slotGen, holderID, ttl)
}

func (a *haCoordAdapter) ReleaseSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string) error {
	return a.s.ReleaseSlotPin(ctx, slotID, slotGen, holderID)
}

func (a *haCoordAdapter) HasActiveSlotPins(ctx context.Context, slotID string, slotGen uint64) (bool, error) {
	return a.s.HasActiveSlotPins(ctx, slotID, slotGen)
}

func clonePersistedWorkspace(ws *composable.PersistedWorkspace) *composable.PersistedWorkspace {
	if ws == nil {
		return nil
	}
	raw, err := json.Marshal(ws)
	if err != nil {
		cp := *ws
		return &cp
	}
	var out composable.PersistedWorkspace
	if err := json.Unmarshal(raw, &out); err != nil {
		cp := *ws
		return &cp
	}
	if out.Slots == nil {
		out.Slots = make(map[string]*composable.PersistedSlot)
	}
	return &out
}

var (
	_ composable.StateStore            = (*Store)(nil)
	_ composable.ErrorAwareStateReader = (*Store)(nil)
	_ composable.HACoordinator         = (*haCoordAdapter)(nil)
)
