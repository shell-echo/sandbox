package composable

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/composable/lifecycle"
)

const (
	storeFormatVersion = 1
	maxStoreFileBytes  = 16 << 20

	ResourceKindComposableSlot = "composable-slot"
	ResourceKindWarmIdle       = "warm-idle"
)

// WorkspaceLifecycleState tracks the durable lifecycle of a Composable Workspace.
type WorkspaceLifecycleState string

const (
	WorkspaceCreating       WorkspaceLifecycleState = "creating"
	WorkspaceReady          WorkspaceLifecycleState = "ready"
	WorkspaceRestoring      WorkspaceLifecycleState = "restoring"
	WorkspaceRestoreFailed  WorkspaceLifecycleState = "restore_failed"
	WorkspaceDestroying     WorkspaceLifecycleState = "destroying"
	WorkspaceDestroyed      WorkspaceLifecycleState = "destroyed"
	WorkspaceFailed         WorkspaceLifecycleState = "failed"
	WorkspaceOutcomeUnknown WorkspaceLifecycleState = "outcome_unknown"
)

func isValidWorkspaceState(s WorkspaceLifecycleState) bool {
	switch s {
	case WorkspaceCreating, WorkspaceReady, WorkspaceRestoring, WorkspaceRestoreFailed, WorkspaceDestroying, WorkspaceDestroyed, WorkspaceFailed, WorkspaceOutcomeUnknown:
		return true
	default:
		return false
	}
}

// SlotLifecycleState tracks the durable lifecycle of a single capability Slot.
type SlotLifecycleState string

const (
	SlotPending        SlotLifecycleState = "pending"
	SlotCreating       SlotLifecycleState = "creating"
	SlotPrepared       SlotLifecycleState = "prepared"
	SlotReady          SlotLifecycleState = "ready"
	SlotDraining       SlotLifecycleState = "draining"
	SlotRemoving       SlotLifecycleState = "removing"
	SlotRemoved        SlotLifecycleState = "removed"
	SlotFailed         SlotLifecycleState = "failed"
	SlotOutcomeUnknown SlotLifecycleState = "outcome_unknown"
)

func isValidSlotState(s SlotLifecycleState) bool {
	switch s {
	case SlotPending, SlotCreating, SlotPrepared, SlotReady, SlotDraining, SlotRemoving, SlotRemoved, SlotFailed, SlotOutcomeUnknown:
		return true
	default:
		return false
	}
}

// SlotGatewayAttachment durably records a slot's per-slot transparent
// restricted-egress gateway container and internal=true network binding (ADR 0056).
type SlotGatewayAttachment struct {
	NetworkName      string `json:"network_name"`
	GatewayContainer string `json:"gateway_container"`
	GatewayAddress   string `json:"gateway_address"`
	WorkloadAddress  string `json:"workload_address"`
	Subnet           string `json:"subnet"`
	LeaseID          string `json:"lease_id"`
	PolicyRef        string `json:"policy_ref"`
	PolicyDigest     string `json:"policy_digest"`
}

// PersistedSlot records durable state for one slot attached to a Workspace.
type PersistedSlot struct {
	SlotID              string                 `json:"slot_id"`
	ResourceKind        string                 `json:"resource_kind,omitempty"`
	CapabilityID        string                 `json:"capability_id"`
	WorkspaceID         string                 `json:"workspace_id"`
	WorkspaceGeneration uint64                 `json:"workspace_generation"`
	SlotGeneration      uint64                 `json:"slot_generation"`
	SessionID           string                 `json:"session_id,omitempty"`
	SpecDigest          string                 `json:"spec_digest"`
	AccessMode          AccessMode             `json:"access_mode,omitempty"`
	State               SlotLifecycleState     `json:"state"`
	WarmHit             bool                   `json:"warm_hit"`
	NanoCPUs            int64                  `json:"nano_cpus,omitempty"`
	MemoryBytes         int64                  `json:"memory_bytes"`
	SocketRelDir        string                 `json:"socket_rel_dir,omitempty"`
	EgressSocketRelDir  string                 `json:"egress_socket_rel_dir,omitempty"`
	EgressGateway       *SlotGatewayAttachment `json:"egress_gateway,omitempty"`
	RuntimeRef          *RuntimeRef            `json:"runtime_ref,omitempty"`
	QuotaReservationID  string                 `json:"quota_reservation_id,omitempty"`
	CreatedAt           time.Time              `json:"created_at"`
	ReadyAt             time.Time              `json:"ready_at,omitempty"`
	TeardownStartedAt   time.Time              `json:"teardown_started_at,omitempty"`
	UpdatedAt           time.Time              `json:"updated_at"`
	LastErrorCode       string                 `json:"last_error_code,omitempty"`
}

// EffectiveTeardownAt returns the immutable teardown timestamp recorded when
// slot removal began, falling back safely for legacy non-ready records without it.
// For SlotReady records lacking TeardownStartedAt, it never reads mutable UpdatedAt.
func (s PersistedSlot) EffectiveTeardownAt(fallback time.Time) time.Time {
	if !s.TeardownStartedAt.IsZero() {
		return s.TeardownStartedAt.UTC()
	}
	if s.State != SlotReady && !s.UpdatedAt.IsZero() && (s.ReadyAt.IsZero() || !s.UpdatedAt.Before(s.ReadyAt)) {
		return s.UpdatedAt.UTC()
	}
	if !fallback.IsZero() {
		return fallback.UTC()
	}
	return time.Time{}
}

// EffectiveAccessMode returns the slot's access mode, defaulting to
// AccessModeControl for pre-existing persisted records.
func (s PersistedSlot) EffectiveAccessMode() AccessMode {
	if s.AccessMode.IsValid() {
		return s.AccessMode
	}
	return AccessModeControl
}

// EffectiveResourceKind returns the container resource-kind owning this slot.
func (s PersistedSlot) EffectiveResourceKind() string {
	if s.ResourceKind != "" {
		return s.ResourceKind
	}
	if strings.HasPrefix(s.SlotID, "warm-") {
		return ResourceKindWarmIdle
	}
	return ResourceKindComposableSlot
}

// PersistedWorkspace records durable state for one Composable Workspace.
type PersistedWorkspace struct {
	ID                 string                    `json:"id"`
	OwnerSubject       string                    `json:"owner_subject,omitempty"`
	TenantID           string                    `json:"tenant_id"`
	Generation         uint64                    `json:"generation"`
	SessionID          string                    `json:"session_id,omitempty"`
	SharedVolume       string                    `json:"shared_volume,omitempty"`
	NetworkID          string                    `json:"network_id,omitempty"`
	NetworkPolicyRef   string                    `json:"network_policy_ref,omitempty"`
	QuotaReservationID string                    `json:"quota_reservation_id,omitempty"`
	State              WorkspaceLifecycleState   `json:"state"`
	NextSlotGen        uint64                    `json:"next_slot_gen"`
	Slots              map[string]*PersistedSlot `json:"slots"`
	CreatedAt          time.Time                 `json:"created_at"`
	UpdatedAt          time.Time                 `json:"updated_at"`
}

// QuarantinedSlotRecord durably records untracked live runtime containers
// discovered during recovery so they remain auditable and count against
// controller capacity until explicitly disposed by an operator (P1-15).
type QuarantinedSlotRecord struct {
	SlotID           string    `json:"slot_id"`
	ResourceKind     string    `json:"resource_kind,omitempty"`
	Running          bool      `json:"running"`
	WorkspaceKeyHash string    `json:"workspace_key_hash,omitempty"`
	SessionID        string    `json:"session_id,omitempty"`
	SlotGeneration   uint64    `json:"slot_generation,omitempty"`
	CapabilityID     string    `json:"capability_id,omitempty"`
	SpecDigest       string    `json:"spec_digest,omitempty"`
	ObservedAt       time.Time `json:"observed_at"`
}

type storeSnapshot struct {
	Version        int                     `json:"version"`
	NextGeneration map[string]uint64       `json:"next_generation,omitempty"`
	Workspaces     []*PersistedWorkspace   `json:"workspaces"`
	Quarantined    []QuarantinedSlotRecord `json:"quarantined,omitempty"`
}

// Store persists Composable workspaces, slots, quarantined orphan evidence, and
// monotonic generation counters atomically with exclusive file locking.
type Store struct {
	mu             sync.RWMutex
	path           string
	lockFile       *os.File
	needsRecovery  bool
	syncDirFn      func(string) error // optional test hook for post-commit dir-fsync fault injection
	onCommit       func()             // optional non-blocking post-commit observer (nil when unused)
	nextGeneration map[string]uint64
	workspaces     map[string]*PersistedWorkspace
	quarantined    map[string]QuarantinedSlotRecord
}

// NeedsRecovery reports whether a post-commit durability error occurred and
// requires startup/runtime recovery before serving new operations (P1-03).
func (s *Store) NeedsRecovery() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.needsRecovery
}

// ClearNeedsRecovery clears the post-commit recovery flag after Recover succeeds.
func (s *Store) ClearNeedsRecovery() {
	s.mu.Lock()
	s.needsRecovery = false
	s.mu.Unlock()
}

// SetOnCommit registers an optional callback invoked after a committed
// transaction releases the store lock. Passing nil clears the callback.
func (s *Store) SetOnCommit(fn func()) {
	s.mu.Lock()
	s.onCommit = fn
	s.mu.Unlock()
}

// OpenStore opens or initializes a file-backed Store (or in-memory when path == "").
func OpenStore(path string) (*Store, error) {
	s := &Store{
		nextGeneration: make(map[string]uint64),
		workspaces:     make(map[string]*PersistedWorkspace),
		quarantined:    make(map[string]QuarantinedSlotRecord),
	}
	if strings.TrimSpace(path) == "" {
		return s, nil
	}
	cleanPath := filepath.Clean(path)
	lockFile, err := acquireStoreLock(cleanPath + ".lock")
	if err != nil {
		return nil, err
	}
	s.path = cleanPath
	s.lockFile = lockFile
	if err := s.load(); err != nil {
		_ = releaseStoreLock(lockFile)
		return nil, err
	}
	return s, nil
}

// Close releases the exclusive file lock if file-backed.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockFile == nil {
		return nil
	}
	err := releaseStoreLock(s.lockFile)
	s.lockFile = nil
	return err
}

// WorkspaceStoreKey returns the collision-free tenant-scoped composite key
// for a workspace record and its monotonic generation counter.
func WorkspaceStoreKey(tenantID, workspaceID string) string {
	return fmt.Sprintf("%d:%s:%s", len(tenantID), tenantID, workspaceID)
}

func (s *Store) findWorkspaceLocked(tenantID, id string) (*PersistedWorkspace, bool) {
	if tenantID != "" {
		ws, ok := s.workspaces[WorkspaceStoreKey(tenantID, id)]
		return ws, ok
	}
	var match *PersistedWorkspace
	for _, ws := range s.workspaces {
		if ws.ID == id {
			if match != nil {
				return nil, false
			}
			match = ws
		}
	}
	return match, match != nil
}

// GetWorkspace returns a deep defensive copy of the workspace record if
// uniquely identified by id. Prefer GetWorkspaceForTenant in multi-tenant paths.
func (s *Store) GetWorkspace(id string) (*PersistedWorkspace, bool) {
	return s.GetWorkspaceForTenant("", id)
}

// GetWorkspaceForTenant returns a deep defensive copy of the tenant-scoped
// workspace record if present.
func (s *Store) GetWorkspaceForTenant(tenantID, id string) (*PersistedWorkspace, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ws, ok := s.findWorkspaceLocked(tenantID, id)
	if !ok {
		return nil, false
	}
	return cloneWorkspace(ws), true
}

// GetWorkspaceExact returns a deep defensive copy ONLY for the exact
// (tenantID, id) store key without wildcard empty-tenant fallback.
func (s *Store) GetWorkspaceExact(tenantID, id string) (*PersistedWorkspace, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ws, ok := s.workspaces[WorkspaceStoreKey(tenantID, id)]
	if !ok {
		return nil, false
	}
	return cloneWorkspace(ws), true
}

// GetWorkspaceIfHealthy atomically verifies !needsRecovery and returns a deep
// defensive copy of the workspace record under a single RLock (P1-03).
func (s *Store) GetWorkspaceIfHealthy(id string) (*PersistedWorkspace, bool, error) {
	return s.GetWorkspaceForTenantIfHealthy("", id)
}

// GetWorkspaceForTenantIfHealthy atomically verifies !needsRecovery and returns
// a deep defensive copy of the tenant-scoped workspace record under one RLock.
func (s *Store) GetWorkspaceForTenantIfHealthy(tenantID, id string) (*PersistedWorkspace, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.needsRecovery {
		return nil, false, ErrNotRecovered
	}
	ws, ok := s.findWorkspaceLocked(tenantID, id)
	if !ok {
		return nil, false, nil
	}
	return cloneWorkspace(ws), true, nil
}

// GetWorkspaceExactIfHealthy atomically verifies !needsRecovery and returns a
// deep defensive copy ONLY for the exact (tenantID, id) store key without
// wildcard empty-tenant fallback.
func (s *Store) GetWorkspaceExactIfHealthy(tenantID, id string) (*PersistedWorkspace, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.needsRecovery {
		return nil, false, ErrNotRecovered
	}
	ws, ok := s.workspaces[WorkspaceStoreKey(tenantID, id)]
	if !ok {
		return nil, false, nil
	}
	return cloneWorkspace(ws), true, nil
}

// ListWorkspaces returns sorted defensive copies of all persisted workspaces.
func (s *Store) ListWorkspaces() []*PersistedWorkspace {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*PersistedWorkspace, 0, len(s.workspaces))
	for _, ws := range s.workspaces {
		out = append(out, cloneWorkspace(ws))
	}
	slices.SortFunc(out, comparePersistedWorkspace)
	return out
}

// ListWorkspacesIfHealthy atomically verifies !needsRecovery and returns sorted
// defensive copies of all persisted workspaces under a single RLock (P1-03).
func (s *Store) ListWorkspacesIfHealthy() ([]*PersistedWorkspace, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.needsRecovery {
		return nil, ErrNotRecovered
	}
	out := make([]*PersistedWorkspace, 0, len(s.workspaces))
	for _, ws := range s.workspaces {
		out = append(out, cloneWorkspace(ws))
	}
	slices.SortFunc(out, comparePersistedWorkspace)
	return out, nil
}

func comparePersistedWorkspace(a, b *PersistedWorkspace) int {
	if c := strings.Compare(a.TenantID, b.TenantID); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

// ListQuarantined returns sorted copies of persisted quarantined slot records.
func (s *Store) ListQuarantined() []QuarantinedSlotRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]QuarantinedSlotRecord, 0, len(s.quarantined))
	for _, q := range s.quarantined {
		out = append(out, q)
	}
	slices.SortFunc(out, func(a, b QuarantinedSlotRecord) int { return strings.Compare(a.SlotID, b.SlotID) })
	return out
}

// ObserveAtomic copies workspaces, quarantined records, and the needsRecovery
// flag under a single Store.RLock so callers never observe a mixed-transaction
// snapshot, then sorts outside the lock.
func (s *Store) ObserveAtomic() (workspaces []*PersistedWorkspace, quarantined []QuarantinedSlotRecord, needsRecovery bool) {
	s.mu.RLock()
	needsRecovery = s.needsRecovery
	workspaces = make([]*PersistedWorkspace, 0, len(s.workspaces))
	for _, ws := range s.workspaces {
		workspaces = append(workspaces, cloneWorkspace(ws))
	}
	quarantined = make([]QuarantinedSlotRecord, 0, len(s.quarantined))
	for _, q := range s.quarantined {
		quarantined = append(quarantined, q)
	}
	s.mu.RUnlock()

	slices.SortFunc(workspaces, comparePersistedWorkspace)
	slices.SortFunc(quarantined, func(a, b QuarantinedSlotRecord) int { return strings.Compare(a.SlotID, b.SlotID) })
	return workspaces, quarantined, needsRecovery
}

// SetQuarantined atomically replaces the persisted quarantined orphan records.
func (s *Store) SetQuarantined(ctx context.Context, records []QuarantinedSlotRecord) error {
	return s.TransactFull(ctx, func(_ map[string]*PersistedWorkspace, _ map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error {
		for k := range quarantined {
			delete(quarantined, k)
		}
		for _, rec := range records {
			if rec.SlotID != "" {
				quarantined[rec.SlotID] = rec
			}
		}
		return nil
	})
}

// Transact executes fn under exclusive lock and atomically persists changes
// (for internal recovery and compensation paths).
func (s *Store) Transact(ctx context.Context, fn func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64) error) error {
	return s.transactInternal(ctx, false, func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64, _ map[string]QuarantinedSlotRecord) error {
		return fn(workspaces, nextGen)
	})
}

// TransactIfHealthy executes fn under exclusive lock ONLY if !needsRecovery
// (checked atomically inside the same write lock, P1-03).
func (s *Store) TransactIfHealthy(ctx context.Context, fn func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64) error) error {
	return s.transactInternal(ctx, true, func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64, _ map[string]QuarantinedSlotRecord) error {
		return fn(workspaces, nextGen)
	})
}

// TransactFull executes fn with access to workspaces, generation counters, and
// quarantined orphan records (for internal recovery/compensation paths).
func (s *Store) TransactFull(ctx context.Context, fn func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error) error {
	return s.transactInternal(ctx, false, fn)
}

// TransactFullIfHealthy executes fn under exclusive lock ONLY if !needsRecovery
// (checked atomically inside the same write lock, P1-03).
func (s *Store) TransactFullIfHealthy(ctx context.Context, fn func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error) error {
	return s.transactInternal(ctx, true, fn)
}

// MarkSlotStateFenced atomically updates a slot's state (and optional runtime
// identity fields) only when the exact 5-tuple generation fence matches.
func (s *Store) MarkSlotStateFenced(ctx context.Context, fence lifecycle.SlotFence, update SlotStateUpdate) error {
	return s.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, fence.TenantID, fence.WorkspaceID)
		if !ok || ws.Generation != fence.WorkspaceGeneration {
			return nil
		}
		cur, exists := ws.Slots[fence.CapabilityID]
		if !exists || !fence.Matches(ws.TenantID, ws.ID, ws.Generation, cur.CapabilityID, cur.SlotID, cur.SlotGeneration) {
			return nil
		}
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
			cur.EgressGateway = cloneSlotGateway(update.ActualGateway)
		}
		if update.ActualRuntimeRef != nil {
			cur.RuntimeRef = update.ActualRuntimeRef.Clone()
		}
		cur.State = update.State
		cur.LastErrorCode = update.LastErrorCode
		cur.UpdatedAt = update.Now
		ws.UpdatedAt = update.Now
		return nil
	})
}

// DeleteSlotFenced removes the exact 5-tuple-fenced slot record and reports
// whether a matching slot was actually deleted (L3).
func (s *Store) DeleteSlotFenced(ctx context.Context, fence lifecycle.SlotFence, now time.Time) (bool, error) {
	deleted := false
	err := s.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, fence.TenantID, fence.WorkspaceID)
		if !ok || ws.Generation != fence.WorkspaceGeneration {
			return nil
		}
		cur, exists := ws.Slots[fence.CapabilityID]
		if !exists || !fence.Matches(ws.TenantID, ws.ID, ws.Generation, cur.CapabilityID, cur.SlotID, cur.SlotGeneration) {
			return nil
		}
		delete(ws.Slots, fence.CapabilityID)
		ws.UpdatedAt = now
		deleted = true
		return nil
	})
	return deleted, err
}

func (s *Store) transactInternal(ctx context.Context, requireHealthy bool, fn func(workspaces map[string]*PersistedWorkspace, nextGen map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var onCommit func()
	var txErr error
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if requireHealthy && s.needsRecovery {
			txErr = ErrNotRecovered
			return
		}

		prevWS := cloneWorkspacesMap(s.workspaces)
		prevGen := cloneUintMap(s.nextGeneration)
		prevQ := cloneQuarantinedMap(s.quarantined)

		if err := fn(s.workspaces, s.nextGeneration, s.quarantined); err != nil {
			s.workspaces = prevWS
			s.nextGeneration = prevGen
			s.quarantined = prevQ
			txErr = err
			return
		}
		if err := validateStoreState(s.workspaces); err != nil {
			s.workspaces = prevWS
			s.nextGeneration = prevGen
			s.quarantined = prevQ
			txErr = fmt.Errorf("composable store invariant violation: %w", err)
			return
		}
		if s.path == "" {
			onCommit = s.onCommit
			return
		}
		committed, err := s.persist(ctx)
		if err != nil {
			if !committed {
				s.workspaces = prevWS
				s.nextGeneration = prevGen
				s.quarantined = prevQ
			} else {
				// P1-03: Rename succeeded on disk, then post-commit directory fsync failed.
				// Mark needsRecovery BEFORE unlocking so no concurrent operation can observe
				// or reuse a transient SlotReady while compensation is running.
				s.needsRecovery = true
				onCommit = s.onCommit
			}
			txErr = err
			return
		}
		onCommit = s.onCommit
	}()
	if onCommit != nil {
		onCommit()
	}
	if txErr != nil {
		return txErr
	}
	return nil
}

// ValidatePersistedWorkspaces verifies store-wide structural and identity
// invariants on a workspace map (used by both Solo *Store and HA pgstore).
func ValidatePersistedWorkspaces(workspaces map[string]*PersistedWorkspace) error {
	return validateStoreState(workspaces)
}

func validateStoreState(workspaces map[string]*PersistedWorkspace) error {
	seenSlotIDs := make(map[string]string)
	for wsKey, ws := range workspaces {
		if ws == nil || ws.ID == "" || ws.TenantID == "" || wsKey != WorkspaceStoreKey(ws.TenantID, ws.ID) || ws.Generation == 0 || !isValidWorkspaceState(ws.State) {
			return fmt.Errorf("invalid persisted workspace record %q", wsKey)
		}
		for capKey, slot := range ws.Slots {
			if slot == nil || slot.SlotID == "" || slot.CapabilityID == "" || slot.CapabilityID != capKey {
				return fmt.Errorf("workspace %q has malformed slot %q", ws.ID, capKey)
			}
			if slot.WorkspaceID != ws.ID || slot.WorkspaceGeneration != ws.Generation || slot.SlotGeneration == 0 {
				return fmt.Errorf("workspace %q slot %q parent generation mismatch", ws.ID, capKey)
			}
			if !isValidSlotState(slot.State) {
				return fmt.Errorf("workspace %q slot %q has invalid state %q", ws.ID, capKey, slot.State)
			}
			if slot.AccessMode != "" && !slot.AccessMode.IsValid() {
				return fmt.Errorf("workspace %q slot %q has invalid access_mode %q", ws.ID, capKey, slot.AccessMode)
			}
			if prevWS, dup := seenSlotIDs[slot.SlotID]; dup {
				return fmt.Errorf("duplicate slot_id %q across workspaces %q and %q", slot.SlotID, prevWS, ws.ID)
			}
			seenSlotIDs[slot.SlotID] = ws.ID
		}
	}
	return nil
}

func (s *Store) load() error {
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open composable store: %w", err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat composable store: %w", err)
	}
	if info.Size() > maxStoreFileBytes {
		return fmt.Errorf("composable store exceeds %d bytes", maxStoreFileBytes)
	}
	dec := json.NewDecoder(io.LimitReader(file, maxStoreFileBytes+1))
	dec.DisallowUnknownFields()
	var snap storeSnapshot
	if err := dec.Decode(&snap); err != nil {
		return fmt.Errorf("decode composable store: %w", err)
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return errors.New("composable store contains trailing JSON data")
	}
	if snap.Version != storeFormatVersion {
		return fmt.Errorf("unsupported composable store version %d", snap.Version)
	}

	nextGen := make(map[string]uint64, len(snap.NextGeneration))
	for k, v := range snap.NextGeneration {
		nextGen[k] = v
	}
	loaded := make(map[string]*PersistedWorkspace, len(snap.Workspaces))
	for _, ws := range snap.Workspaces {
		if ws == nil || ws.ID == "" || ws.TenantID == "" || ws.Generation == 0 {
			return errors.New("invalid persisted composable workspace record")
		}
		key := WorkspaceStoreKey(ws.TenantID, ws.ID)
		if _, dup := loaded[key]; dup {
			return fmt.Errorf("duplicate persisted composable workspace %q for tenant %q", ws.ID, ws.TenantID)
		}
		cp := cloneWorkspace(ws)
		if cp.Slots == nil {
			cp.Slots = make(map[string]*PersistedSlot)
		}
		if legacyGen, ok := snap.NextGeneration[cp.ID]; ok && nextGen[key] < legacyGen {
			nextGen[key] = legacyGen
		}
		if nextGen[key] < cp.Generation {
			nextGen[key] = cp.Generation
		}
		loaded[key] = cp
	}
	if err := validateStoreState(loaded); err != nil {
		return err
	}
	loadedQ := make(map[string]QuarantinedSlotRecord, len(snap.Quarantined))
	for _, q := range snap.Quarantined {
		if q.SlotID == "" {
			return errors.New("invalid quarantined slot record")
		}
		loadedQ[q.SlotID] = q
	}
	s.nextGeneration = nextGen
	s.workspaces = loaded
	s.quarantined = loadedQ
	return nil
}

func (s *Store) persist(ctx context.Context) (committed bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, fmt.Errorf("create composable store directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".composable-state-*.tmp")
	if err != nil {
		return false, fmt.Errorf("create composable store temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("chmod composable store temp file: %w", err)
	}

	list := make([]*PersistedWorkspace, 0, len(s.workspaces))
	for _, ws := range s.workspaces {
		list = append(list, cloneWorkspace(ws))
	}
	slices.SortFunc(list, comparePersistedWorkspace)

	qList := make([]QuarantinedSlotRecord, 0, len(s.quarantined))
	for _, q := range s.quarantined {
		qList = append(qList, q)
	}
	slices.SortFunc(qList, func(a, b QuarantinedSlotRecord) int { return strings.Compare(a.SlotID, b.SlotID) })

	if err := json.NewEncoder(tmp).Encode(storeSnapshot{
		Version:        storeFormatVersion,
		NextGeneration: cloneUintMap(s.nextGeneration),
		Workspaces:     list,
		Quarantined:    qList,
	}); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("encode composable store: %w", err)
	}
	info, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("stat composable store temp file: %w", err)
	}
	if info.Size() > maxStoreFileBytes {
		_ = tmp.Close()
		return false, fmt.Errorf("composable store exceeds %d bytes", maxStoreFileBytes)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("sync composable store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close composable store: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return false, fmt.Errorf("replace composable store: %w", err)
	}
	committed = true

	if s.syncDirFn != nil {
		if err := s.syncDirFn(dir); err != nil {
			return true, fmt.Errorf("sync composable store directory: %w", err)
		}
		return true, nil
	}
	dirFile, err := os.Open(dir)
	if err != nil {
		return true, fmt.Errorf("open composable store directory: %w", err)
	}
	syncErr := dirFile.Sync()
	closeErr := dirFile.Close()
	if syncErr != nil || closeErr != nil {
		return true, fmt.Errorf("sync composable store directory: %w", errors.Join(syncErr, closeErr))
	}
	return true, nil
}

func cloneSlotGateway(in *SlotGatewayAttachment) *SlotGatewayAttachment {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneSlot(in *PersistedSlot) *PersistedSlot {
	if in == nil {
		return nil
	}
	cp := *in
	cp.EgressGateway = cloneSlotGateway(in.EgressGateway)
	cp.RuntimeRef = in.RuntimeRef.Clone()
	return &cp
}

func cloneWorkspace(in *PersistedWorkspace) *PersistedWorkspace {
	if in == nil {
		return nil
	}
	cp := *in
	cp.Slots = make(map[string]*PersistedSlot, len(in.Slots))
	for k, v := range in.Slots {
		cp.Slots[k] = cloneSlot(v)
	}
	return &cp
}

func cloneWorkspacesMap(in map[string]*PersistedWorkspace) map[string]*PersistedWorkspace {
	out := make(map[string]*PersistedWorkspace, len(in))
	for k, v := range in {
		out[k] = cloneWorkspace(v)
	}
	return out
}

func cloneUintMap(in map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneQuarantinedMap(in map[string]QuarantinedSlotRecord) map[string]QuarantinedSlotRecord {
	out := make(map[string]QuarantinedSlotRecord, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
