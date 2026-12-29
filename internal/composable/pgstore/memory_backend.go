package pgstore

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"
)

// MemoryBackend implements exact PostgreSQL transactional semantics (advisory
// serialization, unique running single-flight index, monotonic fencing leases,
// pin expiries, and FOR UPDATE SKIP LOCKED outbox) in memory so multi-replica
// HA chaos tests can run deterministically under -race without an external DB.
type MemoryBackend struct {
	mu           sync.Mutex
	snapshots    map[string]PersistedSnapshot
	revisions    map[string]int64
	leases       map[string]WorkspaceLease
	ops          map[string]OperationRecord
	pins         map[string]time.Time
	outbox       []*memoryOutboxRow
	outboxDedupe map[string]struct{}
	nextOutboxID int64
}

type memoryOutboxRow struct {
	item        OutboxItem
	completedAt *time.Time
}

// NewMemoryBackend creates a shared transactional Backend for multi-replica tests.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{
		snapshots:    make(map[string]PersistedSnapshot),
		revisions:    make(map[string]int64),
		leases:       make(map[string]WorkspaceLease),
		ops:          make(map[string]OperationRecord),
		pins:         make(map[string]time.Time),
		outboxDedupe: make(map[string]struct{}),
	}
}

func (m *MemoryBackend) EnsureSchema(context.Context) error { return nil }

func cloneSnapshot(src PersistedSnapshot) (PersistedSnapshot, error) {
	normalizeSnapshot(&src)
	raw, err := json.Marshal(src)
	if err != nil {
		return PersistedSnapshot{}, err
	}
	var dst PersistedSnapshot
	if err := json.Unmarshal(raw, &dst); err != nil {
		return PersistedSnapshot{}, err
	}
	normalizeSnapshot(&dst)
	return dst, nil
}

func (m *MemoryBackend) LoadSnapshot(ctx context.Context, storeKey string) (PersistedSnapshot, int64, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return PersistedSnapshot{}, 0, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	snap, err := cloneSnapshot(m.snapshots[storeKey])
	if err != nil {
		return PersistedSnapshot{}, 0, err
	}
	return snap, m.revisions[storeKey], nil
}

func (m *MemoryBackend) TransactSnapshot(ctx context.Context, storeKey string, fn func(snap *PersistedSnapshot) error) (PersistedSnapshot, int64, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return PersistedSnapshot{}, 0, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	working, err := cloneSnapshot(m.snapshots[storeKey])
	if err != nil {
		return PersistedSnapshot{}, 0, err
	}
	if err := fn(&working); err != nil {
		return PersistedSnapshot{}, 0, err
	}
	committed, err := cloneSnapshot(working)
	if err != nil {
		return PersistedSnapshot{}, 0, err
	}
	m.snapshots[storeKey] = committed
	m.revisions[storeKey]++
	return committed, m.revisions[storeKey], nil
}

func (m *MemoryBackend) AcquireWorkspaceLease(_ context.Context, tenantID, wsID, ownerToken string, ttl time.Duration, now time.Time) (WorkspaceLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantID + "\x00" + wsID
	if cur, ok := m.leases[k]; ok {
		if cur.LeaseUntil.After(now) {
			return WorkspaceLease{}, ErrLeaseConflict
		}
		next := WorkspaceLease{
			TenantID:    tenantID,
			WorkspaceID: wsID,
			OwnerToken:  ownerToken,
			Fence:       cur.Fence + 1,
			LeaseUntil:  now.Add(ttl),
		}
		m.leases[k] = next
		return next, nil
	}
	lease := WorkspaceLease{
		TenantID:    tenantID,
		WorkspaceID: wsID,
		OwnerToken:  ownerToken,
		Fence:       1,
		LeaseUntil:  now.Add(ttl),
	}
	m.leases[k] = lease
	return lease, nil
}

func (m *MemoryBackend) RenewWorkspaceLease(_ context.Context, lease WorkspaceLease, ttl time.Duration, now time.Time) (WorkspaceLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := lease.TenantID + "\x00" + lease.WorkspaceID
	cur, ok := m.leases[k]
	if !ok || cur.OwnerToken != lease.OwnerToken || cur.Fence != lease.Fence || !cur.LeaseUntil.After(now) {
		return WorkspaceLease{}, ErrStaleFence
	}
	cur.LeaseUntil = now.Add(ttl)
	m.leases[k] = cur
	return cur, nil
}

func (m *MemoryBackend) ReleaseWorkspaceLease(_ context.Context, lease WorkspaceLease) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := lease.TenantID + "\x00" + lease.WorkspaceID
	if cur, ok := m.leases[k]; ok && cur.OwnerToken == lease.OwnerToken && cur.Fence == lease.Fence {
		// Preserve row & Fence so subsequent acquisitions strictly advance Fence (C-6).
		cur.LeaseUntil = time.Time{}
		m.leases[k] = cur
	}
	return nil
}

func (m *MemoryBackend) StartOperation(_ context.Context, op OperationRecord, ttl time.Duration, now time.Time) (OperationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, cur := range m.ops {
		if cur.Status == "running" && !cur.LeaseUntil.After(now) {
			cur.Status = "aborted"
			m.ops[id] = cur
		}
	}
	for _, cur := range m.ops {
		if cur.Status == "running" &&
			cur.TenantID == op.TenantID &&
			cur.WorkspaceID == op.WorkspaceID &&
			cur.WorkspaceGeneration == op.WorkspaceGeneration &&
			cur.CapabilityID == op.CapabilityID {
			return OperationRecord{}, ErrOperationInFlight
		}
	}
	if _, dup := m.ops[op.OperationID]; dup {
		return OperationRecord{}, fmt.Errorf("%w: %s", ErrDuplicateOperationID, op.OperationID)
	}
	if op.Fence <= 0 {
		op.Fence = 1
	}
	op.Status = "running"
	op.CancelRequested = false
	op.LeaseUntil = now.Add(ttl)
	m.ops[op.OperationID] = op
	return op, nil
}

func (m *MemoryBackend) CompleteOperation(_ context.Context, operationID, ownerID string, fence int64, finalStatus string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.ops[operationID]
	if !ok || cur.OwnerID != ownerID || cur.Fence != fence || cur.Status != "running" || !cur.LeaseUntil.After(now) {
		return ErrStaleFence
	}
	if finalStatus != "completed" && finalStatus != "aborted" {
		finalStatus = "completed"
	}
	cur.Status = finalStatus
	m.ops[operationID] = cur
	return nil
}

func (m *MemoryBackend) RequestCancelWorkspaceOps(_ context.Context, tenantID, wsID string, wsGen uint64, _ time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, cur := range m.ops {
		if cur.TenantID == tenantID && cur.WorkspaceID == wsID &&
			(wsGen == 0 || cur.WorkspaceGeneration == wsGen) &&
			cur.Status == "running" {
			cur.CancelRequested = true
			m.ops[id] = cur
			n++
		}
	}
	return n, nil
}

func (m *MemoryBackend) CountActiveWorkspaceOps(_ context.Context, tenantID, wsID string, wsGen uint64, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, cur := range m.ops {
		if cur.TenantID == tenantID && cur.WorkspaceID == wsID &&
			(wsGen == 0 || cur.WorkspaceGeneration == wsGen) &&
			cur.Status == "running" && cur.LeaseUntil.After(now) {
			n++
		}
	}
	return n, nil
}

func (m *MemoryBackend) IsOperationCancelRequested(_ context.Context, operationID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ops[operationID].CancelRequested, nil
}

func pinKey(slotID string, slotGen uint64, holderID string) string {
	return fmt.Sprintf("%s\x00%d\x00%s", slotID, slotGen, holderID)
}

func (m *MemoryBackend) AcquireSlotPin(_ context.Context, slotID string, slotGen uint64, holderID string, ttl time.Duration, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pins[pinKey(slotID, slotGen, holderID)] = now.Add(ttl)
	return nil
}

func (m *MemoryBackend) ReleaseSlotPin(_ context.Context, slotID string, slotGen uint64, holderID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pins, pinKey(slotID, slotGen, holderID))
	return nil
}

func (m *MemoryBackend) HasActiveSlotPins(_ context.Context, slotID string, slotGen uint64, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := fmt.Sprintf("%s\x00%d\x00", slotID, slotGen)
	for k, until := range m.pins {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix && until.After(now) {
			return true, nil
		}
	}
	return false, nil
}

func (m *MemoryBackend) EnqueueOutbox(_ context.Context, kind, dedupeKey string, payload json.RawMessage, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.outboxDedupe[dedupeKey]; dup {
		return nil
	}
	m.outboxDedupe[dedupeKey] = struct{}{}
	m.nextOutboxID++
	m.outbox = append(m.outbox, &memoryOutboxRow{
		item: OutboxItem{
			ID:          m.nextOutboxID,
			Kind:        kind,
			DedupeKey:   dedupeKey,
			Payload:     append(json.RawMessage(nil), payload...),
			AvailableAt: now,
		},
	})
	return nil
}

func (m *MemoryBackend) ClaimOutboxBatch(_ context.Context, limit int, lease time.Duration, now time.Time) ([]OutboxItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var eligible []*memoryOutboxRow
	for _, row := range m.outbox {
		if row.completedAt != nil || row.item.AvailableAt.After(now) {
			continue
		}
		eligible = append(eligible, row)
	}
	slices.SortFunc(eligible, func(a, b *memoryOutboxRow) int {
		if c := a.item.AvailableAt.Compare(b.item.AvailableAt); c != 0 {
			return c
		}
		if a.item.ID < b.item.ID {
			return -1
		}
		if a.item.ID > b.item.ID {
			return 1
		}
		return 0
	})
	var claimed []OutboxItem
	for _, row := range eligible {
		if len(claimed) >= limit {
			break
		}
		row.item.Attempts++
		row.item.AvailableAt = now.Add(lease)
		cp := row.item
		cp.Payload = append(json.RawMessage(nil), row.item.Payload...)
		claimed = append(claimed, cp)
	}
	return claimed, nil
}

func (m *MemoryBackend) CompleteOutboxItem(_ context.Context, id int64, claimAttempts int, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, row := range m.outbox {
		if row.item.ID == id {
			if row.completedAt != nil || row.item.Attempts != claimAttempts || !row.item.AvailableAt.After(now) {
				return ErrStaleFence
			}
			t := now
			row.completedAt = &t
			return nil
		}
	}
	return ErrStaleFence
}

func (m *MemoryBackend) Close() error { return nil }

var _ Backend = (*MemoryBackend)(nil)
