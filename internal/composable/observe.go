package composable

import (
	"context"
	"slices"
	"strings"
	"time"
)

// ObservedSlot is a strictly read-only operational snapshot of one capability
// slot without mutating activity timestamps or holding runtime locks.
type ObservedSlot struct {
	SlotID          string
	CapabilityID    string
	SlotGeneration  uint64
	AccessMode      AccessMode
	State           SlotLifecycleState
	WarmHit         bool
	MemoryBytes     int64
	EgressPolicyRef string
	LastErrorCode   string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	LastActivity    time.Time
	HasActivity     bool
	Pinned          bool
	ActiveStream    bool
}

// ObservedWorkspace is a strictly read-only operational snapshot of one
// workspace and its attached slots.
type ObservedWorkspace struct {
	ID               string
	TenantID         string
	WorkspaceKeyHash string
	Generation       uint64
	State            WorkspaceLifecycleState
	NetworkPolicyRef string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	Slots            []ObservedSlot
}

// InventorySnapshot captures a point-in-time read-only view of composable
// workspaces, quarantined records, optional sanitized quota/lifecycle
// watermarks, and store recovery health.
type InventorySnapshot struct {
	Workspaces    []ObservedWorkspace
	Quarantined   []QuarantinedSlotRecord
	Quota         *ObservedQuotaSummary
	Hibernation   *ObservedHibernationSummary
	Erasure       *ObservedErasureSummary
	NeedsRecovery bool
	ObservedAt    time.Time
}

// SetStateChangeObserver registers an optional, non-blocking callback invoked
// after committed store mutations. Passing nil removes any observer.
func (m *Manager) SetStateChangeObserver(fn func()) {
	if m == nil || m.store == nil {
		return
	}
	m.store.SetOnCommit(fn)
}

// ObserveInventory returns a strictly read-only snapshot using a background context.
func (m *Manager) ObserveInventory() InventorySnapshot {
	snap, _ := m.ObserveInventoryContext(context.Background())
	return snap
}

// ObserveInventoryContext returns a strictly read-only, single-RLock atomic
// snapshot of workspaces, quarantined records, and recovery health, honoring
// ctx cancellation between workspace and probe steps.
//
// Invariants:
//   - NEVER calls TouchSlotActivity or PinSlot.
//   - NEVER triggers ensure, attach, hydrate, or any runtime driver call.
//   - Releases m.mu BEFORE invoking m.slotActiveProbe to prevent lock inversion.
func (m *Manager) ObserveInventoryContext(ctx context.Context) (InventorySnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return InventorySnapshot{}, ctx.Err()
	}
	if m == nil || m.store == nil {
		return InventorySnapshot{NeedsRecovery: true, ObservedAt: time.Now().UTC()}, nil
	}
	now := m.clock().UTC()

	// Atomically read workspaces, quarantined records, and needsRecovery under
	// a single Store.RLock so recovery status and inventory cannot skew.
	persistedWS, quarantined, needsRecovery := m.store.ObserveAtomic()
	if ctx != nil && ctx.Err() != nil {
		return InventorySnapshot{}, ctx.Err()
	}

	// Snapshot in-memory activity, pins, and probe reference under a brief lock,
	// then release m.mu BEFORE invoking the external probe.
	m.mu.Lock()
	if !m.recovered {
		needsRecovery = true
	}
	activityCopy := make(map[string]time.Time, len(m.slotActivity))
	for k, v := range m.slotActivity {
		activityCopy[k] = v
	}
	pinsCopy := make(map[string]int, len(m.slotPins))
	for k, v := range m.slotPins {
		pinsCopy[k] = v
	}
	probe := m.slotActiveProbe
	lifeObs := m.lifecycleSummaryObserver
	m.mu.Unlock()

	outWS := make([]ObservedWorkspace, 0, len(persistedWS))
	for _, ws := range persistedWS {
		if ctx != nil && ctx.Err() != nil {
			return InventorySnapshot{}, ctx.Err()
		}
		if ws == nil {
			continue
		}
		slots := make([]ObservedSlot, 0, len(ws.Slots))
		for _, slot := range ws.Slots {
			if ctx != nil && ctx.Err() != nil {
				return InventorySnapshot{}, ctx.Err()
			}
			if slot == nil {
				continue
			}
			capID := Capability(slot.CapabilityID)
			lastAct, hasAct := activityCopy[slotActivityKey(ws.TenantID, ws.ID, capID)]
			if !hasAct || lastAct.Before(slot.CreatedAt) {
				lastAct = slot.CreatedAt
			}
			activeStream := false
			if probe != nil && slot.SlotID != "" {
				activeStream = probe(slot.SlotID, slot.SlotGeneration)
			}
			egressRef := ws.NetworkPolicyRef
			if slot.EgressGateway != nil && slot.EgressGateway.PolicyRef != "" {
				egressRef = slot.EgressGateway.PolicyRef
			}
			slots = append(slots, ObservedSlot{
				SlotID:          slot.SlotID,
				CapabilityID:    slot.CapabilityID,
				SlotGeneration:  slot.SlotGeneration,
				AccessMode:      slot.EffectiveAccessMode(),
				State:           slot.State,
				WarmHit:         slot.WarmHit,
				MemoryBytes:     slot.MemoryBytes,
				EgressPolicyRef: egressRef,
				LastErrorCode:   slot.LastErrorCode,
				CreatedAt:       slot.CreatedAt,
				UpdatedAt:       slot.UpdatedAt,
				LastActivity:    lastAct,
				HasActivity:     hasAct,
				Pinned:          pinsCopy[slot.SlotID] > 0,
				ActiveStream:    activeStream,
			})
		}
		slices.SortFunc(slots, func(a, b ObservedSlot) int {
			return strings.Compare(a.CapabilityID, b.CapabilityID)
		})
		outWS = append(outWS, ObservedWorkspace{
			ID:               ws.ID,
			TenantID:         ws.TenantID,
			WorkspaceKeyHash: workspaceKeyHash(ws.TenantID, ws.ID),
			Generation:       ws.Generation,
			State:            ws.State,
			NetworkPolicyRef: ws.NetworkPolicyRef,
			CreatedAt:        ws.CreatedAt,
			UpdatedAt:        ws.UpdatedAt,
			Slots:            slots,
		})
	}
	var quotaSnap *ObservedQuotaSummary
	if m.quotaCtrl != nil {
		qs := m.quotaCtrl.Snapshot()
		quotaSnap = &qs
	}
	var hibSnap *ObservedHibernationSummary
	var eraseSnap *ObservedErasureSummary
	if lifeObs != nil {
		hibSnap, eraseSnap = lifeObs.ObserveLifecycleSummaries(ctx)
	}
	return InventorySnapshot{
		Workspaces:    outWS,
		Quarantined:   quarantined,
		Quota:         quotaSnap,
		Hibernation:   hibSnap,
		Erasure:       eraseSnap,
		NeedsRecovery: needsRecovery,
		ObservedAt:    now,
	}, nil
}
