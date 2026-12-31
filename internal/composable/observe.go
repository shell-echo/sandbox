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
	SlotID              string
	CapabilityID        string
	CapabilitySource    string
	CapabilityVersion   string
	CapabilityCategory  string
	AdapterKind         string
	WorkspaceMountMode  string
	SpecDigestShort     string
	SlotGeneration      uint64
	AccessMode          AccessMode
	State               SlotLifecycleState
	WarmHit             bool
	MemoryBytes         int64
	NanoCPUs            int64
	PidsLimit           int64
	IdleDetachTTL       time.Duration
	MaxLifetime         time.Duration
	ReadyAt             time.Time
	EgressPolicyRef     string
	LastErrorCode       string
	CreatedAt           time.Time
	UpdatedAt           time.Time
	LastActivity        time.Time
	HasActivity         bool
	Pinned              bool
	ActiveStream        bool
	ProjectedMountMode  string
	ProjectedTmpfsBytes int64
	LastProjectedSyncAt time.Time
	ProjectedFileCount  int
	ResourceStats       ObservedSlotResourceStats
	ActiveExecJobs      int
	ActiveLiveConns     int
	ActiveGatewayConns  int
	ActiveRecordings    int
	ControlLeaseActive  bool
	ControlFence        uint64
	ControlHolder       string
	ControlLeaseExpiry  time.Time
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
	Storage          ObservedStorageSummary
	Network          ObservedNetworkSummary
	ActiveExecJobs   int
	RecentExecJobs   []ObservedExecJobSummary
	FileSecurity     ObservedFileSecuritySummary
	ActiveGrants     int
	ActiveLiveConns  int
	ActiveRecordings int
}

// InventorySnapshot captures a point-in-time read-only view of composable
// workspaces, quarantined records, optional sanitized quota/lifecycle
// watermarks, telemetry summaries, and store recovery health.
type InventorySnapshot struct {
	Workspaces    []ObservedWorkspace
	Quarantined   []QuarantinedSlotRecord
	Quota         *ObservedQuotaSummary
	Hibernation   *ObservedHibernationSummary
	Erasure       *ObservedErasureSummary
	Catalog       ObservedCatalogSummary
	Sessions      ObservedSessionTotals
	FileSecurity  ObservedFileSecuritySummary
	ExecJobs      ObservedExecJobTotals
	Snapshots     ObservedSnapshotTotals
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
	execMgr := m.execJobs
	m.mu.Unlock()

	reg := m.Registry()
	catalogSnap := m.observeCatalogSummary(reg, now)
	statsObs, sessionObs, storageObs, totalFileSec, wsFileSec := m.snapshotTelemetryObservers()

	execTotals, execBySlot, execByWS, recentJobsByWS := execMgr.observeSummary()
	snapTotals, snapByWS := m.snapshots.observeSummary()

	// Collect all live slot IDs for a single batched read-only stats query
	// strictly outside Store.RLock and m.mu.
	var statsBySlot map[string]ObservedSlotResourceStats
	if statsObs != nil {
		slotIDs := make([]string, 0, len(persistedWS)*2)
		for _, ws := range persistedWS {
			if ws == nil {
				continue
			}
			for _, slot := range ws.Slots {
				if slot != nil && slot.SlotID != "" {
					slotIDs = append(slotIDs, slot.SlotID)
				}
			}
		}
		if len(slotIDs) > 0 {
			if ctx != nil && ctx.Err() != nil {
				return InventorySnapshot{}, ctx.Err()
			}
			statsBySlot = statsObs.ObserveSlotStats(ctx, slotIDs)
		}
	}

	var (
		sessionTotals ObservedSessionTotals
		sessionBySlot map[string]ObservedSlotSessionInfo
		grantsByWS    map[string]int
	)
	if sessionObs != nil {
		if ctx != nil && ctx.Err() != nil {
			return InventorySnapshot{}, ctx.Err()
		}
		sessionTotals, sessionBySlot, grantsByWS = sessionObs.ObserveSessions(ctx)
	}

	outWS := make([]ObservedWorkspace, 0, len(persistedWS))
	for _, ws := range persistedWS {
		if ctx != nil && ctx.Err() != nil {
			return InventorySnapshot{}, ctx.Err()
		}
		if ws == nil {
			continue
		}
		wsKey := WorkspaceStoreKey(ws.TenantID, ws.ID)
		wsFS := wsFileSec[wsKey]

		wsLiveConns := 0
		wsRecordings := 0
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

			var (
				capSource        string
				capVersion       string
				capCategory      string
				adapterKind      string
				wsMountMode      string
				specDigest       = shortSpecDigest(slot.SpecDigest)
				nanoCPUs         = slot.NanoCPUs
				pidsLimit        int64
				idleDetachTTL    time.Duration
				maxLifetime      time.Duration
				projectedMode    = "disabled"
				projectedBytes   int64
				projectedSyncAt  time.Time
				projectedFileCnt int
			)
			if reg != nil {
				if spec, ok := reg.Get(slot.CapabilityID); ok {
					capSource = string(spec.Source)
					if capSource == "" {
						capSource = "builtin"
					}
					capVersion = spec.Version
					capCategory = string(spec.Category)
					adapterKind = string(spec.Adapter)
					wsMountMode = string(spec.WorkspaceMountMode)
					if specDigest == "" {
						specDigest = shortSpecDigest(spec.SpecDigest)
					}
					if nanoCPUs <= 0 {
						nanoCPUs = spec.NanoCPUs
					}
					pidsLimit = spec.PidsLimit
					idleDetachTTL = spec.IdleDetachTTL
					maxLifetime = spec.MaxLifetime
					projectedMode, projectedBytes = extractProjectedMountFromSpec(spec, m.ProjectedMountPath())
				}
			}
			if !wsFS.LastProjectedSyncAt.IsZero() && projectedMode != "disabled" {
				projectedSyncAt = wsFS.LastProjectedSyncAt
				projectedFileCnt = wsFS.ProjectedFileCount
				if wsFS.ProjectedReadOnly {
					projectedMode = "ro"
				}
			}

			var resStats ObservedSlotResourceStats
			if statsBySlot != nil && slot.SlotID != "" {
				resStats = statsBySlot[slot.SlotID]
			}
			var sessInfo ObservedSlotSessionInfo
			if sessionBySlot != nil && slot.SlotID != "" {
				sessInfo = sessionBySlot[slot.SlotID]
				if sessInfo.ActiveLiveConns > 0 || sessInfo.ActiveGatewayConns > 0 {
					activeStream = true
				}
				wsLiveConns += sessInfo.ActiveLiveConns
				wsRecordings += sessInfo.ActiveRecordings
			}

			slots = append(slots, ObservedSlot{
				SlotID:              slot.SlotID,
				CapabilityID:        slot.CapabilityID,
				CapabilitySource:    capSource,
				CapabilityVersion:   capVersion,
				CapabilityCategory:  capCategory,
				AdapterKind:         adapterKind,
				WorkspaceMountMode:  wsMountMode,
				SpecDigestShort:     specDigest,
				SlotGeneration:      slot.SlotGeneration,
				AccessMode:          slot.EffectiveAccessMode(),
				State:               slot.State,
				WarmHit:             slot.WarmHit,
				MemoryBytes:         slot.MemoryBytes,
				NanoCPUs:            nanoCPUs,
				PidsLimit:           pidsLimit,
				IdleDetachTTL:       idleDetachTTL,
				MaxLifetime:         maxLifetime,
				ReadyAt:             slot.ReadyAt,
				EgressPolicyRef:     egressRef,
				LastErrorCode:       slot.LastErrorCode,
				CreatedAt:           slot.CreatedAt,
				UpdatedAt:           slot.UpdatedAt,
				LastActivity:        lastAct,
				HasActivity:         hasAct,
				Pinned:              pinsCopy[slot.SlotID] > 0,
				ActiveStream:        activeStream,
				ProjectedMountMode:  projectedMode,
				ProjectedTmpfsBytes: projectedBytes,
				LastProjectedSyncAt: projectedSyncAt,
				ProjectedFileCount:  projectedFileCnt,
				ResourceStats:       resStats,
				ActiveExecJobs:      execBySlot[slot.SlotID],
				ActiveLiveConns:     sessInfo.ActiveLiveConns,
				ActiveGatewayConns:  sessInfo.ActiveGatewayConns,
				ActiveRecordings:    sessInfo.ActiveRecordings,
				ControlLeaseActive:  sessInfo.ControlLeaseActive,
				ControlFence:        sessInfo.ControlFence,
				ControlHolder:       sessInfo.ControlHolder,
				ControlLeaseExpiry:  sessInfo.ControlLeaseExpires,
			})
		}
		slices.SortFunc(slots, func(a, b ObservedSlot) int {
			return strings.Compare(a.CapabilityID, b.CapabilityID)
		})

		var storageSummary ObservedStorageSummary
		if storageObs != nil {
			if ctx != nil && ctx.Err() != nil {
				return InventorySnapshot{}, ctx.Err()
			}
			storageSummary = storageObs.ObserveWorkspaceStorage(ctx, ws.TenantID, ws.ID, ws.SessionID)
		} else {
			if ws.SharedVolume != "" {
				storageSummary = ObservedStorageSummary{
					Backend:    "docker_volume",
					SyncState:  "local_only",
					Tier2Local: true,
				}
			} else {
				storageSummary = ObservedStorageSummary{
					Backend:   "ephemeral",
					SyncState: "local_only",
				}
			}
		}
		if snapAgg, ok := snapByWS[wsKey]; ok {
			storageSummary.SnapshotCount = snapAgg.count
			storageSummary.SnapshotBytes = snapAgg.bytes
			storageSummary.LatestSnapshot = snapAgg.latest
		}

		egCounts := m.egressEvents.ObserveCounts(ws.TenantID, ws.ID)
		netSummary := ObservedNetworkSummary{
			Mode:              m.deriveWorkspaceNetworkMode(ws.NetworkPolicyRef),
			PolicyRef:         ws.NetworkPolicyRef,
			Allowed:           egCounts.Allowed,
			Denied:            egCounts.Denied,
			QuotaExceeded:     egCounts.QuotaExceeded,
			Revoked:           egCounts.Revoked,
			Errors:            egCounts.Errors,
			LastBlockedReason: egCounts.LastBlockedReason,
			LastBlockedAt:     egCounts.LastBlockedAt,
		}

		wsGrants := 0
		if grantsByWS != nil {
			if g, ok := grantsByWS[wsKey]; ok {
				wsGrants = g
			} else if g, ok := grantsByWS[ws.ID]; ok {
				wsGrants = g
			}
		}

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
			Storage:          storageSummary,
			Network:          netSummary,
			ActiveExecJobs:   execByWS[wsKey],
			RecentExecJobs:   recentJobsByWS[wsKey],
			FileSecurity:     wsFS,
			ActiveGrants:     wsGrants,
			ActiveLiveConns:  wsLiveConns,
			ActiveRecordings: wsRecordings,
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
		Catalog:       catalogSnap,
		Sessions:      sessionTotals,
		FileSecurity:  totalFileSec,
		ExecJobs:      execTotals,
		Snapshots:     snapTotals,
		NeedsRecovery: needsRecovery,
		ObservedAt:    now,
	}, nil
}
