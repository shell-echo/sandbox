package composable

import (
	"context"
	"fmt"
	"time"
)

// QuotaDelta describes a non-negative infrastructure resource delta across all
// four quota dimensions (pure infrastructure capacity; zero pricing semantics).
type QuotaDelta struct {
	Workspaces        int64
	NanoCPUs          int64
	MemoryBytes       int64
	GUISlots          int64
	StorageBytes      int64
	EgressBytesPerSec int64
}

// QuotaLimits describes cluster-level upper bounds for sanitized watermark views.
type QuotaLimits struct {
	MaxWorkspaces        int64
	MaxNanoCPUs          int64
	MaxMemoryBytes       int64
	MaxGUISlots          int64
	MaxStorageBytes      int64
	MaxEgressBytesPerSec int64
}

// QuotaAllocation represents one four-tier reservation or live recovered hold.
type QuotaAllocation struct {
	ReservationID string
	TenantID      string
	PrincipalID   string
	WorkspaceID   string
	Delta         QuotaDelta
}

// QuotaRejection identifies the low-cardinality tier and resource dimension
// that rejected admission.
type QuotaRejection struct {
	Tier     string
	Resource string
}

// ObservedQuotaSummary is a strictly sanitized, tenant-free aggregate view of
// cluster quota pressure exposed via ObserveInventoryContext (ADR 0061).
type ObservedQuotaSummary struct {
	Available          bool
	Healthy            bool
	Revision           uint64
	ActiveReservations int
	ClusterUsage       QuotaDelta
	ClusterLimits      QuotaLimits
}

// ObservedHibernationSummary is a strictly sanitized, tenant-free aggregate
// watermark of hibernation state counts exposed via ObserveInventoryContext (ADR 0062).
type ObservedHibernationSummary struct {
	Available        bool
	Healthy          bool
	Total            int
	Ready            int
	Hibernating      int
	Hibernated       int
	Hydrating        int
	HibernateFailed  int
	RecoveryRequired int
}

// ObservedErasureSummary is a strictly sanitized, tenant-free aggregate
// watermark of verifiable erasure counts exposed via ObserveInventoryContext (ADR 0062).
type ObservedErasureSummary struct {
	Available        bool
	Healthy          bool
	InProgress       int
	Completed        int
	RetainedReceipts int
}

// LifecycleSummaryObserver is an optional read-only port supplying sanitized
// hibernation and erasure aggregate watermarks without coupling composable to
// internal/hibernation or internal/erasure (ADR 0062).
type LifecycleSummaryObserver interface {
	ObserveLifecycleSummaries(ctx context.Context) (*ObservedHibernationSummary, *ObservedErasureSummary)
}

// QuotaController is the focused optional port through which composable.Manager
// enforces durable four-tier quotas without coupling to internal/quota.
type QuotaController interface {
	Reserve(ctx context.Context, alloc QuotaAllocation) (*QuotaRejection, error)
	Commit(ctx context.Context, reservationID string) error
	Release(ctx context.Context, reservationID string) error
	Reconcile(ctx context.Context, active []QuotaAllocation) error
	Snapshot() ObservedQuotaSummary
}

// UsageRecord is one tenant-scoped, idempotently keyed raw infrastructure
// consumption fact emitted on slot lifecycle completion (ADR 0061).
type UsageRecord struct {
	EventID             string
	IdempotencyKey      string
	TenantID            string
	PrincipalID         string
	WorkspaceID         string
	WorkspaceGeneration uint64
	WindowStart         time.Time
	WindowEnd           time.Time
	CPUCoreSeconds      float64
	MemoryGiBSeconds    float64
	GUISlotSeconds      float64
	StorageBytes        int64
	EgressBytes         int64
}

// UsageSink is the focused optional port through which composable.Manager
// emits durable infrastructure usage records without coupling to internal/telemetry.
type UsageSink interface {
	RecordUsage(rec UsageRecord) error
}

// LifecycleMetrics is the focused optional low-cardinality metrics port.
type LifecycleMetrics interface {
	AddActiveWorkspaces(delta int64)
	AddActiveSlot(capability, isolationProfile string, delta int64)
	RecordQuotaRejection(tier, resource string)
}

// WithQuotaController wires an optional authoritative four-tier quota controller.
func WithQuotaController(q QuotaController) ManagerOption {
	return func(m *Manager) {
		m.quotaCtrl = q
	}
}

// WithUsageSink wires an optional durable infrastructure usage metering sink.
func WithUsageSink(sink UsageSink) ManagerOption {
	return func(m *Manager) {
		m.usageSink = sink
	}
}

// WithLifecycleMetrics wires an optional low-cardinality Prometheus metrics recorder.
func WithLifecycleMetrics(metrics LifecycleMetrics) ManagerOption {
	return func(m *Manager) {
		m.lifecycleMetrics = metrics
	}
}

// WithIsolationProfile records the runtime isolation profile emitted to
// LifecycleMetrics ("standard" | "hardened" | "microvm" | "unknown").
func WithIsolationProfile(profile string) ManagerOption {
	return func(m *Manager) {
		m.setIsolationProfile(profile)
	}
}

// SetLifecycleSummaryObserver registers an optional read-only sanitized
// observer for hibernation and erasure watermarks (ADR 0062).
func (m *Manager) SetLifecycleSummaryObserver(obs LifecycleSummaryObserver) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.lifecycleSummaryObserver = obs
	m.mu.Unlock()
}

func effectiveQuotaTenant(tenantID string) string {
	if tenantID == "" {
		return "default"
	}
	return tenantID
}

func effectiveQuotaPrincipal(ownerSubject, tenantID string) string {
	if ownerSubject != "" {
		return ownerSubject
	}
	return effectiveQuotaTenant(tenantID)
}

func workspaceQuotaReservationID(tenantID, workspaceID string, wsGen uint64) string {
	return fmt.Sprintf("ws:%s:%s:g%d", effectiveQuotaTenant(tenantID), workspaceID, wsGen)
}

func effectiveWorkspaceQuotaID(tenantID, workspaceID string, wsGen uint64, storedID string) string {
	if storedID != "" {
		return storedID
	}
	return workspaceQuotaReservationID(tenantID, workspaceID, wsGen)
}

func slotQuotaReservationID(tenantID, workspaceID string, wsGen uint64, capID string, slotGen uint64) string {
	return fmt.Sprintf("slot:%s:%s:g%d:%s:sg%d", effectiveQuotaTenant(tenantID), workspaceID, wsGen, capID, slotGen)
}

func effectiveSlotQuotaID(tenantID, workspaceID string, wsGen uint64, capID string, slotGen uint64, storedID string) string {
	if storedID != "" {
		return storedID
	}
	return slotQuotaReservationID(tenantID, workspaceID, wsGen, capID, slotGen)
}

func quarantinedQuotaReservationID(slotID string) string {
	return "quarantined:" + slotID
}

func isGUICapabilitySpec(spec CapabilitySpec) bool {
	return spec.Adapter == AdapterDesktop || spec.Adapter == AdapterCDP || spec.ID == PresetFull
}

func slotQuotaDeltaForSpec(spec CapabilitySpec) QuotaDelta {
	var gui int64
	if isGUICapabilitySpec(spec) {
		gui = 1
	}
	return QuotaDelta{
		NanoCPUs:    max(0, spec.NanoCPUs),
		MemoryBytes: max(0, spec.MemoryBytes),
		GUISlots:    gui,
	}
}

func (m *Manager) slotQuotaDeltaForPersisted(sl *PersistedSlot) QuotaDelta {
	if sl == nil {
		return QuotaDelta{}
	}
	nanoCPUs := sl.NanoCPUs
	var gui int64
	if reg := m.Registry(); reg != nil {
		if spec, ok := reg.Get(sl.CapabilityID); ok {
			if nanoCPUs <= 0 {
				nanoCPUs = spec.NanoCPUs
			}
			if isGUICapabilitySpec(spec) {
				gui = 1
			}
		}
	}
	if gui == 0 && (sl.CapabilityID == PresetDesktop || sl.CapabilityID == PresetBrowser || sl.CapabilityID == PresetFull) {
		gui = 1
	}
	return QuotaDelta{
		NanoCPUs:    max(0, nanoCPUs),
		MemoryBytes: max(0, sl.MemoryBytes),
		GUISlots:    gui,
	}
}

func (m *Manager) reserveWorkspaceQuota(ctx context.Context, tenantID, ownerSubject, workspaceID string, wsGen uint64) error {
	if m.quotaCtrl == nil {
		return nil
	}
	rej, err := m.quotaCtrl.Reserve(ctx, QuotaAllocation{
		ReservationID: workspaceQuotaReservationID(tenantID, workspaceID, wsGen),
		TenantID:      effectiveQuotaTenant(tenantID),
		PrincipalID:   effectiveQuotaPrincipal(ownerSubject, tenantID),
		WorkspaceID:   workspaceID,
		Delta:         QuotaDelta{Workspaces: 1},
	})
	if err != nil {
		if rej != nil && m.lifecycleMetrics != nil {
			m.lifecycleMetrics.RecordQuotaRejection(rej.Tier, rej.Resource)
		}
		return fmt.Errorf("%w: %v", ErrCapacityExceeded, err)
	}
	return nil
}

// commitWorkspaceQuota commits the workspace reservation BEFORE publishing
// WorkspaceReady so an expired TTL or store error fails closed (H1).
func (m *Manager) commitWorkspaceQuota(ctx context.Context, tenantID, workspaceID string, wsGen uint64) error {
	if m.quotaCtrl == nil {
		return nil
	}
	return m.quotaCtrl.Commit(ctx, workspaceQuotaReservationID(tenantID, workspaceID, wsGen))
}

func (m *Manager) observeWorkspaceActivated() {
	if m.lifecycleMetrics != nil {
		m.lifecycleMetrics.AddActiveWorkspaces(1)
	}
}

// QuotaAdopter is an optional QuotaController extension that unconditionally
// adopts a surviving physical allocation as Committed when reservation commit
// failed (e.g. TTL expired) and teardown compensation also failed.
type QuotaAdopter interface {
	AdoptCommitted(ctx context.Context, alloc QuotaAllocation) error
}

const maxPendingQuotaReleases = 1024

func (m *Manager) drainPendingQuotaReleases(ctx context.Context) {
	if m.quotaCtrl == nil {
		return
	}
	m.mu.Lock()
	if len(m.pendingQuotaReleases) == 0 {
		m.mu.Unlock()
		return
	}
	ids := make([]string, 0, len(m.pendingQuotaReleases))
	for id := range m.pendingQuotaReleases {
		ids = append(ids, id)
	}
	m.mu.Unlock()

	for _, id := range ids {
		if err := m.quotaCtrl.Release(ctx, id); err == nil {
			m.mu.Lock()
			delete(m.pendingQuotaReleases, id)
			m.mu.Unlock()
		}
	}
}

func (m *Manager) recordPendingQuotaRelease(reservationID string) {
	if reservationID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pendingQuotaReleases == nil {
		m.pendingQuotaReleases = make(map[string]struct{})
	}
	if len(m.pendingQuotaReleases) < maxPendingQuotaReleases {
		m.pendingQuotaReleases[reservationID] = struct{}{}
	}
}

func (m *Manager) releaseWorkspaceQuotaByID(ctx context.Context, tenantID, workspaceID string, wsGen uint64, storedID string, wasActive bool) error {
	var err error
	if m.quotaCtrl != nil {
		resID := effectiveWorkspaceQuotaID(tenantID, workspaceID, wsGen, storedID)
		err = m.quotaCtrl.Release(ctx, resID)
		if err != nil {
			// Targeted retry only: never run unsynchronized full Reconcile online
			// as that can evict concurrent in-flight reservations.
			if retryErr := m.quotaCtrl.Release(ctx, resID); retryErr == nil {
				err = nil
			} else {
				err = retryErr
				m.recordPendingQuotaRelease(resID)
			}
		} else {
			m.drainPendingQuotaReleases(ctx)
		}
	}
	if wasActive && m.lifecycleMetrics != nil {
		m.lifecycleMetrics.AddActiveWorkspaces(-1)
	}
	return err
}

func (m *Manager) releaseWorkspaceQuota(ctx context.Context, tenantID, workspaceID string, wsGen uint64, wasActive bool) error {
	return m.releaseWorkspaceQuotaByID(ctx, tenantID, workspaceID, wsGen, "", wasActive)
}

func (m *Manager) reserveSlotQuota(ctx context.Context, tenantID, ownerSubject, workspaceID string, wsGen uint64, capSpec CapabilitySpec, slotGen uint64) error {
	if m.quotaCtrl == nil {
		return nil
	}
	rej, err := m.quotaCtrl.Reserve(ctx, QuotaAllocation{
		ReservationID: slotQuotaReservationID(tenantID, workspaceID, wsGen, capSpec.ID, slotGen),
		TenantID:      effectiveQuotaTenant(tenantID),
		PrincipalID:   effectiveQuotaPrincipal(ownerSubject, tenantID),
		WorkspaceID:   workspaceID,
		Delta:         slotQuotaDeltaForSpec(capSpec),
	})
	if err != nil {
		if rej != nil && m.lifecycleMetrics != nil {
			m.lifecycleMetrics.RecordQuotaRejection(rej.Tier, rej.Resource)
		}
		return fmt.Errorf("%w: %v", ErrCapacityExceeded, err)
	}
	return nil
}

// commitSlotQuota commits the slot reservation BEFORE publishing SlotReady so
// an expired TTL or persistence failure fails closed (H1).
func (m *Manager) commitSlotQuota(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID string, slotGen uint64) error {
	if m.quotaCtrl == nil {
		return nil
	}
	return m.quotaCtrl.Commit(ctx, slotQuotaReservationID(tenantID, workspaceID, wsGen, capID, slotGen))
}

func (m *Manager) adoptCommittedSlotQuota(ctx context.Context, tenantID, ownerSubject, workspaceID string, wsGen uint64, capSpec CapabilitySpec, slotGen uint64) error {
	if m.quotaCtrl == nil {
		return nil
	}
	alloc := QuotaAllocation{
		ReservationID: slotQuotaReservationID(tenantID, workspaceID, wsGen, capSpec.ID, slotGen),
		TenantID:      effectiveQuotaTenant(tenantID),
		PrincipalID:   effectiveQuotaPrincipal(ownerSubject, tenantID),
		WorkspaceID:   workspaceID,
		Delta:         slotQuotaDeltaForSpec(capSpec),
	}
	if adopter, ok := m.quotaCtrl.(QuotaAdopter); ok {
		return adopter.AdoptCommitted(ctx, alloc)
	}
	return m.quotaCtrl.Commit(ctx, alloc.ReservationID)
}

func (m *Manager) observeSlotActivated(capID string) {
	if m.lifecycleMetrics != nil {
		m.lifecycleMetrics.AddActiveSlot(capID, m.effectiveIsolationProfile(), 1)
	}
}

func (m *Manager) releaseSlotQuotaByID(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID string, slotGen uint64, storedID string, wasActive bool) error {
	var err error
	if m.quotaCtrl != nil {
		resID := effectiveSlotQuotaID(tenantID, workspaceID, wsGen, capID, slotGen, storedID)
		err = m.quotaCtrl.Release(ctx, resID)
		if err != nil {
			if retryErr := m.quotaCtrl.Release(ctx, resID); retryErr == nil {
				err = nil
			} else {
				err = retryErr
				m.recordPendingQuotaRelease(resID)
			}
		} else {
			m.drainPendingQuotaReleases(ctx)
		}
	}
	if wasActive && m.lifecycleMetrics != nil {
		m.lifecycleMetrics.AddActiveSlot(capID, m.effectiveIsolationProfile(), -1)
	}
	return err
}

func (m *Manager) releaseSlotQuota(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID string, slotGen uint64, wasActive bool) error {
	return m.releaseSlotQuotaByID(ctx, tenantID, workspaceID, wsGen, capID, slotGen, "", wasActive)
}

// emitSlotUsage records one deterministic, idempotent infrastructure usage
// event strictly for slots that reached SlotReady, measuring only active
// runtime [ReadyAt, teardownAt] (H2, M6). Returns any sink persistence error
// so callers do NOT silently drop metering events.
func (m *Manager) emitSlotUsage(tenantID, ownerSubject, workspaceID string, wsGen uint64, sl *PersistedSlot, teardownAt time.Time) error {
	if m.usageSink == nil || sl == nil || wsGen == 0 {
		return nil
	}
	// M6: Never emit active runtime usage for slots that never reached SlotReady.
	if sl.ReadyAt.IsZero() {
		return nil
	}
	end := teardownAt.UTC()
	if end.IsZero() {
		end = m.clock().UTC()
	}
	start := sl.ReadyAt.UTC()
	if start.After(end) {
		start = end
	}
	secs := end.Sub(start).Seconds()
	if secs < 0 {
		secs = 0
	}
	delta := m.slotQuotaDeltaForPersisted(sl)
	cpuCores := float64(delta.NanoCPUs) / 1e9
	memGiB := float64(delta.MemoryBytes) / float64(1<<30)
	idempKey := fmt.Sprintf("slot-lifecycle:%s:%s:g%d:%s:sg%d", effectiveQuotaTenant(tenantID), workspaceID, wsGen, sl.CapabilityID, sl.SlotGeneration)
	return m.usageSink.RecordUsage(UsageRecord{
		EventID:             idempKey,
		IdempotencyKey:      idempKey,
		TenantID:            effectiveQuotaTenant(tenantID),
		PrincipalID:         effectiveQuotaPrincipal(ownerSubject, tenantID),
		WorkspaceID:         workspaceID,
		WorkspaceGeneration: wsGen,
		WindowStart:         start,
		WindowEnd:           end,
		CPUCoreSeconds:      cpuCores * secs,
		MemoryGiBSeconds:    memGiB * secs,
		GUISlotSeconds:      float64(delta.GUISlots) * secs,
		StorageBytes:        delta.StorageBytes,
	})
}

func (m *Manager) reconcileQuotaOnRecovery(ctx context.Context) error {
	if m.quotaCtrl == nil {
		return nil
	}
	var (
		wss         []*PersistedWorkspace
		quarantined []QuarantinedSlotRecord
	)
	if reader, ok := m.store.(ErrorAwareStateReader); ok {
		var err error
		wss, quarantined, _, err = reader.ObserveAtomicContext(ctx)
		if err != nil {
			return fmt.Errorf("observe persisted state for quota reconciliation: %w", err)
		}
	} else {
		wss, quarantined, _ = m.store.ObserveAtomic()
	}
	var active []QuotaAllocation
	for _, ws := range wss {
		if ws == nil || ws.State == WorkspaceDestroyed {
			continue
		}
		active = append(active, QuotaAllocation{
			ReservationID: effectiveWorkspaceQuotaID(ws.TenantID, ws.ID, ws.Generation, ws.QuotaReservationID),
			TenantID:      effectiveQuotaTenant(ws.TenantID),
			PrincipalID:   effectiveQuotaPrincipal(ws.OwnerSubject, ws.TenantID),
			WorkspaceID:   ws.ID,
			Delta:         QuotaDelta{Workspaces: 1},
		})
		for _, sl := range ws.Slots {
			if sl == nil || sl.State == SlotRemoved || sl.State == SlotFailed {
				continue
			}
			active = append(active, QuotaAllocation{
				ReservationID: effectiveSlotQuotaID(ws.TenantID, ws.ID, ws.Generation, sl.CapabilityID, sl.SlotGeneration, sl.QuotaReservationID),
				TenantID:      effectiveQuotaTenant(ws.TenantID),
				PrincipalID:   effectiveQuotaPrincipal(ws.OwnerSubject, ws.TenantID),
				WorkspaceID:   ws.ID,
				Delta:         m.slotQuotaDeltaForPersisted(sl),
			})
		}
	}
	// M2: Account for running quarantined runtime slots in Cluster quota so
	// untracked live containers cannot escape cluster capacity ceilings!
	for _, q := range quarantined {
		if !q.Running || q.SlotID == "" {
			continue
		}
		delta := QuotaDelta{}
		if reg := m.Registry(); reg != nil && q.CapabilityID != "" {
			if spec, ok := reg.Get(q.CapabilityID); ok {
				delta = slotQuotaDeltaForSpec(spec)
			}
		}
		active = append(active, QuotaAllocation{
			ReservationID: quarantinedQuotaReservationID(q.SlotID),
			TenantID:      "quarantined",
			PrincipalID:   "system",
			WorkspaceID:   "quarantine",
			Delta:         delta,
		})
	}
	err := m.quotaCtrl.Reconcile(ctx, active)
	if err == nil {
		m.mu.Lock()
		clear(m.pendingQuotaReleases)
		m.mu.Unlock()
	}
	return err
}
