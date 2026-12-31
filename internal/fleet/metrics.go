package fleet

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type runtimeIsolationKey struct {
	runtime RuntimeKind
	iso     IsolationProfile
}

type runtimeStateKey struct {
	runtime RuntimeKind
	state   InstanceState
}

type storageSyncKey struct {
	backend StorageBackend
	sync    StorageSyncState
}

// ExtendedMetricsInput supplies strictly closed-enum operational gauges for
// multi-runtime, instance, capability provenance, storage, projected mounts, exec jobs,
// active sessions, security blocks, and snapshots.
type ExtendedMetricsInput struct {
	RuntimesHealthy        map[RuntimeKind]int
	InstancesByRuntime     map[RuntimeKind]map[InstanceState]int
	SlotsBySource          map[CapabilitySource]int
	SlotsByRuntime         map[RuntimeKind]map[IsolationProfile]int
	WorkspacesByStorage    map[StorageBackend]map[StorageSyncState]int
	ProjectedMountsByMode  map[ProjectedMountMode]int
	ActiveExecJobs         map[string]int   // "composable" | "instances"
	ActiveSessions         map[string]int   // "live" | "control_lease" | "gateway_grant" | "gateway_conn" | "recording"
	SecurityBlocksObserved map[string]int64 // closed security block kinds
	SnapshotsAvailable     bool
	SnapshotsTotal         int
	SnapshotBytesTotal     int64
}

// Metrics maintains strictly low-cardinality in-process operational counters
// and gauges for the Fleet Console (Tier 3 data boundary in ADR 0059).
//
// High-cardinality labels (tenant_id/hash, workspace_id/hash, slot_id,
// operation_id, raw error text, arbitrary custom capability names) are
// structurally impossible to emit through this collector.
type Metrics struct {
	droppedEvents atomic.Uint64 // lock-free so NotifyChange never blocks on I/O

	mu                     sync.RWMutex
	clock                  func() time.Time
	staleAfter             time.Duration
	lastOldestAsOf         time.Time
	lastSyncFailed         bool
	syncTotal              map[string]uint64
	httpOutcomeTotal       map[string]uint64
	freshness              Freshness
	completeness           Completeness
	workspacesByState      map[WorkspaceState]int
	workspacesByIso        map[IsolationProfile]int
	slotsByCapKind         map[CapabilityKind]int
	quarantinedTotal       int
	sourcesAvailable       int
	sourcesExpected        int
	runtimesHealthy        map[RuntimeKind]int
	instancesByRuntime     map[runtimeStateKey]int
	slotsBySource          map[CapabilitySource]int
	slotsByRuntime         map[runtimeIsolationKey]int
	workspacesByStorage    map[storageSyncKey]int
	projectedMountsByMode  map[ProjectedMountMode]int
	activeExecJobs         map[string]int
	activeSessions         map[string]int
	securityBlocksObserved map[string]int64
	snapshotsAvailable     bool
	snapshotsTotal         int
	snapshotBytesTotal     int64
}

// NewMetrics constructs a closed-vocabulary Fleet metrics collector.
func NewMetrics() *Metrics {
	return &Metrics{
		clock:                  time.Now,
		staleAfter:             defaultStaleAfter,
		syncTotal:              make(map[string]uint64),
		httpOutcomeTotal:       make(map[string]uint64),
		freshness:              FreshnessStale,
		completeness:           CompletenessPartial,
		workspacesByState:      make(map[WorkspaceState]int),
		workspacesByIso:        make(map[IsolationProfile]int),
		slotsByCapKind:         make(map[CapabilityKind]int),
		runtimesHealthy:        make(map[RuntimeKind]int),
		instancesByRuntime:     make(map[runtimeStateKey]int),
		slotsBySource:          make(map[CapabilitySource]int),
		slotsByRuntime:         make(map[runtimeIsolationKey]int),
		workspacesByStorage:    make(map[storageSyncKey]int),
		projectedMountsByMode:  make(map[ProjectedMountMode]int),
		activeExecJobs:         make(map[string]int),
		activeSessions:         make(map[string]int),
		securityBlocksObserved: make(map[string]int64),
	}
}

// ConfigureFreshness binds clock and staleAfter so WritePrometheus computes
// live freshness dynamically even if sync loops stall.
func (m *Metrics) ConfigureFreshness(clock func() time.Time, staleAfter time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if clock != nil {
		m.clock = clock
	}
	if staleAfter > 0 {
		m.staleAfter = staleAfter
	}
	m.mu.Unlock()
}

// ObserveSync records one projection sync result using a closed enum label.
func (m *Metrics) ObserveSync(ok bool) {
	if m == nil {
		return
	}
	label := "error"
	if ok {
		label = "ok"
	}
	m.mu.Lock()
	m.syncTotal[label]++
	m.mu.Unlock()
}

// IncDroppedEvent atomically increments the counter for non-blocking dropped
// event signals without acquiring any mutex.
func (m *Metrics) IncDroppedEvent() {
	if m == nil {
		return
	}
	m.droppedEvents.Add(1)
}

// ObserveHTTPOutcome records a closed-enum HTTP outcome category.
func (m *Metrics) ObserveHTTPOutcome(outcome string) {
	if m == nil {
		return
	}
	switch outcome {
	case "ok", "unauthenticated", "forbidden", "rate_limited", "overloaded", "bad_request", "not_found", "method_not_allowed", "error":
	default:
		outcome = "error"
	}
	m.mu.Lock()
	m.httpOutcomeTotal[outcome]++
	m.mu.Unlock()
}

// UpdateProjectionGauges refreshes low-cardinality gauges from a completed snapshot.
func (m *Metrics) UpdateProjectionGauges(
	freshness Freshness,
	completeness Completeness,
	oldestAsOf time.Time,
	lastSyncFailed bool,
	expectedSources int,
	availableSources int,
	byState map[WorkspaceState]int,
	byIso map[IsolationProfile]int,
	byCapKind map[CapabilityKind]int,
	quarantined int,
) {
	if m == nil {
		return
	}
	if freshness != FreshnessFresh && freshness != FreshnessStale {
		freshness = FreshnessStale
	}
	if completeness != CompletenessComplete && completeness != CompletenessPartial {
		completeness = CompletenessPartial
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.freshness = freshness
	m.completeness = completeness
	m.lastOldestAsOf = oldestAsOf
	m.lastSyncFailed = lastSyncFailed
	m.sourcesExpected = expectedSources
	m.sourcesAvailable = availableSources
	m.quarantinedTotal = quarantined

	m.workspacesByState = make(map[WorkspaceState]int, len(byState))
	for k, v := range byState {
		if IsValidWorkspaceState(k) {
			m.workspacesByState[k] = v
		}
	}
	m.workspacesByIso = make(map[IsolationProfile]int, len(byIso))
	for k, v := range byIso {
		if IsValidIsolationProfile(k) {
			m.workspacesByIso[k] = v
		}
	}
	m.slotsByCapKind = make(map[CapabilityKind]int, len(byCapKind))
	for k, v := range byCapKind {
		if IsValidCapabilityKind(k) {
			m.slotsByCapKind[k] = v
		}
	}
}

// UpdateExtendedGauges refreshes extended low-cardinality monitoring gauges
// using strictly validated closed-enum labels.
func (m *Metrics) UpdateExtendedGauges(in ExtendedMetricsInput) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.runtimesHealthy = make(map[RuntimeKind]int, len(in.RuntimesHealthy))
	for rk, v := range in.RuntimesHealthy {
		if IsValidRuntimeKind(rk) {
			m.runtimesHealthy[rk] = max(0, v)
		}
	}
	m.instancesByRuntime = make(map[runtimeStateKey]int)
	for rk, byState := range in.InstancesByRuntime {
		if !IsValidRuntimeKind(rk) {
			continue
		}
		for st, v := range byState {
			if IsValidInstanceState(st) && v > 0 {
				m.instancesByRuntime[runtimeStateKey{runtime: rk, state: st}] = v
			}
		}
	}
	m.slotsBySource = make(map[CapabilitySource]int, len(in.SlotsBySource))
	for src, v := range in.SlotsBySource {
		if IsValidCapabilitySource(src) && v > 0 {
			m.slotsBySource[src] = v
		}
	}
	m.slotsByRuntime = make(map[runtimeIsolationKey]int)
	for rk, byIso := range in.SlotsByRuntime {
		if !IsValidRuntimeKind(rk) {
			continue
		}
		for iso, v := range byIso {
			if IsValidIsolationProfile(iso) && v > 0 {
				m.slotsByRuntime[runtimeIsolationKey{runtime: rk, iso: iso}] = v
			}
		}
	}
	m.workspacesByStorage = make(map[storageSyncKey]int)
	for b, bySync := range in.WorkspacesByStorage {
		if !IsValidStorageBackend(b) {
			continue
		}
		for ss, v := range bySync {
			if IsValidStorageSyncState(ss) && v > 0 {
				m.workspacesByStorage[storageSyncKey{backend: b, sync: ss}] = v
			}
		}
	}
	m.projectedMountsByMode = make(map[ProjectedMountMode]int, len(in.ProjectedMountsByMode))
	for mode, v := range in.ProjectedMountsByMode {
		if IsValidProjectedMountMode(mode) && v > 0 {
			m.projectedMountsByMode[mode] = v
		}
	}
	m.activeExecJobs = make(map[string]int, len(in.ActiveExecJobs))
	for surf, v := range in.ActiveExecJobs {
		if (surf == "composable" || surf == "instances") && v >= 0 {
			m.activeExecJobs[surf] = v
		}
	}
	m.activeSessions = make(map[string]int, len(in.ActiveSessions))
	for kind, v := range in.ActiveSessions {
		switch kind {
		case "live", "control_lease", "gateway_grant", "gateway_conn", "recording":
			if v >= 0 {
				m.activeSessions[kind] = v
			}
		}
	}
	m.securityBlocksObserved = make(map[string]int64, len(in.SecurityBlocksObserved))
	for kind, v := range in.SecurityBlocksObserved {
		switch kind {
		case "symlink_blocked", "path_traversal_blocked", "permission_denied",
			"size_limit_blocked", "archive_rejected",
			"egress_denied", "egress_quota_exceeded", "egress_revoked":
			if v > 0 {
				m.securityBlocksObserved[kind] = v
			}
		}
	}
	m.snapshotsAvailable = in.SnapshotsAvailable
	m.snapshotsTotal = max(0, in.SnapshotsTotal)
	m.snapshotBytesTotal = max(int64(0), in.SnapshotBytesTotal)
}

type metricsSnapshot struct {
	droppedEvents          uint64
	sourcesExpected        int
	sourcesAvailable       int
	quarantinedTotal       int
	freshness              Freshness
	completeness           Completeness
	syncTotal              map[string]uint64
	workspacesByState      map[WorkspaceState]int
	workspacesByIso        map[IsolationProfile]int
	slotsByCapKind         map[CapabilityKind]int
	httpOutcomeTotal       map[string]uint64
	runtimesHealthy        map[RuntimeKind]int
	instancesByRuntime     map[runtimeStateKey]int
	slotsBySource          map[CapabilitySource]int
	slotsByRuntime         map[runtimeIsolationKey]int
	workspacesByStorage    map[storageSyncKey]int
	projectedMountsByMode  map[ProjectedMountMode]int
	activeExecJobs         map[string]int
	activeSessions         map[string]int
	securityBlocksObserved map[string]int64
	snapshotsAvailable     bool
	snapshotsTotal         int
	snapshotBytesTotal     int64
}

func (m *Metrics) snapshot() metricsSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()

	freshness := m.freshness
	if m.clock != nil && m.staleAfter > 0 {
		now := m.clock().UTC()
		if m.lastOldestAsOf.IsZero() || m.lastSyncFailed ||
			m.sourcesAvailable < m.sourcesExpected ||
			now.Sub(m.lastOldestAsOf) > m.staleAfter {
			freshness = FreshnessStale
		}
	}

	syncCopy := make(map[string]uint64, len(m.syncTotal))
	for k, v := range m.syncTotal {
		syncCopy[k] = v
	}
	stateCopy := make(map[WorkspaceState]int, len(m.workspacesByState))
	for k, v := range m.workspacesByState {
		stateCopy[k] = v
	}
	isoCopy := make(map[IsolationProfile]int, len(m.workspacesByIso))
	for k, v := range m.workspacesByIso {
		isoCopy[k] = v
	}
	capCopy := make(map[CapabilityKind]int, len(m.slotsByCapKind))
	for k, v := range m.slotsByCapKind {
		capCopy[k] = v
	}
	httpCopy := make(map[string]uint64, len(m.httpOutcomeTotal))
	for k, v := range m.httpOutcomeTotal {
		httpCopy[k] = v
	}
	rtCopy := make(map[RuntimeKind]int, len(m.runtimesHealthy))
	for k, v := range m.runtimesHealthy {
		rtCopy[k] = v
	}
	instCopy := make(map[runtimeStateKey]int, len(m.instancesByRuntime))
	for k, v := range m.instancesByRuntime {
		instCopy[k] = v
	}
	srcCopy := make(map[CapabilitySource]int, len(m.slotsBySource))
	for k, v := range m.slotsBySource {
		srcCopy[k] = v
	}
	slotRtCopy := make(map[runtimeIsolationKey]int, len(m.slotsByRuntime))
	for k, v := range m.slotsByRuntime {
		slotRtCopy[k] = v
	}
	storCopy := make(map[storageSyncKey]int, len(m.workspacesByStorage))
	for k, v := range m.workspacesByStorage {
		storCopy[k] = v
	}
	projectedCopy := make(map[ProjectedMountMode]int, len(m.projectedMountsByMode))
	for k, v := range m.projectedMountsByMode {
		projectedCopy[k] = v
	}
	execCopy := make(map[string]int, len(m.activeExecJobs))
	for k, v := range m.activeExecJobs {
		execCopy[k] = v
	}
	sessCopy := make(map[string]int, len(m.activeSessions))
	for k, v := range m.activeSessions {
		sessCopy[k] = v
	}
	secCopy := make(map[string]int64, len(m.securityBlocksObserved))
	for k, v := range m.securityBlocksObserved {
		secCopy[k] = v
	}

	return metricsSnapshot{
		droppedEvents:          m.droppedEvents.Load(),
		sourcesExpected:        m.sourcesExpected,
		sourcesAvailable:       m.sourcesAvailable,
		quarantinedTotal:       m.quarantinedTotal,
		freshness:              freshness,
		completeness:           m.completeness,
		syncTotal:              syncCopy,
		workspacesByState:      stateCopy,
		workspacesByIso:        isoCopy,
		slotsByCapKind:         capCopy,
		httpOutcomeTotal:       httpCopy,
		runtimesHealthy:        rtCopy,
		instancesByRuntime:     instCopy,
		slotsBySource:          srcCopy,
		slotsByRuntime:         slotRtCopy,
		workspacesByStorage:    storCopy,
		projectedMountsByMode:  projectedCopy,
		activeExecJobs:         execCopy,
		activeSessions:         sessCopy,
		securityBlocksObserved: secCopy,
		snapshotsAvailable:     m.snapshotsAvailable,
		snapshotsTotal:         m.snapshotsTotal,
		snapshotBytesTotal:     m.snapshotBytesTotal,
	}
}

// WritePrometheus emits deterministic low-cardinality Prometheus text format
// without holding any mutex across external writer I/O.
func (m *Metrics) WritePrometheus(w io.Writer) error {
	if m == nil || w == nil {
		return nil
	}
	snap := m.snapshot()

	if _, err := fmt.Fprintf(w, "# TYPE sandbox_fleet_projection_dropped_events_total counter\nsandbox_fleet_projection_dropped_events_total %d\n", snap.droppedEvents); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "# TYPE sandbox_fleet_projection_sources_expected gauge\nsandbox_fleet_projection_sources_expected %d\n", snap.sourcesExpected); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "# TYPE sandbox_fleet_projection_sources_available gauge\nsandbox_fleet_projection_sources_available %d\n", snap.sourcesAvailable); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "# TYPE sandbox_fleet_quarantined_slots gauge\nsandbox_fleet_quarantined_slots %d\n", snap.quarantinedTotal); err != nil {
		return err
	}

	freshVal := 0
	if snap.freshness == FreshnessFresh {
		freshVal = 1
	}
	if _, err := fmt.Fprintf(w, "# TYPE sandbox_fleet_projection_fresh gauge\nsandbox_fleet_projection_fresh{freshness=%q} %d\n", string(snap.freshness), freshVal); err != nil {
		return err
	}
	compVal := 0
	if snap.completeness == CompletenessComplete {
		compVal = 1
	}
	if _, err := fmt.Fprintf(w, "# TYPE sandbox_fleet_projection_complete gauge\nsandbox_fleet_projection_complete{completeness=%q} %d\n", string(snap.completeness), compVal); err != nil {
		return err
	}

	syncKeys := sortedStringKeys(snap.syncTotal)
	if len(syncKeys) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_projection_sync_total counter"); err != nil {
			return err
		}
		for _, k := range syncKeys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_projection_sync_total{result=%q} %d\n", k, snap.syncTotal[k]); err != nil {
				return err
			}
		}
	}

	if len(snap.workspacesByState) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_workspaces gauge"); err != nil {
			return err
		}
		states := make([]string, 0, len(snap.workspacesByState))
		for k := range snap.workspacesByState {
			states = append(states, string(k))
		}
		sort.Strings(states)
		for _, s := range states {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_workspaces{workspace_state=%q} %d\n", s, snap.workspacesByState[WorkspaceState(s)]); err != nil {
				return err
			}
		}
	}

	if len(snap.workspacesByIso) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_workspaces_by_isolation gauge"); err != nil {
			return err
		}
		isos := make([]string, 0, len(snap.workspacesByIso))
		for k := range snap.workspacesByIso {
			isos = append(isos, string(k))
		}
		sort.Strings(isos)
		for _, iso := range isos {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_workspaces_by_isolation{isolation_profile=%q} %d\n", iso, snap.workspacesByIso[IsolationProfile(iso)]); err != nil {
				return err
			}
		}
	}

	if len(snap.slotsByCapKind) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_slots gauge"); err != nil {
			return err
		}
		kinds := make([]string, 0, len(snap.slotsByCapKind))
		for k := range snap.slotsByCapKind {
			kinds = append(kinds, string(k))
		}
		sort.Strings(kinds)
		for _, k := range kinds {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_slots{capability_kind=%q} %d\n", k, snap.slotsByCapKind[CapabilityKind(k)]); err != nil {
				return err
			}
		}
	}

	httpKeys := sortedStringKeys(snap.httpOutcomeTotal)
	if len(httpKeys) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_http_requests_total counter"); err != nil {
			return err
		}
		for _, k := range httpKeys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_http_requests_total{outcome=%q} %d\n", k, snap.httpOutcomeTotal[k]); err != nil {
				return err
			}
		}
	}

	if len(snap.runtimesHealthy) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_runtimes_healthy gauge"); err != nil {
			return err
		}
		keys := make([]string, 0, len(snap.runtimesHealthy))
		for k := range snap.runtimesHealthy {
			keys = append(keys, string(k))
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_runtimes_healthy{runtime_kind=%q} %d\n", k, snap.runtimesHealthy[RuntimeKind(k)]); err != nil {
				return err
			}
		}
	}

	if len(snap.instancesByRuntime) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_instances gauge"); err != nil {
			return err
		}
		keys := make([]runtimeStateKey, 0, len(snap.instancesByRuntime))
		for k := range snap.instancesByRuntime {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].runtime != keys[j].runtime {
				return keys[i].runtime < keys[j].runtime
			}
			return keys[i].state < keys[j].state
		})
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_instances{runtime_kind=%q,state=%q} %d\n", string(k.runtime), string(k.state), snap.instancesByRuntime[k]); err != nil {
				return err
			}
		}
	}

	if len(snap.slotsBySource) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_slots_by_source gauge"); err != nil {
			return err
		}
		keys := make([]string, 0, len(snap.slotsBySource))
		for k := range snap.slotsBySource {
			keys = append(keys, string(k))
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_slots_by_source{capability_source=%q} %d\n", k, snap.slotsBySource[CapabilitySource(k)]); err != nil {
				return err
			}
		}
	}

	if len(snap.slotsByRuntime) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_slots_by_runtime gauge"); err != nil {
			return err
		}
		keys := make([]runtimeIsolationKey, 0, len(snap.slotsByRuntime))
		for k := range snap.slotsByRuntime {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].runtime != keys[j].runtime {
				return keys[i].runtime < keys[j].runtime
			}
			return keys[i].iso < keys[j].iso
		})
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_slots_by_runtime{runtime_kind=%q,isolation_profile=%q} %d\n", string(k.runtime), string(k.iso), snap.slotsByRuntime[k]); err != nil {
				return err
			}
		}
	}

	if len(snap.workspacesByStorage) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_workspaces_by_storage gauge"); err != nil {
			return err
		}
		keys := make([]storageSyncKey, 0, len(snap.workspacesByStorage))
		for k := range snap.workspacesByStorage {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].backend != keys[j].backend {
				return keys[i].backend < keys[j].backend
			}
			return keys[i].sync < keys[j].sync
		})
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_workspaces_by_storage{storage_backend=%q,sync_state=%q} %d\n", string(k.backend), string(k.sync), snap.workspacesByStorage[k]); err != nil {
				return err
			}
		}
	}

	if len(snap.projectedMountsByMode) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_projected_mounts gauge"); err != nil {
			return err
		}
		keys := make([]string, 0, len(snap.projectedMountsByMode))
		for k := range snap.projectedMountsByMode {
			keys = append(keys, string(k))
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_projected_mounts{mount_mode=%q} %d\n", k, snap.projectedMountsByMode[ProjectedMountMode(k)]); err != nil {
				return err
			}
		}
	}

	if len(snap.activeExecJobs) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_active_exec_jobs gauge"); err != nil {
			return err
		}
		keys := make([]string, 0, len(snap.activeExecJobs))
		for k := range snap.activeExecJobs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_active_exec_jobs{surface=%q} %d\n", k, snap.activeExecJobs[k]); err != nil {
				return err
			}
		}
	}

	if len(snap.activeSessions) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_active_sessions gauge"); err != nil {
			return err
		}
		keys := make([]string, 0, len(snap.activeSessions))
		for k := range snap.activeSessions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_active_sessions{kind=%q} %d\n", k, snap.activeSessions[k]); err != nil {
				return err
			}
		}
	}

	if len(snap.securityBlocksObserved) > 0 {
		if _, err := fmt.Fprintln(w, "# TYPE sandbox_fleet_security_blocks_observed gauge"); err != nil {
			return err
		}
		keys := make([]string, 0, len(snap.securityBlocksObserved))
		for k := range snap.securityBlocksObserved {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "sandbox_fleet_security_blocks_observed{kind=%q} %d\n", k, snap.securityBlocksObserved[k]); err != nil {
				return err
			}
		}
	}

	if snap.snapshotsAvailable {
		if _, err := fmt.Fprintf(w, "# TYPE sandbox_fleet_snapshots_total gauge\nsandbox_fleet_snapshots_total %d\n", snap.snapshotsTotal); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "# TYPE sandbox_fleet_snapshot_bytes_total gauge\nsandbox_fleet_snapshot_bytes_total %d\n", snap.snapshotBytesTotal); err != nil {
			return err
		}
	}
	return nil
}

func sortedStringKeys(m map[string]uint64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
