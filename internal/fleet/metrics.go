package fleet

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Metrics maintains strictly low-cardinality in-process operational counters
// and gauges for the Fleet Console (Tier 3 data boundary in ADR 0059).
//
// High-cardinality labels (tenant_id/hash, workspace_id/hash, slot_id,
// operation_id, raw error text, arbitrary custom capability names) are
// structurally impossible to emit through this collector.
type Metrics struct {
	droppedEvents atomic.Uint64 // lock-free so NotifyChange never blocks on I/O

	mu                sync.RWMutex
	clock             func() time.Time
	staleAfter        time.Duration
	lastOldestAsOf    time.Time
	lastSyncFailed    bool
	syncTotal         map[string]uint64
	httpOutcomeTotal  map[string]uint64
	freshness         Freshness
	completeness      Completeness
	workspacesByState map[WorkspaceState]int
	workspacesByIso   map[IsolationProfile]int
	slotsByCapKind    map[CapabilityKind]int
	quarantinedTotal  int
	sourcesAvailable  int
	sourcesExpected   int
}

// NewMetrics constructs a closed-vocabulary Fleet metrics collector.
func NewMetrics() *Metrics {
	return &Metrics{
		clock:             time.Now,
		staleAfter:        defaultStaleAfter,
		syncTotal:         make(map[string]uint64),
		httpOutcomeTotal:  make(map[string]uint64),
		freshness:         FreshnessStale,
		completeness:      CompletenessPartial,
		workspacesByState: make(map[WorkspaceState]int),
		workspacesByIso:   make(map[IsolationProfile]int),
		slotsByCapKind:    make(map[CapabilityKind]int),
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

type metricsSnapshot struct {
	droppedEvents     uint64
	sourcesExpected   int
	sourcesAvailable  int
	quarantinedTotal  int
	freshness         Freshness
	completeness      Completeness
	syncTotal         map[string]uint64
	workspacesByState map[WorkspaceState]int
	workspacesByIso   map[IsolationProfile]int
	slotsByCapKind    map[CapabilityKind]int
	httpOutcomeTotal  map[string]uint64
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

	return metricsSnapshot{
		droppedEvents:     m.droppedEvents.Load(),
		sourcesExpected:   m.sourcesExpected,
		sourcesAvailable:  m.sourcesAvailable,
		quarantinedTotal:  m.quarantinedTotal,
		freshness:         freshness,
		completeness:      m.completeness,
		syncTotal:         syncCopy,
		workspacesByState: stateCopy,
		workspacesByIso:   isoCopy,
		slotsByCapKind:    capCopy,
		httpOutcomeTotal:  httpCopy,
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
