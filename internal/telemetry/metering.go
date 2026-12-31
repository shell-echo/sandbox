package telemetry

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// PlatformMetricsRecorder exports strictly low-cardinality Prometheus metrics
// for workspace/slot lifecycle, hibernation, quotas, and live connections.
// High-cardinality identifiers (tenant_id, principal_id, workspace_id, slot_id)
// are NEVER placed into Prometheus metric names or labels.
type PlatformMetricsRecorder struct {
	mu               sync.Mutex
	activeWorkspaces int64
	activeSlots      map[string]int64
	hibernations     map[string]int64
	quotaRejections  map[string]int64
	liveConnections  map[string]int64
}

func NewPlatformMetricsRecorder() *PlatformMetricsRecorder {
	return &PlatformMetricsRecorder{
		activeSlots:     make(map[string]int64),
		hibernations:    make(map[string]int64),
		quotaRejections: make(map[string]int64),
		liveConnections: make(map[string]int64),
	}
}

func (r *PlatformMetricsRecorder) AddActiveWorkspaces(delta int64) {
	r.mu.Lock()
	r.activeWorkspaces += delta
	if r.activeWorkspaces < 0 {
		r.activeWorkspaces = 0
	}
	r.mu.Unlock()
}

func (r *PlatformMetricsRecorder) AddActiveSlot(capability, isolationProfile string, delta int64) {
	capLabel := sanitizeAllowlist(capability, []string{"coding", "coding-dev", "coding-data", "browser", "desktop", "full", "vscode", "jupyter"}, "custom")
	isoLabel := sanitizeAllowlist(isolationProfile, []string{"standard", "hardened", "microvm"}, "standard")
	key := fmt.Sprintf(`capability=%q,isolation_profile=%q`, capLabel, isoLabel)
	r.mu.Lock()
	r.activeSlots[key] += delta
	if r.activeSlots[key] < 0 {
		r.activeSlots[key] = 0
	}
	r.mu.Unlock()
}

func (r *PlatformMetricsRecorder) RecordHibernation(operation, outcome string) {
	op := sanitizeAllowlist(operation, []string{"hibernate", "hydrate"}, "other")
	out := sanitizeAllowlist(outcome, []string{"ok", "error", "stale"}, "error")
	key := fmt.Sprintf(`operation=%q,outcome=%q`, op, out)
	r.mu.Lock()
	r.hibernations[key]++
	r.mu.Unlock()
}

func (r *PlatformMetricsRecorder) RecordQuotaRejection(tier, resource string) {
	t := sanitizeAllowlist(tier, []string{"cluster", "tenant", "principal", "workspace"}, "other")
	res := sanitizeAllowlist(resource, []string{"workspaces", "nano_cpus", "memory_bytes", "gui_slots", "storage_bytes", "egress_bytes_per_sec"}, "other")
	key := fmt.Sprintf(`tier=%q,resource=%q`, t, res)
	r.mu.Lock()
	r.quotaRejections[key]++
	r.mu.Unlock()
}

func (r *PlatformMetricsRecorder) AddLiveConnection(protocol string, delta int64) {
	p := sanitizeAllowlist(protocol, []string{"product-rfb.v1", "product-terminal.v1", "product-desktop.v1", "product-browser-live.v1"}, "other")
	key := fmt.Sprintf(`protocol=%q`, p)
	r.mu.Lock()
	r.liveConnections[key] += delta
	if r.liveConnections[key] < 0 {
		r.liveConnections[key] = 0
	}
	r.mu.Unlock()
}

// WritePrometheus writes deterministic Prometheus text exposition with fixed
// low-cardinality labels.
func (r *PlatformMetricsRecorder) WritePrometheus(w io.Writer) error {
	if r == nil || w == nil {
		return ErrInvalidMetric
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := fmt.Fprintf(w, "# TYPE sandbox_workspaces_active gauge\nsandbox_workspaces_active %d\n", r.activeWorkspaces); err != nil {
		return err
	}
	writeMap := func(name, typ string, m map[string]int64) error {
		if len(m) == 0 {
			return nil
		}
		if _, err := fmt.Fprintf(w, "# TYPE %s %s\n", name, typ); err != nil {
			return err
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "%s{%s} %d\n", name, k, m[k]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := writeMap("sandbox_slots_active", "gauge", r.activeSlots); err != nil {
		return err
	}
	if err := writeMap("sandbox_hibernations_total", "counter", r.hibernations); err != nil {
		return err
	}
	if err := writeMap("sandbox_quota_rejections_total", "counter", r.quotaRejections); err != nil {
		return err
	}
	return writeMap("sandbox_live_connections_active", "gauge", r.liveConnections)
}

func sanitizeAllowlist(raw string, allowed []string, fallback string) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if slices.Contains(allowed, norm) {
		return norm
	}
	return fallback
}

// --- Append-Only Idempotent Tenant Usage Metering Sink ---

var (
	ErrInvalidUsageEvent   = errors.New("invalid usage metering event")
	ErrMeterBufferFull     = errors.New("usage metering buffer capacity exceeded")
	ErrMeterStoreCorrupted = errors.New("usage metering WAL store corrupted or unsafe")
)

// UsageEvent is a tenant-scoped, idempotently keyed billing/chargeback record
// kept strictly separate from low-cardinality Prometheus metrics.
type UsageEvent struct {
	EventID             string    `json:"event_id"`
	IdempotencyKey      string    `json:"idempotency_key"`
	TenantID            string    `json:"tenant_id"`
	PrincipalID         string    `json:"principal_id"`
	WorkspaceID         string    `json:"workspace_id"`
	WorkspaceGeneration uint64    `json:"workspace_generation"`
	WindowStart         time.Time `json:"window_start"`
	WindowEnd           time.Time `json:"window_end"`
	CPUCoreSeconds      float64   `json:"cpu_core_seconds"`
	MemoryGiBSeconds    float64   `json:"memory_gib_seconds"`
	GUISlotSeconds      float64   `json:"gui_slot_seconds"`
	StorageBytes        int64     `json:"storage_bytes"`
	EgressBytes         int64     `json:"egress_bytes"`
}

func (e UsageEvent) Validate() error {
	if e.EventID == "" || e.IdempotencyKey == "" || e.TenantID == "" || e.WorkspaceID == "" || e.WorkspaceGeneration == 0 {
		return fmt.Errorf("%w: event_id, idempotency_key, tenant_id, workspace_id, and workspace_generation are required", ErrInvalidUsageEvent)
	}
	if e.WindowStart.IsZero() || e.WindowEnd.Before(e.WindowStart) {
		return fmt.Errorf("%w: invalid usage time window", ErrInvalidUsageEvent)
	}
	if math.IsNaN(e.CPUCoreSeconds) || math.IsInf(e.CPUCoreSeconds, 0) ||
		math.IsNaN(e.MemoryGiBSeconds) || math.IsInf(e.MemoryGiBSeconds, 0) ||
		math.IsNaN(e.GUISlotSeconds) || math.IsInf(e.GUISlotSeconds, 0) {
		return fmt.Errorf("%w: usage durations must be finite numbers", ErrInvalidUsageEvent)
	}
	if e.CPUCoreSeconds < 0 || e.MemoryGiBSeconds < 0 || e.GUISlotSeconds < 0 || e.StorageBytes < 0 || e.EgressBytes < 0 {
		return fmt.Errorf("%w: usage values must be non-negative", ErrInvalidUsageEvent)
	}
	return nil
}

type usageDedupeKey struct {
	tenantID            string
	workspaceID         string
	workspaceGeneration uint64
	idempotencyKey      string
}

// TenantUsageSummary aggregates metered usage per tenant_id.
type TenantUsageSummary struct {
	TenantID         string
	EventCount       int
	CPUCoreSeconds   float64
	MemoryGiBSeconds float64
	GUISlotSeconds   float64
	MaxStorageBytes  int64
	EgressBytes      int64
	Overflow         bool
}

// UsageMeter is a thread-safe, deduplicated append-only usage metering collector.
// Idempotency keys are scoped by (tenant_id, workspace_id, workspace_generation,
// idempotency_key) and never silently evicted from unacknowledged events
// (failing closed with ErrMeterBufferFull when pending capacity is reached).
// Use OpenUsageMeter with a FilePath for crash-safe WAL persistence, cursor
// export (ReadAfter), and post-acknowledgement compaction (AcknowledgeUpTo).
type UsageMeter struct {
	mu            sync.Mutex
	maxSize       int
	maxDedupeKeys int
	clock         func() time.Time
	filePath      string
	file          *os.File
	lockFile      *os.File
	fileSize      int64
	broken        bool
	storeHealthy  bool
	closed        bool
	lastSeq       uint64
	ackedSeq      uint64
	seen          map[usageDedupeKey]uint64 // key -> seq when recorded
	seenOrder     []usageDedupeKey
	records       []MeteredRecord
}

func NewUsageMeter(maxEvents int) *UsageMeter {
	if maxEvents <= 0 {
		maxEvents = 10000
	}
	return &UsageMeter{
		maxSize:       maxEvents,
		maxDedupeKeys: max(maxEvents*4, 16384),
		clock:         func() time.Time { return time.Now().UTC() },
		storeHealthy:  true,
		seen:          make(map[usageDedupeKey]uint64),
	}
}

// Record appends ev if its tenant-scoped deduplication key has not yet been
// recorded. Returns accepted=false on idempotent duplicate replay.
func (m *UsageMeter) Record(ev UsageEvent) (accepted bool, err error) {
	if err := ev.Validate(); err != nil {
		return false, err
	}
	key := usageDedupeKey{
		tenantID:            ev.TenantID,
		workspaceID:         ev.WorkspaceID,
		workspaceGeneration: ev.WorkspaceGeneration,
		idempotencyKey:      ev.IdempotencyKey,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false, fmt.Errorf("%w: usage meter is closed", ErrMeterStoreCorrupted)
	}
	if m.broken {
		return false, fmt.Errorf("%w: usage WAL is faulted; reopen required before further writes", ErrMeterStoreCorrupted)
	}
	if _, dup := m.seen[key]; dup {
		return false, nil
	}
	if len(m.records) >= m.maxSize {
		return false, ErrMeterBufferFull
	}
	if m.lastSeq == math.MaxUint64 {
		return false, fmt.Errorf("%w: usage sequence number overflow", ErrMeterStoreCorrupted)
	}

	nextSeq := m.lastSeq + 1
	rec := MeteredRecord{
		Seq:        nextSeq,
		RecordedAt: m.clock().UTC(),
		Event:      ev,
	}
	if m.file != nil {
		if err := m.appendWALEventLocked(rec); err != nil {
			m.storeHealthy = false
			return false, err
		}
		m.storeHealthy = true
	}
	m.lastSeq = nextSeq
	m.seen[key] = nextSeq
	m.seenOrder = append(m.seenOrder, key)
	m.records = append(m.records, rec)
	return true, nil
}

// SummarizeByTenant returns aggregated infrastructure consumption metrics
// strictly scoped to tenantID across currently retained unacknowledged records.
func (m *UsageMeter) SummarizeByTenant(tenantID string) TenantUsageSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	sum := TenantUsageSummary{TenantID: tenantID}
	for _, rec := range m.records {
		ev := rec.Event
		if ev.TenantID != tenantID {
			continue
		}
		sum.EventCount++
		sum.CPUCoreSeconds += ev.CPUCoreSeconds
		sum.MemoryGiBSeconds += ev.MemoryGiBSeconds
		sum.GUISlotSeconds += ev.GUISlotSeconds
		if math.IsInf(sum.CPUCoreSeconds, 0) || math.IsInf(sum.MemoryGiBSeconds, 0) || math.IsInf(sum.GUISlotSeconds, 0) {
			sum.Overflow = true
		}
		if ev.StorageBytes > sum.MaxStorageBytes {
			sum.MaxStorageBytes = ev.StorageBytes
		}
		if ev.EgressBytes > math.MaxInt64-sum.EgressBytes {
			sum.Overflow = true
			sum.EgressBytes = math.MaxInt64
		} else {
			sum.EgressBytes += ev.EgressBytes
		}
	}
	return sum
}
