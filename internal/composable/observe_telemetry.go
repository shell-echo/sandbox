package composable

import (
	"container/list"
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"weak"

	"github.com/shell-echo/sandbox/instance"
)

const (
	maxObservedCatalogCapabilities   = 128
	maxFileSecurityTrackedWorkspaces = 1024
)

// ObservedSlotResourceStats captures sanitized, bounded per-slot CPU, memory,
// and PID utilization sampled via an optional read-only observer.
type ObservedSlotResourceStats struct {
	Available        bool
	CPUPercent       float64
	MemoryUsedBytes  int64
	MemoryLimitBytes int64
	PIDsUsed         int64
	PIDsLimit        int64
	SampledAt        time.Time
}

// ObservedSlotSessionInfo captures active Live, Gateway, Recording, and
// ControlLease state attached to a single slot. ControlHolder holds the raw
// subject and MUST be HMAC-redacted before crossing external boundaries.
type ObservedSlotSessionInfo struct {
	ActiveLiveConns     int
	ActiveGatewayConns  int
	ActiveRecordings    int
	ControlLeaseActive  bool
	ControlFence        uint64
	ControlHolder       string
	ControlLeaseExpires time.Time
}

// ObservedSessionTotals summarizes active sessions and exclusive ControlLeases
// across all composable slots.
type ObservedSessionTotals struct {
	ActiveLiveConns    int
	ActiveTerminal     int
	ActiveRFB          int
	ActiveWebRTC       int
	ActiveControlLease int
	ActiveGatewayGrant int
	ActiveGatewayConns int
	ActiveRecordings   int
}

// ObservedStorageSummary captures sanitized workspace storage backend, cloud
// sync posture, tier presence, and snapshot aggregates (zero host paths, bucket
// names, or object keys).
type ObservedStorageSummary struct {
	Backend        string
	SyncState      string
	DirtyPending   bool
	Generation     uint64
	ETagShort      string
	Tier1Tmpfs     bool
	Tier2Local     bool
	Tier3Cloud     bool
	LastSyncAt     time.Time
	SnapshotCount  int
	SnapshotBytes  int64
	LatestSnapshot time.Time
}

// ObservedNetworkSummary captures sanitized workspace network mode, policy
// reference, and closed-enum egress decision counts (never raw Host/SNI/IPs).
type ObservedNetworkSummary struct {
	Mode              string
	PolicyRef         string
	Allowed           int64
	Denied            int64
	QuotaExceeded     int64
	Revoked           int64
	Errors            int64
	LastBlockedReason string
	LastBlockedAt     time.Time
}

// ObservedExecJobSummary is a strictly sanitized summary of one asynchronous
// workspace exec job (zero command, cwd, env, output chunks, client_call_id, or
// diagnostic error strings).
type ObservedExecJobSummary struct {
	JobID       string
	SlotID      string
	Capability  string
	State       instance.ExecJobState
	ExitCode    *int
	OutputBytes int
	StartedAt   time.Time
	FinishedAt  *time.Time
}

// ObservedExecJobTotals aggregates async exec job counts by closed state.
type ObservedExecJobTotals struct {
	Active       int
	Exited       int
	TimedOut     int
	IdleTimedOut int
	Cancelled    int
	Failed       int
	Reaped       int
}

// ObservedFileSecuritySummary tracks file/archive transfer ops, transferred
// bytes, projected mount sync status, and blocked file security violations.
type ObservedFileSecuritySummary struct {
	ReadOps              int64
	WriteOps             int64
	DeleteOps            int64
	ArchivePackOps       int64
	ArchiveExtractOps    int64
	BytesRx              int64
	BytesTx              int64
	SymlinkBlocked       int64
	PathTraversalBlocked int64
	PermissionDenied     int64
	SizeLimitBlocked     int64
	ArchiveRejected      int64
	ProjectedSyncOps     int64
	ProjectedSyncErrors  int64
	ProjectedReadOnly    bool
	ProjectedFileCount   int
	LastProjectedSyncAt  time.Time
}

// Add accumulates numeric counters from other into s.
func (s *ObservedFileSecuritySummary) Add(other ObservedFileSecuritySummary) {
	if s == nil {
		return
	}
	s.ReadOps += other.ReadOps
	s.WriteOps += other.WriteOps
	s.DeleteOps += other.DeleteOps
	s.ArchivePackOps += other.ArchivePackOps
	s.ArchiveExtractOps += other.ArchiveExtractOps
	s.BytesRx += other.BytesRx
	s.BytesTx += other.BytesTx
	s.SymlinkBlocked += other.SymlinkBlocked
	s.PathTraversalBlocked += other.PathTraversalBlocked
	s.PermissionDenied += other.PermissionDenied
	s.SizeLimitBlocked += other.SizeLimitBlocked
	s.ArchiveRejected += other.ArchiveRejected
	s.ProjectedSyncOps += other.ProjectedSyncOps
	s.ProjectedSyncErrors += other.ProjectedSyncErrors
}

// ObservedCatalogCapability describes one compiled capability entry in the
// active Registry snapshot (zero container images, commands, or env secrets).
type ObservedCatalogCapability struct {
	ID                  string
	Source              string
	Version             string
	Category            string
	AdapterKind         string
	Enabled             bool
	WorkspaceMountMode  string
	SpecDigestShort     string
	WarmMaxIdle         int
	MemoryBytes         int64
	NanoCPUs            int64
	PidsLimit           int64
	ProjectedTmpfsBytes int64
}

// ObservedCatalogSummary summarizes the compiled Capability Registry and
// SIGHUP reload revision.
type ObservedCatalogSummary struct {
	Revision     uint64
	LastReloadAt time.Time
	BuiltinTotal int
	PluginTotal  int
	EnabledTotal int
	Capabilities []ObservedCatalogCapability
}

// ObservedSnapshotTotals aggregates immutable workspace snapshot counts and
// bytes without exposing snapshot names, descriptions, or host storage paths.
type ObservedSnapshotTotals struct {
	Available          bool
	TotalCount         int
	TotalArchiveBytes  int64
	TotalExpandedBytes int64
	EncryptedCount     int
	PinnedCount        int
	LatestSnapshotAt   time.Time
}

// SlotStatsObserver is a focused dependency-inverted read-only port supplying
// cached per-slot resource stats without coupling composable to runtime drivers.
// Implementations are invoked strictly outside Store.RLock and Manager.mu.
type SlotStatsObserver interface {
	ObserveSlotStats(ctx context.Context, slotIDs []string) map[string]ObservedSlotResourceStats
}

// SessionTelemetryObserver is a focused dependency-inverted read-only port
// supplying Live, Gateway, and Recording session counts and active ControlLease
// snapshots without coupling composable root to live/gateway/recording packages.
// Invoked strictly outside Store.RLock and Manager.mu.
type SessionTelemetryObserver interface {
	ObserveSessions(ctx context.Context) (totals ObservedSessionTotals, bySlot map[string]ObservedSlotSessionInfo, grantsByWorkspace map[string]int)
}

// WorkspaceStorageObserver is a focused dependency-inverted read-only port
// supplying workspace backend and cloud-sync state without coupling composable
// root to storage/workspace. Invoked strictly outside Store.RLock and Manager.mu.
type WorkspaceStorageObserver interface {
	ObserveWorkspaceStorage(ctx context.Context, tenantID, workspaceID, sessionID string) ObservedStorageSummary
}

// FileSecurityMetricsSink is an optional low-cardinality metrics sink matching
// internal/telemetry.RuntimeMetricsRecorder without importing internal/telemetry.
type FileSecurityMetricsSink interface {
	RecordFileOp(surface, operation, targetRoot, result string)
	AddFileTransferBytes(surface, kind, direction string, n int64)
	RecordSecurityBlock(surface, kind string)
	RecordProjectedSync(surface, mode, result string)
}

type fileSecurityLRUEntry struct {
	key     string
	summary ObservedFileSecuritySummary
}

// fileSecurityTracker maintains bounded (LRU <= 1024) per-workspace file
// transfer & security counters plus cumulative manager totals.
type fileSecurityTracker struct {
	mu      sync.Mutex
	cap     int
	totals  ObservedFileSecuritySummary
	lru     *list.List
	entries map[string]*list.Element
}

func newFileSecurityTracker(capacity int) *fileSecurityTracker {
	if capacity <= 0 {
		capacity = maxFileSecurityTrackedWorkspaces
	}
	return &fileSecurityTracker{
		cap:     capacity,
		lru:     list.New(),
		entries: make(map[string]*list.Element),
	}
}

func (t *fileSecurityTracker) getOrCreateLocked(wsKey string) *fileSecurityLRUEntry {
	if elem, ok := t.entries[wsKey]; ok {
		t.lru.MoveToFront(elem)
		return elem.Value.(*fileSecurityLRUEntry)
	}
	for t.lru.Len() >= t.cap {
		back := t.lru.Back()
		if back == nil {
			break
		}
		evicted := t.lru.Remove(back).(*fileSecurityLRUEntry)
		delete(t.entries, evicted.key)
	}
	entry := &fileSecurityLRUEntry{key: wsKey}
	elem := t.lru.PushFront(entry)
	t.entries[wsKey] = elem
	return entry
}

func (t *fileSecurityTracker) recordFileOp(wsKey, operation string, bytesRx, bytesTx int64, err error) (resultLabel, blockKind string) {
	resultLabel, blockKind = classifyFileOpError(err)

	t.mu.Lock()
	defer t.mu.Unlock()

	apply := func(dst *ObservedFileSecuritySummary) {
		switch operation {
		case "read":
			dst.ReadOps++
		case "write":
			dst.WriteOps++
		case "delete":
			dst.DeleteOps++
		case "archive_pack":
			dst.ArchivePackOps++
		case "archive_extract":
			dst.ArchiveExtractOps++
		}
		if bytesRx > 0 {
			dst.BytesRx += bytesRx
		}
		if bytesTx > 0 {
			dst.BytesTx += bytesTx
		}
		switch blockKind {
		case "symlink_blocked":
			dst.SymlinkBlocked++
		case "path_traversal_blocked":
			dst.PathTraversalBlocked++
		case "permission_denied":
			dst.PermissionDenied++
		case "size_limit_blocked":
			dst.SizeLimitBlocked++
		case "archive_rejected":
			dst.ArchiveRejected++
		}
	}

	apply(&t.totals)
	if wsKey != "" {
		entry := t.getOrCreateLocked(wsKey)
		apply(&entry.summary)
	}
	return resultLabel, blockKind
}

func (t *fileSecurityTracker) recordProjectedSync(wsKey string, readOnly bool, fileCount int, at time.Time, err error) (resultLabel, blockKind string) {
	resultLabel, blockKind = classifyFileOpError(err)
	if err == nil {
		resultLabel = "ok"
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.totals.ProjectedSyncOps++
	if err != nil {
		t.totals.ProjectedSyncErrors++
	}
	switch blockKind {
	case "symlink_blocked":
		t.totals.SymlinkBlocked++
	case "path_traversal_blocked":
		t.totals.PathTraversalBlocked++
	case "permission_denied":
		t.totals.PermissionDenied++
	case "size_limit_blocked":
		t.totals.SizeLimitBlocked++
	case "archive_rejected":
		t.totals.ArchiveRejected++
	}

	if wsKey != "" {
		entry := t.getOrCreateLocked(wsKey)
		entry.summary.ProjectedSyncOps++
		if err != nil {
			entry.summary.ProjectedSyncErrors++
		} else {
			entry.summary.ProjectedReadOnly = readOnly
			if fileCount >= 0 {
				entry.summary.ProjectedFileCount = fileCount
			}
			entry.summary.LastProjectedSyncAt = at.UTC()
		}
		switch blockKind {
		case "symlink_blocked":
			entry.summary.SymlinkBlocked++
		case "path_traversal_blocked":
			entry.summary.PathTraversalBlocked++
		case "permission_denied":
			entry.summary.PermissionDenied++
		case "size_limit_blocked":
			entry.summary.SizeLimitBlocked++
		case "archive_rejected":
			entry.summary.ArchiveRejected++
		}
	}
	return resultLabel, blockKind
}

func (t *fileSecurityTracker) clearWorkspace(wsKey string) {
	if wsKey == "" {
		return
	}
	t.mu.Lock()
	if elem, ok := t.entries[wsKey]; ok {
		t.lru.Remove(elem)
		delete(t.entries, wsKey)
	}
	t.mu.Unlock()
}

func (t *fileSecurityTracker) snapshot() (ObservedFileSecuritySummary, map[string]ObservedFileSecuritySummary) {
	t.mu.Lock()
	defer t.mu.Unlock()
	byWS := make(map[string]ObservedFileSecuritySummary, len(t.entries))
	for k, elem := range t.entries {
		byWS[k] = elem.Value.(*fileSecurityLRUEntry).summary
	}
	return t.totals, byWS
}

func classifyFileOpError(err error) (resultLabel, blockKind string) {
	if err == nil {
		return "ok", ""
	}
	switch {
	case errors.Is(err, instance.ErrFileSymlinkBlocked):
		return "symlink_blocked", "symlink_blocked"
	case errors.Is(err, instance.ErrFilePathInvalid):
		return "path_traversal_blocked", "path_traversal_blocked"
	case errors.Is(err, instance.ErrFilePermissionDenied):
		return "permission_denied", "permission_denied"
	case errors.Is(err, instance.ErrFileTooLarge):
		return "too_large", "size_limit_blocked"
	case errors.Is(err, instance.ErrArchiveInvalid):
		return "invalid_archive", "archive_rejected"
	case errors.Is(err, instance.ErrFileNotFound):
		return "not_found", ""
	default:
		return "error", ""
	}
}

type execJobMetricsSink interface {
	AddExecJobsActive(runtimeKind, surface string, delta int64)
	RecordExecJob(runtimeKind, surface, outcome string, duration time.Duration)
}

type catalogMetricsSink interface {
	RecordCapabilityReload(result string)
	SetCapabilitiesLoaded(source string, enabled bool, count int64)
}

// managerTelemetryState holds additive read-only observation hooks and bounded
// telemetry counters associated with one *Manager via weak.Pointer + GC cleanup
// so Manager struct layout in workspace.go remains untouched and leak-free.
type managerTelemetryState struct {
	mu               sync.RWMutex
	runtimeKind      string
	isolationProfile string
	statsObs         SlotStatsObserver
	sessionObs       SessionTelemetryObserver
	storageObs       WorkspaceStorageObserver
	fileMetricsSink  FileSecurityMetricsSink
	fileTracker      *fileSecurityTracker
	lastRegistry     *Registry
	catalogRevision  uint64
	lastReloadAt     time.Time
}

var (
	telemetryRegistryMu sync.RWMutex
	telemetryRegistry   = make(map[weak.Pointer[Manager]]*managerTelemetryState)
)

func getManagerTelemetry(m *Manager, create bool) *managerTelemetryState {
	if m == nil {
		return nil
	}
	wp := weak.Make(m)
	telemetryRegistryMu.RLock()
	st := telemetryRegistry[wp]
	telemetryRegistryMu.RUnlock()
	if st != nil || !create {
		return st
	}

	telemetryRegistryMu.Lock()
	if existing := telemetryRegistry[wp]; existing != nil {
		telemetryRegistryMu.Unlock()
		return existing
	}
	st = &managerTelemetryState{
		fileTracker: newFileSecurityTracker(maxFileSecurityTrackedWorkspaces),
	}
	telemetryRegistry[wp] = st
	telemetryRegistryMu.Unlock()

	runtime.AddCleanup(m, func(key weak.Pointer[Manager]) {
		telemetryRegistryMu.Lock()
		delete(telemetryRegistry, key)
		telemetryRegistryMu.Unlock()
	}, wp)
	return st
}

func normalizeManagerIsolationProfile(profile string) string {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "":
		return "standard"
	case "standard", "hardened", "microvm", "unknown":
		return strings.ToLower(strings.TrimSpace(profile))
	default:
		return "unknown"
	}
}

func normalizeManagerRuntimeKind(kind string) string {
	return string(instance.NormalizeRuntimeKind(kind))
}

// WithRuntimeKind records the active runtime driver kind for low-cardinality
// Prometheus exec/runtime metrics without importing runtime driver packages.
func WithRuntimeKind(kind string) ManagerOption {
	return func(m *Manager) {
		if m == nil {
			return
		}
		st := getManagerTelemetry(m, true)
		st.mu.Lock()
		st.runtimeKind = normalizeManagerRuntimeKind(kind)
		st.mu.Unlock()
	}
}

func (m *Manager) effectiveRuntimeKind() string {
	st := getManagerTelemetry(m, false)
	if st == nil {
		return string(instance.RuntimeKindUnknown)
	}
	st.mu.RLock()
	rk := st.runtimeKind
	st.mu.RUnlock()
	if rk == "" {
		return string(instance.RuntimeKindUnknown)
	}
	return rk
}

func (m *Manager) recordExecJobStarted() {
	st := getManagerTelemetry(m, false)
	if st == nil {
		return
	}
	st.mu.RLock()
	sink := st.fileMetricsSink
	rk := st.runtimeKind
	st.mu.RUnlock()
	if rk == "" {
		rk = string(instance.RuntimeKindUnknown)
	}
	if execSink, ok := sink.(execJobMetricsSink); ok && execSink != nil {
		execSink.AddExecJobsActive(rk, "composable", 1)
	}
}

func (m *Manager) recordExecJobFinished(state instance.ExecJobState, exitCode *int, duration time.Duration) {
	st := getManagerTelemetry(m, false)
	if st == nil {
		return
	}
	st.mu.RLock()
	sink := st.fileMetricsSink
	rk := st.runtimeKind
	st.mu.RUnlock()
	if rk == "" {
		rk = string(instance.RuntimeKindUnknown)
	}
	execSink, ok := sink.(execJobMetricsSink)
	if !ok || execSink == nil {
		return
	}
	execSink.AddExecJobsActive(rk, "composable", -1)
	outcome := "failed"
	switch state {
	case instance.ExecJobExited:
		if exitCode != nil && *exitCode == 0 {
			outcome = "exited_ok"
		} else {
			outcome = "exited_nonzero"
		}
	case instance.ExecJobTimedOut:
		outcome = "timed_out"
	case instance.ExecJobIdleTimedOut:
		outcome = "idle_timed_out"
	case instance.ExecJobCancelled:
		outcome = "cancelled"
	default:
		outcome = "failed"
	}
	execSink.RecordExecJob(rk, "composable", outcome, duration)
}

func (m *Manager) setIsolationProfile(profile string) {
	if m == nil {
		return
	}
	st := getManagerTelemetry(m, true)
	st.mu.Lock()
	st.isolationProfile = normalizeManagerIsolationProfile(profile)
	st.mu.Unlock()
}

func (m *Manager) effectiveIsolationProfile() string {
	st := getManagerTelemetry(m, false)
	if st == nil {
		return "standard"
	}
	st.mu.RLock()
	p := st.isolationProfile
	st.mu.RUnlock()
	if p == "" {
		return "standard"
	}
	return p
}

// WithSlotStatsObserver registers an optional read-only per-slot resource stats observer.
func WithSlotStatsObserver(obs SlotStatsObserver) ManagerOption {
	return func(m *Manager) {
		m.SetSlotStatsObserver(obs)
	}
}

// SetSlotStatsObserver sets or clears the optional read-only per-slot resource stats observer.
func (m *Manager) SetSlotStatsObserver(obs SlotStatsObserver) {
	if m == nil {
		return
	}
	st := getManagerTelemetry(m, true)
	st.mu.Lock()
	st.statsObs = obs
	st.mu.Unlock()
}

// WithSessionTelemetryObserver registers an optional read-only Live/Gateway/Recording observer.
func WithSessionTelemetryObserver(obs SessionTelemetryObserver) ManagerOption {
	return func(m *Manager) {
		m.SetSessionTelemetryObserver(obs)
	}
}

// SetSessionTelemetryObserver sets or clears the optional Live/Gateway/Recording observer.
func (m *Manager) SetSessionTelemetryObserver(obs SessionTelemetryObserver) {
	if m == nil {
		return
	}
	st := getManagerTelemetry(m, true)
	st.mu.Lock()
	st.sessionObs = obs
	st.mu.Unlock()
}

// WithWorkspaceStorageObserver registers an optional read-only workspace storage observer.
func WithWorkspaceStorageObserver(obs WorkspaceStorageObserver) ManagerOption {
	return func(m *Manager) {
		m.SetWorkspaceStorageObserver(obs)
	}
}

// SetWorkspaceStorageObserver sets or clears the optional workspace storage observer.
func (m *Manager) SetWorkspaceStorageObserver(obs WorkspaceStorageObserver) {
	if m == nil {
		return
	}
	st := getManagerTelemetry(m, true)
	st.mu.Lock()
	st.storageObs = obs
	st.mu.Unlock()
}

// WithFileSecurityMetricsSink registers an optional low-cardinality metrics sink
// for composable file transfer, projected mount sync, and security block counters.
func WithFileSecurityMetricsSink(sink FileSecurityMetricsSink) ManagerOption {
	return func(m *Manager) {
		m.SetFileSecurityMetricsSink(sink)
	}
}

// SetFileSecurityMetricsSink sets or clears the optional file security metrics sink.
func (m *Manager) SetFileSecurityMetricsSink(sink FileSecurityMetricsSink) {
	if m == nil {
		return
	}
	st := getManagerTelemetry(m, true)
	st.mu.Lock()
	st.fileMetricsSink = sink
	st.mu.Unlock()
}

// RecordCatalogReload records a successful Capability Registry reload timestamp
// and increments the catalog revision counter observed by monitoring planes.
func (m *Manager) RecordCatalogReload(at time.Time) {
	if m == nil {
		return
	}
	if at.IsZero() {
		at = m.clock().UTC()
	}
	reg := m.Registry()
	st := getManagerTelemetry(m, true)
	st.mu.Lock()
	st.catalogRevision++
	st.lastReloadAt = at.UTC()
	st.lastRegistry = reg
	sink := st.fileMetricsSink
	st.mu.Unlock()

	if catSink, ok := sink.(catalogMetricsSink); ok && catSink != nil {
		catSink.RecordCapabilityReload("ok")
		if reg != nil {
			updateCapabilitiesLoadedMetrics(catSink, reg)
		}
	}
}

func updateCapabilitiesLoadedMetrics(sink catalogMetricsSink, reg *Registry) {
	if sink == nil || reg == nil {
		return
	}
	counts := map[string]map[bool]int64{
		"builtin": {true: 0, false: 0},
		"plugin":  {true: 0, false: 0},
		"block":   {true: 0, false: 0},
		"config":  {true: 0, false: 0},
	}
	for _, spec := range reg.ListAll() {
		src := string(spec.Source)
		if src == "" {
			src = "builtin"
		}
		if _, ok := counts[src]; !ok {
			src = "config"
		}
		counts[src][spec.Enabled]++
	}
	for src, byEn := range counts {
		for en, n := range byEn {
			sink.SetCapabilitiesLoaded(src, en, n)
		}
	}
}

// RecordWorkspaceFileOp records a composable file or archive operation in the
// bounded per-workspace LRU tracker and forwards closed-enum counters to any
// attached FileSecurityMetricsSink.
func (m *Manager) RecordWorkspaceFileOp(tenantID, workspaceID, operation, targetRoot string, bytesRx, bytesTx int64, err error) {
	if m == nil {
		return
	}
	st := getManagerTelemetry(m, true)
	wsKey := ""
	if workspaceID != "" {
		wsKey = WorkspaceStoreKey(tenantID, workspaceID)
	}
	resLabel, blockKind := st.fileTracker.recordFileOp(wsKey, operation, bytesRx, bytesTx, err)

	st.mu.RLock()
	sink := st.fileMetricsSink
	st.mu.RUnlock()
	if sink == nil {
		return
	}
	sink.RecordFileOp("composable", operation, targetRoot, resLabel)
	kind := "file"
	if operation == "archive_pack" || operation == "archive_extract" {
		kind = "archive"
	}
	if bytesRx > 0 {
		sink.AddFileTransferBytes("composable", kind, "rx", bytesRx)
	}
	if bytesTx > 0 {
		sink.AddFileTransferBytes("composable", kind, "tx", bytesTx)
	}
	if blockKind != "" && blockKind != "size_limit_blocked" {
		sink.RecordSecurityBlock("composable", blockKind)
	}
}

// RecordWorkspaceProjectedSync records a projected mount sync event for a workspace.
func (m *Manager) RecordWorkspaceProjectedSync(tenantID, workspaceID string, readOnly bool, fileCount int, err error) {
	if m == nil {
		return
	}
	st := getManagerTelemetry(m, true)
	wsKey := ""
	if workspaceID != "" {
		wsKey = WorkspaceStoreKey(tenantID, workspaceID)
	}
	at := m.clock().UTC()
	resLabel, blockKind := st.fileTracker.recordProjectedSync(wsKey, readOnly, fileCount, at, err)

	st.mu.RLock()
	sink := st.fileMetricsSink
	st.mu.RUnlock()
	if sink == nil {
		return
	}
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	sink.RecordProjectedSync("composable", mode, resLabel)
	if blockKind != "" && blockKind != "size_limit_blocked" {
		sink.RecordSecurityBlock("composable", blockKind)
	}
}

// ClearWorkspaceTelemetry evicts per-workspace in-memory file/projected telemetry
// after workspace teardown.
func (m *Manager) ClearWorkspaceTelemetry(tenantID, workspaceID string) {
	st := getManagerTelemetry(m, false)
	if st == nil || workspaceID == "" {
		return
	}
	st.fileTracker.clearWorkspace(WorkspaceStoreKey(tenantID, workspaceID))
}

func (m *Manager) snapshotTelemetryObservers() (SlotStatsObserver, SessionTelemetryObserver, WorkspaceStorageObserver, ObservedFileSecuritySummary, map[string]ObservedFileSecuritySummary) {
	st := getManagerTelemetry(m, false)
	if st == nil {
		return nil, nil, nil, ObservedFileSecuritySummary{}, nil
	}
	st.mu.RLock()
	statsObs := st.statsObs
	sessionObs := st.sessionObs
	storageObs := st.storageObs
	tracker := st.fileTracker
	st.mu.RUnlock()

	var totalFS ObservedFileSecuritySummary
	var byWSFS map[string]ObservedFileSecuritySummary
	if tracker != nil {
		totalFS, byWSFS = tracker.snapshot()
	}
	return statsObs, sessionObs, storageObs, totalFS, byWSFS
}

func (m *Manager) observeCatalogSummary(reg *Registry, now time.Time) ObservedCatalogSummary {
	if reg == nil {
		return ObservedCatalogSummary{}
	}
	st := getManagerTelemetry(m, true)
	st.mu.Lock()
	if st.lastRegistry == nil {
		st.lastRegistry = reg
		if st.catalogRevision == 0 {
			st.catalogRevision = 1
		}
	} else if st.lastRegistry != reg {
		st.lastRegistry = reg
		st.catalogRevision++
		st.lastReloadAt = now.UTC()
	}
	rev := st.catalogRevision
	lastReload := st.lastReloadAt
	st.mu.Unlock()

	allSpecs := reg.ListAll()
	capLen := len(allSpecs)
	if capLen > maxObservedCatalogCapabilities {
		capLen = maxObservedCatalogCapabilities
	}
	out := ObservedCatalogSummary{
		Revision:     rev,
		LastReloadAt: lastReload,
		Capabilities: make([]ObservedCatalogCapability, 0, capLen),
	}
	for i, spec := range allSpecs {
		src := string(spec.Source)
		if src == "" {
			src = "builtin"
		}
		if src == "builtin" {
			out.BuiltinTotal++
		} else {
			out.PluginTotal++
		}
		if spec.Enabled {
			out.EnabledTotal++
		}
		if i < maxObservedCatalogCapabilities {
			_, projectedBytes := extractProjectedMountFromSpec(spec, m.ProjectedMountPath())
			out.Capabilities = append(out.Capabilities, ObservedCatalogCapability{
				ID:                  spec.ID,
				Source:              src,
				Version:             spec.Version,
				Category:            string(spec.Category),
				AdapterKind:         string(spec.Adapter),
				Enabled:             spec.Enabled,
				WorkspaceMountMode:  string(spec.WorkspaceMountMode),
				SpecDigestShort:     shortSpecDigest(spec.SpecDigest),
				WarmMaxIdle:         spec.WarmMaxIdle,
				MemoryBytes:         spec.MemoryBytes,
				NanoCPUs:            spec.NanoCPUs,
				PidsLimit:           spec.PidsLimit,
				ProjectedTmpfsBytes: projectedBytes,
			})
		}
	}
	return out
}

func extractProjectedMountFromSpec(spec CapabilitySpec, projectedMountPath string) (mode string, tmpfsBytes int64) {
	if len(spec.Tmpfs) == 0 {
		return "disabled", 0
	}
	target := instance.EffectiveProjectedMountPath(projectedMountPath)
	raw, ok := spec.Tmpfs[target]
	if !ok || strings.TrimSpace(raw) == "" {
		keys := make([]string, 0, len(spec.Tmpfs))
		for k := range spec.Tmpfs {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if strings.TrimSpace(k) == "" {
				continue
			}
			if _, err := instance.ValidateProjectedMountPath(k); err == nil && strings.TrimSpace(spec.Tmpfs[k]) != "" {
				raw = spec.Tmpfs[k]
				ok = true
				break
			}
		}
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return "disabled", 0
	}
	mode = "rw"
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "ro" {
			mode = "ro"
		} else if strings.HasPrefix(tok, "size=") {
			if sz, err := parseTmpfsSize(strings.TrimPrefix(tok, "size=")); err == nil && sz > 0 {
				tmpfsBytes = sz
			}
		}
	}
	return mode, tmpfsBytes
}

func shortSpecDigest(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) < 12 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return s[:12]
}

func (e *composableExecJobManager) observeSummary() (
	totals ObservedExecJobTotals,
	activeBySlot map[string]int,
	activeByWS map[string]int,
	recentByWS map[string][]ObservedExecJobSummary,
) {
	activeBySlot = make(map[string]int)
	activeByWS = make(map[string]int)
	recentByWS = make(map[string][]ObservedExecJobSummary)
	if e == nil {
		return totals, activeBySlot, activeByWS, recentByWS
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	for _, job := range e.jobs {
		if job == nil {
			continue
		}
		// Preserves existing lock order (e.mu -> job.mu).
		job.mu.Lock()
		state := job.state
		var exitCode *int
		if job.exitCode != nil {
			code := *job.exitCode
			exitCode = &code
		}
		outBytes := job.outputBytes
		var finAt *time.Time
		if job.finishedAt != nil {
			t := job.finishedAt.UTC()
			finAt = &t
		}
		job.mu.Unlock()

		wsKey := WorkspaceStoreKey(job.tenantID, job.workspaceID)
		switch strings.ToLower(strings.TrimSpace(string(state))) {
		case "pending", string(instance.ExecJobRunning):
			totals.Active++
			activeByWS[wsKey]++
			if job.slotID != "" {
				activeBySlot[job.slotID]++
			}
		case string(instance.ExecJobExited):
			totals.Exited++
		case string(instance.ExecJobTimedOut):
			totals.TimedOut++
		case string(instance.ExecJobIdleTimedOut):
			totals.IdleTimedOut++
		case string(instance.ExecJobCancelled):
			totals.Cancelled++
		case string(instance.ExecJobFailed):
			totals.Failed++
		case "reaped":
			totals.Reaped++
		}

		recentByWS[wsKey] = append(recentByWS[wsKey], ObservedExecJobSummary{
			JobID:       job.id,
			SlotID:      job.slotID,
			Capability:  string(job.capability),
			State:       state,
			ExitCode:    exitCode,
			OutputBytes: outBytes,
			StartedAt:   job.startedAt.UTC(),
			FinishedAt:  finAt,
		})
	}

	for wsKey, jobs := range recentByWS {
		slices.SortFunc(jobs, func(a, b ObservedExecJobSummary) int {
			if !a.StartedAt.Equal(b.StartedAt) {
				if a.StartedAt.After(b.StartedAt) {
					return -1
				}
				return 1
			}
			return strings.Compare(b.JobID, a.JobID)
		})
		if len(jobs) > instance.MaxObservedRecentExecJobs {
			jobs = jobs[:instance.MaxObservedRecentExecJobs]
		}
		recentByWS[wsKey] = jobs
	}
	return totals, activeBySlot, activeByWS, recentByWS
}

type wsSnapshotAggregate struct {
	count  int
	bytes  int64
	latest time.Time
}

func (s *SnapshotStore) observeSummary() (ObservedSnapshotTotals, map[string]wsSnapshotAggregate) {
	if s == nil {
		return ObservedSnapshotTotals{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	totals := ObservedSnapshotTotals{
		Available: true,
	}
	byWS := make(map[string]wsSnapshotAggregate)
	for _, rec := range s.records {
		totals.TotalCount++
		if rec.ArchiveBytes > 0 {
			totals.TotalArchiveBytes += rec.ArchiveBytes
		}
		if rec.ExpandedBytes > 0 {
			totals.TotalExpandedBytes += rec.ExpandedBytes
		}
		if rec.Encrypted {
			totals.EncryptedCount++
		}
		if rec.LifecyclePinned {
			totals.PinnedCount++
		}
		if rec.CreatedAt.After(totals.LatestSnapshotAt) {
			totals.LatestSnapshotAt = rec.CreatedAt.UTC()
		}

		wsKey := WorkspaceStoreKey(rec.TenantID, rec.WorkspaceID)
		agg := byWS[wsKey]
		agg.count++
		if rec.ArchiveBytes > 0 {
			agg.bytes += rec.ArchiveBytes
		}
		if rec.CreatedAt.After(agg.latest) {
			agg.latest = rec.CreatedAt.UTC()
		}
		byWS[wsKey] = agg
	}
	return totals, byWS
}

func (m *Manager) deriveWorkspaceNetworkMode(policyRef string) string {
	ref := strings.TrimSpace(policyRef)
	if ref != "" {
		if pol, ok := m.networkPolicies[ref]; ok {
			switch strings.ToLower(strings.TrimSpace(pol.Mode)) {
			case "allowlist":
				return "allowlist"
			case "public_web":
				return "public_web"
			}
		}
		switch strings.ToLower(ref) {
		case "air-gapped", "air_gapped", "airgapped":
			return "air_gapped"
		}
		if m.egressEnabled {
			return "egress_proxy"
		}
		return "allowlist"
	}
	if m.egressEnabled {
		return "egress_proxy"
	}
	return "host_default"
}

func sanitizeClosedEgressReason(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	switch v {
	case "ok", "policy_match", "policy_denied", "blocked_ip_or_dns", "missing_or_invalid_sni",
		"invalid_http_request", "invalid_request", "invalid_path", "invalid_query",
		"method_denied", "path_denied", "upgrade_denied", "expect_denied",
		"redirect_denied", "redirect_blocked", "dns_qps_limit", "connect_qps_limit",
		"qps_exceeded", "concurrency_exceeded", "tunnel_concurrency_limit", "pending_tls_limit",
		"byte_quota_exceeded", "request_limit_exceeded", "response_limit_exceeded",
		"secret_unavailable", "upstream_denied", "upstream_timeout", "idle_timeout",
		"client_canceled", "stream_error", "upstream_error",
		"lease_revoked", "gateway_shutdown", "upstream_unavailable", "upstream_dial_failed":
		return v
	default:
		return "other"
	}
}
