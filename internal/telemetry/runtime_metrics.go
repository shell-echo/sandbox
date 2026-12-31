package telemetry

import (
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"sync"
	"time"
)

var execJobDurationBuckets = []float64{0.05, 0.25, 1, 5, 15, 60, 300}

type durationHistogram struct {
	buckets []int64 // non-cumulative counts per execJobDurationBuckets entry
	count   int64
	sum     float64
}

func newDurationHistogram() *durationHistogram {
	return &durationHistogram{
		buckets: make([]int64, len(execJobDurationBuckets)),
	}
}

func (h *durationHistogram) observe(seconds float64) {
	if math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < 0 {
		seconds = 0
	}
	h.count++
	h.sum += seconds
	for i, bound := range execJobDurationBuckets {
		if seconds <= bound {
			h.buckets[i]++
		}
	}
}

func (h *durationHistogram) clone() durationHistogram {
	cp := durationHistogram{
		buckets: make([]int64, len(h.buckets)),
		count:   h.count,
		sum:     h.sum,
	}
	copy(cp.buckets, h.buckets)
	return cp
}

// RuntimeMetricsRecorder exports strictly closed-enum, low-cardinality
// Prometheus metrics covering multi-runtime posture, standalone instances,
// capability catalog reloads, async exec jobs, native file/archive operations,
// security blocks, storage operations, projected mount syncs, and active session
// counts. High-cardinality identifiers (tenant_id, workspace_id, instance_id,
// slot_id, job_id, paths, hostnames, plugin IDs) are NEVER placed into metric
// names or labels.
type RuntimeMetricsRecorder struct {
	mu                     sync.Mutex
	runtimeInfo            map[string]string // runtime_kind -> isolation_profile
	runtimeHealthy         map[string]int64  // runtime_kind -> 0|1
	instancesActive        map[string]int64
	capabilitiesLoaded     map[string]int64
	capabilityReloads      map[string]int64
	execJobsActive         map[string]int64
	execJobsTotal          map[string]int64
	execJobDuration        map[string]*durationHistogram
	fileOpsTotal           map[string]int64
	fileTransferBytesTotal map[string]int64
	securityBlocksTotal    map[string]int64
	storageOpsTotal        map[string]int64
	projectedSyncTotal     map[string]int64
	controlLeasesActive    map[string]int64
	gatewayGrantsActive    map[string]int64
	recordingsActive       map[string]int64
}

// NewRuntimeMetricsRecorder creates a thread-safe low-cardinality runtime
// metrics recorder.
func NewRuntimeMetricsRecorder() *RuntimeMetricsRecorder {
	return &RuntimeMetricsRecorder{
		runtimeInfo:            make(map[string]string),
		runtimeHealthy:         make(map[string]int64),
		instancesActive:        make(map[string]int64),
		capabilitiesLoaded:     make(map[string]int64),
		capabilityReloads:      make(map[string]int64),
		execJobsActive:         make(map[string]int64),
		execJobsTotal:          make(map[string]int64),
		execJobDuration:        make(map[string]*durationHistogram),
		fileOpsTotal:           make(map[string]int64),
		fileTransferBytesTotal: make(map[string]int64),
		securityBlocksTotal:    make(map[string]int64),
		storageOpsTotal:        make(map[string]int64),
		projectedSyncTotal:     make(map[string]int64),
		controlLeasesActive:    make(map[string]int64),
		gatewayGrantsActive:    make(map[string]int64),
		recordingsActive:       make(map[string]int64),
	}
}

// SetRuntimeInfo records the active isolation profile for runtimeKind
// (replacing any prior profile for that runtimeKind).
func (r *RuntimeMetricsRecorder) SetRuntimeInfo(runtimeKind, isolationProfile string) {
	if r == nil {
		return
	}
	rk := sanitizeRuntimeKind(runtimeKind)
	iso := sanitizeIsolationProfile(isolationProfile)
	r.mu.Lock()
	r.runtimeInfo[rk] = iso
	r.mu.Unlock()
}

// SetRuntimeHealthy records the health gauge (1=healthy, 0=unhealthy) for runtimeKind.
func (r *RuntimeMetricsRecorder) SetRuntimeHealthy(runtimeKind string, healthy bool) {
	if r == nil {
		return
	}
	rk := sanitizeRuntimeKind(runtimeKind)
	val := int64(0)
	if healthy {
		val = 1
	}
	r.mu.Lock()
	r.runtimeHealthy[rk] = val
	r.mu.Unlock()
}

// SetInstancesActive sets the active instance count gauge for (runtimeKind, state).
func (r *RuntimeMetricsRecorder) SetInstancesActive(runtimeKind, state string, count int64) {
	if r == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	rk := sanitizeRuntimeKind(runtimeKind)
	st := sanitizeInstanceState(state)
	key := fmt.Sprintf(`runtime_kind=%q,state=%q`, rk, st)
	r.mu.Lock()
	r.instancesActive[key] = count
	r.mu.Unlock()
}

// AddInstancesActive adjusts the active instance count gauge for (runtimeKind, state).
func (r *RuntimeMetricsRecorder) AddInstancesActive(runtimeKind, state string, delta int64) {
	if r == nil {
		return
	}
	rk := sanitizeRuntimeKind(runtimeKind)
	st := sanitizeInstanceState(state)
	key := fmt.Sprintf(`runtime_kind=%q,state=%q`, rk, st)
	r.mu.Lock()
	r.instancesActive[key] += delta
	if r.instancesActive[key] < 0 {
		r.instancesActive[key] = 0
	}
	r.mu.Unlock()
}

// ReplaceInstancesActive replaces all state counts for runtimeKind from a
// point-in-time snapshot, zeroing previously observed states absent from counts.
func (r *RuntimeMetricsRecorder) ReplaceInstancesActive(runtimeKind string, countsByState map[string]int64) {
	if r == nil {
		return
	}
	rk := sanitizeRuntimeKind(runtimeKind)
	prefix := fmt.Sprintf(`runtime_kind=%q,`, rk)
	aggregated := make(map[string]int64, len(countsByState))
	for rawState, count := range countsByState {
		if count < 0 {
			count = 0
		}
		st := sanitizeInstanceState(rawState)
		aggregated[st] += count
	}
	r.mu.Lock()
	for k := range r.instancesActive {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			r.instancesActive[k] = 0
		}
	}
	for st, count := range aggregated {
		key := fmt.Sprintf(`runtime_kind=%q,state=%q`, rk, st)
		r.instancesActive[key] = count
	}
	r.mu.Unlock()
}

// SetCapabilitiesLoaded sets the loaded capability count gauge for (source, enabled).
func (r *RuntimeMetricsRecorder) SetCapabilitiesLoaded(source string, enabled bool, count int64) {
	if r == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	src := sanitizeCapabilitySource(source)
	en := "false"
	if enabled {
		en = "true"
	}
	key := fmt.Sprintf(`source=%q,enabled=%q`, src, en)
	r.mu.Lock()
	r.capabilitiesLoaded[key] = count
	r.mu.Unlock()
}

// RecordCapabilityReload increments sandbox_capability_reloads_total{result}.
func (r *RuntimeMetricsRecorder) RecordCapabilityReload(result string) {
	if r == nil {
		return
	}
	res := sanitizeAllowlist(result, []string{"ok", "error"}, "error")
	key := fmt.Sprintf(`result=%q`, res)
	r.mu.Lock()
	r.capabilityReloads[key]++
	r.mu.Unlock()
}

// SetExecJobsActive sets the active async exec job count for (runtimeKind, surface).
func (r *RuntimeMetricsRecorder) SetExecJobsActive(runtimeKind, surface string, count int64) {
	if r == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	rk := sanitizeRuntimeKind(runtimeKind)
	surf := sanitizeSurface(surface)
	key := fmt.Sprintf(`runtime_kind=%q,surface=%q`, rk, surf)
	r.mu.Lock()
	r.execJobsActive[key] = count
	r.mu.Unlock()
}

// AddExecJobsActive adjusts the active async exec job count for (runtimeKind, surface).
func (r *RuntimeMetricsRecorder) AddExecJobsActive(runtimeKind, surface string, delta int64) {
	if r == nil {
		return
	}
	rk := sanitizeRuntimeKind(runtimeKind)
	surf := sanitizeSurface(surface)
	key := fmt.Sprintf(`runtime_kind=%q,surface=%q`, rk, surf)
	r.mu.Lock()
	r.execJobsActive[key] += delta
	if r.execJobsActive[key] < 0 {
		r.execJobsActive[key] = 0
	}
	r.mu.Unlock()
}

// RecordExecJob increments sandbox_exec_jobs_total and observes duration in
// sandbox_exec_job_duration_seconds for (runtimeKind, surface, outcome).
func (r *RuntimeMetricsRecorder) RecordExecJob(runtimeKind, surface, outcome string, duration time.Duration) {
	if r == nil {
		return
	}
	rk := sanitizeRuntimeKind(runtimeKind)
	surf := sanitizeSurface(surface)
	out := sanitizeExecJobOutcome(outcome)
	key := fmt.Sprintf(`runtime_kind=%q,surface=%q,outcome=%q`, rk, surf, out)
	secs := duration.Seconds()
	if secs < 0 {
		secs = 0
	}
	r.mu.Lock()
	r.execJobsTotal[key]++
	h, ok := r.execJobDuration[key]
	if !ok {
		h = newDurationHistogram()
		r.execJobDuration[key] = h
	}
	h.observe(secs)
	r.mu.Unlock()
}

// RecordFileOp increments sandbox_file_ops_total{surface,operation,target_root,result}.
func (r *RuntimeMetricsRecorder) RecordFileOp(surface, operation, targetRoot, result string) {
	if r == nil {
		return
	}
	surf := sanitizeSurface(surface)
	op := sanitizeFileOperation(operation)
	root := sanitizeTargetRoot(targetRoot)
	res := sanitizeFileResult(result)
	key := fmt.Sprintf(`surface=%q,operation=%q,target_root=%q,result=%q`, surf, op, root, res)
	r.mu.Lock()
	r.fileOpsTotal[key]++
	r.mu.Unlock()
}

// AddFileTransferBytes adds n (> 0) to sandbox_file_transfer_bytes_total{surface,kind,direction}.
func (r *RuntimeMetricsRecorder) AddFileTransferBytes(surface, kind, direction string, n int64) {
	if r == nil || n <= 0 {
		return
	}
	surf := sanitizeSurface(surface)
	k := sanitizeAllowlist(kind, []string{"file", "archive"}, "other")
	dir := sanitizeAllowlist(direction, []string{"rx", "tx"}, "other")
	key := fmt.Sprintf(`surface=%q,kind=%q,direction=%q`, surf, k, dir)
	r.mu.Lock()
	r.fileTransferBytesTotal[key] += n
	r.mu.Unlock()
}

// RecordSecurityBlock increments sandbox_security_blocks_total{surface,kind}.
func (r *RuntimeMetricsRecorder) RecordSecurityBlock(surface, kind string) {
	if r == nil {
		return
	}
	surf := sanitizeSurface(surface)
	k := sanitizeSecurityBlockKind(kind)
	key := fmt.Sprintf(`surface=%q,kind=%q`, surf, k)
	r.mu.Lock()
	r.securityBlocksTotal[key]++
	r.mu.Unlock()
}

// RecordStorageOp increments sandbox_storage_ops_total{backend,operation,result}.
func (r *RuntimeMetricsRecorder) RecordStorageOp(backend, operation, result string) {
	if r == nil {
		return
	}
	be := sanitizeStorageBackend(backend)
	op := sanitizeStorageOperation(operation)
	res := sanitizeStorageResult(result)
	key := fmt.Sprintf(`backend=%q,operation=%q,result=%q`, be, op, res)
	r.mu.Lock()
	r.storageOpsTotal[key]++
	r.mu.Unlock()
}

// RecordProjectedSync increments sandbox_projected_sync_total{surface,mode,result}.
func (r *RuntimeMetricsRecorder) RecordProjectedSync(surface, mode, result string) {
	if r == nil {
		return
	}
	surf := sanitizeSurface(surface)
	m := sanitizeAllowlist(mode, []string{"ro", "rw"}, "other")
	res := sanitizeProjectedSyncResult(result)
	key := fmt.Sprintf(`surface=%q,mode=%q,result=%q`, surf, m, res)
	r.mu.Lock()
	r.projectedSyncTotal[key]++
	r.mu.Unlock()
}

// SetControlLeasesActive sets sandbox_control_leases_active{surface}.
func (r *RuntimeMetricsRecorder) SetControlLeasesActive(surface string, count int64) {
	if r == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	key := fmt.Sprintf(`surface=%q`, sanitizeSurface(surface))
	r.mu.Lock()
	r.controlLeasesActive[key] = count
	r.mu.Unlock()
}

// AddControlLeasesActive adjusts sandbox_control_leases_active{surface}.
func (r *RuntimeMetricsRecorder) AddControlLeasesActive(surface string, delta int64) {
	if r == nil {
		return
	}
	key := fmt.Sprintf(`surface=%q`, sanitizeSurface(surface))
	r.mu.Lock()
	r.controlLeasesActive[key] += delta
	if r.controlLeasesActive[key] < 0 {
		r.controlLeasesActive[key] = 0
	}
	r.mu.Unlock()
}

// SetGatewayGrantsActive sets sandbox_gateway_grants_active{surface}.
func (r *RuntimeMetricsRecorder) SetGatewayGrantsActive(surface string, count int64) {
	if r == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	key := fmt.Sprintf(`surface=%q`, sanitizeSurface(surface))
	r.mu.Lock()
	r.gatewayGrantsActive[key] = count
	r.mu.Unlock()
}

// AddGatewayGrantsActive adjusts sandbox_gateway_grants_active{surface}.
func (r *RuntimeMetricsRecorder) AddGatewayGrantsActive(surface string, delta int64) {
	if r == nil {
		return
	}
	key := fmt.Sprintf(`surface=%q`, sanitizeSurface(surface))
	r.mu.Lock()
	r.gatewayGrantsActive[key] += delta
	if r.gatewayGrantsActive[key] < 0 {
		r.gatewayGrantsActive[key] = 0
	}
	r.mu.Unlock()
}

// SetRecordingsActive sets sandbox_recordings_active{surface}.
func (r *RuntimeMetricsRecorder) SetRecordingsActive(surface string, count int64) {
	if r == nil {
		return
	}
	if count < 0 {
		count = 0
	}
	key := fmt.Sprintf(`surface=%q`, sanitizeSurface(surface))
	r.mu.Lock()
	r.recordingsActive[key] = count
	r.mu.Unlock()
}

// AddRecordingsActive adjusts sandbox_recordings_active{surface}.
func (r *RuntimeMetricsRecorder) AddRecordingsActive(surface string, delta int64) {
	if r == nil {
		return
	}
	key := fmt.Sprintf(`surface=%q`, sanitizeSurface(surface))
	r.mu.Lock()
	r.recordingsActive[key] += delta
	if r.recordingsActive[key] < 0 {
		r.recordingsActive[key] = 0
	}
	r.mu.Unlock()
}

// WritePrometheus writes deterministic Prometheus text exposition for all
// recorded low-cardinality runtime metrics.
func (r *RuntimeMetricsRecorder) WritePrometheus(w io.Writer) error {
	if r == nil || w == nil {
		return ErrInvalidMetric
	}

	r.mu.Lock()
	runtimeInfoMap := make(map[string]int64, len(r.runtimeInfo))
	for rk, iso := range r.runtimeInfo {
		runtimeInfoMap[fmt.Sprintf(`runtime_kind=%q,isolation_profile=%q`, rk, iso)] = 1
	}
	runtimeHealthyMap := make(map[string]int64, len(r.runtimeHealthy))
	for rk, val := range r.runtimeHealthy {
		runtimeHealthyMap[fmt.Sprintf(`runtime_kind=%q`, rk)] = val
	}
	instancesActive := cloneInt64Map(r.instancesActive)
	capabilitiesLoaded := cloneInt64Map(r.capabilitiesLoaded)
	capabilityReloads := cloneInt64Map(r.capabilityReloads)
	execJobsActive := cloneInt64Map(r.execJobsActive)
	execJobsTotal := cloneInt64Map(r.execJobsTotal)
	execJobDuration := make(map[string]durationHistogram, len(r.execJobDuration))
	for k, h := range r.execJobDuration {
		execJobDuration[k] = h.clone()
	}
	fileOpsTotal := cloneInt64Map(r.fileOpsTotal)
	fileTransferBytesTotal := cloneInt64Map(r.fileTransferBytesTotal)
	securityBlocksTotal := cloneInt64Map(r.securityBlocksTotal)
	storageOpsTotal := cloneInt64Map(r.storageOpsTotal)
	projectedSyncTotal := cloneInt64Map(r.projectedSyncTotal)
	controlLeasesActive := cloneInt64Map(r.controlLeasesActive)
	gatewayGrantsActive := cloneInt64Map(r.gatewayGrantsActive)
	recordingsActive := cloneInt64Map(r.recordingsActive)
	r.mu.Unlock()

	writeSeries := func(name, mtype string, data map[string]int64) error {
		if len(data) == 0 {
			return nil
		}
		if _, err := fmt.Fprintf(w, "# TYPE %s %s\n", name, mtype); err != nil {
			return err
		}
		keys := make([]string, 0, len(data))
		for k := range data {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if _, err := fmt.Fprintf(w, "%s{%s} %d\n", name, k, data[k]); err != nil {
				return err
			}
		}
		return nil
	}

	preHistogram := []struct {
		name  string
		mtype string
		data  map[string]int64
	}{
		{"sandbox_runtime_info", "gauge", runtimeInfoMap},
		{"sandbox_runtime_healthy", "gauge", runtimeHealthyMap},
		{"sandbox_instances_active", "gauge", instancesActive},
		{"sandbox_capabilities_loaded", "gauge", capabilitiesLoaded},
		{"sandbox_capability_reloads_total", "counter", capabilityReloads},
		{"sandbox_exec_jobs_active", "gauge", execJobsActive},
		{"sandbox_exec_jobs_total", "counter", execJobsTotal},
	}
	for _, sec := range preHistogram {
		if err := writeSeries(sec.name, sec.mtype, sec.data); err != nil {
			return err
		}
	}

	if len(execJobDuration) > 0 {
		if _, err := fmt.Fprint(w, "# TYPE sandbox_exec_job_duration_seconds histogram\n"); err != nil {
			return err
		}
		keys := make([]string, 0, len(execJobDuration))
		for k := range execJobDuration {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			h := execJobDuration[k]
			for i, bound := range execJobDurationBuckets {
				le := strconv.FormatFloat(bound, 'g', -1, 64)
				if _, err := fmt.Fprintf(w, "sandbox_exec_job_duration_seconds_bucket{%s,le=%q} %d\n", k, le, h.buckets[i]); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprintf(w, "sandbox_exec_job_duration_seconds_bucket{%s,le=\"+Inf\"} %d\n", k, h.count); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "sandbox_exec_job_duration_seconds_sum{%s} %s\n", k, strconv.FormatFloat(h.sum, 'g', -1, 64)); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "sandbox_exec_job_duration_seconds_count{%s} %d\n", k, h.count); err != nil {
				return err
			}
		}
	}

	postHistogram := []struct {
		name  string
		mtype string
		data  map[string]int64
	}{
		{"sandbox_file_ops_total", "counter", fileOpsTotal},
		{"sandbox_file_transfer_bytes_total", "counter", fileTransferBytesTotal},
		{"sandbox_security_blocks_total", "counter", securityBlocksTotal},
		{"sandbox_storage_ops_total", "counter", storageOpsTotal},
		{"sandbox_projected_sync_total", "counter", projectedSyncTotal},
		{"sandbox_control_leases_active", "gauge", controlLeasesActive},
		{"sandbox_gateway_grants_active", "gauge", gatewayGrantsActive},
		{"sandbox_recordings_active", "gauge", recordingsActive},
	}
	for _, sec := range postHistogram {
		if err := writeSeries(sec.name, sec.mtype, sec.data); err != nil {
			return err
		}
	}
	return nil
}

func sanitizeRuntimeKind(raw string) string {
	return sanitizeAllowlist(raw, []string{"docker", "kubernetes", "apple_container", "fake", "unknown"}, "unknown")
}

func sanitizeIsolationProfile(raw string) string {
	return sanitizeAllowlist(raw, []string{"standard", "hardened", "microvm", "unknown"}, "unknown")
}

func sanitizeInstanceState(raw string) string {
	return sanitizeAllowlist(raw, []string{"creating", "stopped", "starting", "running", "stopping", "removing", "failed", "unknown"}, "unknown")
}

func sanitizeCapabilitySource(raw string) string {
	return sanitizeAllowlist(raw, []string{"builtin", "plugin", "block", "config", "unknown"}, "unknown")
}

func sanitizeSurface(raw string) string {
	return sanitizeAllowlist(raw, []string{"instances", "composable"}, "other")
}

func sanitizeExecJobOutcome(raw string) string {
	return sanitizeAllowlist(raw, []string{"exited_ok", "exited_nonzero", "timed_out", "idle_timed_out", "cancelled", "failed", "reaped"}, "failed")
}

func sanitizeFileOperation(raw string) string {
	return sanitizeAllowlist(raw, []string{"read", "write", "delete", "archive_pack", "archive_extract"}, "other")
}

func sanitizeTargetRoot(raw string) string {
	return sanitizeAllowlist(raw, []string{"workspace", "projected", "other"}, "other")
}

func sanitizeFileResult(raw string) string {
	return sanitizeAllowlist(raw, []string{
		"ok",
		"not_found",
		"too_large",
		"permission_denied",
		"symlink_blocked",
		"path_traversal_blocked",
		"invalid_archive",
		"error",
	}, "error")
}

func sanitizeSecurityBlockKind(raw string) string {
	return sanitizeAllowlist(raw, []string{
		"symlink_blocked",
		"path_traversal_blocked",
		"permission_denied",
		"size_limit_blocked",
		"archive_rejected",
		"egress_denied",
		"egress_quota_exceeded",
		"egress_revoked",
	}, "other")
}

func sanitizeStorageBackend(raw string) string {
	return sanitizeAllowlist(raw, []string{"docker_volume", "posix", "s3", "pvc", "ephemeral", "unknown"}, "unknown")
}

func sanitizeStorageOperation(raw string) string {
	return sanitizeAllowlist(raw, []string{"hydrate", "commit", "sync", "snapshot_create", "snapshot_restore", "purge"}, "other")
}

func sanitizeStorageResult(raw string) string {
	return sanitizeAllowlist(raw, []string{"ok", "conflict", "fenced", "error"}, "error")
}

func sanitizeProjectedSyncResult(raw string) string {
	return sanitizeAllowlist(raw, []string{"ok", "permission_denied", "symlink_blocked", "error"}, "error")
}

var _ PrometheusWriter = (*RuntimeMetricsRecorder)(nil)
