package instance

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// MaxObservedRecentExecJobs caps the number of sanitized recent async exec jobs
// returned per instance in an observation snapshot.
const MaxObservedRecentExecJobs = 8

// RuntimeKind is the closed normalized runtime driver classification.
type RuntimeKind string

const (
	RuntimeKindDocker         RuntimeKind = "docker"
	RuntimeKindKubernetes     RuntimeKind = "kubernetes"
	RuntimeKindAppleContainer RuntimeKind = "apple_container"
	RuntimeKindFake           RuntimeKind = "fake"
	RuntimeKindUnknown        RuntimeKind = "unknown"
)

// NormalizeRuntimeKind maps any raw runtime driver identifier into the closed
// RuntimeKind enum.
func NormalizeRuntimeKind(raw string) RuntimeKind {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "docker":
		return RuntimeKindDocker
	case "kubernetes", "k8s":
		return RuntimeKindKubernetes
	case "apple_container", "apple-container", "applecontainer":
		return RuntimeKindAppleContainer
	case "fake":
		return RuntimeKindFake
	default:
		return RuntimeKindUnknown
	}
}

// RuntimeTelemetryInfo captures sanitized runtime engine posture, version, and
// feature capabilities without exposing socket paths, hostnames, OS banners, or
// daemon diagnostic strings.
type RuntimeTelemetryInfo struct {
	Kind                    RuntimeKind
	IsolationProfile        string // "standard" | "hardened" | "microvm" | "unknown"
	Healthy                 bool
	Version                 string   // major.minor(.patch) only; never socket paths/hostnames/banners
	Capabilities            []string // closed feature slugs
	ExecBrokerEnabled       bool
	ProjectedMountSupported bool
	ObservedAt              time.Time
}

// ContainerResourceStats captures bounded, sanitized per-container resource
// telemetry keyed strictly by logical instance or slot ID (never backend IDs).
type ContainerResourceStats struct {
	Available          bool
	CPUPercent         float64 // >= 0
	MemoryUsedBytes    int64
	MemoryLimitBytes   int64
	PIDsUsed           int64
	PIDsLimit          int64
	UptimeSeconds      int64
	NetworkMode        string
	ProjectedMountMode string
	SampledAt          time.Time
}

// RuntimeTelemetryDriver is a focused optional capability interface implemented
// by runtime drivers to expose sanitized runtime health, version, and feature
// flags.
type RuntimeTelemetryDriver interface {
	ObserveRuntimeTelemetry(ctx context.Context) (RuntimeTelemetryInfo, error)
}

// ContainerStatsDriver is a focused optional capability interface implemented
// by runtime drivers to sample bounded, sanitized per-container resource
// telemetry keyed by logical instance or slot IDs.
type ContainerStatsDriver interface {
	ObserveContainerStats(ctx context.Context, ids []string) (map[string]ContainerResourceStats, error)
}

// ObservedFileSecurityCounters is a plain, copy-safe point-in-time snapshot of
// file/archive transfer operations, bytes, projected-mount syncs, and security blocks.
// BytesRx counts bytes written/extracted into the sandbox; BytesTx counts bytes
// read/packed out of the sandbox.
type ObservedFileSecurityCounters struct {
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
}

// Add accumulates other into c.
func (c *ObservedFileSecurityCounters) Add(other ObservedFileSecurityCounters) {
	if c == nil {
		return
	}
	c.ReadOps += other.ReadOps
	c.WriteOps += other.WriteOps
	c.DeleteOps += other.DeleteOps
	c.ArchivePackOps += other.ArchivePackOps
	c.ArchiveExtractOps += other.ArchiveExtractOps
	c.BytesRx += other.BytesRx
	c.BytesTx += other.BytesTx
	c.SymlinkBlocked += other.SymlinkBlocked
	c.PathTraversalBlocked += other.PathTraversalBlocked
	c.PermissionDenied += other.PermissionDenied
	c.SizeLimitBlocked += other.SizeLimitBlocked
	c.ArchiveRejected += other.ArchiveRejected
	c.ProjectedSyncOps += other.ProjectedSyncOps
	c.ProjectedSyncErrors += other.ProjectedSyncErrors
}

// FileTransferCounters is a lock-free atomic tracker for native file/archive
// operations, transferred bytes, projected-mount syncs, and blocked security violations.
// BytesRx counts bytes written/extracted into a sandbox; BytesTx counts bytes
// read/packed out of a sandbox. All methods on *FileTransferCounters are
// nil-safe.
type FileTransferCounters struct {
	ReadOps              atomic.Int64
	WriteOps             atomic.Int64
	DeleteOps            atomic.Int64
	ArchivePackOps       atomic.Int64
	ArchiveExtractOps    atomic.Int64
	BytesRx              atomic.Int64
	BytesTx              atomic.Int64
	SymlinkBlocked       atomic.Int64
	PathTraversalBlocked atomic.Int64
	PermissionDenied     atomic.Int64
	SizeLimitBlocked     atomic.Int64
	ArchiveRejected      atomic.Int64
	ProjectedSyncOps     atomic.Int64
	ProjectedSyncErrors  atomic.Int64
}

// Snapshot returns a copy-safe point-in-time reading of all atomic counters.
// Calling Snapshot on a nil receiver returns the zero struct.
func (c *FileTransferCounters) Snapshot() ObservedFileSecurityCounters {
	if c == nil {
		return ObservedFileSecurityCounters{}
	}
	return ObservedFileSecurityCounters{
		ReadOps:              c.ReadOps.Load(),
		WriteOps:             c.WriteOps.Load(),
		DeleteOps:            c.DeleteOps.Load(),
		ArchivePackOps:       c.ArchivePackOps.Load(),
		ArchiveExtractOps:    c.ArchiveExtractOps.Load(),
		BytesRx:              c.BytesRx.Load(),
		BytesTx:              c.BytesTx.Load(),
		SymlinkBlocked:       c.SymlinkBlocked.Load(),
		PathTraversalBlocked: c.PathTraversalBlocked.Load(),
		PermissionDenied:     c.PermissionDenied.Load(),
		SizeLimitBlocked:     c.SizeLimitBlocked.Load(),
		ArchiveRejected:      c.ArchiveRejected.Load(),
		ProjectedSyncOps:     c.ProjectedSyncOps.Load(),
		ProjectedSyncErrors:  c.ProjectedSyncErrors.Load(),
	}
}

// RecordFileError increments the matching security-block counter when err
// classifies as a file or archive security violation. It is nil-safe.
func (c *FileTransferCounters) RecordFileError(err error) {
	if c == nil || err == nil {
		return
	}
	switch {
	case errors.Is(err, ErrFileSymlinkBlocked):
		c.SymlinkBlocked.Add(1)
	case errors.Is(err, ErrFilePathInvalid):
		c.PathTraversalBlocked.Add(1)
	case errors.Is(err, ErrFilePermissionDenied):
		c.PermissionDenied.Add(1)
	case errors.Is(err, ErrFileTooLarge):
		c.SizeLimitBlocked.Add(1)
	case errors.Is(err, ErrArchiveInvalid):
		c.ArchiveRejected.Add(1)
	}
}

// ObservedInstanceExecJob is a strictly sanitized operational summary of one
// asynchronous exec job. It NEVER carries command text, working directory,
// environment variables, output chunks, client call IDs, or diagnostic text.
type ObservedInstanceExecJob struct {
	ID          string
	State       ExecJobState
	ExitCode    *int
	OutputBytes int
	CreatedAt   time.Time
	StartedAt   time.Time
	CompletedAt *time.Time
}

// ObservedExecJobTotals summarizes active and cumulative terminal async exec
// job counts across an instance service.
type ObservedExecJobTotals struct {
	Active       int
	Exited       int
	TimedOut     int
	IdleTimedOut int
	Cancelled    int
	Failed       int
	Reaped       int
}

// ObservedInstanceSummary is a strictly read-only, sanitized operational
// snapshot of one standalone instance.
type ObservedInstanceSummary struct {
	ID                  string
	State               State
	Workload            WorkloadType
	IsolationProfile    string
	RuntimeKind         RuntimeKind
	StorageBackend      string
	ProjectedMountMode  string
	ProjectedTmpfsBytes int64
	CreatedAt           time.Time
	UpdatedAt           time.Time
	StartedAt           time.Time
	ActiveExecJobs      int
	RecentExecJobs      []ObservedInstanceExecJob
	FileSecurity        ObservedFileSecurityCounters
	ResourceStats       ContainerResourceStats
}

// ObservedInstancesSnapshot is a strictly read-only point-in-time inventory of
// standalone instances, runtime posture, async exec job totals, and file
// transfer security counters.
type ObservedInstancesSnapshot struct {
	Runtime      RuntimeTelemetryInfo
	Instances    []ObservedInstanceSummary
	ExecJobs     ObservedExecJobTotals
	FileSecurity ObservedFileSecurityCounters
	ObservedAt   time.Time
}

// InstanceInventoryObserver is a focused optional capability interface exposed
// by Service for read-only operational observation of standalone instances.
type InstanceInventoryObserver interface {
	ObserveInstances(ctx context.Context) (ObservedInstancesSnapshot, error)
}

// WithRuntimeTelemetryObserver overrides runtime telemetry observation for
// ObserveInstances instead of querying the underlying driver directly.
func WithRuntimeTelemetryObserver(observer RuntimeTelemetryDriver) ServiceOption {
	return func(s *service) {
		s.runtimeTelemetry = observer
	}
}

// WithContainerStatsObserver overrides per-instance container resource stats
// observation for ObserveInstances (for example, to plug in a bounded async
// background stats cache). Passing nil disables inline driver stats queries.
func WithContainerStatsObserver(observer ContainerStatsDriver) ServiceOption {
	return func(s *service) {
		s.containerStats = observer
		s.disableInlineStats = observer == nil
	}
}

// WithObserveMetadata supplies static sanitized defaults for storage backend
// and projected mount posture surfaced by ObserveInstances.
func WithObserveMetadata(storageBackend, projectedMountMode string, projectedTmpfsBytes int64) ServiceOption {
	return func(s *service) {
		s.storageBackend = strings.TrimSpace(storageBackend)
		s.projectedMountMode = strings.TrimSpace(projectedMountMode)
		if projectedTmpfsBytes > 0 {
			s.projectedTmpfsBytes = projectedTmpfsBytes
		}
	}
}

// WithProjectedMountPath configures the single allowed container projected mount
// root (/mnt/<name>, default /mnt/projected) for Service file transfer routes.
func WithProjectedMountPath(mountPath string) ServiceOption {
	return func(s *service) {
		if norm, err := ValidateProjectedMountPath(mountPath); err == nil {
			s.projectedMountPath = norm
		}
	}
}

// ObserveInstances returns a strictly read-only, sanitized point-in-time
// snapshot of all persisted instances, runtime telemetry, async exec jobs, and
// file-transfer security counters without mutating instance state or holding
// per-instance lifecycle locks.
func (s *service) ObserveInstances(ctx context.Context) (ObservedInstancesSnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return ObservedInstancesSnapshot{}, ctx.Err()
	}
	now := s.now().UTC()

	records, err := s.repository.List(ctx)
	if err != nil {
		return ObservedInstancesSnapshot{}, err
	}
	if ctx != nil && ctx.Err() != nil {
		return ObservedInstancesSnapshot{}, ctx.Err()
	}

	runtimeInfo := RuntimeTelemetryInfo{
		Kind:             RuntimeKindUnknown,
		IsolationProfile: "unknown",
		ObservedAt:       now,
	}
	rtObserver := s.runtimeTelemetry
	if rtObserver == nil {
		if drvObs, ok := s.driver.(RuntimeTelemetryDriver); ok {
			rtObserver = drvObs
		}
	}
	if rtObserver != nil {
		if observed, obsErr := rtObserver.ObserveRuntimeTelemetry(ctx); obsErr == nil {
			runtimeInfo = observed
			runtimeInfo.Kind = NormalizeRuntimeKind(string(runtimeInfo.Kind))
			if strings.TrimSpace(runtimeInfo.IsolationProfile) == "" {
				runtimeInfo.IsolationProfile = "unknown"
			}
			if runtimeInfo.ObservedAt.IsZero() {
				runtimeInfo.ObservedAt = now
			}
			if len(runtimeInfo.Capabilities) > 0 {
				runtimeInfo.Capabilities = append([]string(nil), runtimeInfo.Capabilities...)
			}
		} else if ctx != nil && ctx.Err() != nil {
			return ObservedInstancesSnapshot{}, ctx.Err()
		}
	}

	runningIDs := make([]string, 0, len(records))
	for _, rec := range records {
		if rec != nil && rec.State == StateRunning {
			runningIDs = append(runningIDs, rec.ID)
		}
	}
	slices.Sort(runningIDs)

	var statsByID map[string]ContainerResourceStats
	if len(runningIDs) > 0 && !s.disableInlineStats {
		statsObs := s.containerStats
		if statsObs == nil {
			if drvStats, ok := s.driver.(ContainerStatsDriver); ok {
				statsObs = drvStats
			}
		}
		if statsObs != nil {
			if sampled, statsErr := statsObs.ObserveContainerStats(ctx, runningIDs); statsErr == nil {
				statsByID = sampled
			} else if ctx != nil && ctx.Err() != nil {
				return ObservedInstancesSnapshot{}, ctx.Err()
			}
		}
	}

	execTotals, activeJobsByID, recentJobsByID := s.jobs.observe()

	s.observeMu.RLock()
	startedCopy := make(map[string]time.Time, len(s.startedAt))
	for id, ts := range s.startedAt {
		startedCopy[id] = ts
	}
	fileByID := make(map[string]ObservedFileSecurityCounters, len(s.instanceFileCounters))
	for id, ctr := range s.instanceFileCounters {
		fileByID[id] = ctr.Snapshot()
	}
	storageBackend := s.storageBackend
	defaultProjectedMode := s.projectedMountMode
	projectedTmpfsBytes := s.projectedTmpfsBytes
	s.observeMu.RUnlock()

	if defaultProjectedMode == "" && !runtimeInfo.ProjectedMountSupported && projectedTmpfsBytes == 0 {
		defaultProjectedMode = "disabled"
	}

	summaries := make([]ObservedInstanceSummary, 0, len(records))
	for _, rec := range records {
		if rec == nil {
			continue
		}
		var started time.Time
		if ts, ok := startedCopy[rec.ID]; ok {
			started = ts
		} else if rec.State == StateRunning && !rec.UpdatedAt.IsZero() {
			started = rec.UpdatedAt
		}
		resStats := statsByID[rec.ID]
		projectedMode := defaultProjectedMode
		if resStats.ProjectedMountMode != "" {
			projectedMode = resStats.ProjectedMountMode
		}
		summaries = append(summaries, ObservedInstanceSummary{
			ID:                  rec.ID,
			State:               rec.State,
			Workload:            rec.Workload,
			IsolationProfile:    runtimeInfo.IsolationProfile,
			RuntimeKind:         runtimeInfo.Kind,
			StorageBackend:      storageBackend,
			ProjectedMountMode:  projectedMode,
			ProjectedTmpfsBytes: projectedTmpfsBytes,
			CreatedAt:           rec.CreatedAt,
			UpdatedAt:           rec.UpdatedAt,
			StartedAt:           started,
			ActiveExecJobs:      activeJobsByID[rec.ID],
			RecentExecJobs:      recentJobsByID[rec.ID],
			FileSecurity:        fileByID[rec.ID],
			ResourceStats:       resStats,
		})
	}
	slices.SortFunc(summaries, func(a, b ObservedInstanceSummary) int {
		return strings.Compare(a.ID, b.ID)
	})

	return ObservedInstancesSnapshot{
		Runtime:      runtimeInfo,
		Instances:    summaries,
		ExecJobs:     execTotals,
		FileSecurity: s.fileCounters.Snapshot(),
		ObservedAt:   now,
	}, nil
}

func (s *service) trackLifecycleTimestamp(id string, state State, ts time.Time) {
	s.observeMu.Lock()
	defer s.observeMu.Unlock()
	if s.startedAt == nil {
		s.startedAt = make(map[string]time.Time)
	}
	switch state {
	case StateRunning:
		if _, exists := s.startedAt[id]; !exists {
			s.startedAt[id] = ts
		}
	case StateStopped, StateFailed, StateRemoving:
		delete(s.startedAt, id)
	}
}

func (s *service) clearObserveState(id string) {
	s.observeMu.Lock()
	delete(s.startedAt, id)
	delete(s.instanceFileCounters, id)
	s.observeMu.Unlock()
}

func (s *service) fileCountersFor(id string) *FileTransferCounters {
	if ValidateID(id) != nil {
		return nil
	}
	s.observeMu.RLock()
	ctr := s.instanceFileCounters[id]
	s.observeMu.RUnlock()
	if ctr != nil {
		return ctr
	}
	s.observeMu.Lock()
	defer s.observeMu.Unlock()
	if s.instanceFileCounters == nil {
		s.instanceFileCounters = make(map[string]*FileTransferCounters)
	}
	if existing := s.instanceFileCounters[id]; existing != nil {
		return existing
	}
	capLimit := max(s.maxInstances, DefaultMaxInstances)
	if len(s.instanceFileCounters) >= capLimit {
		return nil
	}
	ctr = &FileTransferCounters{}
	s.instanceFileCounters[id] = ctr
	return ctr
}

func (s *service) recordFileOp(id string, fn func(*FileTransferCounters)) {
	if fn == nil {
		return
	}
	fn(&s.fileCounters)
	if instCtr := s.fileCountersFor(id); instCtr != nil {
		fn(instCtr)
	}
}

func (s *service) recordFileError(id string, err error) {
	if err == nil {
		return
	}
	s.fileCounters.RecordFileError(err)
	if instCtr := s.fileCountersFor(id); instCtr != nil {
		instCtr.RecordFileError(err)
	}
}

func (s *service) recordProjectedError(id string) {
	s.recordFileOp(id, func(c *FileTransferCounters) {
		c.ProjectedSyncErrors.Add(1)
	})
}

var _ InstanceInventoryObserver = (*service)(nil)
