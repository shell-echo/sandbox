//go:build !nofleet

package cmd

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/gateway"
	"github.com/shell-echo/sandbox/internal/composable/live"
	"github.com/shell-echo/sandbox/internal/composable/recording"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/solosource"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/storage/workspace"
)

const (
	fleetStatsMaxConcurrency = 8
	fleetStatsRefreshTimeout = 1500 * time.Millisecond
	fleetStatsMaxEntries     = 256
	fleetStatsCacheTTL       = 4 * time.Second
	fleetRuntimeInfoCacheTTL = 5 * time.Second
	fleetStatsMaxBatchSize   = 64
)

type cachedContainerStat struct {
	stat       instance.ContainerResourceStats
	fetchedAt  time.Time
	lastAccess time.Time
}

// asyncContainerStatsCache wraps an instance.ContainerStatsDriver in a bounded,
// non-blocking background cache so Fleet Projection.SyncOnce never stalls on
// Docker/Apple Container/Kubernetes stats API latency and never touches
// composable slotActivity timestamps.
//
// Bounds:
//   - max 8 concurrent background refresh workers
//   - hard 1.5s per-refresh timeout cap
//   - max 256 cached container entries (oldest-accessed evicted)
//   - started ONLY when fleet.enabled = true
type asyncContainerStatsCache struct {
	driver         instance.ContainerStatsDriver
	ctx            context.Context
	cancel         context.CancelFunc
	sem            chan struct{}
	refreshTimeout time.Duration
	ttl            time.Duration
	maxEntries     int
	now            func() time.Time

	wg sync.WaitGroup

	mu          sync.RWMutex
	entries     map[string]cachedContainerStat
	inflight    map[string]struct{}
	onNewSample func()
}

func newAsyncContainerStatsCache(parent context.Context, driver instance.ContainerStatsDriver) *asyncContainerStatsCache {
	return newAsyncContainerStatsCacheWithOptions(
		parent,
		driver,
		fleetStatsMaxConcurrency,
		fleetStatsRefreshTimeout,
		fleetStatsCacheTTL,
		fleetStatsMaxEntries,
		nil,
	)
}

func newAsyncContainerStatsCacheWithOptions(
	parent context.Context,
	driver instance.ContainerStatsDriver,
	maxConcurrency int,
	refreshTimeout time.Duration,
	ttl time.Duration,
	maxEntries int,
	nowFn func() time.Time,
) *asyncContainerStatsCache {
	if driver == nil {
		return nil
	}
	if parent == nil {
		parent = context.Background()
	}
	if maxConcurrency <= 0 {
		maxConcurrency = fleetStatsMaxConcurrency
	}
	if refreshTimeout <= 0 {
		refreshTimeout = fleetStatsRefreshTimeout
	}
	if ttl <= 0 {
		ttl = fleetStatsCacheTTL
	}
	if maxEntries <= 0 {
		maxEntries = fleetStatsMaxEntries
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	ctx, cancel := context.WithCancel(parent)
	return &asyncContainerStatsCache{
		driver:         driver,
		ctx:            ctx,
		cancel:         cancel,
		sem:            make(chan struct{}, maxConcurrency),
		refreshTimeout: refreshTimeout,
		ttl:            ttl,
		maxEntries:     maxEntries,
		now:            nowFn,
		entries:        make(map[string]cachedContainerStat),
		inflight:       make(map[string]struct{}),
	}
}

// SetOnNewSample installs an optional callback invoked when a previously
// uncached container finishes its first stats sample (e.g. proj.NotifyChange).
func (c *asyncContainerStatsCache) SetOnNewSample(fn func()) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.onNewSample = fn
	c.mu.Unlock()
}

// Close cancels any in-flight background refreshes and waits for exit.
func (c *asyncContainerStatsCache) Close() {
	if c == nil {
		return
	}
	c.cancel()
	c.wg.Wait()
}

// ObserveContainerStats implements instance.ContainerStatsDriver strictly
// from the in-memory cache without blocking on runtime stats I/O, while
// enqueueing bounded asynchronous background refreshes for missing/stale IDs.
func (c *asyncContainerStatsCache) ObserveContainerStats(ctx context.Context, ids []string) (map[string]instance.ContainerResourceStats, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	out := make(map[string]instance.ContainerResourceStats, len(ids))
	if c == nil || len(ids) == 0 {
		return out, nil
	}
	now := c.now().UTC()
	var needRefresh []string

	c.mu.Lock()
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		entry, ok := c.entries[id]
		if ok {
			entry.lastAccess = now
			c.entries[id] = entry
			out[id] = entry.stat
		}
		if !ok || now.Sub(entry.fetchedAt) >= c.ttl {
			if _, busy := c.inflight[id]; !busy && len(needRefresh) < fleetStatsMaxBatchSize {
				needRefresh = append(needRefresh, id)
			}
		}
	}
	c.mu.Unlock()

	if len(needRefresh) > 0 {
		c.enqueueRefresh(needRefresh)
	}
	return out, nil
}

// ObserveSlotStats implements composable.SlotStatsObserver over the same
// non-blocking async cache.
func (c *asyncContainerStatsCache) ObserveSlotStats(ctx context.Context, slotIDs []string) map[string]composable.ObservedSlotResourceStats {
	if c == nil || len(slotIDs) == 0 {
		return nil
	}
	sampled, err := c.ObserveContainerStats(ctx, slotIDs)
	if err != nil || len(sampled) == 0 {
		return nil
	}
	out := make(map[string]composable.ObservedSlotResourceStats, len(sampled))
	for id, st := range sampled {
		out[id] = composable.ObservedSlotResourceStats{
			Available:        st.Available,
			CPUPercent:       st.CPUPercent,
			MemoryUsedBytes:  st.MemoryUsedBytes,
			MemoryLimitBytes: st.MemoryLimitBytes,
			PIDsUsed:         st.PIDsUsed,
			PIDsLimit:        st.PIDsLimit,
			SampledAt:        st.SampledAt,
		}
	}
	return out
}

func (c *asyncContainerStatsCache) enqueueRefresh(ids []string) {
	if c == nil || len(ids) == 0 || c.ctx.Err() != nil {
		return
	}
	// Reserve one bounded concurrency slot before spawning a goroutine.
	select {
	case c.sem <- struct{}{}:
	default:
		return
	}

	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		<-c.sem
		return
	}
	batch := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, busy := c.inflight[id]; busy {
			continue
		}
		c.inflight[id] = struct{}{}
		batch = append(batch, id)
	}
	c.mu.Unlock()

	if len(batch) == 0 {
		<-c.sem
		return
	}

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() { <-c.sem }()
		defer func() {
			c.mu.Lock()
			for _, id := range batch {
				delete(c.inflight, id)
			}
			c.mu.Unlock()
		}()

		reqCtx, cancel := context.WithTimeout(c.ctx, c.refreshTimeout)
		defer cancel()

		sampled, err := c.driver.ObserveContainerStats(reqCtx, batch)
		if err != nil || c.ctx.Err() != nil {
			return
		}
		now := c.now().UTC()
		newlyAvailable := false

		c.mu.Lock()
		for _, id := range batch {
			st, ok := sampled[id]
			if !ok {
				continue
			}
			prev, existed := c.entries[id]
			if (!existed && st.Available) || (existed && !prev.stat.Available && st.Available) {
				newlyAvailable = true
			}
			c.entries[id] = cachedContainerStat{
				stat:       st,
				fetchedAt:  now,
				lastAccess: now,
			}
		}
		c.evictOverflowLocked()
		notify := c.onNewSample
		c.mu.Unlock()

		if newlyAvailable && notify != nil {
			notify()
		}
	}()
}

func (c *asyncContainerStatsCache) evictOverflowLocked() {
	for len(c.entries) > c.maxEntries {
		var (
			oldestKey string
			oldestTS  time.Time
			first     = true
		)
		for k, v := range c.entries {
			if first || v.lastAccess.Before(oldestTS) {
				oldestKey = k
				oldestTS = v.lastAccess
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		delete(c.entries, oldestKey)
	}
}

func (c *asyncContainerStatsCache) cachedCount() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

func newFleetContainerStatsCache(
	ctx context.Context,
	fleetCfg *config.FleetConfig,
	runtimeDriver instance.Driver,
) (instance.ContainerStatsDriver, func()) {
	if fleetCfg == nil || !fleetCfg.Enabled || runtimeDriver == nil {
		return nil, func() {}
	}
	statsDriver, ok := runtimeDriver.(instance.ContainerStatsDriver)
	if !ok || statsDriver == nil {
		return nil, func() {}
	}
	cache := newAsyncContainerStatsCache(ctx, statsDriver)
	if cache == nil {
		return nil, func() {}
	}
	return cache, cache.Close
}

// standaloneInstanceObserverBridge adapts instance.InstanceInventoryObserver to
// solosource.StandaloneInstanceObserver without importing instance into solosource.
type standaloneInstanceObserverBridge struct {
	observer    instance.InstanceInventoryObserver
	metrics     *telemetry.RuntimeMetricsRecorder
	runtimeKind string
}

func (b *standaloneInstanceObserverBridge) ObserveStandaloneInstances(ctx context.Context) (solosource.ObservedStandaloneSnapshot, error) {
	if b == nil || b.observer == nil {
		return solosource.ObservedStandaloneSnapshot{}, fleet.ErrUnavailable
	}
	snap, err := b.observer.ObserveInstances(ctx)
	if err != nil {
		return solosource.ObservedStandaloneSnapshot{}, err
	}
	rk := string(snap.Runtime.Kind)
	if rk == "" || rk == string(instance.RuntimeKindUnknown) {
		rk = b.runtimeKind
	}

	stateCounts := make(map[string]int64)
	instances := make([]solosource.ObservedStandaloneInstance, 0, len(snap.Instances))
	for _, inst := range snap.Instances {
		stateStr := string(inst.State)
		stateCounts[stateStr]++
		recent := make([]solosource.ObservedStandaloneExecJob, 0, len(inst.RecentExecJobs))
		for _, rj := range inst.RecentExecJobs {
			recent = append(recent, solosource.ObservedStandaloneExecJob{
				JobID:       rj.ID,
				State:       string(rj.State),
				ExitCode:    rj.ExitCode,
				OutputBytes: rj.OutputBytes,
				StartedAt:   rj.StartedAt,
				CompletedAt: rj.CompletedAt,
			})
		}
		instances = append(instances, solosource.ObservedStandaloneInstance{
			ID:                  inst.ID,
			State:               stateStr,
			WorkloadType:        string(inst.Workload),
			RuntimeKind:         string(inst.RuntimeKind),
			IsolationProfile:    inst.IsolationProfile,
			StorageBackend:      inst.StorageBackend,
			ProjectedMountMode:  inst.ProjectedMountMode,
			ProjectedTmpfsBytes: inst.ProjectedTmpfsBytes,
			NetworkMode:         inst.ResourceStats.NetworkMode,
			CreatedAt:           inst.CreatedAt,
			UpdatedAt:           inst.UpdatedAt,
			StartedAt:           inst.StartedAt,
			ActiveExecJobs:      inst.ActiveExecJobs,
			RecentExecJobs:      recent,
			FileSecurity:        convertInstanceFileSecurity(inst.FileSecurity),
			ResourceStats: solosource.ObservedStandaloneResourceStats{
				Available:          inst.ResourceStats.Available,
				CPUPercent:         inst.ResourceStats.CPUPercent,
				MemoryUsedBytes:    inst.ResourceStats.MemoryUsedBytes,
				MemoryLimitBytes:   inst.ResourceStats.MemoryLimitBytes,
				PIDsUsed:           inst.ResourceStats.PIDsUsed,
				PIDsLimit:          inst.ResourceStats.PIDsLimit,
				UptimeSeconds:      inst.ResourceStats.UptimeSeconds,
				NetworkMode:        inst.ResourceStats.NetworkMode,
				ProjectedMountMode: inst.ResourceStats.ProjectedMountMode,
				SampledAt:          inst.ResourceStats.SampledAt,
			},
		})
	}

	if b.metrics != nil {
		b.metrics.ReplaceInstancesActive(rk, stateCounts)
		b.metrics.SetExecJobsActive(rk, "instances", int64(snap.ExecJobs.Active))
	}

	var rt *solosource.ObservedRuntimeInfo
	if snap.Runtime.Kind != "" && snap.Runtime.Kind != instance.RuntimeKindUnknown {
		rt = &solosource.ObservedRuntimeInfo{
			RuntimeKind:      string(snap.Runtime.Kind),
			IsolationProfile: snap.Runtime.IsolationProfile,
			Healthy:          snap.Runtime.Healthy,
			Version:          snap.Runtime.Version,
			Capabilities:     append([]string(nil), snap.Runtime.Capabilities...),
			ObservedAt:       snap.Runtime.ObservedAt,
		}
	}

	return solosource.ObservedStandaloneSnapshot{
		Runtime:   rt,
		Instances: instances,
		ExecJobs: fleet.ExecJobsOverview{
			Active:       snap.ExecJobs.Active,
			Exited:       snap.ExecJobs.Exited,
			TimedOut:     snap.ExecJobs.TimedOut,
			IdleTimedOut: snap.ExecJobs.IdleTimedOut,
			Cancelled:    snap.ExecJobs.Cancelled,
			Failed:       snap.ExecJobs.Failed,
			Reaped:       snap.ExecJobs.Reaped,
		},
		FileSecurity: convertInstanceFileSecurity(snap.FileSecurity),
		ObservedAt:   snap.ObservedAt,
	}, nil
}

func convertInstanceFileSecurity(in instance.ObservedFileSecurityCounters) solosource.ObservedStandaloneFileSecurity {
	return solosource.ObservedStandaloneFileSecurity{
		ReadOps:              in.ReadOps,
		WriteOps:             in.WriteOps,
		DeleteOps:            in.DeleteOps,
		ArchivePackOps:       in.ArchivePackOps,
		ArchiveExtractOps:    in.ArchiveExtractOps,
		BytesRx:              in.BytesRx,
		BytesTx:              in.BytesTx,
		SymlinkBlocked:       in.SymlinkBlocked,
		PathTraversalBlocked: in.PathTraversalBlocked,
		PermissionDenied:     in.PermissionDenied,
		SizeLimitBlocked:     in.SizeLimitBlocked,
		ArchiveRejected:      in.ArchiveRejected,
		ProjectedSyncOps:     in.ProjectedSyncOps,
		ProjectedSyncErrors:  in.ProjectedSyncErrors,
	}
}

// runtimeInfoObserverBridge caches bounded runtime posture probes and bridges
// instance.RuntimeTelemetryDriver into solosource.RuntimeInfoObserver +
// telemetry.RuntimeMetricsRecorder.
type runtimeInfoObserverBridge struct {
	driver            instance.RuntimeTelemetryDriver
	fallbackKind      string
	fallbackIsolation string
	metrics           *telemetry.RuntimeMetricsRecorder
	ttl               time.Duration

	mu       sync.Mutex
	cached   solosource.ObservedRuntimeInfo
	cachedAt time.Time
}

func (b *runtimeInfoObserverBridge) ObserveRuntimeInfo(ctx context.Context) (solosource.ObservedRuntimeInfo, error) {
	if ctx != nil && ctx.Err() != nil {
		return solosource.ObservedRuntimeInfo{}, ctx.Err()
	}
	now := time.Now().UTC()
	if b == nil || b.driver == nil {
		info := solosource.ObservedRuntimeInfo{
			RuntimeKind:      b.fallbackKind,
			IsolationProfile: b.fallbackIsolation,
			Healthy:          true,
			ObservedAt:       now,
		}
		if b != nil && b.metrics != nil {
			b.metrics.SetRuntimeInfo(info.RuntimeKind, info.IsolationProfile)
			b.metrics.SetRuntimeHealthy(info.RuntimeKind, info.Healthy)
		}
		return info, nil
	}

	ttl := b.ttl
	if ttl <= 0 {
		ttl = fleetRuntimeInfoCacheTTL
	}
	b.mu.Lock()
	if !b.cachedAt.IsZero() && now.Sub(b.cachedAt) < ttl {
		cp := b.cached
		if len(cp.Capabilities) > 0 {
			cp.Capabilities = append([]string(nil), cp.Capabilities...)
		}
		b.mu.Unlock()
		return cp, nil
	}
	b.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, fleetStatsRefreshTimeout)
	defer cancel()
	rt, err := b.driver.ObserveRuntimeTelemetry(probeCtx)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return solosource.ObservedRuntimeInfo{}, ctx.Err()
		}
		if b.metrics != nil {
			b.metrics.SetRuntimeHealthy(b.fallbackKind, false)
		}
		return solosource.ObservedRuntimeInfo{}, err
	}
	rk := string(rt.Kind)
	if rk == "" || rk == string(instance.RuntimeKindUnknown) {
		rk = b.fallbackKind
	}
	iso := strings.TrimSpace(rt.IsolationProfile)
	if iso == "" || iso == "unknown" {
		iso = b.fallbackIsolation
	}
	info := solosource.ObservedRuntimeInfo{
		RuntimeKind:      rk,
		IsolationProfile: iso,
		Healthy:          rt.Healthy,
		Version:          rt.Version,
		Capabilities:     append([]string(nil), rt.Capabilities...),
		ObservedAt:       rt.ObservedAt,
	}
	if info.ObservedAt.IsZero() {
		info.ObservedAt = now
	}
	if b.metrics != nil {
		b.metrics.SetRuntimeInfo(info.RuntimeKind, info.IsolationProfile)
		b.metrics.SetRuntimeHealthy(info.RuntimeKind, info.Healthy)
	}

	b.mu.Lock()
	b.cached = info
	b.cachedAt = now
	b.mu.Unlock()
	return info, nil
}

// sessionTelemetryObserverBridge aggregates read-only Live, Gateway, and
// Recording state into composable.SessionTelemetryObserver without coupling
// internal/composable root to those subpackages.
type sessionTelemetryObserverBridge struct {
	liveAuth *live.Authority
	gateway  *gateway.Server
	recSvc   *recording.Service
	metrics  *telemetry.RuntimeMetricsRecorder
}

func (b *sessionTelemetryObserverBridge) ObserveSessions(ctx context.Context) (
	totals composable.ObservedSessionTotals,
	bySlot map[string]composable.ObservedSlotSessionInfo,
	grantsByWorkspace map[string]int,
) {
	bySlot = make(map[string]composable.ObservedSlotSessionInfo)
	grantsByWorkspace = make(map[string]int)
	if b == nil || (ctx != nil && ctx.Err() != nil) {
		return totals, bySlot, grantsByWorkspace
	}

	if b.liveAuth != nil {
		ls := b.liveAuth.ObserveState()
		totals.ActiveLiveConns = ls.TotalConns
		totals.ActiveTerminal = ls.TerminalConns
		totals.ActiveRFB = ls.RFBConns
		totals.ActiveWebRTC = ls.WebRTCConns
		totals.ActiveControlLease = len(ls.ActiveLeases)
		for slotID, n := range ls.ConnsBySlot {
			info := bySlot[slotID]
			info.ActiveLiveConns = n
			bySlot[slotID] = info
		}
		for slotID, lease := range ls.ActiveLeases {
			info := bySlot[slotID]
			info.ControlLeaseActive = true
			info.ControlFence = lease.ControlFence
			info.ControlHolder = lease.HolderSubject
			info.ControlLeaseExpires = lease.ExpiresAt
			bySlot[slotID] = info
		}
	}

	if b.gateway != nil {
		gs := b.gateway.ObserveState()
		totals.ActiveGatewayGrant = gs.ActiveGrants + gs.ActiveSessions
		totals.ActiveGatewayConns = gs.ActiveConns
		for slotID, n := range gs.ConnsBySlot {
			info := bySlot[slotID]
			info.ActiveGatewayConns = n
			bySlot[slotID] = info
		}
		for wsKey, n := range gs.GrantsByWorkspaceKey {
			grantsByWorkspace[wsKey] = n
		}
	}

	if b.recSvc != nil {
		rs := b.recSvc.ObserveState()
		totals.ActiveRecordings = rs.ActiveRecordings
		for slotID, n := range rs.ActiveBySlot {
			info := bySlot[slotID]
			info.ActiveRecordings = n
			bySlot[slotID] = info
		}
	}

	if b.metrics != nil {
		b.metrics.SetControlLeasesActive("composable", int64(totals.ActiveControlLease))
		b.metrics.SetGatewayGrantsActive("composable", int64(totals.ActiveGatewayGrant))
		b.metrics.SetRecordingsActive("composable", int64(totals.ActiveRecordings))
	}
	return totals, bySlot, grantsByWorkspace
}

// workspaceStorageObserverBridge adapts storage/workspace.Manager's read-only
// ObserveWorkspaceStorage into composable.WorkspaceStorageObserver.
type workspaceStorageObserverBridge struct {
	mgr *workspace.Manager
}

func (b *workspaceStorageObserverBridge) ObserveWorkspaceStorage(ctx context.Context, tenantID, workspaceID, sessionID string) composable.ObservedStorageSummary {
	if b == nil || b.mgr == nil {
		return composable.ObservedStorageSummary{}
	}
	obs := b.mgr.ObserveWorkspaceStorage(ctx, tenantID, workspaceID, sessionID)
	var lastSync time.Time
	if obs.LastFlushedAt != nil && !obs.LastFlushedAt.IsZero() {
		lastSync = obs.LastFlushedAt.UTC()
	}
	backendStr := string(obs.BackendKind)
	if backendStr == "" {
		backendStr = "docker_volume"
	}
	syncStr := string(obs.SyncState)
	if syncStr == "" {
		syncStr = string(workspace.SyncStateLocalOnly)
	}
	return composable.ObservedStorageSummary{
		Backend:      backendStr,
		SyncState:    syncStr,
		DirtyPending: obs.DirtyPending,
		Generation:   obs.Generation,
		ETagShort:    obs.ETagShort,
		Tier1Tmpfs:   true,
		Tier2Local:   backendStr != "ephemeral",
		Tier3Cloud:   obs.BackendKind == workspace.BackendS3,
		LastSyncAt:   lastSync,
	}
}

var (
	_ instance.ContainerStatsDriver         = (*asyncContainerStatsCache)(nil)
	_ composable.SlotStatsObserver          = (*asyncContainerStatsCache)(nil)
	_ solosource.StandaloneInstanceObserver = (*standaloneInstanceObserverBridge)(nil)
	_ solosource.RuntimeInfoObserver        = (*runtimeInfoObserverBridge)(nil)
	_ composable.SessionTelemetryObserver   = (*sessionTelemetryObserverBridge)(nil)
	_ composable.WorkspaceStorageObserver   = (*workspaceStorageObserverBridge)(nil)
)
