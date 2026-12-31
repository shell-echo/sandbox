package fleet

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SyncOnce executes a bounded-parallel per-source single-flight sync across
// all registered sources, then publishes an atomic aggregate snapshot (R1).
// HTTP readers never block on source fetches or aggregate serialization.
func (p *Projection) SyncOnce(ctx context.Context) {
	if p == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := p.clock().UTC()

	var anyFailed atomic.Bool
	if len(p.sources) == 1 {
		if !p.syncSource(ctx, p.sources[0], now) {
			anyFailed.Store(true)
		}
	} else {
		sem := make(chan struct{}, maxParallelFetches)
		var wg sync.WaitGroup
		for _, st := range p.sources {
			wg.Add(1)
			go func(src *sourceState) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				if !p.syncSource(ctx, src, now) {
					anyFailed.Store(true)
				}
			}(st)
		}
		wg.Wait()
	}

	p.aggregateMu.Lock()
	defer p.aggregateMu.Unlock()
	p.rebuildAggregate(p.clock().UTC(), anyFailed.Load())
}

func (p *Projection) syncSource(ctx context.Context, st *sourceState, now time.Time) (ok bool) {
	// Per-source single-flight I/O serialization with monotonic attemptSeq (R1).
	st.fetchMu.Lock()
	defer st.fetchMu.Unlock()
	st.attemptSeq++

	fetchCtx, cancel := context.WithTimeout(ctx, p.cfg.FetchTimeout)
	defer cancel() // guaranteed release even on panic (M10)

	defer func() {
		if recover() != nil {
			st.dataMu.Lock()
			st.status = SourceUnavailable
			st.dataMu.Unlock()
			p.metrics.ObserveSync(false)
			p.reportError("source_fetch_panic")
			ok = false
		}
	}()

	rawSnap, err := st.source.Fetch(fetchCtx)
	if err != nil || fetchCtx.Err() != nil {
		st.dataMu.Lock()
		st.status = SourceUnavailable
		st.dataMu.Unlock()
		p.metrics.ObserveSync(false)
		return false
	}

	fetchNow := p.clock().UTC()
	obsAt := rawSnap.ObservedAt.UTC()
	if obsAt.IsZero() {
		if st.scopedRefs {
			st.dataMu.Lock()
			st.status = SourceDegraded
			st.dataMu.Unlock()
			p.metrics.ObserveSync(false)
			p.reportError("source_missing_observed_at")
			return false
		}
		obsAt = fetchNow
	}
	// Guard against future-clock-skewed peers poisoning prevAsOf forever (ADR 0065).
	if obsAt.After(fetchNow.Add(maxFutureClockSkew)) {
		st.dataMu.Lock()
		st.status = SourceDegraded
		st.dataMu.Unlock()
		p.metrics.ObserveSync(false)
		p.reportError("source_clock_skew")
		return false
	}

	st.dataMu.Lock()
	prevAsOf := st.asOf
	st.dataMu.Unlock()
	if !prevAsOf.IsZero() && obsAt.Before(prevAsOf) {
		st.dataMu.Lock()
		st.status = SourceDegraded
		st.dataMu.Unlock()
		p.metrics.ObserveSync(false)
		return false
	}

	// Lightweight (rank, ref, idx) sort BEFORE allocating SlotSummary slices (M4).
	// Also detect duplicate refs and reverse-handle collisions across the FULL
	// pre-truncation set so conflicting bindings fail closed (ADR 0065 M01).
	type wsRankKey struct {
		rank   int
		ref    string
		handle string
		idx    int
	}
	sourceDegraded := rawSnap.Degraded
	refCounts := make(map[string]int, len(rawSnap.Workspaces))
	handleCounts := make(map[string]int, len(rawSnap.Workspaces))
	ranked := make([]wsRankKey, len(rawSnap.Workspaces))
	for i, rawWS := range rawSnap.Workspaces {
		wsState := NormalizeWorkspaceState(rawWS.State)
		var ref string
		if st.scopedRefs {
			ref = p.redactor.WorkspaceRefScoped(st.sourceID, rawWS.TenantID, rawWS.WorkspaceID)
		} else {
			ref = p.redactor.WorkspaceRef(rawWS.TenantID, rawWS.WorkspaceID)
		}
		handle := strings.TrimSpace(rawWS.WorkspaceHandle)
		// M01: Only check cross-tenant reverse-handle collisions for explicit
		// WorkspaceHandle or scoped multi-cluster sources; in unscoped Solo mode,
		// distinct tenants may legitimately own identical raw WorkspaceIDs.
		if handle == "" {
			if st.scopedRefs {
				handle = rawWS.WorkspaceID
			} else {
				handle = fmt.Sprintf("%d:%s:%s", len(rawWS.TenantID), rawWS.TenantID, rawWS.WorkspaceID)
			}
		}
		refCounts[ref]++
		if handle != "" {
			handleCounts[handle]++
		}
		// M01: Scan slot-level collisions across ALL pre-truncation workspaces
		// so conflicts beyond MaxWorkspaces still degrade the source.
		if hasDuplicateSlotInRawWorkspace(rawWS) {
			sourceDegraded = true
		}
		ranked[i] = wsRankKey{
			rank:   StateRank(wsState),
			ref:    ref,
			handle: handle,
			idx:    i,
		}
	}
	conflictingWSRefs := make(map[string]struct{})
	for _, rk := range ranked {
		if refCounts[rk.ref] > 1 || (rk.handle != "" && handleCounts[rk.handle] > 1) {
			sourceDegraded = true
			conflictingWSRefs[rk.ref] = struct{}{}
		}
	}
	slices.SortFunc(ranked, func(a, b wsRankKey) int {
		if a.rank != b.rank {
			if a.rank < b.rank {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ref, b.ref)
	})
	wsTruncated := false
	if len(ranked) > p.cfg.MaxWorkspaces {
		ranked = ranked[:p.cfg.MaxWorkspaces]
		wsTruncated = true
	}

	retainedKeyHashes := make(map[string]string, len(ranked))
	for _, rk := range ranked {
		if kh := rawSnap.Workspaces[rk.idx].WorkspaceKeyHash; kh != "" {
			retainedKeyHashes[kh] = rk.ref
		}
	}

	qHashes := make(map[string]struct{})
	qTotal := len(rawSnap.Quarantined)
	qRunning := 0
	qTruncated := qTotal > p.cfg.MaxQuarantined
	qLimit := qTotal
	if qLimit > p.cfg.MaxQuarantined {
		qLimit = p.cfg.MaxQuarantined
	}
	qItems := make([]SanitizedQuarantinedSlot, 0, qLimit)
	for i, q := range rawSnap.Quarantined {
		if q.Running {
			qRunning++
		}
		var wsRef string
		if q.WorkspaceKeyHash != "" {
			if mappedRef, relevant := retainedKeyHashes[q.WorkspaceKeyHash]; relevant {
				qHashes[q.WorkspaceKeyHash] = struct{}{}
				wsRef = mappedRef
			}
		}
		if i < qLimit && strings.TrimSpace(q.SlotID) != "" {
			qItems = append(qItems, SanitizedQuarantinedSlot{
				SlotRef:        p.redactor.QuarantinedRef(q.SlotID),
				WorkspaceRef:   wsRef,
				Running:        q.Running,
				CapabilityType: NormalizeCapabilityType(q.CapabilityID),
				ObservedAt:     q.ObservedAt.UTC(),
			})
		}
	}

	defaultRuntimeKind := RuntimeKindUnknown
	var sanitizedRuntimes []RuntimeSummary
	if rawSnap.Runtime != nil {
		rt := sanitizeRuntimeSummary(st, *rawSnap.Runtime, obsAt)
		sanitizedRuntimes = append(sanitizedRuntimes, rt)
		if rt.RuntimeKind != RuntimeKindUnknown {
			defaultRuntimeKind = rt.RuntimeKind
		}
	}
	for _, rrt := range rawSnap.Runtimes {
		rt := sanitizeRuntimeSummary(st, rrt, obsAt)
		sanitizedRuntimes = append(sanitizedRuntimes, rt)
		if defaultRuntimeKind == RuntimeKindUnknown && rt.RuntimeKind != RuntimeKindUnknown {
			defaultRuntimeKind = rt.RuntimeKind
		}
	}
	sanitizedCatalog := sanitizeCatalogSummary(rawSnap.Catalog)

	// Lightweight (rank, ref, idx) sort for standalone instances BEFORE allocation.
	type instRankKey struct {
		rank int
		ref  string
		idx  int
	}
	instRanked := make([]instRankKey, 0, len(rawSnap.Instances))
	for i, rawInst := range rawSnap.Instances {
		id := strings.TrimSpace(rawInst.InstanceID)
		if id == "" {
			id = strings.TrimSpace(rawInst.InstanceHandle)
		}
		if id == "" {
			sourceDegraded = true
			continue
		}
		var ref string
		if st.scopedRefs {
			ref = p.redactor.InstanceRefScoped(st.sourceID, id)
		} else {
			ref = p.redactor.InstanceRef(id)
		}
		instState := NormalizeInstanceState(rawInst.State)
		instRanked = append(instRanked, instRankKey{
			rank: InstanceStateRank(instState),
			ref:  ref,
			idx:  i,
		})
	}
	slices.SortFunc(instRanked, func(a, b instRankKey) int {
		if a.rank != b.rank {
			if a.rank < b.rank {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ref, b.ref)
	})
	instTruncated := false
	if len(instRanked) > p.cfg.MaxInstances {
		instRanked = instRanked[:p.cfg.MaxInstances]
		instTruncated = true
	}
	sanitizedInstances := make([]InstanceDetail, 0, len(instRanked))
	seenInstRefs := make(map[string]struct{}, len(instRanked))
	for _, rk := range instRanked {
		if _, dup := seenInstRefs[rk.ref]; dup {
			sourceDegraded = true
			continue
		}
		seenInstRefs[rk.ref] = struct{}{}
		sanitizedInstances = append(sanitizedInstances, p.sanitizeInstance(st, rawSnap.Instances[rk.idx], rk.ref, defaultRuntimeKind, obsAt))
	}
	slices.SortFunc(sanitizedInstances, compareInstanceDetail)

	details := make([]WorkspaceDetail, 0, len(ranked))
	wsRoutes := make(map[string]ResourceBinding, len(ranked))
	slotRoutes := make(map[string]ResourceBinding, len(ranked)*2)
	seenWSRefs := make(map[string]struct{}, len(ranked))
	for _, rk := range ranked {
		if _, dup := seenWSRefs[rk.ref]; dup {
			sourceDegraded = true
			continue
		}
		seenWSRefs[rk.ref] = struct{}{}
		rawWS := rawSnap.Workspaces[rk.idx]
		detail, wsBind, slotBinds, slotConflict := p.sanitizeWorkspace(st, rawWS, rk.ref, rawSnap.SourceEpoch, defaultRuntimeKind, obsAt, qHashes)
		if slotConflict {
			sourceDegraded = true
		}
		details = append(details, detail)
		if _, conflicted := conflictingWSRefs[rk.ref]; !conflicted {
			wsRoutes[rk.ref] = wsBind
			for k, sb := range slotBinds {
				slotRoutes[k] = sb
			}
		}
	}
	slices.SortFunc(details, compareWorkspaceDetail)

	var sessionsCopy *SessionActivitySummary
	if rawSnap.Sessions != nil {
		cp := sanitizeSessionActivity(*rawSnap.Sessions)
		sessionsCopy = &cp
	}
	var execJobsCopy *ExecJobsOverview
	if rawSnap.ExecJobs != nil {
		cp := sanitizeExecJobsOverview(*rawSnap.ExecJobs)
		execJobsCopy = &cp
	}
	var fileSecCopy *FileSecuritySummary
	if rawSnap.FileSecurity != nil {
		cp := sanitizeFileSecuritySummary(*rawSnap.FileSecurity)
		fileSecCopy = &cp
	}
	var snapCopy *SnapshotOverview
	if rawSnap.Snapshots != nil {
		cp := sanitizeSnapshotOverview(*rawSnap.Snapshots)
		snapCopy = &cp
	}

	st.dataMu.Lock()
	st.runtimes = sanitizedRuntimes
	st.workspaces = details
	st.instances = sanitizedInstances
	st.wsRoutes = wsRoutes
	st.slotRoutes = slotRoutes
	st.sourceEpoch = strings.TrimSpace(rawSnap.SourceEpoch)
	st.qTotal = qTotal
	st.qRunning = qRunning
	st.qItems = qItems
	st.warmPool = cloneWarmPoolSnapshot(rawSnap.WarmPool)
	st.quota = rawSnap.Quota
	st.hibernation = rawSnap.Hibernation
	st.erasure = rawSnap.Erasure
	st.catalog = sanitizedCatalog
	st.sessions = sessionsCopy
	st.execJobs = execJobsCopy
	st.fileSecurity = fileSecCopy
	st.snapshots = snapCopy
	st.asOf = obsAt
	st.truncated = wsTruncated || qTruncated || instTruncated
	if sourceDegraded {
		st.status = SourceDegraded
	} else {
		st.status = SourceAvailable
	}
	st.dataMu.Unlock()
	p.metrics.ObserveSync(!sourceDegraded)
	return !sourceDegraded
}

func sanitizeRuntimeSummary(st *sourceState, raw RawRuntimeSummary, obsAt time.Time) RuntimeSummary {
	iso := raw.IsolationProfile
	if !IsValidIsolationProfile(iso) {
		iso = IsolationUnknown
	}
	caps := make([]string, 0, len(raw.Capabilities))
	seenCap := make(map[string]struct{}, len(raw.Capabilities))
	for _, c := range raw.Capabilities {
		clean := SanitizeFeatureFlag(c)
		if clean == "" {
			continue
		}
		if _, dup := seenCap[clean]; !dup {
			seenCap[clean] = struct{}{}
			caps = append(caps, clean)
		}
	}
	slices.Sort(caps)
	ts := raw.ObservedAt
	if ts.IsZero() {
		ts = obsAt
	}
	return RuntimeSummary{
		SourceName:       st.name,
		ClusterAlias:     st.clusterAlias,
		RuntimeKind:      NormalizeRuntimeKind(raw.RuntimeKind),
		IsolationProfile: iso,
		Healthy:          raw.Healthy,
		Version:          SanitizeVersion(raw.Version),
		Capabilities:     caps,
		ObservedAt:       formatOptionalTime(ts),
	}
}

func sanitizeCatalogSummary(raw *RawCatalogSummary) *CatalogSummary {
	if raw == nil || !raw.Available {
		return nil
	}
	n := len(raw.Capabilities)
	if n > maxCatalogCapabilities {
		n = maxCatalogCapabilities
	}
	caps := make([]CatalogCapabilitySummary, 0, n)
	for i := 0; i < n; i++ {
		c := raw.Capabilities[i]
		caps = append(caps, CatalogCapabilitySummary{
			CapabilityType:      NormalizeCapabilityType(c.ID),
			Source:              NormalizeCapabilitySource(c.Source),
			Version:             SanitizeVersion(c.Version),
			Category:            NormalizeCapabilityCategory(c.Category),
			AdapterKind:         NormalizeAdapterKind(c.AdapterKind),
			Enabled:             c.Enabled,
			WorkspaceMountMode:  NormalizeWorkspaceMountMode(c.WorkspaceMountMode),
			SpecDigestShort:     SanitizeShortDigest(c.SpecDigestShort),
			WarmMaxIdle:         max(0, c.WarmMaxIdle),
			MemoryLimitBytes:    max(int64(0), c.MemoryLimitBytes),
			NanoCPUs:            max(int64(0), c.NanoCPUs),
			PidsLimit:           max(int64(0), c.PidsLimit),
			ProjectedTmpfsBytes: max(int64(0), c.ProjectedTmpfsBytes),
		})
	}
	slices.SortFunc(caps, func(a, b CatalogCapabilitySummary) int {
		return strings.Compare(a.CapabilityType, b.CapabilityType)
	})
	return &CatalogSummary{
		Available:    true,
		Revision:     raw.Revision,
		LastReloadAt: formatOptionalTime(raw.LastReloadAt),
		BuiltinTotal: max(0, raw.BuiltinTotal),
		PluginTotal:  max(0, raw.PluginTotal),
		EnabledTotal: max(0, raw.EnabledTotal),
		Capabilities: caps,
	}
}

func sanitizeResourceTelemetry(raw *RawResourceStats, defaultMemLimit, defaultNanoCPUs, defaultPidsLimit int64) *ResourceTelemetry {
	if raw == nil {
		return nil
	}
	cpuPct := raw.CPUPercent
	if cpuPct < 0 || math.IsNaN(cpuPct) || math.IsInf(cpuPct, 0) {
		cpuPct = 0
	}
	memLimit := max(int64(0), raw.MemoryLimitBytes)
	if memLimit == 0 {
		memLimit = max(int64(0), defaultMemLimit)
	}
	nanoCPUs := max(int64(0), raw.NanoCPUsLimit)
	if nanoCPUs == 0 {
		nanoCPUs = max(int64(0), defaultNanoCPUs)
	}
	pidsLimit := max(int64(0), raw.PIDsLimit)
	if pidsLimit == 0 {
		pidsLimit = max(int64(0), defaultPidsLimit)
	}
	if !raw.Available && memLimit == 0 && nanoCPUs == 0 && pidsLimit == 0 {
		return nil
	}
	return &ResourceTelemetry{
		Available:        raw.Available,
		CPUPercent:       cpuPct,
		NanoCPUsLimit:    nanoCPUs,
		MemoryUsedBytes:  max(int64(0), raw.MemoryUsedBytes),
		MemoryLimitBytes: memLimit,
		PIDsUsed:         max(int64(0), raw.PIDsUsed),
		PIDsLimit:        pidsLimit,
		SampledAt:        formatOptionalTime(raw.SampledAt),
	}
}

func sanitizeProjectedMountSummary(raw *RawProjectedMountSummary) *ProjectedMountSummary {
	if raw == nil {
		return nil
	}
	mode := NormalizeProjectedMountMode(raw.MountMode)
	return &ProjectedMountSummary{
		MountMode:  mode,
		TmpfsBytes: max(int64(0), raw.TmpfsBytes),
		ReadOnly:   raw.ReadOnly || mode == ProjectedMountRO,
		FileCount:  max(0, raw.FileCount),
		LastSyncAt: formatOptionalTime(raw.LastSyncAt),
	}
}

func sanitizeStorageSummary(raw *RawStorageSummary) *StorageSummary {
	if raw == nil {
		return nil
	}
	return &StorageSummary{
		Backend:           NormalizeStorageBackend(raw.Backend),
		SyncState:         NormalizeStorageSyncState(raw.SyncState),
		DirtyPending:      raw.DirtyPending,
		StorageGeneration: raw.Generation,
		ETagShort:         SanitizeShortDigest(raw.ETagShort),
		Tier1Tmpfs:        raw.Tier1Tmpfs,
		Tier2Local:        raw.Tier2Local,
		Tier3Cloud:        raw.Tier3Cloud,
		LastSyncAt:        formatOptionalTime(raw.LastSyncAt),
		SnapshotCount:     max(0, raw.SnapshotCount),
		SnapshotBytes:     max(int64(0), raw.SnapshotBytes),
		LatestSnapshotAt:  formatOptionalTime(raw.LatestSnapshotAt),
	}
}

func sanitizeNetworkSummary(raw *RawNetworkSummary, fallbackPolicy string) *NetworkSummary {
	if raw == nil {
		return nil
	}
	policyAlias := NormalizeEgressPolicyAlias(raw.PolicyRef)
	if policyAlias == "none" && fallbackPolicy != "" {
		policyAlias = fallbackPolicy
	}
	return &NetworkSummary{
		Mode:              NormalizeNetworkMode(raw.Mode),
		PolicyAlias:       policyAlias,
		Allowed:           max(int64(0), raw.Allowed),
		Denied:            max(int64(0), raw.Denied),
		QuotaExceeded:     max(int64(0), raw.QuotaExceeded),
		Revoked:           max(int64(0), raw.Revoked),
		Errors:            max(int64(0), raw.Errors),
		LastBlockedReason: SanitizeEgressBlockReason(raw.LastBlockedReason),
		LastBlockedAt:     formatOptionalTime(raw.LastBlockedAt),
	}
}

func sanitizeFileSecuritySummary(in FileSecuritySummary) FileSecuritySummary {
	return FileSecuritySummary{
		ReadOps:              max(int64(0), in.ReadOps),
		WriteOps:             max(int64(0), in.WriteOps),
		DeleteOps:            max(int64(0), in.DeleteOps),
		ArchivePackOps:       max(int64(0), in.ArchivePackOps),
		ArchiveExtractOps:    max(int64(0), in.ArchiveExtractOps),
		BytesRx:              max(int64(0), in.BytesRx),
		BytesTx:              max(int64(0), in.BytesTx),
		SymlinkBlocked:       max(int64(0), in.SymlinkBlocked),
		PathTraversalBlocked: max(int64(0), in.PathTraversalBlocked),
		PermissionDenied:     max(int64(0), in.PermissionDenied),
		SizeLimitBlocked:     max(int64(0), in.SizeLimitBlocked),
		ArchiveRejected:      max(int64(0), in.ArchiveRejected),
		ProjectedSyncOps:     max(int64(0), in.ProjectedSyncOps),
		ProjectedSyncErrors:  max(int64(0), in.ProjectedSyncErrors),
	}
}

func sanitizeSessionActivity(in SessionActivitySummary) SessionActivitySummary {
	return SessionActivitySummary{
		ActiveLiveConns:     max(0, in.ActiveLiveConns),
		ActiveTerminal:      max(0, in.ActiveTerminal),
		ActiveRFB:           max(0, in.ActiveRFB),
		ActiveWebRTC:        max(0, in.ActiveWebRTC),
		ActiveControlLeases: max(0, in.ActiveControlLeases),
		ActiveGatewayGrants: max(0, in.ActiveGatewayGrants),
		ActiveGatewayConns:  max(0, in.ActiveGatewayConns),
		ActiveRecordings:    max(0, in.ActiveRecordings),
	}
}

func sanitizeExecJobsOverview(in ExecJobsOverview) ExecJobsOverview {
	return ExecJobsOverview{
		Active:       max(0, in.Active),
		Exited:       max(0, in.Exited),
		TimedOut:     max(0, in.TimedOut),
		IdleTimedOut: max(0, in.IdleTimedOut),
		Cancelled:    max(0, in.Cancelled),
		Failed:       max(0, in.Failed),
		Reaped:       max(0, in.Reaped),
	}
}

func sanitizeSnapshotOverview(in SnapshotOverview) SnapshotOverview {
	return SnapshotOverview{
		Available:          in.Available,
		TotalCount:         max(0, in.TotalCount),
		TotalArchiveBytes:  max(int64(0), in.TotalArchiveBytes),
		TotalExpandedBytes: max(int64(0), in.TotalExpandedBytes),
		EncryptedCount:     max(0, in.EncryptedCount),
		PinnedCount:        max(0, in.PinnedCount),
		LatestSnapshotAt:   in.LatestSnapshotAt,
	}
}

func (p *Projection) sanitizeExecJobs(st *sourceState, scopeID string, rawJobs []RawExecJob, slotRefMap map[string]string, asOf time.Time) []ExecJobSummary {
	if len(rawJobs) == 0 {
		return nil
	}
	sorted := make([]RawExecJob, len(rawJobs))
	copy(sorted, rawJobs)
	slices.SortFunc(sorted, func(a, b RawExecJob) int {
		if !a.StartedAt.Equal(b.StartedAt) {
			if a.StartedAt.After(b.StartedAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(b.JobID, a.JobID)
	})
	if len(sorted) > maxRecentExecJobsPerEntity {
		sorted = sorted[:maxRecentExecJobsPerEntity]
	}
	out := make([]ExecJobSummary, 0, len(sorted))
	for _, rj := range sorted {
		if strings.TrimSpace(rj.JobID) == "" {
			continue
		}
		var jobRef string
		if st.scopedRefs {
			jobRef = p.redactor.ExecJobRefScoped(st.sourceID, scopeID, rj.JobID)
		} else {
			jobRef = p.redactor.ExecJobRef(scopeID, rj.JobID)
		}
		var slotRef string
		if rj.SlotID != "" {
			if mapped, ok := slotRefMap[rj.SlotID]; ok {
				slotRef = mapped
			} else if st.scopedRefs {
				slotRef = p.redactor.SlotRefScoped(st.sourceID, scopeID, rj.SlotID)
			} else {
				slotRef = p.redactor.SlotRef(rj.SlotID)
			}
		}
		var exitCode *int
		if rj.ExitCode != nil {
			c := *rj.ExitCode
			exitCode = &c
		}
		var durMS int64
		if !rj.StartedAt.IsZero() {
			end := asOf
			if rj.FinishedAt != nil && !rj.FinishedAt.IsZero() {
				end = rj.FinishedAt.UTC()
			}
			if end.After(rj.StartedAt) {
				durMS = end.Sub(rj.StartedAt).Milliseconds()
			}
		}
		var capType string
		if rj.Capability != "" {
			capType = NormalizeCapabilityType(rj.Capability)
		}
		var finStr string
		if rj.FinishedAt != nil {
			finStr = formatOptionalTime(*rj.FinishedAt)
		}
		out = append(out, ExecJobSummary{
			JobRef:         jobRef,
			SlotRef:        slotRef,
			CapabilityType: capType,
			State:          NormalizeExecJobState(rj.State),
			ExitCode:       exitCode,
			OutputBytes:    max(0, rj.OutputBytes),
			DurationMS:     max(int64(0), durMS),
			StartedAt:      formatOptionalTime(rj.StartedAt),
			FinishedAt:     finStr,
		})
	}
	return out
}

func (p *Projection) sanitizeInstance(st *sourceState, raw RawInstance, instRef string, defaultRuntime RuntimeKind, asOf time.Time) InstanceDetail {
	rk := NormalizeRuntimeKind(raw.RuntimeKind)
	if rk == RuntimeKindUnknown && defaultRuntime != RuntimeKindUnknown {
		rk = defaultRuntime
	}
	iso := raw.IsolationProfile
	if !IsValidIsolationProfile(iso) {
		iso = IsolationUnknown
	}
	state := NormalizeInstanceState(raw.State)
	health := HealthHealthy
	anomaly := false
	switch state {
	case InstanceFailed:
		health = HealthDegraded
		anomaly = true
	case InstanceUnknown:
		health = HealthUnknown
		anomaly = true
	}
	storageBackend := NormalizeStorageBackend(raw.StorageBackend)
	projected := sanitizeProjectedMountSummary(raw.ProjectedMount)
	projectedMode := ProjectedMountDisabled
	if projected != nil {
		projectedMode = projected.MountMode
	}
	netMode := NetworkModeUnknown
	if raw.NetworkMode != "" {
		netMode = NormalizeNetworkMode(raw.NetworkMode)
	}
	var fsPtr *FileSecuritySummary
	var secBlocks int64
	if raw.FileSecurity != nil {
		cp := sanitizeFileSecuritySummary(*raw.FileSecurity)
		secBlocks = cp.TotalBlocks()
		if !cp.IsZero() {
			fsPtr = &cp
		}
	}
	var uptimeSec int64
	startAt := raw.StartedAt
	if startAt.IsZero() {
		startAt = raw.CreatedAt
	}
	if state == InstanceRunning && !startAt.IsZero() && asOf.After(startAt) {
		uptimeSec = int64(asOf.Sub(startAt).Seconds())
	}
	scopeID := raw.InstanceID
	if scopeID == "" {
		scopeID = raw.InstanceHandle
	}
	recentJobs := p.sanitizeExecJobs(st, scopeID, raw.RecentExecJobs, nil, asOf)

	return InstanceDetail{
		InstanceSummary: InstanceSummary{
			InstanceRef:        instRef,
			ClusterAlias:       st.clusterAlias,
			RuntimeKind:        rk,
			IsolationProfile:   iso,
			WorkloadType:       NormalizeWorkloadType(raw.WorkloadType),
			State:              state,
			HealthStatus:       health,
			StorageBackend:     storageBackend,
			ProjectedMountMode: projectedMode,
			NetworkMode:        netMode,
			ActiveExecJobs:     max(0, raw.ActiveExecJobs),
			SecurityBlocks:     secBlocks,
			Anomaly:            anomaly,
			UptimeSeconds:      max(int64(0), uptimeSec),
			Resources:          sanitizeResourceTelemetry(raw.Resources, 0, 0, 0),
			CreatedAt:          formatOptionalTime(raw.CreatedAt),
			UpdatedAt:          formatOptionalTime(raw.UpdatedAt),
		},
		ProjectedMount: projected,
		FileSecurity:   fsPtr,
		RecentExecJobs: recentJobs,
	}
}

func (p *Projection) sanitizeWorkspace(st *sourceState, raw RawWorkspace, wsRef, sourceEpoch string, defaultRuntime RuntimeKind, asOf time.Time, qHashes map[string]struct{}) (WorkspaceDetail, ResourceBinding, map[string]ResourceBinding, bool) {
	var tenantAlias string
	if st.scopedRefs {
		tenantAlias = p.redactor.TenantAliasScoped(st.sourceID, raw.TenantID)
	} else {
		tenantAlias = p.redactor.TenantAlias(raw.TenantID)
	}
	wsState := NormalizeWorkspaceState(raw.State)
	iso := raw.IsolationProfile
	if !IsValidIsolationProfile(iso) {
		iso = IsolationUnknown
	}
	egressAlias := NormalizeEgressPolicyAlias(raw.NetworkPolicyRef)

	wsHandle := strings.TrimSpace(raw.WorkspaceHandle)
	if wsHandle == "" {
		wsHandle = raw.WorkspaceID
	}

	slots := make([]SlotSummary, 0, len(raw.Slots))
	slotBinds := make(map[string]ResourceBinding, len(raw.Slots))
	slotRefCounts := make(map[string]int, len(raw.Slots))
	slotHandleCounts := make(map[string]int, len(raw.Slots))
	for _, rs := range raw.Slots {
		var sr string
		if st.scopedRefs {
			sr = p.redactor.SlotRefScoped(st.sourceID, raw.WorkspaceID, rs.SlotID)
		} else {
			sr = p.redactor.SlotRef(rs.SlotID)
		}
		slotRefCounts[sr]++
		sh := strings.TrimSpace(rs.SlotHandle)
		if sh == "" {
			sh = rs.SlotID
		}
		if sh != "" {
			slotHandleCounts[sh]++
		}
	}
	seenSlotRefs := make(map[string]struct{}, len(raw.Slots))
	slotConflict := false
	capSet := make(map[string]struct{}, len(raw.Slots))
	readySlots := 0
	var maxIdle int64
	var totalMem int64
	slotAnomaly := false
	slotRefByID := make(map[string]string, len(raw.Slots))
	var derivedProjected *ProjectedMountSummary

	for _, rs := range raw.Slots {
		var slotRef string
		if st.scopedRefs {
			slotRef = p.redactor.SlotRefScoped(st.sourceID, raw.WorkspaceID, rs.SlotID)
		} else {
			slotRef = p.redactor.SlotRef(rs.SlotID)
		}
		if _, dup := seenSlotRefs[slotRef]; dup {
			slotConflict = true
			continue
		}
		seenSlotRefs[slotRef] = struct{}{}
		if rs.SlotID != "" {
			slotRefByID[rs.SlotID] = slotRef
		}

		slotHandle := strings.TrimSpace(rs.SlotHandle)
		if slotHandle == "" {
			slotHandle = rs.SlotID
		}
		thisSlotConflicted := slotRefCounts[slotRef] > 1 || (slotHandle != "" && slotHandleCounts[slotHandle] > 1)
		if thisSlotConflicted {
			slotConflict = true
		}

		sState := NormalizeSlotState(rs.State)
		if sState == SlotReady {
			readySlots++
		}
		capType := NormalizeCapabilityType(rs.CapabilityID)
		capSet[capType] = struct{}{}
		errCat := NormalizeErrorCategory(rs.LastErrorCode)
		if sState == SlotFailed || sState == SlotOutcomeUnknown || errCat != ErrorNone {
			slotAnomaly = true
		}

		lastAct := rs.LastActivity
		if lastAct.IsZero() && !rs.LastActivityUnknown {
			lastAct = rs.CreatedAt
		}
		var idleSec int64
		if !rs.LastActivityUnknown && !lastAct.IsZero() && asOf.After(lastAct) {
			idleSec = int64(asOf.Sub(lastAct).Seconds())
		}
		if idleSec < 0 {
			idleSec = 0
		}
		if idleSec > maxIdle {
			maxIdle = idleSec
		}
		mem := rs.MemoryLimitBytes
		if mem < 0 {
			mem = 0
		}
		totalMem = addSatInt64(totalMem, mem)

		slotEgress := NormalizeEgressPolicyAlias(rs.EgressPolicyRef)
		if slotEgress == "none" && egressAlias != "none" {
			slotEgress = egressAlias
		}

		var capSource CapabilitySource
		if rs.CapabilitySource != "" {
			capSource = NormalizeCapabilitySource(rs.CapabilitySource)
		}
		var capVersion string
		if rs.CapabilityVersion != "" {
			capVersion = SanitizeVersion(rs.CapabilityVersion)
		}
		var category string
		if rs.CapabilityCategory != "" {
			category = NormalizeCapabilityCategory(rs.CapabilityCategory)
		}
		var adapterKind string
		if rs.AdapterKind != "" {
			adapterKind = NormalizeAdapterKind(rs.AdapterKind)
		}
		var wsMountMode string
		if rs.WorkspaceMountMode != "" {
			wsMountMode = NormalizeWorkspaceMountMode(rs.WorkspaceMountMode)
		}
		var uptimeSec int64
		uptimeStart := rs.ReadyAt
		if uptimeStart.IsZero() {
			uptimeStart = rs.CreatedAt
		}
		if sState == SlotReady && !uptimeStart.IsZero() && asOf.After(uptimeStart) {
			uptimeSec = int64(asOf.Sub(uptimeStart).Seconds())
		}
		slotProjected := sanitizeProjectedMountSummary(rs.ProjectedMount)
		if slotProjected != nil && slotProjected.MountMode != ProjectedMountDisabled {
			if derivedProjected == nil || (derivedProjected.MountMode != ProjectedMountRW && slotProjected.MountMode == ProjectedMountRW) {
				cp := *slotProjected
				derivedProjected = &cp
			}
		}
		var controlLease *SlotControlLease
		if rs.ControlLease != nil && rs.ControlLease.Active {
			var holderAlias string
			if strings.TrimSpace(rs.ControlLease.Holder) != "" {
				if st.scopedRefs {
					holderAlias = p.redactor.HolderAliasScoped(st.sourceID, rs.ControlLease.Holder)
				} else {
					holderAlias = p.redactor.HolderAlias(rs.ControlLease.Holder)
				}
			}
			var expIn int64
			if !rs.ControlLease.ExpiresAt.IsZero() && rs.ControlLease.ExpiresAt.After(asOf) {
				expIn = int64(rs.ControlLease.ExpiresAt.Sub(asOf).Seconds())
			}
			controlLease = &SlotControlLease{
				Active:           true,
				HolderAlias:      holderAlias,
				ControlFence:     rs.ControlLease.ControlFence,
				ExpiresInSeconds: expIn,
			}
		}

		slots = append(slots, SlotSummary{
			SlotRef:            slotRef,
			CapabilityType:     capType,
			CapabilitySource:   capSource,
			CapabilityVersion:  capVersion,
			Category:           category,
			AdapterKind:        adapterKind,
			WorkspaceMountMode: wsMountMode,
			SpecDigestShort:    SanitizeShortDigest(rs.SpecDigestShort),
			SlotGeneration:     rs.SlotGeneration,
			State:              sState,
			AccessMode:         NormalizeAccessMode(rs.AccessMode),
			IdleSeconds:        idleSec,
			IdleTTLSeconds:     max(int64(0), int64(rs.IdleDetachTTL.Seconds())),
			MaxLifetimeSeconds: max(int64(0), int64(rs.MaxLifetime.Seconds())),
			UptimeSeconds:      max(int64(0), uptimeSec),
			MemoryLimitBytes:   mem,
			NanoCPUs:           max(int64(0), rs.NanoCPUs),
			PidsLimit:          max(int64(0), rs.PidsLimit),
			WarmHit:            rs.WarmHit,
			Pinned:             rs.Pinned,
			ActiveStream:       rs.ActiveStream,
			EgressPolicyAlias:  slotEgress,
			ErrorCategory:      errCat,
			ProjectedMount:     slotProjected,
			Resources:          sanitizeResourceTelemetry(rs.Resources, mem, rs.NanoCPUs, rs.PidsLimit),
			ActiveExecJobs:     max(0, rs.ActiveExecJobs),
			ActiveLiveConns:    max(0, rs.ActiveLiveConns),
			ActiveGatewayConns: max(0, rs.ActiveGatewayConns),
			ActiveRecordings:   max(0, rs.ActiveRecordings),
			ControlLease:       controlLease,
			CreatedAt:          formatOptionalTime(rs.CreatedAt),
			UpdatedAt:          formatOptionalTime(rs.UpdatedAt),
		})
		if !thisSlotConflicted {
			slotBinds[slotRouteKey(wsRef, slotRef)] = ResourceBinding{
				SourceID:        st.sourceID,
				SourceEpoch:     strings.TrimSpace(sourceEpoch),
				ClusterAlias:    st.clusterAlias,
				WorkspaceRef:    wsRef,
				SlotRef:         slotRef,
				WorkspaceHandle: wsHandle,
				SlotHandle:      slotHandle,
				WorkspaceGen:    raw.Generation,
				SlotGen:         rs.SlotGeneration,
				ObservedAt:      asOf,
			}
		}
	}
	slices.SortFunc(slots, func(a, b SlotSummary) int {
		if c := strings.Compare(a.CapabilityType, b.CapabilityType); c != 0 {
			return c
		}
		return strings.Compare(a.SlotRef, b.SlotRef)
	})

	caps := make([]string, 0, len(capSet))
	for c := range capSet {
		caps = append(caps, c)
	}
	slices.Sort(caps)

	_, qHashHit := qHashes[raw.WorkspaceKeyHash]
	quarantined := raw.Quarantined || qHashHit
	anomaly := quarantined || slotAnomaly || wsState == WorkspaceFailed || wsState == WorkspaceOutcomeUnknown
	health := deriveHealthStatus(wsState, slotAnomaly, quarantined)

	rk := NormalizeRuntimeKind(raw.RuntimeKind)
	if rk == RuntimeKindUnknown && defaultRuntime != RuntimeKindUnknown {
		rk = defaultRuntime
	}
	storage := sanitizeStorageSummary(raw.Storage)
	var storageBackend StorageBackend
	var storageSync StorageSyncState
	if storage != nil {
		storageBackend = storage.Backend
		storageSync = storage.SyncState
	}
	netSummary := sanitizeNetworkSummary(raw.Network, egressAlias)
	var egressBlocked int64
	if netSummary != nil {
		egressBlocked = netSummary.TotalBlocked()
	}
	wsProjected := sanitizeProjectedMountSummary(raw.ProjectedMount)
	if wsProjected == nil {
		wsProjected = derivedProjected
	}
	var projectedMode ProjectedMountMode
	if wsProjected != nil {
		projectedMode = wsProjected.MountMode
	}
	var fsPtr *FileSecuritySummary
	var secBlocks int64
	if raw.FileSecurity != nil {
		cp := sanitizeFileSecuritySummary(*raw.FileSecurity)
		secBlocks = cp.TotalBlocks()
		if !cp.IsZero() {
			fsPtr = &cp
		}
	}
	recentJobs := p.sanitizeExecJobs(st, raw.WorkspaceID, raw.RecentExecJobs, slotRefByID, asOf)

	wsBind := ResourceBinding{
		SourceID:        st.sourceID,
		SourceEpoch:     strings.TrimSpace(sourceEpoch),
		ClusterAlias:    st.clusterAlias,
		WorkspaceRef:    wsRef,
		WorkspaceHandle: wsHandle,
		WorkspaceGen:    raw.Generation,
		ObservedAt:      asOf,
	}

	return WorkspaceDetail{
		WorkspaceSummary: WorkspaceSummary{
			ResourceRef:           wsRef,
			ClusterAlias:          st.clusterAlias,
			TenantAlias:           tenantAlias,
			WorkspaceGeneration:   raw.Generation,
			State:                 wsState,
			RuntimeKind:           rk,
			IsolationProfile:      iso,
			HealthStatus:          health,
			EgressPolicyAlias:     egressAlias,
			StorageBackend:        storageBackend,
			StorageSyncState:      storageSync,
			ProjectedMountMode:    projectedMode,
			Capabilities:          caps,
			SlotCount:             len(slots),
			ReadySlotCount:        readySlots,
			ActiveExecJobs:        max(0, raw.ActiveExecJobs),
			SecurityBlocks:        secBlocks,
			EgressBlocked:         egressBlocked,
			Anomaly:               anomaly,
			Quarantined:           quarantined,
			MaxIdleSeconds:        maxIdle,
			TotalMemoryLimitBytes: totalMem,
			CreatedAt:             formatOptionalTime(raw.CreatedAt),
			UpdatedAt:             formatOptionalTime(raw.UpdatedAt),
		},
		Slots:            slots,
		Storage:          storage,
		Network:          netSummary,
		ProjectedMount:   wsProjected,
		FileSecurity:     fsPtr,
		RecentExecJobs:   recentJobs,
		ActiveGrants:     max(0, raw.ActiveGrants),
		ActiveLiveConns:  max(0, raw.ActiveLiveConns),
		ActiveRecordings: max(0, raw.ActiveRecordings),
	}, wsBind, slotBinds, slotConflict
}

func deriveHealthStatus(wsState WorkspaceState, slotAnomaly, quarantined bool) HealthStatus {
	if quarantined {
		return HealthQuarantined
	}
	switch wsState {
	case WorkspaceFailed, WorkspaceOutcomeUnknown:
		return HealthDegraded
	case WorkspaceUnknown:
		return HealthUnknown
	}
	if slotAnomaly {
		return HealthDegraded
	}
	return HealthHealthy
}

func (p *Projection) rebuildAggregate(now time.Time, anyFailed bool) {
	type sourceCopy struct {
		name         string
		sourceID     string
		status       SourceStatus
		asOf         time.Time
		truncated    bool
		runtimes     []RuntimeSummary
		workspaces   []WorkspaceDetail
		instances    []InstanceDetail
		wsRoutes     map[string]ResourceBinding
		slotRoutes   map[string]ResourceBinding
		qTotal       int
		qRunning     int
		qItems       []SanitizedQuarantinedSlot
		warmPool     WarmPoolSnapshot
		quota        QuotaSummary
		hibernation  HibernationSummary
		erasure      ErasureSummary
		catalog      *CatalogSummary
		sessions     *SessionActivitySummary
		execJobs     *ExecJobsOverview
		fileSecurity *FileSecuritySummary
		snapshots    *SnapshotOverview
	}
	copies := make([]sourceCopy, 0, len(p.sources))
	for _, st := range p.sources {
		st.dataMu.Lock()
		rtCopy := make([]RuntimeSummary, len(st.runtimes))
		for i, rt := range st.runtimes {
			rtCopy[i] = cloneRuntimeSummary(rt)
		}
		wsCopy := make([]WorkspaceDetail, len(st.workspaces))
		copy(wsCopy, st.workspaces)
		instCopy := make([]InstanceDetail, len(st.instances))
		copy(instCopy, st.instances)
		wsRouteCopy := make(map[string]ResourceBinding, len(st.wsRoutes))
		for k, v := range st.wsRoutes {
			wsRouteCopy[k] = v
		}
		slotRouteCopy := make(map[string]ResourceBinding, len(st.slotRoutes))
		for k, v := range st.slotRoutes {
			slotRouteCopy[k] = v
		}
		qItemsCopy := make([]SanitizedQuarantinedSlot, len(st.qItems))
		copy(qItemsCopy, st.qItems)
		copies = append(copies, sourceCopy{
			name:         st.name,
			sourceID:     st.sourceID,
			status:       st.status,
			asOf:         st.asOf,
			truncated:    st.truncated,
			runtimes:     rtCopy,
			workspaces:   wsCopy,
			instances:    instCopy,
			wsRoutes:     wsRouteCopy,
			slotRoutes:   slotRouteCopy,
			qTotal:       st.qTotal,
			qRunning:     st.qRunning,
			qItems:       qItemsCopy,
			warmPool:     cloneWarmPoolSnapshot(st.warmPool),
			quota:        st.quota,
			hibernation:  st.hibernation,
			erasure:      st.erasure,
			catalog:      cloneCatalogSummary(st.catalog),
			sessions:     cloneSessionActivity(st.sessions),
			execJobs:     cloneExecJobsOverview(st.execJobs),
			fileSecurity: cloneFileSecurity(st.fileSecurity),
			snapshots:    cloneSnapshotOverview(st.snapshots),
		})
		st.dataMu.Unlock()
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	nextRev := p.snap.revision + 1
	dedupByRef := make(map[string]WorkspaceDetail)
	dedupInstByRef := make(map[string]InstanceDetail)
	var runtimesAgg []RuntimeSummary
	var catalogAgg *CatalogSummary
	catalogCapMap := make(map[string]CatalogCapabilitySummary)
	var sessionsAgg SessionActivitySummary
	hasSessions := false
	var execJobsAgg ExecJobsOverview
	hasExecJobs := false
	var fileSecAgg FileSecuritySummary
	hasFileSec := false
	var snapshotsAgg SnapshotOverview
	hasSnapshots := false
	candidateWSRoutes := make(map[string]ResourceBinding)
	candidateSlotRoutes := make(map[string]ResourceBinding)
	conflictedWSRefs := make(map[string]struct{})
	sourceStatusMap := make(map[string]SourceStatus, len(copies))
	sourceAsOfMap := make(map[string]time.Time, len(copies))
	covSources := make([]SourceCoverage, 0, len(copies))
	availCount := 0
	anyTruncated := false
	qTotal := 0
	qRunning := 0
	var qItemsAgg []SanitizedQuarantinedSlot
	var quotaAgg QuotaSummary
	quotaHealthyAll := true
	var hibAgg HibernationSummary
	hibHealthyAll := true
	var eraseAgg ErasureSummary
	eraseHealthyAll := true
	var unlimWS, unlimCPU, unlimMem, unlimGUI, unlimSto, unlimEg bool
	warmAvailable := false
	warmReady := make(map[string]int)
	var warmHits, warmCold, warmExpired, warmErrs uint64
	var latestAsOf time.Time
	var oldestAsOf time.Time
	allSourcesHaveAsOf := len(copies) > 0

	for _, st := range copies {
		sourceStatusMap[st.sourceID] = st.status
		sourceAsOfMap[st.sourceID] = st.asOf
		if st.status == SourceAvailable {
			availCount++
		}
		if st.truncated {
			anyTruncated = true
		}
		if st.asOf.IsZero() {
			allSourcesHaveAsOf = false
		} else {
			if st.asOf.After(latestAsOf) {
				latestAsOf = st.asOf
			}
			if oldestAsOf.IsZero() || st.asOf.Before(oldestAsOf) {
				oldestAsOf = st.asOf
			}
		}
		covSources = append(covSources, SourceCoverage{
			Name:      st.name,
			Status:    st.status,
			AsOf:      formatOptionalTime(st.asOf),
			Truncated: st.truncated,
		})

		if !st.asOf.IsZero() {
			runtimesAgg = append(runtimesAgg, st.runtimes...)
			for _, inst := range st.instances {
				if _, dup := dedupInstByRef[inst.InstanceRef]; !dup {
					dedupInstByRef[inst.InstanceRef] = inst
				}
			}
			if st.catalog != nil && st.catalog.Available {
				if catalogAgg == nil {
					catalogAgg = &CatalogSummary{Available: true}
				}
				if st.catalog.Revision > catalogAgg.Revision {
					catalogAgg.Revision = st.catalog.Revision
				}
				if st.catalog.LastReloadAt > catalogAgg.LastReloadAt {
					catalogAgg.LastReloadAt = st.catalog.LastReloadAt
				}
				for _, c := range st.catalog.Capabilities {
					if existing, exists := catalogCapMap[c.CapabilityType]; !exists || (!existing.Enabled && c.Enabled) {
						catalogCapMap[c.CapabilityType] = c
					}
				}
			}
			if st.sessions != nil {
				hasSessions = true
				sessionsAgg.Add(*st.sessions)
			}
			if st.execJobs != nil {
				hasExecJobs = true
				execJobsAgg.Add(*st.execJobs)
			}
			if st.fileSecurity != nil {
				hasFileSec = true
				fileSecAgg.Add(*st.fileSecurity)
			}
			if st.snapshots != nil && st.snapshots.Available {
				hasSnapshots = true
				snapshotsAgg.Available = true
				snapshotsAgg.TotalCount += st.snapshots.TotalCount
				snapshotsAgg.TotalArchiveBytes = addSatInt64(snapshotsAgg.TotalArchiveBytes, st.snapshots.TotalArchiveBytes)
				snapshotsAgg.TotalExpandedBytes = addSatInt64(snapshotsAgg.TotalExpandedBytes, st.snapshots.TotalExpandedBytes)
				snapshotsAgg.EncryptedCount += st.snapshots.EncryptedCount
				snapshotsAgg.PinnedCount += st.snapshots.PinnedCount
				if st.snapshots.LatestSnapshotAt > snapshotsAgg.LatestSnapshotAt {
					snapshotsAgg.LatestSnapshotAt = st.snapshots.LatestSnapshotAt
				}
			}
			for _, ws := range st.workspaces {
				ws.Revision = nextRev
				if prevBind, hasBind := candidateWSRoutes[ws.ResourceRef]; hasBind && prevBind.SourceID != st.sourceID {
					// Fail closed on cross-source ResourceRef collision: never bind route to either source!
					conflictedWSRefs[ws.ResourceRef] = struct{}{}
					anyFailed = true
				}
				if existing, dup := dedupByRef[ws.ResourceRef]; !dup || ws.WorkspaceGeneration > existing.WorkspaceGeneration {
					dedupByRef[ws.ResourceRef] = ws
				}
				if _, conflicted := conflictedWSRefs[ws.ResourceRef]; !conflicted {
					if bind, ok := st.wsRoutes[ws.ResourceRef]; ok {
						candidateWSRoutes[ws.ResourceRef] = bind
					}
					for _, sl := range ws.Slots {
						rk := slotRouteKey(ws.ResourceRef, sl.SlotRef)
						if sb, ok := st.slotRoutes[rk]; ok {
							candidateSlotRoutes[rk] = sb
						}
					}
				}
			}
			qTotal += st.qTotal
			qRunning += st.qRunning
			for _, qi := range st.qItems {
				if len(qItemsAgg) < p.cfg.MaxQuarantined {
					qItemsAgg = append(qItemsAgg, qi)
				} else {
					// M06: Mark truncated when cross-source quarantined aggregation hits ceiling.
					anyTruncated = true
				}
			}
			if st.warmPool.Available {
				warmAvailable = true
				for prof, count := range st.warmPool.ReadyByProfile {
					warmReady[NormalizeCapabilityType(prof)] += count
				}
				warmHits += st.warmPool.ClaimHits
				warmCold += st.warmPool.ColdFallbacks
				warmExpired += st.warmPool.ExpiredRecycled
				warmErrs += st.warmPool.CreateErrors
			}
			if st.quota.Available {
				quotaAgg.Available = true
				if !st.quota.Healthy {
					quotaHealthyAll = false
				}
				// M5: Accumulate source revisions monotonically (saturating) and
				// preserve unlimited (0) limits whenever any reporting source is unbounded.
				quotaAgg.Revision = addSatUint64(quotaAgg.Revision, st.quota.Revision)
				quotaAgg.ActiveReservations += st.quota.ActiveReservations
				quotaAgg.ClusterUsage.Workspaces = addSatInt64(quotaAgg.ClusterUsage.Workspaces, st.quota.ClusterUsage.Workspaces)
				quotaAgg.ClusterUsage.NanoCPUs = addSatInt64(quotaAgg.ClusterUsage.NanoCPUs, st.quota.ClusterUsage.NanoCPUs)
				quotaAgg.ClusterUsage.MemoryBytes = addSatInt64(quotaAgg.ClusterUsage.MemoryBytes, st.quota.ClusterUsage.MemoryBytes)
				quotaAgg.ClusterUsage.GUISlots = addSatInt64(quotaAgg.ClusterUsage.GUISlots, st.quota.ClusterUsage.GUISlots)
				quotaAgg.ClusterUsage.StorageBytes = addSatInt64(quotaAgg.ClusterUsage.StorageBytes, st.quota.ClusterUsage.StorageBytes)
				quotaAgg.ClusterUsage.EgressBytesPerSec = addSatInt64(quotaAgg.ClusterUsage.EgressBytesPerSec, st.quota.ClusterUsage.EgressBytesPerSec)

				if st.quota.ClusterLimits.MaxWorkspaces == 0 {
					unlimWS = true
				} else {
					quotaAgg.ClusterLimits.MaxWorkspaces = addSatInt64(quotaAgg.ClusterLimits.MaxWorkspaces, st.quota.ClusterLimits.MaxWorkspaces)
				}
				if st.quota.ClusterLimits.MaxNanoCPUs == 0 {
					unlimCPU = true
				} else {
					quotaAgg.ClusterLimits.MaxNanoCPUs = addSatInt64(quotaAgg.ClusterLimits.MaxNanoCPUs, st.quota.ClusterLimits.MaxNanoCPUs)
				}
				if st.quota.ClusterLimits.MaxMemoryBytes == 0 {
					unlimMem = true
				} else {
					quotaAgg.ClusterLimits.MaxMemoryBytes = addSatInt64(quotaAgg.ClusterLimits.MaxMemoryBytes, st.quota.ClusterLimits.MaxMemoryBytes)
				}
				if st.quota.ClusterLimits.MaxGUISlots == 0 {
					unlimGUI = true
				} else {
					quotaAgg.ClusterLimits.MaxGUISlots = addSatInt64(quotaAgg.ClusterLimits.MaxGUISlots, st.quota.ClusterLimits.MaxGUISlots)
				}
				if st.quota.ClusterLimits.MaxStorageBytes == 0 {
					unlimSto = true
				} else {
					quotaAgg.ClusterLimits.MaxStorageBytes = addSatInt64(quotaAgg.ClusterLimits.MaxStorageBytes, st.quota.ClusterLimits.MaxStorageBytes)
				}
				if st.quota.ClusterLimits.MaxEgressBytesPerSec == 0 {
					unlimEg = true
				} else {
					quotaAgg.ClusterLimits.MaxEgressBytesPerSec = addSatInt64(quotaAgg.ClusterLimits.MaxEgressBytesPerSec, st.quota.ClusterLimits.MaxEgressBytesPerSec)
				}
			}
			if st.hibernation.Available {
				hibAgg.Available = true
				if !st.hibernation.Healthy {
					hibHealthyAll = false
				}
				hibAgg.Total += st.hibernation.Total
				hibAgg.Ready += st.hibernation.Ready
				hibAgg.Hibernating += st.hibernation.Hibernating
				hibAgg.Hibernated += st.hibernation.Hibernated
				hibAgg.Hydrating += st.hibernation.Hydrating
				hibAgg.HibernateFailed += st.hibernation.HibernateFailed
				hibAgg.RecoveryRequired += st.hibernation.RecoveryRequired
			}
			if st.erasure.Available {
				eraseAgg.Available = true
				if !st.erasure.Healthy {
					eraseHealthyAll = false
				}
				eraseAgg.InProgress += st.erasure.InProgress
				eraseAgg.Completed += st.erasure.Completed
				eraseAgg.RetainedReceipts += st.erasure.RetainedReceipts
			}
		}
	}
	if hibAgg.Available {
		hibAgg.Healthy = hibHealthyAll
	}
	if eraseAgg.Available {
		eraseAgg.Healthy = eraseHealthyAll
	}
	if quotaAgg.Available {
		quotaAgg.Healthy = quotaHealthyAll
		if unlimWS {
			quotaAgg.ClusterLimits.MaxWorkspaces = 0
		}
		if unlimCPU {
			quotaAgg.ClusterLimits.MaxNanoCPUs = 0
		}
		if unlimMem {
			quotaAgg.ClusterLimits.MaxMemoryBytes = 0
		}
		if unlimGUI {
			quotaAgg.ClusterLimits.MaxGUISlots = 0
		}
		if unlimSto {
			quotaAgg.ClusterLimits.MaxStorageBytes = 0
		}
		if unlimEg {
			quotaAgg.ClusterLimits.MaxEgressBytesPerSec = 0
		}
	}

	merged := make([]WorkspaceDetail, 0, len(dedupByRef))
	for _, ws := range dedupByRef {
		merged = append(merged, ws)
	}
	slices.SortFunc(merged, compareWorkspaceDetail)
	if len(merged) > p.cfg.MaxWorkspaces {
		kept := make([]WorkspaceDetail, p.cfg.MaxWorkspaces)
		copy(kept, merged[:p.cfg.MaxWorkspaces])
		merged = kept
		anyTruncated = true
	}

	mergedInst := make([]InstanceDetail, 0, len(dedupInstByRef))
	for _, inst := range dedupInstByRef {
		mergedInst = append(mergedInst, inst)
	}
	slices.SortFunc(mergedInst, compareInstanceDetail)
	if len(mergedInst) > p.cfg.MaxInstances {
		kept := make([]InstanceDetail, p.cfg.MaxInstances)
		copy(kept, mergedInst[:p.cfg.MaxInstances])
		mergedInst = kept
		anyTruncated = true
	}
	instByRef := make(map[string]InstanceDetail, len(mergedInst))
	for _, inst := range mergedInst {
		instByRef[inst.InstanceRef] = inst
	}

	slices.SortFunc(runtimesAgg, func(a, b RuntimeSummary) int {
		if c := strings.Compare(a.ClusterAlias, b.ClusterAlias); c != 0 {
			return c
		}
		if c := strings.Compare(a.SourceName, b.SourceName); c != 0 {
			return c
		}
		return strings.Compare(string(a.RuntimeKind), string(b.RuntimeKind))
	})

	if catalogAgg != nil {
		caps := make([]CatalogCapabilitySummary, 0, len(catalogCapMap))
		for _, c := range catalogCapMap {
			caps = append(caps, c)
		}
		slices.SortFunc(caps, func(a, b CatalogCapabilitySummary) int {
			return strings.Compare(a.CapabilityType, b.CapabilityType)
		})
		if len(caps) > maxCatalogCapabilities {
			caps = caps[:maxCatalogCapabilities]
		}
		catalogAgg.Capabilities = caps
		catalogAgg.BuiltinTotal = 0
		catalogAgg.PluginTotal = 0
		catalogAgg.EnabledTotal = 0
		for _, c := range caps {
			if c.Source == CapSourceBuiltin {
				catalogAgg.BuiltinTotal++
			} else {
				catalogAgg.PluginTotal++
			}
			if c.Enabled {
				catalogAgg.EnabledTotal++
			}
		}
	}

	var sessionsPtr *SessionActivitySummary
	if hasSessions {
		cp := sessionsAgg
		sessionsPtr = &cp
	}
	var execJobsPtr *ExecJobsOverview
	if hasExecJobs {
		cp := execJobsAgg
		execJobsPtr = &cp
	}
	var fileSecPtr *FileSecuritySummary
	if hasFileSec {
		cp := fileSecAgg
		fileSecPtr = &cp
	}
	var snapshotsPtr *SnapshotOverview
	if hasSnapshots {
		cp := snapshotsAgg
		snapshotsPtr = &cp
	}

	byRef := make(map[string]WorkspaceDetail, len(merged))
	publishedWSRoutes := make(map[string]ResourceBinding, len(merged))
	publishedSlotRoutes := make(map[string]ResourceBinding, len(merged)*2)
	for _, ws := range merged {
		byRef[ws.ResourceRef] = ws
		if _, conflicted := conflictedWSRefs[ws.ResourceRef]; conflicted {
			continue
		}
		if bind, ok := candidateWSRoutes[ws.ResourceRef]; ok {
			publishedWSRoutes[ws.ResourceRef] = bind
		}
		for _, sl := range ws.Slots {
			rk := slotRouteKey(ws.ResourceRef, sl.SlotRef)
			if sb, ok := candidateSlotRoutes[rk]; ok {
				publishedSlotRoutes[rk] = sb
			}
		}
	}

	canConfirmDeletions := !anyFailed && availCount == len(copies) && !anyTruncated
	if canConfirmDeletions {
		for prevRef := range p.snap.byRef {
			if _, stillPresent := byRef[prevRef]; !stillPresent {
				p.tombstones[prevRef] = now
			}
		}
	}
	for ref := range byRef {
		delete(p.tombstones, ref)
	}
	p.pruneTombstonesLocked(now)

	warmTotal := 0
	for _, c := range warmReady {
		warmTotal += c
	}

	p.lastSyncAt = now
	p.snap = projectedSnapshot{
		asOf:               latestAsOf,
		oldestSourceAsOf:   oldestAsOf,
		allSourcesHaveAsOf: allSourcesHaveAsOf,
		revision:           nextRev,
		truncated:          anyTruncated,
		lastSyncFailed:     anyFailed,
		coverage: Coverage{
			ExpectedSources:  len(copies),
			AvailableSources: availCount,
			Sources:          covSources,
		},
		runtimes:           runtimesAgg,
		workspaces:         merged,
		byRef:              byRef,
		instances:          mergedInst,
		instancesByRef:     instByRef,
		wsRoutes:           publishedWSRoutes,
		slotRoutes:         publishedSlotRoutes,
		sourceStatus:       sourceStatusMap,
		sourceAsOf:         sourceAsOfMap,
		quarantinedTotal:   qTotal,
		quarantinedRunning: qRunning,
		quarantinedItems:   qItemsAgg,
		warmPool: WarmPoolSummary{
			Available:         warmAvailable,
			ReadyByCapability: warmReady,
			TotalReady:        warmTotal,
			ClaimHits:         warmHits,
			ColdFallbacks:     warmCold,
			ExpiredRecycled:   warmExpired,
			CreateErrors:      warmErrs,
		},
		quota:        quotaAgg,
		hibernation:  hibAgg,
		erasure:      eraseAgg,
		catalog:      catalogAgg,
		sessions:     sessionsPtr,
		execJobs:     execJobsPtr,
		fileSecurity: fileSecPtr,
		snapshots:    snapshotsPtr,
	}

	byState := make(map[WorkspaceState]int)
	byIso := make(map[IsolationProfile]int)
	byCapKind := make(map[CapabilityKind]int)
	ext := ExtendedMetricsInput{
		RuntimesHealthy:        make(map[RuntimeKind]int),
		InstancesByRuntime:     make(map[RuntimeKind]map[InstanceState]int),
		SlotsBySource:          make(map[CapabilitySource]int),
		SlotsByRuntime:         make(map[RuntimeKind]map[IsolationProfile]int),
		WorkspacesByStorage:    make(map[StorageBackend]map[StorageSyncState]int),
		ProjectedMountsByMode:  make(map[ProjectedMountMode]int),
		ActiveExecJobs:         make(map[string]int),
		ActiveSessions:         make(map[string]int),
		SecurityBlocksObserved: make(map[string]int64),
	}
	for _, rt := range runtimesAgg {
		if _, exists := ext.RuntimesHealthy[rt.RuntimeKind]; !exists {
			ext.RuntimesHealthy[rt.RuntimeKind] = 0
		}
		if rt.Healthy {
			ext.RuntimesHealthy[rt.RuntimeKind]++
		}
	}
	wsActiveJobs := 0
	for _, ws := range merged {
		byState[ws.State]++
		byIso[ws.IsolationProfile]++
		wsActiveJobs += ws.ActiveExecJobs
		if ws.Storage != nil {
			if ext.WorkspacesByStorage[ws.Storage.Backend] == nil {
				ext.WorkspacesByStorage[ws.Storage.Backend] = make(map[StorageSyncState]int)
			}
			ext.WorkspacesByStorage[ws.Storage.Backend][ws.Storage.SyncState]++
		}
		if ws.ProjectedMountMode != "" {
			ext.ProjectedMountsByMode[ws.ProjectedMountMode]++
		}
		if ws.Network != nil {
			ext.SecurityBlocksObserved["egress_denied"] += ws.Network.Denied
			ext.SecurityBlocksObserved["egress_quota_exceeded"] += ws.Network.QuotaExceeded
			ext.SecurityBlocksObserved["egress_revoked"] += ws.Network.Revoked
		}
		wsRK := ws.RuntimeKind
		if wsRK == "" {
			wsRK = RuntimeKindUnknown
		}
		for _, s := range ws.Slots {
			byCapKind[NormalizeCapabilityKind(s.CapabilityType)]++
			if s.CapabilitySource != "" {
				ext.SlotsBySource[s.CapabilitySource]++
			}
			if ext.SlotsByRuntime[wsRK] == nil {
				ext.SlotsByRuntime[wsRK] = make(map[IsolationProfile]int)
			}
			ext.SlotsByRuntime[wsRK][ws.IsolationProfile]++
		}
	}
	instActiveJobs := 0
	for _, inst := range mergedInst {
		if ext.InstancesByRuntime[inst.RuntimeKind] == nil {
			ext.InstancesByRuntime[inst.RuntimeKind] = make(map[InstanceState]int)
		}
		ext.InstancesByRuntime[inst.RuntimeKind][inst.State]++
		if inst.ProjectedMountMode != "" {
			ext.ProjectedMountsByMode[inst.ProjectedMountMode]++
		}
		instActiveJobs += inst.ActiveExecJobs
	}
	if len(merged) > 0 || wsActiveJobs > 0 {
		ext.ActiveExecJobs["composable"] = wsActiveJobs
	}
	if len(mergedInst) > 0 || instActiveJobs > 0 {
		ext.ActiveExecJobs["instances"] = instActiveJobs
	}
	if sessionsPtr != nil {
		ext.ActiveSessions["live"] = sessionsPtr.ActiveLiveConns
		ext.ActiveSessions["control_lease"] = sessionsPtr.ActiveControlLeases
		ext.ActiveSessions["gateway_grant"] = sessionsPtr.ActiveGatewayGrants
		ext.ActiveSessions["gateway_conn"] = sessionsPtr.ActiveGatewayConns
		ext.ActiveSessions["recording"] = sessionsPtr.ActiveRecordings
	}
	if fileSecPtr != nil {
		ext.SecurityBlocksObserved["symlink_blocked"] += fileSecPtr.SymlinkBlocked
		ext.SecurityBlocksObserved["path_traversal_blocked"] += fileSecPtr.PathTraversalBlocked
		ext.SecurityBlocksObserved["permission_denied"] += fileSecPtr.PermissionDenied
		ext.SecurityBlocksObserved["size_limit_blocked"] += fileSecPtr.SizeLimitBlocked
		ext.SecurityBlocksObserved["archive_rejected"] += fileSecPtr.ArchiveRejected
	}
	if snapshotsPtr != nil && snapshotsPtr.Available {
		ext.SnapshotsAvailable = true
		ext.SnapshotsTotal = snapshotsPtr.TotalCount
		ext.SnapshotBytesTotal = snapshotsPtr.TotalArchiveBytes
	}

	meta := p.buildMetaLocked(now)
	p.metrics.UpdateProjectionGauges(
		meta.Freshness,
		meta.Completeness,
		oldestAsOf,
		anyFailed,
		meta.Coverage.ExpectedSources,
		meta.Coverage.AvailableSources,
		byState,
		byIso,
		byCapKind,
		qTotal,
	)
	p.metrics.UpdateExtendedGauges(ext)
}

func (p *Projection) pruneTombstonesLocked(now time.Time) {
	for ref, ts := range p.tombstones {
		if now.Sub(ts) > p.cfg.TombstoneTTL {
			delete(p.tombstones, ref)
		}
	}
	if len(p.tombstones) <= p.cfg.MaxTombstones {
		return
	}
	type entry struct {
		ref string
		ts  time.Time
	}
	all := make([]entry, 0, len(p.tombstones))
	for ref, ts := range p.tombstones {
		all = append(all, entry{ref: ref, ts: ts})
	}
	slices.SortFunc(all, func(a, b entry) int {
		if a.ts.Before(b.ts) {
			return -1
		}
		if a.ts.After(b.ts) {
			return 1
		}
		return strings.Compare(a.ref, b.ref)
	})
	excess := len(all) - p.cfg.MaxTombstones
	for i := 0; i < excess; i++ {
		delete(p.tombstones, all[i].ref)
	}
}

func addSatInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

func addSatUint64(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

func hasDuplicateSlotInRawWorkspace(raw RawWorkspace) bool {
	if len(raw.Slots) <= 1 {
		return false
	}
	seenIDs := make(map[string]struct{}, len(raw.Slots))
	seenHandles := make(map[string]struct{}, len(raw.Slots))
	for _, s := range raw.Slots {
		if _, dup := seenIDs[s.SlotID]; dup {
			return true
		}
		seenIDs[s.SlotID] = struct{}{}
		h := strings.TrimSpace(s.SlotHandle)
		if h == "" {
			h = s.SlotID
		}
		if h != "" {
			if _, dup := seenHandles[h]; dup {
				return true
			}
			seenHandles[h] = struct{}{}
		}
	}
	return false
}
