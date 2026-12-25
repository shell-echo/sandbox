package fleet

import (
	"context"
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

	obsAt := rawSnap.ObservedAt.UTC()
	if obsAt.IsZero() {
		obsAt = now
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
	type wsRankKey struct {
		rank int
		ref  string
		idx  int
	}
	ranked := make([]wsRankKey, len(rawSnap.Workspaces))
	for i, rawWS := range rawSnap.Workspaces {
		wsState := NormalizeWorkspaceState(rawWS.State)
		ranked[i] = wsRankKey{
			rank: StateRank(wsState),
			ref:  p.redactor.WorkspaceRef(rawWS.TenantID, rawWS.WorkspaceID),
			idx:  i,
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

	retainedKeyHashes := make(map[string]struct{}, len(ranked))
	for _, rk := range ranked {
		if kh := rawSnap.Workspaces[rk.idx].WorkspaceKeyHash; kh != "" {
			retainedKeyHashes[kh] = struct{}{}
		}
	}

	qHashes := make(map[string]struct{})
	qTotal := len(rawSnap.Quarantined)
	qRunning := 0
	qTruncated := qTotal > p.cfg.MaxQuarantined
	for _, q := range rawSnap.Quarantined {
		if q.Running {
			qRunning++
		}
		if q.WorkspaceKeyHash != "" {
			if _, relevant := retainedKeyHashes[q.WorkspaceKeyHash]; relevant {
				qHashes[q.WorkspaceKeyHash] = struct{}{}
			}
		}
	}

	details := make([]WorkspaceDetail, 0, len(ranked))
	for _, rk := range ranked {
		details = append(details, p.sanitizeWorkspace(rawSnap.Workspaces[rk.idx], rk.ref, obsAt, qHashes))
	}
	slices.SortFunc(details, compareWorkspaceDetail)

	st.dataMu.Lock()
	st.workspaces = details
	st.qTotal = qTotal
	st.qRunning = qRunning
	st.warmPool = cloneWarmPoolSnapshot(rawSnap.WarmPool)
	st.quota = rawSnap.Quota
	st.hibernation = rawSnap.Hibernation
	st.erasure = rawSnap.Erasure
	st.asOf = obsAt
	st.truncated = wsTruncated || qTruncated
	if rawSnap.Degraded {
		st.status = SourceDegraded
	} else {
		st.status = SourceAvailable
	}
	st.dataMu.Unlock()
	p.metrics.ObserveSync(!rawSnap.Degraded)
	return !rawSnap.Degraded
}

func (p *Projection) sanitizeWorkspace(raw RawWorkspace, wsRef string, asOf time.Time, qHashes map[string]struct{}) WorkspaceDetail {
	tenantAlias := p.redactor.TenantAlias(raw.TenantID)
	wsState := NormalizeWorkspaceState(raw.State)
	iso := raw.IsolationProfile
	if !IsValidIsolationProfile(iso) {
		iso = IsolationUnknown
	}
	egressAlias := NormalizeEgressPolicyAlias(raw.NetworkPolicyRef)

	slots := make([]SlotSummary, 0, len(raw.Slots))
	capSet := make(map[string]struct{}, len(raw.Slots))
	readySlots := 0
	var maxIdle int64
	var totalMem int64
	slotAnomaly := false

	for _, rs := range raw.Slots {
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

		slots = append(slots, SlotSummary{
			SlotRef:           p.redactor.SlotRef(rs.SlotID),
			CapabilityType:    capType,
			SlotGeneration:    rs.SlotGeneration,
			State:             sState,
			AccessMode:        NormalizeAccessMode(rs.AccessMode),
			IdleSeconds:       idleSec,
			MemoryLimitBytes:  mem,
			WarmHit:           rs.WarmHit,
			Pinned:            rs.Pinned,
			ActiveStream:      rs.ActiveStream,
			EgressPolicyAlias: slotEgress,
			ErrorCategory:     errCat,
			CreatedAt:         formatOptionalTime(rs.CreatedAt),
			UpdatedAt:         formatOptionalTime(rs.UpdatedAt),
		})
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

	_, quarantined := qHashes[raw.WorkspaceKeyHash]
	anomaly := quarantined || slotAnomaly || wsState == WorkspaceFailed || wsState == WorkspaceOutcomeUnknown
	health := deriveHealthStatus(wsState, slotAnomaly, quarantined)

	return WorkspaceDetail{
		WorkspaceSummary: WorkspaceSummary{
			ResourceRef:           wsRef,
			TenantAlias:           tenantAlias,
			WorkspaceGeneration:   raw.Generation,
			State:                 wsState,
			IsolationProfile:      iso,
			HealthStatus:          health,
			EgressPolicyAlias:     egressAlias,
			Capabilities:          caps,
			SlotCount:             len(slots),
			ReadySlotCount:        readySlots,
			Anomaly:               anomaly,
			Quarantined:           quarantined,
			MaxIdleSeconds:        maxIdle,
			TotalMemoryLimitBytes: totalMem,
			CreatedAt:             formatOptionalTime(raw.CreatedAt),
			UpdatedAt:             formatOptionalTime(raw.UpdatedAt),
		},
		Slots: slots,
	}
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
		name        string
		status      SourceStatus
		asOf        time.Time
		truncated   bool
		workspaces  []WorkspaceDetail
		qTotal      int
		qRunning    int
		warmPool    WarmPoolSnapshot
		quota       QuotaSummary
		hibernation HibernationSummary
		erasure     ErasureSummary
	}
	copies := make([]sourceCopy, 0, len(p.sources))
	for _, st := range p.sources {
		st.dataMu.Lock()
		wsCopy := make([]WorkspaceDetail, len(st.workspaces))
		copy(wsCopy, st.workspaces)
		copies = append(copies, sourceCopy{
			name:        st.name,
			status:      st.status,
			asOf:        st.asOf,
			truncated:   st.truncated,
			workspaces:  wsCopy,
			qTotal:      st.qTotal,
			qRunning:    st.qRunning,
			warmPool:    cloneWarmPoolSnapshot(st.warmPool),
			quota:       st.quota,
			hibernation: st.hibernation,
			erasure:     st.erasure,
		})
		st.dataMu.Unlock()
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	nextRev := p.snap.revision + 1
	dedupByRef := make(map[string]WorkspaceDetail)
	covSources := make([]SourceCoverage, 0, len(copies))
	availCount := 0
	anyTruncated := false
	qTotal := 0
	qRunning := 0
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
			for _, ws := range st.workspaces {
				ws.Revision = nextRev
				if existing, dup := dedupByRef[ws.ResourceRef]; !dup || ws.WorkspaceGeneration > existing.WorkspaceGeneration {
					dedupByRef[ws.ResourceRef] = ws
				}
			}
			qTotal += st.qTotal
			qRunning += st.qRunning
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

	byRef := make(map[string]WorkspaceDetail, len(merged))
	for _, ws := range merged {
		byRef[ws.ResourceRef] = ws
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
		workspaces:         merged,
		byRef:              byRef,
		quarantinedTotal:   qTotal,
		quarantinedRunning: qRunning,
		warmPool: WarmPoolSummary{
			Available:         warmAvailable,
			ReadyByCapability: warmReady,
			TotalReady:        warmTotal,
			ClaimHits:         warmHits,
			ColdFallbacks:     warmCold,
			ExpiredRecycled:   warmExpired,
			CreateErrors:      warmErrs,
		},
		quota:       quotaAgg,
		hibernation: hibAgg,
		erasure:     eraseAgg,
	}

	byState := make(map[WorkspaceState]int)
	byIso := make(map[IsolationProfile]int)
	byCapKind := make(map[CapabilityKind]int)
	for _, ws := range merged {
		byState[ws.State]++
		byIso[ws.IsolationProfile]++
		for _, s := range ws.Slots {
			byCapKind[NormalizeCapabilityKind(s.CapabilityType)]++
		}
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
