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
		detail, wsBind, slotBinds, slotConflict := p.sanitizeWorkspace(st, rawWS, rk.ref, rawSnap.SourceEpoch, obsAt, qHashes)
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

	st.dataMu.Lock()
	st.workspaces = details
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
	st.asOf = obsAt
	st.truncated = wsTruncated || qTruncated
	if sourceDegraded {
		st.status = SourceDegraded
	} else {
		st.status = SourceAvailable
	}
	st.dataMu.Unlock()
	p.metrics.ObserveSync(!sourceDegraded)
	return !sourceDegraded
}

func (p *Projection) sanitizeWorkspace(st *sourceState, raw RawWorkspace, wsRef, sourceEpoch string, asOf time.Time, qHashes map[string]struct{}) (WorkspaceDetail, ResourceBinding, map[string]ResourceBinding, bool) {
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

		slots = append(slots, SlotSummary{
			SlotRef:           slotRef,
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
		name        string
		sourceID    string
		status      SourceStatus
		asOf        time.Time
		truncated   bool
		workspaces  []WorkspaceDetail
		wsRoutes    map[string]ResourceBinding
		slotRoutes  map[string]ResourceBinding
		qTotal      int
		qRunning    int
		qItems      []SanitizedQuarantinedSlot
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
			name:        st.name,
			sourceID:    st.sourceID,
			status:      st.status,
			asOf:        st.asOf,
			truncated:   st.truncated,
			workspaces:  wsCopy,
			wsRoutes:    wsRouteCopy,
			slotRoutes:  slotRouteCopy,
			qTotal:      st.qTotal,
			qRunning:    st.qRunning,
			qItems:      qItemsCopy,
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
		workspaces:         merged,
		byRef:              byRef,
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
