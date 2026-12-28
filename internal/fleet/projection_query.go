package fleet

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

func (p *Projection) buildMetaLocked(now time.Time) ProjectionMeta {
	freshness := FreshnessFresh
	if !p.snap.allSourcesHaveAsOf || p.snap.oldestSourceAsOf.IsZero() || p.snap.lastSyncFailed ||
		p.snap.coverage.AvailableSources < p.snap.coverage.ExpectedSources ||
		now.Sub(p.snap.oldestSourceAsOf) > p.cfg.StaleAfter {
		freshness = FreshnessStale
	}
	completeness := CompletenessComplete
	if p.snap.truncated || p.snap.coverage.AvailableSources < p.snap.coverage.ExpectedSources {
		completeness = CompletenessPartial
	}
	sourcesCopy := make([]SourceCoverage, len(p.snap.coverage.Sources))
	copy(sourcesCopy, p.snap.coverage.Sources)
	return ProjectionMeta{
		AsOf:         formatOptionalTime(p.snap.oldestSourceAsOf),
		Revision:     p.snap.revision,
		Freshness:    freshness,
		Completeness: completeness,
		Truncated:    p.snap.truncated,
		Coverage: Coverage{
			ExpectedSources:  p.snap.coverage.ExpectedSources,
			AvailableSources: p.snap.coverage.AvailableSources,
			Sources:          sourcesCopy,
		},
	}
}

// Overview returns aggregated sanitized operational statistics from memory.
func (p *Projection) Overview() OverviewResponse {
	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	wsByState := make(map[string]int)
	wsByIso := make(map[string]int)
	wsByHealth := make(map[string]int)
	slotsByState := make(map[string]int)
	slotsByCap := make(map[string]int)
	anomalies := 0
	totalSlots := 0

	for _, ws := range p.snap.workspaces {
		wsByState[string(ws.State)]++
		wsByIso[string(ws.IsolationProfile)]++
		wsByHealth[string(ws.HealthStatus)]++
		if ws.Anomaly {
			anomalies++
		}
		totalSlots += len(ws.Slots)
		for _, s := range ws.Slots {
			slotsByState[string(s.State)]++
			slotsByCap[s.CapabilityType]++
		}
	}

	warmCopy := p.snap.warmPool
	warmCopy.ReadyByCapability = make(map[string]int, len(p.snap.warmPool.ReadyByCapability))
	for k, v := range p.snap.warmPool.ReadyByCapability {
		warmCopy.ReadyByCapability[k] = v
	}

	var quotaPtr *QuotaSummary
	if p.snap.quota.Available {
		qCopy := p.snap.quota
		quotaPtr = &qCopy
	}
	var hibPtr *HibernationSummary
	if p.snap.hibernation.Available {
		hCopy := p.snap.hibernation
		hibPtr = &hCopy
	}
	var erasePtr *ErasureSummary
	if p.snap.erasure.Available {
		eCopy := p.snap.erasure
		erasePtr = &eCopy
	}

	return OverviewResponse{
		Projection:            p.buildMetaLocked(now),
		WorkspacesTotal:       len(p.snap.workspaces),
		WorkspacesByState:     wsByState,
		WorkspacesByIsolation: wsByIso,
		WorkspacesByHealth:    wsByHealth,
		AnomalyWorkspaces:     anomalies,
		SlotsTotal:            totalSlots,
		SlotsByState:          slotsByState,
		SlotsByCapability:     slotsByCap,
		QuarantinedSlots:      p.snap.quarantinedTotal,
		QuarantinedRunning:    p.snap.quarantinedRunning,
		WarmPool:              warmCopy,
		Quota:                 quotaPtr,
		Hibernation:           hibPtr,
		Erasure:               erasePtr,
	}
}

type pageCursor struct {
	Rank   *int   `json:"r"`
	Ref    string `json:"id"`
	Filter string `json:"f"`
}

func filterDigest(f WorkspaceFilter) string {
	var b strings.Builder
	b.WriteString(string(f.State))
	b.WriteByte('|')
	b.WriteString(string(f.IsolationProfile))
	b.WriteByte('|')
	b.WriteString(f.ClusterAlias)
	b.WriteByte('|')
	b.WriteString(f.Capability)
	b.WriteByte('|')
	if f.Quarantined != nil {
		if *f.Quarantined {
			b.WriteString("q1")
		} else {
			b.WriteString("q0")
		}
	}
	b.WriteByte('|')
	if f.Anomaly != nil {
		if *f.Anomaly {
			b.WriteString("a1")
		} else {
			b.WriteString("a0")
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

func encodeCursor(rank int, ref, fDigest string) string {
	r := rank
	raw, _ := json.Marshal(pageCursor{Rank: &r, Ref: ref, Filter: fDigest})
	return base64.RawURLEncoding.EncodeToString(raw)
}

// decodeCursor strictly validates canonical base64url encoding, exact JSON
// keys (no duplicates/casing variants/trailing tokens), and filter digest (L3).
func decodeCursor(token, expectedFilter string) (int, string, error) {
	if token == "" || len(token) > maxCursorLen || strings.ContainsAny(token, " \t\r\n=") {
		return 0, "", ErrInvalidCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return 0, "", ErrInvalidCursor
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var c pageCursor
	if err := dec.Decode(&c); err != nil {
		return 0, "", ErrInvalidCursor
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return 0, "", ErrInvalidCursor
	}
	if c.Rank == nil || *c.Rank < 0 || *c.Rank > 6 || !IsValidWorkspaceRef(c.Ref) || c.Filter != expectedFilter {
		return 0, "", ErrInvalidCursor
	}
	// Exact canonical re-encode check rejects duplicate keys, case-folded keys,
	// whitespace padding, and non-canonical Base64URL bit padding (L3).
	if encodeCursor(*c.Rank, c.Ref, c.Filter) != token {
		return 0, "", ErrInvalidCursor
	}
	return *c.Rank, c.Ref, nil
}

// ListWorkspaces filters and paginates sanitized workspaces in a single pass,
// cloning only the items returned on the requested page (R6).
func (p *Projection) ListWorkspaces(filter WorkspaceFilter) (WorkspaceListResponse, error) {
	if filter.State != "" && !IsValidWorkspaceState(filter.State) {
		return WorkspaceListResponse{}, fmt.Errorf("%w: invalid state", ErrInvalidFilter)
	}
	if filter.IsolationProfile != "" && !IsValidIsolationProfile(filter.IsolationProfile) {
		return WorkspaceListResponse{}, fmt.Errorf("%w: invalid isolation_profile", ErrInvalidFilter)
	}
	if filter.ClusterAlias != "" && !IsValidClusterAlias(filter.ClusterAlias) {
		return WorkspaceListResponse{}, fmt.Errorf("%w: invalid cluster_alias", ErrInvalidFilter)
	}
	if filter.Capability != "" {
		if !isSafeIdentifier(filter.Capability) {
			return WorkspaceListResponse{}, fmt.Errorf("%w: invalid capability", ErrInvalidFilter)
		}
	}
	limit := filter.Limit
	if limit == 0 {
		limit = DefaultPageLimit
	}
	if limit < 1 || limit > MaxPageLimit {
		return WorkspaceListResponse{}, fmt.Errorf("%w: limit must be 1..%d", ErrInvalidFilter, MaxPageLimit)
	}

	fDigest := filterDigest(filter)
	hasAfter := false
	var afterRank int
	var afterRef string
	if filter.Cursor != "" {
		r, ref, err := decodeCursor(filter.Cursor, fDigest)
		if err != nil {
			return WorkspaceListResponse{}, err
		}
		hasAfter = true
		afterRank = r
		afterRef = ref
	}

	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	page := make([]WorkspaceSummary, 0, limit)
	var nextCursor string
	totalMatched := 0

	for _, ws := range p.snap.workspaces {
		if !matchesFilter(ws, filter) {
			continue
		}
		totalMatched++
		if hasAfter {
			rank := StateRank(ws.State)
			if rank < afterRank || (rank == afterRank && ws.ResourceRef <= afterRef) {
				continue
			}
		}
		if len(page) < limit {
			page = append(page, cloneWorkspaceSummary(ws.WorkspaceSummary))
		} else if nextCursor == "" {
			last := page[len(page)-1]
			nextCursor = encodeCursor(StateRank(last.State), last.ResourceRef, fDigest)
		}
	}

	return WorkspaceListResponse{
		Projection:   p.buildMetaLocked(now),
		Items:        page,
		NextCursor:   nextCursor,
		TotalMatched: totalMatched,
	}, nil
}

// GetWorkspace returns sanitized detail for one opaque workspace resource_ref.
func (p *Projection) GetWorkspace(ref string) (WorkspaceDetailResponse, error) {
	if !IsValidWorkspaceRef(ref) {
		return WorkspaceDetailResponse{}, fmt.Errorf("%w: invalid resource_ref", ErrInvalidFilter)
	}
	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	ws, ok := p.snap.byRef[ref]
	if !ok {
		return WorkspaceDetailResponse{}, ErrNotFound
	}
	return WorkspaceDetailResponse{
		Projection: p.buildMetaLocked(now),
		Workspace:  cloneWorkspaceDetail(ws),
	}, nil
}

// ExportAtomicSnapshot exports overview metadata, all visible WorkspaceDetails,
// and all sanitized quarantined slots from ONE single read-locked snapshot so
// PeerServer inventory exports never experience cross-revision tearing (ADR 0065 M04/M06).
func (p *Projection) ExportAtomicSnapshot() (OverviewResponse, []WorkspaceDetail, []SanitizedQuarantinedSlot) {
	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	wsByState := make(map[string]int)
	wsByIso := make(map[string]int)
	wsByHealth := make(map[string]int)
	slotsByState := make(map[string]int)
	slotsByCap := make(map[string]int)
	anomalies := 0
	slotsTotal := 0

	workspaces := make([]WorkspaceDetail, 0, len(p.snap.workspaces))
	for _, ws := range p.snap.workspaces {
		workspaces = append(workspaces, cloneWorkspaceDetail(ws))
		wsByState[string(ws.State)]++
		wsByIso[string(ws.IsolationProfile)]++
		wsByHealth[string(ws.HealthStatus)]++
		if ws.Anomaly {
			anomalies++
		}
		slotsTotal += len(ws.Slots)
		for _, sl := range ws.Slots {
			slotsByState[string(sl.State)]++
			slotsByCap[sl.CapabilityType]++
		}
	}

	wpCopy := WarmPoolSummary{
		Available:         p.snap.warmPool.Available,
		ReadyByCapability: make(map[string]int, len(p.snap.warmPool.ReadyByCapability)),
		TotalReady:        p.snap.warmPool.TotalReady,
		ClaimHits:         p.snap.warmPool.ClaimHits,
		ColdFallbacks:     p.snap.warmPool.ColdFallbacks,
		ExpiredRecycled:   p.snap.warmPool.ExpiredRecycled,
		CreateErrors:      p.snap.warmPool.CreateErrors,
	}
	for k, v := range p.snap.warmPool.ReadyByCapability {
		wpCopy.ReadyByCapability[k] = v
	}

	overview := OverviewResponse{
		Projection:            p.buildMetaLocked(now),
		WorkspacesTotal:       len(p.snap.workspaces),
		WorkspacesByState:     wsByState,
		WorkspacesByIsolation: wsByIso,
		WorkspacesByHealth:    wsByHealth,
		AnomalyWorkspaces:     anomalies,
		SlotsTotal:            slotsTotal,
		SlotsByState:          slotsByState,
		SlotsByCapability:     slotsByCap,
		QuarantinedSlots:      p.snap.quarantinedTotal,
		QuarantinedRunning:    p.snap.quarantinedRunning,
		WarmPool:              wpCopy,
	}
	if p.snap.quota.Available {
		q := p.snap.quota
		overview.Quota = &q
	}
	if p.snap.hibernation.Available {
		h := p.snap.hibernation
		overview.Hibernation = &h
	}
	if p.snap.erasure.Available {
		e := p.snap.erasure
		overview.Erasure = &e
	}

	qItems := make([]SanitizedQuarantinedSlot, len(p.snap.quarantinedItems))
	copy(qItems, p.snap.quarantinedItems)
	return overview, workspaces, qItems
}

// ResolveWorkspaceTarget atomically resolves a visible workspace resource_ref
// into its immutable internal routing tuple, verifying source availability and
// freshness under a single snapshot read lock (ADR 0065 D1).
func (p *Projection) ResolveWorkspaceTarget(wsRef string) (ResourceBinding, error) {
	if !IsValidWorkspaceRef(wsRef) {
		return ResourceBinding{}, fmt.Errorf("%w: invalid resource_ref", ErrInvalidFilter)
	}
	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	bind, ok := p.snap.wsRoutes[wsRef]
	if !ok {
		return ResourceBinding{}, ErrNotFound
	}
	if p.snap.sourceStatus[bind.SourceID] != SourceAvailable {
		return ResourceBinding{}, fmt.Errorf("%w: target source is not available", ErrUnavailable)
	}
	if err := ValidateTargetBindingFreshness(now, p.snap.sourceAsOf[bind.SourceID], p.cfg.StaleAfter); err != nil {
		return ResourceBinding{}, err
	}
	return bind, nil
}

// ResolveSlotTarget atomically resolves a visible (workspaceRef, slotRef) pair
// into its immutable internal routing tuple, verifying ownership, source
// availability, and freshness in one read lock (ADR 0065 D1).
func (p *Projection) ResolveSlotTarget(wsRef, slotRef string) (ResourceBinding, error) {
	if !IsValidWorkspaceRef(wsRef) || !IsValidSlotRef(slotRef) {
		return ResourceBinding{}, fmt.Errorf("%w: invalid target ref", ErrInvalidFilter)
	}
	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	bind, ok := p.snap.slotRoutes[slotRouteKey(wsRef, slotRef)]
	if !ok {
		return ResourceBinding{}, ErrNotFound
	}
	if p.snap.sourceStatus[bind.SourceID] != SourceAvailable {
		return ResourceBinding{}, fmt.Errorf("%w: target source is not available", ErrUnavailable)
	}
	if err := ValidateTargetBindingFreshness(now, p.snap.sourceAsOf[bind.SourceID], p.cfg.StaleAfter); err != nil {
		return ResourceBinding{}, err
	}
	return bind, nil
}

func matchesFilter(ws WorkspaceDetail, f WorkspaceFilter) bool {
	if f.State != "" && ws.State != f.State {
		return false
	}
	if f.IsolationProfile != "" && ws.IsolationProfile != f.IsolationProfile {
		return false
	}
	if f.ClusterAlias != "" && ws.ClusterAlias != f.ClusterAlias {
		return false
	}
	if f.Capability != "" && !slices.Contains(ws.Capabilities, f.Capability) {
		return false
	}
	if f.Quarantined != nil && ws.Quarantined != *f.Quarantined {
		return false
	}
	if f.Anomaly != nil && ws.Anomaly != *f.Anomaly {
		return false
	}
	return true
}

func compareWorkspaceDetail(a, b WorkspaceDetail) int {
	ra, rb := StateRank(a.State), StateRank(b.State)
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	return strings.Compare(a.ResourceRef, b.ResourceRef)
}

func cloneWorkspaceSummary(in WorkspaceSummary) WorkspaceSummary {
	cp := in
	cp.Capabilities = make([]string, len(in.Capabilities))
	copy(cp.Capabilities, in.Capabilities)
	return cp
}

func cloneWorkspaceDetail(in WorkspaceDetail) WorkspaceDetail {
	cp := in
	cp.WorkspaceSummary = cloneWorkspaceSummary(in.WorkspaceSummary)
	cp.Slots = make([]SlotSummary, len(in.Slots))
	copy(cp.Slots, in.Slots)
	return cp
}

func cloneWarmPoolSnapshot(in WarmPoolSnapshot) WarmPoolSnapshot {
	cp := in
	if in.ReadyByProfile != nil {
		cp.ReadyByProfile = make(map[string]int, len(in.ReadyByProfile))
		for k, v := range in.ReadyByProfile {
			cp.ReadyByProfile[k] = v
		}
	}
	return cp
}

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
