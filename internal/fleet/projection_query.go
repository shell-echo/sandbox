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

func (p *Projection) buildOverviewLocked(now time.Time) OverviewResponse {
	wsByState := make(map[string]int)
	wsByIso := make(map[string]int)
	wsByHealth := make(map[string]int)
	wsByRuntime := make(map[string]int)
	wsByStorage := make(map[string]int)
	slotsByState := make(map[string]int)
	slotsByCap := make(map[string]int)
	slotsBySource := make(map[string]int)
	projectedByMode := make(map[string]int)
	instByState := make(map[string]int)
	instByRuntime := make(map[string]int)
	anomalies := 0
	totalSlots := 0
	var egressBlockedTotal int64

	for _, ws := range p.snap.workspaces {
		wsByState[string(ws.State)]++
		wsByIso[string(ws.IsolationProfile)]++
		wsByHealth[string(ws.HealthStatus)]++
		if ws.RuntimeKind != "" {
			wsByRuntime[string(ws.RuntimeKind)]++
		}
		if ws.StorageBackend != "" {
			wsByStorage[string(ws.StorageBackend)]++
		}
		if ws.ProjectedMountMode != "" {
			projectedByMode[string(ws.ProjectedMountMode)]++
		}
		egressBlockedTotal = addSatInt64(egressBlockedTotal, ws.EgressBlocked)
		if ws.Anomaly {
			anomalies++
		}
		totalSlots += len(ws.Slots)
		for _, s := range ws.Slots {
			slotsByState[string(s.State)]++
			slotsByCap[s.CapabilityType]++
			if s.CapabilitySource != "" {
				slotsBySource[string(s.CapabilitySource)]++
			}
		}
	}
	for _, inst := range p.snap.instances {
		instByState[string(inst.State)]++
		instByRuntime[string(inst.RuntimeKind)]++
		if inst.ProjectedMountMode != "" {
			projectedByMode[string(inst.ProjectedMountMode)]++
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

	runtimesCopy := make([]RuntimeSummary, len(p.snap.runtimes))
	for i, rt := range p.snap.runtimes {
		runtimesCopy[i] = cloneRuntimeSummary(rt)
	}

	ov := OverviewResponse{
		Projection:            p.buildMetaLocked(now),
		WorkspacesTotal:       len(p.snap.workspaces),
		WorkspacesByState:     wsByState,
		WorkspacesByIsolation: wsByIso,
		WorkspacesByHealth:    wsByHealth,
		AnomalyWorkspaces:     anomalies,
		SlotsTotal:            totalSlots,
		SlotsByState:          slotsByState,
		SlotsByCapability:     slotsByCap,
		InstancesTotal:        len(p.snap.instances),
		QuarantinedSlots:      p.snap.quarantinedTotal,
		QuarantinedRunning:    p.snap.quarantinedRunning,
		EgressBlockedTotal:    egressBlockedTotal,
		WarmPool:              warmCopy,
		Quota:                 quotaPtr,
		Hibernation:           hibPtr,
		Erasure:               erasePtr,
		Runtimes:              runtimesCopy,
		Catalog:               cloneCatalogSummary(p.snap.catalog),
		Sessions:              cloneSessionActivity(p.snap.sessions),
		ExecJobs:              cloneExecJobsOverview(p.snap.execJobs),
		FileSecurity:          cloneFileSecurity(p.snap.fileSecurity),
		Snapshots:             cloneSnapshotOverview(p.snap.snapshots),
	}
	if len(wsByRuntime) > 0 {
		ov.WorkspacesByRuntime = wsByRuntime
	}
	if len(wsByStorage) > 0 {
		ov.WorkspacesByStorage = wsByStorage
	}
	if len(slotsBySource) > 0 {
		ov.SlotsBySource = slotsBySource
	}
	if len(projectedByMode) > 0 {
		ov.ProjectedMountsByMode = projectedByMode
	}
	if len(instByState) > 0 {
		ov.InstancesByState = instByState
	}
	if len(instByRuntime) > 0 {
		ov.InstancesByRuntime = instByRuntime
	}
	return ov
}

// Overview returns aggregated sanitized operational statistics from memory.
func (p *Projection) Overview() OverviewResponse {
	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.buildOverviewLocked(now)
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
	b.WriteString(string(f.RuntimeKind))
	b.WriteByte('|')
	b.WriteString(string(f.StorageBackend))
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

func instanceFilterDigest(f InstanceFilter) string {
	var b strings.Builder
	b.WriteString("inst|")
	b.WriteString(f.ClusterAlias)
	b.WriteByte('|')
	b.WriteString(string(f.RuntimeKind))
	b.WriteByte('|')
	b.WriteString(string(f.State))
	b.WriteByte('|')
	b.WriteString(string(f.IsolationProfile))
	b.WriteByte('|')
	b.WriteString(string(f.StorageBackend))
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

func encodeCursor(rank int, ref, fDigest string) string {
	r := rank
	raw, _ := json.Marshal(pageCursor{Rank: &r, Ref: ref, Filter: fDigest})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeCursorWithValidator(token, expectedFilter string, validRef func(string) bool) (int, string, error) {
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
	if c.Rank == nil || *c.Rank < 0 || *c.Rank > 6 || !validRef(c.Ref) || c.Filter != expectedFilter {
		return 0, "", ErrInvalidCursor
	}
	// Exact canonical re-encode check rejects duplicate keys, case-folded keys,
	// whitespace padding, and non-canonical Base64URL bit padding (L3).
	if encodeCursor(*c.Rank, c.Ref, c.Filter) != token {
		return 0, "", ErrInvalidCursor
	}
	return *c.Rank, c.Ref, nil
}

// decodeCursor strictly validates canonical base64url encoding, exact JSON
// keys (no duplicates/casing variants/trailing tokens), and filter digest (L3).
func decodeCursor(token, expectedFilter string) (int, string, error) {
	return decodeCursorWithValidator(token, expectedFilter, IsValidWorkspaceRef)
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
	if filter.RuntimeKind != "" && !IsValidRuntimeKind(filter.RuntimeKind) {
		return WorkspaceListResponse{}, fmt.Errorf("%w: invalid runtime_kind", ErrInvalidFilter)
	}
	if filter.StorageBackend != "" && !IsValidStorageBackend(filter.StorageBackend) {
		return WorkspaceListResponse{}, fmt.Errorf("%w: invalid storage_backend", ErrInvalidFilter)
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

// ListInstances filters and paginates sanitized standalone /instances sandboxes.
func (p *Projection) ListInstances(filter InstanceFilter) (InstanceListResponse, error) {
	if filter.ClusterAlias != "" && !IsValidClusterAlias(filter.ClusterAlias) {
		return InstanceListResponse{}, fmt.Errorf("%w: invalid cluster_alias", ErrInvalidFilter)
	}
	if filter.RuntimeKind != "" && !IsValidRuntimeKind(filter.RuntimeKind) {
		return InstanceListResponse{}, fmt.Errorf("%w: invalid runtime_kind", ErrInvalidFilter)
	}
	if filter.State != "" && !IsValidInstanceState(filter.State) {
		return InstanceListResponse{}, fmt.Errorf("%w: invalid state", ErrInvalidFilter)
	}
	if filter.IsolationProfile != "" && !IsValidIsolationProfile(filter.IsolationProfile) {
		return InstanceListResponse{}, fmt.Errorf("%w: invalid isolation_profile", ErrInvalidFilter)
	}
	if filter.StorageBackend != "" && !IsValidStorageBackend(filter.StorageBackend) {
		return InstanceListResponse{}, fmt.Errorf("%w: invalid storage_backend", ErrInvalidFilter)
	}
	limit := filter.Limit
	if limit == 0 {
		limit = DefaultPageLimit
	}
	if limit < 1 || limit > MaxPageLimit {
		return InstanceListResponse{}, fmt.Errorf("%w: limit must be 1..%d", ErrInvalidFilter, MaxPageLimit)
	}

	fDigest := instanceFilterDigest(filter)
	hasAfter := false
	var afterRank int
	var afterRef string
	if filter.Cursor != "" {
		r, ref, err := decodeCursorWithValidator(filter.Cursor, fDigest, IsValidInstanceRef)
		if err != nil {
			return InstanceListResponse{}, err
		}
		hasAfter = true
		afterRank = r
		afterRef = ref
	}

	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	page := make([]InstanceSummary, 0, limit)
	var nextCursor string
	totalMatched := 0

	for _, inst := range p.snap.instances {
		if !matchesInstanceFilter(inst, filter) {
			continue
		}
		totalMatched++
		if hasAfter {
			rank := InstanceStateRank(inst.State)
			if rank < afterRank || (rank == afterRank && inst.InstanceRef <= afterRef) {
				continue
			}
		}
		if len(page) < limit {
			page = append(page, cloneInstanceSummary(inst.InstanceSummary))
		} else if nextCursor == "" {
			last := page[len(page)-1]
			nextCursor = encodeCursor(InstanceStateRank(last.State), last.InstanceRef, fDigest)
		}
	}

	return InstanceListResponse{
		Projection:   p.buildMetaLocked(now),
		Items:        page,
		NextCursor:   nextCursor,
		TotalMatched: totalMatched,
	}, nil
}

// GetInstance returns sanitized detail for one opaque standalone instance_ref.
func (p *Projection) GetInstance(ref string) (InstanceDetailResponse, error) {
	if !IsValidInstanceRef(ref) {
		return InstanceDetailResponse{}, fmt.Errorf("%w: invalid instance_ref", ErrInvalidFilter)
	}
	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	inst, ok := p.snap.instancesByRef[ref]
	if !ok {
		return InstanceDetailResponse{}, ErrNotFound
	}
	return InstanceDetailResponse{
		Projection: p.buildMetaLocked(now),
		Instance:   cloneInstanceDetail(inst),
	}, nil
}

// Runtimes returns sanitized runtime engine posture and compiled capability catalog.
func (p *Projection) Runtimes() RuntimesResponse {
	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	runtimes := make([]RuntimeSummary, len(p.snap.runtimes))
	for i, rt := range p.snap.runtimes {
		runtimes[i] = cloneRuntimeSummary(rt)
	}
	return RuntimesResponse{
		Projection: p.buildMetaLocked(now),
		Runtimes:   runtimes,
		Catalog:    cloneCatalogSummary(p.snap.catalog),
	}
}

// ExportFullAtomicSnapshot exports overview, workspaces, standalone instances,
// quarantined slots, runtimes, and capability catalog from ONE single read-locked
// Projection snapshot so federation exports never tear across revisions (ADR 0065).
func (p *Projection) ExportFullAtomicSnapshot() FullAtomicSnapshot {
	now := p.clock().UTC()
	p.mu.RLock()
	defer p.mu.RUnlock()

	overview := p.buildOverviewLocked(now)
	workspaces := make([]WorkspaceDetail, 0, len(p.snap.workspaces))
	for _, ws := range p.snap.workspaces {
		workspaces = append(workspaces, cloneWorkspaceDetail(ws))
	}
	instances := make([]InstanceDetail, 0, len(p.snap.instances))
	for _, inst := range p.snap.instances {
		instances = append(instances, cloneInstanceDetail(inst))
	}
	qItems := make([]SanitizedQuarantinedSlot, len(p.snap.quarantinedItems))
	copy(qItems, p.snap.quarantinedItems)

	runtimes := make([]RuntimeSummary, len(p.snap.runtimes))
	for i, rt := range p.snap.runtimes {
		runtimes[i] = cloneRuntimeSummary(rt)
	}
	return FullAtomicSnapshot{
		Overview:    overview,
		Workspaces:  workspaces,
		Instances:   instances,
		Quarantined: qItems,
		Runtimes:    runtimes,
		Catalog:     cloneCatalogSummary(p.snap.catalog),
	}
}

// ExportAtomicSnapshot exports overview metadata, all visible WorkspaceDetails,
// and all sanitized quarantined slots from ONE single read-locked snapshot so
// PeerServer inventory exports never experience cross-revision tearing (ADR 0065 M04/M06).
func (p *Projection) ExportAtomicSnapshot() (OverviewResponse, []WorkspaceDetail, []SanitizedQuarantinedSlot) {
	full := p.ExportFullAtomicSnapshot()
	return full.Overview, full.Workspaces, full.Quarantined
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
	if f.RuntimeKind != "" && ws.RuntimeKind != f.RuntimeKind {
		return false
	}
	if f.StorageBackend != "" && ws.StorageBackend != f.StorageBackend {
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

func matchesInstanceFilter(inst InstanceDetail, f InstanceFilter) bool {
	if f.ClusterAlias != "" && inst.ClusterAlias != f.ClusterAlias {
		return false
	}
	if f.RuntimeKind != "" && inst.RuntimeKind != f.RuntimeKind {
		return false
	}
	if f.State != "" && inst.State != f.State {
		return false
	}
	if f.IsolationProfile != "" && inst.IsolationProfile != f.IsolationProfile {
		return false
	}
	if f.StorageBackend != "" && inst.StorageBackend != f.StorageBackend {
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

func compareInstanceDetail(a, b InstanceDetail) int {
	ra, rb := InstanceStateRank(a.State), InstanceStateRank(b.State)
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	return strings.Compare(a.InstanceRef, b.InstanceRef)
}

func cloneWorkspaceSummary(in WorkspaceSummary) WorkspaceSummary {
	cp := in
	cp.Capabilities = make([]string, len(in.Capabilities))
	copy(cp.Capabilities, in.Capabilities)
	return cp
}

func cloneSlotSummary(in SlotSummary) SlotSummary {
	cp := in
	if in.ProjectedMount != nil {
		s := *in.ProjectedMount
		cp.ProjectedMount = &s
	}
	if in.Resources != nil {
		r := *in.Resources
		cp.Resources = &r
	}
	if in.ControlLease != nil {
		cl := *in.ControlLease
		cp.ControlLease = &cl
	}
	return cp
}

func cloneExecJobs(in []ExecJobSummary) []ExecJobSummary {
	if len(in) == 0 {
		return nil
	}
	out := make([]ExecJobSummary, len(in))
	for i, j := range in {
		cp := j
		if j.ExitCode != nil {
			c := *j.ExitCode
			cp.ExitCode = &c
		}
		out[i] = cp
	}
	return out
}

func cloneWorkspaceDetail(in WorkspaceDetail) WorkspaceDetail {
	cp := in
	cp.WorkspaceSummary = cloneWorkspaceSummary(in.WorkspaceSummary)
	cp.Slots = make([]SlotSummary, len(in.Slots))
	for i, sl := range in.Slots {
		cp.Slots[i] = cloneSlotSummary(sl)
	}
	if in.Storage != nil {
		s := *in.Storage
		cp.Storage = &s
	}
	if in.Network != nil {
		n := *in.Network
		cp.Network = &n
	}
	if in.ProjectedMount != nil {
		s := *in.ProjectedMount
		cp.ProjectedMount = &s
	}
	if in.FileSecurity != nil {
		fs := *in.FileSecurity
		cp.FileSecurity = &fs
	}
	cp.RecentExecJobs = cloneExecJobs(in.RecentExecJobs)
	return cp
}

func cloneInstanceSummary(in InstanceSummary) InstanceSummary {
	cp := in
	if in.Resources != nil {
		r := *in.Resources
		cp.Resources = &r
	}
	return cp
}

func cloneInstanceDetail(in InstanceDetail) InstanceDetail {
	cp := in
	cp.InstanceSummary = cloneInstanceSummary(in.InstanceSummary)
	if in.ProjectedMount != nil {
		s := *in.ProjectedMount
		cp.ProjectedMount = &s
	}
	if in.FileSecurity != nil {
		fs := *in.FileSecurity
		cp.FileSecurity = &fs
	}
	cp.RecentExecJobs = cloneExecJobs(in.RecentExecJobs)
	return cp
}

func cloneRuntimeSummary(in RuntimeSummary) RuntimeSummary {
	cp := in
	if len(in.Capabilities) > 0 {
		cp.Capabilities = append([]string(nil), in.Capabilities...)
	}
	return cp
}

func cloneCatalogSummary(in *CatalogSummary) *CatalogSummary {
	if in == nil {
		return nil
	}
	cp := *in
	if len(in.Capabilities) > 0 {
		cp.Capabilities = make([]CatalogCapabilitySummary, len(in.Capabilities))
		copy(cp.Capabilities, in.Capabilities)
	}
	return &cp
}

func cloneSessionActivity(in *SessionActivitySummary) *SessionActivitySummary {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneExecJobsOverview(in *ExecJobsOverview) *ExecJobsOverview {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneFileSecurity(in *FileSecuritySummary) *FileSecuritySummary {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneSnapshotOverview(in *SnapshotOverview) *SnapshotOverview {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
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
