package fleet

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultSyncInterval        = 5 * time.Second
	defaultMinSyncGap          = 1 * time.Second
	defaultStaleAfter          = 15 * time.Second
	defaultMaxWorkspaces       = 512
	defaultMaxInstances        = 512
	hardMaxInstances           = 4096
	defaultMaxQuarantined      = 256
	defaultMaxTombstones       = 1024
	defaultTombstoneTTL        = 5 * time.Minute
	defaultMaxEventQueue       = 256
	defaultFetchTimeout        = 3 * time.Second
	maxFutureClockSkew         = 30 * time.Second
	maxCursorLen               = 256
	maxParallelFetches         = 4
	maxRecentExecJobsPerEntity = 8
	maxCatalogCapabilities     = 128
)

// ProjectionConfig bounds the memory, refresh cadence, and staleness window of
// the in-memory read-only Fleet Projection.
type ProjectionConfig struct {
	SyncInterval   time.Duration
	MinSyncGap     time.Duration
	StaleAfter     time.Duration
	FetchTimeout   time.Duration
	CloseTimeout   time.Duration
	MaxWorkspaces  int
	MaxInstances   int
	MaxQuarantined int
	MaxTombstones  int
	TombstoneTTL   time.Duration
	MaxEventQueue  int
	Clock          func() time.Time
	OnError        func(category string) // optional sanitized closed-category error observer
}

type sourceState struct {
	source       InventorySource
	name         string
	sourceID     string
	clusterAlias string
	scopedRefs   bool
	fetchMu      sync.Mutex // per-source single-flight I/O serialization (R1)
	dataMu       sync.Mutex // brief in-memory lock for cached per-source snapshot
	attemptSeq   uint64     // monotonic per-source attempt sequence (R1)
	status       SourceStatus
	sourceEpoch  string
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

type projectedSnapshot struct {
	asOf               time.Time
	oldestSourceAsOf   time.Time
	allSourcesHaveAsOf bool
	revision           uint64
	truncated          bool
	lastSyncFailed     bool
	coverage           Coverage
	runtimes           []RuntimeSummary
	workspaces         []WorkspaceDetail // sorted by (StateRank, ResourceRef)
	byRef              map[string]WorkspaceDetail
	instances          []InstanceDetail // sorted by (InstanceStateRank, InstanceRef)
	instancesByRef     map[string]InstanceDetail
	wsRoutes           map[string]ResourceBinding
	slotRoutes         map[string]ResourceBinding
	sourceStatus       map[string]SourceStatus
	sourceAsOf         map[string]time.Time
	quarantinedTotal   int
	quarantinedRunning int
	quarantinedItems   []SanitizedQuarantinedSlot
	warmPool           WarmPoolSummary
	quota              QuotaSummary
	hibernation        HibernationSummary
	erasure            ErasureSummary
	catalog            *CatalogSummary
	sessions           *SessionActivitySummary
	execJobs           *ExecJobsOverview
	fileSecurity       *FileSecuritySummary
	snapshots          *SnapshotOverview
}

// Projection maintains a bounded, rebuildable, strictly read-only sanitized
// view of sandbox inventory across a known set of InventorySources.
type Projection struct {
	cfg      ProjectionConfig
	clock    func() time.Time
	redactor *Redactor
	metrics  *Metrics
	sources  []*sourceState

	aggregateMu sync.Mutex // serializes aggregate snapshot publication only (R1)
	mu          sync.RWMutex
	snap        projectedSnapshot
	tombstones  map[string]time.Time
	lastSyncAt  time.Time

	eventCh       chan string
	rebuildNeeded atomic.Bool

	lifecycleMu sync.Mutex
	started     bool
	stopped     bool
	cancel      context.CancelFunc
	loopDone    chan struct{} // single lifecycle channel for idempotent Close (M3)
}

// NewProjection constructs a bounded Projection over the registered sources.
func NewProjection(cfg ProjectionConfig, sources []InventorySource, redactor *Redactor, metrics *Metrics) (*Projection, error) {
	if len(sources) == 0 {
		return nil, fmt.Errorf("%w: at least one InventorySource is required", ErrInvalidConfig)
	}
	if redactor == nil {
		r, err := NewRedactor(nil)
		if err != nil {
			return nil, err
		}
		redactor = r
	}
	if metrics == nil {
		metrics = NewMetrics()
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = defaultSyncInterval
	}
	if cfg.MinSyncGap <= 0 {
		cfg.MinSyncGap = defaultMinSyncGap
	}
	if cfg.MinSyncGap > cfg.SyncInterval {
		cfg.MinSyncGap = cfg.SyncInterval
	}
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = defaultStaleAfter
	}
	if cfg.FetchTimeout <= 0 {
		cfg.FetchTimeout = defaultFetchTimeout
	}
	if cfg.CloseTimeout <= 0 {
		cfg.CloseTimeout = cfg.FetchTimeout + time.Second
	}
	if cfg.MaxWorkspaces <= 0 {
		cfg.MaxWorkspaces = defaultMaxWorkspaces
	}
	if cfg.MaxInstances <= 0 {
		cfg.MaxInstances = defaultMaxInstances
	}
	if cfg.MaxInstances > hardMaxInstances {
		cfg.MaxInstances = hardMaxInstances
	}
	if cfg.MaxQuarantined <= 0 {
		cfg.MaxQuarantined = defaultMaxQuarantined
	}
	if cfg.MaxTombstones <= 0 {
		cfg.MaxTombstones = defaultMaxTombstones
	}
	if cfg.TombstoneTTL <= 0 {
		cfg.TombstoneTTL = defaultTombstoneTTL
	}
	if cfg.MaxEventQueue <= 0 {
		cfg.MaxEventQueue = defaultMaxEventQueue
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	metrics.ConfigureFreshness(cfg.Clock, cfg.StaleAfter)

	seen := make(map[string]struct{}, len(sources))
	seenIDs := make(map[string]struct{}, len(sources))
	seenAliases := make(map[string]struct{}, len(sources))
	states := make([]*sourceState, 0, len(sources))
	initCoverage := make([]SourceCoverage, 0, len(sources))
	multiSource := len(sources) > 1
	for _, src := range sources {
		if src == nil {
			return nil, fmt.Errorf("%w: nil InventorySource", ErrInvalidConfig)
		}
		desc := src.Descriptor()
		name := strings.TrimSpace(desc.Name)
		if !isSafeIdentifier(name) {
			return nil, fmt.Errorf("%w: invalid source name %q", ErrInvalidConfig, name)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%w: duplicate source name %q", ErrInvalidConfig, name)
		}
		seen[name] = struct{}{}

		sourceID := strings.TrimSpace(desc.SourceID)
		if sourceID == "" {
			sourceID = name
		}
		if !isSafeIdentifier(sourceID) {
			return nil, fmt.Errorf("%w: invalid source_id %q", ErrInvalidConfig, sourceID)
		}
		if _, dup := seenIDs[sourceID]; dup {
			return nil, fmt.Errorf("%w: duplicate source_id %q", ErrInvalidConfig, sourceID)
		}
		seenIDs[sourceID] = struct{}{}

		clusterAlias := strings.TrimSpace(desc.ClusterAlias)
		if clusterAlias != "" {
			if !IsValidClusterAlias(clusterAlias) {
				return nil, fmt.Errorf("%w: invalid cluster_alias %q", ErrInvalidConfig, clusterAlias)
			}
			if _, dup := seenAliases[clusterAlias]; dup {
				return nil, fmt.Errorf("%w: duplicate cluster_alias %q", ErrInvalidConfig, clusterAlias)
			}
			seenAliases[clusterAlias] = struct{}{}
		}

		states = append(states, &sourceState{
			source:       src,
			name:         name,
			sourceID:     sourceID,
			clusterAlias: clusterAlias,
			scopedRefs:   desc.ScopedRefs || multiSource,
			status:       SourceUnavailable,
		})
		initCoverage = append(initCoverage, SourceCoverage{
			Name:   name,
			Status: SourceUnavailable,
		})
	}

	return &Projection{
		cfg:        cfg,
		clock:      cfg.Clock,
		redactor:   redactor,
		metrics:    metrics,
		sources:    states,
		tombstones: make(map[string]time.Time),
		eventCh:    make(chan string, cfg.MaxEventQueue),
		snap: projectedSnapshot{
			coverage: Coverage{
				ExpectedSources:  len(states),
				AvailableSources: 0,
				Sources:          initCoverage,
			},
			byRef:          make(map[string]WorkspaceDetail),
			instancesByRef: make(map[string]InstanceDetail),
			wsRoutes:       make(map[string]ResourceBinding),
			slotRoutes:     make(map[string]ResourceBinding),
			sourceStatus:   make(map[string]SourceStatus),
			sourceAsOf:     make(map[string]time.Time),
			warmPool: WarmPoolSummary{
				ReadyByCapability: map[string]int{},
			},
		},
	}, nil
}

// Metrics returns the low-cardinality metrics collector bound to this projection.
func (p *Projection) Metrics() *Metrics {
	if p == nil {
		return nil
	}
	return p.metrics
}

// Start launches the single bounded background synchronization loop.
func (p *Projection) Start(ctx context.Context) {
	if p == nil {
		return
	}
	p.lifecycleMu.Lock()
	if p.started || p.stopped {
		p.lifecycleMu.Unlock()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	p.cancel = cancel
	p.loopDone = done
	p.started = true
	p.lifecycleMu.Unlock()

	go p.runLoop(runCtx, done)
}

// Close idempotently stops the background synchronization loop and waits up to
// CloseTimeout on the single lifecycle done channel (M3).
func (p *Projection) Close() {
	if p == nil {
		return
	}
	p.lifecycleMu.Lock()
	p.stopped = true
	cancel := p.cancel
	done := p.loopDone
	p.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done == nil {
		return
	}
	timer := time.NewTimer(p.cfg.CloseTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		p.reportError("projection_close_timeout")
	}
}

// NotifyChange enqueues a non-blocking change hint for sourceName.
func (p *Projection) NotifyChange(sourceName string) {
	if p == nil {
		return
	}
	select {
	case p.eventCh <- sourceName:
	default:
		p.rebuildNeeded.Store(true)
		p.metrics.IncDroppedEvent()
	}
}

func (p *Projection) runLoop(ctx context.Context, done chan struct{}) {
	defer close(done)
	defer func() {
		if recover() != nil {
			p.markSyncError("projection_loop_panic")
		}
	}()

	p.syncSafe(ctx)

	ticker := time.NewTicker(p.cfg.SyncInterval)
	defer ticker.Stop()

	for {
		if p.rebuildNeeded.Swap(false) {
			if !p.waitMinSyncGap(ctx) {
				return
			}
			p.syncSafe(ctx)
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !p.waitMinSyncGap(ctx) {
				return
			}
			p.rebuildNeeded.Store(false)
			p.syncSafe(ctx)
		case <-p.eventCh:
		drain:
			for {
				select {
				case <-p.eventCh:
				default:
					break drain
				}
			}
			if !p.waitMinSyncGap(ctx) {
				return
			}
			p.rebuildNeeded.Store(false)
			p.syncSafe(ctx)
		}
	}
}

func (p *Projection) waitMinSyncGap(ctx context.Context) bool {
	p.mu.RLock()
	since := p.clock().UTC().Sub(p.lastSyncAt)
	p.mu.RUnlock()
	if since >= p.cfg.MinSyncGap {
		return true
	}
	timer := time.NewTimer(p.cfg.MinSyncGap - since)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (p *Projection) syncSafe(ctx context.Context) {
	defer func() {
		if recover() != nil {
			p.markSyncError("projection_sync_panic")
		}
	}()
	p.SyncOnce(ctx)
}

func (p *Projection) reportError(category string) {
	if p != nil && p.cfg.OnError != nil {
		p.cfg.OnError(category)
	}
}

func (p *Projection) markSyncError(category string) {
	p.reportError(category)
	p.mu.Lock()
	p.snap.lastSyncFailed = true
	oldest := p.snap.oldestSourceAsOf
	expected := p.snap.coverage.ExpectedSources
	avail := p.snap.coverage.AvailableSources
	qTotal := p.snap.quarantinedTotal
	p.mu.Unlock()
	p.metrics.UpdateProjectionGauges(FreshnessStale, CompletenessPartial, oldest, true, expected, avail, nil, nil, nil, qTotal)
}
