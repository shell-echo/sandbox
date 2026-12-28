package recording

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/recordingwebm"
)

const (
	ingestQueueCapacity    = 32
	ingestQueueMaxBytes    = 8 << 20 // 8 MiB hard RAM cap per active recording queue
	segmentRotateSpanMS    = 4000    // flush keyframe-aligned segment every ~4s
	segmentRotateMaxBytes  = 2 << 20 // or every 2 MiB
	maxSingleSegmentBytes  = 8 << 20 // hard memory ceiling per in-flight segment (P1-07)
	maxSingleSegmentFrames = 600     // hard frame ceiling per in-flight segment (P1-07)
	openSourceTimeout      = 20 * time.Second
	workerLeaseTTL         = 5 * time.Minute
	retentionSweepPeriod   = 60 * time.Second
)

// SlotBinding is the verified immutable snapshot of a running slot eligible
// for bypass recording.
type SlotBinding struct {
	TenantID            string
	WorkspaceID         string
	WorkspaceGeneration uint64
	Capability          composable.Capability
	SlotID              string
	ResourceKind        string
	SlotGeneration      uint64
	SpecDigest          string
	Display             string
	SupportsDesktop     bool
}

// SlotVerifier resolves and validates live slot identity and pins active slots
// against idle reclamation without coupling recording to composable.Manager internals.
type SlotVerifier interface {
	VerifyRecordingSlot(
		ctx context.Context,
		tenantID, workspaceID string,
		expectedWSGen uint64,
		capID composable.Capability,
		expectedSlotGen uint64,
	) (SlotBinding, error)
	PinSlot(slotID string) func()
	TouchSlotActivity(tenantID, workspaceID string, capID composable.Capability)
}

// ServiceConfig wires the recording service dependencies.
type ServiceConfig struct {
	Policy   Policy
	Source   composable.RecordingSource
	Store    RecordingStore
	Verifier SlotVerifier
	OwnerID  string
	Clock    func() time.Time
}

type queuedFrame struct {
	ptsMS      uint64
	durationMS uint32
	keyframe   bool
	payload    []byte
}

type activeSession struct {
	recordingID  string
	tenantID     string
	workspaceID  string
	slotID       string
	slotGen      uint64
	fencingToken uint64
	clockID      string
	ctx          context.Context
	cancel       context.CancelFunc
	done         chan struct{}

	// Atomic hot-path metrics & media clock (lock-free for GET /clock).
	hasStarted   atomic.Bool
	startedNano  atomic.Int64
	mediaTimeMS  atomic.Uint64
	framesIn     atomic.Uint64
	droppedCount atomic.Uint64
	bytesWritten atomic.Int64
	segmentsDone atomic.Int32
	skipFinalize atomic.Bool

	reasonMu   sync.Mutex
	stopReason StopReason

	// stateMu serializes active-capture CommitSegment / bytesWritten updates
	// with atomic conditional finalization (lock order: s.mu -> sess.stateMu).
	stateMu        sync.Mutex
	freezeSegments bool // true ONLY on conditional FinalizeRecordingIfMatch; normal FinalizeRecording flushes tail segments
}

func (a *activeSession) setStopReason(r StopReason) {
	a.reasonMu.Lock()
	defer a.reasonMu.Unlock()
	if a.stopReason == "" {
		a.stopReason = r
	}
}

func (a *activeSession) getStopReason() StopReason {
	a.reasonMu.Lock()
	defer a.reasonMu.Unlock()
	return a.stopReason
}

// Service coordinates Composable slot-level bypass recordings, concurrency and
// disk quotas, non-blocking VP8 ingest, crash recovery, and fenced erasure.
type Service struct {
	policy   Policy
	source   composable.RecordingSource
	store    RecordingStore
	verifier SlotVerifier
	ownerID  string
	clock    func() time.Time

	baseCtx    context.Context
	baseCancel context.CancelFunc
	bgWG       sync.WaitGroup

	// diskMu serializes DiskUsage reads with reservedDisk* updates (lock order:
	// diskMu -> store.mu; never acquire diskMu while holding mu).
	diskMu             sync.Mutex
	reservedDiskByTen  map[string]int64
	reservedDiskGlobal int64

	mu             sync.Mutex
	activeByID     map[string]*activeSession
	activeByKey    map[string]int // slotID -> active count
	activeByTen    map[string]int // tenantID -> active count
	finalizing     map[string]chan struct{}
	dlByTen        map[string]int
	dlTotal        int
	dlMaxPerTen    int
	dlMaxGlobal    int
	dlCancels      map[string]map[uint64]context.CancelFunc
	nextDownloadID uint64
	closed         bool

	finalizeSem chan struct{}
}

// NewService constructs a Composable recording service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Store == nil {
		return nil, errors.New("recording store is required")
	}
	if cfg.Verifier == nil {
		return nil, errors.New("recording slot verifier is required")
	}
	pol := cfg.Policy.Normalized()
	ownerID := cfg.OwnerID
	if ownerID == "" {
		ownerID = "rec-worker-" + randomHex(6)
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	dlMaxPerTen := max(2, pol.MaxConcurrentDownloads/2)
	return &Service{
		policy:            pol,
		source:            cfg.Source,
		store:             cfg.Store,
		verifier:          cfg.Verifier,
		ownerID:           ownerID,
		clock:             clk,
		baseCtx:           baseCtx,
		baseCancel:        baseCancel,
		activeByID:        make(map[string]*activeSession),
		activeByKey:       make(map[string]int),
		activeByTen:       make(map[string]int),
		finalizing:        make(map[string]chan struct{}),
		reservedDiskByTen: make(map[string]int64),
		dlByTen:           make(map[string]int),
		dlMaxPerTen:       dlMaxPerTen,
		dlMaxGlobal:       pol.MaxConcurrentDownloads,
		dlCancels:         make(map[string]map[uint64]context.CancelFunc),
		finalizeSem:       make(chan struct{}, max(2, pol.MaxConcurrentGlobal)),
	}, nil
}

// Policy returns the active normalized recording policy.
func (s *Service) Policy() Policy {
	return s.policy
}

// FeatureFlags returns honest capability discovery flags for Manager.
func (s *Service) FeatureFlags() composable.RecordingFeatureFlags {
	if s == nil {
		return composable.RecordingFeatureFlags{}
	}
	return s.policy.FeatureFlags(s.source != nil, s.store != nil)
}

// AcquireDownloadSlot bounds concurrent streaming video downloads per-tenant
// and globally, and binds the download context to recordingID so DELETE
// immediately terminates active downloads (P1-10).
func (s *Service) AcquireDownloadSlot(ctx context.Context, tenantID, recordingID string) (context.Context, func(), bool) {
	s.mu.Lock()
	if s.closed || s.dlTotal >= s.dlMaxGlobal || s.dlByTen[tenantID] >= s.dlMaxPerTen {
		s.mu.Unlock()
		return ctx, func() {}, false
	}
	s.dlTotal++
	s.dlByTen[tenantID]++
	s.nextDownloadID++
	dlID := s.nextDownloadID
	dlCtx, dlCancel := context.WithCancel(ctx)
	if s.dlCancels[recordingID] == nil {
		s.dlCancels[recordingID] = make(map[uint64]context.CancelFunc)
	}
	s.dlCancels[recordingID][dlID] = dlCancel
	s.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			dlCancel()
			s.mu.Lock()
			if s.dlTotal > 0 {
				s.dlTotal--
			}
			if n := s.dlByTen[tenantID]; n <= 1 {
				delete(s.dlByTen, tenantID)
			} else {
				s.dlByTen[tenantID] = n - 1
			}
			if m := s.dlCancels[recordingID]; m != nil {
				delete(m, dlID)
				if len(m) == 0 {
					delete(s.dlCancels, recordingID)
				}
			}
			s.mu.Unlock()
		})
	}
	return dlCtx, release, true
}

func (s *Service) cancelDownloadsForRecording(recordingID string) {
	s.mu.Lock()
	var cancels []context.CancelFunc
	if m := s.dlCancels[recordingID]; m != nil {
		for _, fn := range m {
			cancels = append(cancels, fn)
		}
	}
	s.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

func (s *Service) beginOp() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.bgWG.Add(1)
	return true
}

func (s *Service) endOp() {
	s.bgWG.Done()
}

func (s *Service) tryReserveDisk(ctx context.Context, tenantID string, bytes int64) (func(), error) {
	if bytes <= 0 {
		return func() {}, nil
	}
	s.diskMu.Lock()
	tenDisk, globDisk, err := s.store.DiskUsage(ctx, tenantID)
	if err != nil {
		s.diskMu.Unlock()
		return func() {}, fmt.Errorf("check recording disk usage: %w", err)
	}
	if tenDisk+s.reservedDiskByTen[tenantID]+bytes > s.policy.MaxTenantDiskBytes ||
		globDisk+s.reservedDiskGlobal+bytes > s.policy.MaxGlobalDiskBytes {
		s.diskMu.Unlock()
		return func() {}, ErrDiskQuotaExceeded
	}
	s.reservedDiskByTen[tenantID] += bytes
	s.reservedDiskGlobal += bytes
	s.diskMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			s.diskMu.Lock()
			s.reservedDiskByTen[tenantID] -= bytes
			if s.reservedDiskByTen[tenantID] <= 0 {
				delete(s.reservedDiskByTen, tenantID)
			}
			s.reservedDiskGlobal -= bytes
			if s.reservedDiskGlobal < 0 {
				s.reservedDiskGlobal = 0
			}
			s.diskMu.Unlock()
		})
	}, nil
}

// HasActiveSlot reports whether slotID@slotGen currently has an active bypass
// recording (wired into Manager.WithSlotActivityProbe).
func (s *Service) HasActiveSlot(slotID string, slotGen uint64) bool {
	if s == nil || slotID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.activeByID {
		if sess.slotID == slotID && (slotGen == 0 || sess.slotGen == slotGen) {
			return true
		}
	}
	return false
}

// RevokeSlot immediately stops any active capture bound to (slotID, slotGen)
// when the slot is detached or its workspace is destroyed. Committed segments
// remain intact and automatically finalize as playable with complete=false and
// stop_reason="slot_destroyed".
func (s *Service) RevokeSlot(_ string, slotID string, slotGen uint64) {
	if s == nil || slotID == "" {
		return
	}
	s.mu.Lock()
	var targets []*activeSession
	for _, sess := range s.activeByID {
		if sess.slotID == slotID && (slotGen == 0 || sess.slotGen == slotGen) {
			targets = append(targets, sess)
		}
	}
	s.mu.Unlock()
	for _, sess := range targets {
		sess.setStopReason(StopReasonSlotDestroyed)
		sess.cancel()
	}
}

// Recover reconciles persisted recordings before accepting traffic:
//   - Tombstone present OR StateDeleting -> completes PurgeRecordingData -> StateDeleted.
//   - StateStarting / StateRecording / StateFinalizing -> recovers committed
//     segments into a verified Seekable WebM (StateReady, complete=false,
//     stop_reason="process_crash_recovered"), or marks StateFailed if no valid
//     keyframe segment was committed.
//   - Expired recordings -> immediately deleted and purged.
func (s *Service) Recover(ctx context.Context) error {
	if s == nil || s.store == nil {
		return nil
	}
	s.mu.Lock()
	activeCount := len(s.activeByID) + len(s.finalizing)
	s.mu.Unlock()
	if activeCount > 0 {
		return errors.New("recording Recover must run before active workers are started")
	}

	records, err := s.store.ListAllRecords(ctx)
	if err != nil {
		return fmt.Errorf("list recordings for recovery: %w", err)
	}
	now := s.clock()
	var firstErr error
	for _, rec := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if rec.State == StateDeleted {
			continue
		}

		// P1-03: Tombstone ALWAYS outranks stale index state!
		tomb, tErr := s.store.HasDeletionTombstone(ctx, rec.RecordingID)
		if tErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("probe deletion tombstone for %s: %w", rec.RecordingID, tErr)
			}
			continue
		}
		if tomb || rec.State == StateDeleting {
			if _, pErr := s.store.PurgeRecordingData(ctx, rec.RecordingID); pErr != nil {
				slog.Warn("recording recovery failed to purge deleting recording", "recording_id", rec.RecordingID, "error", pErr)
				if firstErr == nil {
					firstErr = pErr
				}
			}
			continue
		}

		switch rec.State {
		case StateStarting, StateRecording, StateFinalizing:
			leased, lErr := s.store.AcquireLease(ctx, rec.RecordingID, s.ownerID, workerLeaseTTL)
			if lErr != nil {
				if errors.Is(lErr, ErrRecordingDeleted) {
					_, _ = s.store.PurgeRecordingData(ctx, rec.RecordingID)
					continue
				}
				if firstErr == nil {
					firstErr = lErr
				}
				continue
			}
			stopReason := rec.StopReason
			if stopReason == "" || stopReason == StopReasonExplicitFinalize {
				stopReason = StopReasonProcessCrashRecovered
			}
			if _, fErr := s.finalizeCommittedSegments(ctx, leased, false, stopReason); fErr != nil &&
				!errors.Is(fErr, ErrRecordingDeleted) && !errors.Is(fErr, ErrLeaseLost) {
				slog.Warn("recording recovery finalize error", "recording_id", rec.RecordingID, "error", fErr)
				if firstErr == nil {
					firstErr = fmt.Errorf("recover recording %s: %w", rec.RecordingID, fErr)
				}
			}
		case StateReady, StateFailed:
			if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
				if _, mErr := s.store.MarkDeleting(ctx, rec.TenantID, rec.RecordingID); mErr == nil {
					_, _ = s.store.PurgeRecordingData(ctx, rec.RecordingID)
				}
			}
		}
	}
	return firstErr
}

// StartRetentionReaper launches a gentle periodic cleanup loop for expired
// short-TTL recordings and retries any incomplete StateDeleting purges.
func (s *Service) StartRetentionReaper(ctx context.Context) func() {
	if s == nil || !s.policy.Enabled {
		return func() {}
	}
	rCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(retentionSweepPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-rCtx.Done():
				return
			case <-ticker.C:
				s.sweepExpired(rCtx)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

func (s *Service) sweepExpired(ctx context.Context) {
	if !s.beginOp() {
		return
	}
	defer s.endOp()

	records, err := s.store.ListAllRecords(ctx)
	if err != nil {
		return
	}
	now := s.clock()
	for _, rec := range records {
		if ctx.Err() != nil {
			return
		}
		if rec.State == StateDeleted {
			continue
		}
		if rec.State == StateDeleting {
			// Retry failed/interrupted purges automatically (P0-02).
			_, _ = s.store.PurgeRecordingData(ctx, rec.RecordingID)
			continue
		}
		if rec.State == StateStarting || rec.State == StateRecording || rec.State == StateFinalizing {
			// P1-07: Reclaim orphaned non-terminal records that have no live
			// capture or finalize worker (e.g. after a transient disk error).
			s.mu.Lock()
			_, hasActive := s.activeByID[rec.RecordingID]
			_, hasFin := s.finalizing[rec.RecordingID]
			s.mu.Unlock()
			if !hasActive && !hasFin && now.Sub(rec.UpdatedAt) >= 10*time.Second {
				_, _, _ = s.FinalizeRecording(ctx, rec.TenantID, rec.RecordingID)
			}
			continue
		}
		if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
			_, _ = s.DeleteRecording(ctx, rec.TenantID, rec.RecordingID)
		}
	}
}

// Close gracefully cancels all active recordings, finalizers, and downloads,
// waits for every storage writer to exit, and ONLY releases the store flock
// once zero writers remain (P0-03).
func (s *Service) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	sessions := make([]*activeSession, 0, len(s.activeByID))
	for _, sess := range s.activeByID {
		sessions = append(sessions, sess)
	}
	var dlCancels []context.CancelFunc
	for _, m := range s.dlCancels {
		for _, fn := range m {
			dlCancels = append(dlCancels, fn)
		}
	}
	s.mu.Unlock()

	for _, fn := range dlCancels {
		fn()
	}
	for _, sess := range sessions {
		sess.setStopReason(StopReasonProcessCrashRecovered)
		sess.cancel()
	}
	s.baseCancel()

	doneCh := make(chan struct{})
	go func() {
		s.bgWG.Wait()
		close(doneCh)
	}()

	waitCtx := ctx
	var waitCancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		waitCtx, waitCancel = context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
	}

	select {
	case <-doneCh:
		return s.store.Close()
	case <-waitCtx.Done():
		// P0-03: Do NOT release store flock while background writers are still running;
		// release it automatically once bgWG finishes.
		go func() {
			<-doneCh
			_ = s.store.Close()
		}()
		return fmt.Errorf("recording service close timed out waiting for workers to exit: %w", waitCtx.Err())
	}
}

// StartRecording validates authorization/generations/quotas/idempotency, opens an
// independent VP8 recording source from the target slot, and starts background
// keyframe-aligned segmented capture. Returns (record, idempotentReplay, err).
func (s *Service) StartRecording(
	ctx context.Context,
	tenantID, workspaceID string,
	capID composable.Capability,
	idempotencyKey string,
	req CreateRequest,
) (Record, bool, error) {
	if s == nil || !s.policy.Enabled || s.source == nil || s.store == nil {
		return Record{}, false, ErrRecordingUnsupported
	}
	if err := ValidateIdempotencyKey(idempotencyKey); err != nil {
		return Record{}, false, err
	}
	norm, err := NormalizeAndValidateCreate(tenantID, workspaceID, capID, req, s.policy)
	if err != nil {
		return Record{}, false, err
	}
	reqHash := norm.RequestHash()

	// P2-03: Check read-only idempotency BEFORE slot/quota checks so safe retries
	// replay deterministically even when quotas are saturated or the slot later detached.
	if idempotencyKey != "" {
		existing, found, lErr := s.store.LookupIdempotency(ctx, tenantID, workspaceID, string(capID), idempotencyKey, reqHash)
		if lErr != nil {
			return Record{}, false, lErr
		}
		if found {
			if existing.State == StateDeleting || existing.State == StateDeleted {
				return Record{}, false, ErrRecordingDeleted
			}
			return s.overlayLiveState(existing), true, nil
		}
	}

	// Verify live slot identity, workspace/slot generations, and desktop_display support.
	binding, err := s.verifier.VerifyRecordingSlot(
		ctx,
		tenantID,
		workspaceID,
		norm.ExpectedWorkspaceGen,
		capID,
		norm.ExpectedSlotGen,
	)
	if err != nil {
		return Record{}, false, err
	}
	if !binding.SupportsDesktop {
		return Record{}, false, ErrRecordingUnsupported
	}

	// Check disk quota atomically under diskMu (fail closed on error).
	s.diskMu.Lock()
	tenantDisk, globalDisk, err := s.store.DiskUsage(ctx, tenantID)
	diskFull := err == nil && (tenantDisk+s.reservedDiskByTen[tenantID] >= s.policy.MaxTenantDiskBytes ||
		globalDisk+s.reservedDiskGlobal >= s.policy.MaxGlobalDiskBytes)
	s.diskMu.Unlock()
	if err != nil {
		return Record{}, false, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return Record{}, false, ErrRecordingUnsupported
	}
	// Re-check idempotency under lock before failing on quota (P2-03).
	if idempotencyKey != "" {
		existing, found, lErr := s.store.LookupIdempotency(ctx, tenantID, workspaceID, string(capID), idempotencyKey, reqHash)
		if lErr != nil {
			s.mu.Unlock()
			return Record{}, false, lErr
		}
		if found {
			s.mu.Unlock()
			if existing.State == StateDeleting || existing.State == StateDeleted {
				return Record{}, false, ErrRecordingDeleted
			}
			return s.overlayLiveState(existing), true, nil
		}
	}
	if diskFull {
		s.mu.Unlock()
		return Record{}, false, ErrDiskQuotaExceeded
	}
	if s.activeByKey[binding.SlotID] >= s.policy.MaxConcurrentPerSlot ||
		s.activeByTen[tenantID] >= s.policy.MaxConcurrentPerTenant ||
		len(s.activeByID) >= s.policy.MaxConcurrentGlobal {
		s.mu.Unlock()
		return Record{}, false, ErrQuotaExceeded
	}

	recID := "rec_" + randomHex(12)
	clockID := "clk_" + randomHex(8)
	now := s.clock()
	draft := Record{
		RecordingID:             recID,
		TenantID:                binding.TenantID,
		WorkspaceID:             binding.WorkspaceID,
		WorkspaceGeneration:     binding.WorkspaceGeneration,
		Capability:              binding.Capability,
		SlotID:                  binding.SlotID,
		SlotGeneration:          binding.SlotGeneration,
		Profile:                 norm.Profile,
		Surface:                 norm.Surface,
		State:                   StateStarting,
		Playable:                false,
		Complete:                false,
		MediaStart:              MediaStart{ClockID: clockID, FirstPTSMS: 0},
		Width:                   norm.Width,
		Height:                  norm.Height,
		FPS:                     norm.FPS,
		BitrateKbps:             norm.BitrateKbps,
		KeyframeIntervalSeconds: norm.KeyframeIntervalSeconds,
		MaxDurationSeconds:      norm.MaxDurationSeconds,
		MaxBytes:                norm.MaxBytes,
		RetentionSeconds:        norm.RetentionSeconds,
		Version:                 1,
		FencingToken:            1,
		LeaseOwner:              s.ownerID,
		LeaseExpiresAt:          now.Add(workerLeaseTTL),
		CreatedAt:               now,
		UpdatedAt:               now,
		ExpiresAt:               now.Add(time.Duration(norm.MaxDurationSeconds+norm.RetentionSeconds) * time.Second),
	}

	created, replayed, err := s.store.CreateRecord(ctx, draft, idempotencyKey, reqHash)
	if err != nil {
		s.mu.Unlock()
		return Record{}, false, err
	}
	if replayed {
		s.mu.Unlock()
		if created.State == StateDeleting || created.State == StateDeleted {
			return Record{}, false, ErrRecordingDeleted
		}
		return s.overlayLiveState(created), true, nil
	}

	runCtx, cancel := context.WithCancel(s.baseCtx)
	sess := &activeSession{
		recordingID:  created.RecordingID,
		tenantID:     created.TenantID,
		workspaceID:  created.WorkspaceID,
		slotID:       created.SlotID,
		slotGen:      created.SlotGeneration,
		fencingToken: created.FencingToken,
		clockID:      created.MediaStart.ClockID,
		ctx:          runCtx,
		cancel:       cancel,
		done:         make(chan struct{}),
	}
	s.activeByID[created.RecordingID] = sess
	s.activeByKey[created.SlotID]++
	s.activeByTen[created.TenantID]++
	s.bgWG.Add(1)
	s.mu.Unlock()

	failStartup := func(reason StopReason, retErr error) (Record, bool, error) {
		cancel()
		s.releaseActiveSession(sess)
		close(sess.done)
		_, _ = s.store.UpdateState(context.Background(), created.RecordingID, created.FencingToken, func(r *Record) error {
			r.State = StateFailed
			r.Playable = false
			r.Complete = false
			r.StopReason = reason
			return nil
		})
		s.bgWG.Done()
		return Record{}, false, retErr
	}

	// P0-04 & P1-05: Pin slot AND re-verify exact binding (including SpecDigest)
	// AFTER registering in activeByID so concurrent Detach/Destroy/Reload cannot slip through!
	unpin := s.verifier.PinSlot(binding.SlotID)
	reverified, rvErr := s.verifier.VerifyRecordingSlot(
		ctx,
		binding.TenantID,
		binding.WorkspaceID,
		binding.WorkspaceGeneration,
		binding.Capability,
		binding.SlotGeneration,
	)
	if rvErr != nil || !reverified.SupportsDesktop || reverified.SlotID != binding.SlotID ||
		(binding.SpecDigest != "" && reverified.SpecDigest != binding.SpecDigest) || runCtx.Err() != nil {
		unpin()
		if rvErr == nil {
			rvErr = ErrSlotUnavailable
		}
		return failStartup(StopReasonSlotDestroyed, rvErr)
	}

	// Bind the long-lived video source strictly to runCtx (the recording's own
	// lifecycle), using the re-verified binding parameters, with an independent
	// open-stage timeout (P1-09) and request-abort propagation.
	stopAbortWatch := context.AfterFunc(ctx, cancel)
	openTimer := time.AfterFunc(openSourceTimeout, cancel)
	stream, openErr := s.source.OpenRecordingVideoStream(runCtx, reverified.SlotID, reverified.ResourceKind, composable.SlotRecordingVideoOptions{
		Display:                 reverified.Display,
		Width:                   norm.Width,
		Height:                  norm.Height,
		MaxFPS:                  norm.FPS,
		MaxBitrateKbps:          norm.BitrateKbps,
		KeyframeIntervalSeconds: norm.KeyframeIntervalSeconds,
		EncoderThreads:          s.policy.EncoderThreads,
	})
	openTimer.Stop()
	stopAbortWatch()
	if openErr != nil {
		unpin()
		return failStartup(StopReasonSourceError, fmt.Errorf("open recording video stream: %w", openErr))
	}
	if runCtx.Err() != nil {
		if cErr := stream.Close(); cErr != nil {
			slog.Warn("close aborted recording stream failed", "recording_id", created.RecordingID, "error", cErr)
		}
		unpin()
		reason := sess.getStopReason()
		if reason == "" {
			reason = StopReasonSlotDestroyed
		}
		return failStartup(reason, ErrSlotUnavailable)
	}

	s.verifier.TouchSlotActivity(binding.TenantID, binding.WorkspaceID, binding.Capability)
	go s.runCaptureSession(sess, created, stream, unpin)
	return created, false, nil
}

func (s *Service) releaseActiveSession(sess *activeSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.activeByID[sess.recordingID]; ok && cur == sess {
		delete(s.activeByID, sess.recordingID)
		if n := s.activeByKey[sess.slotID]; n <= 1 {
			delete(s.activeByKey, sess.slotID)
		} else {
			s.activeByKey[sess.slotID] = n - 1
		}
		if n := s.activeByTen[sess.tenantID]; n <= 1 {
			delete(s.activeByTen, sess.tenantID)
		} else {
			s.activeByTen[sess.tenantID] = n - 1
		}
	}
}

func (s *Service) overlayLiveState(rec Record) Record {
	s.mu.Lock()
	sess := s.activeByID[rec.RecordingID]
	s.mu.Unlock()
	return overlaySessionLiveState(rec, sess)
}

func overlaySessionLiveState(rec Record, sess *activeSession) Record {
	if sess == nil {
		return rec
	}
	if sess.hasStarted.Load() {
		t := time.Unix(0, sess.startedNano.Load()).UTC()
		rec.MediaStart.StartedAt = &t
		if rec.State == StateStarting {
			rec.State = StateRecording
		}
	}
	if mt := sess.mediaTimeMS.Load(); mt > rec.Progress.MediaTimeMS {
		rec.Progress.MediaTimeMS = mt
	}
	if df := sess.droppedCount.Load(); df > rec.Progress.DroppedFrames {
		rec.Progress.DroppedFrames = df
	}
	if fw := sess.framesIn.Load(); fw > rec.Progress.FramesWritten {
		rec.Progress.FramesWritten = fw
	}
	if bw := sess.bytesWritten.Load(); bw > rec.Progress.BytesWritten {
		rec.Progress.BytesWritten = bw
	}
	if segs := int(sess.segmentsDone.Load()); segs > rec.Progress.SegmentsCommitted {
		rec.Progress.SegmentsCommitted = segs
	}
	return rec
}

// GetRecording returns tenant-scoped recording metadata overlaid with live
// atomic progress metrics if actively capturing.
func (s *Service) GetRecording(ctx context.Context, tenantID, recordingID string) (Record, error) {
	if s == nil || s.store == nil {
		return Record{}, ErrRecordingUnsupported
	}
	rec, err := s.store.GetRecord(ctx, tenantID, recordingID)
	if err != nil {
		return Record{}, err
	}
	return s.overlayLiveState(rec), nil
}

// ListWorkspaceRecordings returns paginated tenant-scoped recordings for workspaceID.
func (s *Service) ListWorkspaceRecordings(ctx context.Context, tenantID, workspaceID string, limit int, cursor string) (ListResult, error) {
	if s == nil || s.store == nil {
		return ListResult{}, ErrRecordingUnsupported
	}
	res, err := s.store.ListWorkspaceRecords(ctx, tenantID, workspaceID, limit, cursor)
	if err != nil {
		return ListResult{}, err
	}
	for i := range res.Recordings {
		res.Recordings[i] = s.overlayLiveState(res.Recordings[i])
	}
	return res, nil
}

// SampleClock returns a same-source media clock sample strictly derived from
// the recording's VP8 media timeline (never now - created_at).
func (s *Service) SampleClock(ctx context.Context, tenantID, recordingID string) (ClockSample, error) {
	if s == nil || s.store == nil {
		return ClockSample{}, ErrRecordingUnsupported
	}
	rec, err := s.store.GetRecord(ctx, tenantID, recordingID)
	if err != nil {
		return ClockSample{}, err
	}
	if rec.State == StateDeleting || rec.State == StateDeleted {
		return ClockSample{}, ErrRecordingNotFound
	}
	rec = s.overlayLiveState(rec)
	// P1-08: /clock is strictly monotonic (high-watermark); media.duration_ms
	// independently reports the exact playable WebM container length.
	mediaMS := rec.Progress.MediaTimeMS
	if rec.State == StateReady && rec.Media != nil && rec.Media.DurationMS > mediaMS {
		mediaMS = rec.Media.DurationMS
	}
	return ClockSample{
		ClockID:     rec.MediaStart.ClockID,
		MediaTimeMS: mediaMS,
		State:       rec.State,
		SampledAt:   s.clock(),
	}, nil
}

// FinalizeRecording idempotently seals a recording. If actively capturing,
// stops capture and triggers asynchronous Seekable WebM assembly (returning
// acceptedAsync=true -> HTTP 202). If already ready or failed, returns the
// terminal record (acceptedAsync=false -> HTTP 200). Works even if the
// original slot or workspace has already been destroyed.
func (s *Service) FinalizeRecording(ctx context.Context, tenantID, recordingID string) (Record, bool, error) {
	return s.finalizeRecordingConditional(ctx, tenantID, recordingID, nil)
}

// FinalizeRecordingIfMatch atomically verifies checkFn against the current
// record overlaid with live capture state under Service's authoritative state
// lock BEFORE reserving finalization or canceling active capture (ADR 0065 H04).
// Returns ErrStaleGeneration if checkFn returns false.
func (s *Service) FinalizeRecordingIfMatch(ctx context.Context, tenantID, recordingID string, checkFn func(Record) bool) (Record, bool, error) {
	if checkFn == nil {
		return Record{}, false, ErrInvalidRequest
	}
	return s.finalizeRecordingConditional(ctx, tenantID, recordingID, checkFn)
}

func (s *Service) finalizeRecordingConditional(ctx context.Context, tenantID, recordingID string, checkFn func(Record) bool) (Record, bool, error) {
	if s == nil || s.store == nil {
		return Record{}, false, ErrRecordingUnsupported
	}
	// P1-01 + ADR 0065 H04: Acquire s.mu (and sess.stateMu if actively capturing,
	// strict order s.mu -> sess.stateMu) BEFORE reading and validating version
	// so neither CommitSegment nor concurrent Finalize can mutate state between
	// version check and finalization reservation!
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return Record{}, false, ErrRecordingUnsupported
	}
	sess := s.activeByID[recordingID]
	if sess != nil {
		sess.stateMu.Lock()
	}
	rec, err := s.store.GetRecord(ctx, tenantID, recordingID)
	if err != nil {
		if sess != nil {
			sess.stateMu.Unlock()
		}
		s.mu.Unlock()
		return Record{}, false, err
	}
	if checkFn != nil {
		cur := overlaySessionLiveState(rec, sess)
		if !checkFn(cur) {
			if sess != nil {
				sess.stateMu.Unlock()
			}
			s.mu.Unlock()
			return Record{}, false, ErrStaleGeneration
		}
	}
	switch rec.State {
	case StateDeleting, StateDeleted:
		if sess != nil {
			sess.stateMu.Unlock()
		}
		s.mu.Unlock()
		return Record{}, false, ErrRecordingNotFound
	case StateReady, StateFailed:
		if sess != nil {
			sess.stateMu.Unlock()
		}
		s.mu.Unlock()
		return rec, false, nil
	}
	if sess != nil {
		// Reserve explicit finalization atomically while holding BOTH s.mu and
		// sess.stateMu. Only freeze subsequent segment commits on conditional
		// FinalizeRecordingIfMatch (checkFn != nil); normal FinalizeRecording
		// allows the final buffered tail segment to flush cleanly!
		if checkFn != nil {
			sess.freezeSegments = true
		}
		sess.setStopReason(StopReasonExplicitFinalize)
		sess.cancel()
		cur := overlaySessionLiveState(rec, sess)
		sess.stateMu.Unlock()
		s.mu.Unlock()
		if cur.State == StateStarting || cur.State == StateRecording {
			cur.State = StateFinalizing
		}
		return cur, true, nil
	}
	_, alreadyFinalizing := s.finalizing[recordingID]
	if alreadyFinalizing {
		s.mu.Unlock()
		return rec, true, nil
	}
	finDone := make(chan struct{})
	s.finalizing[recordingID] = finDone
	s.bgWG.Add(1)
	s.mu.Unlock()

	releaseFin := func() {
		s.mu.Lock()
		delete(s.finalizing, recordingID)
		s.mu.Unlock()
		close(finDone)
		s.bgWG.Done()
	}

	// Single owner acquires lease and transitions to finalizing.
	leased, lErr := s.store.AcquireLease(ctx, recordingID, s.ownerID, workerLeaseTTL)
	if lErr != nil {
		releaseFin()
		if errors.Is(lErr, ErrRecordingDeleted) {
			return Record{}, false, ErrRecordingNotFound
		}
		return Record{}, false, lErr
	}
	if leased.State == StateReady || leased.State == StateFailed {
		releaseFin()
		return leased, false, nil
	}

	updated, uErr := s.store.UpdateState(ctx, recordingID, leased.FencingToken, func(r *Record) error {
		if r.State == StateReady || r.State == StateFailed {
			return nil
		}
		r.State = StateFinalizing
		return nil
	})
	if uErr != nil {
		releaseFin()
		if errors.Is(uErr, ErrRecordingDeleted) {
			return Record{}, false, ErrRecordingNotFound
		}
		return Record{}, false, uErr
	}
	if updated.State == StateReady || updated.State == StateFailed {
		releaseFin()
		return updated, false, nil
	}

	stopReason := updated.StopReason
	complete := true
	if stopReason == "" {
		stopReason = StopReasonExplicitFinalize
	} else if stopReason != StopReasonExplicitFinalize {
		complete = false
	}

	go func() {
		defer releaseFin()
		_, _ = s.finalizeCommittedSegments(s.baseCtx, updated, complete, stopReason)
	}()
	return updated, true, nil
}

// OpenVideo opens a streaming reader for a ready, tenant-authorized recording.
func (s *Service) OpenVideo(ctx context.Context, tenantID, recordingID string) (VideoReadSeekCloser, Record, error) {
	if s == nil || s.store == nil {
		return nil, Record{}, ErrRecordingUnsupported
	}
	return s.store.OpenVideo(ctx, tenantID, recordingID)
}

// DeleteRecording immediately revokes read access, cancels active downloads,
// fences any concurrent capture or finalize workers, cancels active capture,
// purges all segments, temp files, and finalized video, and transitions to
// StateDeleted ONLY after physical cleanup succeeds (P0-02).
func (s *Service) DeleteRecording(ctx context.Context, tenantID, recordingID string) (Record, error) {
	if s == nil || s.store == nil {
		return Record{}, ErrRecordingUnsupported
	}
	// P1-06: Admit DELETE into bgWG lifecycle so Close() waits for all purges
	// before releasing the store flock.
	if !s.beginOp() {
		return Record{}, ErrStoreClosed
	}
	defer s.endOp()

	// Step 1: Atomically mark deleting, bump FencingToken, and write durable tombstone.
	marked, err := s.store.MarkDeleting(ctx, tenantID, recordingID)
	if err != nil {
		return Record{}, err
	}
	if marked.State == StateDeleted {
		return marked, nil
	}

	// Step 2: Immediately cancel active downloads (P1-10) and active capture/finalizer.
	s.cancelDownloadsForRecording(recordingID)

	s.mu.Lock()
	sess := s.activeByID[recordingID]
	finDone := s.finalizing[recordingID]
	s.mu.Unlock()

	if sess != nil {
		sess.skipFinalize.Store(true)
		sess.setStopReason(StopReasonDeleted)
		sess.cancel()
		select {
		case <-sess.done:
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
	}
	if finDone != nil {
		select {
		case <-finDone:
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
	}

	// Step 3: Sweep all artifacts/segments/tmp files and commit StateDeleted ONLY on success.
	return s.store.PurgeRecordingData(ctx, recordingID)
}

func (s *Service) runCaptureSession(
	sess *activeSession,
	rec Record,
	stream composable.SlotVideoStream,
	unpin func(),
) {
	defer s.bgWG.Done()
	defer sess.cancel()
	defer close(sess.done)
	defer func() {
		unpin()
		s.releaseActiveSession(sess)
	}()

	stopStreamOnCancel := context.AfterFunc(sess.ctx, func() {
		if cErr := stream.Close(); cErr != nil {
			slog.Debug("close cancelled recording video stream", "recording_id", rec.RecordingID, "error", cErr)
		}
	})
	defer stopStreamOnCancel()

	wallWatchdog := time.AfterFunc(time.Duration(rec.MaxDurationSeconds+30)*time.Second, func() {
		sess.setStopReason(StopReasonMaxDurationReached)
		sess.cancel()
	})
	defer wallWatchdog.Stop()

	frameCh := make(chan queuedFrame, ingestQueueCapacity)
	var queuedBytes atomic.Int64

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer close(frameCh)
		s.pumpIVFToQueue(sess, rec, stream, frameCh, &queuedBytes)
	}()

	s.consumeQueueToSegments(sess, rec, frameCh, &queuedBytes)

	if cErr := stream.Close(); cErr != nil {
		slog.Debug("close finished recording video stream", "recording_id", rec.RecordingID, "error", cErr)
	}
	<-readerDone
	unpin()

	if sess.skipFinalize.Load() {
		return
	}

	stopReason := sess.getStopReason()
	if stopReason == "" {
		stopReason = StopReasonStreamEnded
	}
	complete := stopReason == StopReasonExplicitFinalize

	// Register in finalizing BEFORE releasing activeByID so FinalizeRecording/Delete/Close
	// always see continuous worker ownership (P0-03 & P1-01).
	finDone := make(chan struct{})
	s.mu.Lock()
	s.finalizing[rec.RecordingID] = finDone
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.finalizing, rec.RecordingID)
		s.mu.Unlock()
		close(finDone)
	}()

	s.releaseActiveSession(sess)

	updated, uErr := s.store.UpdateState(s.baseCtx, rec.RecordingID, sess.fencingToken, func(r *Record) error {
		r.State = StateFinalizing
		r.StopReason = stopReason
		r.Progress.DroppedFrames = sess.droppedCount.Load()
		if sess.hasStarted.Load() {
			t := time.Unix(0, sess.startedNano.Load()).UTC()
			r.MediaStart.StartedAt = &t
		}
		if mt := sess.mediaTimeMS.Load(); mt > r.Progress.MediaTimeMS {
			r.Progress.MediaTimeMS = mt
		}
		return nil
	})
	if uErr != nil {
		return
	}
	_, _ = s.finalizeCommittedSegments(s.baseCtx, updated, complete, stopReason)
}

func (s *Service) pumpIVFToQueue(
	sess *activeSession,
	rec Record,
	stream io.Reader,
	frameCh chan<- queuedFrame,
	queuedBytes *atomic.Int64,
) {
	ivf, header, err := newRawIVFReader(stream, recordingwebm.DefaultMaxFrameBytes)
	if err != nil {
		if sess.ctx.Err() == nil {
			sess.setStopReason(StopReasonSourceError)
		}
		return
	}

	tbNum := uint64(1)
	tbDen := uint64(max(1, rec.FPS))
	if header.TimebaseNum > 0 && header.TimebaseDen > 0 {
		num := uint64(header.TimebaseNum)
		den := uint64(header.TimebaseDen)
		if den >= num && den/num <= 1_000_000 {
			tbNum = num
			tbDen = den
		}
	}
	nominalFrameDurMS := uint32((1000 * tbNum) / tbDen)
	if nominalFrameDurMS == 0 {
		nominalFrameDurMS = uint32(1000 / max(1, rec.FPS))
	}
	if nominalFrameDurMS == 0 {
		nominalFrameDurMS = 33
	}

	maxDurMS := uint64(rec.MaxDurationSeconds) * 1000
	var (
		hasFirstKF   bool
		firstRawTS   uint64
		prevRawTS    uint64
		lastPTSMS    uint64
		needKeyframe = true
	)

	for {
		if sess.ctx.Err() != nil {
			return
		}
		payload, rawTS, skipped, readErr := ivf.nextFrame()
		if readErr != nil {
			if sess.ctx.Err() == nil {
				if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
					sess.setStopReason(StopReasonStreamEnded)
				} else {
					sess.setStopReason(StopReasonSourceError)
				}
			}
			return
		}
		if skipped || len(payload) < 3 {
			sess.droppedCount.Add(1)
			needKeyframe = true
			continue
		}

		isKF := (payload[0] & 0x01) == 0
		if isKF {
			if !recordingwebm.IsVP8Keyframe(payload) {
				sess.droppedCount.Add(1)
				needKeyframe = true
				continue
			}
		} else if !hasFirstKF || needKeyframe {
			sess.droppedCount.Add(1)
			continue
		}

		var ptsMS uint64
		if !hasFirstKF {
			hasFirstKF = true
			firstRawTS = rawTS
			prevRawTS = rawTS
			ptsMS = 0
			lastPTSMS = 0
			now := s.clock()
			sess.startedNano.Store(now.UnixNano())
			sess.hasStarted.Store(true)
			_, _ = s.store.UpdateState(sess.ctx, rec.RecordingID, sess.fencingToken, func(r *Record) error {
				if r.State == StateStarting {
					r.State = StateRecording
				}
				t := now
				r.MediaStart.StartedAt = &t
				return nil
			})
		} else {
			if rawTS < prevRawTS {
				// P1-12: Late/reordered frame dropped -> force resync at next keyframe
				// so subsequent inter-frames never reference dropped data.
				sess.droppedCount.Add(1)
				needKeyframe = true
				continue
			}
			if rawTS == prevRawTS {
				if lastPTSMS > math.MaxUint64-uint64(nominalFrameDurMS) {
					sess.setStopReason(StopReasonMaxDurationReached)
					sess.cancel()
					return
				}
				ptsMS = lastPTSMS + uint64(nominalFrameDurMS)
			} else {
				deltaTicks := rawTS - firstRawTS
				var ok bool
				ptsMS, ok = mulDivUint64Checked(deltaTicks, 1000*tbNum, tbDen)
				if !ok {
					sess.setStopReason(StopReasonMaxDurationReached)
					sess.cancel()
					return
				}
				if ptsMS < lastPTSMS {
					ptsMS = lastPTSMS
				}
				prevRawTS = rawTS
			}
			lastPTSMS = ptsMS
		}

		if ptsMS >= maxDurMS {
			sess.setStopReason(StopReasonMaxDurationReached)
			sess.cancel()
			return
		}

		frameSize := int64(len(payload))
		if queuedBytes.Load()+frameSize > ingestQueueMaxBytes {
			sess.droppedCount.Add(1)
			needKeyframe = true
			continue
		}

		qf := queuedFrame{
			ptsMS:      ptsMS,
			durationMS: nominalFrameDurMS,
			keyframe:   isKF,
			payload:    payload,
		}
		select {
		case frameCh <- qf:
			queuedBytes.Add(frameSize)
			needKeyframe = false
			sess.framesIn.Add(1)
		default:
			sess.droppedCount.Add(1)
			needKeyframe = true
		}
	}
}

func (s *Service) consumeQueueToSegments(
	sess *activeSession,
	rec Record,
	frameCh <-chan queuedFrame,
	queuedBytes *atomic.Int64,
) {
	builder := NewSegmentBuilder()
	seq := 0
	var committedBytes int64
	stopped := false
	needKeyframe := true

	flushSegment := func() bool {
		if builder.FrameCount() == 0 {
			return true
		}
		seq++
		fileName := fmt.Sprintf("seg-%06d.sbxr", seq)
		blob, meta, err := builder.Build(seq, fileName)
		builder.Reset()
		if err != nil {
			return false
		}

		if committedBytes+int64(len(blob)) > rec.MaxBytes {
			sess.setStopReason(StopReasonMaxBytesReached)
			sess.cancel()
			stopped = true
			return false
		}
		releaseDisk, dErr := s.tryReserveDisk(context.Background(), rec.TenantID, int64(len(blob)))
		if dErr != nil {
			sess.setStopReason(StopReasonDiskQuotaExceeded)
			sess.cancel()
			stopped = true
			return false
		}
		defer releaseDisk()

		mediaStart := rec.MediaStart
		if sess.hasStarted.Load() {
			t := time.Unix(0, sess.startedNano.Load()).UTC()
			mediaStart.StartedAt = &t
		}
		prog := Progress{
			MediaTimeMS:       meta.LastPTSMS + uint64(meta.LastFrameDurM),
			BytesWritten:      committedBytes + int64(len(blob)),
			DroppedFrames:     sess.droppedCount.Load(),
			FramesWritten:     sess.framesIn.Load(),
			SegmentsCommitted: seq,
		}
		sess.stateMu.Lock()
		if sess.freezeSegments && committedBytes > 0 {
			sess.stateMu.Unlock()
			stopped = true
			return false
		}
		_, cErr := s.store.CommitSegment(context.Background(), rec.RecordingID, sess.fencingToken, meta, blob, prog, mediaStart)
		if cErr != nil {
			sess.stateMu.Unlock()
			if errors.Is(cErr, ErrRecordingDeleted) || errors.Is(cErr, ErrLeaseLost) || errors.Is(cErr, ErrStoreClosed) {
				sess.skipFinalize.Store(true)
			} else {
				sess.setStopReason(StopReasonSourceError)
			}
			sess.cancel()
			stopped = true
			return false
		}
		committedBytes += int64(len(blob))
		sess.bytesWritten.Store(committedBytes)
		sess.segmentsDone.Store(int32(seq))
		sess.stateMu.Unlock()
		return true
	}

	for qf := range frameCh {
		queuedBytes.Add(-int64(len(qf.payload)))
		if stopped || sess.skipFinalize.Load() {
			continue
		}
		if needKeyframe && !qf.keyframe {
			sess.droppedCount.Add(1)
			continue
		}

		// Rotate cleanly right BEFORE a keyframe once current segment reaches time/byte threshold.
		if qf.keyframe && builder.FrameCount() > 0 &&
			(builder.SpanMS() >= segmentRotateSpanMS || builder.PayloadBytes() >= segmentRotateMaxBytes) {
			if !flushSegment() {
				continue
			}
		}

		// P1-07: Enforce hard single-segment RAM and frame cap so an abnormal source
		// missing keyframes can never grow builder unboundedly!
		if builder.FrameCount() > 0 &&
			(builder.FrameCount() >= maxSingleSegmentFrames ||
				int64(builder.PayloadBytes()+segmentFrameHdrSize+len(qf.payload)) > maxSingleSegmentBytes) {
			if !flushSegment() {
				continue
			}
			if !qf.keyframe {
				sess.droppedCount.Add(1)
				needKeyframe = true
				continue
			}
		}

		// Accurate per-recording byte projection (P2-05).
		var segBase int64
		if builder.FrameCount() == 0 {
			segBase = segmentHeaderSize + 4
		} else {
			segBase = builder.EstimatedEncodedBytes()
		}
		projected := committedBytes + segBase + int64(segmentFrameHdrSize+len(qf.payload))
		if projected > rec.MaxBytes {
			_ = flushSegment()
			sess.setStopReason(StopReasonMaxBytesReached)
			sess.cancel()
			stopped = true
			continue
		}

		if err := builder.Append(SegmentFrame{
			PTSMS:      qf.ptsMS,
			DurationMS: qf.durationMS,
			Keyframe:   qf.keyframe,
			Payload:    qf.payload,
		}); err != nil {
			sess.droppedCount.Add(1)
			needKeyframe = true
			continue
		}
		needKeyframe = false
		// Advance live media clock only for accepted frames entering the segment pipeline.
		sess.mediaTimeMS.Store(qf.ptsMS + uint64(qf.durationMS))
	}

	if !stopped && !sess.skipFinalize.Load() {
		_ = flushSegment()
	}
}

func (s *Service) finalizeCommittedSegments(
	ctx context.Context,
	rec Record,
	complete bool,
	stopReason StopReason,
) (Record, error) {
	// P1-08: Bound concurrent Seekable WebM assemblies.
	select {
	case s.finalizeSem <- struct{}{}:
		defer func() { <-s.finalizeSem }()
	case <-ctx.Done():
		return Record{}, ctx.Err()
	}

	segments, err := s.store.ListSegments(ctx, rec.RecordingID)
	if err != nil {
		return s.markFailed(ctx, rec, StopReasonVerificationFailed)
	}
	if len(segments) == 0 {
		reason := stopReason
		if reason == "" || reason == StopReasonExplicitFinalize || reason == StopReasonStreamEnded {
			reason = StopReasonNoKeyframes
		}
		return s.markFailed(ctx, rec, reason)
	}

	// P0-01 & P1-04: Pass 1 — strictly verify contiguous segment sequences,
	// file integrity, manifest metadata match, and IEEE CRC32 BEFORE muxing a
	// single frame into the output WebM! Only the intact leading prefix enters Pass 2.
	validPrefix := make([]SegmentMeta, 0, len(segments))
	finalComplete := complete
	finalReason := stopReason
	var prefixBytes int64
	var totalPrefixFrames int
	for i, seg := range segments {
		if err := ctx.Err(); err != nil {
			return Record{}, err
		}
		if seg.Sequence != i+1 {
			// Gap in segment sequence -> stop at intact prefix and mark incomplete.
			finalComplete = false
			break
		}
		rc, oErr := s.store.OpenSegment(ctx, rec.RecordingID, seg)
		if oErr != nil {
			finalComplete = false
			break
		}
		verifiedMeta, vErr := ReadSegmentFrames(rc, recordingwebm.DefaultMaxFrameBytes, nil)
		_ = rc.Close()
		if vErr != nil ||
			(seg.CRC32 != 0 && verifiedMeta.CRC32 != seg.CRC32) ||
			(seg.FrameCount > 0 && verifiedMeta.FrameCount != seg.FrameCount) ||
			(seg.SizeBytes > 0 && verifiedMeta.SizeBytes != seg.SizeBytes) {
			finalComplete = false
			break
		}
		validPrefix = append(validPrefix, seg)
		prefixBytes += verifiedMeta.SizeBytes
		totalPrefixFrames += verifiedMeta.FrameCount
	}

	if len(validPrefix) == 0 {
		reason := finalReason
		if reason == "" || reason == StopReasonExplicitFinalize || reason == StopReasonStreamEnded {
			reason = StopReasonNoKeyframes
		}
		return s.markFailed(ctx, rec, reason)
	}

	// Reserve temporary WebM assembly disk space atomically (P1-01 & P1-02) and
	// bound SeekableWriter's MaxOutputBytes strictly to the reserved budget!
	overheadEst := max(int64(65536), int64(totalPrefixFrames)*32+int64(len(validPrefix))*128)
	reserveBytes := min(rec.MaxBytes, max(prefixBytes+overheadEst, int64(1<<20)))
	releaseDisk, dErr := s.tryReserveDisk(ctx, rec.TenantID, reserveBytes)
	if dErr != nil {
		reserveBytes = min(rec.MaxBytes, prefixBytes)
		releaseDisk, dErr = s.tryReserveDisk(ctx, rec.TenantID, reserveBytes)
		if dErr != nil {
			return s.markFailed(ctx, rec, StopReasonDiskQuotaExceeded)
		}
	}
	defer releaseDisk()
	effectiveMaxOut := min(rec.MaxBytes, reserveBytes)

	// Pass 2 — stream ONLY verified validPrefix segments into SeekableWriter.
	published, pubErr := s.store.PublishVideo(ctx, rec.RecordingID, rec.FencingToken, func(w io.WriteSeeker) (recordingwebm.SeekableStats, bool, StopReason, error) {
		muxer, err := recordingwebm.NewSeekableWriter(w, recordingwebm.SeekableOptions{
			MaxOutputBytes: effectiveMaxOut,
		})
		if err != nil {
			return recordingwebm.SeekableStats{}, false, StopReasonVerificationFailed, err
		}
		outComplete := finalComplete
		outReason := finalReason
		framesEmitted := 0
		for _, seg := range validPrefix {
			if err := ctx.Err(); err != nil {
				return recordingwebm.SeekableStats{}, false, outReason, err
			}
			rc, oErr := s.store.OpenSegment(ctx, rec.RecordingID, seg)
			if oErr != nil {
				outComplete = false
				break
			}
			_, rErr := ReadSegmentFrames(rc, recordingwebm.DefaultMaxFrameBytes, func(f SegmentFrame) error {
				if err := muxer.WriteFrame(f.PTSMS, uint64(f.DurationMS), f.Payload); err != nil {
					return err
				}
				framesEmitted++
				return nil
			})
			_ = rc.Close()
			if rErr != nil {
				if errors.Is(rErr, recordingwebm.ErrOutputLimitExceeded) {
					outComplete = false
					outReason = StopReasonMaxBytesReached
					break
				}
				return recordingwebm.SeekableStats{}, false, StopReasonVerificationFailed, rErr
			}
		}
		if framesEmitted == 0 {
			return recordingwebm.SeekableStats{}, false, StopReasonNoKeyframes, recordingwebm.ErrNoVideoFrames
		}
		stats, cErr := muxer.Close()
		return stats, outComplete, outReason, cErr
	})
	if pubErr != nil {
		if errors.Is(pubErr, ErrRecordingDeleted) || errors.Is(pubErr, ErrLeaseLost) || errors.Is(pubErr, ErrStoreClosed) {
			return Record{}, pubErr
		}
		reason := StopReasonVerificationFailed
		if errors.Is(pubErr, recordingwebm.ErrNoVideoFrames) {
			reason = StopReasonNoKeyframes
		}
		return s.markFailed(ctx, rec, reason)
	}
	return published, nil
}

func (s *Service) markFailed(ctx context.Context, rec Record, reason StopReason) (Record, error) {
	updated, err := s.store.UpdateState(ctx, rec.RecordingID, rec.FencingToken, func(r *Record) error {
		r.State = StateFailed
		r.Playable = false
		r.Complete = false
		r.StopReason = reason
		r.ExpiresAt = s.clock().Add(time.Duration(r.RetentionSeconds) * time.Second)
		return nil
	})
	if err != nil {
		return Record{}, err
	}
	return updated, nil
}

// mulDivUint64Checked computes floor(a * b / den) using exact 128-bit arithmetic
// and returns (0, false) if den == 0 or the quotient overflows uint64 (P1-12).
func mulDivUint64Checked(a, b, den uint64) (uint64, bool) {
	if den == 0 {
		return 0, false
	}
	hi, lo := bits.Mul64(a, b)
	if hi >= den {
		return 0, false
	}
	q, _ := bits.Div64(hi, lo, den)
	return q, true
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}
