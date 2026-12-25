package workspace

import (
	"fmt"
	"sync"
	"time"
)

// SealedCheckpoint records an authority-verifiable sealed workspace state so
// incoming CommitReceipts can only advance committed_seq for real checkpoints.
type SealedCheckpoint struct {
	Epoch          int64
	SealedSeq      uint64
	ManifestSHA256 string
	CreatedAt      time.Time
}

// CoordinatorState is the observable snapshot of a Coordinator.
type CoordinatorState struct {
	WorkspaceID        string `json:"workspace_id"`
	Epoch              int64  `json:"epoch"`
	BaseWorkRev        int64  `json:"base_work_rev"`
	ObservedUploadsRev int64  `json:"observed_uploads_rev"`
	LocalChangeSeq     uint64 `json:"local_change_seq"`
	CommittedSeq       uint64 `json:"committed_seq"`
	InFlightWrites     int    `json:"in_flight_writes"`
	ActiveExecs        int    `json:"active_execs"`
	Sealing            bool   `json:"sealing"`
	Materializing      bool   `json:"materializing"`
	WorkerPending      bool   `json:"worker_cleanup_pending"`
	WorkerQuarantined  bool   `json:"worker_quarantined"`
	IsClean            bool   `json:"is_clean"`
	WritePossible      bool   `json:"write_possible"`
}

// WriteLease binds one mutating operation (exec or file write) to the exact
// tracker & epoch active when it was admitted. Releasing a lease is idempotent
// and never corrupts a newer epoch.
type WriteLease struct {
	coord    *Coordinator
	tracker  *LocalStateTracker
	epoch    int64
	isExec   bool
	released bool
}

func (l *WriteLease) Release(mutated bool) {
	if l == nil || l.coord == nil {
		return
	}
	l.coord.releaseWriteLease(l, mutated)
}

// MaterializeLease binds one exclusive materialize/import operation so release
// is strictly idempotent and can NEVER unlock another operation's lease (P0-N01).
type MaterializeLease struct {
	coord    *Coordinator
	released bool
}

func (l *MaterializeLease) Release() {
	if l == nil || l.coord == nil {
		return
	}
	l.coord.releaseMaterializeLease(l, false)
}

// ReleaseDirty releases the materialize lease while recording a local mutation
// so partially applied workspace changes can NEVER be mistaken for clean.
func (l *MaterializeLease) ReleaseDirty() {
	if l == nil || l.coord == nil {
		return
	}
	l.coord.releaseMaterializeLease(l, true)
}

// CommitEpoch atomically advances/sets the workspace epoch and releases this
// MaterializeLease under the same mutex lock, eliminating the release/re-acquire
// race window (P0-N01 & P0-N02).
func (l *MaterializeLease) CommitEpoch(wsID string, epoch, baseWorkRev, observedUploadsRev int64, enableWrites bool) (CoordinatorState, error) {
	if l == nil || l.coord == nil {
		return CoordinatorState{}, ErrWorkspaceBusy
	}
	return l.coord.commitMaterializeEpoch(l, wsID, epoch, baseWorkRev, observedUploadsRev, enableWrites)
}

// Coordinator enforces:
//   - write_possible admission gating (including same-epoch write revocation)
//   - monotonic epoch transitions (refuses dirty overwrite unless via MaterializeLease)
//   - mutual exclusion between mutating writers and strict seal / materialize
//   - worker cleanup health gating
//   - strict CommitReceipt verification against recorded sealed checkpoints
type Coordinator struct {
	mu                sync.Mutex
	workspaceID       string
	tracker           *LocalStateTracker
	activeExecs       int
	activeFileWrites  int
	sealing           bool
	activeMaterialize *MaterializeLease
	workerPending     bool
	workerQuarantined bool
	workerWhy         string
	checkpoints       map[uint64]SealedCheckpoint // sealed_seq -> checkpoint
}

func NewCoordinator(initialWritePossible bool) *Coordinator {
	t := NewLocalStateTracker("", 0, 0, 0)
	if initialWritePossible {
		t.EnableWrites()
	}
	return &Coordinator{
		tracker:     t,
		checkpoints: make(map[uint64]SealedCheckpoint),
	}
}

// ConfigureEpoch advances or initializes the workspace epoch monotonically.
// Fails closed if writers/sealing/materializing are active, if epoch regresses,
// or if switching workspace/epoch would silently discard uncommitted local edits.
// Re-configuring the same (wsID, epoch) preserves local_change_seq and supports
// revoking enable_writes=false.
func (c *Coordinator) ConfigureEpoch(wsID string, epoch, baseWorkRev, observedUploadsRev int64, enableWrites bool) (CoordinatorState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeExecs > 0 || c.activeFileWrites > 0 || c.sealing || c.activeMaterialize != nil {
		return c.stateLocked(), ErrWritersActive
	}
	curEpoch, curRev, _, localSeq, commitSeq, _ := c.tracker.Snapshot()
	if epoch < curEpoch {
		return c.stateLocked(), fmt.Errorf("%w: %d < %d", ErrEpochRegression, epoch, curEpoch)
	}
	if epoch == curEpoch && c.workspaceID == wsID && curEpoch > 0 {
		if enableWrites {
			c.tracker.EnableWrites()
		} else {
			c.tracker.DisableWrites()
		}
		if baseWorkRev > curRev {
			c.tracker.mu.Lock()
			c.tracker.baseWorkRev = baseWorkRev
			if observedUploadsRev > c.tracker.observedUploadsRev {
				c.tracker.observedUploadsRev = observedUploadsRev
			}
			c.tracker.mu.Unlock()
		}
		return c.stateLocked(), nil
	}
	// Never silently wipe uncommitted local mutations when switching epoch/workspace
	// (including dirty edits performed under initial epoch 0).
	if localSeq != commitSeq {
		return c.stateLocked(), fmt.Errorf("%w: uncommitted local changes exist (seq=%d committed=%d)", ErrWritersActive, localSeq, commitSeq)
	}
	c.workspaceID = wsID
	c.tracker = NewLocalStateTracker(wsID, epoch, baseWorkRev, observedUploadsRev)
	c.checkpoints = make(map[uint64]SealedCheckpoint)
	if enableWrites {
		c.tracker.EnableWrites()
	}
	return c.stateLocked(), nil
}

// SetWorkerHealth synchronizes worker cleanup/quarantine state into the
// workspace coordinator so CleanupPending/CleanupFailed block reuse, sealing,
// and materialization.
func (c *Coordinator) SetWorkerHealth(cleanupPending, quarantined bool, why string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.workerPending = cleanupPending
	c.workerQuarantined = quarantined
	c.workerWhy = why
}

func (c *Coordinator) WorkerHealthy() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.workerPending && !c.workerQuarantined
}

// SetWritesEnabled toggles regular exec/file-write admission under coordinator lock.
func (c *Coordinator) SetWritesEnabled(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if enabled {
		c.tracker.EnableWrites()
	} else {
		c.tracker.DisableWrites()
	}
}

func (c *Coordinator) AcquireExecLease() (*WriteLease, error) {
	return c.acquireWriteLease(true)
}

func (c *Coordinator) AcquireFileWriteLease() (*WriteLease, error) {
	return c.acquireWriteLease(false)
}

func (c *Coordinator) acquireWriteLease(isExec bool) (*WriteLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.workerPending || c.workerQuarantined {
		return nil, fmt.Errorf("%w: %s", ErrWorkerUnhealthy, c.workerWhy)
	}
	if !c.tracker.WritePossible() {
		return nil, ErrWritesDisabled
	}
	if c.sealing || c.activeMaterialize != nil {
		return nil, ErrWorkspaceBusy
	}
	if isExec {
		c.activeExecs++
	} else {
		c.activeFileWrites++
	}
	c.tracker.BeginWrite()
	ep, _, _, _, _, _ := c.tracker.Snapshot()
	return &WriteLease{
		coord:   c,
		tracker: c.tracker,
		epoch:   ep,
		isExec:  isExec,
	}, nil
}

func (c *Coordinator) releaseWriteLease(l *WriteLease, mutated bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l.released {
		return
	}
	l.released = true
	if l.isExec {
		if c.activeExecs > 0 {
			c.activeExecs--
		}
	} else {
		if c.activeFileWrites > 0 {
			c.activeFileWrites--
		}
	}
	l.tracker.EndWrite(mutated)
}

func (c *Coordinator) BeginStrictSeal() (sealedSeq uint64, epoch int64, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.workerPending || c.workerQuarantined {
		return 0, 0, fmt.Errorf("%w: %s", ErrWorkerUnhealthy, c.workerWhy)
	}
	if c.activeExecs > 0 || c.activeFileWrites > 0 || c.sealing || c.activeMaterialize != nil {
		return 0, 0, ErrWritersActive
	}
	c.sealing = true
	ep, _, _, localSeq, _, _ := c.tracker.Snapshot()
	return localSeq, ep, nil
}

func (c *Coordinator) EndStrictSeal(sealedSeq uint64, manifestSHA string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sealing = false
	if manifestSHA != "" {
		ep, _, _, _, _, _ := c.tracker.Snapshot()
		c.checkpoints[sealedSeq] = SealedCheckpoint{
			Epoch:          ep,
			SealedSeq:      sealedSeq,
			ManifestSHA256: manifestSHA,
			CreatedAt:      time.Now().UTC(),
		}
	}
}

// AcquireMaterializeLease acquires exclusive materialization rights while
// optionally validating monotonic epoch BEFORE touching live workspace files.
func (c *Coordinator) AcquireMaterializeLease(expectedMinEpoch int64, checkEpoch bool) (*MaterializeLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.workerPending || c.workerQuarantined {
		return nil, fmt.Errorf("%w: %s", ErrWorkerUnhealthy, c.workerWhy)
	}
	if c.activeExecs > 0 || c.activeFileWrites > 0 || c.sealing || c.activeMaterialize != nil {
		return nil, ErrWritersActive
	}
	if checkEpoch {
		curEpoch, _, _, _, _, _ := c.tracker.Snapshot()
		if expectedMinEpoch < curEpoch {
			return nil, fmt.Errorf("%w: %d < %d", ErrEpochRegression, expectedMinEpoch, curEpoch)
		}
	}
	lease := &MaterializeLease{coord: c}
	c.activeMaterialize = lease
	return lease, nil
}

func (c *Coordinator) releaseMaterializeLease(l *MaterializeLease, markDirty bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l.released {
		return
	}
	l.released = true
	if markDirty {
		c.tracker.RecordMutation()
	}
	if c.activeMaterialize == l {
		c.activeMaterialize = nil
	}
}

func (c *Coordinator) commitMaterializeEpoch(l *MaterializeLease, wsID string, epoch, baseWorkRev, observedUploadsRev int64, enableWrites bool) (CoordinatorState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l.released || c.activeMaterialize != l {
		return c.stateLocked(), ErrWorkspaceBusy
	}
	curEpoch, _, _, _, _, _ := c.tracker.Snapshot()
	if epoch < curEpoch {
		l.released = true
		c.activeMaterialize = nil
		return c.stateLocked(), fmt.Errorf("%w: %d < %d", ErrEpochRegression, epoch, curEpoch)
	}
	c.workspaceID = wsID
	c.tracker = NewLocalStateTracker(wsID, epoch, baseWorkRev, observedUploadsRev)
	c.checkpoints = make(map[uint64]SealedCheckpoint)
	if enableWrites {
		c.tracker.EnableWrites()
	}
	l.released = true
	c.activeMaterialize = nil
	return c.stateLocked(), nil
}

// ApplyReceipt requires an exact match against a previously sealed checkpoint
// (matching epoch AND non-empty manifest digest) when advancing committed_seq
// past 0, preventing forged or misattributed receipts from marking dirty data clean.
func (c *Coordinator) ApplyReceipt(r CommitReceipt) (CoordinatorState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.SealedSeq > 0 {
		cp, ok := c.checkpoints[r.SealedSeq]
		if !ok {
			return c.stateLocked(), fmt.Errorf("%w: no sealed checkpoint for seq %d", ErrReceiptInvalid, r.SealedSeq)
		}
		if cp.Epoch != r.Epoch {
			return c.stateLocked(), ErrEpochMismatch
		}
		if r.ManifestSHA256 == "" || r.ManifestSHA256 != cp.ManifestSHA256 {
			return c.stateLocked(), fmt.Errorf("%w: manifest digest mismatch or missing", ErrReceiptInvalid)
		}
	}
	if err := c.tracker.ApplyReceipt(r); err != nil {
		return c.stateLocked(), err
	}
	return c.stateLocked(), nil
}

func (c *Coordinator) State() CoordinatorState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stateLocked()
}

func (c *Coordinator) stateLocked() CoordinatorState {
	epoch, baseRev, obsRev, localSeq, commitSeq, inFlight := c.tracker.Snapshot()
	clean := c.tracker.IsClean() && !c.workerPending && !c.workerQuarantined && c.activeMaterialize == nil && !c.sealing
	return CoordinatorState{
		WorkspaceID:        c.workspaceID,
		Epoch:              epoch,
		BaseWorkRev:        baseRev,
		ObservedUploadsRev: obsRev,
		LocalChangeSeq:     localSeq,
		CommittedSeq:       commitSeq,
		InFlightWrites:     inFlight,
		ActiveExecs:        c.activeExecs,
		Sealing:            c.sealing,
		Materializing:      c.activeMaterialize != nil,
		WorkerPending:      c.workerPending,
		WorkerQuarantined:  c.workerQuarantined,
		IsClean:            clean,
		WritePossible:      c.tracker.WritePossible(),
	}
}
