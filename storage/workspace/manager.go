package workspace

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

type wsLock struct {
	token chan struct{}
	refs  int
}

// Manager implements instance.WorkspaceCoordinator for Local /instances.
// It enforces per-workspace exclusive ownership (with per-workspace locking so
// independent workspaces can hydrate/commit concurrently up to backend limits),
// durable binding state transitions, storage profile immutability, strict mount
// evidence verification, and persistence barriers on removal.
type Manager struct {
	namespace        string
	backend          Backend
	storageProfileID string
	registry         *Registry
	now              func() time.Time
	newID            func() (string, error)

	locksMu sync.Mutex
	locks   map[string]*wsLock
}

// ManagerOption customizes Manager behavior (e.g., deterministic clock in tests).
type ManagerOption func(*Manager)

// WithClock overrides the clock used for binding timestamps.
func WithClock(clock func() time.Time) ManagerOption {
	return func(m *Manager) {
		if clock != nil {
			m.now = clock
		}
	}
}

// NewManager constructs a WorkspaceCoordinator bound to a single namespace and Backend.
func NewManager(namespace string, backend Backend, registry *Registry, opts ...ManagerOption) (*Manager, error) {
	if namespace == "" {
		return nil, errors.New("workspace namespace is required")
	}
	if backend == nil {
		return nil, errors.New("workspace backend is required")
	}
	if registry == nil {
		return nil, errors.New("workspace registry is required")
	}
	profileID := backend.StorageProfileID()
	if profileID == "" {
		return nil, errors.New("workspace backend storage profile ID is required")
	}
	m := &Manager{
		namespace:        namespace,
		backend:          backend,
		storageProfileID: profileID,
		registry:         registry,
		now:              func() time.Time { return time.Now().UTC() },
		newID:            randomAttachmentID,
		locks:            make(map[string]*wsLock),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m, nil
}

// Registry returns the underlying private workspace registry.
func (m *Manager) Registry() *Registry {
	return m.registry
}

func (m *Manager) lockWorkspace(ctx context.Context, key string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.locksMu.Lock()
	lk, exists := m.locks[key]
	if !exists {
		lk = &wsLock{token: make(chan struct{}, 1)}
		lk.token <- struct{}{}
		m.locks[key] = lk
	}
	lk.refs++
	m.locksMu.Unlock()

	select {
	case <-ctx.Done():
		m.releaseWorkspaceLockRef(key, lk)
		return nil, ctx.Err()
	case <-lk.token:
		if err := ctx.Err(); err != nil {
			lk.token <- struct{}{}
			m.releaseWorkspaceLockRef(key, lk)
			return nil, err
		}
		return func() {
			lk.token <- struct{}{}
			m.releaseWorkspaceLockRef(key, lk)
		}, nil
	}
}

func (m *Manager) releaseWorkspaceLockRef(key string, lk *wsLock) {
	m.locksMu.Lock()
	defer m.locksMu.Unlock()
	lk.refs--
	if lk.refs == 0 {
		delete(m.locks, key)
	}
}

func (m *Manager) PrepareCreate(ctx context.Context, instanceID string, spec instance.Spec) (*instance.WorkspaceMountPlan, error) {
	if spec.WorkspaceVolume == "" {
		return nil, nil
	}
	wsID := DeriveWorkspaceID(m.namespace, spec.WorkspaceVolume)
	unlock, err := m.lockWorkspace(ctx, wsID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	attachID, err := m.newID()
	if err != nil {
		return nil, fmt.Errorf("generate attachment id: %w", err)
	}
	now := m.now()

	var created Binding
	err = m.registry.TransactIfHealthy(ctx, func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord) error {
		if _, dup := bindings[instanceID]; dup {
			return fmt.Errorf("%w: binding already exists for instance %s", instance.ErrAlreadyExists, instanceID)
		}
		rec, exists := workspaces[wsID]
		if exists {
			// Enforce backend, namespace, and physical storage profile immutability (P0-R4 / P1-10).
			if err := m.checkProfileMatch(rec.Backend, rec.Namespace, rec.StorageProfileID); err != nil {
				return err
			}
			// Enforce single-writer exclusivity across both /instances and Composable Sessions (P0-01 / P0-02).
			if rec.ActiveInstanceID != "" && rec.ActiveInstanceID != instanceID {
				return fmt.Errorf("%w: workspace is currently attached to instance %s", instance.ErrWorkspaceBusy, rec.ActiveInstanceID)
			}
			if rec.ActiveSessionID != "" {
				return fmt.Errorf("%w: workspace is currently owned by active composable session %s", instance.ErrWorkspaceBusy, rec.ActiveSessionID)
			}
		} else {
			rec = &WorkspaceRecord{
				WorkspaceID:      wsID,
				Namespace:        m.namespace,
				VolumeName:       spec.WorkspaceVolume,
				Backend:          m.backend.Kind(),
				StorageProfileID: m.storageProfileID,
				CreatedAt:        now,
			}
			workspaces[wsID] = rec
		}
		if strings.HasPrefix(strings.ToLower(spec.WorkspaceVolume), "sbx-ws-") {
			return fmt.Errorf("%w: workspace_volume prefix \"sbx-ws-\" is reserved for composable workspaces", instance.ErrInvalidSpec)
		}

		rec.Generation++
		rec.Fence++
		rec.ActiveInstanceID = instanceID
		rec.ActiveBindingID = attachID
		rec.LastAttachedAt = now

		b := &Binding{
			InstanceID:              instanceID,
			WorkspaceID:             wsID,
			Namespace:               m.namespace,
			VolumeName:              spec.WorkspaceVolume,
			Backend:                 m.backend.Kind(),
			StorageProfileID:        m.storageProfileID,
			FormatVersion:           FormatVersionV1,
			AttachmentID:            attachID,
			Generation:              rec.Generation,
			Fence:                   rec.Fence,
			BaseRevision:            rec.LastCommitID,
			BaseETag:                rec.LastETag,
			State:                   BindingReserved,
			MaterializationComplete: false,
			WritePossible:           false,
			UpdatedAt:               now,
		}
		bindings[instanceID] = b
		created = *cloneBinding(b)
		return nil
	})
	if err != nil {
		return nil, err
	}

	plan, err := m.backend.PrepareMount(ctx, created)
	if err != nil {
		if abortErr := m.abortCreateLocked(context.WithoutCancel(ctx), instanceID); abortErr != nil {
			return nil, errors.Join(err, abortErr)
		}
		return nil, err
	}
	if plan.Labels == nil {
		plan.Labels = created.RecoveryLabels()
	} else {
		for k, v := range created.RecoveryLabels() {
			plan.Labels[k] = v
		}
	}
	return &plan, nil
}

func (m *Manager) AbortCreate(ctx context.Context, instanceID string) error {
	b, ok := m.registry.GetBinding(instanceID)
	if !ok {
		return nil
	}
	unlock, err := m.lockWorkspace(ctx, b.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()
	return m.abortCreateLocked(ctx, instanceID)
}

func (m *Manager) abortCreateLocked(ctx context.Context, instanceID string) error {
	b, ok := m.registry.GetBinding(instanceID)
	if !ok {
		return nil
	}
	if b.WritePossible {
		return fmt.Errorf("%w: cannot abort binding after writes became possible", instance.ErrWorkspaceProtected)
	}
	if err := m.backend.CleanupOnAbort(ctx, b); err != nil {
		// Retain binding if scratch cleanup failed so recovery can retry (P2-04).
		return fmt.Errorf("cleanup aborted workspace mount: %w", err)
	}
	return m.registry.Transact(ctx, func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord) error {
		delete(bindings, instanceID)
		if rec, ok := workspaces[b.WorkspaceID]; ok && rec.ActiveInstanceID == instanceID {
			rec.ActiveInstanceID = ""
			rec.ActiveBindingID = ""
			rec.LastDetachedAt = m.now()
		}
		return nil
	})
}

func (m *Manager) PrepareStart(ctx context.Context, instanceID string, evidence instance.WorkspaceMountEvidence) error {
	b, ok := m.registry.GetBinding(instanceID)
	if !ok {
		if hasAnyManagedWorkspaceLabel(evidence.Labels) || (evidence.Present && evidence.Kind == instance.WorkspaceMountBind) {
			return fmt.Errorf("%w: container carries managed workspace mount/labels without a persisted binding", instance.ErrWorkspaceProtected)
		}
		return nil
	}

	unlock, err := m.lockWorkspace(ctx, b.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()

	if m.registry.NeedsRecovery() {
		return ErrRegistryNeedsRecovery
	}
	// Re-read binding under workspace lock.
	b, ok = m.registry.GetBinding(instanceID)
	if !ok {
		return instance.ErrNotFound
	}
	if err := m.checkProfileMatch(b.Backend, b.Namespace, b.StorageProfileID); err != nil {
		return err
	}

	// Never re-hydrate over uncommitted, conflicted, or quarantined local data.
	switch b.State {
	case BindingReserved, BindingCommitted, BindingPrepared, BindingRestoreFailed:
		if b.State == BindingRestoreFailed && b.WritePossible {
			return fmt.Errorf("%w: cannot restart after restore failure with possible writes", instance.ErrWorkspaceProtected)
		}
	case BindingCommitPending, BindingConflict, BindingFenced, BindingQuarantined, BindingOutcomeUnknown, BindingHydrating:
		return fmt.Errorf("%w: workspace binding is in state %s", instance.ErrWorkspaceProtected, b.State)
	default:
		return fmt.Errorf("%w: cannot start workspace in state %s", instance.ErrInvalidTransition, b.State)
	}

	// Verify ownership & Docker mount evidence match the persisted binding.
	rec, ok := m.registry.GetWorkspace(b.WorkspaceID)
	if !ok || rec.ActiveInstanceID != instanceID || rec.ActiveBindingID != b.AttachmentID {
		_ = m.setBindingState(ctx, instanceID, BindingFenced)
		return fmt.Errorf("%w: workspace ownership no longer belongs to this instance", instance.ErrWorkspaceProtected)
	}
	if err := m.verifyEvidence(ctx, b, evidence); err != nil {
		_ = m.setBindingState(ctx, instanceID, BindingQuarantined)
		return fmt.Errorf("%w: %v", instance.ErrWorkspaceProtected, err)
	}

	// Transition to Hydrating when not already cleanly materialized.
	// P0-R1: Atomically clear MaterializationComplete and WritePossible BEFORE
	// touching local mount contents so an interrupted Hydrate can NEVER be
	// mistaken for committable user writes.
	if b.State != BindingPrepared || !b.MaterializationComplete {
		if err := m.registry.TransactIfHealthy(ctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
			cur, exists := bindings[instanceID]
			if !exists {
				return instance.ErrNotFound
			}
			cur.State = BindingHydrating
			cur.MaterializationComplete = false
			cur.WritePossible = false
			cur.UpdatedAt = m.now()
			return nil
		}); err != nil {
			return err
		}

		bCopy, _ := m.registry.GetBinding(instanceID)
		recCopy, _ := m.registry.GetWorkspace(b.WorkspaceID)
		hooks := HydrateHooks{
			MarkRemoteObserved: func(hctx context.Context) error {
				return m.registry.Transact(hctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord) error {
					if w, exists := workspaces[b.WorkspaceID]; exists && !w.RemoteObserved {
						w.RemoteObserved = true
					}
					return nil
				})
			},
		}
		if err := m.backend.Hydrate(ctx, &bCopy, &recCopy, hooks); err != nil {
			failState := BindingRestoreFailed
			if errors.Is(err, ErrQuarantined) || errors.Is(err, ErrRemoteMissing) {
				failState = BindingQuarantined
			}
			_ = m.registry.Transact(context.WithoutCancel(ctx), func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
				if cur, exists := bindings[instanceID]; exists {
					cur.State = failState
					cur.MaterializationComplete = false
					cur.WritePossible = false
					cur.UpdatedAt = m.now()
				}
				return nil
			})
			if failState == BindingQuarantined {
				return fmt.Errorf("%w: %v", instance.ErrWorkspaceProtected, err)
			}
			return err
		}

		// Persist Prepared state with MaterializationComplete=true plus base revision/ETag.
		if err := m.registry.Transact(ctx, func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord) error {
			cur, exists := bindings[instanceID]
			if !exists {
				return instance.ErrNotFound
			}
			cur.BaseRevision = bCopy.BaseRevision
			cur.BaseETag = bCopy.BaseETag
			cur.SnapshotDigest = bCopy.SnapshotDigest
			cur.MaterializationComplete = true
			cur.WritePossible = false
			cur.State = BindingPrepared
			cur.UpdatedAt = m.now()
			if w, exists := workspaces[cur.WorkspaceID]; exists {
				w.LastCommitID = recCopy.LastCommitID
				w.LastETag = recCopy.LastETag
				w.Initialized = recCopy.Initialized
				if recCopy.RemoteObserved {
					w.RemoteObserved = true
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}

	// Critically, persist WritePossible=true BEFORE invoking driver.Start so a
	// lost Start reply can never falsely assume the container wrote nothing.
	return m.registry.TransactIfHealthy(ctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
		cur, exists := bindings[instanceID]
		if !exists {
			return instance.ErrNotFound
		}
		if !cur.MaterializationComplete {
			return fmt.Errorf("%w: refusing start with incomplete workspace materialization", instance.ErrWorkspaceProtected)
		}
		cur.WritePossible = true
		cur.State = BindingActive
		cur.UpdatedAt = m.now()
		return nil
	})
}

func (m *Manager) ConfirmStart(ctx context.Context, instanceID string, started bool, startErr error) error {
	b, ok := m.registry.GetBinding(instanceID)
	if !ok {
		return nil
	}
	unlock, err := m.lockWorkspace(ctx, b.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()

	b, ok = m.registry.GetBinding(instanceID)
	if !ok {
		return nil
	}
	if started {
		return m.setBindingState(ctx, instanceID, BindingActive)
	}
	if startErr != nil && b.State == BindingActive {
		return m.setBindingState(ctx, instanceID, BindingOutcomeUnknown)
	}
	return nil
}

func (m *Manager) CommitOnStop(ctx context.Context, instanceID string, evidence instance.WorkspaceMountEvidence, wasRunningBeforeStop bool) error {
	b, ok := m.registry.GetBinding(instanceID)
	if !ok {
		if hasAnyManagedWorkspaceLabel(evidence.Labels) {
			return fmt.Errorf("%w: container carries managed workspace labels without a persisted binding", instance.ErrWorkspaceProtected)
		}
		return nil
	}
	unlock, err := m.lockWorkspace(ctx, b.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()

	b, ok = m.registry.GetBinding(instanceID)
	if !ok {
		return instance.ErrNotFound
	}
	if err := m.checkProfileMatch(b.Backend, b.Namespace, b.StorageProfileID); err != nil {
		return err
	}
	if err := m.verifyEvidence(ctx, b, evidence); err != nil {
		_ = m.setBindingState(ctx, instanceID, BindingQuarantined)
		return fmt.Errorf("%w: %v", instance.ErrWorkspaceProtected, err)
	}

	// P1-N4: If the container ran while a PendingCommit was in flight, quarantine
	// so old PendingCommit recovery cannot silently swallow subsequent writes!
	if wasRunningBeforeStop && b.PendingCommit != nil {
		_ = m.setBindingState(ctx, instanceID, BindingQuarantined)
		return fmt.Errorf("%w: container ran while a pending commit was unconfirmed; quarantined", instance.ErrWorkspaceProtected)
	}

	// P1-R2: If the container was externally started while binding was Committed,
	// re-establish WritePossible so new writes are never skipped on Stop.
	if wasRunningBeforeStop && b.State == BindingCommitted && b.MaterializationComplete {
		if err := m.registry.Transact(ctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
			if cur, exists := bindings[instanceID]; exists {
				cur.WritePossible = true
				cur.State = BindingActive
				cur.UpdatedAt = m.now()
			}
			return nil
		}); err != nil {
			return err
		}
	}

	return m.commitLocked(ctx, instanceID)
}

func (m *Manager) commitLocked(ctx context.Context, instanceID string) error {
	b, ok := m.registry.GetBinding(instanceID)
	if !ok {
		return nil
	}
	if err := m.checkProfileMatch(b.Backend, b.Namespace, b.StorageProfileID); err != nil {
		return err
	}

	// P0-R1 invariant: Never allow incomplete Hydrate/RestoreFailed state to commit.
	if b.State == BindingHydrating || b.State == BindingRestoreFailed {
		return fmt.Errorf("%w: refusing commit from incomplete hydration state %s", instance.ErrWorkspaceProtected, b.State)
	}
	if b.State == BindingConflict || b.State == BindingFenced || b.State == BindingQuarantined {
		return fmt.Errorf("%w: workspace binding is in state %s", instance.ErrWorkspaceProtected, b.State)
	}
	if b.State == BindingCommitted && !b.WritePossible && b.PendingCommit == nil {
		return nil
	}
	if !b.WritePossible && b.PendingCommit == nil {
		return nil
	}
	if !b.MaterializationComplete {
		return fmt.Errorf("%w: refusing commit because workspace materialization is incomplete", instance.ErrWorkspaceProtected)
	}

	rec, ok := m.registry.GetWorkspace(b.WorkspaceID)
	if !ok || rec.ActiveInstanceID != instanceID || rec.ActiveBindingID != b.AttachmentID {
		_ = m.setBindingState(ctx, instanceID, BindingFenced)
		return fmt.Errorf("%w: workspace binding fenced before commit", instance.ErrWorkspaceProtected)
	}

	if err := m.setBindingState(ctx, instanceID, BindingQuiesced); err != nil {
		return err
	}
	if err := m.setBindingState(ctx, instanceID, BindingCommitting); err != nil {
		return err
	}

	bCopy, _ := m.registry.GetBinding(instanceID)
	recCopy, _ := m.registry.GetWorkspace(b.WorkspaceID)
	hooks := CommitHooks{
		PersistPendingCommit: func(hctx context.Context, pending PendingCommit) error {
			return m.registry.Transact(hctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
				cur, exists := bindings[instanceID]
				if !exists {
					return instance.ErrNotFound
				}
				pc := pending
				cur.PendingCommit = &pc
				cur.UpdatedAt = m.now()
				return nil
			})
		},
	}

	if err := m.backend.Commit(ctx, &bCopy, &recCopy, hooks); err != nil {
		nextState := BindingCommitPending
		switch {
		case errors.Is(err, ErrConflict):
			nextState = BindingConflict
		case errors.Is(err, ErrQuarantined):
			nextState = BindingQuarantined
		}
		_ = m.setBindingState(context.WithoutCancel(ctx), instanceID, nextState)
		if nextState == BindingConflict || nextState == BindingQuarantined {
			return fmt.Errorf("%w: %v", instance.ErrWorkspaceProtected, err)
		}
		return err
	}

	// P0-R1: Atomically clear WritePossible and PendingCommit upon confirmed commit.
	return m.registry.Transact(ctx, func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord) error {
		cur, exists := bindings[instanceID]
		if !exists {
			return instance.ErrNotFound
		}
		cur.CommitID = bCopy.CommitID
		cur.BaseRevision = bCopy.CommitID
		cur.BaseETag = bCopy.BaseETag
		cur.SnapshotDigest = bCopy.SnapshotDigest
		cur.State = BindingCommitted
		cur.WritePossible = false
		cur.MaterializationComplete = true
		cur.PendingCommit = nil
		cur.UpdatedAt = m.now()
		if w, exists := workspaces[cur.WorkspaceID]; exists {
			w.Initialized = recCopy.Initialized
			w.RemoteObserved = w.RemoteObserved || recCopy.RemoteObserved || recCopy.Initialized
			w.LastCommitID = recCopy.LastCommitID
			w.LastETag = recCopy.LastETag
		}
		return nil
	})
}

func (m *Manager) BeforeRemove(ctx context.Context, instanceID string, presence instance.RuntimePresence, runtimeState instance.RuntimeState, evidence instance.WorkspaceMountEvidence) error {
	// P1-R3: Foreign-owned container MUST NEVER be treated as absent.
	if presence == instance.RuntimeForeignOwner {
		return fmt.Errorf("%w: runtime container is owned by a different controller or namespace", instance.ErrWorkspaceProtected)
	}

	b, ok := m.registry.GetBinding(instanceID)
	if !ok {
		// P0-R2: Even during StateRemoving recovery, reject removing an orphan
		// container that carries managed workspace labels or an untracked bind mount!
		if presence == instance.RuntimePresent {
			if hasAnyManagedWorkspaceLabel(evidence.Labels) {
				return fmt.Errorf("%w: refusing to remove container with managed workspace labels and missing binding", instance.ErrWorkspaceProtected)
			}
			if evidence.Present && evidence.Kind == instance.WorkspaceMountBind {
				return fmt.Errorf("%w: refusing to remove container with untracked workspace bind mount", instance.ErrWorkspaceProtected)
			}
		}
		return nil
	}

	unlock, err := m.lockWorkspace(ctx, b.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()

	b, ok = m.registry.GetBinding(instanceID)
	if !ok {
		return nil
	}
	if err := m.checkProfileMatch(b.Backend, b.Namespace, b.StorageProfileID); err != nil {
		return fmt.Errorf("%w: %v", instance.ErrWorkspaceProtected, err)
	}
	if presence == instance.RuntimePresent && runtimeState == instance.RuntimeRunning {
		return fmt.Errorf("%w: cannot remove instance while container is running", instance.ErrInvalidTransition)
	}
	// P0-R2: Verify mount evidence whenever the container is present before
	// committing or deleting!
	if presence == instance.RuntimePresent {
		if err := m.verifyEvidence(ctx, b, evidence); err != nil {
			_ = m.setBindingState(ctx, instanceID, BindingQuarantined)
			return fmt.Errorf("%w: mount evidence mismatch on remove (%v)", instance.ErrWorkspaceProtected, err)
		}
	}

	switch b.State {
	case BindingReserved, BindingPrepared, BindingHydrating, BindingRestoreFailed:
		// P0-R1: Never auto-commit an incomplete Hydrate or unstarted container.
		// If WritePossible is somehow true without MaterializationComplete, fail closed!
		if b.WritePossible {
			return fmt.Errorf("%w: refusing remove from inconsistent state %s with WritePossible=true", instance.ErrWorkspaceProtected, b.State)
		}
		return nil

	case BindingCommitted, BindingDetached:
		if b.WritePossible || b.PendingCommit != nil {
			if err := m.commitLocked(ctx, instanceID); err != nil {
				return fmt.Errorf("%w: uncommitted workspace data retained (%v)", instance.ErrWorkspaceProtected, err)
			}
		}
		return nil

	case BindingCommitPending, BindingActive, BindingQuiesced, BindingCommitting, BindingOutcomeUnknown:
		if !b.MaterializationComplete {
			return fmt.Errorf("%w: refusing compensating commit with incomplete materialization", instance.ErrWorkspaceProtected)
		}
		if err := m.commitLocked(ctx, instanceID); err != nil {
			return fmt.Errorf("%w: uncommitted workspace data retained (%v)", instance.ErrWorkspaceProtected, err)
		}
		return nil

	case BindingConflict, BindingFenced, BindingQuarantined:
		return fmt.Errorf("%w: workspace in state %s must not be automatically deleted", instance.ErrWorkspaceProtected, b.State)

	default:
		return fmt.Errorf("%w: unknown binding state %s", instance.ErrWorkspaceProtected, b.State)
	}
}

func (m *Manager) AfterRemove(ctx context.Context, instanceID string) error {
	b, ok := m.registry.GetBinding(instanceID)
	if !ok {
		return nil
	}
	unlock, err := m.lockWorkspace(ctx, b.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()

	b, ok = m.registry.GetBinding(instanceID)
	if !ok {
		return nil
	}
	if err := m.checkProfileMatch(b.Backend, b.Namespace, b.StorageProfileID); err != nil {
		return fmt.Errorf("%w: refusing cleanup under mismatched storage profile", instance.ErrWorkspaceProtected)
	}
	if err := m.backend.CleanupAfterRemove(ctx, b); err != nil {
		return err
	}
	return m.registry.Transact(ctx, func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord) error {
		delete(bindings, instanceID)
		if rec, ok := workspaces[b.WorkspaceID]; ok && rec.ActiveInstanceID == instanceID {
			rec.ActiveInstanceID = ""
			rec.ActiveBindingID = ""
			rec.LastDetachedAt = m.now()
		}
		return nil
	})
}

func (m *Manager) ReconcileInstance(ctx context.Context, instanceID string, presence instance.RuntimePresence, runtimeState instance.RuntimeState, evidence instance.WorkspaceMountEvidence) error {
	if presence == instance.RuntimeForeignOwner {
		baseErr := fmt.Errorf("%w: instance %s container is owned by another controller/namespace", ErrQuarantined, instanceID)
		if b, ok := m.registry.GetBinding(instanceID); ok {
			unlock, lockErr := m.lockWorkspace(ctx, b.WorkspaceID)
			if lockErr != nil {
				return errors.Join(baseErr, lockErr)
			}
			defer unlock()
			if cur, still := m.registry.GetBinding(instanceID); still &&
				cur.State != BindingQuarantined && cur.State != BindingConflict && cur.State != BindingFenced {
				return m.quarantineWithError(ctx, instanceID, baseErr)
			}
		}
		return baseErr
	}

	b, hasBinding := m.registry.GetBinding(instanceID)
	if !hasBinding {
		if presence != instance.RuntimePresent {
			return nil
		}
		if hasAnyManagedWorkspaceLabel(evidence.Labels) || (evidence.Present && evidence.Kind == instance.WorkspaceMountBind) {
			// Managed container without a persisted binding: quarantine it!
			backend := BackendKind(evidence.Labels[LabelBackend])
			if !IsValidBackendKind(backend) {
				backend = m.backend.Kind()
			}
			wsID := evidence.Labels[LabelKeyHash]
			if wsID == "" {
				wsID = "unknown-" + instanceID
			}
			attachID := evidence.Labels[LabelBindingID]
			if attachID == "" {
				attachID = "orphan-" + instanceID
			}
			txErr := m.registry.Transact(ctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
				bindings[instanceID] = &Binding{
					InstanceID:       instanceID,
					WorkspaceID:      wsID,
					Namespace:        m.namespace,
					Backend:          backend,
					StorageProfileID: m.storageProfileID,
					FormatVersion:    FormatVersionV1,
					AttachmentID:     attachID,
					State:            BindingQuarantined,
					WritePossible:    true,
					UpdatedAt:        m.now(),
				}
				return nil
			})
			baseErr := fmt.Errorf("%w: container %s has managed workspace mount/labels without a persisted binding; quarantined", ErrQuarantined, instanceID)
			if txErr != nil {
				return errors.Join(baseErr, txErr)
			}
			return baseErr
		}

		// P1-R5: Legacy Named Volume container without managed labels: adopt and
		// register its physical volume occupancy in the registry so no new
		// instance can concurrently mount the same Named Volume!
		if evidence.Present && evidence.Kind == instance.WorkspaceMountVolume && evidence.Source != "" {
			if m.backend.Kind() != BackendDockerVolume {
				return fmt.Errorf("%w: legacy named volume container %s cannot be adopted under %s backend", ErrConfigDrift, instanceID, m.backend.Kind())
			}
			return m.adoptLegacyNamedVolume(ctx, instanceID, evidence.Source, runtimeState)
		}
		return nil
	}

	unlock, err := m.lockWorkspace(ctx, b.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()

	b, hasBinding = m.registry.GetBinding(instanceID)
	if !hasBinding {
		return nil
	}
	if err := m.checkProfileMatch(b.Backend, b.Namespace, b.StorageProfileID); err != nil {
		return fmt.Errorf("%w: %w: persisted binding for %s: %v", instance.ErrWorkspaceProtected, ErrConfigDrift, instanceID, err)
	}

	if presence == instance.RuntimeAbsent {
		if runtimeState == instance.RuntimeRunning {
			// P0-T1: Container vanished after being observed Running. Never
			// leave a Committed(WritePossible=false) binding removable.
			if b.PendingCommit != nil || !b.MaterializationComplete {
				if qErr := m.setBindingState(ctx, instanceID, BindingQuarantined); qErr != nil {
					return errors.Join(fmt.Errorf("%w: instance %s container vanished after observed running", ErrQuarantined, instanceID), qErr)
				}
				return fmt.Errorf("%w: instance %s container vanished after observed running with state %s", ErrQuarantined, instanceID, b.State)
			}
			if b.State != BindingConflict && b.State != BindingQuarantined && b.State != BindingFenced {
				if err := m.registry.Transact(ctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
					if cur, exists := bindings[instanceID]; exists {
						cur.WritePossible = true
						cur.State = BindingCommitPending
						cur.UpdatedAt = m.now()
					}
					return nil
				}); err != nil {
					return err
				}
			}
			return fmt.Errorf("instance %s container vanished after observed running; marked commit_pending", instanceID)
		}
		if b.WritePossible && b.State != BindingCommitted && b.State != BindingDetached {
			if b.State != BindingConflict && b.State != BindingQuarantined && b.State != BindingFenced {
				if err := m.setBindingState(ctx, instanceID, BindingCommitPending); err != nil {
					return err
				}
			}
			return fmt.Errorf("instance %s container missing with uncommitted workspace state %s", instanceID, b.State)
		}
		return nil
	}

	if err := m.verifyEvidence(ctx, b, evidence); err != nil {
		if qErr := m.setBindingState(ctx, instanceID, BindingQuarantined); qErr != nil {
			return errors.Join(fmt.Errorf("%w: instance %s mount evidence mismatch: %v", ErrQuarantined, instanceID, err), qErr)
		}
		return fmt.Errorf("%w: instance %s mount evidence mismatch: %v", ErrQuarantined, instanceID, err)
	}

	// P1-R2 / P1-N4: Strict allowlist Runtime × Binding state reconciliation matrix.
	switch runtimeState {
	case instance.RuntimeRunning:
		// Any running container with an unconfirmed PendingCommit MUST be quarantined
		// so old PendingCommit confirmation cannot swallow new container writes.
		if b.PendingCommit != nil {
			return m.quarantineWithError(ctx, instanceID, fmt.Errorf("%w: container %s is running while PendingCommit %s is unconfirmed; quarantined",
				ErrQuarantined, instanceID, b.PendingCommit.CommitID))
		}
		switch b.State {
		case BindingActive:
			if !b.WritePossible || !b.MaterializationComplete {
				return m.quarantineWithError(ctx, instanceID, fmt.Errorf("%w: container %s active binding has inconsistent write/materialization flags", ErrQuarantined, instanceID))
			}
			return nil
		case BindingOutcomeUnknown:
			if !b.MaterializationComplete {
				return m.quarantineWithError(ctx, instanceID, fmt.Errorf("%w: container %s running with incomplete materialization", ErrQuarantined, instanceID))
			}
			return m.registry.Transact(ctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
				if cur, exists := bindings[instanceID]; exists {
					cur.WritePossible = true
					cur.State = BindingActive
					cur.UpdatedAt = m.now()
				}
				return nil
			})
		case BindingCommitted:
			if !b.MaterializationComplete {
				return m.quarantineWithError(ctx, instanceID, fmt.Errorf("%w: container %s running on unmaterialized committed binding", ErrQuarantined, instanceID))
			}
			// Container restarted externally after commit: re-arm WritePossible
			// and mark Active so the next Stop will NOT skip committing new writes.
			return m.registry.Transact(ctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
				if cur, exists := bindings[instanceID]; exists {
					cur.WritePossible = true
					cur.State = BindingActive
					cur.UpdatedAt = m.now()
				}
				return nil
			})
		default:
			// Fail closed on ALL other Running combinations (Prepared, Quiesced,
			// Committing, CommitPending, Detached, Reserved, Hydrating, RestoreFailed,
			// Conflict, Fenced, Quarantined).
			baseErr := fmt.Errorf("%w: container %s is running with disallowed binding state %s", ErrQuarantined, instanceID, b.State)
			if b.State != BindingQuarantined && b.State != BindingConflict && b.State != BindingFenced {
				return m.quarantineWithError(ctx, instanceID, baseErr)
			}
			return baseErr
		}

	case instance.RuntimeStopped:
		switch b.State {
		case BindingActive, BindingQuiesced, BindingCommitting, BindingOutcomeUnknown:
			return m.setBindingState(ctx, instanceID, BindingCommitPending)
		case BindingHydrating:
			// P0-R1: Interrupted Hydrate never becomes CommitPending; mark RestoreFailed
			// with WritePossible=false and MaterializationComplete=false.
			return m.registry.Transact(ctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
				if cur, exists := bindings[instanceID]; exists {
					cur.State = BindingRestoreFailed
					cur.MaterializationComplete = false
					cur.WritePossible = false
					cur.UpdatedAt = m.now()
				}
				return nil
			})
		}
	}
	return nil
}

func (m *Manager) adoptLegacyNamedVolume(ctx context.Context, instanceID, volumeName string, runtimeState instance.RuntimeState) error {
	wsID := DeriveWorkspaceID(m.namespace, volumeName)
	unlock, err := m.lockWorkspace(ctx, wsID)
	if err != nil {
		return err
	}
	defer unlock()

	now := m.now()
	attachID, err := m.newID()
	if err != nil {
		return err
	}
	return m.registry.Transact(ctx, func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord) error {
		if _, exists := bindings[instanceID]; exists {
			return nil
		}
		rec, exists := workspaces[wsID]
		if exists {
			if err := m.checkProfileMatch(rec.Backend, rec.Namespace, rec.StorageProfileID); err != nil {
				return err
			}
			if rec.ActiveInstanceID != "" && rec.ActiveInstanceID != instanceID {
				return fmt.Errorf("%w: legacy named volume %q is already attached to instance %s",
					instance.ErrWorkspaceBusy, volumeName, rec.ActiveInstanceID)
			}
			if rec.ActiveSessionID != "" {
				return fmt.Errorf("%w: legacy named volume %q is already owned by active composable session %s",
					instance.ErrWorkspaceBusy, volumeName, rec.ActiveSessionID)
			}
		}
		if !exists {
			rec = &WorkspaceRecord{
				WorkspaceID:      wsID,
				Namespace:        m.namespace,
				VolumeName:       volumeName,
				Backend:          BackendDockerVolume,
				StorageProfileID: m.storageProfileID,
				Initialized:      true,
				CreatedAt:        now,
			}
			workspaces[wsID] = rec
		}
		rec.Generation++
		rec.Fence++
		rec.ActiveInstanceID = instanceID
		rec.ActiveBindingID = attachID
		rec.LastAttachedAt = now

		state := BindingCommitted
		writePossible := false
		if runtimeState == instance.RuntimeRunning {
			state = BindingActive
			writePossible = true
		}
		bindings[instanceID] = &Binding{
			InstanceID:              instanceID,
			WorkspaceID:             wsID,
			Namespace:               m.namespace,
			VolumeName:              volumeName,
			Backend:                 BackendDockerVolume,
			StorageProfileID:        m.storageProfileID,
			FormatVersion:           FormatVersionV1,
			AttachmentID:            attachID,
			Generation:              rec.Generation,
			Fence:                   rec.Fence,
			State:                   state,
			MaterializationComplete: true,
			WritePossible:           writePossible,
			LegacyAdopted:           true,
			UpdatedAt:               now,
		}
		return nil
	})
}

func (m *Manager) CheckOrphanBindings(ctx context.Context, knownInstanceIDs map[string]struct{}) error {
	if err := m.registry.RecoverDurability(ctx); err != nil {
		return err
	}
	var errs []error
	for _, b := range m.registry.ListBindings() {
		if _, known := knownInstanceIDs[b.InstanceID]; known {
			continue
		}
		if b.State != BindingDetached {
			errs = append(errs, fmt.Errorf("orphaned workspace binding for missing instance %s (state %s, backend %s)", b.InstanceID, b.State, b.Backend))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) checkProfileMatch(backend BackendKind, namespace, profileID string) error {
	if backend != m.backend.Kind() || namespace != m.namespace {
		return fmt.Errorf("%w: binding uses %s/%s, active config is %s/%s",
			ErrConfigDrift, backend, namespace, m.backend.Kind(), m.namespace)
	}
	if profileID != m.storageProfileID {
		return fmt.Errorf("%w: binding storage profile %q does not match active storage profile %q",
			ErrConfigDrift, profileID, m.storageProfileID)
	}
	return nil
}

// verifyEvidence strictly checks ALL recovery labels (unless LegacyAdopted),
// ReadWrite status, absence of extra nested mounts, and backend-specific mount source (P1-R4).
func (m *Manager) verifyEvidence(ctx context.Context, b Binding, evidence instance.WorkspaceMountEvidence) error {
	return m.verifyEvidenceWithMode(ctx, b, evidence, false)
}

func (m *Manager) verifyEvidenceWithMode(ctx context.Context, b Binding, evidence instance.WorkspaceMountEvidence, expectedReadOnly bool) error {
	if evidence.ExtraWorkspaceMounts > 0 {
		return fmt.Errorf("%w: unexpected extra/nested mounts (%d) under %s", instance.ErrOwnershipMismatch, evidence.ExtraWorkspaceMounts, instance.WorkspaceTargetPath)
	}
	wantRW := !expectedReadOnly
	if !evidence.Present || evidence.ReadWrite != wantRW || evidence.Target != instance.WorkspaceTargetPath {
		return fmt.Errorf("%w: workspace mount missing, wrong access mode (rw=%t want %t), or wrong target", instance.ErrOwnershipMismatch, evidence.ReadWrite, wantRW)
	}
	if !b.LegacyAdopted {
		wantLabels := b.RecoveryLabels()
		for k, want := range wantLabels {
			got, ok := evidence.Labels[k]
			if !ok || got != want {
				return fmt.Errorf("%w: workspace recovery label %q missing or mismatched (got %q, want %q)", instance.ErrOwnershipMismatch, k, got, want)
			}
		}
		if gotGen, err := strconv.ParseUint(evidence.Labels[LabelGeneration], 10, 64); err != nil || gotGen != b.Generation {
			return fmt.Errorf("%w: workspace generation label invalid", instance.ErrOwnershipMismatch)
		}
		if gotFmt, err := strconv.ParseUint(evidence.Labels[LabelFormat], 10, 32); err != nil || uint32(gotFmt) != b.FormatVersion {
			return fmt.Errorf("%w: workspace format label invalid", instance.ErrOwnershipMismatch)
		}
	}
	return m.backend.ValidateMountEvidence(ctx, b, evidence)
}

func (m *Manager) quarantineWithError(ctx context.Context, instanceID string, baseErr error) error {
	if qErr := m.setBindingState(ctx, instanceID, BindingQuarantined); qErr != nil {
		return errors.Join(baseErr, qErr)
	}
	return baseErr
}

func (m *Manager) setBindingState(ctx context.Context, instanceID string, state BindingState) error {
	return m.registry.Transact(ctx, func(bindings map[string]*Binding, _ map[string]*WorkspaceRecord) error {
		cur, exists := bindings[instanceID]
		if !exists {
			return instance.ErrNotFound
		}
		cur.State = state
		cur.UpdatedAt = m.now()
		return nil
	})
}

func hasAnyManagedWorkspaceLabel(labels map[string]string) bool {
	if len(labels) == 0 {
		return false
	}
	for _, k := range []string{LabelBindingID, LabelBackend, LabelKeyHash, LabelGeneration, LabelFormat} {
		if labels[k] != "" {
			return true
		}
	}
	return false
}

func randomAttachmentID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "att-" + hex.EncodeToString(raw[:]), nil
}

var _ instance.WorkspaceCoordinator = (*Manager)(nil)
