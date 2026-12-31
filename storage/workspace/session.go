package workspace

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
)

// ErrSnapshotsUnsupported is returned when the active workspace backend does
// not implement safe point-in-time session snapshots.
var ErrSnapshotsUnsupported = errors.New("workspace snapshots are not supported by the active storage backend")

// SessionSnapshotBackend is a focused optional interface implemented by
// workspace backends that support kernel-confined point-in-time archival and
// restoration of a WorkspaceSession directory.
type SessionSnapshotBackend interface {
	ArchiveWorkspace(ctx context.Context, binding Binding, dst io.Writer) (snapshot.ArchiveStats, error)
	RestoreWorkspace(ctx context.Context, binding Binding, src io.Reader) (snapshot.RestoreStats, error)
}

// SessionLifecycleBackend is a focused optional interface implemented by
// workspace backends (such as S3 with chunkstore) that support multi-slot
// WorkspaceSession sharing with explicit hydration, durable delta flushing,
// and scratch cleanup.
type SessionLifecycleBackend interface {
	SupportsMultiSlotSession() bool
	HydrateSession(ctx context.Context, session *WorkspaceSession, record *WorkspaceRecord, hooks HydrateHooks) error
	FlushSession(ctx context.Context, session *WorkspaceSession, record *WorkspaceRecord, hooks CommitHooks) error
	CleanupSessionScratch(ctx context.Context, session WorkspaceSession) error
}

// SupportsSnapshots reports whether the active workspace backend implements
// SessionSnapshotBackend.
func (m *Manager) SupportsSnapshots() bool {
	_, ok := m.backend.(SessionSnapshotBackend)
	return ok
}

// ArchiveSession streams a kernel-confined, SHA-256-digested tar archive of an
// active WorkspaceSession under the workspace exclusive lock.
func (m *Manager) ArchiveSession(ctx context.Context, sessionID string, dst io.Writer) (snapshot.ArchiveStats, error) {
	snapBackend, ok := m.backend.(SessionSnapshotBackend)
	if !ok {
		return snapshot.ArchiveStats{}, fmt.Errorf("%w: backend %q", ErrSnapshotsUnsupported, m.backend.Kind())
	}
	if sessionID == "" || dst == nil {
		return snapshot.ArchiveStats{}, fmt.Errorf("%w: session_id and destination writer are required", instance.ErrInvalidSpec)
	}
	sessSnap, ok := m.registry.GetSession(sessionID)
	if !ok {
		return snapshot.ArchiveStats{}, fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}
	unlock, err := m.lockWorkspace(ctx, sessSnap.WorkspaceID)
	if err != nil {
		return snapshot.ArchiveStats{}, err
	}
	defer unlock()

	sess, ok := m.registry.GetSession(sessionID)
	if !ok {
		return snapshot.ArchiveStats{}, fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}
	if sess.State != SessionActive {
		return snapshot.ArchiveStats{}, fmt.Errorf("%w: session %q is %s", instance.ErrWorkspaceBusy, sessionID, sess.State)
	}
	if sess.Backend == BackendS3 && !sess.MaterializationComplete {
		return snapshot.ArchiveStats{}, fmt.Errorf("%w: session %q materialization is incomplete", instance.ErrWorkspaceProtected, sessionID)
	}
	if err := m.checkProfileMatch(sess.Backend, sess.Namespace, sess.StorageProfileID); err != nil {
		return snapshot.ArchiveStats{}, err
	}
	return snapBackend.ArchiveWorkspace(ctx, sessionSyntheticBinding(sess), dst)
}

// RestoreSession stages, validates, and atomically applies a snapshot archive
// into an active WorkspaceSession under the workspace exclusive lock.
func (m *Manager) RestoreSession(ctx context.Context, sessionID string, src io.Reader) (snapshot.RestoreStats, error) {
	snapBackend, ok := m.backend.(SessionSnapshotBackend)
	if !ok {
		return snapshot.RestoreStats{}, fmt.Errorf("%w: backend %q", ErrSnapshotsUnsupported, m.backend.Kind())
	}
	if sessionID == "" || src == nil {
		return snapshot.RestoreStats{}, fmt.Errorf("%w: session_id and source reader are required", instance.ErrInvalidSpec)
	}
	sessSnap, ok := m.registry.GetSession(sessionID)
	if !ok {
		return snapshot.RestoreStats{}, fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}
	unlock, err := m.lockWorkspace(ctx, sessSnap.WorkspaceID)
	if err != nil {
		return snapshot.RestoreStats{}, err
	}
	defer unlock()

	sess, ok := m.registry.GetSession(sessionID)
	if !ok {
		return snapshot.RestoreStats{}, fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}
	if sess.State != SessionActive {
		return snapshot.RestoreStats{}, fmt.Errorf("%w: session %q is %s", instance.ErrWorkspaceBusy, sessionID, sess.State)
	}
	if sess.Backend == BackendS3 {
		if !sess.MaterializationComplete || sess.PendingCommit != nil || isProtectedSyncState(sess.SyncState) {
			return snapshot.RestoreStats{}, fmt.Errorf("%w: session %q cannot restore snapshot in sync state %s", instance.ErrWorkspaceProtected, sessionID, sess.SyncState)
		}
	}
	if err := m.checkProfileMatch(sess.Backend, sess.Namespace, sess.StorageProfileID); err != nil {
		return snapshot.RestoreStats{}, err
	}
	stats, err := snapBackend.RestoreWorkspace(ctx, sessionSyntheticBinding(sess), src)
	if err != nil {
		return snapshot.RestoreStats{}, err
	}
	if sess.Backend == BackendS3 {
		if txErr := m.registry.TransactFull(ctx, func(_ map[string]*Binding, _ map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
			cur, exists := sessions[sessionID]
			if !exists {
				return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
			}
			cur.WritePossible = true
			if cur.SyncState == SyncStateCommitted || cur.SyncState == "" {
				cur.SyncState = SyncStateHydrated
			}
			cur.UpdatedAt = m.now()
			return nil
		}); txErr != nil {
			return snapshot.RestoreStats{}, txErr
		}
	}
	return stats, nil
}

// BackendKind returns the active storage backend kind managed by m.
func (m *Manager) BackendKind() BackendKind {
	return m.backend.Kind()
}

// SupportsMultiSlotSessions reports whether the active storage backend supports
// multi-slot WorkspaceSession sharing: docker_volume, posix, or any backend
// implementing SessionLifecycleBackend with SupportsMultiSlotSession() == true.
func (m *Manager) SupportsMultiSlotSessions() bool {
	if m == nil || m.backend == nil {
		return false
	}
	kind := m.backend.Kind()
	if kind == BackendDockerVolume || kind == BackendPOSIX {
		return true
	}
	if slb, ok := m.backend.(SessionLifecycleBackend); ok {
		return slb.SupportsMultiSlotSession()
	}
	return false
}

// OpenSession acquires exclusive storage ownership of a server-derived physical
// workspace for a Composable WorkspaceSession. Backends implementing
// SessionLifecycleBackend (such as multi-slot S3) perform single-flight
// hydration under the workspace lock and pin their chunk manifest before the
// session is marked MaterializationComplete=true and SessionActive.
func (m *Manager) OpenSession(ctx context.Context, logicalWorkspaceID, ownerSubject, tenantID string) (WorkspaceSession, error) {
	if err := instance.ValidateID(logicalWorkspaceID); err != nil {
		return WorkspaceSession{}, err
	}
	if tenantID == "" {
		return WorkspaceSession{}, fmt.Errorf("%w: tenant_id is required", instance.ErrInvalidSpec)
	}
	if !m.SupportsMultiSlotSessions() {
		return WorkspaceSession{}, fmt.Errorf("%w: backend %q keeps single-instance exclusive semantics", ErrMultiSlotUnsupported, m.backend.Kind())
	}

	physicalVol := DeriveComposableVolumeName(m.namespace, tenantID, logicalWorkspaceID)
	wsID := DeriveWorkspaceID(m.namespace, physicalVol)

	unlock, err := m.lockWorkspace(ctx, wsID)
	if err != nil {
		return WorkspaceSession{}, err
	}
	defer unlock()

	sessID, err := randomSessionID()
	if err != nil {
		return WorkspaceSession{}, fmt.Errorf("generate session id: %w", err)
	}
	now := m.now()

	slb, hasLifecycle := m.sessionLifecycleBackend()

	var created WorkspaceSession
	err = m.registry.TransactFullIfHealthy(ctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		rec, exists := workspaces[wsID]
		if exists {
			if err := m.checkProfileMatch(rec.Backend, rec.Namespace, rec.StorageProfileID); err != nil {
				return err
			}
			if rec.ActiveInstanceID != "" {
				return fmt.Errorf("%w: workspace is currently attached to instance %s", instance.ErrWorkspaceBusy, rec.ActiveInstanceID)
			}
			if rec.ActiveSessionID != "" {
				return fmt.Errorf("%w: workspace is already owned by active session %s", instance.ErrWorkspaceBusy, rec.ActiveSessionID)
			}
		} else {
			rec = &WorkspaceRecord{
				WorkspaceID:      wsID,
				Namespace:        m.namespace,
				VolumeName:       physicalVol,
				Backend:          m.backend.Kind(),
				StorageProfileID: m.storageProfileID,
				CreatedAt:        now,
			}
			workspaces[wsID] = rec
		}

		rec.Generation++
		rec.Fence++
		rec.ActiveSessionID = sessID
		rec.LastAttachedAt = now

		initialState := SessionActive
		initialSync := SyncStateLocalOnly
		materialized := true
		if hasLifecycle {
			initialState = SessionHydrating
			initialSync = SyncStateSyncing
			materialized = false
		}

		sess := &WorkspaceSession{
			SessionID:               sessID,
			WorkspaceID:             wsID,
			LogicalID:               logicalWorkspaceID,
			OwnerSubject:            ownerSubject,
			TenantID:                tenantID,
			Namespace:               m.namespace,
			VolumeName:              physicalVol,
			Backend:                 m.backend.Kind(),
			StorageProfileID:        m.storageProfileID,
			FormatVersion:           FormatVersionV1,
			Generation:              rec.Generation,
			Fence:                   rec.Fence,
			State:                   initialState,
			BaseRevision:            rec.LastCommitID,
			BaseETag:                rec.LastETag,
			MaterializationComplete: materialized,
			WritePossible:           false,
			SyncState:               initialSync,
			Members:                 make(map[string]*SessionMember),
			CreatedAt:               now,
			UpdatedAt:               now,
		}
		sessions[sessID] = sess
		created = *cloneSession(sess)
		return nil
	})
	if err != nil {
		return WorkspaceSession{}, err
	}
	if !hasLifecycle {
		return created, nil
	}

	sessCopy := created
	recCopy, _ := m.registry.GetWorkspace(wsID)
	hooks := HydrateHooks{
		MarkRemoteObserved: func(hctx context.Context) error {
			return m.registry.TransactFull(hctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, _ map[string]*WorkspaceSession) error {
				if w, exists := workspaces[wsID]; exists && !w.RemoteObserved {
					w.RemoteObserved = true
				}
				return nil
			})
		},
	}

	if err := slb.HydrateSession(ctx, &sessCopy, &recCopy, hooks); err != nil {
		m.abortOpenSessionLocked(context.WithoutCancel(ctx), slb, sessCopy)
		if errors.Is(err, ErrQuarantined) || errors.Is(err, ErrRemoteMissing) {
			return WorkspaceSession{}, fmt.Errorf("%w: %w", instance.ErrWorkspaceProtected, err)
		}
		return WorkspaceSession{}, err
	}

	var active WorkspaceSession
	if err := m.registry.TransactFull(ctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		cur, exists := sessions[sessID]
		if !exists {
			return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessID)
		}
		ts := m.now()
		cur.BaseRevision = sessCopy.BaseRevision
		cur.BaseETag = sessCopy.BaseETag
		cur.SnapshotDigest = sessCopy.SnapshotDigest
		cur.ChunkManifestID = sessCopy.ChunkManifestID
		cur.MaterializationComplete = true
		cur.WritePossible = false
		cur.State = SessionActive
		cur.SyncState = SyncStateHydrated
		cur.UpdatedAt = ts
		if w, exists := workspaces[wsID]; exists {
			w.Initialized = recCopy.Initialized
			if recCopy.RemoteObserved {
				w.RemoteObserved = true
			}
			w.LastCommitID = recCopy.LastCommitID
			w.LastETag = recCopy.LastETag
		}
		active = *cloneSession(cur)
		return nil
	}); err != nil {
		m.abortOpenSessionLocked(context.WithoutCancel(ctx), slb, sessCopy)
		return WorkspaceSession{}, err
	}
	return active, nil
}

func (m *Manager) abortOpenSessionLocked(ctx context.Context, slb SessionLifecycleBackend, sess WorkspaceSession) {
	cleanupErr := slb.CleanupSessionScratch(ctx, sess)
	_ = m.registry.TransactFull(ctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		if cleanupErr != nil {
			if cur, exists := sessions[sess.SessionID]; exists {
				cur.State = SessionQuarantined
				cur.SyncState = SyncStateQuarantined
				cur.UpdatedAt = m.now()
			}
			return nil
		}
		delete(sessions, sess.SessionID)
		if rec, exists := workspaces[sess.WorkspaceID]; exists && rec.ActiveSessionID == sess.SessionID {
			rec.ActiveSessionID = ""
			rec.LastDetachedAt = m.now()
		}
		return nil
	})
}

// AttachSessionMember durably registers one Composable slot as a member of an
// active WorkspaceSession and produces its server-authoritative mount plan
// (including ReadOnly flag and session recovery labels). For multi-slot cloud
// backends, WritePossible=true is durably recorded BEFORE returning a writable
// mount plan while sibling hot-mounted slots reuse the hydrated mount directly.
func (m *Manager) AttachSessionMember(ctx context.Context, sessionID, slotID, capabilityID string, slotGen uint64, readOnly bool) (instance.WorkspaceMountPlan, error) {
	if !m.SupportsMultiSlotSessions() {
		return instance.WorkspaceMountPlan{}, fmt.Errorf("%w: backend %q", ErrMultiSlotUnsupported, m.backend.Kind())
	}
	if slotID == "" || capabilityID == "" || slotGen == 0 {
		return instance.WorkspaceMountPlan{}, fmt.Errorf("%w: slot_id, capability_id, and slot_generation are required", instance.ErrInvalidSpec)
	}
	sessSnap, ok := m.registry.GetSession(sessionID)
	if !ok {
		return instance.WorkspaceMountPlan{}, fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}

	unlock, err := m.lockWorkspace(ctx, sessSnap.WorkspaceID)
	if err != nil {
		return instance.WorkspaceMountPlan{}, err
	}
	defer unlock()

	_, hasLifecycle := m.sessionLifecycleBackend()
	var (
		synthetic         Binding
		prevWritePossible bool
		prevSyncState     SyncState
		flippedWrite      bool
	)
	err = m.registry.TransactFullIfHealthy(ctx, func(_ map[string]*Binding, _ map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		sess, exists := sessions[sessionID]
		if !exists {
			return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
		}
		if err := m.checkProfileMatch(sess.Backend, sess.Namespace, sess.StorageProfileID); err != nil {
			return err
		}
		if sess.State != SessionActive {
			return fmt.Errorf("%w: session %q is %s", instance.ErrWorkspaceBusy, sessionID, sess.State)
		}
		if hasLifecycle {
			if !sess.MaterializationComplete {
				return fmt.Errorf("%w: session %q materialization is incomplete", instance.ErrWorkspaceProtected, sessionID)
			}
			if isProtectedSyncState(sess.SyncState) {
				return fmt.Errorf("%w: session %q is in protected sync state %s", instance.ErrWorkspaceProtected, sessionID, sess.SyncState)
			}
			if !readOnly && sess.PendingCommit != nil {
				return fmt.Errorf("%w: session %q has an unconfirmed pending commit", instance.ErrWorkspaceProtected, sessionID)
			}
		}
		if _, dup := sess.Members[slotID]; dup {
			return fmt.Errorf("%w: slot %q is already a member of session %q", instance.ErrAlreadyExists, slotID, sessionID)
		}
		now := m.now()
		prevWritePossible = sess.WritePossible
		prevSyncState = sess.SyncState
		if !readOnly && hasLifecycle {
			if !sess.WritePossible {
				flippedWrite = true
			}
			sess.WritePossible = true
			if sess.SyncState == SyncStateCommitted || sess.SyncState == "" {
				sess.SyncState = SyncStateHydrated
			}
		}
		sess.Members[slotID] = &SessionMember{
			SlotID:                slotID,
			CapabilityID:          capabilityID,
			SlotGeneration:        slotGen,
			ReadOnly:              readOnly,
			State:                 MemberReserved,
			MountEvidenceVerified: false,
			UpdatedAt:             now,
		}
		sess.UpdatedAt = now
		synthetic = sessionSyntheticBinding(*sess)
		return nil
	})
	if err != nil {
		return instance.WorkspaceMountPlan{}, err
	}

	plan, err := m.backend.PrepareMount(ctx, synthetic)
	if err != nil {
		// Roll back reserved member on mount preparation failure (already holds workspace lock).
		_ = m.rollbackAttachSessionMemberLocked(context.WithoutCancel(ctx), sessionID, slotID, flippedWrite, prevWritePossible, prevSyncState)
		return instance.WorkspaceMountPlan{}, err
	}
	plan.ReadOnly = readOnly
	if plan.Labels == nil {
		plan.Labels = synthetic.RecoveryLabels()
	} else {
		for k, v := range synthetic.RecoveryLabels() {
			plan.Labels[k] = v
		}
	}
	return plan, nil
}

func (m *Manager) rollbackAttachSessionMemberLocked(ctx context.Context, sessionID, slotID string, flippedWrite, prevWritePossible bool, prevSyncState SyncState) error {
	return m.registry.TransactFull(ctx, func(_ map[string]*Binding, _ map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		sess, exists := sessions[sessionID]
		if !exists {
			return nil
		}
		delete(sess.Members, slotID)
		if flippedWrite {
			sess.WritePossible = prevWritePossible
			sess.SyncState = prevSyncState
		}
		sess.UpdatedAt = m.now()
		return nil
	})
}

// ConfirmSessionMemberActive strictly verifies the runtime's observed workspace
// mount evidence (including RW vs RO mode, recovery labels, and backend source)
// before promoting the slot member to MemberActive.
func (m *Manager) ConfirmSessionMemberActive(ctx context.Context, sessionID, slotID string, evidence instance.WorkspaceMountEvidence) error {
	sessSnap, ok := m.registry.GetSession(sessionID)
	if !ok {
		return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}
	unlock, err := m.lockWorkspace(ctx, sessSnap.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()

	sessSnap, ok = m.registry.GetSession(sessionID)
	if !ok {
		return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}
	if err := m.checkProfileMatch(sessSnap.Backend, sessSnap.Namespace, sessSnap.StorageProfileID); err != nil {
		return err
	}
	mem, exists := sessSnap.Members[slotID]
	if !exists {
		return fmt.Errorf("%w: slot %q not in session %q", instance.ErrNotFound, slotID, sessionID)
	}
	synthetic := sessionSyntheticBinding(sessSnap)
	if err := m.verifyEvidenceWithMode(ctx, synthetic, evidence, mem.ReadOnly); err != nil {
		uErr := m.markSessionMemberUnknownLocked(context.WithoutCancel(ctx), sessionID, slotID)
		if uErr != nil {
			// P1-01: Preserve persistence failure without misclassifying as pure ownership mismatch.
			return fmt.Errorf("persist unknown session member state after evidence failure (%v): %w", err, uErr)
		}
		if errors.Is(err, instance.ErrOwnershipMismatch) {
			return fmt.Errorf("%w: %w", ErrQuarantined, err)
		}
		// Underlying infrastructure/context/storage error: do NOT attach ErrOwnershipMismatch!
		return fmt.Errorf("verify session mount evidence: %w", err)
	}

	return m.registry.TransactFull(ctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		sess, exists := sessions[sessionID]
		if !exists {
			return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
		}
		cur, exists := sess.Members[slotID]
		if !exists {
			return fmt.Errorf("%w: slot %q not in session %q", instance.ErrNotFound, slotID, sessionID)
		}
		now := m.now()
		cur.State = MemberActive
		cur.MountEvidenceVerified = true
		cur.UpdatedAt = now
		sess.UpdatedAt = now
		if rec, ok := workspaces[sess.WorkspaceID]; ok && rec.Backend != BackendS3 {
			rec.Initialized = true
		}
		return nil
	})
}

// MarkSessionMemberUnknown transitions a slot member to MemberOutcomeUnknown,
// which durably prevents releasing session ownership until reconciled.
func (m *Manager) MarkSessionMemberUnknown(ctx context.Context, sessionID, slotID string) error {
	sessSnap, ok := m.registry.GetSession(sessionID)
	if !ok {
		return nil
	}
	unlock, err := m.lockWorkspace(ctx, sessSnap.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()
	return m.markSessionMemberUnknownLocked(ctx, sessionID, slotID)
}

func (m *Manager) markSessionMemberUnknownLocked(ctx context.Context, sessionID, slotID string) error {
	return m.registry.TransactFull(ctx, func(_ map[string]*Binding, _ map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		sess, exists := sessions[sessionID]
		if !exists {
			return nil
		}
		if cur, ok := sess.Members[slotID]; ok {
			cur.State = MemberOutcomeUnknown
			cur.UpdatedAt = m.now()
			sess.UpdatedAt = cur.UpdatedAt
		}
		return nil
	})
}

// DetachSessionMember removes a slot member after its container has been
// confirmed stopped and removed.
func (m *Manager) DetachSessionMember(ctx context.Context, sessionID, slotID string) error {
	sessSnap, ok := m.registry.GetSession(sessionID)
	if !ok {
		return nil
	}
	unlock, err := m.lockWorkspace(ctx, sessSnap.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()
	return m.detachSessionMemberLocked(ctx, sessionID, slotID)
}

func (m *Manager) detachSessionMemberLocked(ctx context.Context, sessionID, slotID string) error {
	return m.registry.TransactFull(ctx, func(_ map[string]*Binding, _ map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		sess, exists := sessions[sessionID]
		if !exists {
			return nil
		}
		delete(sess.Members, slotID)
		sess.UpdatedAt = m.now()
		return nil
	})
}

// FlushSession triggers a durable delta flush of an active (or draining)
// multi-slot WorkspaceSession to remote storage when supported by the active
// backend. For local-only backends (docker_volume, posix) it validates session
// health and returns nil.
func (m *Manager) FlushSession(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return fmt.Errorf("%w: session_id is required", instance.ErrInvalidSpec)
	}
	sessSnap, ok := m.registry.GetSession(sessionID)
	if !ok {
		return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}
	unlock, err := m.lockWorkspace(ctx, sessSnap.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()

	sess, ok := m.registry.GetSession(sessionID)
	if !ok {
		return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}
	if err := m.checkProfileMatch(sess.Backend, sess.Namespace, sess.StorageProfileID); err != nil {
		return err
	}
	slb, hasLifecycle := m.sessionLifecycleBackend()
	if !hasLifecycle {
		if sess.State == SessionQuarantined || isProtectedSyncState(sess.SyncState) {
			return fmt.Errorf("%w: workspace session %q is in state %s", instance.ErrWorkspaceProtected, sessionID, sess.State)
		}
		if sess.State != SessionActive && sess.State != SessionDraining {
			return fmt.Errorf("%w: workspace session %q is %s", instance.ErrWorkspaceBusy, sessionID, sess.State)
		}
		return nil
	}
	return m.flushSessionLocked(ctx, sessionID, slb, false)
}

func (m *Manager) flushSessionLocked(ctx context.Context, sessionID string, slb SessionLifecycleBackend, closing bool) error {
	sess, ok := m.registry.GetSession(sessionID)
	if !ok {
		return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
	}
	if err := m.checkProfileMatch(sess.Backend, sess.Namespace, sess.StorageProfileID); err != nil {
		return err
	}
	if sess.State == SessionQuarantined || isProtectedSyncState(sess.SyncState) {
		return fmt.Errorf("%w: workspace session %q is in protected state %s/%s", instance.ErrWorkspaceProtected, sessionID, sess.State, sess.SyncState)
	}
	if sess.State == SessionHydrating || !sess.MaterializationComplete {
		return fmt.Errorf("%w: refusing flush for session %q with incomplete materialization", instance.ErrWorkspaceProtected, sessionID)
	}
	if !sess.WritePossible && sess.PendingCommit == nil {
		return nil
	}

	rec, ok := m.registry.GetWorkspace(sess.WorkspaceID)
	if !ok || rec.ActiveSessionID != sessionID {
		_ = m.registry.TransactFull(context.WithoutCancel(ctx), func(_ map[string]*Binding, _ map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
			if cur, exists := sessions[sessionID]; exists {
				cur.State = SessionQuarantined
				cur.SyncState = SyncStateFenced
				cur.UpdatedAt = m.now()
			}
			return nil
		})
		return fmt.Errorf("%w: workspace session %q fenced before flush", instance.ErrWorkspaceProtected, sessionID)
	}

	if err := m.registry.TransactFull(ctx, func(_ map[string]*Binding, _ map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		cur, exists := sessions[sessionID]
		if !exists {
			return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
		}
		if closing {
			cur.State = SessionDraining
		}
		cur.SyncState = SyncStateSyncing
		cur.UpdatedAt = m.now()
		return nil
	}); err != nil {
		return err
	}

	sessCopy, _ := m.registry.GetSession(sessionID)
	recCopy, _ := m.registry.GetWorkspace(sess.WorkspaceID)
	hooks := CommitHooks{
		PersistPendingCommit: func(hctx context.Context, pending PendingCommit) error {
			return m.registry.TransactFull(hctx, func(_ map[string]*Binding, _ map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
				cur, exists := sessions[sessionID]
				if !exists {
					return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
				}
				pc := pending
				cur.PendingCommit = &pc
				cur.UpdatedAt = m.now()
				return nil
			})
		},
	}

	if err := slb.FlushSession(ctx, &sessCopy, &recCopy, hooks); err != nil {
		nextSync := SyncStateCommitPending
		quarantine := false
		switch {
		case errors.Is(err, ErrConflict):
			nextSync = SyncStateConflict
			quarantine = true
		case errors.Is(err, ErrQuarantined):
			nextSync = SyncStateQuarantined
			quarantine = true
		}
		_ = m.registry.TransactFull(context.WithoutCancel(ctx), func(_ map[string]*Binding, _ map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
			if cur, exists := sessions[sessionID]; exists {
				cur.SyncState = nextSync
				if quarantine {
					cur.State = SessionQuarantined
				}
				cur.UpdatedAt = m.now()
			}
			return nil
		})
		if quarantine {
			return fmt.Errorf("%w: %w", instance.ErrWorkspaceProtected, err)
		}
		return err
	}

	return m.registry.TransactFull(ctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		cur, exists := sessions[sessionID]
		if !exists {
			return fmt.Errorf("%w: workspace session %q", instance.ErrNotFound, sessionID)
		}
		now := m.now()
		flushedAt := now
		cur.BaseRevision = sessCopy.BaseRevision
		cur.BaseETag = sessCopy.BaseETag
		cur.SnapshotDigest = sessCopy.SnapshotDigest
		cur.ChunkManifestID = sessCopy.ChunkManifestID
		cur.PendingCommit = nil
		cur.LastFlushedAt = &flushedAt
		cur.SyncState = SyncStateCommitted
		cur.MaterializationComplete = true
		hasWritableMember := false
		for _, mem := range cur.Members {
			if mem.State != MemberRemoved && !mem.ReadOnly {
				hasWritableMember = true
				break
			}
		}
		cur.WritePossible = hasWritableMember
		cur.UpdatedAt = now
		if w, exists := workspaces[cur.WorkspaceID]; exists {
			w.Initialized = recCopy.Initialized
			w.RemoteObserved = w.RemoteObserved || recCopy.RemoteObserved || recCopy.Initialized
			w.LastCommitID = recCopy.LastCommitID
			w.LastETag = recCopy.LastETag
		}
		return nil
	})
}

// CloseSession releases WorkspaceSession ownership ONLY if zero active,
// reserved, removing, or outcome_unknown members remain (P0-01 invariant 6).
// For multi-slot cloud backends, any session with WritePossible=true (or an
// unconfirmed PendingCommit) is durably flushed first; scratch and chunk pins
// are removed ONLY after the remote commit succeeds.
func (m *Manager) CloseSession(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	sessSnap, ok := m.registry.GetSession(sessionID)
	if !ok {
		return nil
	}
	unlock, err := m.lockWorkspace(ctx, sessSnap.WorkspaceID)
	if err != nil {
		return err
	}
	defer unlock()

	sess, ok := m.registry.GetSession(sessionID)
	if !ok {
		return nil
	}
	for _, mem := range sess.Members {
		if mem.State != MemberRemoved {
			return fmt.Errorf("%w: member %q (%s) is still %s", ErrSessionActiveMembers, mem.SlotID, mem.CapabilityID, mem.State)
		}
	}
	if err := m.checkProfileMatch(sess.Backend, sess.Namespace, sess.StorageProfileID); err != nil {
		return fmt.Errorf("%w: %w", instance.ErrWorkspaceProtected, err)
	}
	if sess.State == SessionQuarantined || isProtectedSyncState(sess.SyncState) {
		return fmt.Errorf("%w: workspace session %q in state %s/%s must not be automatically closed",
			instance.ErrWorkspaceProtected, sessionID, sess.State, sess.SyncState)
	}

	if slb, hasLifecycle := m.sessionLifecycleBackend(); hasLifecycle {
		if sess.WritePossible || sess.PendingCommit != nil {
			if err := m.flushSessionLocked(ctx, sessionID, slb, true); err != nil {
				return err
			}
			sess, ok = m.registry.GetSession(sessionID)
			if !ok {
				return nil
			}
		}
		if err := slb.CleanupSessionScratch(ctx, sess); err != nil {
			return fmt.Errorf("cleanup workspace session scratch: %w", err)
		}
	}

	return m.registry.TransactFull(ctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		cur, exists := sessions[sessionID]
		if !exists {
			return nil
		}
		for _, mem := range cur.Members {
			if mem.State != MemberRemoved {
				return fmt.Errorf("%w: member %q (%s) is still %s", ErrSessionActiveMembers, mem.SlotID, mem.CapabilityID, mem.State)
			}
		}
		if rec, ok := workspaces[cur.WorkspaceID]; ok && rec.ActiveSessionID == sessionID {
			rec.ActiveSessionID = ""
			rec.LastDetachedAt = m.now()
		}
		delete(sessions, sessionID)
		return nil
	})
}

func (m *Manager) sessionLifecycleBackend() (SessionLifecycleBackend, bool) {
	if m == nil || m.backend == nil {
		return nil, false
	}
	slb, ok := m.backend.(SessionLifecycleBackend)
	if !ok || !slb.SupportsMultiSlotSession() {
		return nil, false
	}
	return slb, true
}

func isProtectedSyncState(s SyncState) bool {
	return s == SyncStateConflict || s == SyncStateFenced || s == SyncStateQuarantined
}

// SupportsPhysicalPurge reports whether the active storage backend supports
// verifiable physical workspace deletion and absence checks (ADR 0062).
func (m *Manager) SupportsPhysicalPurge() bool {
	if m == nil || m.backend == nil {
		return false
	}
	_, ok := m.backend.(WorkspacePurger)
	return ok
}

// PurgeWorkspaceStorage physically deletes the persistent backing storage for
// (tenantID, logicalWorkspaceID) and removes its persistent workspace record
// from the registry. It refuses while any active instance or session holds the
// workspace (ADR 0062).
func (m *Manager) PurgeWorkspaceStorage(ctx context.Context, tenantID, logicalWorkspaceID string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := instance.ValidateID(logicalWorkspaceID); err != nil {
		return 0, err
	}
	if tenantID == "" {
		return 0, fmt.Errorf("%w: tenant_id is required", instance.ErrInvalidSpec)
	}
	purger, ok := m.backend.(WorkspacePurger)
	if !ok {
		return 0, fmt.Errorf("%w: backend %q does not support verifiable physical purge", ErrMultiSlotUnsupported, m.backend.Kind())
	}

	physicalVol := DeriveComposableVolumeName(m.namespace, tenantID, logicalWorkspaceID)
	wsID := DeriveWorkspaceID(m.namespace, physicalVol)

	unlock, err := m.lockWorkspace(ctx, wsID)
	if err != nil {
		return 0, err
	}
	defer unlock()

	// Verify zero active instances or sessions hold this workspace before purging.
	if err := m.registry.TransactFullIfHealthy(ctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		if rec, exists := workspaces[wsID]; exists {
			if rec.ActiveInstanceID != "" {
				return fmt.Errorf("%w: workspace is still attached to instance %s", instance.ErrWorkspaceBusy, rec.ActiveInstanceID)
			}
			if rec.ActiveSessionID != "" {
				return fmt.Errorf("%w: workspace is still owned by session %s", instance.ErrWorkspaceBusy, rec.ActiveSessionID)
			}
		}
		for _, s := range sessions {
			if s != nil && s.WorkspaceID == wsID {
				return fmt.Errorf("%w: workspace still has active session %s", instance.ErrWorkspaceBusy, s.SessionID)
			}
		}
		return nil
	}); err != nil {
		return 0, err
	}

	b := Binding{
		WorkspaceID:      wsID,
		Namespace:        m.namespace,
		VolumeName:       physicalVol,
		Backend:          m.backend.Kind(),
		StorageProfileID: m.storageProfileID,
	}
	removedPhys, err := purger.PurgeWorkspace(ctx, b)
	if err != nil {
		return 0, err
	}

	removedMeta := false
	if err := m.registry.TransactFull(ctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, _ map[string]*WorkspaceSession) error {
		if _, exists := workspaces[wsID]; exists {
			delete(workspaces, wsID)
			removedMeta = true
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if removedPhys || removedMeta {
		return 1, nil
	}
	return 0, nil
}

// VerifyWorkspaceStorageAbsent independently verifies that zero physical
// storage artifacts and zero registry records/sessions remain for
// (tenantID, logicalWorkspaceID) (ADR 0062).
func (m *Manager) VerifyWorkspaceStorageAbsent(ctx context.Context, tenantID, logicalWorkspaceID string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 1, err
	}
	if err := instance.ValidateID(logicalWorkspaceID); err != nil {
		return 1, err
	}
	if tenantID == "" {
		return 1, fmt.Errorf("%w: tenant_id is required", instance.ErrInvalidSpec)
	}
	purger, ok := m.backend.(WorkspacePurger)
	if !ok {
		return 1, fmt.Errorf("%w: backend %q does not support verifiable physical purge", ErrMultiSlotUnsupported, m.backend.Kind())
	}

	physicalVol := DeriveComposableVolumeName(m.namespace, tenantID, logicalWorkspaceID)
	wsID := DeriveWorkspaceID(m.namespace, physicalVol)

	remaining := 0
	b := Binding{
		WorkspaceID:      wsID,
		Namespace:        m.namespace,
		VolumeName:       physicalVol,
		Backend:          m.backend.Kind(),
		StorageProfileID: m.storageProfileID,
	}
	present, err := purger.VerifyWorkspaceAbsent(ctx, b)
	if err != nil {
		return 1, err
	}
	if present {
		remaining++
	}
	for _, s := range m.registry.ListSessions() {
		if s.WorkspaceID == wsID {
			remaining++
		}
	}
	if _, exists := m.registry.GetWorkspace(wsID); exists {
		remaining++
	}
	return remaining, nil
}

func sessionSyntheticBinding(s WorkspaceSession) Binding {
	return Binding{
		InstanceID:              s.SessionID,
		WorkspaceID:             s.WorkspaceID,
		Namespace:               s.Namespace,
		VolumeName:              s.VolumeName,
		Backend:                 s.Backend,
		StorageProfileID:        s.StorageProfileID,
		FormatVersion:           s.FormatVersion,
		AttachmentID:            s.SessionID,
		Generation:              s.Generation,
		Fence:                   s.Fence,
		BaseRevision:            s.BaseRevision,
		BaseETag:                s.BaseETag,
		SnapshotDigest:          s.SnapshotDigest,
		MaterializationComplete: s.MaterializationComplete,
		WritePossible:           s.WritePossible,
	}
}

func randomSessionID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "sess-" + hex.EncodeToString(raw[:]), nil
}

// Ensure ErrSessionActiveMembers / ErrMultiSlotUnsupported are distinct sentinel errors.
var _ = errors.Is
