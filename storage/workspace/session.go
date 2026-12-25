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
	if err := m.checkProfileMatch(sess.Backend, sess.Namespace, sess.StorageProfileID); err != nil {
		return snapshot.RestoreStats{}, err
	}
	return snapBackend.RestoreWorkspace(ctx, sessionSyntheticBinding(sess), src)
}

// BackendKind returns the active storage backend kind managed by m.
func (m *Manager) BackendKind() BackendKind {
	return m.backend.Kind()
}

// SupportsMultiSlotSessions reports whether the active storage backend supports
// Phase 1 WorkspaceSession multi-slot sharing (docker_volume and posix only;
// s3 remains single-instance exclusive).
func (m *Manager) SupportsMultiSlotSessions() bool {
	kind := m.backend.Kind()
	return kind == BackendDockerVolume || kind == BackendPOSIX
}

// OpenSession acquires exclusive storage ownership of a server-derived physical
// workspace for a Composable WorkspaceSession on docker_volume or posix.
// S3 backends fail closed with ErrMultiSlotUnsupported before any container
// creation can occur (P0-01 Plan B).
func (m *Manager) OpenSession(ctx context.Context, logicalWorkspaceID, ownerSubject, tenantID string) (WorkspaceSession, error) {
	if err := instance.ValidateID(logicalWorkspaceID); err != nil {
		return WorkspaceSession{}, err
	}
	if tenantID == "" {
		return WorkspaceSession{}, fmt.Errorf("%w: tenant_id is required", instance.ErrInvalidSpec)
	}
	if !m.SupportsMultiSlotSessions() {
		return WorkspaceSession{}, fmt.Errorf("%w: backend %q keeps single-instance exclusive semantics in Phase 1", ErrMultiSlotUnsupported, m.backend.Kind())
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

		sess := &WorkspaceSession{
			SessionID:        sessID,
			WorkspaceID:      wsID,
			LogicalID:        logicalWorkspaceID,
			OwnerSubject:     ownerSubject,
			TenantID:         tenantID,
			Namespace:        m.namespace,
			VolumeName:       physicalVol,
			Backend:          m.backend.Kind(),
			StorageProfileID: m.storageProfileID,
			FormatVersion:    FormatVersionV1,
			Generation:       rec.Generation,
			Fence:            rec.Fence,
			State:            SessionActive,
			Members:          make(map[string]*SessionMember),
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		sessions[sessID] = sess
		created = *cloneSession(sess)
		return nil
	})
	if err != nil {
		return WorkspaceSession{}, err
	}
	return created, nil
}

// AttachSessionMember durably registers one Composable slot as a member of an
// active WorkspaceSession and produces its server-authoritative mount plan
// (including ReadOnly flag and session recovery labels).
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

	var synthetic Binding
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
		if _, dup := sess.Members[slotID]; dup {
			return fmt.Errorf("%w: slot %q is already a member of session %q", instance.ErrAlreadyExists, slotID, sessionID)
		}
		now := m.now()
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
		_ = m.detachSessionMemberLocked(context.WithoutCancel(ctx), sessionID, slotID)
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
		if rec, ok := workspaces[sess.WorkspaceID]; ok {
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

// CloseSession releases WorkspaceSession ownership ONLY if zero active,
// reserved, removing, or outcome_unknown members remain (P0-01 invariant 6).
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

	return m.registry.TransactFull(ctx, func(_ map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
		sess, exists := sessions[sessionID]
		if !exists {
			return nil
		}
		for _, mem := range sess.Members {
			if mem.State != MemberRemoved {
				return fmt.Errorf("%w: member %q (%s) is still %s", ErrSessionActiveMembers, mem.SlotID, mem.CapabilityID, mem.State)
			}
		}
		if rec, ok := workspaces[sess.WorkspaceID]; ok && rec.ActiveSessionID == sessionID {
			rec.ActiveSessionID = ""
			rec.LastDetachedAt = m.now()
		}
		delete(sessions, sessionID)
		return nil
	})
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
		InstanceID:       s.SessionID,
		WorkspaceID:      s.WorkspaceID,
		Namespace:        s.Namespace,
		VolumeName:       s.VolumeName,
		Backend:          s.Backend,
		StorageProfileID: s.StorageProfileID,
		FormatVersion:    s.FormatVersion,
		AttachmentID:     s.SessionID,
		Generation:       s.Generation,
		Fence:            s.Fence,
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
