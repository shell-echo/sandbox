package workspace

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/shell-echo/sandbox/internal/s3client"
)

const (
	registryFormatVersion   = 1
	registryFormatVersionV2 = 2
	maxRegistryFileSize     = 16 << 20
)

type registrySnapshot struct {
	Version    int                 `json:"version"`
	Bindings   []*Binding          `json:"bindings"`
	Workspaces []*WorkspaceRecord  `json:"workspaces"`
	Sessions   []*WorkspaceSession `json:"sessions,omitempty"`
}

// ErrRegistryNeedsRecovery is returned when a post-rename directory fsync
// failure leaves the workspace registry requiring startup/runtime recovery.
var ErrRegistryNeedsRecovery = errors.New("workspace registry requires recovery after post-commit durability error")

// Registry persists private workspace bindings, multi-slot workspace sessions,
// and workspace initialization records atomically with exclusive process-level
// locking and cross-record integrity verification on load.
type Registry struct {
	mu            sync.RWMutex
	path          string
	lockFile      *os.File
	needsRecovery bool
	bindings      map[string]*Binding
	workspaces    map[string]*WorkspaceRecord
	sessions      map[string]*WorkspaceSession
}

// NeedsRecovery reports whether a post-commit directory fsync failure occurred.
func (r *Registry) NeedsRecovery() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.needsRecovery
}

// RecoverDurability re-syncs the registry parent directory after a post-rename
// directory fsync failure and clears the recovery flag once durability succeeds.
func (r *Registry) RecoverDurability(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.needsRecovery {
		return nil
	}
	if r.path != "" {
		if err := syncRegistryDir(filepath.Dir(r.path)); err != nil {
			return err
		}
	}
	r.needsRecovery = false
	return nil
}

// ClearNeedsRecovery clears the post-commit recovery flag after recovery succeeds.
func (r *Registry) ClearNeedsRecovery() {
	r.mu.Lock()
	r.needsRecovery = false
	r.mu.Unlock()
}

// OpenRegistry opens (or creates on first write) a file-backed Registry.
// When path is empty, an ephemeral in-memory Registry is returned (for tests).
func OpenRegistry(path string) (*Registry, error) {
	r := &Registry{
		bindings:   make(map[string]*Binding),
		workspaces: make(map[string]*WorkspaceRecord),
		sessions:   make(map[string]*WorkspaceSession),
	}
	if strings.TrimSpace(path) == "" {
		return r, nil
	}
	cleanPath := filepath.Clean(path)
	lockFile, err := acquireFileLock(cleanPath + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock workspace registry: %w", err)
	}
	r.path = cleanPath
	r.lockFile = lockFile
	if err := r.load(); err != nil {
		_ = releaseFileLock(lockFile)
		return nil, err
	}
	return r, nil
}

// Close releases the exclusive process lock if file-backed.
func (r *Registry) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lockFile == nil {
		return nil
	}
	err := releaseFileLock(r.lockFile)
	r.lockFile = nil
	return err
}

// GetBinding returns a deep copy of the binding for instanceID.
func (r *Registry) GetBinding(instanceID string) (Binding, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.bindings[instanceID]
	if !ok {
		return Binding{}, false
	}
	return *cloneBinding(b), true
}

// GetWorkspace returns a copy of the workspace record for workspaceID.
func (r *Registry) GetWorkspace(workspaceID string) (WorkspaceRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	w, ok := r.workspaces[workspaceID]
	if !ok {
		return WorkspaceRecord{}, false
	}
	return *w, true
}

// ListBindings returns deterministic copies of all persisted bindings.
func (r *Registry) ListBindings() []Binding {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Binding, 0, len(r.bindings))
	for _, b := range r.bindings {
		out = append(out, *cloneBinding(b))
	}
	slices.SortFunc(out, func(a, b Binding) int { return strings.Compare(a.InstanceID, b.InstanceID) })
	return out
}

// ListWorkspaces returns deterministic copies of all persisted workspace records.
func (r *Registry) ListWorkspaces() []WorkspaceRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]WorkspaceRecord, 0, len(r.workspaces))
	for _, w := range r.workspaces {
		out = append(out, *w)
	}
	slices.SortFunc(out, func(a, b WorkspaceRecord) int { return strings.Compare(a.WorkspaceID, b.WorkspaceID) })
	return out
}

// GetSession returns a deep copy of the WorkspaceSession for sessionID.
func (r *Registry) GetSession(sessionID string) (WorkspaceSession, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.sessions[sessionID]
	if !ok {
		return WorkspaceSession{}, false
	}
	return *cloneSession(s), true
}

// ListSessions returns deterministic deep copies of all persisted sessions.
func (r *Registry) ListSessions() []WorkspaceSession {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]WorkspaceSession, 0, len(r.sessions))
	for _, s := range r.sessions {
		out = append(out, *cloneSession(s))
	}
	slices.SortFunc(out, func(a, b WorkspaceSession) int { return strings.Compare(a.SessionID, b.SessionID) })
	return out
}

// Transact executes fn under exclusive registry lock and atomically persists
// mutations to disk. If fn returns an error or persistence fails before rename,
// in-memory state is rolled back cleanly.
func (r *Registry) Transact(ctx context.Context, fn func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord) error) error {
	return r.transactFull(ctx, false, func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord, _ map[string]*WorkspaceSession) error {
		return fn(bindings, workspaces)
	})
}

// TransactIfHealthy behaves like Transact but atomically rejects mutations
// with ErrRegistryNeedsRecovery while the registry requires durability recovery.
func (r *Registry) TransactIfHealthy(ctx context.Context, fn func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord) error) error {
	return r.transactFull(ctx, true, func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord, _ map[string]*WorkspaceSession) error {
		return fn(bindings, workspaces)
	})
}

// TransactFull executes fn with access to bindings, workspaces, and multi-slot
// sessions under exclusive lock, validating all cross-record invariants before
// atomic persistence.
func (r *Registry) TransactFull(ctx context.Context, fn func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error) error {
	return r.transactFull(ctx, false, fn)
}

// TransactFullIfHealthy behaves like TransactFull but atomically rejects new
// allocations/attachments with ErrRegistryNeedsRecovery under the registry lock.
func (r *Registry) TransactFullIfHealthy(ctx context.Context, fn func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error) error {
	return r.transactFull(ctx, true, fn)
}

func (r *Registry) transactFull(ctx context.Context, requireHealthy bool, fn func(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if requireHealthy && r.needsRecovery {
		return ErrRegistryNeedsRecovery
	}

	prevBindings := cloneBindingsMap(r.bindings)
	prevWorkspaces := cloneWorkspacesMap(r.workspaces)
	prevSessions := cloneSessionsMap(r.sessions)

	if err := fn(r.bindings, r.workspaces, r.sessions); err != nil {
		r.bindings = prevBindings
		r.workspaces = prevWorkspaces
		r.sessions = prevSessions
		return err
	}
	if err := ValidateRegistrySnapshotWithSessions(r.bindings, r.workspaces, r.sessions); err != nil {
		r.bindings = prevBindings
		r.workspaces = prevWorkspaces
		r.sessions = prevSessions
		return fmt.Errorf("workspace registry invariant violation: %w", err)
	}
	if r.path == "" {
		return nil
	}
	committed, err := r.persist(ctx)
	if err != nil {
		if !committed {
			r.bindings = prevBindings
			r.workspaces = prevWorkspaces
			r.sessions = prevSessions
		} else {
			r.needsRecovery = true
		}
		return err
	}
	r.needsRecovery = false
	return nil
}

func (r *Registry) load() error {
	file, err := os.Open(r.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open workspace registry: %w", err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat workspace registry: %w", err)
	}
	if info.Size() > maxRegistryFileSize {
		return fmt.Errorf("workspace registry exceeds %d bytes", maxRegistryFileSize)
	}
	dec := json.NewDecoder(io.LimitReader(file, maxRegistryFileSize+1))
	dec.DisallowUnknownFields()
	var data registrySnapshot
	if err := dec.Decode(&data); err != nil {
		return fmt.Errorf("decode workspace registry: %w", err)
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return errors.New("workspace registry contains trailing JSON data")
	}
	if data.Version != registryFormatVersion && data.Version != registryFormatVersionV2 {
		return fmt.Errorf("unsupported workspace registry version %d", data.Version)
	}
	if data.Version == registryFormatVersion && len(data.Sessions) > 0 {
		return errors.New("workspace registry v1 snapshot must not contain sessions")
	}

	// First pass: load WorkspaceRecords and check duplicates.
	loadedWorkspaces := make(map[string]*WorkspaceRecord, len(data.Workspaces))
	for _, w := range data.Workspaces {
		if w == nil || w.WorkspaceID == "" {
			return errors.New("invalid persisted workspace record")
		}
		if _, dup := loadedWorkspaces[w.WorkspaceID]; dup {
			return fmt.Errorf("duplicate persisted workspace record %q", w.WorkspaceID)
		}
		cp := *w
		loadedWorkspaces[w.WorkspaceID] = &cp
	}

	// Second pass: load Bindings and check duplicates.
	loadedBindings := make(map[string]*Binding, len(data.Bindings))
	for _, b := range data.Bindings {
		if b == nil || b.InstanceID == "" {
			return errors.New("invalid persisted workspace binding")
		}
		if _, dup := loadedBindings[b.InstanceID]; dup {
			return fmt.Errorf("duplicate persisted workspace binding for %q", b.InstanceID)
		}
		loadedBindings[b.InstanceID] = cloneBinding(b)
	}

	// Third pass: load Sessions and check duplicates.
	loadedSessions := make(map[string]*WorkspaceSession, len(data.Sessions))
	for _, s := range data.Sessions {
		if s == nil || s.SessionID == "" {
			return errors.New("invalid persisted workspace session")
		}
		if _, dup := loadedSessions[s.SessionID]; dup {
			return fmt.Errorf("duplicate persisted workspace session %q", s.SessionID)
		}
		loadedSessions[s.SessionID] = cloneSession(s)
	}

	if err := ValidateRegistrySnapshotWithSessions(loadedBindings, loadedWorkspaces, loadedSessions); err != nil {
		return err
	}
	r.workspaces = loadedWorkspaces
	r.bindings = loadedBindings
	r.sessions = loadedSessions
	return nil
}

// ValidateRegistrySnapshot enforces full cross-record and state-machine
// invariants across persisted bindings and workspace records (P1-N5).
func ValidateRegistrySnapshot(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord) error {
	return ValidateRegistrySnapshotWithSessions(bindings, workspaces, nil)
}

// ValidateRegistrySnapshotWithSessions enforces all binding, workspace, and
// multi-slot WorkspaceSession invariants (including strict exclusivity between
// ActiveInstanceID and ActiveSessionID, and strict S3 session metadata checks).
func ValidateRegistrySnapshotWithSessions(bindings map[string]*Binding, workspaces map[string]*WorkspaceRecord, sessions map[string]*WorkspaceSession) error {
	for wsID, w := range workspaces {
		if w == nil || w.WorkspaceID == "" || w.WorkspaceID != wsID || w.Namespace == "" || !IsValidBackendKind(w.Backend) {
			return errors.New("invalid persisted workspace record")
		}
		if w.VolumeName != "" && DeriveWorkspaceID(w.Namespace, w.VolumeName) != w.WorkspaceID {
			return fmt.Errorf("persisted workspace record %q hash does not match namespace/volume", w.WorkspaceID)
		}
		if w.Backend == BackendS3 && w.Initialized {
			if w.LastCommitID == "" {
				return fmt.Errorf("initialized S3 workspace record %q is missing last_commit_id", w.WorkspaceID)
			}
			if w.LastETag != "" {
				if err := s3client.ValidateStrongETag(w.LastETag); err != nil {
					return fmt.Errorf("initialized S3 workspace record %q has invalid last_etag", w.WorkspaceID)
				}
			}
		}
		// Reverse pointer integrity: ActiveInstanceID and ActiveBindingID must be
		// both empty or both set, and ActiveInstanceID is strictly mutually
		// exclusive with ActiveSessionID (P0-01).
		if (w.ActiveInstanceID == "") != (w.ActiveBindingID == "") {
			return fmt.Errorf("workspace %q must have both active_instance_id and active_binding_id set or both empty", w.WorkspaceID)
		}
		if w.ActiveInstanceID != "" && w.ActiveSessionID != "" {
			return fmt.Errorf("workspace %q cannot simultaneously have active_instance_id %q and active_session_id %q", w.WorkspaceID, w.ActiveInstanceID, w.ActiveSessionID)
		}
		if w.ActiveInstanceID != "" {
			b, exists := bindings[w.ActiveInstanceID]
			if !exists {
				return fmt.Errorf("workspace %q active_instance_id %q points to missing binding", w.WorkspaceID, w.ActiveInstanceID)
			}
			if b.WorkspaceID != w.WorkspaceID || b.AttachmentID != w.ActiveBindingID || b.State == BindingDetached {
				return fmt.Errorf("workspace %q active pointer disagrees with binding %q", w.WorkspaceID, w.ActiveInstanceID)
			}
			if b.State != BindingQuarantined && (b.Generation != w.Generation || b.Fence != w.Fence) {
				return fmt.Errorf("workspace %q generation/fence (%d/%d) disagrees with binding %q (%d/%d)",
					w.WorkspaceID, w.Generation, w.Fence, b.InstanceID, b.Generation, b.Fence)
			}
		}
		if w.ActiveSessionID != "" {
			s, exists := sessions[w.ActiveSessionID]
			if !exists {
				return fmt.Errorf("workspace %q active_session_id %q points to missing session", w.WorkspaceID, w.ActiveSessionID)
			}
			if s.WorkspaceID != w.WorkspaceID || s.State == SessionReleased {
				return fmt.Errorf("workspace %q active_session_id %q disagrees with session state", w.WorkspaceID, w.ActiveSessionID)
			}
			if s.State != SessionQuarantined && (s.Generation != w.Generation || s.Fence != w.Fence) {
				return fmt.Errorf("workspace %q generation/fence (%d/%d) disagrees with session %q (%d/%d)",
					w.WorkspaceID, w.Generation, w.Fence, s.SessionID, s.Generation, s.Fence)
			}
		}
	}

	activeByWorkspace := make(map[string]string)
	for instID, b := range bindings {
		if b == nil || b.InstanceID == "" || b.InstanceID != instID || b.WorkspaceID == "" || b.AttachmentID == "" {
			return errors.New("invalid persisted workspace binding")
		}
		if !IsValidBackendKind(b.Backend) || !IsValidBindingState(b.State) || b.FormatVersion != FormatVersionV1 {
			return fmt.Errorf("persisted binding %q has invalid backend/state/format", b.InstanceID)
		}
		if b.VolumeName != "" && b.Namespace != "" && !strings.HasPrefix(b.WorkspaceID, "unknown-") {
			if DeriveWorkspaceID(b.Namespace, b.VolumeName) != b.WorkspaceID {
				return fmt.Errorf("persisted binding %q workspace hash mismatch", b.InstanceID)
			}
		}
		// Full state × flag × PendingCommit consistency matrix (P1-T1).
		// Protected states (Conflict, Fenced, Quarantined) preserve abnormal
		// forensic flags so quarantining/fencing transitions never fail validation.
		switch b.State {
		case BindingReserved, BindingHydrating, BindingRestoreFailed:
			if b.MaterializationComplete || b.WritePossible || b.PendingCommit != nil {
				return fmt.Errorf("binding %q in state %s requires MaterializationComplete=false, WritePossible=false, and no pending_commit", b.InstanceID, b.State)
			}
		case BindingPrepared:
			if !b.MaterializationComplete || b.WritePossible || b.PendingCommit != nil {
				return fmt.Errorf("binding %q in state prepared requires MaterializationComplete=true, WritePossible=false, and no pending_commit", b.InstanceID)
			}
		case BindingActive, BindingOutcomeUnknown:
			if !b.MaterializationComplete || !b.WritePossible || b.PendingCommit != nil {
				return fmt.Errorf("binding %q in state %s requires MaterializationComplete=true, WritePossible=true, and no pending_commit", b.InstanceID, b.State)
			}
		case BindingQuiesced, BindingCommitting, BindingCommitPending:
			if !b.MaterializationComplete || !b.WritePossible {
				return fmt.Errorf("binding %q in state %s requires MaterializationComplete=true and WritePossible=true", b.InstanceID, b.State)
			}
		case BindingCommitted:
			if !b.MaterializationComplete || b.WritePossible || b.PendingCommit != nil {
				return fmt.Errorf("binding %q in state committed requires MaterializationComplete=true, WritePossible=false, and no pending_commit", b.InstanceID)
			}
		case BindingDetached:
			if b.WritePossible || b.PendingCommit != nil {
				return fmt.Errorf("binding %q in state detached requires WritePossible=false and no pending_commit", b.InstanceID)
			}
		}
		if b.PendingCommit != nil {
			if b.Backend != BackendS3 {
				return fmt.Errorf("binding %q with non-S3 backend %s must not carry pending_commit", b.InstanceID, b.Backend)
			}
			pc := b.PendingCommit
			if pc.CommitID == "" || strings.ContainsAny(pc.CommitID, "/\\\x00.") ||
				pc.ManifestKey == "" || strings.Contains(pc.ManifestKey, "..") || strings.Contains(pc.ManifestKey, "//") ||
				!isValidSHA256Prefixed(pc.ArchiveDigest) {
				return fmt.Errorf("binding %q has malformed pending_commit", b.InstanceID)
			}
			expectedSuffix := DeriveScopeHash(b.Namespace) + "/" + b.WorkspaceID + "/manifests/" + pc.CommitID + ".json"
			if pc.ManifestKey != expectedSuffix && !strings.HasSuffix(pc.ManifestKey, "/"+expectedSuffix) {
				return fmt.Errorf("binding %q pending_commit manifest_key is outside workspace scope", b.InstanceID)
			}
			if pc.ExpectedBaseETag != "" {
				if err := s3client.ValidateStrongETag(pc.ExpectedBaseETag); err != nil {
					return fmt.Errorf("binding %q pending_commit has invalid expected_base_etag", b.InstanceID)
				}
			}
			if pc.ExpectedBaseETag != b.BaseETag {
				return fmt.Errorf("binding %q pending_commit expected_base_etag disagrees with binding base_etag", b.InstanceID)
			}
		}
		if b.State != BindingDetached && b.State != BindingQuarantined {
			rec, hasWS := workspaces[b.WorkspaceID]
			if !hasWS {
				return fmt.Errorf("persisted binding %q references missing workspace record %q", b.InstanceID, b.WorkspaceID)
			}
			if rec.Backend != b.Backend || rec.Namespace != b.Namespace || rec.StorageProfileID != b.StorageProfileID {
				return fmt.Errorf("persisted binding %q conflicts with workspace record %q backend/namespace/profile", b.InstanceID, b.WorkspaceID)
			}
			if rec.Generation != b.Generation || rec.Fence != b.Fence {
				return fmt.Errorf("persisted binding %q generation/fence (%d/%d) disagrees with workspace record %q (%d/%d)",
					b.InstanceID, b.Generation, b.Fence, b.WorkspaceID, rec.Generation, rec.Fence)
			}
			if prevInst, exists := activeByWorkspace[b.WorkspaceID]; exists {
				return fmt.Errorf("workspace %q has multiple active bindings (%q and %q)", b.WorkspaceID, prevInst, b.InstanceID)
			}
			activeByWorkspace[b.WorkspaceID] = b.InstanceID
			if rec.ActiveInstanceID != b.InstanceID || rec.ActiveBindingID != b.AttachmentID {
				return fmt.Errorf("workspace %q active pointer (%q/%q) disagrees with binding (%q/%q)",
					b.WorkspaceID, rec.ActiveInstanceID, rec.ActiveBindingID, b.InstanceID, b.AttachmentID)
			}
		}
	}

	activeSessionByWorkspace := make(map[string]string)
	for sessID, s := range sessions {
		if s == nil || s.SessionID == "" || s.SessionID != sessID || s.WorkspaceID == "" || s.Namespace == "" || s.VolumeName == "" || s.TenantID == "" {
			return errors.New("invalid persisted workspace session")
		}
		if !IsValidBackendKind(s.Backend) {
			return fmt.Errorf("persisted session %q uses unsupported multi-slot backend %q", s.SessionID, s.Backend)
		}
		if !IsValidSessionState(s.State) || s.FormatVersion != FormatVersionV1 {
			return fmt.Errorf("persisted session %q has invalid state/format", s.SessionID)
		}
		if s.SyncState != "" && !IsValidSyncState(s.SyncState) {
			return fmt.Errorf("persisted session %q has invalid sync_state %q", s.SessionID, s.SyncState)
		}
		if DeriveWorkspaceID(s.Namespace, s.VolumeName) != s.WorkspaceID {
			return fmt.Errorf("persisted session %q workspace hash mismatch", s.SessionID)
		}
		if s.BaseETag != "" {
			if err := s3client.ValidateStrongETag(s.BaseETag); err != nil {
				return fmt.Errorf("persisted session %q has invalid base_etag", s.SessionID)
			}
		}
		if s.SnapshotDigest != "" && !isValidSHA256Prefixed(s.SnapshotDigest) {
			return fmt.Errorf("persisted session %q has invalid snapshot_digest", s.SessionID)
		}
		if s.ChunkManifestID != "" {
			if len(s.ChunkManifestID) > 128 || strings.ContainsAny(s.ChunkManifestID, "/\\\x00") || strings.Contains(s.ChunkManifestID, "..") {
				return fmt.Errorf("persisted session %q has invalid chunk_manifest_id", s.SessionID)
			}
		}
		if s.PendingCommit != nil {
			if s.Backend != BackendS3 {
				return fmt.Errorf("persisted session %q with non-S3 backend %s must not carry pending_commit", s.SessionID, s.Backend)
			}
			pc := s.PendingCommit
			if pc.CommitID == "" || strings.ContainsAny(pc.CommitID, "/\\\x00.") ||
				pc.ManifestKey == "" || strings.Contains(pc.ManifestKey, "..") || strings.Contains(pc.ManifestKey, "//") ||
				!isValidSHA256Prefixed(pc.ArchiveDigest) {
				return fmt.Errorf("persisted session %q has malformed pending_commit", s.SessionID)
			}
			expectedSuffix := DeriveScopeHash(s.Namespace) + "/" + s.WorkspaceID + "/manifests/" + pc.CommitID + ".json"
			if pc.ManifestKey != expectedSuffix && !strings.HasSuffix(pc.ManifestKey, "/"+expectedSuffix) {
				return fmt.Errorf("persisted session %q pending_commit manifest_key is outside workspace scope", s.SessionID)
			}
			if pc.ExpectedBaseETag != "" {
				if err := s3client.ValidateStrongETag(pc.ExpectedBaseETag); err != nil {
					return fmt.Errorf("persisted session %q pending_commit has invalid expected_base_etag", s.SessionID)
				}
			}
			if pc.ExpectedBaseETag != s.BaseETag {
				return fmt.Errorf("persisted session %q pending_commit expected_base_etag disagrees with session base_etag", s.SessionID)
			}
		}
		if s.Backend == BackendS3 {
			switch s.State {
			case SessionHydrating:
				if s.MaterializationComplete || s.WritePossible || s.PendingCommit != nil {
					return fmt.Errorf("s3 session %q in state hydrating requires MaterializationComplete=false, WritePossible=false, and no pending_commit", s.SessionID)
				}
			case SessionActive, SessionDraining:
				if s.SyncState != SyncStateConflict && s.SyncState != SyncStateFenced && s.SyncState != SyncStateQuarantined {
					if !s.MaterializationComplete {
						return fmt.Errorf("s3 session %q in state %s requires MaterializationComplete=true", s.SessionID, s.State)
					}
					if (s.PendingCommit != nil || s.SyncState == SyncStateCommitPending) && !s.WritePossible {
						return fmt.Errorf("s3 session %q with pending commit requires WritePossible=true", s.SessionID)
					}
				}
			case SessionReleased:
				if s.WritePossible || s.PendingCommit != nil {
					return fmt.Errorf("released s3 session %q requires WritePossible=false and no pending_commit", s.SessionID)
				}
			}
		}
		for memberKey, mem := range s.Members {
			if mem == nil || mem.SlotID == "" || mem.SlotID != memberKey || mem.CapabilityID == "" || mem.SlotGeneration == 0 || !IsValidSessionMemberState(mem.State) {
				return fmt.Errorf("persisted session %q has invalid member %q", s.SessionID, memberKey)
			}
			if s.State == SessionReleased && mem.State != MemberRemoved {
				return fmt.Errorf("released session %q still has non-removed member %q (%s)", s.SessionID, mem.SlotID, mem.State)
			}
		}
		if s.State != SessionReleased && s.State != SessionQuarantined {
			rec, hasWS := workspaces[s.WorkspaceID]
			if !hasWS {
				return fmt.Errorf("persisted session %q references missing workspace record %q", s.SessionID, s.WorkspaceID)
			}
			if rec.Backend != s.Backend || rec.Namespace != s.Namespace || rec.StorageProfileID != s.StorageProfileID {
				return fmt.Errorf("persisted session %q conflicts with workspace record %q backend/namespace/profile", s.SessionID, s.WorkspaceID)
			}
			if rec.Generation != s.Generation || rec.Fence != s.Fence {
				return fmt.Errorf("persisted session %q generation/fence (%d/%d) disagrees with workspace record %q (%d/%d)",
					s.SessionID, s.Generation, s.Fence, s.WorkspaceID, rec.Generation, rec.Fence)
			}
			if prevSess, exists := activeSessionByWorkspace[s.WorkspaceID]; exists {
				return fmt.Errorf("workspace %q has multiple active sessions (%q and %q)", s.WorkspaceID, prevSess, s.SessionID)
			}
			activeSessionByWorkspace[s.WorkspaceID] = s.SessionID
			if rec.ActiveSessionID != s.SessionID || rec.ActiveInstanceID != "" {
				return fmt.Errorf("workspace %q active owner disagrees with session %q", s.WorkspaceID, s.SessionID)
			}
		}
	}
	return nil
}

func isValidSHA256Prefixed(v string) bool {
	if len(v) != 71 || !strings.HasPrefix(v, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(v, "sha256:"))
	return err == nil
}

func (r *Registry) persist(ctx context.Context) (committed bool, result error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, fmt.Errorf("create workspace registry directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".workspace-bindings-*.tmp")
	if err != nil {
		return false, fmt.Errorf("create workspace registry temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("chmod workspace registry temp file: %w", err)
	}

	bindings := make([]*Binding, 0, len(r.bindings))
	for _, b := range r.bindings {
		bindings = append(bindings, cloneBinding(b))
	}
	slices.SortFunc(bindings, func(a, b *Binding) int { return strings.Compare(a.InstanceID, b.InstanceID) })

	workspaces := make([]*WorkspaceRecord, 0, len(r.workspaces))
	for _, w := range r.workspaces {
		cp := *w
		workspaces = append(workspaces, &cp)
	}
	slices.SortFunc(workspaces, func(a, b *WorkspaceRecord) int { return strings.Compare(a.WorkspaceID, b.WorkspaceID) })

	sessions := make([]*WorkspaceSession, 0, len(r.sessions))
	for _, s := range r.sessions {
		sessions = append(sessions, cloneSession(s))
	}
	slices.SortFunc(sessions, func(a, b *WorkspaceSession) int { return strings.Compare(a.SessionID, b.SessionID) })

	formatVer := registryFormatVersion
	if len(sessions) > 0 {
		formatVer = registryFormatVersionV2
	}

	enc := json.NewEncoder(tmp)
	if err := enc.Encode(registrySnapshot{
		Version:    formatVer,
		Bindings:   bindings,
		Workspaces: workspaces,
		Sessions:   sessions,
	}); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("encode workspace registry: %w", err)
	}
	info, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("stat workspace registry temp file: %w", err)
	}
	if info.Size() > maxRegistryFileSize {
		_ = tmp.Close()
		return false, fmt.Errorf("workspace registry exceeds %d bytes", maxRegistryFileSize)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("sync workspace registry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close workspace registry: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := os.Rename(tmpPath, r.path); err != nil {
		return false, fmt.Errorf("replace workspace registry: %w", err)
	}
	committed = true

	if err := syncRegistryDir(dir); err != nil {
		return true, err
	}
	return true, nil
}

func syncRegistryDir(dir string) error {
	dirFile, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open workspace registry directory: %w", err)
	}
	syncErr := dirFile.Sync()
	closeErr := dirFile.Close()
	if syncErr != nil || closeErr != nil {
		return fmt.Errorf("sync workspace registry directory: %w", errors.Join(syncErr, closeErr))
	}
	return nil
}

func cloneBinding(in *Binding) *Binding {
	cp := *in
	if in.PendingCommit != nil {
		pc := *in.PendingCommit
		cp.PendingCommit = &pc
	}
	return &cp
}

func cloneBindingsMap(in map[string]*Binding) map[string]*Binding {
	out := make(map[string]*Binding, len(in))
	for k, v := range in {
		out[k] = cloneBinding(v)
	}
	return out
}

func cloneWorkspacesMap(in map[string]*WorkspaceRecord) map[string]*WorkspaceRecord {
	out := make(map[string]*WorkspaceRecord, len(in))
	for k, v := range in {
		cp := *v
		out[k] = &cp
	}
	return out
}

func cloneSession(in *WorkspaceSession) *WorkspaceSession {
	if in == nil {
		return nil
	}
	cp := *in
	if in.PendingCommit != nil {
		pc := *in.PendingCommit
		cp.PendingCommit = &pc
	}
	if in.LastFlushedAt != nil {
		ts := *in.LastFlushedAt
		cp.LastFlushedAt = &ts
	}
	cp.Members = make(map[string]*SessionMember, len(in.Members))
	for k, v := range in.Members {
		if v != nil {
			mv := *v
			cp.Members[k] = &mv
		}
	}
	return &cp
}

func cloneSessionsMap(in map[string]*WorkspaceSession) map[string]*WorkspaceSession {
	out := make(map[string]*WorkspaceSession, len(in))
	for k, v := range in {
		out[k] = cloneSession(v)
	}
	return out
}
