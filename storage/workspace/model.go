// Package workspace coordinates Local /instances persistent workspace storage
// across pluggable backends (docker_volume, posix, s3) with durable Binding
// state, exclusive single-writer ownership, storage profile identity checks,
// and persistence barriers on removal.
package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

const (
	// FormatVersionV1 is the persisted binding and recovery label format version.
	FormatVersionV1 uint32 = 1

	// Private Docker recovery labels (never host paths, S3 endpoints, or secrets).
	LabelBindingID  = "io.github.shell-echo.sandbox.workspace.binding-id"
	LabelBackend    = "io.github.shell-echo.sandbox.workspace.backend"
	LabelKeyHash    = "io.github.shell-echo.sandbox.workspace.key-hash"
	LabelGeneration = "io.github.shell-echo.sandbox.workspace.generation"
	LabelFormat     = "io.github.shell-echo.sandbox.workspace.format"
)

// BackendKind identifies the immutable storage backend bound to a workspace.
type BackendKind string

const (
	BackendDockerVolume BackendKind = "docker_volume"
	BackendPOSIX        BackendKind = "posix"
	BackendS3           BackendKind = "s3"
)

// BindingState is the internal durability state machine of a workspace binding.
// It is persisted privately and never merged into the public Instance.State API.
type BindingState string

const (
	BindingReserved       BindingState = "reserved"
	BindingHydrating      BindingState = "hydrating"
	BindingPrepared       BindingState = "prepared"
	BindingActive         BindingState = "active"
	BindingQuiesced       BindingState = "quiesced"
	BindingCommitting     BindingState = "committing"
	BindingCommitted      BindingState = "committed"
	BindingDetached       BindingState = "detached"
	BindingRestoreFailed  BindingState = "restore_failed"
	BindingOutcomeUnknown BindingState = "outcome_unknown"
	BindingCommitPending  BindingState = "commit_pending"
	BindingConflict       BindingState = "conflict"
	BindingFenced         BindingState = "fenced"
	BindingQuarantined    BindingState = "quarantined"
)

// IsValidBindingState reports whether s is a known persisted binding state.
func IsValidBindingState(s BindingState) bool {
	switch s {
	case BindingReserved, BindingHydrating, BindingPrepared, BindingActive,
		BindingQuiesced, BindingCommitting, BindingCommitted, BindingDetached,
		BindingRestoreFailed, BindingOutcomeUnknown, BindingCommitPending,
		BindingConflict, BindingFenced, BindingQuarantined:
		return true
	default:
		return false
	}
}

// IsValidBackendKind reports whether k is a known workspace backend kind.
func IsValidBackendKind(k BackendKind) bool {
	switch k {
	case BackendDockerVolume, BackendPOSIX, BackendS3:
		return true
	default:
		return false
	}
}

var (
	// ErrConflict indicates a remote CAS/HEAD divergence during commit.
	ErrConflict = errors.New("workspace remote head conflict")
	// ErrQuarantined indicates local evidence or mount integrity cannot be trusted.
	ErrQuarantined = errors.New("workspace binding is quarantined")
	// ErrConfigDrift indicates a persisted binding belongs to a different backend,
	// namespace, or physical storage profile identity.
	ErrConfigDrift = errors.New("workspace backend or storage profile configuration drift")
	// ErrRemoteMissing indicates a previously initialized or observed workspace
	// lost its remote HEAD.
	ErrRemoteMissing = errors.New("initialized remote workspace head is missing")
	// ErrMultiSlotUnsupported indicates the active workspace storage backend
	// (e.g., s3 in Phase 1) does not support multi-slot WorkspaceSession sharing.
	ErrMultiSlotUnsupported = errors.New("workspace storage backend does not support multi-slot session sharing")
	// ErrSessionActiveMembers indicates a WorkspaceSession cannot be released
	// while any slot member is still active, removing, or in outcome_unknown.
	ErrSessionActiveMembers = errors.New("workspace session still has active or unknown-state members")
)

// SessionState tracks durable storage ownership of a Local Workspace Session
// shared across multiple Composable capability slots (P0-01).
type SessionState string

const (
	SessionHydrating   SessionState = "hydrating"
	SessionActive      SessionState = "active"
	SessionDraining    SessionState = "draining"
	SessionReleased    SessionState = "released"
	SessionQuarantined SessionState = "quarantined"
)

// IsValidSessionState reports whether s is a known WorkspaceSession state.
func IsValidSessionState(s SessionState) bool {
	switch s {
	case SessionHydrating, SessionActive, SessionDraining, SessionReleased, SessionQuarantined:
		return true
	default:
		return false
	}
}

// SyncState reports the durability/synchronization state of a workspace session
// or observed workspace storage attachment.
type SyncState string

const (
	SyncStateLocalOnly     SyncState = "local_only"
	SyncStateHydrated      SyncState = "hydrated"
	SyncStateSyncing       SyncState = "syncing"
	SyncStateCommitted     SyncState = "committed"
	SyncStateCommitPending SyncState = "commit_pending"
	SyncStateConflict      SyncState = "conflict"
	SyncStateFenced        SyncState = "fenced"
	SyncStateQuarantined   SyncState = "quarantined"
)

// IsValidSyncState reports whether s is a known SyncState value.
func IsValidSyncState(s SyncState) bool {
	switch s {
	case SyncStateLocalOnly, SyncStateHydrated, SyncStateSyncing,
		SyncStateCommitted, SyncStateCommitPending, SyncStateConflict,
		SyncStateFenced, SyncStateQuarantined:
		return true
	default:
		return false
	}
}

// SessionMemberState tracks one Composable slot's membership in a WorkspaceSession.
type SessionMemberState string

const (
	MemberReserved       SessionMemberState = "reserved"
	MemberActive         SessionMemberState = "active"
	MemberRemoving       SessionMemberState = "removing"
	MemberRemoved        SessionMemberState = "removed"
	MemberOutcomeUnknown SessionMemberState = "outcome_unknown"
)

// IsValidSessionMemberState reports whether s is a known member state.
func IsValidSessionMemberState(s SessionMemberState) bool {
	switch s {
	case MemberReserved, MemberActive, MemberRemoving, MemberRemoved, MemberOutcomeUnknown:
		return true
	default:
		return false
	}
}

// SessionMember records durable per-slot attachment state and mount verification
// evidence inside a WorkspaceSession.
type SessionMember struct {
	SlotID                string             `json:"slot_id"`
	CapabilityID          string             `json:"capability_id"`
	SlotGeneration        uint64             `json:"slot_generation"`
	ReadOnly              bool               `json:"read_only,omitempty"`
	State                 SessionMemberState `json:"state"`
	MountEvidenceVerified bool               `json:"mount_evidence_verified"`
	UpdatedAt             time.Time          `json:"updated_at"`
}

// WorkspaceSession owns storage access for a multi-slot Composable Workspace on
// docker_volume, posix, or multi-slot s3 backends. At most one active owner
// (ActiveInstanceID XOR ActiveSessionID) may hold a physical WorkspaceRecord at
// any time.
type WorkspaceSession struct {
	SessionID               string                    `json:"session_id"`
	WorkspaceID             string                    `json:"workspace_id"`
	LogicalID               string                    `json:"logical_id"`
	OwnerSubject            string                    `json:"owner_subject,omitempty"`
	TenantID                string                    `json:"tenant_id"`
	Namespace               string                    `json:"namespace"`
	VolumeName              string                    `json:"volume_name"`
	Backend                 BackendKind               `json:"backend"`
	StorageProfileID        string                    `json:"storage_profile_id"`
	FormatVersion           uint32                    `json:"format_version"`
	Generation              uint64                    `json:"generation"`
	Fence                   uint64                    `json:"fence"`
	State                   SessionState              `json:"state"`
	BaseRevision            string                    `json:"base_revision,omitempty"`
	BaseETag                string                    `json:"base_etag,omitempty"`
	SnapshotDigest          string                    `json:"snapshot_digest,omitempty"`
	MaterializationComplete bool                      `json:"materialization_complete,omitempty"`
	WritePossible           bool                      `json:"write_possible,omitempty"`
	PendingCommit           *PendingCommit            `json:"pending_commit,omitempty"`
	ChunkManifestID         string                    `json:"chunk_manifest_id,omitempty"`
	LastFlushedAt           *time.Time                `json:"last_flushed_at,omitempty"`
	SyncState               SyncState                 `json:"sync_state,omitempty"`
	Members                 map[string]*SessionMember `json:"members"`
	CreatedAt               time.Time                 `json:"created_at"`
	UpdatedAt               time.Time                 `json:"updated_at"`
}

// RecoveryLabels builds the non-sensitive Docker recovery labels for members of s.
func (s WorkspaceSession) RecoveryLabels() map[string]string {
	return map[string]string{
		LabelBindingID:  s.SessionID,
		LabelBackend:    string(s.Backend),
		LabelKeyHash:    s.WorkspaceID,
		LabelGeneration: strconv.FormatUint(s.Generation, 10),
		LabelFormat:     strconv.FormatUint(uint64(s.FormatVersion), 10),
	}
}

// PendingCommit durably records an in-flight commit identity BEFORE the remote
// HEAD conditional write so process crashes or lost replies can idempotently
// reconcile whether our own commit landed instead of misclassifying as Conflict.
type PendingCommit struct {
	CommitID         string `json:"commit_id"`
	ArchiveDigest    string `json:"archive_digest"`
	ManifestKey      string `json:"manifest_key"`
	ExpectedBaseETag string `json:"expected_base_etag,omitempty"`
}

// Binding records private per-instance workspace attachment durability metadata.
type Binding struct {
	InstanceID              string         `json:"instance_id"`
	WorkspaceID             string         `json:"workspace_id"`
	Namespace               string         `json:"namespace"`
	VolumeName              string         `json:"volume_name"`
	Backend                 BackendKind    `json:"backend"`
	StorageProfileID        string         `json:"storage_profile_id"`
	FormatVersion           uint32         `json:"format_version"`
	AttachmentID            string         `json:"attachment_id"`
	Generation              uint64         `json:"generation"`
	Fence                   uint64         `json:"fence"`
	BaseRevision            string         `json:"base_revision,omitempty"`
	BaseETag                string         `json:"base_etag,omitempty"`
	State                   BindingState   `json:"state"`
	CommitID                string         `json:"commit_id,omitempty"`
	SnapshotDigest          string         `json:"snapshot_digest,omitempty"`
	MaterializationComplete bool           `json:"materialization_complete"`
	WritePossible           bool           `json:"write_possible"`
	LegacyAdopted           bool           `json:"legacy_adopted,omitempty"`
	PendingCommit           *PendingCommit `json:"pending_commit,omitempty"`
	UpdatedAt               time.Time      `json:"updated_at"`
}

// RecoveryLabels builds the complete set of non-sensitive Docker recovery labels for b.
func (b Binding) RecoveryLabels() map[string]string {
	return map[string]string{
		LabelBindingID:  b.AttachmentID,
		LabelBackend:    string(b.Backend),
		LabelKeyHash:    b.WorkspaceID,
		LabelGeneration: strconv.FormatUint(b.Generation, 10),
		LabelFormat:     strconv.FormatUint(uint64(b.FormatVersion), 10),
	}
}

// WorkspaceRecord tracks durable per-workspace ownership, physical storage
// profile identity, and initialization/observation evidence.
type WorkspaceRecord struct {
	WorkspaceID      string      `json:"workspace_id"`
	Namespace        string      `json:"namespace"`
	VolumeName       string      `json:"volume_name,omitempty"`
	Backend          BackendKind `json:"backend"`
	StorageProfileID string      `json:"storage_profile_id"`
	Initialized      bool        `json:"initialized"`
	RemoteObserved   bool        `json:"remote_observed,omitempty"`
	LastCommitID     string      `json:"last_commit_id,omitempty"`
	LastETag         string      `json:"last_etag,omitempty"`
	ActiveInstanceID string      `json:"active_instance_id,omitempty"`
	ActiveBindingID  string      `json:"active_binding_id,omitempty"`
	ActiveSessionID  string      `json:"active_session_id,omitempty"`
	Generation       uint64      `json:"generation"`
	Fence            uint64      `json:"fence"`
	CreatedAt        time.Time   `json:"created_at"`
	LastAttachedAt   time.Time   `json:"last_attached_at"`
	LastDetachedAt   time.Time   `json:"last_detached_at,omitempty"`
}

// HydrateHooks provides durable checkpoint callbacks during Hydrate.
type HydrateHooks struct {
	// MarkRemoteObserved durably records that a remote HEAD exists for this
	// workspace before extraction completes (preventing a subsequent 404 from
	// initializing an empty workspace).
	MarkRemoteObserved func(ctx context.Context) error
}

// CommitHooks provides durable checkpoint callbacks during Commit.
type CommitHooks struct {
	// PersistPendingCommit durably records the commit identity before updating
	// the remote manifest/HEAD so restarts can idempotently confirm the commit.
	PersistPendingCommit func(ctx context.Context, pending PendingCommit) error
}

// Backend implements backend-specific mount preparation, hydration, commit, and cleanup.
type Backend interface {
	Kind() BackendKind
	// StorageProfileID returns a non-sensitive deterministic fingerprint of the
	// physical storage domain (endpoint/bucket/region/prefix or POSIX root/storage ID).
	// Secret keys must never be included so credential rotation preserves identity.
	StorageProfileID() string
	PrepareMount(ctx context.Context, binding Binding) (instance.WorkspaceMountPlan, error)
	ValidateMountEvidence(ctx context.Context, binding Binding, evidence instance.WorkspaceMountEvidence) error
	Hydrate(ctx context.Context, binding *Binding, record *WorkspaceRecord, hooks HydrateHooks) error
	Commit(ctx context.Context, binding *Binding, record *WorkspaceRecord, hooks CommitHooks) error
	CleanupOnAbort(ctx context.Context, binding Binding) error
	CleanupAfterRemove(ctx context.Context, binding Binding) error
}

// WorkspacePurger is a focused optional capability implemented by workspace
// storage backends that support verifiable physical deletion and independent
// post-delete absence verification (ADR 0062).
type WorkspacePurger interface {
	PurgeWorkspace(ctx context.Context, binding Binding) (removed bool, err error)
	VerifyWorkspaceAbsent(ctx context.Context, binding Binding) (present bool, err error)
}

// DeriveWorkspaceID computes a fixed-length 64-hex workspace identifier using
// versioned length-prefixed encoding of namespace and volume.
func DeriveWorkspaceID(namespace, volumeName string) string {
	encoded := fmt.Sprintf("v1:%d:%s:%d:%s", len(namespace), namespace, len(volumeName), volumeName)
	sum := sha256.Sum256([]byte(encoded))
	return hex.EncodeToString(sum[:])
}

// DeriveScopeHash computes a fixed-length 64-hex directory/key segment for namespace.
func DeriveScopeHash(namespace string) string {
	encoded := fmt.Sprintf("v1-scope:%d:%s", len(namespace), namespace)
	sum := sha256.Sum256([]byte(encoded))
	return hex.EncodeToString(sum[:])
}

// DeriveStorageProfileID computes a non-sensitive deterministic fingerprint of
// the backend's physical storage target (excluding secrets).
func DeriveStorageProfileID(backend BackendKind, parts ...string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "profile-v1:%d:%s", len(backend), backend)
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, ":%d:%s", len(p), p)
	}
	return "prof-" + hex.EncodeToString(h.Sum(nil))[:32]
}

// DeriveComposableVolumeName computes a deterministic, server-controlled
// physical volume identifier (39 chars, <= 64-char Docker limit) bound to the
// controller namespace, tenant, and logical Composable workspace ID so callers
// cannot specify arbitrary physical Docker volumes or hijack another tenant's data.
func DeriveComposableVolumeName(namespace, tenantID, logicalWorkspaceID string) string {
	encoded := fmt.Sprintf("composable-v1:%d:%s:%d:%s:%d:%s",
		len(namespace), namespace, len(tenantID), tenantID, len(logicalWorkspaceID), logicalWorkspaceID)
	sum := sha256.Sum256([]byte(encoded))
	return "sbx-ws-" + hex.EncodeToString(sum[:16])
}
