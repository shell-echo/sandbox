package composable

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
)

var (
	// ErrSnapshotExpired indicates a snapshot passed its retention TTL and
	// cannot be restored.
	ErrSnapshotExpired = errors.New("workspace snapshot has expired")
	// ErrRollbackUnauthorized indicates the calling principal (e.g. an autonomous
	// agent when ForbidAgentRollback is active) is not permitted to trigger a
	// workspace rollback.
	ErrRollbackUnauthorized = errors.New("workspace snapshot rollback is not authorized for this actor")
)

// ActorType classifies who initiated a control-plane or workspace action so
// audit trails and Agent Harnesses can separate human steering from autonomous
// agent tool calls (ADR 0058).
type ActorType string

const (
	ActorHuman  ActorType = "human"
	ActorAgent  ActorType = "agent"
	ActorSystem ActorType = "system"
)

// SnapshotAuditAction enumerates immutable state-boundary lifecycle events.
type SnapshotAuditAction string

const (
	SnapshotAuditCreate          SnapshotAuditAction = "create"
	SnapshotAuditRestoreRollback SnapshotAuditAction = "restore_rollback"
	SnapshotAuditRestoreClone    SnapshotAuditAction = "restore_clone"
	SnapshotAuditDelete          SnapshotAuditAction = "delete"
	SnapshotAuditCascadeDelete   SnapshotAuditAction = "cascade_delete"
)

// SnapshotAuditEvent records an immutable timeline marker for snapshot
// creation, rollback, cross-workspace cloning, and deletion so post-rollback
// forensic logs never suffer silent timeline fractures.
type SnapshotAuditEvent struct {
	Action            SnapshotAuditAction `json:"action"`
	TenantID          string              `json:"tenant_id"`
	WorkspaceID       string              `json:"workspace_id"`
	SourceWorkspaceID string              `json:"source_workspace_id,omitempty"`
	SnapshotID        string              `json:"snapshot_id"`
	OldGeneration     uint64              `json:"old_generation,omitempty"`
	NewGeneration     uint64              `json:"new_generation,omitempty"`
	ActorID           string              `json:"actor_id,omitempty"`
	ActorType         ActorType           `json:"actor_type,omitempty"`
	ScrubbedPaths     []string            `json:"scrubbed_paths,omitempty"`
	Timestamp         time.Time           `json:"timestamp"`
}

// SnapshotEncryptor seals and opens snapshot archives at rest using a dedicated
// snapshot key domain isolated from runtime and recording keys (ADR 0054/0058).
type SnapshotEncryptor interface {
	KeyDomain() string
	Seal(plaintext, aad []byte) ([]byte, error)
	Open(ciphertext, aad []byte) ([]byte, error)
}

// AESGCMKeyDomainEncryptor encrypts snapshot archives with AES-256-GCM bound to
// a dedicated key domain and canonical AAD.
type AESGCMKeyDomainEncryptor struct {
	keyDomain string
	aead      cipher.AEAD
}

// NewAESGCMKeyDomainEncryptor constructs an AES-256-GCM snapshot encryptor
// requiring a 32-byte key and explicit non-empty key domain identifier.
func NewAESGCMKeyDomainEncryptor(keyDomain string, key []byte) (*AESGCMKeyDomainEncryptor, error) {
	keyDomain = strings.TrimSpace(keyDomain)
	if keyDomain == "" {
		return nil, errors.New("snapshot encryptor key_domain is required")
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("snapshot encryptor requires 32-byte AES-256 key, got %d bytes", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &AESGCMKeyDomainEncryptor{keyDomain: keyDomain, aead: aead}, nil
}

func (e *AESGCMKeyDomainEncryptor) KeyDomain() string { return e.keyDomain }

func (e *AESGCMKeyDomainEncryptor) Seal(plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate snapshot nonce: %w", err)
	}
	return e.aead.Seal(nonce, nonce, plaintext, aad), nil
}

func (e *AESGCMKeyDomainEncryptor) Open(ciphertext, aad []byte) ([]byte, error) {
	ns := e.aead.NonceSize()
	if len(ciphertext) < ns+e.aead.Overhead() {
		return nil, ErrSnapshotCorrupted
	}
	plain, err := e.aead.Open(nil, ciphertext[:ns], ciphertext[ns:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshotCorrupted, err)
	}
	return plain, nil
}

func snapshotAAD(rec WorkspaceSnapshot) []byte {
	return []byte(fmt.Sprintf("sandbox.snapshot/v1|%s|%s|%s|%s",
		rec.TenantID, rec.SnapshotID, rec.WorkspaceID, rec.SHA256))
}

// SnapshotSecurityPolicy governs snapshot quiescing, encryption at rest,
// retention TTLs, clone credential scrubbing, rollback authorization, and audit
// logging (ADR 0058).
type SnapshotSecurityPolicy struct {
	RequireQuiescedSlots            bool
	DefaultTTL                      time.Duration
	CascadeDeleteOnWorkspaceDestroy bool
	ScrubCredentialsOnClone         bool
	ForbidAgentRollback             bool
	Encryptor                       SnapshotEncryptor
	AuditSink                       func(SnapshotAuditEvent)
}

// CreateSnapshotOptions configures optional metadata and actor attribution for
// snapshot creation.
type CreateSnapshotOptions struct {
	Name             string
	Description      string
	ParentSnapshotID string
	TTL              time.Duration
	ActorID          string
	ActorType        ActorType
}

// RestoreSnapshotOptions configures actor attribution and clone scrubbing for
// snapshot rollback or cross-workspace clone.
type RestoreSnapshotOptions struct {
	ActorID          string
	ActorType        ActorType
	ScrubCredentials *bool // nil uses policy default on cross-workspace clone
}

// WorkspaceChanges summarizes the current files of a workspace and, when a
// baseline snapshot is provided, the exact added/modified/deleted file diff.
type WorkspaceChanges struct {
	WorkspaceID         string                       `json:"workspace_id"`
	WorkspaceGeneration uint64                       `json:"workspace_generation"`
	BaselineSnapshotID  string                       `json:"baseline_snapshot_id,omitempty"`
	TotalFiles          int                          `json:"total_files"`
	Files               []snapshot.FileManifestEntry `json:"files,omitempty"`
	Diff                *snapshot.WorkspaceDiff      `json:"diff,omitempty"`
}

// WithSnapshotSecurityPolicy attaches snapshot security controls (encryption,
// quiesce checks, TTL, cascade delete, clone scrubbing, rollback authorization,
// and audit logging) to a composable Manager.
func WithSnapshotSecurityPolicy(policy SnapshotSecurityPolicy) ManagerOption {
	return func(m *Manager) {
		m.snapshotPolicy = policy
	}
}

func (m *Manager) emitSnapshotAudit(ev SnapshotAuditEvent) {
	if m.snapshotPolicy.AuditSink == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = m.clock().UTC()
	}
	m.snapshotPolicy.AuditSink(ev)
}

func hasActiveSlots(ws *PersistedWorkspace) bool {
	if ws == nil {
		return false
	}
	for _, s := range ws.Slots {
		if s.State != SlotRemoved {
			return true
		}
	}
	return false
}

// WorkspaceChangesForTenant computes the current workspace file manifest and,
// when baselineSnapshotID is non-empty, the exact file diff against that
// same-tenant snapshot (ADR 0058 Harness context-compaction primitive).
func (m *Manager) WorkspaceChangesForTenant(ctx context.Context, tenantID, workspaceID, baselineSnapshotID string) (WorkspaceChanges, error) {
	if err := m.checkRecovered(); err != nil {
		return WorkspaceChanges{}, err
	}
	if m.snapshotter == nil {
		return WorkspaceChanges{}, ErrSnapshotUnsupported
	}
	unlockSession := m.lockWorkspaceSession(WorkspaceStoreKey(tenantID, workspaceID))
	defer unlockSession()

	ws, ok := m.store.GetWorkspaceForTenant(tenantID, workspaceID)
	if !ok {
		return WorkspaceChanges{}, ErrWorkspaceMissing
	}
	if ws.State != WorkspaceReady {
		return WorkspaceChanges{}, fmt.Errorf("%w: workspace %q is in state %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if ws.SessionID == "" {
		return WorkspaceChanges{}, ErrSnapshotUnsupported
	}

	var curTar bytes.Buffer
	if _, err := m.snapshotter.ArchiveSession(ctx, ws.SessionID, &curTar); err != nil {
		return WorkspaceChanges{}, err
	}
	curManifest, err := snapshot.TarManifest(ctx, bytes.NewReader(curTar.Bytes()), snapshot.DefaultLimits())
	if err != nil {
		return WorkspaceChanges{}, err
	}

	out := WorkspaceChanges{
		WorkspaceID:         workspaceID,
		WorkspaceGeneration: ws.Generation,
		TotalFiles:          len(curManifest),
		Files:               curManifest,
	}

	baselineSnapshotID = strings.TrimSpace(baselineSnapshotID)
	if baselineSnapshotID != "" {
		if m.snapshots == nil {
			return WorkspaceChanges{}, ErrSnapshotUnsupported
		}
		rawBase, _, err := m.readVerifiedSnapshotBytes(tenantID, baselineSnapshotID)
		if err != nil {
			return WorkspaceChanges{}, err
		}
		baseManifest, err := snapshot.TarManifest(ctx, bytes.NewReader(rawBase), snapshot.DefaultLimits())
		if err != nil {
			return WorkspaceChanges{}, err
		}
		diff := snapshot.DiffManifests(baseManifest, curManifest)
		out.BaselineSnapshotID = baselineSnapshotID
		out.Diff = &diff
	}
	return out, nil
}
