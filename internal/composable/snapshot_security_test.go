package composable_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/posix"
)

func TestSnapshotSecurityPolicyEncryptionQuiesceScrubAuditExpiryAndChanges(t *testing.T) {
	ctx := context.Background()
	posixRoot := t.TempDir()
	snapDir := filepath.Join(t.TempDir(), "snapshots")
	uidGid := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())

	backend, err := posix.New(posix.Config{
		Root:         posixRoot,
		RequireMount: false,
		WorkloadUser: uidGid,
	})
	if err != nil {
		t.Fatalf("posix.New: %v", err)
	}
	reg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	wsMgr, err := workspace.NewManager("sec-ns", backend, reg)
	if err != nil {
		t.Fatalf("workspace.NewManager: %v", err)
	}
	capReg, err := composable.Compile(composable.CompileInput{})
	if err != nil {
		t.Fatalf("composable.Compile: %v", err)
	}
	snapStore, err := composable.OpenSnapshotStore(snapDir)
	if err != nil {
		t.Fatalf("OpenSnapshotStore: %v", err)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	enc, err := composable.NewAESGCMKeyDomainEncryptor("kms-snapshot-domain-v1", key)
	if err != nil {
		t.Fatalf("NewAESGCMKeyDomainEncryptor: %v", err)
	}

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
		auditMu sync.Mutex
		audits  []composable.SnapshotAuditEvent
	)
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(capReg),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithSessionHook(&posixSessionHook{mgr: wsMgr}),
		composable.WithSnapshotSupport(&posixSnapshotter{mgr: wsMgr}, snapStore),
		composable.WithClock(func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}),
		composable.WithSnapshotSecurityPolicy(composable.SnapshotSecurityPolicy{
			RequireQuiescedSlots:            true,
			DefaultTTL:                      10 * time.Minute,
			CascadeDeleteOnWorkspaceDestroy: true,
			ScrubCredentialsOnClone:         true,
			ForbidAgentRollback:             true,
			Encryptor:                       enc,
			AuditSink: func(ev composable.SnapshotAuditEvent) {
				auditMu.Lock()
				audits = append(audits, ev)
				auditMu.Unlock()
			},
		}),
	)
	if err != nil {
		t.Fatalf("composable.NewManager: %v", err)
	}

	ws1, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID: "ws-sec-1", TenantID: "tenant-sec", Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws1: %v", err)
	}
	ws2, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID: "ws-sec-2", TenantID: "tenant-sec", Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws2: %v", err)
	}

	plan1, err := wsMgr.AttachSessionMember(ctx, ws1.SessionID, "slot-1", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	plan2, err := wsMgr.AttachSessionMember(ctx, ws2.SessionID, "slot-2", "coding", 1, false)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(plan1.Source, "app.py"), []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan1.Source, ".env"), []byte("API_KEY=secret-123"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. RequireQuiescedSlots rejects snapshot while coding slot is active.
	if _, err := mgr.CreateSnapshotForTenant(ctx, "tenant-sec", "ws-sec-1", ws1.Generation, "blocked", ""); !errors.Is(err, composable.ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy when active slot attached, got %v", err)
	}

	// Detach active slots on both workspaces so they are quiesced.
	if err := mgr.DetachSlotForTenant(ctx, "tenant-sec", "ws-sec-1", ws1.Generation, composable.CapabilityCoding); err != nil {
		t.Fatalf("DetachSlot ws1: %v", err)
	}
	if err := mgr.DetachSlotForTenant(ctx, "tenant-sec", "ws-sec-2", ws2.Generation, composable.CapabilityCoding); err != nil {
		t.Fatalf("DetachSlot ws2: %v", err)
	}

	// 2. Encrypted snapshot succeeds with key domain & TTL.
	snap, err := mgr.CreateSnapshotWithOptions(ctx, "tenant-sec", "ws-sec-1", ws1.Generation, composable.CreateSnapshotOptions{
		Name:      "clean-enc",
		ActorID:   "alice",
		ActorType: composable.ActorHuman,
	})
	if err != nil {
		t.Fatalf("CreateSnapshotWithOptions: %v", err)
	}
	if !snap.Encrypted || snap.KeyDomain != "kms-snapshot-domain-v1" || snap.ExpiresAt == nil {
		t.Fatalf("expected encrypted snapshot with key domain and TTL, got %+v", snap)
	}
	encFiles, _ := filepath.Glob(filepath.Join(snapDir, "*", snap.SnapshotID+".tar.enc"))
	if len(encFiles) != 1 {
		t.Fatalf("expected 1 encrypted archive .tar.enc on disk, got %v", encFiles)
	}
	rawDisk, err := os.ReadFile(encFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(rawDisk, 0) && string(rawDisk) == "API_KEY=secret-123" {
		t.Fatalf("plaintext leaked on disk")
	}
	if string(rawDisk) != "" && len(rawDisk) > 0 && containsBytes(rawDisk, []byte("API_KEY=secret-123")) {
		t.Fatalf("plaintext secret found inside encrypted snapshot file!")
	}

	// 3. Mutate ws1 and verify WorkspaceChangesForTenant reports exact diff against encrypted baseline.
	if err := os.WriteFile(filepath.Join(plan1.Source, "app.py"), []byte("v2-mutated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan1.Source, "new.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	changes, err := mgr.WorkspaceChangesForTenant(ctx, "tenant-sec", "ws-sec-1", snap.SnapshotID)
	if err != nil {
		t.Fatalf("WorkspaceChangesForTenant: %v", err)
	}
	if changes.Diff == nil || !slices.Equal(changes.Diff.Added, []string{"new.txt"}) || !slices.Equal(changes.Diff.Modified, []string{"app.py"}) {
		t.Fatalf("unexpected workspace changes diff: %+v", changes.Diff)
	}

	// 4. ForbidAgentRollback blocks autonomous agent self-rollback.
	if _, err := mgr.RestoreSnapshotWithOptions(ctx, "tenant-sec", "ws-sec-1", ws1.Generation, snap.SnapshotID, composable.RestoreSnapshotOptions{
		ActorID:   "agent-bot",
		ActorType: composable.ActorAgent,
	}); !errors.Is(err, composable.ErrRollbackUnauthorized) {
		t.Fatalf("expected ErrRollbackUnauthorized for agent rollback, got %v", err)
	}

	// 5. Cross-workspace clone scrubs .env credentials while keeping app.py and bumps generation.
	cloned, err := mgr.RestoreSnapshotWithOptions(ctx, "tenant-sec", "ws-sec-2", ws2.Generation, snap.SnapshotID, composable.RestoreSnapshotOptions{
		ActorID:   "alice",
		ActorType: composable.ActorHuman,
	})
	if err != nil {
		t.Fatalf("cross-workspace clone: %v", err)
	}
	if cloned.WorkspaceGeneration != ws2.Generation+1 {
		t.Fatalf("expected generation bump on clone, got %d", cloned.WorkspaceGeneration)
	}
	if _, err := os.Stat(filepath.Join(plan2.Source, ".env")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .env to be scrubbed on cross-workspace clone, got err=%v", err)
	}
	gotApp, err := os.ReadFile(filepath.Join(plan2.Source, "app.py"))
	if err != nil || string(gotApp) != "v1" {
		t.Fatalf("expected cloned app.py=v1, got %q err=%v", string(gotApp), err)
	}

	// 6. Expired snapshot fails closed with ErrSnapshotExpired.
	clockMu.Lock()
	now = now.Add(15 * time.Minute)
	clockMu.Unlock()
	if _, err := mgr.RestoreSnapshotWithOptions(ctx, "tenant-sec", "ws-sec-1", ws1.Generation, snap.SnapshotID, composable.RestoreSnapshotOptions{
		ActorID:   "alice",
		ActorType: composable.ActorHuman,
	}); !errors.Is(err, composable.ErrSnapshotExpired) {
		t.Fatalf("expected ErrSnapshotExpired after TTL, got %v", err)
	}

	// 7. Destroying ws1 cascade-deletes its snapshots and emits cascade_delete audit event.
	if err := wsMgr.DetachSessionMember(ctx, ws1.SessionID, "slot-1"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.DestroyWorkspaceForTenant(ctx, "tenant-sec", "ws-sec-1", ws1.Generation); err != nil {
		t.Fatalf("DestroyWorkspaceForTenant: %v", err)
	}
	remaining, err := mgr.ListSnapshotsForTenant("tenant-sec", "ws-sec-1")
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected cascade delete to purge ws-sec-1 snapshots, got %+v err=%v", remaining, err)
	}

	auditMu.Lock()
	defer auditMu.Unlock()
	var actions []composable.SnapshotAuditAction
	for _, ev := range audits {
		actions = append(actions, ev.Action)
	}
	wantActions := []composable.SnapshotAuditAction{
		composable.SnapshotAuditCreate,
		composable.SnapshotAuditRestoreClone,
		composable.SnapshotAuditCascadeDelete,
	}
	if !slices.Equal(actions, wantActions) {
		t.Fatalf("audit actions = %v, want %v", actions, wantActions)
	}
}

func containsBytes(haystack, needle []byte) bool {
	if len(needle) == 0 || len(haystack) < len(needle) {
		return false
	}
	for i := 0; i <= len(haystack)-len(needle); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
