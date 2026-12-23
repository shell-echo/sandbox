package composable_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/posix"
)

type posixSessionHook struct {
	mgr *workspace.Manager
}

func (h *posixSessionHook) OpenSession(ctx context.Context, workspaceID, ownerSubject, tenantID string) (string, string, error) {
	sess, err := h.mgr.OpenSession(ctx, workspaceID, ownerSubject, tenantID)
	if err != nil {
		return "", "", err
	}
	return sess.SessionID, sess.VolumeName, nil
}

func (h *posixSessionHook) CloseSession(ctx context.Context, sessionID string) error {
	return h.mgr.CloseSession(ctx, sessionID)
}

type posixSnapshotter struct {
	mgr *workspace.Manager
}

func (s *posixSnapshotter) ArchiveSession(ctx context.Context, sessionID string, dst io.Writer) (composable.SnapshotArchiveStats, error) {
	st, err := s.mgr.ArchiveSession(ctx, sessionID, dst)
	if err != nil {
		return composable.SnapshotArchiveStats{}, err
	}
	return composable.SnapshotArchiveStats{
		EntryCount:    st.EntryCount,
		ExpandedBytes: st.ExpandedBytes,
		ArchiveBytes:  st.ArchiveBytes,
		SHA256:        st.ArchiveSHA256,
	}, nil
}

func (s *posixSnapshotter) RestoreSession(ctx context.Context, sessionID string, src io.Reader) error {
	_, err := s.mgr.RestoreSession(ctx, sessionID, src)
	return err
}

type noopSlotAllocator struct {
	seq int
}

func (a *noopSlotAllocator) Allocate(_ context.Context, req composable.AllocationRequest) (composable.AllocationResult, error) {
	a.seq++
	return composable.AllocationResult{
		SlotID:       fmt.Sprintf("slot-%d", a.seq),
		ResourceKind: composable.ResourceKindComposableSlot,
	}, nil
}

func (a *noopSlotAllocator) DestroySlot(_ context.Context, _ string, _ composable.DestroySlotRequest) error {
	return nil
}

func TestWorkspaceSnapshotsRollbackCloneTenantIsolationAndTamperDetection(t *testing.T) {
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
	wsMgr, err := workspace.NewManager("test-ns", backend, reg)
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
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(capReg),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithSessionHook(&posixSessionHook{mgr: wsMgr}),
		composable.WithSnapshotSupport(&posixSnapshotter{mgr: wsMgr}, snapStore),
	)
	if err != nil {
		t.Fatalf("composable.NewManager: %v", err)
	}

	// 1. Create two workspaces for tenant-a and one for tenant-b.
	wsA1, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID: "ws-origin", TenantID: "tenant-a", Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws-origin: %v", err)
	}
	wsA2, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID: "ws-clone", TenantID: "tenant-a", Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws-clone: %v", err)
	}
	wsB1, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID: "ws-other", TenantID: "tenant-b", Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws-other: %v", err)
	}

	// Prepare mount dirs via AttachSessionMember so POSIX leaf dirs exist on disk.
	planA1, err := wsMgr.AttachSessionMember(ctx, wsA1.SessionID, "slot-a1", "coding", 1, false)
	if err != nil {
		t.Fatalf("AttachSessionMember A1: %v", err)
	}
	planA2, err := wsMgr.AttachSessionMember(ctx, wsA2.SessionID, "slot-a2", "coding", 1, false)
	if err != nil {
		t.Fatalf("AttachSessionMember A2: %v", err)
	}
	if _, err := wsMgr.AttachSessionMember(ctx, wsB1.SessionID, "slot-b1", "coding", 1, false); err != nil {
		t.Fatalf("AttachSessionMember B1: %v", err)
	}

	// Populate ws-origin with v1 content.
	if err := os.WriteFile(filepath.Join(planA1.Source, "hello.txt"), []byte("version-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(planA1.Source, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(planA1.Source, "src", "app.py"), []byte("print('v1')\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Snapshot ws-origin with optimistic generation check.
	snap, err := mgr.CreateSnapshotForTenant(ctx, "tenant-a", "ws-origin", wsA1.Generation, "v1-checkpoint", "clean state")
	if err != nil {
		t.Fatalf("CreateSnapshotForTenant: %v", err)
	}
	if snap.EntryCount < 3 || snap.SHA256 == "" || snap.Name != "v1-checkpoint" {
		t.Fatalf("unexpected snapshot record: %+v", snap)
	}

	// Stale generation must fail closed with ErrStaleGeneration.
	if _, err := mgr.CreateSnapshotForTenant(ctx, "tenant-a", "ws-origin", wsA1.Generation+99, "bad", ""); !errors.Is(err, composable.ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration, got %v", err)
	}

	// 3. Mutate ws-origin and add an extra file, then roll back in-place.
	if err := os.WriteFile(filepath.Join(planA1.Source, "hello.txt"), []byte("corrupted-v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(planA1.Source, "extra.txt"), []byte("should-vanish"), 0o600); err != nil {
		t.Fatal(err)
	}
	restoredRollback, err := mgr.RestoreSnapshotForTenant(ctx, "tenant-a", "ws-origin", wsA1.Generation, snap.SnapshotID)
	if err != nil {
		t.Fatalf("RestoreSnapshotForTenant rollback: %v", err)
	}
	if restoredRollback.WorkspaceGeneration != wsA1.Generation+1 {
		t.Fatalf("expected rollback to bump workspace generation to %d, got %d", wsA1.Generation+1, restoredRollback.WorkspaceGeneration)
	}
	wsA1.Generation = restoredRollback.WorkspaceGeneration
	gotHello, err := os.ReadFile(filepath.Join(planA1.Source, "hello.txt"))
	if err != nil || string(gotHello) != "version-1" {
		t.Fatalf("rollback failed: got %q err=%v", string(gotHello), err)
	}
	if _, err := os.Stat(filepath.Join(planA1.Source, "extra.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback left stale extra.txt behind: err=%v", err)
	}

	// 4. Cross-workspace clone within tenant-a (restore ws-origin snapshot onto ws-clone).
	restoredClone, err := mgr.RestoreSnapshotForTenant(ctx, "tenant-a", "ws-clone", wsA2.Generation, snap.SnapshotID)
	if err != nil {
		t.Fatalf("RestoreSnapshotForTenant clone: %v", err)
	}
	wsA2.Generation = restoredClone.WorkspaceGeneration
	clonedApp, err := os.ReadFile(filepath.Join(planA2.Source, "src", "app.py"))
	if err != nil || string(clonedApp) != "print('v1')\n" {
		t.Fatalf("clone failed: got %q err=%v", string(clonedApp), err)
	}

	// 5. Cross-tenant isolation: tenant-b cannot list, restore, or delete tenant-a's snapshot.
	bList, err := mgr.ListSnapshotsForTenant("tenant-b", "")
	if err != nil || len(bList) != 0 {
		t.Fatalf("tenant-b saw foreign snapshots: %+v err=%v", bList, err)
	}
	if _, err := mgr.RestoreSnapshotForTenant(ctx, "tenant-b", "ws-other", wsB1.Generation, snap.SnapshotID); !errors.Is(err, composable.ErrSnapshotMissing) {
		t.Fatalf("tenant-b restore of tenant-a snapshot = %v, want ErrSnapshotMissing", err)
	}
	if err := mgr.DeleteSnapshotForTenant(ctx, "tenant-b", snap.SnapshotID); !errors.Is(err, composable.ErrSnapshotMissing) {
		t.Fatalf("tenant-b delete of tenant-a snapshot = %v, want ErrSnapshotMissing", err)
	}

	// 6. Tamper detection: modifying archive bytes on disk MUST fail closed with ErrSnapshotCorrupted.
	matches, _ := filepath.Glob(filepath.Join(snapDir, "*", snap.SnapshotID+".tar"))
	if len(matches) != 1 {
		t.Fatalf("expected 1 archive file on disk, got %v", matches)
	}
	if err := os.WriteFile(matches[0], []byte("tampered-tar"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RestoreSnapshotForTenant(ctx, "tenant-a", "ws-clone", wsA2.Generation, snap.SnapshotID); !errors.Is(err, composable.ErrSnapshotCorrupted) {
		t.Fatalf("expected ErrSnapshotCorrupted on tampered archive, got %v", err)
	}

	// 7. Reloading SnapshotStore from disk preserves index, and Delete removes cleanly.
	reloadedStore, err := composable.OpenSnapshotStore(snapDir)
	if err != nil {
		t.Fatalf("OpenSnapshotStore reload: %v", err)
	}
	mgr2, err := composable.NewManager(nil,
		composable.WithRegistry(capReg),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithSnapshotSupport(&posixSnapshotter{mgr: wsMgr}, reloadedStore),
	)
	if err != nil {
		t.Fatalf("NewManager reloaded: %v", err)
	}
	listAfterReload, err := mgr2.ListSnapshotsForTenant("tenant-a", "ws-origin")
	if err != nil || len(listAfterReload) != 1 || listAfterReload[0].SnapshotID != snap.SnapshotID {
		t.Fatalf("reloaded snapshot list mismatch: %+v err=%v", listAfterReload, err)
	}
	if err := mgr2.DeleteSnapshotForTenant(ctx, "tenant-a", snap.SnapshotID); err != nil {
		t.Fatalf("DeleteSnapshotForTenant: %v", err)
	}
	if _, err := os.Stat(matches[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted snapshot archive still exists on disk")
	}

	// 8. Cumulative byte quota enforcement prevents disk exhaustion and cleans up temp files.
	snapStore.SetByteQuotas(256, 512)
	if _, err := mgr.CreateSnapshotForTenant(ctx, "tenant-a", "ws-origin", wsA1.Generation, "too-big", ""); !errors.Is(err, composable.ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded when snapshot exceeds byte quota, got %v", err)
	}
	leftoverTmps, _ := filepath.Glob(filepath.Join(snapDir, "*", ".snap-*.tmp"))
	if len(leftoverTmps) != 0 {
		t.Fatalf("expected zero leftover temp files after byte quota rejection, got %v", leftoverTmps)
	}

	// 9. A stale handle from a restored workspace must not match its replacement.
	if err := wsMgr.DetachSessionMember(ctx, wsA2.SessionID, "slot-a2"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.DestroyWorkspaceForTenant(ctx, "tenant-a", "ws-clone", wsA2.Generation); err != nil {
		t.Fatal(err)
	}
	replacement, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID: "ws-clone", TenantID: "tenant-a", Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatal(err)
	}
	if replacement.Generation <= wsA2.Generation {
		t.Fatalf("recreated generation %d must exceed restored generation %d", replacement.Generation, wsA2.Generation)
	}
	if err := mgr.DestroyWorkspaceForTenant(ctx, "tenant-a", "ws-clone", wsA2.Generation); !errors.Is(err, composable.ErrStaleGeneration) {
		t.Fatalf("stale destroy after recreation returned %v", err)
	}
}
