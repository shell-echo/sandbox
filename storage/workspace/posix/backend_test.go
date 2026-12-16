package posix_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/posix"
)

func TestPOSIXPreflightMountCheckSymlinkRejectionAndPersistence(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	root := filepath.Join(base, "mnt")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}

	// Unmounted root must fail when RequireMount=true.
	if _, err := posix.New(posix.Config{
		Root:         root,
		RequireMount: true,
		MountChecker: func(string) (bool, error) { return false, nil },
	}); err == nil {
		t.Fatal("expected error when RequireMount=true and root is not mounted")
	}

	// Symlink root must be rejected.
	symRoot := filepath.Join(base, "mnt-link")
	if err := os.Symlink(root, symRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := posix.New(posix.Config{
		Root:         symRoot,
		RequireMount: false,
	}); err == nil {
		t.Fatal("expected error for symlink posix root")
	}

	// Read-only root fails write preflight without weakening permissions.
	roRoot := filepath.Join(base, "ro-mnt")
	if err := os.MkdirAll(roRoot, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roRoot, 0o755) })
	if os.Geteuid() != 0 {
		if _, err := posix.New(posix.Config{
			Root:         roRoot,
			RequireMount: false,
		}); err == nil {
			t.Fatal("expected preflight failure on read-only posix root")
		}
	}

	// Mismatched workload UID fails closed at startup without weakening permissions (P1-R6 / P1-N1).
	if _, err := posix.New(posix.Config{
		Root:         root,
		RequireMount: false,
		WorkloadUser: "65532:65532",
	}); err == nil && os.Geteuid() != 65532 {
		t.Fatal("expected UID mismatch to fail closed on posix.New")
	}

	// Configured storage_id requires matching .sandbox-storage-id marker on the mounted root (P1-N3).
	if _, err := posix.New(posix.Config{
		Root:         root,
		RequireMount: false,
		StorageID:    "cfs-test-01",
	}); err == nil {
		t.Fatal("expected posix.New to fail when storage_id is configured but marker file is missing")
	}
	markerPath := filepath.Join(root, posix.StorageIDMarkerFile)
	if err := os.WriteFile(markerPath, []byte("cfs-test-01\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Valid mounted backend creates versioned dir and preserves files after Remove.
	mounted := true
	backend, err := posix.New(posix.Config{
		Root:         root,
		RequireMount: true,
		StorageID:    "cfs-test-01",
		MountChecker: func(string) (bool, error) { return mounted, nil },
	})
	if err != nil {
		t.Fatalf("posix.New: %v", err)
	}

	// Single-variable StorageProfileID checks (Section 5): keep RequireMount and
	// MountChecker identical to the baseline so only ONE config field varies at a time.
	// 1. Same Root, different StorageID -> distinct StorageProfileID.
	if err := os.WriteFile(filepath.Join(root, posix.StorageIDMarkerFile), []byte("cfs-test-02\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sameRootDiffID, err := posix.New(posix.Config{
		Root:         root,
		RequireMount: true,
		StorageID:    "cfs-test-02",
		MountChecker: func(string) (bool, error) { return mounted, nil },
	})
	if err != nil {
		t.Fatalf("posix.New sameRootDiffID: %v", err)
	}
	if backend.StorageProfileID() == sameRootDiffID.StorageProfileID() {
		t.Fatal("changing only POSIX storage_id must produce a distinct StorageProfileID")
	}
	// Restore original marker on root for subsequent PrepareMount/Validate checks.
	if err := os.WriteFile(filepath.Join(root, posix.StorageIDMarkerFile), []byte("cfs-test-01\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Different Root, same StorageID -> distinct StorageProfileID.
	otherRoot := filepath.Join(base, "mnt-other")
	if err := os.MkdirAll(otherRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherRoot, posix.StorageIDMarkerFile), []byte("cfs-test-01\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diffRootSameID, err := posix.New(posix.Config{
		Root:         otherRoot,
		RequireMount: true,
		StorageID:    "cfs-test-01",
		MountChecker: func(string) (bool, error) { return mounted, nil },
	})
	if err != nil {
		t.Fatalf("posix.New diffRootSameID: %v", err)
	}
	if backend.StorageProfileID() == diffRootSameID.StorageProfileID() {
		t.Fatal("changing only POSIX root must produce a distinct StorageProfileID")
	}

	wsID := workspace.DeriveWorkspaceID("deerflow-prod", "df-ws-0123456789abcdef")
	if wsID == workspace.DeriveWorkspaceID("deerflow-prod:df", "ws-0123456789abcdef") {
		t.Fatal("workspace ID encoding must be collision-free")
	}

	binding := workspace.Binding{
		InstanceID:    "inst-1",
		WorkspaceID:   wsID,
		Namespace:     "deerflow-prod",
		VolumeName:    "df-ws-0123456789abcdef",
		Backend:       workspace.BackendPOSIX,
		FormatVersion: workspace.FormatVersionV1,
		AttachmentID:  "att-1",
	}
	plan, err := backend.PrepareMount(ctx, binding)
	if err != nil {
		t.Fatalf("PrepareMount: %v", err)
	}
	if plan.Kind != instance.WorkspaceMountBind || plan.Target != instance.WorkspaceTargetPath {
		t.Fatalf("unexpected mount plan: %+v", plan)
	}

	// Write user file into mounted workspace directory.
	sentinelFile := filepath.Join(plan.Source, "hello.txt")
	if err := os.WriteFile(sentinelFile, []byte("persisted-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	rec := &workspace.WorkspaceRecord{WorkspaceID: wsID}
	if err := backend.Hydrate(ctx, &binding, rec, workspace.HydrateHooks{}); err != nil {
		t.Fatalf("Hydrate: %v", err)
	}
	if err := backend.Commit(ctx, &binding, rec, workspace.CommitHooks{}); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if !rec.Initialized {
		t.Fatal("expected record.Initialized=true after Commit")
	}

	// CleanupAfterRemove MUST preserve the persisted file.
	if err := backend.CleanupAfterRemove(ctx, binding); err != nil {
		t.Fatalf("CleanupAfterRemove: %v", err)
	}
	got, err := os.ReadFile(sentinelFile)
	if err != nil || string(got) != "persisted-data" {
		t.Fatalf("persisted file after remove = (%q, %v)", string(got), err)
	}

	// Swapping the underlying filesystem at the same mount path (marker changes)
	// MUST fail closed on PrepareMount, Hydrate, and Commit (P1-N3).
	if err := os.WriteFile(markerPath, []byte("cfs-different-fs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.PrepareMount(ctx, binding); err == nil {
		t.Fatal("expected PrepareMount to fail after mounted storage_id changed")
	}
	if err := backend.Hydrate(ctx, &binding, rec, workspace.HydrateHooks{}); err == nil {
		t.Fatal("expected Hydrate to fail after mounted storage_id changed")
	}
	if err := backend.Commit(ctx, &binding, rec, workspace.CommitHooks{}); err == nil {
		t.Fatal("expected Commit to fail after mounted storage_id changed")
	}
	if err := os.WriteFile(markerPath, []byte("cfs-test-01\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// If mount drops mid-flight, PrepareMount/Hydrate/Commit must fail closed.
	mounted = false
	if _, err := backend.PrepareMount(ctx, binding); err == nil {
		t.Fatal("expected PrepareMount to fail after mount disappeared")
	}
	if err := backend.Hydrate(ctx, &binding, rec, workspace.HydrateHooks{}); err == nil {
		t.Fatal("expected Hydrate to fail after mount disappeared")
	}
}
