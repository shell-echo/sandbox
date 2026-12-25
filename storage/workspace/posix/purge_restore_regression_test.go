package posix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/storage/workspace"
)

func TestPOSIXPurgeAndVerifyCoversWorkspaceBoundRestoreArtifacts(t *testing.T) {
	root := t.TempDir()
	b, err := New(Config{
		Root:         root,
		RequireMount: false,
		MountChecker: func(string) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatalf("New posix backend: %v", err)
	}
	wsID := strings.Repeat("a", 64)
	binding := workspace.Binding{
		Namespace:   "tenant-a",
		WorkspaceID: wsID,
	}
	ctx := context.Background()
	if _, err := b.PrepareMount(ctx, binding); err != nil {
		t.Fatalf("PrepareMount: %v", err)
	}

	relScope, relWorkspace, err := relativeWorkspaceDirs(binding)
	if err != nil {
		t.Fatalf("relativeWorkspaceDirs: %v", err)
	}
	// Simulate crash leaving behind a workspace-bound restore backup dir after workspace leaf removal.
	backupDir := filepath.Join(root, filepath.FromSlash(relScope), "."+wsID+".restore-backup-deadbeef")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatalf("mkdir backupDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "secret.txt"), []byte("confidential"), 0o600); err != nil {
		t.Fatalf("write backup file: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(relWorkspace))); err != nil {
		t.Fatalf("remove leaf: %v", err)
	}

	present, err := b.VerifyWorkspaceAbsent(ctx, binding)
	if err != nil {
		t.Fatalf("VerifyWorkspaceAbsent: %v", err)
	}
	if !present {
		t.Fatal("expected VerifyWorkspaceAbsent to report residual restore backup artifact as present")
	}

	removed, err := b.PurgeWorkspace(ctx, binding)
	if err != nil {
		t.Fatalf("PurgeWorkspace: %v", err)
	}
	if !removed {
		t.Fatal("expected PurgeWorkspace to remove residual restore backup artifact")
	}

	present, err = b.VerifyWorkspaceAbsent(ctx, binding)
	if err != nil {
		t.Fatalf("VerifyWorkspaceAbsent after purge: %v", err)
	}
	if present {
		t.Fatal("expected VerifyWorkspaceAbsent to report absent after purge")
	}
}
