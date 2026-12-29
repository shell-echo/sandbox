package volumes

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenFileRegistryPersistsAcrossRestartAndReconciles(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "volumes.json")

	reg1, err := OpenFileRegistry(storePath, nil)
	if err != nil {
		t.Fatalf("OpenFileRegistry(1): %v", err)
	}
	if _, err := reg1.Create(Volume{
		ID:       "vol-datasets",
		TenantID: "tenant-1",
		ReadOnly: true,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := reg1.Mount("vol-datasets", "tenant-1", "node-a", "sbx-1", "/mnt/volumes/datasets", true); err != nil {
		t.Fatalf("Mount: %v", err)
	}

	// Reopen from disk — volume and active mount refcount MUST survive restart.
	reg2, err := OpenFileRegistry(storePath, nil)
	if err != nil {
		t.Fatalf("OpenFileRegistry(2): %v", err)
	}
	if got := reg2.RefCount("vol-datasets"); got != 1 {
		t.Fatalf("persisted RefCount = %d, want 1", got)
	}
	if err := reg2.Delete("vol-datasets", "tenant-1"); !errors.Is(err, ErrVolumeBusy) {
		t.Fatalf("expected ErrVolumeBusy after reload, got %v", err)
	}

	// Declarative reconciliation prunes crashed sandbox mount and persists deletion.
	rep := reg2.ReconcileNodeMounts("node-a", nil)
	if rep.PrunedStale != 1 {
		t.Fatalf("PrunedStale = %d, want 1", rep.PrunedStale)
	}
	reg3, err := OpenFileRegistry(storePath, nil)
	if err != nil {
		t.Fatalf("OpenFileRegistry(3): %v", err)
	}
	if got := reg3.RefCount("vol-datasets"); got != 0 {
		t.Fatalf("RefCount after reconcile reload = %d, want 0", got)
	}
	if err := reg3.Delete("vol-datasets", "tenant-1"); err != nil {
		t.Fatalf("Delete after reconcile: %v", err)
	}
}

func TestValidateExternalVolumeMountPath(t *testing.T) {
	if p, err := ValidateExternalVolumeMountPath("/mnt/volumes/datasets"); err != nil || p != "/mnt/volumes/datasets" {
		t.Fatalf("valid /mnt/volumes path failed: %q err=%v", p, err)
	}
	if p, err := ValidateExternalVolumeMountPath("/opt/sandbox-toolchains/go-1.26"); err != nil || p != "/opt/sandbox-toolchains/go-1.26" {
		t.Fatalf("valid toolchain path failed: %q err=%v", p, err)
	}
	for _, bad := range []string{
		"/mnt/user-data",
		"/mnt/user-data/sub",
		"/mnt/volumes/a/b",
		"/run/sandbox-cap/x",
		"/etc/passwd",
		"/mnt/volumes/../user-data",
	} {
		if _, err := ValidateExternalVolumeMountPath(bad); err == nil {
			t.Fatalf("expected %q to be rejected as external volume mount path", bad)
		}
	}
}

func TestFileRegistryValidationRollbackAndNestedOverlap(t *testing.T) {
	// 1. Corrupt/empty store file MUST fail closed on OpenFileRegistry.
	emptyPath := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileRegistry(emptyPath, nil); err == nil {
		t.Fatal("expected empty store file to fail closed")
	}

	// 2. Tampered store file with forbidden mount path MUST fail closed during LoadState validation.
	badStatePath := filepath.Join(t.TempDir(), "bad.json")
	badJSON := `{"version":1,"volumes":[{"id":"v1","tenant_id":"t1","read_only":true}],"mounts":[{"volume_id":"v1","tenant_id":"t1","node_id":"n1","sandbox_id":"s1","mount_path":"/etc/passwd","read_only":true}]}`
	if err := os.WriteFile(badStatePath, []byte(badJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileRegistry(badStatePath, nil); err == nil {
		t.Fatal("expected LoadState with invalid mount_path to fail closed")
	}

	// 3. UnmountChecked rolls back in-memory state if store persistence fails!
	dir := t.TempDir()
	storePath := filepath.Join(dir, "vols.json")
	reg, err := OpenFileRegistry(storePath, nil)
	if err != nil {
		t.Fatalf("OpenFileRegistry: %v", err)
	}
	if _, err := reg.Create(Volume{ID: "v-rb", TenantID: "t1", ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Mount("v-rb", "t1", "n1", "sbx-1", "/mnt/volumes/data", true); err != nil {
		t.Fatal(err)
	}
	// Make directory read-only so persist fails on UnmountChecked.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := reg.UnmountChecked("v-rb", "n1", "sbx-1"); err == nil {
		t.Fatal("expected UnmountChecked to fail when store dir is read-only")
	}
	if got := reg.RefCount("v-rb"); got != 1 {
		t.Fatalf("expected UnmountChecked to roll back RefCount to 1, got %d", got)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 4. Nested mount-path overlap on same sandbox MUST be rejected (even for distinct volumes).
	if _, err := reg.Create(Volume{ID: "v-nested", TenantID: "t1", ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Mount("v-nested", "t1", "n1", "sbx-1", "/mnt/volumes/data/sub", true); err == nil {
		t.Fatal("expected nested mount path overlap to be rejected")
	}
}
