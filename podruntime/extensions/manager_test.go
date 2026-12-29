package extensions

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestExtensionManagerInstallListUpdateAndRejectUnsafeBundles(t *testing.T) {
	root := t.TempDir()
	mgr, err := NewManager(root)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	info, err := mgr.Install(InstallRequest{
		Name:        "pdf-tools",
		Version:     "1.0.0",
		Description: "Custom document scripts",
		Entrypoints: map[string]string{"convert": "bin/convert.sh"},
		Env:         map[string]string{"PDF_DPI": "150"},
		Files: []BundleFile{
			{Path: "bin/convert.sh", Executable: true, Content: []byte("#!/bin/sh\necho ok\n")},
			{Path: "lib/helper.py", Content: []byte("VALUE = 42\n")},
		},
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if info.BundleSHA256 == "" || info.FileCount != 2 {
		t.Fatalf("unexpected BundleInfo: %+v", info)
	}

	// Verify executable bit (0555) and read-only non-exec file (0444).
	fiExec, err := os.Stat(filepath.Join(root, "pdf-tools", "bin", "convert.sh"))
	if err != nil || fiExec.Mode().Perm() != 0o555 {
		t.Fatalf("expected 0555 on executable script, got %v err=%v", fiExec, err)
	}
	fiData, err := os.Stat(filepath.Join(root, "pdf-tools", "lib", "helper.py"))
	if err != nil || fiData.Mode().Perm() != 0o444 {
		t.Fatalf("expected 0444 on data file, got %v err=%v", fiData, err)
	}

	list, err := mgr.List()
	if err != nil || len(list) != 1 || list[0].Name != "pdf-tools" {
		t.Fatalf("List = (%+v, %v)", list, err)
	}

	// Reject forbidden SANDBOX_ env key and path traversal.
	if _, err := mgr.Install(InstallRequest{
		Name:  "bad-env",
		Env:   map[string]string{"SANDBOX_SECRET": "nope"},
		Files: []BundleFile{{Path: "a.txt", Content: []byte("a")}},
	}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected ErrInvalidBundle on forbidden env key, got %v", err)
	}
	if _, err := mgr.Install(InstallRequest{
		Name:  "bad-path",
		Files: []BundleFile{{Path: "../escape.sh", Content: []byte("x")}},
	}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected ErrInvalidBundle on path traversal, got %v", err)
	}

	if err := mgr.Remove("pdf-tools"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	list, _ = mgr.List()
	if len(list) != 0 {
		t.Fatalf("expected empty list after Remove, got %+v", list)
	}
}

func TestExtensionManagerImmutableVersionsAndProvenancePolicy(t *testing.T) {
	root := t.TempDir()
	t.Cleanup(func() { _ = chmodWritableTree(root) })
	mgr, err := NewManagerWithPolicy(root, Policy{
		RequireProvenance:         true,
		AllowedProvenancePrefixes: []string{"registry:internal/"},
	})
	if err != nil {
		t.Fatalf("NewManagerWithPolicy: %v", err)
	}

	// Missing or untrusted provenance fails closed.
	if _, err := mgr.Install(InstallRequest{
		Name:  "skill-a",
		Files: []BundleFile{{Path: "run.sh", Executable: true, Content: []byte("echo v1\n")}},
	}); !errors.Is(err, ErrUntrustedBundle) {
		t.Fatalf("expected ErrUntrustedBundle for missing provenance, got %v", err)
	}
	if _, err := mgr.Install(InstallRequest{
		Name:       "skill-a",
		Provenance: "github:untrusted/repo",
		Files:      []BundleFile{{Path: "run.sh", Executable: true, Content: []byte("echo v1\n")}},
	}); !errors.Is(err, ErrUntrustedBundle) {
		t.Fatalf("expected ErrUntrustedBundle for disallowed provenance, got %v", err)
	}

	// Install v1 and hold path to its immutable version directory.
	v1, err := mgr.Install(InstallRequest{
		Name:       "skill-a",
		Version:    "1.0.0",
		Provenance: "registry:internal/skill-a@sha256:1111",
		Files:      []BundleFile{{Path: "run.sh", Executable: true, Content: []byte("echo v1\n")}},
	})
	if err != nil {
		t.Fatalf("Install v1: %v", err)
	}
	v1File := filepath.Join(root, filepath.FromSlash(v1.ImmutablePath), "run.sh")

	// Upgrade to v2: active symlink atomically switches to v2, while v1 immutable
	// directory stays intact so already-running processes are never broken!
	v2, err := mgr.Install(InstallRequest{
		Name:       "skill-a",
		Version:    "2.0.0",
		Provenance: "registry:internal/skill-a@sha256:2222",
		Files:      []BundleFile{{Path: "run.sh", Executable: true, Content: []byte("echo v2\n")}},
	})
	if err != nil {
		t.Fatalf("Install v2: %v", err)
	}
	if v1.ImmutablePath == v2.ImmutablePath {
		t.Fatalf("expected distinct immutable paths for v1 and v2: %s", v1.ImmutablePath)
	}

	activeBytes, err := os.ReadFile(filepath.Join(root, "skill-a", "run.sh"))
	if err != nil || string(activeBytes) != "echo v2\n" {
		t.Fatalf("active link did not resolve to v2: %q err=%v", string(activeBytes), err)
	}
	oldBytes, err := os.ReadFile(v1File)
	if err != nil || string(oldBytes) != "echo v1\n" {
		t.Fatalf("v1 immutable version was broken on upgrade: %q err=%v", string(oldBytes), err)
	}

	// PruneOldVersions removes inactive v1 while keeping active v2 intact.
	pruned, err := mgr.PruneOldVersions("skill-a", 0)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneOldVersions = (%d, %v), want (1, nil)", pruned, err)
	}
	if _, err := os.Stat(v1File); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected v1 pruned, stat err=%v", err)
	}
	activeBytes2, err := os.ReadFile(filepath.Join(root, "skill-a", "run.sh"))
	if err != nil || string(activeBytes2) != "echo v2\n" {
		t.Fatalf("active v2 damaged by prune: %q err=%v", string(activeBytes2), err)
	}
}
