package workspace

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteGenerationFromDirStreamingIncrementalAndDiff(t *testing.T) {
	ctx := context.Background()
	store, err := NewGenerationalStore(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatalf("NewGenerationalStore: %v", err)
	}

	srcDir := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, ".venv"), 0o755); err != nil {
		t.Fatalf("mkdir .venv: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "empty"), 0o755); err != nil {
		t.Fatalf("mkdir empty: %v", err)
	}
	// Create a 2 MiB file (well above packThresholdBytes) + small file + excluded venv file + symlink.
	large := bytes.Repeat([]byte("S"), 2<<20)
	if err := os.WriteFile(filepath.Join(srcDir, "video.bin"), large, 0o644); err != nil {
		t.Fatalf("write large: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "note.txt"), []byte("hello v1"), 0o600); err != nil {
		t.Fatalf("write note: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, ".venv", "ignored.py"), []byte("ignored"), 0o644); err != nil {
		t.Fatalf("write venv: %v", err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(srcDir, "badlink")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	opts := DirScanOptions{
		ExcludeDirs:          []string{".venv", "node_modules"},
		EnforceCaseFold:      true,
		AllowSkipUnsupported: true,
	}
	m1, err := store.WriteGenerationFromDir(ctx, "ws_stream", "c1", "op1", "", 1, srcDir, opts)
	if err != nil {
		t.Fatalf("WriteGenerationFromDir c1: %v", err)
	}
	if len(m1.SkippedUnsupported) != 1 || m1.SkippedUnsupported[0] != "badlink" {
		t.Fatalf("expected badlink in SkippedUnsupported, got %v", m1.SkippedUnsupported)
	}
	if len(m1.Entries) != 3 { // empty/, sub/note.txt, video.bin
		t.Fatalf("expected 3 entries (excluding .venv and badlink), got %+v", m1.Entries)
	}

	// Mutate only sub/note.txt, delete empty, keep 2 MiB video.bin untouched.
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "note.txt"), []byte("hello v2"), 0o600); err != nil {
		t.Fatalf("update note: %v", err)
	}
	_ = os.Remove(filepath.Join(srcDir, "empty"))

	m2, err := store.WriteGenerationFromDir(ctx, "ws_stream", "c2", "op2", "c1", 2, srcDir, opts)
	if err != nil {
		t.Fatalf("WriteGenerationFromDir c2: %v", err)
	}
	diff := DiffManifests(m1, m2)
	if len(diff.Unchanged) != 1 || diff.Unchanged[0] != "video.bin" {
		t.Fatalf("expected video.bin unchanged, got %+v", diff)
	}
	if len(diff.Upserts) != 1 || diff.Upserts[0].Path != "sub/note.txt" {
		t.Fatalf("expected sub/note.txt upserted, got %+v", diff)
	}
	if len(diff.Deletes) != 1 || diff.Deletes[0] != "empty" {
		t.Fatalf("expected empty deleted, got %+v", diff)
	}

	// Verify incremental reuse: video.bin still points to c1.
	for _, e := range m2.Entries {
		if e.Path == "video.bin" && e.CommitID != "c1" {
			t.Fatalf("expected video.bin to reuse c1, got %q", e.CommitID)
		}
	}

	// Stream-materialize c2 to a clean directory and verify 2 MiB payload byte-for-byte.
	outDir := filepath.Join(t.TempDir(), "restored")
	if err := store.Materialize(ctx, "ws_stream", "c2", outDir); err != nil {
		t.Fatalf("Materialize c2: %v", err)
	}
	gotLarge, err := os.ReadFile(filepath.Join(outDir, "video.bin"))
	if err != nil || !bytes.Equal(gotLarge, large) {
		t.Fatalf("restored video.bin mismatch: err=%v len=%d", err, len(gotLarge))
	}
	gotNote, err := os.ReadFile(filepath.Join(outDir, "sub", "note.txt"))
	if err != nil || string(gotNote) != "hello v2" {
		t.Fatalf("restored sub/note.txt mismatch: err=%v got=%q", err, string(gotNote))
	}
}
