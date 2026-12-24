package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalStateTrackerLateACKAndEpochFencing(t *testing.T) {
	tr := NewLocalStateTracker("ws-1", 5, 10, 2)
	if tr.WritePossible() {
		t.Fatalf("writes should start disabled")
	}
	tr.EnableWrites()
	if !tr.WritePossible() || !tr.IsClean() {
		t.Fatalf("expected enabled and clean initially")
	}

	// Mutation 1 + commit receipt for seq 1, while mutation 2 happens before late ACK arrives.
	seq1 := tr.RecordMutation()
	if seq1 != 1 || tr.IsClean() {
		t.Fatalf("expected seq=1 dirty")
	}
	tr.BeginWrite()
	if err := tr.ApplyReceipt(CommitReceipt{OperationID: "op-1", Epoch: 5, WorkRev: 11, CommitID: "c1", SealedSeq: 1}); err != nil {
		t.Fatalf("ApplyReceipt: %v", err)
	}
	// Still dirty because a write is in flight.
	if tr.IsClean() {
		t.Fatalf("expected dirty while in-flight write active")
	}
	seq2 := tr.EndWrite(true)
	if seq2 != 2 || tr.IsClean() {
		t.Fatalf("expected seq=2 dirty after second mutation")
	}

	// Foreign epoch receipt must be rejected.
	if err := tr.ApplyReceipt(CommitReceipt{OperationID: "op-old", Epoch: 4, WorkRev: 99, CommitID: "c99", SealedSeq: 99}); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("expected ErrEpochMismatch, got %v", err)
	}

	// Late ACK for seq 1 must not regress work_rev or clear seq 2.
	if err := tr.ApplyReceipt(CommitReceipt{OperationID: "op-1-late", Epoch: 5, WorkRev: 11, CommitID: "c1", SealedSeq: 1}); err != nil {
		t.Fatalf("late ApplyReceipt: %v", err)
	}
	if tr.IsClean() {
		t.Fatalf("late ACK must not clear newer local mutation seq=2")
	}

	// Receipt sealing seq 2 marks tracker clean.
	if err := tr.ApplyReceipt(CommitReceipt{OperationID: "op-2", Epoch: 5, WorkRev: 12, CommitID: "c2", SealedSeq: 2}); err != nil {
		t.Fatalf("ApplyReceipt seq2: %v", err)
	}
	if !tr.IsClean() {
		t.Fatalf("expected clean after seq=2 confirmed")
	}
}

func TestGenerationalStoreIncrementalReusePackingGCAndMaterialize(t *testing.T) {
	ctx := context.Background()
	store, err := NewGenerationalStore(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatalf("NewGenerationalStore: %v", err)
	}

	largePayload := bytes.Repeat([]byte("L"), DefaultPackThresholdBytes+4096)
	smallA := []byte("small file alpha")
	smallB := []byte("small file beta")

	// Generation 1: 1 large standalone file + 2 packed small files + 1 empty dir.
	m1, err := store.WriteGeneration(
		ctx,
		"ws_alpha", "commit_001", "op_001", "",
		1,
		[]FileInput{
			{Path: "big.bin", Mode: 0o644, Data: largePayload},
			{Path: "notes/a.txt", Mode: 0o644, Data: smallA},
			{Path: "notes/b.txt", Mode: 0o600, Data: smallB},
		},
		[]string{"empty_dir"},
		true,
	)
	if err != nil {
		t.Fatalf("WriteGeneration 1: %v", err)
	}
	if m1.ManifestSHA256 == "" || len(m1.Entries) != 4 {
		t.Fatalf("unexpected manifest 1: %+v", m1)
	}

	// Generation 2: keep big.bin and notes/a.txt unchanged, update notes/c.txt, delete notes/b.txt.
	smallC := []byte("new file gamma")
	m2, err := store.WriteGeneration(
		ctx,
		"ws_alpha", "commit_002", "op_002", "commit_001",
		2,
		[]FileInput{
			{Path: "big.bin", Mode: 0o644, Data: largePayload},
			{Path: "notes/a.txt", Mode: 0o644, Data: smallA},
			{Path: "notes/c.txt", Mode: 0o644, Data: smallC},
		},
		nil,
		true,
	)
	if err != nil {
		t.Fatalf("WriteGeneration 2: %v", err)
	}

	// Verify incremental reuse: big.bin and notes/a.txt still point to commit_001.
	entryByPath := make(map[string]ManifestEntry, len(m2.Entries))
	for _, e := range m2.Entries {
		entryByPath[e.Path] = e
	}
	if entryByPath["big.bin"].CommitID != "commit_001" {
		t.Fatalf("expected big.bin to reuse commit_001, got %q", entryByPath["big.bin"].CommitID)
	}
	if entryByPath["notes/a.txt"].CommitID != "commit_001" {
		t.Fatalf("expected notes/a.txt to reuse commit_001, got %q", entryByPath["notes/a.txt"].CommitID)
	}
	if entryByPath["notes/c.txt"].CommitID != "commit_002" {
		t.Fatalf("expected notes/c.txt in commit_002, got %q", entryByPath["notes/c.txt"].CommitID)
	}
	if len(m2.Deletes) != 1 || m2.Deletes[0] != "notes/b.txt" {
		t.Fatalf("expected deletes=[notes/b.txt], got %v", m2.Deletes)
	}

	// Read back verified content across both generations.
	gotBig, err := store.ReadFile("ws_alpha", "commit_002", "big.bin")
	if err != nil || !bytes.Equal(gotBig, largePayload) {
		t.Fatalf("ReadFile big.bin mismatch: err=%v len=%d", err, len(gotBig))
	}
	gotA, err := store.ReadFile("ws_alpha", "commit_002", "notes/a.txt")
	if err != nil || !bytes.Equal(gotA, smallA) {
		t.Fatalf("ReadFile notes/a.txt mismatch: err=%v got=%q", err, string(gotA))
	}

	// Two-phase GC: pinned generation cannot be marked.
	store.Pin("ws_alpha", "commit_001")
	if err := store.MarkForDelete("ws_alpha", "commit_001"); !errors.Is(err, ErrGenerationPinned) {
		t.Fatalf("expected ErrGenerationPinned, got %v", err)
	}
	store.Unpin("ws_alpha", "commit_001")
	if err := store.MarkForDelete("ws_alpha", "commit_001"); err != nil {
		t.Fatalf("MarkForDelete after unpin: %v", err)
	}

	// Sweep while keeping commit_002 must preserve commit_001 because commit_002 references it!
	deleted, err := store.SweepMarked("ws_alpha", []string{"commit_002"})
	if err != nil {
		t.Fatalf("SweepMarked: %v", err)
	}
	if len(deleted) != 0 {
		t.Fatalf("commit_001 is still referenced by commit_002 and must not be deleted: %v", deleted)
	}

	// Generation 3 written after commit_001 was marked must NOT reuse commit_001 objects.
	m3, err := store.WriteGeneration(
		ctx,
		"ws_alpha", "commit_003", "op_003", "commit_002",
		3,
		[]FileInput{
			{Path: "big.bin", Mode: 0o644, Data: largePayload},
			{Path: "notes/c.txt", Mode: 0o644, Data: smallC},
		},
		nil,
		true,
	)
	if err != nil {
		t.Fatalf("WriteGeneration 3: %v", err)
	}
	for _, e := range m3.Entries {
		if e.CommitID == "commit_001" {
			t.Fatalf("generation 3 reused marked-for-delete commit_001 for %s", e.Path)
		}
	}

	// Now keeping only commit_003 allows commit_001 to be swept cleanly.
	deleted, err = store.SweepMarked("ws_alpha", []string{"commit_003"})
	if err != nil {
		t.Fatalf("SweepMarked final: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != "commit_001" {
		t.Fatalf("expected commit_001 swept, got %v", deleted)
	}

	// Materialize commit_003 over an existing directory containing stale files.
	target := filepath.Join(t.TempDir(), "workspace")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	if err := os.WriteFile(filepath.Join(target, "stale.txt"), []byte("stale"), 0o644); err != nil {
		t.Fatalf("write stale: %v", err)
	}
	if err := store.Materialize(ctx, "ws_alpha", "commit_003", target); err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "stale.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale.txt removed after atomic materialize")
	}
	matC, err := os.ReadFile(filepath.Join(target, "notes", "c.txt"))
	if err != nil || !bytes.Equal(matC, smallC) {
		t.Fatalf("materialized notes/c.txt mismatch: err=%v got=%q", err, string(matC))
	}

	// Materialize into a directory whose parent is read-only (simulating a
	// mounted /workspace volume on a ReadOnlyRootFilesystem container).
	roParent := filepath.Join(t.TempDir(), "ro-root")
	roTarget := filepath.Join(roParent, "workspace")
	if err := os.MkdirAll(roTarget, 0o755); err != nil {
		t.Fatalf("mkdir roTarget: %v", err)
	}
	if err := os.WriteFile(filepath.Join(roTarget, "old.txt"), []byte("old"), 0o644); err != nil {
		t.Fatalf("write old.txt: %v", err)
	}
	if err := os.Chmod(roParent, 0o555); err != nil {
		t.Fatalf("chmod roParent: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roParent, 0o755) })
	if err := store.Materialize(ctx, "ws_alpha", "commit_003", roTarget); err != nil {
		t.Fatalf("Materialize on read-only parent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(roTarget, "old.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected old.txt removed on mountpoint materialize")
	}
	roMatC, err := os.ReadFile(filepath.Join(roTarget, "notes", "c.txt"))
	if err != nil || !bytes.Equal(roMatC, smallC) {
		t.Fatalf("mountpoint materialized notes/c.txt mismatch: err=%v got=%q", err, string(roMatC))
	}
}

func TestGenerationalStoreRejectsUnsafePathsCollisionsAndHardlinks(t *testing.T) {
	ctx := context.Background()
	store, err := NewGenerationalStore(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatalf("NewGenerationalStore: %v", err)
	}

	badPaths := []string{"", "/abs/path", "../escape", "a/../b", `a\b`, "bad\x00name", "bad\nname"}
	for _, p := range badPaths {
		if _, err := NormalizeRelativePath(p); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for %q, got %v", p, err)
		}
	}

	// File/directory prefix collision.
	if _, err := store.WriteGeneration(ctx, "ws1", "c1", "op1", "", 0, []FileInput{
		{Path: "a/b", Data: []byte("file")},
		{Path: "a/b/c", Data: []byte("descendant")},
	}, nil, false); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath on file/dir collision, got %v", err)
	}

	// Case-folding collision when enabled.
	if _, err := store.WriteGeneration(ctx, "ws1", "c2", "op2", "", 0, []FileInput{
		{Path: "Report.txt", Data: []byte("1")},
		{Path: "report.txt", Data: []byte("2")},
	}, nil, true); !errors.Is(err, ErrCaseConflict) {
		t.Fatalf("expected ErrCaseConflict, got %v", err)
	}

	// Hardlink tampering on immutable blob must fail closed with ErrIntegrity.
	m, err := store.WriteGeneration(ctx, "ws1", "c3", "op3", "", 0, []FileInput{
		{Path: "clean.txt", Data: []byte("immutable")},
	}, nil, true)
	if err != nil {
		t.Fatalf("WriteGeneration c3: %v", err)
	}
	packPath := filepath.Join(store.genDir("ws1", "c3"), filepath.FromSlash(m.Entries[0].DataRel))
	if err := os.Link(packPath, packPath+".hardlink"); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	if _, err := store.ReadFile("ws1", "c3", "clean.txt"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected ErrIntegrity on st_nlink > 1, got %v", err)
	}
}
