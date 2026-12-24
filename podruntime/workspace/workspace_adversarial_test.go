package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestZeroByteFilesCommitReadAndMaterialize(t *testing.T) {
	ctx := context.Background()
	store, err := NewGenerationalStore(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatalf("NewGenerationalStore: %v", err)
	}

	// Regression for P0-16: generation containing ONLY 0-byte files must read & materialize cleanly!
	m, err := store.WriteGeneration(ctx, "ws_empty", "c1", "op1", "", 1, []FileInput{
		{Path: "pkg/__init__.py", Mode: 0o644, Data: nil},
		{Path: ".gitkeep", Mode: 0o600, Data: []byte{}},
	}, nil, true)
	if err != nil {
		t.Fatalf("WriteGeneration empty files: %v", err)
	}
	if len(m.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %+v", m.Entries)
	}
	got, err := store.ReadFile("ws_empty", "c1", "pkg/__init__.py")
	if err != nil || len(got) != 0 {
		t.Fatalf("ReadFile empty file: err=%v len=%d", err, len(got))
	}

	target := filepath.Join(t.TempDir(), "mat")
	if err := store.Materialize(ctx, "ws_empty", "c1", target); err != nil {
		t.Fatalf("Materialize empty files: %v", err)
	}
	info, err := os.Stat(filepath.Join(target, "pkg", "__init__.py"))
	if err != nil || info.Size() != 0 {
		t.Fatalf("materialized __init__.py invalid: info=%v err=%v", info, err)
	}

	// Also verify streaming WriteGenerationFromDir with 0-byte file only.
	m2, err := store.WriteGenerationFromDir(ctx, "ws_empty", "c2", "op2", "", 2, target, DirScanOptions{})
	if err != nil || len(m2.Entries) != 2 {
		t.Fatalf("WriteGenerationFromDir empty files: err=%v m=%+v", err, m2)
	}
	target2 := filepath.Join(t.TempDir(), "mat2")
	if err := store.Materialize(ctx, "ws_empty", "c2", target2); err != nil {
		t.Fatalf("Materialize c2 empty files: %v", err)
	}
}

func TestDiffManifestsProtectsEmptyDirBecomingNonEmptyAndFileDirSwaps(t *testing.T) {
	// Regression for P0-01: base has empty dir "reports", target has "reports/result.pdf".
	// "reports" MUST NOT appear in Deletes!
	// Regression for P0-01 (nested dir -> file): base has "deep/sub/old.txt", target has file "deep".
	base := Manifest{
		Entries: []ManifestEntry{
			{Path: "reports", Type: EntryDir, Mode: 0o755},
			{Path: "swap_a", Type: EntryFile, Mode: 0o644, Size: 3, SHA256: "aaa"},
			{Path: "swap_b/child.txt", Type: EntryFile, Mode: 0o644, Size: 3, SHA256: "bbb"},
			{Path: "deep/sub/old.txt", Type: EntryFile, Mode: 0o644, Size: 3, SHA256: "fff"},
		},
	}
	target := Manifest{
		Entries: []ManifestEntry{
			{Path: "reports/result.pdf", Type: EntryFile, Mode: 0o644, Size: 10, SHA256: "ccc"},
			{Path: "swap_a/nested.txt", Type: EntryFile, Mode: 0o644, Size: 5, SHA256: "ddd"},
			{Path: "swap_b", Type: EntryFile, Mode: 0o644, Size: 4, SHA256: "eee"},
			{Path: "deep", Type: EntryFile, Mode: 0o644, Size: 4, SHA256: "ggg"},
		},
	}

	diff := DiffManifests(base, target)
	for _, d := range diff.Deletes {
		if d == "reports" {
			t.Fatalf("P0-01 regression: non-empty ancestor dir 'reports' must NOT be deleted: %+v", diff)
		}
	}
	hasPreDelete := func(p string) bool {
		for _, x := range diff.DeleteBeforeUpsert {
			if x == p {
				return true
			}
		}
		return false
	}
	if !hasPreDelete("swap_a") || !hasPreDelete("swap_b/child.txt") || !hasPreDelete("deep/sub/old.txt") || !hasPreDelete("deep/sub") || !hasPreDelete("deep") {
		t.Fatalf("expected nested dir->file intermediate dirs in DeleteBeforeUpsert, got %+v", diff)
	}
}

func TestCoordinatorEnforcesWritePossibleMonotonicEpochWorkerHealthAndReceipts(t *testing.T) {
	coord := NewCoordinator(false)
	// Writes disabled -> must reject!
	if _, err := coord.AcquireExecLease(); !errors.Is(err, ErrWritesDisabled) {
		t.Fatalf("expected ErrWritesDisabled, got %v", err)
	}

	if _, err := coord.ConfigureEpoch("ws-1", 5, 1, 1, true); err != nil {
		t.Fatalf("ConfigureEpoch 5: %v", err)
	}
	// Epoch regression rejected.
	if _, err := coord.ConfigureEpoch("ws-1", 4, 1, 1, true); !errors.Is(err, ErrEpochRegression) {
		t.Fatalf("expected ErrEpochRegression, got %v", err)
	}

	lease, err := coord.AcquireFileWriteLease()
	if err != nil {
		t.Fatalf("AcquireFileWriteLease: %v", err)
	}
	lease.Release(true)

	// Re-configuring same epoch MUST preserve dirty local_change_seq and allow revoking writes.
	st, err := coord.ConfigureEpoch("ws-1", 5, 1, 1, false)
	if err != nil || st.IsClean || st.LocalChangeSeq != 1 || st.WritePossible {
		t.Fatalf("same-epoch ConfigureEpoch failed: %+v err=%v", st, err)
	}
	if _, err := coord.AcquireFileWriteLease(); !errors.Is(err, ErrWritesDisabled) {
		t.Fatalf("expected ErrWritesDisabled after same-epoch revocation, got %v", err)
	}
	if _, err := coord.ConfigureEpoch("ws-1", 5, 1, 1, true); err != nil {
		t.Fatalf("re-enable writes: %v", err)
	}

	// Unsealed receipt (no checkpoint recorded yet) AND future SealedSeq must be rejected!
	if _, err := coord.ApplyReceipt(CommitReceipt{Epoch: 5, WorkRev: 2, SealedSeq: 1, ManifestSHA256: "sha256:unsealed"}); !errors.Is(err, ErrReceiptInvalid) {
		t.Fatalf("expected ErrReceiptInvalid when no sealed checkpoint exists, got %v", err)
	}
	if _, err := coord.ApplyReceipt(CommitReceipt{Epoch: 5, WorkRev: 2, SealedSeq: 99}); !errors.Is(err, ErrReceiptInvalid) {
		t.Fatalf("expected ErrReceiptInvalid for future sealed_seq, got %v", err)
	}

	// Worker pending cleanup must block strict seal and IsClean.
	coord.SetWorkerHealth(true, false, "cleanup pending")
	if _, _, err := coord.BeginStrictSeal(); !errors.Is(err, ErrWorkerUnhealthy) {
		t.Fatalf("expected ErrWorkerUnhealthy during pending cleanup, got %v", err)
	}
	coord.SetWorkerHealth(false, false, "")

	seq, ep, err := coord.BeginStrictSeal()
	if err != nil || seq != 1 || ep != 5 {
		t.Fatalf("BeginStrictSeal: seq=%d ep=%d err=%v", seq, ep, err)
	}
	coord.EndStrictSeal(seq, "sha256:manifest-1")

	// Wrong manifest digest rejected; matching receipt marks clean.
	if _, err := coord.ApplyReceipt(CommitReceipt{Epoch: 5, WorkRev: 2, SealedSeq: 1, ManifestSHA256: "sha256:wrong"}); !errors.Is(err, ErrReceiptInvalid) {
		t.Fatalf("expected ErrReceiptInvalid on wrong manifest digest, got %v", err)
	}
	stClean, err := coord.ApplyReceipt(CommitReceipt{Epoch: 5, WorkRev: 2, SealedSeq: 1, ManifestSHA256: "sha256:manifest-1"})
	if err != nil || !stClean.IsClean {
		t.Fatalf("expected clean after valid receipt, got %+v err=%v", stClean, err)
	}
}

func TestGCRejectsInvalidIDsAndAbortsOnUnreadableKeepManifest(t *testing.T) {
	store, err := NewGenerationalStore(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatalf("NewGenerationalStore: %v", err)
	}
	if err := store.MarkForDelete("ws1", "../escape"); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("expected MarkForDelete to reject traversal commit_id, got %v", err)
	}
	// Passing a missing/unreadable keepCommitID must abort GC cleanly.
	if _, err := store.SweepMarked("ws1", []string{"nonexistent_commit"}); err == nil {
		t.Fatalf("expected SweepMarked to abort when retained manifest cannot be loaded")
	}
}
