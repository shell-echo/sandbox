package chunkstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestChunkStoreDeduplicationReadThroughAndPinAwareEviction(t *testing.T) {
	ctx := context.Background()
	origin := NewMemoryOrigin()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	store, err := NewStore(origin, 4096, CacheConfig{
		MaxBytes:     12000,
		WatermarkPct: 75, // target = 9000 bytes
		TTL:          1 * time.Hour,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Build two streams sharing an identical first 4096-byte chunk.
	sharedBlock := bytes.Repeat([]byte("A"), 4096)
	stream1 := append(append([]byte(nil), sharedBlock...), bytes.Repeat([]byte("B"), 4096)...)
	stream2 := append(append([]byte(nil), sharedBlock...), bytes.Repeat([]byte("C"), 4096)...)
	stream3 := bytes.Repeat([]byte("D"), 4096)

	m1, err := store.PutStream(ctx, "art-1", bytes.NewReader(stream1))
	if err != nil {
		t.Fatalf("PutStream art-1: %v", err)
	}
	now = now.Add(5 * time.Minute)
	m2, err := store.PutStream(ctx, "art-2", bytes.NewReader(stream2))
	if err != nil {
		t.Fatalf("PutStream art-2: %v", err)
	}
	now = now.Add(5 * time.Minute)
	if _, err := store.PutStream(ctx, "art-3", bytes.NewReader(stream3)); err != nil {
		t.Fatalf("PutStream art-3: %v", err)
	}

	// Verify deduplication: 3 streams (5 chunks total) stored only 4 unique chunks.
	unique, puts, _ := origin.Stats()
	if unique != 4 || puts != 4 {
		t.Fatalf("expected 4 unique deduplicated chunks in origin, got unique=%d puts=%d", unique, puts)
	}

	// Pin coldest artifact art-1 so Evict skips it and evicts unpinned art-2 & art-3
	// until cached bytes drop below 9000 (leaving pinned art-1 = 8192 bytes).
	store.Pin("art-1")
	evicted, freed := store.Evict()
	if evicted != 2 || freed != 8192 || store.CachedBytes() != 8192 {
		t.Fatalf("expected 2 unpinned artifacts evicted (8192 freed, 8192 pinned remaining), got evicted=%d freed=%d cached=%d", evicted, freed, store.CachedBytes())
	}

	// Reading art-1 stays 100% cache hit (zero origin gets).
	var out1 bytes.Buffer
	if err := store.ReadStream(ctx, m1, &out1); err != nil {
		t.Fatalf("ReadStream art-1: %v", err)
	}
	if !bytes.Equal(out1.Bytes(), stream1) {
		t.Fatalf("art-1 content mismatch")
	}
	_, _, getsBefore := origin.Stats()
	if getsBefore != 0 {
		t.Fatalf("expected 0 origin gets for pinned art-1, got %d", getsBefore)
	}

	// Reading evicted art-2 transparently fetches missing chunk from origin.
	var out2 bytes.Buffer
	if err := store.ReadStream(ctx, m2, &out2); err != nil {
		t.Fatalf("ReadStream art-2: %v", err)
	}
	if !bytes.Equal(out2.Bytes(), stream2) {
		t.Fatalf("art-2 content mismatch")
	}
	_, _, getsAfter := origin.Stats()
	if getsAfter != 1 {
		t.Fatalf("expected 1 origin get for evicted unique chunk of art-2, got %d", getsAfter)
	}

	// Unpin art-1 and advance past TTL -> Evict purges everything cleanly.
	store.Unpin("art-1")
	now = now.Add(2 * time.Hour)
	evictedAll, _ := store.Evict()
	if evictedAll == 0 || store.CachedBytes() != 0 {
		t.Fatalf("expected TTL eviction to clear cache, got evicted=%d remaining=%d", evictedAll, store.CachedBytes())
	}
}

func TestDiskOriginAtomicVerifiedRestoreAndZeroLengthChecks(t *testing.T) {
	ctx := context.Background()
	origin, err := NewDiskOrigin(filepath.Join(t.TempDir(), "chunks"))
	if err != nil {
		t.Fatalf("NewDiskOrigin: %v", err)
	}
	store, err := NewStore(origin, 4096, CacheConfig{MaxBytes: 16384})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	payload := bytes.Repeat([]byte("shell-echo-chunk-"), 600)
	manifest, err := store.PutStream(ctx, "disk-art-1", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("PutStream: %v", err)
	}

	// ReadStreamVerified rejects empty StreamSHA256.
	noDigest := manifest
	noDigest.StreamSHA256 = ""
	if err := store.ReadStreamVerified(ctx, noDigest, &bytes.Buffer{}); !errors.Is(err, ErrChunkCorrupted) {
		t.Fatalf("ReadStreamVerified(empty digest) err=%v, want ErrChunkCorrupted", err)
	}

	// Zero-length TotalBytes mismatch with non-empty chunks must be rejected.
	zeroTotal := manifest
	zeroTotal.TotalBytes = 0
	if err := store.ReadStream(ctx, zeroTotal, &bytes.Buffer{}); !errors.Is(err, ErrChunkCorrupted) {
		t.Fatalf("ReadStream(zero TotalBytes mismatch) err=%v, want ErrChunkCorrupted", err)
	}

	// Atomic file restore writes verified bytes and never leaves destination modified on corruption.
	destDir := t.TempDir()
	destPath := filepath.Join(destDir, "restored.bin")
	if err := os.WriteFile(destPath, []byte("old-good-file"), 0o644); err != nil {
		t.Fatal(err)
	}
	corrupted := manifest
	corrupted.StreamSHA256 = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if err := store.ReadStreamToFileAtomic(ctx, corrupted, destPath, 0o640); !errors.Is(err, ErrChunkCorrupted) {
		t.Fatalf("ReadStreamToFileAtomic(corrupted) err=%v, want ErrChunkCorrupted", err)
	}
	// Existing file MUST be completely untouched after failed restore.
	gotOld, err := os.ReadFile(destPath)
	if err != nil || string(gotOld) != "old-good-file" {
		t.Fatalf("destination corrupted after failed atomic restore: %q, %v", gotOld, err)
	}

	// Valid manifest atomically replaces destination with exact bytes.
	if err := store.ReadStreamToFileAtomic(ctx, manifest, destPath, 0o640); err != nil {
		t.Fatalf("ReadStreamToFileAtomic(valid): %v", err)
	}
	gotNew, err := os.ReadFile(destPath)
	if err != nil || !bytes.Equal(gotNew, payload) {
		t.Fatalf("atomic restored bytes mismatch (len=%d vs %d)", len(gotNew), len(payload))
	}
}
