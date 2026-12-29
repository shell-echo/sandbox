package chunkstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/shell-echo/sandbox/internal/s3client"
)

type fakeS3ObjectStore struct {
	mu      sync.Mutex
	prefix  string
	objects map[string][]byte
	puts    atomic.Int64
	gets    atomic.Int64
	tamper  bool
}

func (f *fakeS3ObjectStore) WithPrefix(rel string) string {
	if f.prefix == "" {
		return rel
	}
	return f.prefix + "/" + rel
}

func (f *fakeS3ObjectStore) PutObject(_ context.Context, key string, data []byte, opts s3client.PutOptions) (s3client.ObjectMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.objects == nil {
		f.objects = make(map[string][]byte)
	}
	if opts.IfNoneMatch == "*" {
		if _, exists := f.objects[key]; exists {
			return s3client.ObjectMeta{}, s3client.ErrPreconditionFailed
		}
	}
	f.objects[key] = append([]byte(nil), data...)
	f.puts.Add(1)
	return s3client.ObjectMeta{Size: int64(len(data))}, nil
}

func (f *fakeS3ObjectStore) GetObjectBounded(_ context.Context, key string, limit int64) ([]byte, s3client.ObjectMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets.Add(1)
	raw, ok := f.objects[key]
	if !ok {
		return nil, s3client.ObjectMeta{}, s3client.ErrNotFound
	}
	if int64(len(raw)) > limit {
		return nil, s3client.ObjectMeta{}, s3client.ErrQuotaExceeded
	}
	cp := append([]byte(nil), raw...)
	if f.tamper && len(cp) > 0 {
		cp[0] ^= 0xff
	}
	return cp, s3client.ObjectMeta{Size: int64(len(cp))}, nil
}

func TestS3OriginDeduplicationAndMultiSlotHydratorPinning(t *testing.T) {
	ctx := context.Background()
	fakeS3 := &fakeS3ObjectStore{prefix: "sandbox-ws"}
	origin, err := NewS3Origin(fakeS3, "chunks")
	if err != nil {
		t.Fatalf("NewS3Origin: %v", err)
	}
	store, err := NewStore(origin, 4096, CacheConfig{MaxBytes: 16384, WatermarkPct: 50})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	payload := bytes.Repeat([]byte("chunkstore-multi-slot-payload-"), 400) // ~12 KiB = 3 chunks
	m1, err := store.PutStream(ctx, "ws-1-v1", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("PutStream: %v", err)
	}
	initialPuts := fakeS3.puts.Load()
	if initialPuts != int64(len(m1.Chunks)) {
		t.Fatalf("puts = %d, want %d", initialPuts, len(m1.Chunks))
	}

	// Putting identical stream again deduplicates via If-None-Match: * with zero extra PUTs.
	if _, err := store.PutStream(ctx, "ws-1-v1-dup", bytes.NewReader(payload)); err != nil {
		t.Fatalf("PutStream duplicate: %v", err)
	}
	if fakeS3.puts.Load() != initialPuts {
		t.Fatalf("expected zero duplicate PUTs, got %d vs %d", fakeS3.puts.Load(), initialPuts)
	}

	// Fresh cold node cache + MultiSlotHydrator (8 KiB max, 50% watermark = 4 KiB
	// so caching ~12 KiB of chunks fits within 2*MaxBytes and exceeds watermark on Evict).
	nodeStore, err := NewStore(origin, 4096, CacheConfig{MaxBytes: 8192, WatermarkPct: 50})
	if err != nil {
		t.Fatalf("NewStore(node): %v", err)
	}
	hyd, err := NewMultiSlotHydrator(nodeStore)
	if err != nil {
		t.Fatalf("NewMultiSlotHydrator: %v", err)
	}
	scratch := t.TempDir()
	archivePath := filepath.Join(scratch, "ws.tar")

	// Slot 1 hydrates from S3 and pins manifest in cache.
	hydrated, err := hyd.AcquireSlot(ctx, "sess-1", "slot-coding", scratch, &m1, archivePath)
	if err != nil || !hydrated {
		t.Fatalf("AcquireSlot(slot-coding) = (%v, %v), want (true, nil)", hydrated, err)
	}
	gotArchive, err := os.ReadFile(archivePath)
	if err != nil || !bytes.Equal(gotArchive, payload) {
		t.Fatalf("hydrated archive mismatch: len=%d err=%v", len(gotArchive), err)
	}
	getsAfterSlot1 := fakeS3.gets.Load()

	// Slot 2 shares the same hydrated scratch directory with ZERO extra S3 GETs.
	hydrated2, err := hyd.AcquireSlot(ctx, "sess-1", "slot-vscode", scratch, &m1, archivePath)
	if err != nil || hydrated2 {
		t.Fatalf("AcquireSlot(slot-vscode) = (%v, %v), want (false, nil)", hydrated2, err)
	}
	if fakeS3.gets.Load() != getsAfterSlot1 {
		t.Fatalf("sibling slot unexpectedly triggered S3 GETs: %d -> %d", getsAfterSlot1, fakeS3.gets.Load())
	}

	// While pinned, Evict MUST NOT evict the active workspace manifest.
	evicted, _ := nodeStore.Evict()
	if evicted != 0 || nodeStore.CachedBytes() == 0 {
		t.Fatalf("pinned workspace manifest was evicted: evicted=%d cached=%d", evicted, nodeStore.CachedBytes())
	}

	// Releasing slot 1 keeps session active (lastSlot=false).
	last, _, err := hyd.ReleaseSlot(ctx, "sess-1", "slot-coding", "", nil)
	if err != nil || last || hyd.ActiveSlotCount("sess-1") != 1 {
		t.Fatalf("ReleaseSlot(1) = (%v, %v) active=%d", last, err, hyd.ActiveSlotCount("sess-1"))
	}

	// Releasing final slot flushes incrementally and unpins so Evict can reclaim!
	modified := append(append([]byte(nil), payload[:8192]...), bytes.Repeat([]byte("Z"), 4096)...)
	last2, m2, err := hyd.ReleaseSlot(ctx, "sess-1", "slot-vscode", "ws-1-v2", bytes.NewReader(modified))
	if err != nil || !last2 || len(m2.Chunks) == 0 {
		t.Fatalf("ReleaseSlot(2) = (%v, %+v, %v)", last2, m2, err)
	}
	// Only the 1 modified tail chunk should be newly PUT!
	if fakeS3.puts.Load() != initialPuts+1 {
		t.Fatalf("expected incremental flush to PUT only 1 changed chunk, puts=%d initial=%d", fakeS3.puts.Load(), initialPuts)
	}
	evictedAfter, _ := nodeStore.Evict()
	if evictedAfter == 0 {
		t.Fatal("expected unpinned manifest to be evictable after last slot released")
	}

	// Tampered S3 chunk MUST fail SHA-256 verification.
	fakeS3.tamper = true
	if _, err := origin.GetChunk(ctx, m1.Chunks[0].Digest); !errors.Is(err, ErrChunkCorrupted) {
		t.Fatalf("expected ErrChunkCorrupted on tampered S3 chunk, got %v", err)
	}
}

type failOnceReader struct{ err error }

func (r failOnceReader) Read([]byte) (int, error) { return 0, r.err }

func TestMultiSlotHydratorSingleFlightAndRetryableFlushFailure(t *testing.T) {
	ctx := context.Background()
	fakeS3 := &fakeS3ObjectStore{prefix: "sandbox-sf"}
	origin, err := NewS3Origin(fakeS3, "chunks")
	if err != nil {
		t.Fatalf("NewS3Origin: %v", err)
	}
	seedStore, err := NewStore(origin, 4096, CacheConfig{MaxBytes: 16384, WatermarkPct: 50})
	if err != nil {
		t.Fatalf("NewStore(seed): %v", err)
	}
	payload := bytes.Repeat([]byte("single-flight-"), 300)
	manifest, err := seedStore.PutStream(ctx, "ws-sf-v1", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("PutStream: %v", err)
	}

	nodeStore, err := NewStore(origin, 4096, CacheConfig{MaxBytes: 16384, WatermarkPct: 50})
	if err != nil {
		t.Fatalf("NewStore(node): %v", err)
	}
	hyd, err := NewMultiSlotHydrator(nodeStore)
	if err != nil {
		t.Fatalf("NewMultiSlotHydrator: %v", err)
	}
	scratch := t.TempDir()
	archivePath := filepath.Join(scratch, "ws.tar")

	// 8 concurrent initial AcquireSlot calls MUST single-flight into exactly 1 S3 hydration!
	var wg sync.WaitGroup
	var hydratedCount atomic.Int32
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		slotID := "slot-" + string(rune('a'+i))
		go func(id string) {
			defer wg.Done()
			didHydrate, aErr := hyd.AcquireSlot(ctx, "sess-sf", id, scratch, &manifest, archivePath)
			if aErr != nil {
				errCh <- aErr
				return
			}
			if didHydrate {
				hydratedCount.Add(1)
			}
		}(slotID)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent AcquireSlot error: %v", e)
	}
	if got := hydratedCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 single-flight hydration, got %d", got)
	}
	if got := fakeS3.gets.Load(); got != int64(len(manifest.Chunks)) {
		t.Fatalf("expected single S3 fetch pass (%d GETs), got %d", len(manifest.Chunks), got)
	}

	// Release first 7 slots, then fail flush on final slot -> session & pin MUST remain retryable!
	for i := 0; i < 7; i++ {
		slotID := "slot-" + string(rune('a'+i))
		if _, _, err := hyd.ReleaseSlot(ctx, "sess-sf", slotID, "", nil); err != nil {
			t.Fatalf("ReleaseSlot(%s): %v", slotID, err)
		}
	}
	if _, _, err := hyd.ReleaseSlot(ctx, "sess-sf", "slot-h", "ws-sf-v2", failOnceReader{err: errors.New("disk read transient")}); err == nil {
		t.Fatal("expected flush error on failing reader")
	}
	if hyd.ActiveSlotCount("sess-sf") != 1 {
		t.Fatalf("expected final slot retained for retry after failed flush, got active=%d", hyd.ActiveSlotCount("sess-sf"))
	}
	// Retry succeeds cleanly!
	last, _, err := hyd.ReleaseSlot(ctx, "sess-sf", "slot-h", "ws-sf-v2", bytes.NewReader(payload))
	if err != nil || !last || hyd.ActiveSlotCount("sess-sf") != 0 {
		t.Fatalf("retry ReleaseSlot failed: last=%v err=%v active=%d", last, err, hyd.ActiveSlotCount("sess-sf"))
	}
}
