package local

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/shell-echo/sandbox/product"
)

func TestLocalStore_DurableErasureFencingAndConcurrentRace(t *testing.T) {
	root := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	store, err := New(root, key)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var _ product.RecordingErasureFencer = store

	ctx := context.Background()
	keyRef, err := store.CreateKeyReference(ctx, "tenant_a", "rec_fence_1")
	if err != nil {
		t.Fatalf("CreateKeyReference: %v", err)
	}
	ref1, created1, err := store.PutSegmentCreate(ctx, "tenant_a", "rec_fence_1", keyRef, 1, []byte("segment-1"))
	if err != nil || !created1 {
		t.Fatalf("PutSegmentCreate(1): ref=%q created=%v err=%v", ref1, created1, err)
	}
	if refDup, createdDup, err := store.PutSegmentCreate(ctx, "tenant_a", "rec_fence_1", keyRef, 1, []byte("segment-1")); err != nil || createdDup || refDup != ref1 {
		t.Fatalf("PutSegmentCreate(1, dup): ref=%q created=%v err=%v", refDup, createdDup, err)
	}
	if _, _, err := store.PutSegmentCreate(ctx, "tenant_a", "rec_fence_1", keyRef, 1, []byte("different-payload")); !errors.Is(err, product.ErrVersionConflict) {
		t.Fatalf("PutSegmentCreate(1, conflict): got %v, want ErrVersionConflict", err)
	}

	// Race concurrent PutSegment writers against DeleteRecording.
	var wg sync.WaitGroup
	for seq := int64(2); seq <= 12; seq++ {
		wg.Add(1)
		go func(s int64) {
			defer wg.Done()
			_, _ = store.PutSegment(ctx, "tenant_a", "rec_fence_1", keyRef, s, []byte("late-segment"))
		}(seq)
	}
	if err := store.DeleteRecording(ctx, "tenant_a", "rec_fence_1", keyRef); err != nil {
		t.Fatalf("DeleteRecording: %v", err)
	}
	wg.Wait()

	// Recording directory must be completely gone (zero orphan segments).
	if _, err := os.Lstat(store.recordingDirectory("tenant_a", "rec_fence_1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected recording directory removed after DeleteRecording, stat err = %v", err)
	}

	// Late PutSegment and ReadSegment must fail closed with ErrControlStale.
	if _, err := store.PutSegment(ctx, "tenant_a", "rec_fence_1", keyRef, 13, []byte("after-delete")); !errors.Is(err, product.ErrControlStale) {
		t.Fatalf("expected ErrControlStale on post-delete PutSegment, got %v", err)
	}
	if _, err := store.ReadSegment(ctx, "tenant_a", "rec_fence_1", keyRef, 1, ref1); !errors.Is(err, product.ErrControlStale) {
		t.Fatalf("expected ErrControlStale on post-delete ReadSegment, got %v", err)
	}

	// Fence must survive store restart on the same root.
	restarted, err := New(root, key)
	if err != nil {
		t.Fatalf("New(restart): %v", err)
	}
	if _, err := restarted.PutSegment(ctx, "tenant_a", "rec_fence_1", keyRef, 14, []byte("after-restart")); !errors.Is(err, product.ErrControlStale) {
		t.Fatalf("expected ErrControlStale after restart, got %v", err)
	}
	// Repeated DeleteRecording is idempotent.
	if err := restarted.DeleteRecording(ctx, "tenant_a", "rec_fence_1", keyRef); err != nil {
		t.Fatalf("repeated DeleteRecording must be idempotent, got %v", err)
	}
}
