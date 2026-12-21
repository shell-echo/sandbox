package kms

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/secretref"
	"github.com/shell-echo/sandbox/product"
)

func TestKMSStore_DurableErasureFencingAndConcurrentRace(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	v1 := testVersion(now, "v1", secretref.KeyActive)
	bindings := testBindingSet(t, &now, "v1", v1)

	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(i + 17)
	}
	provider := &memoryEnvelopeProvider{
		keys: memoryKeyProvider{
			keys: map[string][]byte{
				v1.Reference.String() + "\x00v1": kek,
			},
		},
	}

	store, err := New(root, provider, bindings)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var _ product.RecordingErasureFencer = store

	ctx := context.Background()
	handle, err := store.CreateKeyReference(ctx, "tenant-a", "rec-kms-1")
	if err != nil {
		t.Fatalf("CreateKeyReference: %v", err)
	}
	ref1, created1, err := store.PutSegmentCreate(ctx, "tenant-a", "rec-kms-1", handle, 1, []byte("kms-segment-1"))
	if err != nil || !created1 {
		t.Fatalf("PutSegmentCreate(1): ref=%q created=%v err=%v", ref1, created1, err)
	}
	if refDup, createdDup, err := store.PutSegmentCreate(ctx, "tenant-a", "rec-kms-1", handle, 1, []byte("kms-segment-1")); err != nil || createdDup || refDup != ref1 {
		t.Fatalf("PutSegmentCreate(1, dup): ref=%q created=%v err=%v", refDup, createdDup, err)
	}
	if _, _, err := store.PutSegmentCreate(ctx, "tenant-a", "rec-kms-1", handle, 1, []byte("different-kms-payload")); !errors.Is(err, product.ErrVersionConflict) {
		t.Fatalf("PutSegmentCreate(1, conflict): got %v, want ErrVersionConflict", err)
	}

	// Race concurrent PutSegment calls against DeleteRecording.
	var wg sync.WaitGroup
	for seq := int64(2); seq <= 10; seq++ {
		wg.Add(1)
		go func(s int64) {
			defer wg.Done()
			_, _ = store.PutSegment(ctx, "tenant-a", "rec-kms-1", handle, s, []byte("late-kms-segment"))
		}(seq)
	}
	if err := store.DeleteRecording(ctx, "tenant-a", "rec-kms-1", handle); err != nil {
		t.Fatalf("DeleteRecording: %v", err)
	}
	wg.Wait()

	// Recording directory must not exist after erasure.
	if _, err := os.Lstat(store.recordingDirectory("tenant-a", "rec-kms-1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected recording directory removed after DeleteRecording, stat err = %v", err)
	}

	// Post-erasure PutSegment and ReadSegment fail closed BEFORE calling KMS OpenEnvelope.
	openBefore := provider.openCalls
	if _, err := store.PutSegment(ctx, "tenant-a", "rec-kms-1", handle, 11, []byte("after-erase")); !errors.Is(err, product.ErrControlStale) {
		t.Fatalf("expected ErrControlStale on post-erase PutSegment, got %v", err)
	}
	if _, err := store.ReadSegment(ctx, "tenant-a", "rec-kms-1", handle, 1, ref1); !errors.Is(err, product.ErrControlStale) {
		t.Fatalf("expected ErrControlStale on post-erase ReadSegment, got %v", err)
	}
	if provider.openCalls != openBefore {
		t.Fatalf("fenced recording must not call KMS OpenEnvelope; openCalls delta = %d", provider.openCalls-openBefore)
	}

	// Fence survives restart and repeated DeleteRecording is idempotent.
	restarted, err := New(root, provider, bindings)
	if err != nil {
		t.Fatalf("New(restart): %v", err)
	}
	if _, err := restarted.PutSegment(ctx, "tenant-a", "rec-kms-1", handle, 12, []byte("after-restart")); !errors.Is(err, product.ErrControlStale) {
		t.Fatalf("expected ErrControlStale after restart, got %v", err)
	}
	if err := restarted.DeleteRecording(ctx, "tenant-a", "rec-kms-1", handle); err != nil {
		t.Fatalf("repeated DeleteRecording failed: %v", err)
	}
}
