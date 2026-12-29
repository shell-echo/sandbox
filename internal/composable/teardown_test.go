package composable

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/composable/lifecycle"
)

type runtimeRefTestAllocator struct {
	ref *RuntimeRef
}

func (a *runtimeRefTestAllocator) Allocate(_ context.Context, req AllocationRequest) (AllocationResult, error) {
	return AllocationResult{
		SlotID:       req.SlotID,
		ResourceKind: ResourceKindComposableSlot,
		RuntimeRef:   a.ref.Clone(),
	}, nil
}

func (a *runtimeRefTestAllocator) DestroySlot(_ context.Context, _ string, _ DestroySlotRequest) error {
	return nil
}

func TestRuntimeRefPersistsAcrossStoreReloadAndStateStoreFencing(t *testing.T) {
	ctx := context.Background()
	storePath := filepath.Join(t.TempDir(), "state.json")
	st, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	ref := &RuntimeRef{
		Driver:  "kubernetes",
		Version: 1,
		Data:    json.RawMessage(`{"pod_uid":"uid-123","boot_generation":"boot-1"}`),
	}
	mgr, err := NewManager(nil,
		WithStateStore(st),
		WithRichAllocator(&runtimeRefTestAllocator{ref: ref}),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-ref",
		TenantID:     "tenant-a",
		OwnerSubject: "alice",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	codingSlot := ws.Slots[CapabilityCoding]
	if codingSlot.RuntimeRef == nil || codingSlot.RuntimeRef.Driver != "kubernetes" || codingSlot.RuntimeRef.Version != 1 {
		t.Fatalf("unexpected RuntimeRef on created slot: %+v", codingSlot.RuntimeRef)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close store: %v", err)
	}

	// Re-open store from disk and verify opaque RuntimeRef survived persistence intact.
	reloaded, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer reloaded.Close()

	persisted, ok := reloaded.GetWorkspaceExact("tenant-a", "ws-ref")
	if !ok {
		t.Fatal("expected persisted workspace after reload")
	}
	pSlot := persisted.Slots[string(CapabilityCoding)]
	if pSlot == nil || pSlot.RuntimeRef == nil || string(pSlot.RuntimeRef.Data) != string(ref.Data) {
		t.Fatalf("RuntimeRef lost across reload: %+v", pSlot)
	}

	// Wrong generation fence MUST be a safe no-op on MarkSlotStateFenced and DeleteSlotFenced.
	staleFence := lifecycle.SlotFence{
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-ref",
		WorkspaceGeneration: ws.Generation,
		CapabilityID:        string(CapabilityCoding),
		SlotID:              codingSlot.SlotID,
		SlotGeneration:      codingSlot.SlotGeneration + 1,
	}
	if err := reloaded.MarkSlotStateFenced(ctx, staleFence, SlotStateUpdate{
		State:         SlotOutcomeUnknown,
		LastErrorCode: "stale_should_ignore",
		Now:           time.Now().UTC(),
	}); err != nil {
		t.Fatalf("MarkSlotStateFenced stale: %v", err)
	}
	deleted, err := reloaded.DeleteSlotFenced(ctx, staleFence, time.Now().UTC())
	if err != nil || deleted {
		t.Fatalf("stale DeleteSlotFenced = (%v, %v), want (false, nil)", deleted, err)
	}

	// Exact fence succeeds once and is idempotent on second call.
	exactFence := staleFence
	exactFence.SlotGeneration = codingSlot.SlotGeneration
	deleted, err = reloaded.DeleteSlotFenced(ctx, exactFence, time.Now().UTC())
	if err != nil || !deleted {
		t.Fatalf("exact DeleteSlotFenced = (%v, %v), want (true, nil)", deleted, err)
	}
	deletedAgain, err := reloaded.DeleteSlotFenced(ctx, exactFence, time.Now().UTC())
	if err != nil || deletedAgain {
		t.Fatalf("second DeleteSlotFenced = (%v, %v), want (false, nil)", deletedAgain, err)
	}
}
