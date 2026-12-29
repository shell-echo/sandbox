package pgstore

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/lifecycle"
)

type fakeHAAllocator struct {
	mu        sync.Mutex
	created   map[string]bool
	destroyed int
}

func (a *fakeHAAllocator) Allocate(_ context.Context, req composable.AllocationRequest) (composable.AllocationResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.created == nil {
		a.created = make(map[string]bool)
	}
	a.created[req.SlotID] = true
	return composable.AllocationResult{
		SlotID:       req.SlotID,
		ResourceKind: composable.ResourceKindComposableSlot,
	}, nil
}

func (a *fakeHAAllocator) DestroySlot(_ context.Context, slotID string, _ composable.DestroySlotRequest) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.created, slotID)
	a.destroyed++
	return nil
}

func TestPGStoreDualReplicaLeasesOperationsPinsAndOutboxChaos(t *testing.T) {
	ctx := context.Background()
	shared := NewMemoryBackend()

	nowVal := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return nowVal
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		nowVal = nowVal.Add(d)
		clkMu.Unlock()
	}

	repA, err := NewWithBackend(shared, Config{StoreKey: "cluster-1", ReplicaID: "replica-a", Clock: nowFn})
	if err != nil {
		t.Fatalf("NewWithBackend(A): %v", err)
	}
	repB, err := NewWithBackend(shared, Config{StoreKey: "cluster-1", ReplicaID: "replica-b", Clock: nowFn})
	if err != nil {
		t.Fatalf("NewWithBackend(B): %v", err)
	}
	defer repA.Close()
	defer repB.Close()

	// 1. Workspace lifecycle lease + monotonic fencing token prevents split-brain!
	leaseA, err := repA.AcquireWorkspaceLease(ctx, "tenant-1", "ws-ha-1", 10*time.Second)
	if err != nil || leaseA.Fence != 1 {
		t.Fatalf("AcquireWorkspaceLease(A) = (%+v, %v)", leaseA, err)
	}
	if _, err := repB.AcquireWorkspaceLease(ctx, "tenant-1", "ws-ha-1", 10*time.Second); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict for replica-b while lease-a active, got %v", err)
	}
	// Advance past leaseA expiry -> replica-b takes over with Fence=2!
	advance(11 * time.Second)
	leaseB, err := repB.AcquireWorkspaceLease(ctx, "tenant-1", "ws-ha-1", 10*time.Second)
	if err != nil || leaseB.Fence != 2 {
		t.Fatalf("AcquireWorkspaceLease(B after expiry) = (%+v, %v)", leaseB, err)
	}
	// Stale replica-a trying to renew its expired fence MUST fail with ErrStaleFence!
	if _, err := repA.RenewWorkspaceLease(ctx, leaseA, 10*time.Second); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("expected ErrStaleFence on stale replica-a renew, got %v", err)
	}
	if err := repB.ReleaseWorkspaceLease(ctx, leaseB); err != nil {
		t.Fatalf("ReleaseWorkspaceLease(B): %v", err)
	}
	// Monotonic fence across release -> re-acquire MUST advance to Fence=3 (C-6 / H01)!
	leaseA2, err := repA.AcquireWorkspaceLease(ctx, "tenant-1", "ws-ha-1", 10*time.Second)
	if err != nil || leaseA2.Fence != 3 {
		t.Fatalf("AcquireWorkspaceLease(A after release) = (%+v, %v), want Fence=3", leaseA2, err)
	}
	// Same-replica concurrent acquisition MUST fail with ErrLeaseConflict (H01)!
	if _, err := repA.AcquireWorkspaceLease(ctx, "tenant-1", "ws-ha-1", 10*time.Second); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict for concurrent acquisition on same replica, got %v", err)
	}
	// Expired lease MUST NOT be renewable even by its original holder (C-6)!
	advance(11 * time.Second)
	if _, err := repA.RenewWorkspaceLease(ctx, leaseA2, 10*time.Second); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("expected ErrStaleFence when renewing expired lease, got %v", err)
	}

	// 2. Single-flight operation uniqueness + cancellation barrier across replicas!
	opA, err := repA.StartSingleFlightOp(ctx, OperationRecord{
		OperationID:         "op-attach-1",
		TenantID:            "tenant-1",
		WorkspaceID:         "ws-ha-1",
		WorkspaceGeneration: 1,
		CapabilityID:        "browser",
		IdempotencyKey:      "idem-1",
	}, 15*time.Second)
	if err != nil {
		t.Fatalf("StartSingleFlightOp(A): %v", err)
	}
	// Concurrent replica-b attempting the same (tenant, ws, wsGen, cap) is deduplicated!
	if _, err := repB.StartSingleFlightOp(ctx, OperationRecord{
		OperationID:         "op-attach-2",
		TenantID:            "tenant-1",
		WorkspaceID:         "ws-ha-1",
		WorkspaceGeneration: 1,
		CapabilityID:        "browser",
	}, 15*time.Second); !errors.Is(err, ErrOperationInFlight) {
		t.Fatalf("expected ErrOperationInFlight for duplicate op, got %v", err)
	}
	// Destroy on replica-b requests cancellation on active barrier and observes count=1.
	canceledN, err := repB.RequestCancelWorkspaceOps(ctx, "tenant-1", "ws-ha-1", 1)
	if err != nil || canceledN != 1 {
		t.Fatalf("RequestCancelWorkspaceOps = (%d, %v), want (1, nil)", canceledN, err)
	}
	if cancelFlag, err := repA.IsOperationCancelRequested(ctx, opA.OperationID); err != nil || !cancelFlag {
		t.Fatalf("expected cancel_requested=true visible to replica-a, got (%v, %v)", cancelFlag, err)
	}
	if activeN, err := repB.CountActiveWorkspaceOps(ctx, "tenant-1", "ws-ha-1", 1); err != nil || activeN != 1 {
		t.Fatalf("CountActiveWorkspaceOps = (%d, %v), want (1, nil)", activeN, err)
	}
	// Complete opA -> active barrier drops to 0.
	if err := repA.CompleteSingleFlightOp(ctx, opA, "aborted"); err != nil {
		t.Fatalf("CompleteSingleFlightOp: %v", err)
	}
	if activeN, err := repB.CountActiveWorkspaceOps(ctx, "tenant-1", "ws-ha-1", 1); err != nil || activeN != 0 {
		t.Fatalf("CountActiveWorkspaceOps after complete = (%d, %v), want (0, nil)", activeN, err)
	}

	// 3. Slot pin leases prevent idle reaping across replicas until released or expired.
	if err := repA.AcquireSlotPin(ctx, "slot-1", 2, "live-ws-conn-1", 10*time.Second); err != nil {
		t.Fatalf("AcquireSlotPin: %v", err)
	}
	if pinned, err := repB.HasActiveSlotPins(ctx, "slot-1", 2); err != nil || !pinned {
		t.Fatalf("expected replica-b to observe active pin, got (%v, %v)", pinned, err)
	}
	advance(11 * time.Second)
	if pinned, err := repB.HasActiveSlotPins(ctx, "slot-1", 2); err != nil || pinned {
		t.Fatalf("expected expired pin to release automatically, got (%v, %v)", pinned, err)
	}

	// 4. Transactional compensation outbox: idempotent dedupe + SKIP LOCKED multi-replica claim!
	if err := repA.EnqueueCompensation(ctx, "quota_release", "qr-slot-1-g2", map[string]any{"slot_id": "slot-1"}); err != nil {
		t.Fatalf("EnqueueCompensation(1): %v", err)
	}
	if err := repB.EnqueueCompensation(ctx, "quota_release", "qr-slot-1-g2", map[string]any{"slot_id": "slot-1"}); err != nil {
		t.Fatalf("EnqueueCompensation(dup): %v", err)
	}
	batchA, err := repA.ClaimCompensations(ctx, 10, 30*time.Second)
	if err != nil || len(batchA) != 1 {
		t.Fatalf("ClaimCompensations(A) = (%+v, %v), want 1 item", batchA, err)
	}
	// Concurrent replica-b sees 0 unclaimed items (FOR UPDATE SKIP LOCKED lease)!
	batchB, err := repB.ClaimCompensations(ctx, 10, 30*time.Second)
	if err != nil || len(batchB) != 0 {
		t.Fatalf("ClaimCompensations(B) while leased = (%+v, %v), want 0", batchB, err)
	}
	// Stale claimAttempts MUST fail closed with ErrStaleFence (M03)!
	if err := repA.CompleteCompensation(ctx, batchA[0].ID, batchA[0].Attempts+99); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("expected ErrStaleFence for mismatched claimAttempts, got %v", err)
	}
	if err := repA.CompleteCompensation(ctx, batchA[0].ID, batchA[0].Attempts); err != nil {
		t.Fatalf("CompleteCompensation: %v", err)
	}
	// Duplicate completion MUST fail closed with ErrStaleFence!
	if err := repA.CompleteCompensation(ctx, batchA[0].ID, batchA[0].Attempts); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("expected ErrStaleFence on already-completed outbox item, got %v", err)
	}
	advance(35 * time.Second)
	if batchAfter, err := repB.ClaimCompensations(ctx, 10, 30*time.Second); err != nil || len(batchAfter) != 0 {
		t.Fatalf("completed outbox item reappeared: %+v err=%v", batchAfter, err)
	}
}

func TestPGStoreTwoManagersConcurrentStateStoreConsistency(t *testing.T) {
	ctx := context.Background()
	shared := NewMemoryBackend()
	storeA, err := NewWithBackend(shared, Config{StoreKey: "ha", ReplicaID: "rep-a"})
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := NewWithBackend(shared, Config{StoreKey: "ha", ReplicaID: "rep-b"})
	if err != nil {
		t.Fatal(err)
	}

	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetCoding:  {Enabled: boolPtr(true)},
			composable.PresetBrowser: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	alloc := &fakeHAAllocator{}
	mgrA, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStateStore(storeA),
		composable.WithRichAllocator(alloc),
	)
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStateStore(storeB),
		composable.WithRichAllocator(alloc),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Replica A creates workspace; Replica B immediately sees it and hot-attaches browser!
	ws, err := mgrA.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-shared-ha",
		TenantID:     "tenant-ha",
		OwnerSubject: "alice",
		Capabilities: []composable.Capability{composable.PresetCoding},
	})
	if err != nil {
		t.Fatalf("mgrA.CreateWorkspace: %v", err)
	}
	if _, err := mgrB.AttachSlotForTenant(ctx, "tenant-ha", ws.ID, ws.Generation, composable.PresetBrowser); err != nil {
		t.Fatalf("mgrB.AttachSlotForTenant: %v", err)
	}
	snapA, err := mgrA.SnapshotForTenant("tenant-ha", ws.ID)
	if err != nil {
		t.Fatalf("mgrA.SnapshotForTenant: %v", err)
	}
	if _, ok := snapA.Slots[composable.PresetBrowser]; !ok {
		t.Fatalf("expected replica A to observe browser attached by replica B, got %+v", snapA.Slots)
	}

	// Fenced slot mutation with wrong generation MUST be a safe no-op (matches Solo *Store L-2).
	browserSlot := snapA.Slots[composable.PresetBrowser]
	badFence := lifecycle.SlotFence{
		TenantID:            "tenant-ha",
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		CapabilityID:        composable.PresetBrowser,
		SlotID:              browserSlot.SlotID,
		SlotGeneration:      browserSlot.SlotGeneration + 99,
	}
	if err := storeA.MarkSlotStateFenced(ctx, badFence, composable.SlotStateUpdate{State: composable.SlotRemoving}); err != nil {
		t.Fatalf("MarkSlotStateFenced(stale fence) returned unexpected error: %v", err)
	}
	snapAfterBadFence, err := mgrA.SnapshotForTenant("tenant-ha", ws.ID)
	if err != nil {
		t.Fatalf("SnapshotForTenant after stale fence: %v", err)
	}
	if snapAfterBadFence.Slots[composable.PresetBrowser].State != composable.SlotReady {
		t.Fatalf("stale fence mutated slot state to %s, want ready", snapAfterBadFence.Slots[composable.PresetBrowser].State)
	}

	// Concurrent detach from BOTH replicas: exactly one wins or both converge cleanly without panic/race!
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for _, mgr := range []*composable.Manager{mgrA, mgrB} {
		wg.Add(1)
		go func(m *composable.Manager) {
			defer wg.Done()
			if err := m.DetachSlotForTenant(ctx, "tenant-ha", ws.ID, ws.Generation, composable.PresetBrowser); err == nil {
				okCount.Add(1)
			}
		}(mgr)
	}
	wg.Wait()
	if okCount.Load() < 1 {
		t.Fatal("expected at least one replica detach to succeed")
	}
	finalSnap, err := mgrB.SnapshotForTenant("tenant-ha", ws.ID)
	if err != nil {
		t.Fatalf("final SnapshotForTenant: %v", err)
	}
	if _, exists := finalSnap.Slots[composable.PresetBrowser]; exists {
		t.Fatalf("expected browser slot removed after dual-replica detach, got %+v", finalSnap.Slots)
	}
}

type blockingCreateAllocator struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (a *blockingCreateAllocator) Allocate(_ context.Context, req composable.AllocationRequest) (composable.AllocationResult, error) {
	a.once.Do(func() { close(a.started) })
	<-a.release
	return composable.AllocationResult{
		SlotID:       req.SlotID,
		ResourceKind: composable.ResourceKindComposableSlot,
	}, nil
}

func (a *blockingCreateAllocator) DestroySlot(_ context.Context, _ string, _ composable.DestroySlotRequest) error {
	return nil
}

func TestPGStoreDualReplicaRecoverySkipsLivePeerCreatingWorkspaceAndEnforcesNeedsRecovery(t *testing.T) {
	ctx := context.Background()
	shared := NewMemoryBackend()
	storeA, err := NewWithBackend(shared, Config{StoreKey: "ha-rec", ReplicaID: "rep-a"})
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := NewWithBackend(shared, Config{StoreKey: "ha-rec", ReplicaID: "rep-b"})
	if err != nil {
		t.Fatal(err)
	}

	// Verify needsRecovery enforces ErrNotRecovered on *IfHealthy while ListWorkspacesContext still works (H-7 / C-5).
	storeB.needsRecovery.Store(true)
	if _, err := storeB.ListWorkspacesIfHealthy(); !errors.Is(err, composable.ErrNotRecovered) {
		t.Fatalf("expected ErrNotRecovered when needsRecovery=true, got %v", err)
	}
	if _, err := storeB.ListWorkspacesContext(ctx); err != nil {
		t.Fatalf("ListWorkspacesContext should work during recovery even when needsRecovery=true, got %v", err)
	}

	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetCoding: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	allocA := &blockingCreateAllocator{started: make(chan struct{}), release: make(chan struct{})}
	mgrA, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStateStore(storeA),
		composable.WithHACoordinator(storeA.HACoordinator()),
		composable.WithRichAllocator(allocA),
	)
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStateStore(storeB),
		composable.WithHACoordinator(storeB.HACoordinator()),
		composable.WithRichAllocator(&fakeHAAllocator{}),
		composable.WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Replica A begins CreateWorkspace and pauses mid-allocation while holding its HA workspace lease.
	createDone := make(chan error, 1)
	go func() {
		_, cErr := mgrA.CreateWorkspace(ctx, composable.WorkspaceSpec{
			ID:           "ws-peer-inflight",
			TenantID:     "tenant-ha",
			OwnerSubject: "alice",
			Capabilities: []composable.Capability{composable.PresetCoding},
		})
		createDone <- cErr
	}()
	<-allocA.started

	// Replica B starts up and runs Recover(ctx) while Replica A's workspace is in WorkspaceCreating.
	// Replica B MUST skip Replica A's live creating workspace without tearing it down (C02 / C-4)!
	if err := mgrB.Recover(ctx); err != nil {
		t.Fatalf("mgrB.Recover failed during peer CreateWorkspace: %v", err)
	}

	// Unblock Replica A -> CreateWorkspace completes cleanly and BOTH replicas observe WorkspaceReady!
	close(allocA.release)
	if err := <-createDone; err != nil {
		t.Fatalf("mgrA.CreateWorkspace failed after peer Recover: %v", err)
	}
	snapB, err := mgrB.SnapshotForTenant("tenant-ha", "ws-peer-inflight")
	if err != nil {
		t.Fatalf("mgrB.SnapshotForTenant: %v", err)
	}
	if snapB.State != composable.WorkspaceReady {
		t.Fatalf("expected WorkspaceReady after peer CreateWorkspace, got %s", snapB.State)
	}
}

func boolPtr(v bool) *bool { return &v }
