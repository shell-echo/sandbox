package composable

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
)

type controllableAllocator struct {
	mu           sync.Mutex
	allocCalls   atomic.Int32
	destroyCalls atomic.Int32
	live         map[string]RuntimeSlotInfo
	failDestroy  map[string]error
	listErr      error
	verifyErr    error
	onAllocate   func(ctx context.Context, req AllocationRequest) error
	onDestroy    func(slotID string)
	destroyReqs  []DestroySlotRequest
	customAlloc  func(ctx context.Context, req AllocationRequest) (AllocationResult, error)
}

func (a *controllableAllocator) VerifyMountedSlot(_ context.Context, _, _ string, _ instance.WorkspaceMountEvidence) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.verifyErr
}

// noVerifierAllocator wraps RichSlotAllocator without implementing MountedSlotVerifier.
type noVerifierAllocator struct {
	inner RichSlotAllocator
}

func (n noVerifierAllocator) Allocate(ctx context.Context, req AllocationRequest) (AllocationResult, error) {
	return n.inner.Allocate(ctx, req)
}

func (n noVerifierAllocator) DestroySlot(ctx context.Context, slotID string, req DestroySlotRequest) error {
	return n.inner.DestroySlot(ctx, slotID, req)
}

func newControllableAllocator() *controllableAllocator {
	return &controllableAllocator{
		live:        make(map[string]RuntimeSlotInfo),
		failDestroy: make(map[string]error),
	}
}

func (a *controllableAllocator) Allocate(ctx context.Context, req AllocationRequest) (AllocationResult, error) {
	a.allocCalls.Add(1)
	if a.customAlloc != nil {
		return a.customAlloc(ctx, req)
	}
	if a.onAllocate != nil {
		if err := a.onAllocate(ctx, req); err != nil {
			return AllocationResult{}, err
		}
	}
	a.mu.Lock()
	a.live[req.SlotID] = RuntimeSlotInfo{
		SlotID:           req.SlotID,
		ResourceKind:     ResourceKindComposableSlot,
		Present:          true,
		Running:          true,
		WorkspaceKeyHash: req.WorkspaceKeyHash,
		SessionID:        req.SessionID,
		SlotGeneration:   req.SlotGeneration,
		CapabilityID:     req.Spec.ID,
		SpecDigest:       req.Spec.SpecDigest,
	}
	a.mu.Unlock()
	return AllocationResult{SlotID: req.SlotID, ResourceKind: ResourceKindComposableSlot}, nil
}

func (a *controllableAllocator) DestroySlot(_ context.Context, slotID string, req DestroySlotRequest) error {
	a.destroyCalls.Add(1)
	if a.onDestroy != nil {
		a.onDestroy(slotID)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.destroyReqs = append(a.destroyReqs, req)
	if err, fail := a.failDestroy[slotID]; fail {
		return err
	}
	delete(a.live, slotID)
	return nil
}

func (a *controllableAllocator) ListLiveSlots(_ context.Context) ([]RuntimeSlotInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.listErr != nil {
		return nil, a.listErr
	}
	out := make([]RuntimeSlotInfo, 0, len(a.live))
	for _, v := range a.live {
		out = append(out, v)
	}
	return out, nil
}

func (a *controllableAllocator) InspectLiveSlot(_ context.Context, slotID string) (RuntimeSlotInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	info, ok := a.live[slotID]
	if !ok {
		return RuntimeSlotInfo{SlotID: slotID, Present: false}, nil
	}
	return info, nil
}

func TestConcurrentAttachCoalescesToSingleAllocation(t *testing.T) {
	alloc := newControllableAllocator()
	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	alloc.onAllocate = func(_ context.Context, req AllocationRequest) error {
		if req.Spec.ID == PresetVSCode {
			select {
			case started <- struct{}{}:
			default:
			}
			<-gate
		}
		return nil
	}

	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mgr, err := NewManager(nil, WithRegistry(reg), WithRichAllocator(alloc))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if _, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-race", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	const workers = 6
	var wg sync.WaitGroup
	results := make([]Slot, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = mgr.AttachSlot(context.Background(), "ws-race", CapabilityVSCode)
		}(i)
	}
	<-started
	close(gate)
	wg.Wait()

	// 1 for coding + 1 coalesced for vscode = 2 total allocations!
	if got := alloc.allocCalls.Load(); got != 2 {
		t.Fatalf("expected 2 total allocations (1 coding + 1 coalesced vscode), got %d", got)
	}
	firstID := results[0].SlotID
	for i := 0; i < workers; i++ {
		if errs[i] != nil || results[i].SlotID != firstID {
			t.Fatalf("worker %d = (%+v, %v), want slot %q", i, results[i], errs[i], firstID)
		}
	}
}

func TestStaleAttachAfterDeleteAndRecreateCannotPolluteNewWorkspace(t *testing.T) {
	alloc := newControllableAllocator()
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var holdOnce sync.Once
	alloc.onAllocate = func(_ context.Context, req AllocationRequest) error {
		if req.Spec.ID == PresetVSCode {
			holdOnce.Do(func() {
				entered <- struct{}{}
				<-release
			})
		}
		return nil
	}

	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	hook := newFakeSessionHook()
	mgr, err := NewManager(nil, WithRegistry(reg), WithRichAllocator(alloc), WithSessionHook(hook))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ws1, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-recreate", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace gen1: %v", err)
	}

	attachErrCh := make(chan error, 1)
	go func() {
		_, err := mgr.AttachSlot(context.Background(), "ws-recreate", CapabilityVSCode)
		attachErrCh <- err
	}()
	<-entered

	// P0-3 / P2-C: DestroyWorkspace must transition to Destroying deterministically,
	// block on the in-flight allocation barrier, and MUST NOT call CloseSession until
	// the in-flight Allocate completes and cleans up.
	destroyDone := make(chan error, 1)
	go func() {
		destroyDone <- mgr.DestroyWorkspace(context.Background(), "ws-recreate")
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		snap, err := mgr.Snapshot("ws-recreate")
		if err == nil && snap.State == WorkspaceDestroying {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for WorkspaceDestroying state")
		}
		time.Sleep(2 * time.Millisecond)
	}
	select {
	case err := <-destroyDone:
		t.Fatalf("DestroyWorkspace returned prematurely while Attach was still in flight: %v", err)
	default:
	}
	hook.mu.Lock()
	closedBeforeDrain := hook.closeCnt
	hook.mu.Unlock()
	if closedBeforeDrain != 0 {
		t.Fatalf("P0-3: CloseSession called %d times before in-flight Allocate finished", closedBeforeDrain)
	}

	// Unblock stale gen1 attach -> must fail with ErrStaleGeneration and clean up its container,
	// allowing DestroyWorkspace to close the session and complete cleanly.
	close(release)
	if err := <-attachErrCh; !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale attach err = %v, want ErrStaleGeneration", err)
	}
	if err := <-destroyDone; err != nil {
		t.Fatalf("DestroyWorkspace gen1: %v", err)
	}
	hook.mu.Lock()
	closedAfterDrain := hook.closeCnt
	hook.mu.Unlock()
	if closedAfterDrain != 1 {
		t.Fatalf("expected exactly 1 CloseSession after drain, got %d", closedAfterDrain)
	}

	ws2, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-recreate", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace gen2: %v", err)
	}
	if ws2.Generation <= ws1.Generation {
		t.Fatalf("expected strictly increasing generation: gen1=%d gen2=%d", ws1.Generation, ws2.Generation)
	}

	snap, err := mgr.Snapshot("ws-recreate")
	if err != nil {
		t.Fatalf("Snapshot gen2: %v", err)
	}
	if _, leaked := snap.Slots[CapabilityVSCode]; leaked {
		t.Fatalf("stale vscode slot polluted recreated workspace gen2: %+v", snap.Slots)
	}
	// Only gen2's coding container must remain live.
	live, _ := alloc.ListLiveSlots(context.Background())
	if len(live) != 1 || live[0].SlotID != snap.Slots[CapabilityCoding].SlotID {
		t.Fatalf("expected only gen2 coding container live, got %+v", live)
	}
}

func TestFailedDetachPersistsOutcomeUnknownAndRecoversAcrossRestart(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "composable.json")
	alloc := newControllableAllocator()
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	store1, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore 1: %v", err)
	}
	var revoked []string
	hook := newFakeSessionHook()
	mgr1, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store1),
		WithRichAllocator(alloc),
		WithSessionHook(hook),
		WithOnSlotRevoke(func(_, slotID string, _ uint64) { revoked = append(revoked, slotID) }),
	)
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}
	ws, err := mgr1.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-persist", TenantID: "t1", Capabilities: []Capability{CapabilityCoding, CapabilityVSCode},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	vscodeSlotID := ws.Slots[CapabilityVSCode].SlotID

	// Inject destroy failure during DetachSlot.
	alloc.mu.Lock()
	alloc.failDestroy[vscodeSlotID] = errors.New("docker daemon timeout")
	alloc.mu.Unlock()

	if err := mgr1.DetachSlot(context.Background(), "ws-persist", CapabilityVSCode); err == nil {
		t.Fatal("expected DetachSlot error when destroy fails")
	}
	if len(revoked) != 1 || revoked[0] != vscodeSlotID {
		t.Fatalf("expected revoke callback invoked for %s, got %v", vscodeSlotID, revoked)
	}
	snap, err := mgr1.Snapshot("ws-persist")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Slots[CapabilityVSCode].State != SlotOutcomeUnknown {
		t.Fatalf("expected vscode slot retained as outcome_unknown, got %+v", snap.Slots[CapabilityVSCode])
	}
	if err := store1.Close(); err != nil {
		t.Fatalf("store1.Close: %v", err)
	}

	// Plant an untracked orphan container to verify recovery quarantines it without adoption/deletion.
	alloc.mu.Lock()
	delete(alloc.failDestroy, vscodeSlotID)
	alloc.live["slot-orphan-999"] = RuntimeSlotInfo{SlotID: "slot-orphan-999", Present: true, Running: true, CapabilityID: PresetCoding}
	alloc.mu.Unlock()

	// Reopen store in fresh Manager with RequireRecovery=true.
	store2, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore 2: %v", err)
	}
	defer func() { _ = store2.Close() }()
	mgr2, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store2),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithSessionHook(hook),
		WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}
	// Requests before Recover() must fail closed.
	if _, err := mgr2.AttachSlot(context.Background(), "ws-persist", CapabilityVSCode); !errors.Is(err, ErrNotRecovered) {
		t.Fatalf("expected ErrNotRecovered before Recover, got %v", err)
	}

	if err := mgr2.Recover(context.Background()); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	snap2, err := mgr2.Snapshot("ws-persist")
	if err != nil {
		t.Fatalf("Snapshot after Recover: %v", err)
	}
	if _, stillThere := snap2.Slots[CapabilityVSCode]; stillThere {
		t.Fatalf("expected outcome_unknown vscode slot cleaned up by Recover, still present: %+v", snap2.Slots)
	}
	if snap2.Slots[CapabilityCoding].State != SlotReady {
		t.Fatalf("expected coding slot preserved as Ready, got %+v", snap2.Slots[CapabilityCoding])
	}
	quarantined := mgr2.QuarantinedSlots()
	if len(quarantined) != 1 || quarantined[0].SlotID != "slot-orphan-999" {
		t.Fatalf("expected orphan quarantined, got %+v", quarantined)
	}
	// Orphan must NOT have been auto-deleted.
	if obs, _ := alloc.InspectLiveSlot(context.Background(), "slot-orphan-999"); !obs.Present {
		t.Fatal("quarantined orphan container must not be auto-deleted")
	}
}

func TestRecoverCleansUpHistoricalSlotWhenCapabilityDisabledAfterRestart(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "composable-disable.json")
	alloc := newControllableAllocator()

	// Boot 1: vscode enabled -> create workspace with coding + vscode.
	regEnabled, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile enabled: %v", err)
	}
	store1, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore 1: %v", err)
	}
	hook := newFakeSessionHook()
	mgr1, err := NewManager(nil, WithRegistry(regEnabled), WithStore(store1), WithRichAllocator(alloc), WithSessionHook(hook))
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}
	ws, err := mgr1.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-dis", TenantID: "t1", Capabilities: []Capability{CapabilityCoding, CapabilityVSCode},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	vscodeSlotID := ws.Slots[CapabilityVSCode].SlotID
	_ = store1.Close()

	// Boot 2: operator disables vscode -> Recover MUST tear down historical vscode container.
	regDisabled, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {Enabled: boolPtr(false)},
		},
	})
	if err != nil {
		t.Fatalf("Compile disabled: %v", err)
	}
	store2, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore 2: %v", err)
	}
	defer func() { _ = store2.Close() }()
	mgr2, err := NewManager(nil,
		WithRegistry(regDisabled),
		WithStore(store2),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithSessionHook(hook),
		WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}
	if err := mgr2.Recover(context.Background()); err != nil {
		t.Fatalf("Recover after disable: %v", err)
	}
	if obs, _ := alloc.InspectLiveSlot(context.Background(), vscodeSlotID); obs.Present {
		t.Fatal("historical vscode container must be torn down when capability is disabled across restart")
	}
	snap, err := mgr2.Snapshot("ws-dis")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if _, exists := snap.Slots[CapabilityVSCode]; exists {
		t.Fatalf("disabled vscode slot should be removed after recovery: %+v", snap.Slots)
	}
	if snap.Slots[CapabilityCoding].State != SlotReady {
		t.Fatalf("coding slot should remain Ready: %+v", snap.Slots)
	}
}

type fakeSessionHook struct {
	mu       sync.Mutex
	openCnt  int
	closeCnt int
	sessions map[string]WorkspaceSessionSummary
}

func newFakeSessionHook() *fakeSessionHook {
	return &fakeSessionHook{sessions: make(map[string]WorkspaceSessionSummary)}
}

func (h *fakeSessionHook) OpenSession(_ context.Context, workspaceID, _, tenantID string) (string, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.openCnt++
	sessID := "sess-" + workspaceID
	h.sessions[sessID] = WorkspaceSessionSummary{SessionID: sessID, LogicalID: workspaceID, TenantID: tenantID}
	return sessID, "sbx-ws-" + workspaceID, nil
}

func (h *fakeSessionHook) CloseSession(_ context.Context, sessionID string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closeCnt++
	delete(h.sessions, sessionID)
	return nil
}

func (h *fakeSessionHook) ListActiveSessions() []WorkspaceSessionSummary {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]WorkspaceSessionSummary, 0, len(h.sessions))
	for _, s := range h.sessions {
		out = append(out, s)
	}
	return out
}

func TestTenantOwnershipAndFiveTupleFencingPreventCrossTenantOrStaleMutation(t *testing.T) {
	alloc := newControllableAllocator()
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mgr, err := NewManager(nil, WithRegistry(reg), WithRichAllocator(alloc))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	wsA, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "shared-logical", TenantID: "tenant-a", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace tenant-a: %v", err)
	}
	// P0-2: tenant-b cannot attach, detach, or destroy tenant-a's workspace.
	if _, err := mgr.AttachSlotForTenant(context.Background(), "tenant-b", "shared-logical", wsA.Generation, CapabilityVSCode); !errors.Is(err, ErrWorkspaceMissing) {
		t.Fatalf("cross-tenant Attach = %v, want ErrWorkspaceMissing", err)
	}
	if err := mgr.DestroyWorkspaceForTenant(context.Background(), "tenant-b", "shared-logical", wsA.Generation); !errors.Is(err, ErrWorkspaceMissing) {
		t.Fatalf("cross-tenant Destroy = %v, want ErrWorkspaceMissing", err)
	}
	// Destroy tenant-a and recreate under tenant-b with same logical ID.
	if err := mgr.DestroyWorkspaceForTenant(context.Background(), "tenant-a", "shared-logical", wsA.Generation); err != nil {
		t.Fatalf("Destroy tenant-a: %v", err)
	}
	wsB, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "shared-logical", TenantID: "tenant-b", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace tenant-b: %v", err)
	}
	// Stale generation call from tenant-a must fail closed.
	if _, err := mgr.AttachSlotForTenant(context.Background(), "tenant-a", "shared-logical", wsA.Generation, CapabilityVSCode); !errors.Is(err, ErrWorkspaceMissing) {
		t.Fatalf("stale tenant-a Attach after recreate = %v, want ErrWorkspaceMissing", err)
	}

	// P0-5: Even if a stale failure/delete helper fires with old (tenant, wsGen, slotID, slotGen=1),
	// it MUST NOT touch tenant-b's active coding slot (which also has slotGen=1).
	codingB := wsB.Slots[CapabilityCoding]
	_ = mgr.markSlotFailed(context.Background(), "tenant-a", "shared-logical", wsA.Generation, PresetCoding, "stale-slot-id", codingB.SlotGeneration, "stale_failure")
	_ = mgr.markSlotOutcomeUnknown(context.Background(), "tenant-a", "shared-logical", wsA.Generation, PresetCoding, "stale-slot-id", codingB.SlotGeneration, "stale_unknown")
	_ = mgr.deleteSlotRecord(context.Background(), "tenant-a", "shared-logical", wsA.Generation, PresetCoding, "stale-slot-id", codingB.SlotGeneration)

	snapB, err := mgr.SnapshotForTenant("tenant-b", "shared-logical")
	if err != nil {
		t.Fatalf("SnapshotForTenant: %v", err)
	}
	if snapB.Slots[CapabilityCoding].State != SlotReady || snapB.Slots[CapabilityCoding].SlotID != codingB.SlotID {
		t.Fatalf("P0-5 stale 5-tuple helper mutated recreated workspace slot: %+v", snapB.Slots)
	}
}

func TestMountNoneSkipsSessionAndRecoverReconcilesOrphanedSessions(t *testing.T) {
	alloc := newControllableAllocator()
	hook := newFakeSessionHook()
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"stateless-tool": {
				Enabled:            boolPtr(true),
				Image:              "alpine:3.23",
				Command:            []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode: "none",
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithSessionHook(hook),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// P1-03: mount=none workspace MUST NOT open a WorkspaceSession.
	ws, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-stateless", TenantID: "t1", Capabilities: []Capability{"stateless-tool"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace stateless: %v", err)
	}
	if hook.openCnt != 0 || ws.SessionID != "" {
		t.Fatalf("expected 0 OpenSession calls for mount=none workspace, openCnt=%d sessionID=%q", hook.openCnt, ws.SessionID)
	}

	// P0-4: Simulate crash right after OpenSession (empty orphan session in workspace registry).
	hook.mu.Lock()
	hook.sessions["sess-orphan-empty"] = WorkspaceSessionSummary{SessionID: "sess-orphan-empty", LogicalID: "ws-crashed", ActiveMemberCount: 0}
	hook.mu.Unlock()
	if err := mgr.Recover(context.Background()); err != nil {
		t.Fatalf("Recover empty orphan session: %v", err)
	}
	if len(hook.ListActiveSessions()) != 0 {
		t.Fatalf("expected empty orphan session released during Recover, remaining=%+v", hook.ListActiveSessions())
	}

	// P0-4: Occupied orphan session (ActiveMemberCount > 0) must NOT be released and Recover must report error.
	hook.mu.Lock()
	hook.sessions["sess-orphan-busy"] = WorkspaceSessionSummary{SessionID: "sess-orphan-busy", LogicalID: "ws-busy", ActiveMemberCount: 1}
	hook.mu.Unlock()
	if err := mgr.Recover(context.Background()); err == nil {
		t.Fatal("expected Recover to return error for occupied orphaned session")
	}
	if len(hook.ListActiveSessions()) != 1 {
		t.Fatalf("occupied orphaned session must retain ownership, remaining=%+v", hook.ListActiveSessions())
	}
}

func TestRecoverTearsDownSlotWhenConfigTightenedRWToRO(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "composable-tighten.json")
	alloc := newControllableAllocator()

	// Boot 1: reader runs with rw.
	regRW, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"reader": {
				Enabled:            boolPtr(true),
				Image:              "alpine:3.23",
				Command:            []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode: "rw",
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile rw: %v", err)
	}
	store1, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore 1: %v", err)
	}
	mgr1, err := NewManager(nil, WithRegistry(regRW), WithStore(store1), WithRichAllocator(alloc))
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}
	ws, err := mgr1.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-tighten", TenantID: "t1", Capabilities: []Capability{"reader"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	oldSlotID := ws.Slots["reader"].SlotID
	_ = store1.Close()

	// Boot 2: operator tightens reader from rw -> ro (SpecDigest changes).
	regRO, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"reader": {
				Enabled:            boolPtr(true),
				Image:              "alpine:3.23",
				Command:            []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode: "ro",
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile ro: %v", err)
	}
	store2, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore 2: %v", err)
	}
	defer func() { _ = store2.Close() }()
	mgr2, err := NewManager(nil,
		WithRegistry(regRO),
		WithStore(store2),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}
	if err := mgr2.Recover(context.Background()); err != nil {
		t.Fatalf("Recover after config tighten: %v", err)
	}
	if obs, _ := alloc.InspectLiveSlot(context.Background(), oldSlotID); obs.Present {
		t.Fatal("P0-8: stale RW container MUST be torn down when config tightened to RO")
	}
	snap, err := mgr2.Snapshot("ws-tighten")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if _, stillReady := snap.Slots["reader"]; stillReady {
		t.Fatalf("stale drifted slot must not remain Ready: %+v", snap.Slots)
	}
}

// P0-A, P0-B, P0-C, P1-C regression tests:
// - Missing CapabilityID / SpecDigest / WorkspaceKeyHash on Direct Slot fails recovery identity check.
// - SlotFailed is cleaned up on subsequent Recover().
// - ListLiveSlots failure prevents releasing orphaned empty sessions and resets recovered=false.
func TestRecoverStrictIdentityLabelsFailedSlotCleanupAndIncompleteInventoryGuard(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(info *RuntimeSlotInfo)
	}{
		{"missing_capability_id", func(info *RuntimeSlotInfo) { info.CapabilityID = "" }},
		{"missing_spec_digest", func(info *RuntimeSlotInfo) { info.SpecDigest = "" }},
		{"missing_workspace_key_hash", func(info *RuntimeSlotInfo) { info.WorkspaceKeyHash = "" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			storePath := filepath.Join(t.TempDir(), "state.json")
			alloc := newControllableAllocator()
			reg, err := Compile(CompileInput{})
			if err != nil {
				t.Fatal(err)
			}
			store1, err := OpenStore(storePath)
			if err != nil {
				t.Fatal(err)
			}
			hook := newFakeSessionHook()
			mgr1, err := NewManager(nil, WithRegistry(reg), WithStore(store1), WithRichAllocator(alloc), WithSessionHook(hook))
			if err != nil {
				t.Fatal(err)
			}
			ws, err := mgr1.CreateWorkspace(context.Background(), WorkspaceSpec{
				ID: "ws-id", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
			})
			if err != nil {
				t.Fatal(err)
			}
			slotID := ws.Slots[CapabilityCoding].SlotID
			_ = store1.Close()

			// Strip one required runtime identity label.
			alloc.mu.Lock()
			info := alloc.live[slotID]
			tc.mutate(&info)
			alloc.live[slotID] = info
			alloc.mu.Unlock()

			store2, err := OpenStore(storePath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store2.Close() }()
			mgr2, err := NewManager(nil,
				WithRegistry(reg),
				WithStore(store2),
				WithRichAllocator(alloc),
				WithRuntimeReconciler(alloc),
				WithSessionHook(hook),
				WithRequireRecovery(true),
			)
			if err != nil {
				t.Fatal(err)
			}
			if err := mgr2.Recover(context.Background()); err != nil {
				t.Fatalf("Recover 1: %v", err)
			}
			snap, err := mgr2.Snapshot("ws-id")
			if err != nil {
				t.Fatal(err)
			}
			if _, exists := snap.Slots[CapabilityCoding]; exists {
				t.Fatalf("P0-A %s: expected invalid slot torn down and removed on first Recover, got %+v", tc.name, snap.Slots)
			}
			if obs, _ := alloc.InspectLiveSlot(context.Background(), slotID); obs.Present {
				t.Fatalf("P0-A %s: container for invalid slot should be torn down immediately on Recover", tc.name)
			}
		})
	}

	// P0-B & P1-C: When ListLiveSlots fails, Recover MUST NOT release orphaned
	// empty WorkspaceSessions AND MUST reset recovered=false!
	alloc := newControllableAllocator()
	hook := newFakeSessionHook()
	reg, _ := Compile(CompileInput{})
	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithSessionHook(hook),
		WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Recover(context.Background()); err != nil {
		t.Fatalf("initial Recover: %v", err)
	}

	// Plant an empty orphaned session and inject ListLiveSlots error.
	hook.mu.Lock()
	hook.sessions["sess-orphan-list-fail"] = WorkspaceSessionSummary{
		SessionID: "sess-orphan-list-fail", LogicalID: "ws-orphan", ActiveMemberCount: 0,
	}
	hook.mu.Unlock()
	alloc.mu.Lock()
	alloc.listErr = errors.New("docker list timeout")
	alloc.mu.Unlock()

	if err := mgr.Recover(context.Background()); err == nil {
		t.Fatal("P0-B: expected Recover to fail when ListLiveSlots fails")
	}
	if hook.closeCnt != 0 || len(hook.ListActiveSessions()) != 1 {
		t.Fatalf("P0-B: orphaned session MUST NOT be closed when runtime inventory incomplete; closeCnt=%d remaining=%+v",
			hook.closeCnt, hook.ListActiveSessions())
	}
	// P1-C: Failed re-recovery must reset recovered=false (fail closed on new ops).
	if _, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-after-failed-rec", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	}); !errors.Is(err, ErrNotRecovered) {
		t.Fatalf("P1-C: expected ErrNotRecovered after failed Recover, got %v", err)
	}
}

// P0-D regression test: When a Warm Claim returns a real warm-* SlotID, and
// concurrent Destroy makes Ready commit fail AND compensating destroy fails,
// the persisted SlotOutcomeUnknown MUST record the real warm-* SlotID and
// warm-idle ResourceKind so subsequent Recover destroys the real container.
func TestWarmClaimCommitFailurePersistsActualWarmSlotIdentityForRecovery(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "warm-comp.json")
	alloc := newControllableAllocator()
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	const realWarmID = "warm-stateless-77"

	alloc.customAlloc = func(ctx context.Context, req AllocationRequest) (AllocationResult, error) {
		if req.Spec.ID == "stateless-warm" {
			entered <- struct{}{}
			<-release
			alloc.mu.Lock()
			alloc.live[realWarmID] = RuntimeSlotInfo{
				SlotID:       realWarmID,
				ResourceKind: ResourceKindWarmIdle,
				Present:      true,
				Running:      true,
				CapabilityID: "stateless-warm",
				SpecDigest:   req.Spec.SpecDigest,
			}
			alloc.failDestroy[realWarmID] = errors.New("transient docker destroy timeout")
			alloc.mu.Unlock()
			return AllocationResult{
				SlotID:       realWarmID,
				ResourceKind: ResourceKindWarmIdle,
				WarmHit:      true,
			}, nil
		}
		alloc.mu.Lock()
		alloc.live[req.SlotID] = RuntimeSlotInfo{
			SlotID:           req.SlotID,
			ResourceKind:     ResourceKindComposableSlot,
			Present:          true,
			Running:          true,
			WorkspaceKeyHash: req.WorkspaceKeyHash,
			SlotGeneration:   req.SlotGeneration,
			CapabilityID:     req.Spec.ID,
			SpecDigest:       req.Spec.SpecDigest,
		}
		alloc.mu.Unlock()
		return AllocationResult{SlotID: req.SlotID, ResourceKind: ResourceKindComposableSlot}, nil
	}

	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"stateless-warm": {
				Enabled:            boolPtr(true),
				Image:              "alpine:3.23",
				Command:            []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode: "none",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	store1, err := OpenStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	mgr1, err := NewManager(nil, WithRegistry(reg), WithStore(store1), WithRichAllocator(alloc))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr1.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-warm", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	}); err != nil {
		t.Fatal(err)
	}

	attachErr := make(chan error, 1)
	go func() {
		_, err := mgr1.AttachSlot(context.Background(), "ws-warm", "stateless-warm")
		attachErr <- err
	}()
	<-entered

	destroyErr := make(chan error, 1)
	go func() {
		destroyErr <- mgr1.DestroyWorkspace(context.Background(), "ws-warm")
	}()
	// Wait deterministically until workspace transitions to Destroying before releasing warm claim.
	deadline := time.Now().Add(2 * time.Second)
	for {
		ws, ok := store1.GetWorkspace("ws-warm")
		if ok && ws.State == WorkspaceDestroying {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for WorkspaceDestroying transition")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(release)

	if err := <-attachErr; !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("attachErr = %v, want ErrStaleGeneration", err)
	}
	if err := <-destroyErr; err == nil {
		t.Fatal("expected DestroyWorkspace to fail while warm-real-77 destroy fails")
	}

	// Verify persisted OutcomeUnknown slot holds realWarmID & ResourceKindWarmIdle!
	persisted, ok := store1.GetWorkspace("ws-warm")
	if !ok {
		t.Fatal("expected ws-warm preserved as outcome_unknown")
	}
	warmRec := persisted.Slots["stateless-warm"]
	if warmRec == nil || warmRec.SlotID != realWarmID || warmRec.ResourceKind != ResourceKindWarmIdle {
		t.Fatalf("P0-D: expected persisted slot to track real warm identity %q (%s), got %+v", realWarmID, ResourceKindWarmIdle, warmRec)
	}
	_ = store1.Close()

	// Clear transient failure and restart -> Recover MUST destroy realWarmID cleanly!
	alloc.mu.Lock()
	delete(alloc.failDestroy, realWarmID)
	alloc.mu.Unlock()

	store2, err := OpenStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store2.Close() }()
	mgr2, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store2),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr2.Recover(context.Background()); err != nil {
		t.Fatalf("Recover after clearing warm destroy failure: %v", err)
	}
	if obs, _ := alloc.InspectLiveSlot(context.Background(), realWarmID); obs.Present {
		t.Fatal("P0-D: real warm container must be cleaned up by Recover")
	}
}

// P0-02 & P1-01 regression tests:
// 1. Warm slot missing runtime SpecDigest fails identity check (SlotFailed).
// 2. Mounted slot when allocator lacks MountedSlotVerifier fails closed (Recover error + OutcomeUnknown).
// 3. Mounted slot when VerifyMountedSlot returns a non-ownership infra error returns Recover error + OutcomeUnknown (NOT SlotFailed).
func TestRecoverWarmMissingSpecDigestMissingVerifierAndInfraVerifyError(t *testing.T) {
	// 1. P0-02: Warm slot with empty SpecDigest MUST fail identity verification.
	storePath1 := filepath.Join(t.TempDir(), "warm-nodigest.json")
	allocWarm := newControllableAllocator()
	allocWarm.customAlloc = func(_ context.Context, req AllocationRequest) (AllocationResult, error) {
		allocWarm.mu.Lock()
		allocWarm.live["warm-nodig-1"] = RuntimeSlotInfo{
			SlotID:       "warm-nodig-1",
			ResourceKind: ResourceKindWarmIdle,
			Present:      true,
			Running:      true,
			CapabilityID: req.Spec.ID,
			SpecDigest:   "", // Missing SpecDigest!
		}
		allocWarm.mu.Unlock()
		return AllocationResult{SlotID: "warm-nodig-1", ResourceKind: ResourceKindWarmIdle, WarmHit: true}, nil
	}
	regWarm, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"stateless-warm": {
				Enabled:            boolPtr(true),
				Image:              "alpine:3.23",
				Command:            []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode: "none",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	stW1, _ := OpenStore(storePath1)
	mgrW1, _ := NewManager(nil, WithRegistry(regWarm), WithStore(stW1), WithRichAllocator(allocWarm))
	if _, err := mgrW1.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-w1", TenantID: "t1", Capabilities: []Capability{"stateless-warm"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = stW1.Close()

	stW2, _ := OpenStore(storePath1)
	defer func() { _ = stW2.Close() }()
	mgrW2, _ := NewManager(nil,
		WithRegistry(regWarm), WithStore(stW2),
		WithRichAllocator(allocWarm), WithRuntimeReconciler(allocWarm), WithRequireRecovery(true),
	)
	if err := mgrW2.Recover(context.Background()); err != nil {
		t.Fatalf("Recover warm missing digest: %v", err)
	}
	snapW, _ := mgrW2.Snapshot("ws-w1")
	if _, exists := snapW.Slots["stateless-warm"]; exists {
		t.Fatalf("P0-02: warm slot missing SpecDigest MUST be torn down on Recover, got %+v", snapW.Slots)
	}

	// 2. P0-02: Mounted slot WITHOUT MountedSlotVerifier MUST fail closed!
	storePath2 := filepath.Join(t.TempDir(), "no-verifier.json")
	allocMounted := newControllableAllocator()
	hook := newFakeSessionHook()
	regDef, _ := Compile(CompileInput{})
	stM1, _ := OpenStore(storePath2)
	mgrM1, _ := NewManager(nil, WithRegistry(regDef), WithStore(stM1), WithRichAllocator(allocMounted), WithSessionHook(hook))
	if _, err := mgrM1.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-m1", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	}); err != nil {
		t.Fatal(err)
	}
	_ = stM1.Close()

	stM2, _ := OpenStore(storePath2)
	defer func() { _ = stM2.Close() }()
	mgrNoVer, _ := NewManager(nil,
		WithRegistry(regDef), WithStore(stM2),
		WithRichAllocator(noVerifierAllocator{inner: allocMounted}),
		WithRuntimeReconciler(allocMounted),
		WithRequireRecovery(true),
	)
	if err := mgrNoVer.Recover(context.Background()); err == nil {
		t.Fatal("P0-02: Recover MUST fail closed when mounted slot allocator lacks MountedSlotVerifier")
	}

	// 3. P1-01: Mounted slot when VerifyMountedSlot returns a non-ownership infra error
	// MUST return Recover error and mark SlotOutcomeUnknown (NOT SlotFailed).
	storePath3 := filepath.Join(t.TempDir(), "infra-err.json")
	allocInfra := newControllableAllocator()
	hook3 := newFakeSessionHook()
	stI1, _ := OpenStore(storePath3)
	mgrI1, _ := NewManager(nil, WithRegistry(regDef), WithStore(stI1), WithRichAllocator(allocInfra), WithSessionHook(hook3))
	if _, err := mgrI1.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-i1", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	}); err != nil {
		t.Fatal(err)
	}
	_ = stI1.Close()

	allocInfra.mu.Lock()
	allocInfra.verifyErr = context.DeadlineExceeded // infra error, NOT ErrOwnershipMismatch
	allocInfra.mu.Unlock()

	stI2, _ := OpenStore(storePath3)
	defer func() { _ = stI2.Close() }()
	mgrI2, _ := NewManager(nil,
		WithRegistry(regDef), WithStore(stI2),
		WithRichAllocator(allocInfra), WithRuntimeReconciler(allocInfra),
		WithSessionHook(hook3), WithRequireRecovery(true),
	)
	if err := mgrI2.Recover(context.Background()); err == nil {
		t.Fatal("P1-01: Recover MUST return error on infra VerifyMountedSlot failure")
	}
	wsI, _ := stI2.GetWorkspace("ws-i1")
	if wsI.Slots[PresetCoding].State != SlotOutcomeUnknown {
		t.Fatalf("P1-01: infra verify error must mark SlotOutcomeUnknown (not SlotFailed), got %+v", wsI.Slots[PresetCoding])
	}
}

// P1-03 regression test: when Rename succeeds on disk but post-commit directory
// fsync fails, Store sets needsRecovery=true BEFORE unlocking so no concurrent
// AttachSlot or Snapshot can observe a bogus SlotReady during/after compensation
// until Recover() runs cleanly.
func TestPostCommitDirSyncFailureFailsClosedUntilRecover(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "post-commit-fail.json")
	alloc := newControllableAllocator()
	hook := newFakeSessionHook()
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"stateless-warm": {
				Enabled:            boolPtr(true),
				Image:              "alpine:3.23",
				Command:            []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode: "none",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithSessionHook(hook),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-fsync", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	}); err != nil {
		t.Fatal(err)
	}

	// Inject post-commit directory fsync failure ONLY on the Ready commit step
	// (2nd Transact call of AttachSlot; 1st is SlotCreating), and pause inside
	// compensating DestroySlot so we can deterministically exercise concurrent
	// Attach / Resolve / Snapshot / ListWorkspaces DURING compensation!
	var syncCalls atomic.Int32
	store.mu.Lock()
	store.syncDirFn = func(string) error {
		if syncCalls.Add(1) >= 2 {
			return errors.New("injected post-commit dir fsync EIO")
		}
		return nil
	}
	store.mu.Unlock()

	destroyEntered := make(chan struct{}, 1)
	destroyRelease := make(chan struct{})
	alloc.onDestroy = func(_ string) {
		select {
		case destroyEntered <- struct{}{}:
		default:
		}
		<-destroyRelease
	}

	firstAttachErr := make(chan error, 1)
	go func() {
		_, err := mgr.AttachSlot(context.Background(), "ws-fsync", "stateless-warm")
		firstAttachErr <- err
	}()

	// Wait until Attach #1 failed dir-fsync (SlotReady committed on disk!) and
	// entered compensating DestroySlot.
	select {
	case <-destroyEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for compensating DestroySlot to enter")
	}

	if !store.NeedsRecovery() {
		t.Fatal("P1-03: Store must be marked NeedsRecovery immediately upon post-commit error")
	}

	// While Attach #1 is mid-compensation (SlotReady is still in memory!), ALL
	// concurrent read/write/list/resolve paths MUST atomically fail closed with
	// ErrNotRecovered and NEVER return SlotReady!
	var wg sync.WaitGroup
	errs := make([]error, 4)
	wg.Add(4)
	go func() {
		defer wg.Done()
		_, errs[0] = mgr.AttachSlot(context.Background(), "ws-fsync", "stateless-warm")
	}()
	go func() {
		defer wg.Done()
		_, errs[1] = mgr.ResolveForAction(context.Background(), "ws-fsync", "stateless-warm", false)
	}()
	go func() {
		defer wg.Done()
		_, errs[2] = mgr.Snapshot("ws-fsync")
	}()
	go func() {
		defer wg.Done()
		_, errs[3] = mgr.ListWorkspaces("t1")
	}()
	wg.Wait()
	for idx, gotErr := range errs {
		if !errors.Is(gotErr, ErrNotRecovered) {
			t.Fatalf("P1-03 concurrent op %d during compensation = %v, want ErrNotRecovered", idx, gotErr)
		}
	}

	close(destroyRelease)
	if err := <-firstAttachErr; err == nil {
		t.Fatal("P1-03: expected AttachSlot error on post-commit dir fsync failure")
	}

	// Clear disk fault and run Recover() -> clears NeedsRecovery and resumes service.
	alloc.onDestroy = nil
	store.mu.Lock()
	store.syncDirFn = nil
	store.mu.Unlock()
	if err := mgr.Recover(context.Background()); err != nil {
		t.Fatalf("Recover after clearing fsync fault: %v", err)
	}
	if store.NeedsRecovery() {
		t.Fatal("expected NeedsRecovery cleared after clean Recover")
	}
	listAfter, err := mgr.ListWorkspaces("t1")
	if err != nil || len(listAfter) != 1 {
		t.Fatalf("ListWorkspaces after Recover = (%+v, %v), want 1 workspace", listAfter, err)
	}
	snap, err := mgr.Snapshot("ws-fsync")
	if err != nil {
		t.Fatalf("Snapshot after Recover: %v", err)
	}
	if _, leaked := snap.Slots["stateless-warm"]; leaked {
		t.Fatalf("expected failed post-commit warm slot cleaned up, got %+v", snap.Slots)
	}
}

func TestRecoverFailsClosedWhenViewSlotObservedReadWriteAndRejectsInvalidStoreMode(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "composable-ro-recovery.json")
	alloc := newControllableAllocator()

	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	store1, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore 1: %v", err)
	}
	hook := newFakeSessionHook()
	mgr1, err := NewManager(nil, WithRegistry(reg), WithStore(store1), WithRichAllocator(alloc), WithSessionHook(hook))
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}
	if _, err := mgr1.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-ro-rec", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	vscSlot, err := mgr1.AttachSlotWithAccessMode(context.Background(), "t1", "ws-ro-rec", 0, CapabilityVSCode, AccessModeView)
	if err != nil {
		t.Fatalf("AttachSlotWithAccessMode(view): %v", err)
	}
	if vscSlot.AccessMode != AccessModeView {
		t.Fatalf("expected persisted view mode, got %q", vscSlot.AccessMode)
	}
	_ = store1.Close()

	// Simulate tampered/unexpected writable mount on the persisted view slot before restart.
	alloc.mu.Lock()
	liveInfo := alloc.live[vscSlot.SlotID]
	liveInfo.WorkspaceEvidence.ReadWrite = true
	alloc.live[vscSlot.SlotID] = liveInfo
	alloc.mu.Unlock()

	store2, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore 2: %v", err)
	}
	defer func() { _ = store2.Close() }()
	mgr2, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store2),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithSessionHook(hook),
		WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}
	if err := mgr2.Recover(context.Background()); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	snap, err := mgr2.Snapshot("ws-ro-rec")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if gotSlot, ok := snap.Slots[CapabilityVSCode]; ok {
		t.Fatalf("expected view slot with observed RW mount to be torn down immediately on Recover, got slot=%+v", gotSlot)
	}
	if _, err := mgr2.ResolveForAction(context.Background(), "ws-ro-rec", CapabilityVSCode, false); !errors.Is(err, ErrSlotMissing) {
		t.Fatalf("ResolveForAction on torn-down view slot = %v, want ErrSlotMissing", err)
	}

	// Corrupted persisted access_mode value MUST be rejected by store validation.
	// First verify the exact same snapshot with access_mode="view" loads cleanly
	// so the failure below is strictly caused by the invalid access_mode.
	makeStoreJSON := func(mode string) string {
		return `{"version":1,"workspaces":[{"id":"ws-check","tenant_id":"t1","generation":1,"state":"ready","next_slot_gen":2,"slots":{"coding":{"slot_id":"slot-1","capability_id":"coding","workspace_id":"ws-check","workspace_generation":1,"slot_generation":1,"spec_digest":"sha256:abc","access_mode":"` + mode + `","state":"ready"}}}]}`
	}
	validPath := filepath.Join(t.TempDir(), "valid-mode.json")
	if err := os.WriteFile(validPath, []byte(makeStoreJSON("view")), 0o600); err != nil {
		t.Fatalf("WriteFile valid: %v", err)
	}
	validStore, err := OpenStore(validPath)
	if err != nil {
		t.Fatalf("expected valid access_mode store to open, got %v", err)
	}
	_ = validStore.Close()

	corruptPath := filepath.Join(t.TempDir(), "corrupt-mode.json")
	if err := os.WriteFile(corruptPath, []byte(makeStoreJSON("bogus")), 0o600); err != nil {
		t.Fatalf("WriteFile corrupt: %v", err)
	}
	if _, err := OpenStore(corruptPath); err == nil || !strings.Contains(err.Error(), "invalid access_mode") {
		t.Fatalf("expected OpenStore to reject invalid persisted slot access_mode, got %v", err)
	}
}

func TestMultiTenantSameWorkspaceIDIsolationAndNoGenerationOracle(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "multi-tenant.json")
	store, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	alloc := newControllableAllocator()
	reg, err := Compile(CompileInput{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mgr, err := NewManager(nil, WithRegistry(reg), WithStore(store), WithRichAllocator(alloc))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ctx := context.Background()

	// Tenant A and Tenant B create the EXACT same logical workspace ID concurrently/sequentially.
	wsA, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID: "shared-name", TenantID: "tenant-a", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace tenant-a: %v", err)
	}
	wsB, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID: "shared-name", TenantID: "tenant-b", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace tenant-b same logical ID must succeed without 409 oracle: %v", err)
	}
	if wsA.Generation != 1 || wsB.Generation != 1 {
		t.Fatalf("generations must be tenant-independent: A=%d B=%d", wsA.Generation, wsB.Generation)
	}

	// Destroying tenant-a's workspace must NOT affect tenant-b or leak generation into tenant-c.
	if err := mgr.DestroyWorkspaceForTenant(ctx, "tenant-a", "shared-name", wsA.Generation); err != nil {
		t.Fatalf("DestroyWorkspaceForTenant tenant-a: %v", err)
	}
	wsA2, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID: "shared-name", TenantID: "tenant-a", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil || wsA2.Generation != 2 {
		t.Fatalf("tenant-a recreate should increment tenant-a generation to 2, got gen=%d err=%v", wsA2.Generation, err)
	}
	wsC, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID: "shared-name", TenantID: "tenant-c", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil || wsC.Generation != 1 {
		t.Fatalf("tenant-c first create must start at generation 1 (no cross-tenant history leak), got gen=%d err=%v", wsC.Generation, err)
	}
	if _, err := mgr.SnapshotForTenant("tenant-b", "shared-name"); err != nil {
		t.Fatalf("tenant-b workspace must remain intact: %v", err)
	}
}

func TestDetachAndDestroyRejectConcurrentInFlightTeardown(t *testing.T) {
	store, err := OpenStore("")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	alloc := newControllableAllocator()
	reg, err := Compile(CompileInput{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mgr, err := NewManager(nil, WithRegistry(reg), WithStore(store), WithRichAllocator(alloc))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ctx := context.Background()

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID: "ws-teardown", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	// Put slot into SlotRemoving and verify concurrent DetachSlot returns ErrWorkspaceBusy.
	wsKey := WorkspaceStoreKey("t1", "ws-teardown")
	if err := store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		wss[wsKey].Slots[PresetCoding].State = SlotRemoving
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.DetachSlotForTenant(ctx, "t1", "ws-teardown", ws.Generation, CapabilityCoding); !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("concurrent DetachSlot on SlotRemoving = %v, want ErrWorkspaceBusy", err)
	}
	// Put workspace into WorkspaceDestroying and verify concurrent DestroyWorkspace returns ErrWorkspaceBusy.
	if err := store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		wss[wsKey].State = WorkspaceDestroying
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.DestroyWorkspaceForTenant(ctx, "t1", "ws-teardown", ws.Generation); !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("concurrent DestroyWorkspace on WorkspaceDestroying = %v, want ErrWorkspaceBusy", err)
	}
}

func TestLegacyDeletedWorkspacePreservesMonotonicGenerationFloor(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "composable.json")
	legacyJSON := `{"version":1,"next_generation":{"ws-del":3},"workspaces":[]}`
	if err := os.WriteFile(statePath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(statePath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	alloc := newControllableAllocator()
	reg, err := Compile(CompileInput{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mgr, err := NewManager(nil, WithRegistry(reg), WithStore(store), WithRichAllocator(alloc))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ws, err := mgr.CreateWorkspace(context.Background(), WorkspaceSpec{
		ID: "ws-del", TenantID: "t1", Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if ws.Generation != 4 {
		t.Fatalf("recreated legacy deleted workspace generation = %d, want 4", ws.Generation)
	}
}

func TestRecoverPropagatesEgressSocketRelDirToDestroySlot(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "egress-recover.json")
	stateJSON := `{
		"version": 1,
		"workspaces": [
			{
				"id": "ws-eg-disabled",
				"tenant_id": "t1",
				"generation": 1,
				"state": "ready",
				"network_policy_ref": "dev-web",
				"next_slot_gen": 2,
				"slots": {
					"browser": {
						"slot_id": "slot-eg-1",
						"capability_id": "browser",
						"workspace_id": "ws-eg-disabled",
						"workspace_generation": 1,
						"slot_generation": 1,
						"spec_digest": "sha256:old",
						"state": "ready",
						"egress_socket_rel_dir": "eg-slot-eg-1-1"
					}
				}
			},
			{
				"id": "ws-eg-creating",
				"tenant_id": "t1",
				"generation": 1,
				"state": "creating",
				"network_policy_ref": "dev-web",
				"next_slot_gen": 2,
				"slots": {
					"coding": {
						"slot_id": "slot-eg-2",
						"capability_id": "coding",
						"workspace_id": "ws-eg-creating",
						"workspace_generation": 1,
						"slot_generation": 1,
						"spec_digest": "sha256:old",
						"state": "creating",
						"egress_socket_rel_dir": "eg-slot-eg-2-1"
					}
				}
			}
		]
	}`
	if err := os.WriteFile(storePath, []byte(stateJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	// Compile default registry where browser is disabled, forcing Recover to tear down both slots.
	reg, err := Compile(CompileInput{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	alloc := newControllableAllocator()
	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.Recover(context.Background()); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	seen := map[string]bool{}
	alloc.mu.Lock()
	for _, req := range alloc.destroyReqs {
		if req.EgressSocketRelDir != "" {
			seen[req.EgressSocketRelDir] = true
		}
	}
	alloc.mu.Unlock()
	for _, want := range []string{"eg-slot-eg-1-1", "eg-slot-eg-2-1"} {
		if !seen[want] {
			t.Fatalf("Recover did not pass EgressSocketRelDir %q to DestroySlot; saw=%v", want, seen)
		}
	}
}

type fakeEgressProvisioner struct {
	mu      sync.Mutex
	started map[string]string // relDir -> policyRef
	stopped []string
}

func (f *fakeEgressProvisioner) StartSlotEgress(slotID string, slotGen uint64, policyRef string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.started == nil {
		f.started = make(map[string]string)
	}
	rel := fmt.Sprintf("eg-%s-%d", slotID, slotGen)
	f.started[rel] = policyRef
	return "/tmp/egress/" + rel, rel, nil
}

func (f *fakeEgressProvisioner) StopSlotEgress(relDir string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = append(f.stopped, relDir)
	return nil
}

type recordingDirectDriver struct {
	mu      sync.Mutex
	created map[string]DirectSlotCreateRequest
	removed []string
}

func (d *recordingDirectDriver) CreateSlot(_ context.Context, req DirectSlotCreateRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.created == nil {
		d.created = make(map[string]DirectSlotCreateRequest)
	}
	d.created[req.CapabilityID] = req
	return nil
}

func (d *recordingDirectDriver) InspectSlot(_ context.Context, slotID string) (DirectSlotObservation, error) {
	return DirectSlotObservation{
		SlotID:       slotID,
		ResourceKind: ResourceKindComposableSlot,
		Present:      true,
		Running:      true,
	}, nil
}

func (d *recordingDirectDriver) StopAndRemoveSlot(_ context.Context, slotID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.removed = append(d.removed, slotID)
	return nil
}

func (d *recordingDirectDriver) ListSlots(context.Context) ([]RuntimeSlotInfo, error) {
	return nil, nil
}

type fakeSessionMemberCoord struct{}

func (fakeSessionMemberCoord) AttachSessionMember(_ context.Context, _, _, _ string, _ uint64, readOnly bool) (instance.WorkspaceMountPlan, error) {
	return instance.WorkspaceMountPlan{
		Kind:     instance.WorkspaceMountVolume,
		Source:   "vol-test-ws",
		Target:   instance.WorkspaceTargetPath,
		ReadOnly: readOnly,
	}, nil
}
func (fakeSessionMemberCoord) ConfirmSessionMemberActive(context.Context, string, string, instance.WorkspaceMountEvidence) error {
	return nil
}
func (fakeSessionMemberCoord) MarkSessionMemberUnknown(context.Context, string, string) error {
	return nil
}
func (fakeSessionMemberCoord) DetachSessionMember(context.Context, string, string) error {
	return nil
}

func TestWorkspaceNetworkPolicy_HotAttachBrowserInheritsBridgeAndCleansUp(t *testing.T) {
	enabled := true
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"coding":  {Enabled: &enabled},
			"browser": {Enabled: &enabled},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	direct := &recordingDirectDriver{}
	egressProv := &fakeEgressProvisioner{}
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:             reg,
		DirectDriver:         direct,
		SessionMembers:       fakeSessionMemberCoord{},
		Egress:               egressProv,
		EgressBridgeHostPath: "/usr/local/bin/sandbox-egress-bridge",
		EgressBridgePort:     18080,
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}
	store, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store),
		WithRichAllocator(alloc),
		WithSessionHook(newFakeSessionHook()),
		WithNetworkPolicies([]NetworkPolicySummary{
			{
				Ref:            "public-research",
				Mode:           config.NetworkPolicyModePublicWeb,
				AllowedPorts:   []int{80, 443},
				AllowRedirects: true,
			},
		}, true),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:               "ws-net-bridge",
		TenantID:         "tenant-a",
		OwnerSubject:     "user-a",
		Capabilities:     []Capability{CapabilityCoding},
		NetworkPolicyRef: "public-research",
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	// Hot-attach browser slot onto the same workspace -> must inherit network_policy_ref + bridge env!
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", ws.ID, ws.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("AttachSlot(browser): %v", err)
	}

	direct.mu.Lock()
	codingReq := direct.created["coding"]
	browserReq := direct.created["browser"]
	direct.mu.Unlock()

	for name, req := range map[string]DirectSlotCreateRequest{"coding": codingReq, "browser": browserReq} {
		if req.EgressBridgeHostPath != "/usr/local/bin/sandbox-egress-bridge" || req.EgressBridgePort != 18080 {
			t.Fatalf("%s missing egress bridge config: %+v", name, req)
		}
		if req.EgressSocketHostDir == "" {
			t.Fatalf("%s missing EgressSocketHostDir", name)
		}
		envSet := make(map[string]bool, len(req.Env))
		for _, e := range req.Env {
			envSet[e] = true
		}
		for _, wantEnv := range []string{
			"SANDBOX_EGRESS_SOCKET=/run/sandbox-egress/egress.sock",
			"HTTP_PROXY=http://127.0.0.1:18080",
			"HTTPS_PROXY=http://127.0.0.1:18080",
			"http_proxy=http://127.0.0.1:18080",
			"https_proxy=http://127.0.0.1:18080",
			"NO_PROXY=localhost,127.0.0.1,::1",
			"no_proxy=localhost,127.0.0.1,::1",
		} {
			if !envSet[wantEnv] {
				t.Fatalf("%s missing env %q; got %v", name, wantEnv, req.Env)
			}
		}
	}
	if codingReq.EgressSocketHostDir == browserReq.EgressSocketHostDir {
		t.Fatalf("coding and browser must get distinct per-slot egress UDS dirs, got %q", codingReq.EgressSocketHostDir)
	}

	// Detach browser -> stops browser egress UDS cleanly.
	if err := mgr.DetachSlotForTenant(ctx, "tenant-a", ws.ID, 0, CapabilityBrowser); err != nil {
		t.Fatalf("DetachSlot(browser): %v", err)
	}
	egressProv.mu.Lock()
	stoppedAfterDetach := len(egressProv.stopped)
	egressProv.mu.Unlock()
	if stoppedAfterDetach != 1 {
		t.Fatalf("expected 1 stopped egress UDS after detaching browser, got %d", stoppedAfterDetach)
	}

	// Destroy workspace -> stops remaining coding egress UDS cleanly.
	if err := mgr.DestroyWorkspaceForTenant(ctx, "tenant-a", ws.ID, 0); err != nil {
		t.Fatalf("DestroyWorkspace: %v", err)
	}
	egressProv.mu.Lock()
	stoppedAfterDestroy := len(egressProv.stopped)
	egressProv.mu.Unlock()
	if stoppedAfterDestroy != 2 {
		t.Fatalf("expected 2 stopped egress UDS after destroying workspace, got %d", stoppedAfterDestroy)
	}
}
