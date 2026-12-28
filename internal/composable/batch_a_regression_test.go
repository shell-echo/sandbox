package composable

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubBatchASnapshotter struct{}

func (stubBatchASnapshotter) ArchiveSession(_ context.Context, _ string, _ io.Writer) (SnapshotArchiveStats, error) {
	return SnapshotArchiveStats{}, nil
}

func (stubBatchASnapshotter) RestoreSession(_ context.Context, _ string, _ io.Reader) error {
	return nil
}

func TestBatchARegressionsIdleReapQuotaUsageOrphanSnapsAndLifecycleLock(t *testing.T) {
	ctx := context.Background()
	var clkMu sync.Mutex
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	presets := DefaultPresets("1000:1000")
	for _, k := range []string{PresetCoding, PresetBrowser} {
		sp := presets[k]
		sp.Enabled = true
		sp.WorkspaceMountMode = MountNone
		presets[k] = sp
	}
	reg, err := Compile(CompileInput{Presets: presets})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	store, err := OpenStore("")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: newFakeDirectDriver(),
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}

	qCtrl := newSpyQuotaController(2, 2)
	usageSink := &spyUsageSink{}
	snapDir := t.TempDir()
	snapStore, err := OpenSnapshotStore(snapDir)
	if err != nil {
		t.Fatalf("OpenSnapshotStore: %v", err)
	}

	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store),
		WithRichAllocator(alloc),
		WithClock(clock),
		WithQuotaController(qCtrl),
		WithUsageSink(usageSink),
		WithSnapshotSupport(stubBatchASnapshotter{}, snapStore),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-idle-reap",
		TenantID:     "tenant-a",
		OwnerSubject: "alice",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", ws.ID, ws.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("AttachSlot browser: %v", err)
	}

	// H-01: Idle Reaper must emit usage AND release slot quota!
	advance(15 * time.Minute)
	reaped, err := mgr.ReapIdleSlots(ctx, 5*time.Minute, []Capability{CapabilityCoding})
	if err != nil {
		t.Fatalf("ReapIdleSlots: %v", err)
	}
	if len(reaped) != 1 || reaped[0].Capability != CapabilityBrowser {
		t.Fatalf("expected 1 reaped browser slot, got %+v", reaped)
	}
	if got := qCtrl.Snapshot().ClusterUsage.GUISlots; got != 0 {
		t.Fatalf("expected GUISlots=0 after idle reap, got %d", got)
	}
	usageSink.mu.Lock()
	usageCount := len(usageSink.records)
	usageSink.mu.Unlock()
	if usageCount != 1 {
		t.Fatalf("expected 1 usage record emitted by idle reap, got %d", usageCount)
	}

	// H-03: CountResidualSnapshots must detect unindexed orphan .tar archive on disk!
	sum := sha256.Sum256([]byte("tenant-a"))
	tenantDir := filepath.Join(snapDir, hex.EncodeToString(sum[:8]))
	if err := os.MkdirAll(tenantDir, 0o700); err != nil {
		t.Fatalf("mkdir tenantDir: %v", err)
	}
	orphanFile := filepath.Join(tenantDir, "snap-orphan-001.tar")
	if err := os.WriteFile(orphanFile, []byte("orphan"), 0o600); err != nil {
		t.Fatalf("write orphan: %v", err)
	}
	rem, err := mgr.CountResidualSnapshots("tenant-a", ws.ID, ws.Generation)
	if err != nil {
		t.Fatalf("CountResidualSnapshots: %v", err)
	}
	if rem != 1 {
		t.Fatalf("expected CountResidualSnapshots=1 for unindexed orphan archive, got %d", rem)
	}

	// H-06: AcquireLifecycleOwner must reject while a shared workspace operation is active.
	_, releaseOp, err := mgr.enterWorkspaceOperation(ctx, "tenant-a", ws.ID)
	if err != nil {
		t.Fatalf("enterWorkspaceOperation: %v", err)
	}
	if _, _, err := mgr.AcquireLifecycleOwner(ctx, "tenant-a", ws.ID); !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy when lifecycle owner competes with active op, got %v", err)
	}
	releaseOp()

	// M-15: PublishHydratedWorkspace must reject missing/invalid AccessMode fail-closed.
	if _, err := mgr.CreateWorkspaceStaged(ctx, WorkspaceSpec{
		ID:           "ws-staged-empty-tenant",
		TenantID:     "",
		OwnerSubject: "alice",
	}); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace for empty tenant_id in CreateWorkspaceStaged, got %v", err)
	}
	wsGen, err := mgr.CreateWorkspaceStaged(ctx, WorkspaceSpec{
		ID:           "ws-staged-mode",
		TenantID:     "tenant-a",
		OwnerSubject: "alice",
	})
	if err != nil {
		t.Fatalf("CreateWorkspaceStaged: %v", err)
	}
	if _, err := mgr.PublishHydratedWorkspace(ctx, "tenant-a", "ws-staged-mode", wsGen, []StagedSlotSpec{
		{Capability: CapabilityCoding, AccessMode: ""},
	}); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace for empty AccessMode in PublishHydratedWorkspace, got %v", err)
	}
}

func TestBatchARegressionEmptyTenantLockPinningAndStagedValidation(t *testing.T) {
	ctx := context.Background()
	presets := DefaultPresets("1000:1000")
	for _, k := range []string{PresetCoding} {
		sp := presets[k]
		sp.Enabled = true
		sp.WorkspaceMountMode = MountNone
		presets[k] = sp
	}
	reg, err := Compile(CompileInput{Presets: presets})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	store, err := OpenStore("")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: newFakeDirectDriver(),
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}
	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store),
		WithRichAllocator(alloc),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	// Empty-tenant compat path must never mutate a tenant's workspace without
	// holding that exact tenant's lifecycle lease (ambiguous IDs across tenants).
	if _, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-shared-id",
		TenantID:     "tenant-a",
		OwnerSubject: "alice",
		Capabilities: []Capability{CapabilityCoding},
	}); err != nil {
		t.Fatalf("CreateWorkspace tenant-a: %v", err)
	}
	if _, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-shared-id",
		TenantID:     "tenant-b",
		OwnerSubject: "bob",
		Capabilities: []Capability{CapabilityCoding},
	}); err != nil {
		t.Fatalf("CreateWorkspace tenant-b: %v", err)
	}
	if err := mgr.DestroyWorkspaceWithOptions(ctx, "", "ws-shared-id", 0, DestroyWorkspaceOptions{}); err != nil {
		t.Fatalf("ambiguous empty-tenant DestroyWorkspaceWithOptions: %v", err)
	}
	if _, ok := mgr.store.GetWorkspaceExact("tenant-a", "ws-shared-id"); !ok {
		t.Fatal("tenant-a workspace must remain intact after ambiguous empty-tenant destroy")
	}
	if _, ok := mgr.store.GetWorkspaceExact("tenant-b", "ws-shared-id"); !ok {
		t.Fatal("tenant-b workspace must remain intact after ambiguous empty-tenant destroy")
	}
	if err := mgr.DetachSlotExactForTenant(ctx, "", "ws-shared-id", 0, CapabilityCoding, "", 0); !errors.Is(err, ErrWorkspaceMissing) {
		t.Fatalf("expected ErrWorkspaceMissing for ambiguous empty-tenant detach, got %v", err)
	}

	// Simulate the concurrent resolution window: enterWorkspaceOperation resolves
	// empty tenant "" while ws-shared-id is ambiguous across tenant-a and tenant-b,
	// then tenant-b is destroyed so tenant-a becomes unique while the empty-tenant
	// lease is still held. Exact-key lookups must NEVER match tenant-a using "".
	lockedTenant, releaseEmpty, err := mgr.enterWorkspaceOperation(ctx, "", "ws-shared-id")
	if err != nil {
		t.Fatalf("enterWorkspaceOperation ambiguous: %v", err)
	}
	if lockedTenant != "" {
		releaseEmpty()
		t.Fatalf("expected empty resolved tenant for ambiguous id, got %q", lockedTenant)
	}
	if err := mgr.DestroyWorkspaceForTenant(ctx, "tenant-b", "ws-shared-id", 0); err != nil {
		releaseEmpty()
		t.Fatalf("DestroyWorkspaceForTenant tenant-b: %v", err)
	}
	// Now tenant-a is unique, yet lookup with lockedTenant == "" must still miss!
	if _, ok, err := mgr.store.GetWorkspaceExactIfHealthy(lockedTenant, "ws-shared-id"); err != nil || ok {
		releaseEmpty()
		t.Fatalf("expected GetWorkspaceExactIfHealthy(\"\", ws-shared-id) to miss, got ok=%v err=%v", ok, err)
	}
	if err := mgr.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		if _, _, ok := lookupWorkspaceExactLocked(wss, lockedTenant, "ws-shared-id"); ok {
			t.Fatal("lookupWorkspaceExactLocked(\"\", ws-shared-id) must not match tenant-a")
		}
		return nil
	}); err != nil {
		releaseEmpty()
		t.Fatalf("TransactIfHealthy: %v", err)
	}
	releaseEmpty()

	// And once tenant-a IS unique, an empty-tenant DestroyWorkspace resolves
	// lockedTenant="tenant-a" and is properly blocked by AcquireLifecycleOwner("tenant-a").
	_, releaseOwner, err := mgr.AcquireLifecycleOwner(ctx, "tenant-a", "ws-shared-id")
	if err != nil {
		t.Fatalf("AcquireLifecycleOwner tenant-a: %v", err)
	}
	defer releaseOwner()
	if err := mgr.DestroyWorkspaceWithOptions(ctx, "", "ws-shared-id", 0, DestroyWorkspaceOptions{}); !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy when empty-tenant destroy resolves to lifecycle-locked tenant-a, got %v", err)
	}
}

type failingRestoreSnapshotter struct {
	mu          sync.Mutex
	failRestore bool
}

func (s *failingRestoreSnapshotter) ArchiveSession(_ context.Context, _ string, w io.Writer) (SnapshotArchiveStats, error) {
	payload := []byte("snapshot-payload")
	_, err := w.Write(payload)
	return SnapshotArchiveStats{ArchiveBytes: int64(len(payload)), ExpandedBytes: int64(len(payload)), EntryCount: 1}, err
}

func (s *failingRestoreSnapshotter) RestoreSession(_ context.Context, _ string, _ io.Reader) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failRestore {
		return errors.New("simulated disk full during restore")
	}
	return nil
}

func TestBatchARegressionSnapshotEmptyTenantAndFailedRestoreRecovery(t *testing.T) {
	ctx := context.Background()
	presets := DefaultPresets("1000:1000")
	sp := presets[PresetCoding]
	sp.Enabled = true
	sp.WorkspaceMountMode = MountNone
	presets[PresetCoding] = sp

	reg, err := Compile(CompileInput{Presets: presets})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	store, err := OpenStore("")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: newFakeDirectDriver(),
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}
	snapStore, err := OpenSnapshotStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenSnapshotStore: %v", err)
	}
	snapper := &failingRestoreSnapshotter{failRestore: true}

	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store),
		WithRichAllocator(alloc),
		WithSnapshotSupport(snapper, snapStore),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-unique-snap",
		TenantID:     "tenant-a",
		OwnerSubject: "alice",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	// Detach coding slot and attach a fake SessionID so snapshot operations run cleanly.
	if err := mgr.DetachSlotExactForTenant(ctx, "tenant-a", ws.ID, ws.Generation, CapabilityCoding, "", 0); err != nil {
		t.Fatalf("DetachSlot: %v", err)
	}
	if err := store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		wss[WorkspaceStoreKey("tenant-a", ws.ID)].SessionID = "sess-1"
		return nil
	}); err != nil {
		t.Fatalf("set SessionID: %v", err)
	}

	// H-03: Empty tenantID MUST be rejected even when ws-unique-snap is unique across all tenants.
	if _, err := mgr.CreateSnapshotWithOptions(ctx, "", ws.ID, ws.Generation, CreateSnapshotOptions{}); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("H-03: expected ErrInvalidWorkspace on empty tenantID CreateSnapshot, got %v", err)
	}
	snap, err := mgr.CreateSnapshotWithOptions(ctx, "tenant-a", ws.ID, ws.Generation, CreateSnapshotOptions{Name: "v1"})
	if err != nil {
		t.Fatalf("CreateSnapshotWithOptions: %v", err)
	}
	if _, err := mgr.RestoreSnapshotWithOptions(ctx, "", ws.ID, ws.Generation, snap.SnapshotID, RestoreSnapshotOptions{}); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("H-03: expected ErrInvalidWorkspace on empty tenantID RestoreSnapshot, got %v", err)
	}
	if _, err := mgr.RestoreSnapshotStaged(ctx, "", ws.ID, ws.Generation, snap.SnapshotID); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("H-03: expected ErrInvalidWorkspace on empty tenantID RestoreSnapshotStaged, got %v", err)
	}

	// H-02: Failed RestoreSession must transition WorkspaceRestoring -> WorkspaceRestoreFailed
	// so normal slot attach stays fail-closed, Recover preserves the workspace across restart,
	// retry restore works, and Destroy/Erasure are not bricked.
	if _, err := mgr.RestoreSnapshotWithOptions(ctx, "tenant-a", ws.ID, ws.Generation, snap.SnapshotID, RestoreSnapshotOptions{}); err == nil {
		t.Fatal("expected RestoreSnapshotWithOptions to fail when RestoreSession returns error")
	}
	cur, ok := store.GetWorkspaceExact("tenant-a", ws.ID)
	if !ok || cur.State != WorkspaceRestoreFailed {
		t.Fatalf("H-02: expected state WorkspaceRestoreFailed after failed restore, got ok=%v state=%v", ok, cur.State)
	}
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", ws.ID, ws.Generation, CapabilityCoding); !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("H-02: expected AttachSlot to stay fail-closed (ErrWorkspaceBusy) on WorkspaceRestoreFailed, got %v", err)
	}
	// Restart recovery on WorkspaceRestoreFailed MUST preserve the workspace record (NOT auto-delete it).
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover with WorkspaceRestoreFailed: %v", err)
	}
	cur, ok = store.GetWorkspaceExact("tenant-a", ws.ID)
	if !ok || cur.State != WorkspaceRestoreFailed {
		t.Fatalf("H-02: expected Recover to preserve WorkspaceRestoreFailed, got ok=%v state=%v", ok, cur)
	}

	// Simulate process crash leaving WorkspaceRestoring persisted -> Recover must quarantine to WorkspaceRestoreFailed.
	if err := store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		wss[WorkspaceStoreKey("tenant-a", ws.ID)].State = WorkspaceRestoring
		return nil
	}); err != nil {
		t.Fatalf("force WorkspaceRestoring: %v", err)
	}
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover after crashed restore: %v", err)
	}
	cur, ok = store.GetWorkspaceExact("tenant-a", ws.ID)
	if !ok || cur.State != WorkspaceRestoreFailed {
		t.Fatalf("H-02: expected Recover to quarantine WorkspaceRestoring -> WorkspaceRestoreFailed, got ok=%v state=%v", ok, cur)
	}

	// Retry restore succeeds once storage recovers, bumping generation and restoring WorkspaceReady.
	snapper.mu.Lock()
	snapper.failRestore = false
	snapper.mu.Unlock()
	if _, err := mgr.RestoreSnapshotWithOptions(ctx, "tenant-a", ws.ID, ws.Generation, snap.SnapshotID, RestoreSnapshotOptions{}); err != nil {
		t.Fatalf("H-02: retry RestoreSnapshotWithOptions from WorkspaceRestoreFailed failed: %v", err)
	}
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	if cur.State != WorkspaceReady || cur.Generation != ws.Generation+1 {
		t.Fatalf("H-02: expected WorkspaceReady gen=%d after retry restore, got state=%s gen=%d", ws.Generation+1, cur.State, cur.Generation)
	}

	// Failing again -> DestroyWorkspaceForTenant must still succeed (never bricked for erasure).
	snapper.mu.Lock()
	snapper.failRestore = true
	snapper.mu.Unlock()
	if _, err := mgr.RestoreSnapshotWithOptions(ctx, "tenant-a", ws.ID, cur.Generation, snap.SnapshotID, RestoreSnapshotOptions{}); err == nil {
		t.Fatal("expected second simulated restore failure")
	}
	if err := mgr.DestroyWorkspaceForTenant(ctx, "tenant-a", ws.ID, cur.Generation); err != nil {
		t.Fatalf("H-02: DestroyWorkspaceForTenant must succeed after failed restore, got %v", err)
	}
}

type flakeyUsageSink struct {
	mu      sync.Mutex
	fail    bool
	records []UsageRecord
}

func (s *flakeyUsageSink) RecordUsage(rec UsageRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("usage WAL full")
	}
	s.records = append(s.records, rec)
	return nil
}

func TestBatchARegressionRecoveryMeteringTeardownTimestampAndLockOrder(t *testing.T) {
	ctx := context.Background()
	var clkMu sync.Mutex
	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	makePresets := func(enableBrowser bool, browserImage string) map[string]CapabilitySpec {
		presets := DefaultPresets("1000:1000")
		sp := presets[PresetCoding]
		sp.Enabled = true
		sp.WorkspaceMountMode = MountNone
		presets[PresetCoding] = sp

		bp := presets[PresetBrowser]
		bp.Enabled = enableBrowser
		bp.WorkspaceMountMode = MountNone
		if browserImage != "" {
			bp.Image = browserImage
		}
		presets[PresetBrowser] = bp
		return presets
	}

	reg1, err := Compile(CompileInput{Presets: makePresets(true, "")})
	if err != nil {
		t.Fatalf("Compile reg1: %v", err)
	}
	storePath := filepath.Join(t.TempDir(), "state.json")
	store, err := OpenStore(storePath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	drv := newFakeDirectDriver()
	alloc1, err := NewDualSlotAllocator(DualSlotAllocatorConfig{Registry: reg1, DirectDriver: drv})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}
	sink := &flakeyUsageSink{}
	mgr, err := NewManager(nil,
		WithRegistry(reg1),
		WithStore(store),
		WithRichAllocator(alloc1),
		WithClock(clock),
		WithUsageSink(sink),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("initial Recover: %v", err)
	}

	// Create workspace + attach browser slot.
	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-rec-meter",
		TenantID:     "tenant-a",
		OwnerSubject: "alice",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", ws.ID, ws.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("AttachSlot browser: %v", err)
	}

	// 1. Simulate SpecDigest drift on browser profile and verify Recover stamps
	//    immutable TeardownStartedAt BEFORE DestroySlot, emits usage, and fails
	//    closed (SlotOutcomeUnknown) when usage sink rejects the record (H-01, H-R02).
	advance(10 * time.Minute)
	firstDriftRecoverAt := clock()
	regDrift, err := Compile(CompileInput{Presets: makePresets(true, "ghcr.io/shell-echo/browser:drifted")})
	if err != nil {
		t.Fatalf("Compile regDrift: %v", err)
	}
	allocDriftBase, err := NewDualSlotAllocator(DualSlotAllocatorConfig{Registry: regDrift, DirectDriver: drv})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator drift: %v", err)
	}
	var stampedOnDiskBeforeDestroy atomic.Bool
	allocDrift := &beforeDestroyInspectAllocator{
		RichSlotAllocator: allocDriftBase,
		onBeforeDestroy: func(_ string, req DestroySlotRequest) {
			if req.CapabilityID != string(CapabilityBrowser) {
				return
			}
			// Read the flushed JSON state file directly from disk right BEFORE DestroySlot
			// executes to prove TeardownStartedAt is already durably persisted before teardown.
			raw, rErr := os.ReadFile(storePath)
			if rErr != nil {
				return
			}
			var diskSnap storeSnapshot
			if uErr := json.Unmarshal(raw, &diskSnap); uErr != nil {
				return
			}
			for _, diskWS := range diskSnap.Workspaces {
				if diskWS.TenantID == "tenant-a" && diskWS.ID == ws.ID {
					if diskSlot, ok := diskWS.Slots[string(CapabilityBrowser)]; ok &&
						diskSlot.TeardownStartedAt.Equal(firstDriftRecoverAt) &&
						diskSlot.State == SlotRemoving {
						stampedOnDiskBeforeDestroy.Store(true)
					}
				}
			}
		},
	}
	sink.mu.Lock()
	sink.fail = true
	sink.mu.Unlock()
	mgrDrift, err := NewManager(nil,
		WithRegistry(regDrift),
		WithStore(store),
		WithRichAllocator(allocDrift),
		WithClock(clock),
		WithUsageSink(sink),
	)
	if err != nil {
		t.Fatalf("NewManager drift: %v", err)
	}
	if err := mgrDrift.Recover(ctx); err == nil {
		t.Fatal("H-01: expected Recover to surface error when usage sink fails on spec-drift teardown")
	}
	if !stampedOnDiskBeforeDestroy.Load() {
		t.Fatal("H-R02: expected immutable TeardownStartedAt and SlotRemoving durably persisted on disk BEFORE DestroySlot executed")
	}
	cur, ok := store.GetWorkspaceExact("tenant-a", ws.ID)
	if !ok {
		t.Fatal("workspace missing after drift recover")
	}
	var driftedSlot *PersistedSlot
	for _, s := range cur.Slots {
		if s.CapabilityID == string(CapabilityBrowser) {
			driftedSlot = s
		}
	}
	if driftedSlot == nil || driftedSlot.State != SlotOutcomeUnknown {
		t.Fatalf("H-01: expected drifted browser slot retained as SlotOutcomeUnknown when usage sink failed, got %+v", driftedSlot)
	}
	if !driftedSlot.TeardownStartedAt.Equal(firstDriftRecoverAt) {
		t.Fatalf("H-R02: expected Recover to durably stamp immutable TeardownStartedAt=%v before DestroySlot, got %v", firstDriftRecoverAt, driftedSlot.TeardownStartedAt)
	}

	// Simulate 2h outage before sink recovers and retry Recover runs:
	// MUST bill exact 10m window ending at firstDriftRecoverAt (NOT 2h10m!).
	advance(2 * time.Hour)
	sink.mu.Lock()
	sink.fail = false
	sink.mu.Unlock()
	if err := mgrDrift.Recover(ctx); err != nil {
		t.Fatalf("Recover after sink recovery: %v", err)
	}
	sink.mu.Lock()
	gotDriftUsage := len(sink.records)
	var driftRec UsageRecord
	if gotDriftUsage > 0 {
		driftRec = sink.records[0]
	}
	sink.mu.Unlock()
	if gotDriftUsage != 1 {
		t.Fatalf("H-01: expected 1 usage record emitted for recovered drifted slot, got %d", gotDriftUsage)
	}
	if driftRec.TenantID != "tenant-a" || driftRec.WorkspaceID != ws.ID {
		t.Fatalf("H-01: unexpected usage identity: %+v", driftRec)
	}
	if !driftRec.WindowEnd.Equal(firstDriftRecoverAt) || driftRec.WindowEnd.Sub(driftRec.WindowStart) != 10*time.Minute {
		t.Fatalf("H-R02: expected exact 10m window ending at %v, got start=%v end=%v", firstDriftRecoverAt, driftRec.WindowStart, driftRec.WindowEnd)
	}

	// 2. H-R03: Even when ctx is already canceled, finalizeRecoveredSlotRemoval must
	//    still persist SlotOutcomeUnknown via context.WithoutCancel on sink failure.
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", ws.ID, cur.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("attach browser for H-R03 test: %v", err)
	}
	advance(4 * time.Minute)
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	var canceledSlot *PersistedSlot
	for _, s := range cur.Slots {
		if s.CapabilityID == string(CapabilityBrowser) {
			canceledSlot = s
		}
	}
	if matched, err := mgr.stampRecoveredSlotTeardownStart(ctx, cur, canceledSlot); err != nil || !matched {
		t.Fatalf("stampRecoveredSlotTeardownStart: matched=%v err=%v", matched, err)
	}
	// H-R02-A: Stale workspace generation or stale slot generation MUST return matched=false
	// so Recover never destroys or bills a concurrently superseded slot.
	staleWS := *cur
	staleWS.Generation = cur.Generation + 99
	if matched, err := mgr.stampRecoveredSlotTeardownStart(ctx, &staleWS, canceledSlot); err != nil || matched {
		t.Fatalf("H-R02-A: expected matched=false for stale workspace generation, got matched=%v err=%v", matched, err)
	}
	staleSlot := *canceledSlot
	staleSlot.SlotGeneration = canceledSlot.SlotGeneration + 99
	if matched, err := mgr.stampRecoveredSlotTeardownStart(ctx, cur, &staleSlot); err != nil || matched {
		t.Fatalf("H-R02-A: expected matched=false for stale slot generation, got matched=%v err=%v", matched, err)
	}
	canceledCtx, cancelFn := context.WithCancel(ctx)
	cancelFn()
	sink.mu.Lock()
	sink.fail = true
	sink.mu.Unlock()
	if err := mgr.finalizeRecoveredSlotRemoval(canceledCtx, cur, canceledSlot, "canceled-recover"); err == nil {
		t.Fatal("H-R03: expected error when usage sink fails under canceled ctx")
	}
	afterCanceled, _ := store.GetWorkspaceExact("tenant-a", ws.ID)
	var postCanceledSlot *PersistedSlot
	for _, s := range afterCanceled.Slots {
		if s.CapabilityID == string(CapabilityBrowser) {
			postCanceledSlot = s
		}
	}
	if postCanceledSlot == nil || postCanceledSlot.State != SlotOutcomeUnknown {
		t.Fatalf("H-R03: expected SlotOutcomeUnknown persisted despite canceled ctx, got %+v", postCanceledSlot)
	}
	sink.mu.Lock()
	sink.fail = false
	sink.mu.Unlock()
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover after H-R03: %v", err)
	}

	// 3. Disabled capability on restart: attach browser under reg1, recover under regDisabled.
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", ws.ID, cur.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("re-attach browser: %v", err)
	}
	advance(5 * time.Minute)
	disabledAt := clock()
	regDisabled, err := Compile(CompileInput{Presets: makePresets(false, "")})
	if err != nil {
		t.Fatalf("Compile regDisabled: %v", err)
	}
	allocDisabled, err := NewDualSlotAllocator(DualSlotAllocatorConfig{Registry: regDisabled, DirectDriver: drv})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator disabled: %v", err)
	}
	mgrDisabled, err := NewManager(nil,
		WithRegistry(regDisabled),
		WithStore(store),
		WithRichAllocator(allocDisabled),
		WithClock(clock),
		WithUsageSink(sink),
	)
	if err != nil {
		t.Fatalf("NewManager disabled: %v", err)
	}
	if err := mgrDisabled.Recover(ctx); err != nil {
		t.Fatalf("Recover disabled capability: %v", err)
	}
	sink.mu.Lock()
	disabledRec := sink.records[len(sink.records)-1]
	sink.mu.Unlock()
	if !disabledRec.WindowEnd.Equal(disabledAt) || disabledRec.WindowEnd.Sub(disabledRec.WindowStart) != 5*time.Minute {
		t.Fatalf("H-01: expected disabled-capability 5m window ending at %v, got start=%v end=%v", disabledAt, disabledRec.WindowStart, disabledRec.WindowEnd)
	}

	// 4. M-01: Real production DetachSlotExactForTenant stamps immutable TeardownStartedAt
	//    and retry Recover after 2h downtime preserves the exact first detach timestamp.
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", ws.ID, cur.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("attach browser for production detach test: %v", err)
	}
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	advance(3 * time.Minute)
	firstDetachAt := clock()
	sink.mu.Lock()
	sink.fail = true
	sink.mu.Unlock()
	if err := mgr.DetachSlotExactForTenant(ctx, "tenant-a", ws.ID, cur.Generation, CapabilityBrowser, "", 0); err == nil {
		t.Fatal("M-01: expected DetachSlotExactForTenant to report usage emit failure")
	}
	// Simulate 2 hours of downtime before recovery retries metering.
	advance(2 * time.Hour)
	sink.mu.Lock()
	sink.fail = false
	sink.mu.Unlock()
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover after failed DetachSlotExactForTenant: %v", err)
	}
	sink.mu.Lock()
	lastRec := sink.records[len(sink.records)-1]
	sink.mu.Unlock()
	if !lastRec.WindowEnd.Equal(firstDetachAt) {
		t.Fatalf("M-01: expected WindowEnd=%v (stamped by DetachSlotExactForTenant), got %v", firstDetachAt, lastRec.WindowEnd)
	}
	if lastRec.WindowEnd.Sub(lastRec.WindowStart) != 3*time.Minute {
		t.Fatalf("M-01: expected billed duration 3m, got %v", lastRec.WindowEnd.Sub(lastRec.WindowStart))
	}

	// 4b. H-R02-B: Legacy pre-upgrade SlotRemoving record lacking TeardownStartedAt must
	//     preserve its historical UpdatedAt cutoff (10m) rather than billing 2h of downtime,
	//     and EffectiveTeardownAt(zero) on SlotReady must never leak mutable UpdatedAt.
	readySlotNoStamp := PersistedSlot{State: SlotReady, ReadyAt: clock(), UpdatedAt: clock().Add(5 * time.Minute)}
	if got := readySlotNoStamp.EffectiveTeardownAt(time.Time{}); !got.IsZero() {
		t.Fatalf("H-R02-B: EffectiveTeardownAt(zero) on SlotReady must return zero, got %v", got)
	}
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", ws.ID, cur.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("attach browser for legacy upgrade test: %v", err)
	}
	advance(10 * time.Minute)
	legacyCutoff := clock()
	if err := store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		w := wss[WorkspaceStoreKey("tenant-a", ws.ID)]
		s := w.Slots[string(CapabilityBrowser)]
		s.State = SlotRemoving
		s.TeardownStartedAt = time.Time{}
		s.UpdatedAt = legacyCutoff
		return nil
	}); err != nil {
		t.Fatalf("simulate legacy SlotRemoving without TeardownStartedAt: %v", err)
	}
	advance(2 * time.Hour)
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover legacy SlotRemoving: %v", err)
	}
	sink.mu.Lock()
	legacyRec := sink.records[len(sink.records)-1]
	sink.mu.Unlock()
	if !legacyRec.WindowEnd.Equal(legacyCutoff) || legacyRec.WindowEnd.Sub(legacyRec.WindowStart) != 10*time.Minute {
		t.Fatalf("H-R02-B: expected legacy 10m window ending at %v, got start=%v end=%v", legacyCutoff, legacyRec.WindowStart, legacyRec.WindowEnd)
	}

	// 4c. H-R02-B zero-duration legacy SlotRemoving (UpdatedAt == ReadyAt) must preserve
	//     exact 0s cutoff instead of billing 2h of subsequent downtime.
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", ws.ID, cur.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("attach browser for legacy zero-duration test: %v", err)
	}
	zeroCutoff := clock()
	if err := store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		w := wss[WorkspaceStoreKey("tenant-a", ws.ID)]
		s := w.Slots[string(CapabilityBrowser)]
		s.State = SlotRemoving
		s.ReadyAt = zeroCutoff
		s.TeardownStartedAt = time.Time{}
		s.UpdatedAt = zeroCutoff
		return nil
	}); err != nil {
		t.Fatalf("simulate zero-duration legacy SlotRemoving: %v", err)
	}
	advance(2 * time.Hour)
	sink.mu.Lock()
	beforeZeroLen := len(sink.records)
	sink.mu.Unlock()
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover zero-duration legacy SlotRemoving: %v", err)
	}
	sink.mu.Lock()
	afterZeroLen := len(sink.records)
	var zeroRec UsageRecord
	if afterZeroLen > beforeZeroLen {
		zeroRec = sink.records[afterZeroLen-1]
	}
	sink.mu.Unlock()
	if afterZeroLen != beforeZeroLen+1 {
		t.Fatalf("H-R02-B: expected 1 zero-duration usage record emitted, got delta=%d", afterZeroLen-beforeZeroLen)
	}
	if !zeroRec.WindowStart.Equal(zeroCutoff) || !zeroRec.WindowEnd.Equal(zeroCutoff) || zeroRec.CPUCoreSeconds != 0 || zeroRec.GUISlotSeconds != 0 {
		t.Fatalf("H-R02-B: expected exact 0s window at %v with zero usage (no 2h downtime billing), got %+v", zeroCutoff, zeroRec)
	}

	// 5. H-02 & H-R04-01: Deterministic two-stage AB-BA lock-overlap test between
	//    Recover()'s final ClearNeedsRecovery()/m.mu block and detachSlotIfIdle()'s
	//    Store.mu -> Manager.mu transaction.
	//    Stage 1: Recover() pauses inside quota.Reconcile() (AFTER ListWorkspaces and
	//             all prior Store reads, immediately before ClearNeedsRecovery + m.mu.Lock).
	//    Stage 2: detachSlotIfIdle() acquires Store.mu and pauses in gatedClock right
	//             before acquiring m.mu.Lock().
	//    Stage 3: Release Recover() so it immediately enters the final lock section while
	//             detachSlotIfIdle holds Store.mu; under the old Manager.mu -> Store.mu
	//             order this deterministically AB-BA deadlocks once detachSlotIfIdle resumes.
	var (
		reconcileBarrierArmed atomic.Bool
		recoverBeforeFinal    = make(chan struct{}, 1)
		releaseRecover        = make(chan struct{})
		clockBarrierArmed     atomic.Bool
		detachInStoreTx       = make(chan struct{}, 1)
		releaseDetach         = make(chan struct{})
	)
	barrierQuota := &reconcileHookQuotaController{
		spyQuotaController: newSpyQuotaController(10, 10),
		onReconcile: func() {
			if reconcileBarrierArmed.CompareAndSwap(true, false) {
				recoverBeforeFinal <- struct{}{}
				<-releaseRecover
			}
		},
	}
	gatedClock := func() time.Time {
		if clockBarrierArmed.CompareAndSwap(true, false) {
			detachInStoreTx <- struct{}{}
			<-releaseDetach
		}
		return clock()
	}
	mgrBarrier, err := NewManager(nil,
		WithRegistry(reg1),
		WithStore(store),
		WithRichAllocator(alloc1),
		WithClock(gatedClock),
		WithQuotaController(barrierQuota),
		WithUsageSink(sink),
	)
	if err != nil {
		t.Fatalf("NewManager barrier: %v", err)
	}
	if err := mgrBarrier.Recover(ctx); err != nil {
		t.Fatalf("initial Recover on mgrBarrier: %v", err)
	}
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	if _, err := mgrBarrier.AttachSlotForTenant(ctx, "tenant-a", ws.ID, cur.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("attach browser for H-02 deterministic overlap test: %v", err)
	}
	cur, _ = store.GetWorkspaceExact("tenant-a", ws.ID)
	bSlot := cur.Slots[string(CapabilityBrowser)]
	advance(10 * time.Minute)

	// Stage 1: Launch Recover() and wait until it is past all Store reads, paused
	// right before ClearNeedsRecovery() + m.mu.Lock().
	reconcileBarrierArmed.Store(true)
	recoverErrCh := make(chan error, 1)
	go func() {
		recoverErrCh <- mgrBarrier.Recover(ctx)
	}()
	<-recoverBeforeFinal

	// Stage 2: Launch detachSlotIfIdle() and wait until it definitively holds Store.mu
	// inside TransactIfHealthy right before m.mu.Lock().
	clockBarrierArmed.Store(true)
	detachRes := make(chan struct {
		didReap bool
		err     error
	}, 1)
	go func() {
		didReap, err := mgrBarrier.detachSlotIfIdle(ctx, "tenant-a", ws.ID, cur.Generation, CapabilityBrowser, bSlot.SlotID, bSlot.SlotGeneration, time.Minute)
		detachRes <- struct {
			didReap bool
			err     error
		}{didReap: didReap, err: err}
	}()
	<-detachInStoreTx

	// Stage 3: Unblock Recover() into its final lock section while detachSlotIfIdle
	// holds Store.mu, wait deterministically (via runtime.Stack, zero fixed sleep)
	// until Recover() is actually blocked inside Store.ClearNeedsRecovery() waiting
	// on Store.mu, prove Manager.mu is NOT held (TryLock succeeds — under the old
	// Manager.mu -> Store.mu lock order Recover holds Manager.mu here and TryLock
	// fails / AB-BA deadlocks), then release detachSlotIfIdle into Manager.mu.
	close(releaseRecover)
	waitDeadline := time.Now().Add(5 * time.Second)
	reachedClear := false
	stackBuf := make([]byte, 1<<20)
	for time.Now().Before(waitDeadline) {
		n := runtime.Stack(stackBuf, true)
		for _, g := range strings.Split(string(stackBuf[:n]), "\n\n") {
			header, _, _ := strings.Cut(g, "\n")
			blockedOnMutex := strings.Contains(header, "[sync.Mutex.Lock") || strings.Contains(header, "[semacquire")
			if blockedOnMutex &&
				strings.Contains(g, "(*Store).ClearNeedsRecovery(") &&
				strings.Contains(g, "(*Manager).Recover(") {
				reachedClear = true
				break
			}
		}
		if reachedClear {
			break
		}
		runtime.Gosched()
	}
	if !reachedClear {
		close(releaseDetach)
		t.Fatal("H-02: Recover() did not reach Store.ClearNeedsRecovery() while Store.mu was held")
	}
	if !mgrBarrier.mu.TryLock() {
		close(releaseDetach)
		t.Fatal("H-02: Recover() holds Manager.mu while blocked in Store.ClearNeedsRecovery() (AB-BA lock-order inversion)")
	}
	mgrBarrier.mu.Unlock()
	close(releaseDetach)

	select {
	case res := <-detachRes:
		if res.err != nil || !res.didReap {
			t.Fatalf("H-02: expected detachSlotIfIdle to succeed (didReap=true), got didReap=%v err=%v", res.didReap, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("H-02: AB-BA deadlock detected between detachSlotIfIdle and Recover")
	}
	select {
	case err := <-recoverErrCh:
		if err != nil {
			t.Fatalf("H-02: concurrent Recover failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("H-02: Recover deadlocked against detachSlotIfIdle")
	}
}

type reconcileHookQuotaController struct {
	*spyQuotaController
	onReconcile func()
}

func (q *reconcileHookQuotaController) Reconcile(ctx context.Context, active []QuotaAllocation) error {
	if err := q.spyQuotaController.Reconcile(ctx, active); err != nil {
		return err
	}
	if q.onReconcile != nil {
		q.onReconcile()
	}
	return nil
}

type beforeDestroyInspectAllocator struct {
	RichSlotAllocator
	onBeforeDestroy func(slotID string, req DestroySlotRequest)
}

func (a *beforeDestroyInspectAllocator) DestroySlot(ctx context.Context, slotID string, req DestroySlotRequest) error {
	if a.onBeforeDestroy != nil {
		a.onBeforeDestroy(slotID, req)
	}
	return a.RichSlotAllocator.DestroySlot(ctx, slotID, req)
}
