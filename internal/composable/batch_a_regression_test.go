package composable

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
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
