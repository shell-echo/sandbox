package quota

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFourTierQuotaEnforcementRollbackAndConcurrency(t *testing.T) {
	cfg := DefaultSoloConfig()
	cfg.Cluster.MaxGUISlots = 3
	cfg.DefaultTenant.MaxGUISlots = 2
	cfg.DefaultPrincipal.MaxGUISlots = 2
	cfg.DefaultWorkspace.MaxGUISlots = 1
	cfg.TenantOverrides = map[string]Limits{
		"tenant-vip": {
			MaxWorkspaces:        10,
			MaxNanoCPUs:          16_000_000_000,
			MaxMemoryBytes:       16 << 30,
			MaxGUISlots:          3,
			MaxStorageBytes:      100 << 30,
			MaxEgressBytesPerSec: 100 << 20,
		},
	}

	ledger, err := NewLedger(cfg)
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}

	ctx := context.Background()
	// Workspace tier caps GUI slots at 1 per workspace.
	r1, err := ledger.Reserve(ctx, ReserveRequest{
		ReservationID: "res-1",
		TenantID:      "tenant-a",
		PrincipalID:   "alice",
		WorkspaceID:   "ws-1",
		Delta:         Usage{Workspaces: 1, GUISlots: 1, NanoCPUs: 2_000_000_000, MemoryBytes: 2 << 30},
	})
	if err != nil {
		t.Fatalf("Reserve r1: %v", err)
	}
	// Idempotent repeat of res-1 returns identical reservation without double-charging!
	r1Dup, err := ledger.Reserve(ctx, ReserveRequest{
		ReservationID: "res-1",
		TenantID:      "tenant-a",
		PrincipalID:   "alice",
		WorkspaceID:   "ws-1",
		Delta:         Usage{Workspaces: 1, GUISlots: 1, NanoCPUs: 2_000_000_000, MemoryBytes: 2 << 30},
	})
	if err != nil || r1Dup.ReservationID != r1.ReservationID {
		t.Fatalf("idempotent Reserve failed: (%+v, %v)", r1Dup, err)
	}
	if got := ledger.ClusterUsage().GUISlots; got != 1 {
		t.Fatalf("expected GUISlots=1 after idempotent repeat, got %d", got)
	}

	// Second GUI slot in same workspace fails at TierWorkspace.
	_, err = ledger.Reserve(ctx, ReserveRequest{
		ReservationID: "res-ws-exceed",
		TenantID:      "tenant-a",
		PrincipalID:   "alice",
		WorkspaceID:   "ws-1",
		Delta:         Usage{GUISlots: 1},
	})
	var qErr *QuotaExceededError
	if !errors.As(err, &qErr) || qErr.Tier != TierWorkspace || qErr.Resource != "gui_slots" {
		t.Fatalf("expected TierWorkspace gui_slots error, got %v", err)
	}

	// Release twice must be idempotent and never underflow.
	if err := ledger.Commit("res-1"); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := ledger.Release("res-1"); err != nil {
		t.Fatalf("Release 1: %v", err)
	}
	if err := ledger.Release("res-1"); err != nil {
		t.Fatalf("Release 2: %v", err)
	}
	if got := ledger.ClusterUsage().GUISlots; got != 0 {
		t.Fatalf("expected GUISlots=0 after double release, got %d", got)
	}

	// High-concurrency oversubscription race test: 20 goroutines race for 3 cluster GUI slots.
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, rErr := ledger.Reserve(ctx, ReserveRequest{
				ReservationID: fmt.Sprintf("race-%d", idx),
				TenantID:      "tenant-vip",
				PrincipalID:   fmt.Sprintf("user-%d", idx),
				WorkspaceID:   fmt.Sprintf("ws-%d", idx),
				Delta:         Usage{Workspaces: 1, GUISlots: 1, NanoCPUs: 1_000_000_000, MemoryBytes: 512 << 20},
			})
			if rErr == nil {
				admitted.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := admitted.Load(); got != 3 {
		t.Fatalf("concurrent cluster GUI oversubscription! admitted=%d, want exactly 3", got)
	}
	if got := ledger.ClusterUsage().GUISlots; got != 3 {
		t.Fatalf("cluster GUISlots = %d, want 3", got)
	}
}

func TestQuotaOverflowRejectionAndReservationExpiryReap(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	cfg := DefaultSoloConfig()
	cfg.Cluster.MaxStorageBytes = 0 // unlimited cluster storage
	cfg.DefaultTenant.MaxStorageBytes = 0
	cfg.DefaultPrincipal.MaxStorageBytes = 0
	cfg.DefaultWorkspace.MaxStorageBytes = 0
	cfg.ReservationTTL = 30 * time.Second
	cfg.Clock = func() time.Time { return now }

	ledger, err := NewLedger(cfg)
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}
	ctx := context.Background()

	// 1. int64 overflow must fail closed with ErrInvalidQuota even on unlimited dimensions.
	if _, err := ledger.Reserve(ctx, ReserveRequest{
		ReservationID: "big-1",
		TenantID:      "tenant-a",
		PrincipalID:   "alice",
		WorkspaceID:   "ws-1",
		Delta:         Usage{StorageBytes: math.MaxInt64 - 10},
	}); err != nil {
		t.Fatalf("Reserve big-1: %v", err)
	}
	if _, err := ledger.Reserve(ctx, ReserveRequest{
		ReservationID: "big-2",
		TenantID:      "tenant-a",
		PrincipalID:   "alice",
		WorkspaceID:   "ws-1",
		Delta:         Usage{StorageBytes: 100},
	}); !errors.Is(err, ErrInvalidQuota) {
		t.Fatalf("expected ErrInvalidQuota on int64 overflow, got %v", err)
	}
	if err := ledger.Commit("big-1"); err != nil {
		t.Fatalf("Commit big-1: %v", err)
	}

	// 2. Uncommitted reservation leaks are reclaimed after ReservationTTL, while committed reservations stay held.
	if _, err := ledger.Reserve(ctx, ReserveRequest{
		ReservationID: "leaked-1",
		TenantID:      "tenant-a",
		PrincipalID:   "alice",
		WorkspaceID:   "ws-2",
		Delta:         Usage{GUISlots: 1},
	}); err != nil {
		t.Fatalf("Reserve leaked-1: %v", err)
	}
	if got := ledger.ClusterUsage().GUISlots; got != 1 {
		t.Fatalf("GUISlots = %d, want 1", got)
	}
	now = now.Add(31 * time.Second)
	if reaped := ledger.ReapExpired(); reaped != 1 {
		t.Fatalf("ReapExpired = %d, want 1", reaped)
	}
	if got := ledger.ClusterUsage().GUISlots; got != 0 {
		t.Fatalf("GUISlots after reap = %d, want 0", got)
	}
	// Committed big-1 was NOT reaped.
	if got := ledger.ClusterUsage().StorageBytes; got != math.MaxInt64-10 {
		t.Fatalf("committed StorageBytes unexpectedly changed: %d", got)
	}
}

type failingStore struct {
	failSave bool
	state    PersistedState
}

func (f *failingStore) Load(context.Context) (PersistedState, error) { return f.state, nil }
func (f *failingStore) Save(_ context.Context, expected uint64, next PersistedState) error {
	if f.failSave {
		return errors.New("simulated disk full")
	}
	if f.state.Revision != expected {
		return ErrRevisionConflict
	}
	f.state = next
	return nil
}
func (f *failingStore) Close() error { return nil }

func TestQuotaFileStoreDurabilityCrashRecoveryReconcileAndSecurity(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	statePath := dir + "/quota-state.json"

	// Symlink and non-0600 files MUST be rejected fail-closed.
	symTarget := dir + "/real.json"
	if err := os.WriteFile(symTarget, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := dir + "/link.json"
	if err := os.Symlink(symTarget, symPath); err != nil {
		t.Fatal(err)
	}
	if fs, err := OpenFileStore(symPath); err == nil {
		if _, lErr := fs.Load(ctx); !errors.Is(lErr, ErrStoreCorrupted) {
			t.Fatalf("expected ErrStoreCorrupted for symlink quota file, got %v", lErr)
		}
	}
	badPerm := dir + "/bad-perm.json"
	if err := os.WriteFile(badPerm, []byte(`{"version":1,"revision":1,"reservations":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if fs, err := OpenFileStore(badPerm); err == nil {
		if _, lErr := fs.Load(ctx); !errors.Is(lErr, ErrStoreCorrupted) {
			t.Fatalf("expected ErrStoreCorrupted for mode-0644 quota file, got %v", lErr)
		}
	}

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	fs1, err := OpenFileStore(statePath)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	cfg := DefaultSoloConfig()
	cfg.Store = fs1
	cfg.ReservationTTL = 30 * time.Second
	cfg.MaxRetainedReleased = 2
	cfg.Clock = func() time.Time { return now }

	l1, err := OpenLedger(ctx, cfg)
	if err != nil {
		t.Fatalf("OpenLedger 1: %v", err)
	}

	// Reserve + Commit ws-1, leave res-uncommitted uncommitted, release 3 tombstones to test bounded retention.
	if _, err := l1.Reserve(ctx, ReserveRequest{
		ReservationID: "ws-committed",
		TenantID:      "t1",
		PrincipalID:   "p1",
		WorkspaceID:   "w1",
		Delta:         Usage{Workspaces: 1, NanoCPUs: 2_000_000_000, MemoryBytes: 1 << 30},
	}); err != nil {
		t.Fatal(err)
	}
	if err := l1.CommitContext(ctx, "ws-committed"); err != nil {
		t.Fatal(err)
	}
	if _, err := l1.Reserve(ctx, ReserveRequest{
		ReservationID: "res-uncommitted",
		TenantID:      "t1",
		PrincipalID:   "p1",
		WorkspaceID:   "w2",
		Delta:         Usage{Workspaces: 1, GUISlots: 1},
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		id := fmt.Sprintf("tomb-%d", i)
		if _, err := l1.Reserve(ctx, ReserveRequest{
			ReservationID: id, TenantID: "t1", PrincipalID: "p1", WorkspaceID: "w3",
			Delta: Usage{NanoCPUs: 100},
		}); err != nil {
			t.Fatal(err)
		}
		if err := l1.ReleaseContext(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := OpenFileStore(statePath); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("expected second concurrent FileStore on same path to fail with flock ErrRevisionConflict (H4), got %v", err)
	}
	_ = l1.Close()

	// Simulate restart 60s later: res-uncommitted MUST be reaped on OpenLedger,
	// ws-committed MUST survive with exact usage, and released tombstones bounded <= 2!
	now = now.Add(60 * time.Second)
	fs2, err := OpenFileStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Store = fs2
	l2, err := OpenLedger(ctx, cfg)
	if err != nil {
		t.Fatalf("OpenLedger 2: %v", err)
	}
	defer func() { _ = l2.Close() }()

	if got := l2.ClusterUsage(); got.Workspaces != 1 || got.GUISlots != 0 || got.NanoCPUs != 2_000_000_000 {
		t.Fatalf("post-restart cluster usage mismatch: %+v", got)
	}
	snap := l2.Snapshot()
	if snap.ActiveReservations != 1 || !snap.StoreHealthy || snap.Revision == 0 {
		t.Fatalf("unexpected post-restart snapshot: %+v", snap)
	}

	// Reconcile: ws-committed is orphaned (gone from runtime) while ws-adopted is live!
	recRes, err := l2.Reconcile(ctx, []ActiveAllocation{
		{
			ReservationID: "ws-adopted",
			TenantID:      "t2",
			PrincipalID:   "p2",
			WorkspaceID:   "w9",
			Delta:         Usage{Workspaces: 1, GUISlots: 2, MemoryBytes: 2 << 30},
		},
	})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if recRes.ReleasedOrphans != 1 || recRes.AdoptedLive != 1 {
		t.Fatalf("unexpected reconcile result: %+v", recRes)
	}
	if got := l2.ClusterUsage(); got.Workspaces != 1 || got.GUISlots != 2 || got.MemoryBytes != 2<<30 {
		t.Fatalf("post-reconcile usage mismatch: %+v", got)
	}
	if got := l2.TenantUsage("t1"); got.Workspaces != 0 {
		t.Fatalf("orphaned t1 usage not released: %+v", got)
	}

	// Store write failure MUST roll back in-memory state cleanly (fail-closed!).
	badStore := &failingStore{failSave: true}
	cfgBad := DefaultSoloConfig()
	cfgBad.Store = badStore
	lBad, err := OpenLedger(ctx, cfgBad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lBad.Reserve(ctx, ReserveRequest{
		ReservationID: "must-rollback", TenantID: "t1", PrincipalID: "p1", WorkspaceID: "w1",
		Delta: Usage{Workspaces: 1},
	}); err == nil {
		t.Fatal("expected Reserve to fail when Store.Save fails")
	}
	if got := lBad.ClusterUsage().Workspaces; got != 0 {
		t.Fatalf("failed Store.Save leaked in-memory usage=%d", got)
	}
	if lBad.Snapshot().StoreHealthy {
		t.Fatal("expected StoreHealthy=false after Save failure")
	}
}
