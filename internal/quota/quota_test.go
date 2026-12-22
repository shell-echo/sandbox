package quota

import (
	"context"
	"errors"
	"fmt"
	"math"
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
