package quota

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestQuotaAdoptCommittedAndDuplicateCommitPersistsReapedExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	storePath := filepath.Join(t.TempDir(), "quota.json")
	st, err := OpenFileStore(storePath)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	defer st.Close()

	cfg := DefaultSoloConfig()
	cfg.ReservationTTL = 10 * time.Second
	cfg.Cluster.MaxWorkspaces = 2
	cfg.Cluster.MaxGUISlots = 1
	cfg.DefaultTenant.MaxWorkspaces = 2
	cfg.DefaultTenant.MaxGUISlots = 1
	cfg.DefaultPrincipal.MaxWorkspaces = 2
	cfg.DefaultPrincipal.MaxGUISlots = 1
	cfg.DefaultWorkspace.MaxWorkspaces = 2
	cfg.DefaultWorkspace.MaxGUISlots = 1
	cfg.Store = st
	cfg.Clock = func() time.Time { return now }

	l, err := OpenLedger(ctx, cfg)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	// Reserve & commit r1, reserve r2 (will expire).
	if _, err := l.Reserve(ctx, ReserveRequest{
		ReservationID: "r1",
		TenantID:      "t1",
		PrincipalID:   "p1",
		WorkspaceID:   "w1",
		Delta:         Usage{Workspaces: 1},
	}); err != nil {
		t.Fatalf("Reserve r1: %v", err)
	}
	if err := l.CommitContext(ctx, "r1"); err != nil {
		t.Fatalf("Commit r1: %v", err)
	}
	if _, err := l.Reserve(ctx, ReserveRequest{
		ReservationID: "r2",
		TenantID:      "t1",
		PrincipalID:   "p1",
		WorkspaceID:   "w2",
		Delta:         Usage{Workspaces: 1},
	}); err != nil {
		t.Fatalf("Reserve r2: %v", err)
	}

	// Advance past r2 TTL, then call duplicate CommitContext("r1"): r2 reaping must be persisted!
	now = now.Add(20 * time.Second)
	revBefore := l.Snapshot().Revision
	if err := l.CommitContext(ctx, "r1"); err != nil {
		t.Fatalf("duplicate Commit r1: %v", err)
	}
	if l.Snapshot().Revision <= revBefore {
		t.Fatalf("expected duplicate CommitContext to persist reaped expired holds, revBefore=%d revAfter=%d", revBefore, l.Snapshot().Revision)
	}

	// AdoptCommittedContext adopts a surviving expired allocation even when over limit.
	if err := l.AdoptCommittedContext(ctx, ReserveRequest{
		ReservationID: "r-orphan",
		TenantID:      "t1",
		PrincipalID:   "p1",
		WorkspaceID:   "w1",
		Delta:         Usage{GUISlots: 2},
	}); err != nil {
		t.Fatalf("AdoptCommittedContext: %v", err)
	}
	if got := l.Snapshot().ClusterUsage.GUISlots; got != 2 {
		t.Fatalf("expected ClusterUsage.GUISlots=2 after AdoptCommitted, got %d", got)
	}
}
