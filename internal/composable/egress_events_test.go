package composable

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

func TestEgressEventStore_BoundedPriorityRetentionAndClear(t *testing.T) {
	store := NewEgressEventStore()
	ctx := context.Background()

	// Fill workspace ring with 64 events: 2 critical denies + 62 allows.
	for i := 0; i < 2; i++ {
		_ = store.Emit(ctx, egresscore.AuditEvent{
			TenantID:    "tenant-a",
			WorkspaceID: "ws-1",
			PolicyRef:   "dev-web",
			Decision:    egresscore.DecisionDeny,
			Reason:      fmt.Sprintf("deny-%d", i),
			Host:        "evil.example.com",
		})
	}
	for i := 0; i < 80; i++ {
		_ = store.Emit(ctx, egresscore.AuditEvent{
			TenantID:    "tenant-a",
			WorkspaceID: "ws-1",
			PolicyRef:   "dev-web",
			Decision:    egresscore.DecisionAllow,
			Reason:      "ok",
			Host:        "github.com",
		})
	}

	got := store.List("tenant-a", "ws-1", 64)
	if len(got.Events) != 64 {
		t.Fatalf("len(Events) = %d, want 64", len(got.Events))
	}
	if got.TotalRecorded != 82 {
		t.Fatalf("TotalRecorded = %d, want 82", got.TotalRecorded)
	}
	if got.DroppedAllow != 18 || got.DroppedCritical != 0 {
		t.Fatalf("dropped allow=%d critical=%d, want 18 and 0", got.DroppedAllow, got.DroppedCritical)
	}
	// Critical deny events MUST have survived the allow burst!
	denies := 0
	for _, ev := range got.Events {
		if ev.Decision == egresscore.DecisionDeny {
			denies++
		}
	}
	if denies != 2 {
		t.Fatalf("critical deny events retained = %d, want 2", denies)
	}

	// Cross-tenant isolation: tenant-b sees empty slice for ws-1.
	other := store.List("tenant-b", "ws-1", 64)
	if len(other.Events) != 0 {
		t.Fatalf("cross-tenant leak: tenant-b got %d events", len(other.Events))
	}

	// Limit parameter returns latest N events.
	limited := store.List("tenant-a", "ws-1", 5)
	if len(limited.Events) != 5 {
		t.Fatalf("limited len = %d, want 5", len(limited.Events))
	}

	// ClearWorkspace removes all buffered events.
	store.ClearWorkspace("tenant-a", "ws-1")
	afterClear := store.List("tenant-a", "ws-1", 64)
	if len(afterClear.Events) != 0 || afterClear.TotalRecorded != 0 {
		t.Fatalf("expected cleared events, got %+v", afterClear)
	}

	// Workspace map bound (<= maxTrackedEgressWorkspaces).
	base := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	for i := 0; i < maxTrackedEgressWorkspaces+10; i++ {
		_ = store.Emit(ctx, egresscore.AuditEvent{
			Timestamp:   base.Add(time.Duration(i) * time.Second),
			TenantID:    "tenant-a",
			WorkspaceID: fmt.Sprintf("ws-%03d", i),
			PolicyRef:   "dev-web",
			Decision:    egresscore.DecisionAllow,
			Reason:      "ok",
		})
	}
	if len(store.byWorkspace) != maxTrackedEgressWorkspaces {
		t.Fatalf("tracked workspaces = %d, want %d", len(store.byWorkspace), maxTrackedEgressWorkspaces)
	}
}
