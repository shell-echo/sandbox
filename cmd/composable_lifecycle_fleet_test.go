//go:build !nofleet

package cmd

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/solosource"
	"github.com/shell-echo/sandbox/server/api/router"
)

func TestFleetProjectionSanitizedHibernationAndErasureOverview(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	mgr, wsMgr, _, _, _, closeStack := newRealPOSIXTestStack(t, dir)
	defer func() { _ = closeStack() }()

	lifeRT, err := initComposableLifecycle(ctx, &config.ComposableConfig{
		Enabled: true,
		Hibernation: config.ComposableHibernationConfig{
			Enabled:        true,
			StateFile:      filepath.Join(dir, "hib.json"),
			LockTTLSeconds: 60,
		},
		Erasure: config.ComposableErasureConfig{
			Enabled:           true,
			StateFile:         filepath.Join(dir, "erase.json"),
			ReceiptsFile:      filepath.Join(dir, "receipts.jsonl"),
			MaxRetainedErased: 64,
		},
	}, nil, nil, nil, nil, mgr, wsMgr)
	if err != nil {
		t.Fatalf("initComposableLifecycle: %v", err)
	}
	defer func() { _ = lifeRT.Close() }()

	// Create two workspaces: hibernate ws-hib, erase ws-erase.
	if _, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{ID: "ws-hib", TenantID: "tenant-secret-42", OwnerSubject: "secret-alice", Capabilities: []composable.Capability{"coding"}}); err != nil {
		t.Fatalf("CreateWorkspace ws-hib: %v", err)
	}
	if _, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{ID: "ws-erase", TenantID: "tenant-secret-42", OwnerSubject: "secret-alice", Capabilities: []composable.Capability{"coding"}}); err != nil {
		t.Fatalf("CreateWorkspace ws-erase: %v", err)
	}
	if _, err := lifeRT.hibSvc.HibernateWorkspace(ctx, "tenant-secret-42", "ws-hib", 1); err != nil {
		t.Fatalf("HibernateWorkspace: %v", err)
	}
	if _, err := lifeRT.erasureSvc.EraseWorkspace(ctx, router.ComposableErasureRequest{
		TenantID:    "tenant-secret-42",
		WorkspaceID: "ws-erase",
		RequestedBy: "secret-alice",
	}); err != nil {
		t.Fatalf("EraseWorkspace: %v", err)
	}

	src, err := solosource.New(solosource.Options{Manager: mgr, RuntimeDriver: "docker"})
	if err != nil {
		t.Fatalf("solosource.New: %v", err)
	}
	proj, err := fleet.NewProjection(fleet.ProjectionConfig{}, []fleet.InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatalf("NewProjection: %v", err)
	}
	proj.SyncOnce(ctx)
	ov := proj.Overview()
	if ov.Hibernation == nil || !ov.Hibernation.Available || !ov.Hibernation.Healthy || ov.Hibernation.Hibernated != 1 {
		t.Fatalf("unexpected Fleet Overview.Hibernation: %+v", ov.Hibernation)
	}
	if ov.Erasure == nil || !ov.Erasure.Available || !ov.Erasure.Healthy || ov.Erasure.Completed != 1 || ov.Erasure.RetainedReceipts != 1 {
		t.Fatalf("unexpected Fleet Overview.Erasure: %+v", ov.Erasure)
	}
	raw, _ := json.Marshal(ov)
	for _, forbidden := range []string{"tenant-secret-42", "secret-alice", "ws-hib", "ws-erase", dir} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("Fleet Overview leaked sensitive string %q in %s", forbidden, string(raw))
		}
	}
}
