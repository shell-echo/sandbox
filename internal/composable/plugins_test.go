package composable_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
)

type fakeSlotExecutor struct {
	mu    sync.Mutex
	calls []string
}

func (e *fakeSlotExecutor) ExecInSlot(_ context.Context, slotID, _ string, req instance.ExecRequest) (instance.ExecResult, error) {
	e.mu.Lock()
	e.calls = append(e.calls, slotID+":"+req.Command)
	e.mu.Unlock()
	return instance.ExecResult{
		Stdout:   "slot=" + slotID + " cmd=" + req.Command,
		ExitCode: 0,
	}, nil
}

func TestPlugAndPlayEnsureCapabilityCompositeReuseAutoExecAndIdleReap(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	enabled := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"coding":  {Enabled: &enabled},
			"browser": {Enabled: &enabled},
			"desktop": {Enabled: &enabled},
			"full":    {Enabled: &enabled},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	execStub := &fakeSlotExecutor{}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithSlotExecutor(execStub),
		composable.WithClock(clock),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. Start with ONE lightweight coding workspace (no browser/desktop attached).
	wsLight, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-light",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws-light: %v", err)
	}

	// 2. EnsureCapability("browser") plugs in browser on demand (Reused=false).
	ensured1, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", "ws-light", wsLight.Generation, composable.CapabilityBrowser, "")
	if err != nil {
		t.Fatalf("EnsureCapability browser 1: %v", err)
	}
	if ensured1.Reused || ensured1.ProvidedBy != composable.CapabilityBrowser {
		t.Fatalf("expected fresh browser plug-in, got %+v", ensured1)
	}

	// 3. Repeating EnsureCapability("browser") reuses existing slot (Reused=true).
	ensured2, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", "ws-light", wsLight.Generation, composable.CapabilityBrowser, "")
	if err != nil {
		t.Fatalf("EnsureCapability browser 2: %v", err)
	}
	if !ensured2.Reused || ensured2.Slot.SlotID != ensured1.Slot.SlotID {
		t.Fatalf("expected browser slot reuse, got %+v", ensured2)
	}

	// 4. Cross-tenant access must fail closed with ErrWorkspaceMissing.
	if _, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-b", "ws-light", 0, composable.CapabilityBrowser, ""); !errors.Is(err, composable.ErrWorkspaceMissing) {
		t.Fatalf("expected ErrWorkspaceMissing for cross-tenant ensure, got %v", err)
	}

	// 5. Workspace with "full" composite slot satisfies "coding", "browser", and "desktop"
	// with ZERO extra containers spawned (Reused=true, ProvidedBy="full").
	wsFull, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-full",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityFull},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws-full: %v", err)
	}
	fullBrowser, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", "ws-full", wsFull.Generation, composable.CapabilityBrowser, "")
	if err != nil {
		t.Fatalf("EnsureCapability browser on full: %v", err)
	}
	if !fullBrowser.Reused || fullBrowser.ProvidedBy != composable.CapabilityFull {
		t.Fatalf("expected full composite slot reuse for browser, got %+v", fullBrowser)
	}
	fullExec, err := mgr.ExecInWorkspaceForTenant(ctx, "tenant-a", "ws-full", wsFull.Generation, "", instance.ExecRequest{Command: "python3 --version"})
	if err != nil {
		t.Fatalf("ExecInWorkspace on full: %v", err)
	}
	if fullExec.AutoAttached || fullExec.ProvidedBy != composable.CapabilityFull {
		t.Fatalf("expected full composite slot to handle exec without auto-attach, got %+v", fullExec)
	}

	// 6. Auto-attach on ExecInWorkspace: workspace started with only "browser"
	// automatically plugs in "coding" when caller runs a shell command!
	wsBrowserOnly, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-auto-exec",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityBrowser},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws-auto-exec: %v", err)
	}
	autoExec1, err := mgr.ExecInWorkspaceForTenant(ctx, "tenant-a", "ws-auto-exec", wsBrowserOnly.Generation, "", instance.ExecRequest{Command: "echo hi"})
	if err != nil {
		t.Fatalf("ExecInWorkspace auto-attach: %v", err)
	}
	if !autoExec1.AutoAttached || autoExec1.ProvidedBy != composable.CapabilityCoding {
		t.Fatalf("expected AutoAttached=true via coding, got %+v", autoExec1)
	}
	autoExec2, err := mgr.ExecInWorkspaceForTenant(ctx, "tenant-a", "ws-auto-exec", wsBrowserOnly.Generation, "", instance.ExecRequest{Command: "echo again"})
	if err != nil {
		t.Fatalf("ExecInWorkspace reuse: %v", err)
	}
	if autoExec2.AutoAttached || autoExec2.SlotID != autoExec1.SlotID {
		t.Fatalf("expected reuse on second exec, got %+v", autoExec2)
	}

	// 7. Idle Slot Reclaimer detaches idle plug-in slots (browser) while keeping
	// protected base slots (coding, full) AND recently touched slots alive.
	if _, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", "ws-light", 0, composable.CapabilityDesktop, ""); err != nil {
		t.Fatalf("EnsureCapability desktop: %v", err)
	}
	advance(6 * time.Minute)
	// Touch desktop so it stays warm while browser becomes idle (>10m after next advance).
	mgr.TouchSlotActivity("tenant-a", "ws-light", composable.CapabilityDesktop)
	advance(6 * time.Minute)

	reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, []composable.Capability{composable.CapabilityCoding, composable.CapabilityFull})
	if err != nil {
		t.Fatalf("ReapIdleSlots: %v", err)
	}
	reapedBrowser := false
	for _, item := range reaped {
		if item.WorkspaceID == "ws-light" && item.Capability == composable.CapabilityBrowser {
			reapedBrowser = true
		}
		if item.WorkspaceID == "ws-light" && (item.Capability == composable.CapabilityCoding || item.Capability == composable.CapabilityDesktop) {
			t.Fatalf("unexpectedly reaped protected/active slot: %+v", item)
		}
	}
	if !reapedBrowser {
		t.Fatalf("expected idle browser plugin on ws-light to be reaped, got %+v", reaped)
	}
	snapLight, err := mgr.SnapshotForTenant("tenant-a", "ws-light")
	if err != nil {
		t.Fatalf("SnapshotForTenant ws-light: %v", err)
	}
	if _, stillHasBrowser := snapLight.Slots[composable.CapabilityBrowser]; stillHasBrowser {
		t.Fatalf("browser slot still present after idle reap")
	}
	if _, hasCoding := snapLight.Slots[composable.CapabilityCoding]; !hasCoding {
		t.Fatalf("protected coding base slot was unexpectedly removed")
	}
	if _, hasDesktop := snapLight.Slots[composable.CapabilityDesktop]; !hasDesktop {
		t.Fatalf("recently active desktop slot was unexpectedly removed")
	}
}
