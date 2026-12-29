package composable_test

import (
	"context"
	"errors"
	"io"
	"os/exec"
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

type localSlotInteractiveProc struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	stderr    io.ReadCloser
	closeOnce sync.Once
}

func (p *localSlotInteractiveProc) Stdin() io.WriteCloser { return p.stdin }
func (p *localSlotInteractiveProc) Stdout() io.Reader     { return p.stdout }
func (p *localSlotInteractiveProc) Stderr() io.Reader     { return p.stderr }
func (p *localSlotInteractiveProc) Close() error {
	p.closeOnce.Do(func() {
		_ = p.stdin.Close()
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		_ = p.cmd.Wait()
		_ = p.stdout.Close()
		_ = p.stderr.Close()
	})
	return nil
}

type localSlotInteractiveExec struct{}

func (localSlotInteractiveExec) StartInteractiveInSlot(ctx context.Context, _, _ string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", req.Command)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &localSlotInteractiveProc{cmd: cmd, stdin: stdin, stdout: stdout, stderr: stderr}, nil
}

func TestWorkspaceStatefulPythonCodeInterpreterAutoAttachAndTeardown(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	ctx := context.Background()
	enabled := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"coding":  {Enabled: &enabled},
			"browser": {Enabled: &enabled},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithSlotInteractiveExecutor(localSlotInteractiveExec{}),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Start with a browser-only workspace; creating a Python code context
	// transparently plugs in "coding" on demand!
	ws, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-py",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityBrowser},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	cInfo, err := mgr.CreateWorkspaceCodeContextForTenant(ctx, "tenant-a", "ws-py", ws.Generation, "", instance.CodeContextSpec{Language: "python"})
	if err != nil {
		t.Fatalf("CreateWorkspaceCodeContextForTenant: %v", err)
	}
	if !cInfo.AutoAttached || cInfo.ProvidedBy != composable.CapabilityCoding {
		t.Fatalf("expected AutoAttached via coding, got %+v", cInfo)
	}

	// Cell 1 + Cell 2: persistent state across cells + fast sub-second response.
	r1, err := mgr.ExecuteWorkspaceCodeForTenant(ctx, "tenant-a", "ws-py", cInfo.ContextID, instance.CodeExecuteRequest{Code: "total = 100\ntotal"})
	if err != nil || r1.Error != nil || r1.Result != "100" {
		t.Fatalf("cell 1 failed: res=%+v err=%v", r1, err)
	}
	r2, err := mgr.ExecuteWorkspaceCodeForTenant(ctx, "tenant-a", "ws-py", cInfo.ContextID, instance.CodeExecuteRequest{Code: "total += 23\ntotal"})
	if err != nil || r2.Error != nil || r2.Result != "123" {
		t.Fatalf("cell 2 failed: res=%+v err=%v", r2, err)
	}

	// Tenant isolation: tenant-b cannot access tenant-a's workspace code context.
	if _, err := mgr.ExecuteWorkspaceCodeForTenant(ctx, "tenant-b", "ws-py", cInfo.ContextID, instance.CodeExecuteRequest{Code: "total"}); !errors.Is(err, composable.ErrWorkspaceMissing) {
		t.Fatalf("expected ErrWorkspaceMissing for cross-tenant code exec, got %v", err)
	}

	// Reset clears memory state cleanly.
	if _, err := mgr.ResetWorkspaceCodeContextForTenant(ctx, "tenant-a", "ws-py", cInfo.ContextID); err != nil {
		t.Fatalf("ResetWorkspaceCodeContextForTenant: %v", err)
	}
	r3, err := mgr.ExecuteWorkspaceCodeForTenant(ctx, "tenant-a", "ws-py", cInfo.ContextID, instance.CodeExecuteRequest{Code: "total"})
	if err != nil || r3.Error == nil || r3.Error.Name != "NameError" {
		t.Fatalf("expected NameError after reset, got res=%+v err=%v", r3, err)
	}

	// Detaching the coding slot automatically terminates the code context.
	if err := mgr.DetachSlotForTenant(ctx, "tenant-a", "ws-py", ws.Generation, composable.CapabilityCoding); err != nil {
		t.Fatalf("DetachSlotForTenant: %v", err)
	}
	listAfter, err := mgr.ListWorkspaceCodeContextsForTenant("tenant-a", "ws-py")
	if err != nil || len(listAfter) != 0 {
		t.Fatalf("expected 0 code contexts after slot detach, got %+v err=%v", listAfter, err)
	}
}

func TestIdleReaperRespectsInFlightPinsGatewayProbeAndRejectsNonExecPrecheck(t *testing.T) {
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
	disabled := false
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"coding":  {Enabled: &enabled},
			"browser": {Enabled: &enabled},
			"desktop": {Enabled: &disabled},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	inExec := make(chan struct{})
	releaseExec := make(chan struct{})
	blockingExec := &blockingSlotExecutor{inExec: inExec, releaseExec: releaseExec}

	var gwActiveSlotID string
	var gwMu sync.Mutex
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithSlotExecutor(blockingExec),
		composable.WithSlotInteractiveExecutor(localSlotInteractiveExec{}),
		composable.WithSlotActivityProbe(func(slotID string, _ uint64) bool {
			gwMu.Lock()
			defer gwMu.Unlock()
			return slotID != "" && slotID == gwActiveSlotID
		}),
		composable.WithClock(clock),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.CloseCodeContexts()

	ws, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-pin",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	// P1-1: Exec/Code on non-exec capability ("browser") MUST fail BEFORE attaching browser!
	if _, err := mgr.ExecInWorkspaceForTenant(ctx, "tenant-a", "ws-pin", ws.Generation, composable.CapabilityBrowser, instance.ExecRequest{Command: "echo no"}); !errors.Is(err, composable.ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace for exec on browser, got %v", err)
	}
	if _, err := mgr.CreateWorkspaceCodeContextForTenant(ctx, "tenant-a", "ws-pin", ws.Generation, composable.CapabilityBrowser, instance.CodeContextSpec{}); !errors.Is(err, composable.ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace for code context on browser, got %v", err)
	}
	snapCheck, err := mgr.SnapshotForTenant("tenant-a", "ws-pin")
	if err != nil {
		t.Fatalf("SnapshotForTenant: %v", err)
	}
	if _, leaked := snapCheck.Slots[composable.CapabilityBrowser]; leaked {
		t.Fatalf("non-exec precheck failed: browser slot was leaked onto workspace!")
	}

	// P1-5: EnsureCapability on disabled capability ("desktop") MUST fail closed.
	if _, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", "ws-pin", ws.Generation, composable.CapabilityDesktop, ""); !errors.Is(err, composable.ErrCapabilityDisabled) {
		t.Fatalf("expected ErrCapabilityDisabled for disabled desktop, got %v", err)
	}

	// P0-1a: Active Gateway connection probe protects slot from idle reaper.
	browserRes, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", "ws-pin", ws.Generation, composable.CapabilityBrowser, "")
	if err != nil {
		t.Fatalf("EnsureCapability browser: %v", err)
	}
	gwMu.Lock()
	gwActiveSlotID = browserRes.Slot.SlotID
	gwMu.Unlock()

	advance(20 * time.Minute)
	reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, []composable.Capability{composable.CapabilityCoding})
	if err != nil {
		t.Fatalf("ReapIdleSlots while gateway active: %v", err)
	}
	if len(reaped) != 0 {
		t.Fatalf("expected 0 reaped slots while Gateway active, got %+v", reaped)
	}

	// Once Gateway disconnects, idle browser slot IS reaped.
	gwMu.Lock()
	gwActiveSlotID = ""
	gwMu.Unlock()
	reaped, err = mgr.ReapIdleSlots(ctx, 10*time.Minute, []composable.Capability{composable.CapabilityCoding})
	if err != nil || len(reaped) != 1 || reaped[0].Capability != composable.CapabilityBrowser {
		t.Fatalf("expected browser to be reaped after Gateway disconnect, got reaped=%+v err=%v", reaped, err)
	}

	// P0-1b: In-flight ExecInWorkspace pin protects even an unprotected slot from being reaped mid-command!
	execDone := make(chan error, 1)
	go func() {
		_, execErr := mgr.ExecInWorkspaceForTenant(ctx, "tenant-a", "ws-pin", ws.Generation, composable.CapabilityCoding, instance.ExecRequest{Command: "sleep 5"})
		execDone <- execErr
	}()
	<-inExec
	advance(20 * time.Minute)
	// Do NOT protect coding here — ONLY the in-flight pin should keep it alive!
	reapedDuringExec, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, nil)
	if err != nil {
		t.Fatalf("ReapIdleSlots during in-flight exec: %v", err)
	}
	if len(reapedDuringExec) != 0 {
		t.Fatalf("in-flight exec slot was reaped mid-command: %+v", reapedDuringExec)
	}
	close(releaseExec)
	if err := <-execDone; err != nil {
		t.Fatalf("in-flight exec failed: %v", err)
	}

	// P2-1: StartIdleReaper returns a synchronous stop func.
	stopReaper := mgr.StartIdleReaper(ctx, 5*time.Millisecond, time.Hour, []composable.Capability{composable.CapabilityCoding})
	stopReaper()
}

type blockingSlotExecutor struct {
	inExec      chan struct{}
	releaseExec chan struct{}
}

func (b *blockingSlotExecutor) ExecInSlot(_ context.Context, _, _ string, _ instance.ExecRequest) (instance.ExecResult, error) {
	close(b.inExec)
	<-b.releaseExec
	return instance.ExecResult{Stdout: "done", ExitCode: 0}, nil
}

func TestEnsureCapabilityEnforcesTargetSupportsAccessModeBeforeCompositeReuse(t *testing.T) {
	ctx := context.Background()
	enabled := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"coding":  {Enabled: &enabled},
			"browser": {Enabled: &enabled},
			"desktop": {Enabled: &enabled},
			"full":    {Enabled: &enabled},
			"ro-tool": {
				Enabled:              &enabled,
				Adapter:              "exec",
				Image:                "alpine:3.24",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode:   "ro",
				SupportedAccessModes: []string{"view"},
				DefaultAccessMode:    "view",
			},
			"super-exec": {
				Enabled:            &enabled,
				Adapter:            "exec",
				Image:              "alpine:3.24",
				Command:            []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode: "rw",
				CompositeProvides:  []string{"coding", "ro-tool"},
			},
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
		composable.WithSlotInteractiveExecutor(localSlotInteractiveExec{}),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.CloseCodeContexts()

	wsFull, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-full-mode",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityFull},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws-full-mode: %v", err)
	}

	// Explicitly requesting control on view-only browser MUST fail closed even when
	// Ready control composite "full" provides "browser".
	if _, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", wsFull.ID, wsFull.Generation, composable.CapabilityBrowser, composable.AccessModeControl); !errors.Is(err, composable.ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace for explicit control on view-only browser, got %v", err)
	}
	// Omitting access_mode still reuses Ready composite "full".
	reusedFull, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", wsFull.ID, wsFull.Generation, composable.CapabilityBrowser, "")
	if err != nil || !reusedFull.Reused || reusedFull.ProvidedBy != composable.CapabilityFull {
		t.Fatalf("expected omitted mode to reuse full composite, got res=%+v err=%v", reusedFull, err)
	}
	// Explicitly requesting view skips control "full" and attaches view-mode browser.
	viewBrowser, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", wsFull.ID, wsFull.Generation, composable.CapabilityBrowser, composable.AccessModeView)
	if err != nil || viewBrowser.Reused || viewBrowser.ProvidedBy != composable.CapabilityBrowser || viewBrowser.Slot.AccessMode != composable.AccessModeView {
		t.Fatalf("expected direct view browser attach, got res=%+v err=%v", viewBrowser, err)
	}

	wsSuper, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-super-mode",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{"super-exec"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws-super-mode: %v", err)
	}

	// Direct Ensure(control), Exec, and CodeContext MUST all fail closed for view-only
	// "ro-tool" even when Ready control composite "super-exec" lists "ro-tool" in provides.
	if _, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", wsSuper.ID, wsSuper.Generation, "ro-tool", composable.AccessModeControl); !errors.Is(err, composable.ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace for control ensure on ro-tool, got %v", err)
	}
	if _, err := mgr.ExecInWorkspaceForTenant(ctx, "tenant-a", wsSuper.ID, wsSuper.Generation, "ro-tool", instance.ExecRequest{Command: "id"}); !errors.Is(err, composable.ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace for exec on ro-tool via composite, got %v", err)
	}
	if _, err := mgr.CreateWorkspaceCodeContextForTenant(ctx, "tenant-a", wsSuper.ID, wsSuper.Generation, "ro-tool", instance.CodeContextSpec{Language: "python"}); !errors.Is(err, composable.ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace for code context on ro-tool via composite, got %v", err)
	}
	execStub.mu.Lock()
	execCalls := len(execStub.calls)
	execStub.mu.Unlock()
	if execCalls != 0 {
		t.Fatalf("expected 0 exec calls on rejected view-only capability, got %d", execCalls)
	}
}

func TestIdleReaperHonorsPerCapabilityIdleDetachTTLAndReload(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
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
	ttl60 := 60
	ttl120 := 120
	ttl1200 := 1200
	ttl1800 := 1800
	buildReg := func(slowTTL int) *composable.Registry {
		t.Helper()
		reg, err := composable.Compile(composable.CompileInput{
			Overrides: map[string]config.CapabilityConfig{
				"coding": {
					Enabled:              &enabled,
					IdleDetachTTLSeconds: &ttl60, // protected capability must remain exempt
				},
				"fast-tool": {
					Enabled:              &enabled,
					Adapter:              "exec",
					Image:                "alpine:3.24",
					Command:              []string{"/bin/sh", "-c", "sleep 3600"},
					IdleDetachTTLSeconds: &ttl120,
				},
				"default-tool": {
					Enabled: &enabled,
					Adapter: "exec",
					Image:   "alpine:3.24",
					Command: []string{"/bin/sh", "-c", "sleep 3600"},
				},
				"slow-tool": {
					Enabled:              &enabled,
					Adapter:              "exec",
					Image:                "alpine:3.24",
					Command:              []string{"/bin/sh", "-c", "sleep 3600"},
					IdleDetachTTLSeconds: &slowTTL,
				},
			},
		})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		return reg
	}

	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(buildReg(ttl1200)),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithClock(clock),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	_, err = mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-ttl",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityCoding, "fast-tool", "default-tool", "slow-tool"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	protected := []composable.Capability{composable.CapabilityCoding}

	// At t+3m: global idleTTL=0 keeps reaper disabled even with per-capability TTLs.
	advance(3 * time.Minute)
	if reaped, err := mgr.ReapIdleSlots(ctx, 0, protected); err != nil || len(reaped) != 0 {
		t.Fatalf("expected 0 reaped when global idleTTL=0, got reaped=%+v err=%v", reaped, err)
	}

	// At t+3m with global 10m: ONLY fast-tool (TTL 2m) is reaped; coding (protected),
	// default-tool (global 10m), and slow-tool (20m) remain alive.
	reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, protected)
	if err != nil || len(reaped) != 1 || reaped[0].Capability != "fast-tool" {
		t.Fatalf("expected only fast-tool reaped at t+3m, got reaped=%+v err=%v", reaped, err)
	}

	// At t+11m: ONLY default-tool (global 10m) is reaped; slow-tool (20m) stays alive.
	advance(8 * time.Minute)
	reaped, err = mgr.ReapIdleSlots(ctx, 10*time.Minute, protected)
	if err != nil || len(reaped) != 1 || reaped[0].Capability != "default-tool" {
		t.Fatalf("expected only default-tool reaped at t+11m, got reaped=%+v err=%v", reaped, err)
	}

	// Hot reload slow-tool TTL from 20m -> 30m before t+21m; reaper MUST observe the new TTL.
	if err := mgr.ReloadRegistry(buildReg(ttl1800)); err != nil {
		t.Fatalf("ReloadRegistry: %v", err)
	}
	advance(10 * time.Minute) // t+21m
	reaped, err = mgr.ReapIdleSlots(ctx, 10*time.Minute, protected)
	if err != nil || len(reaped) != 0 {
		t.Fatalf("expected 0 reaped at t+21m after reload raised slow-tool TTL to 30m, got reaped=%+v err=%v", reaped, err)
	}

	// At t+31m: slow-tool (30m) is reaped while protected coding remains intact.
	advance(10 * time.Minute) // t+31m
	reaped, err = mgr.ReapIdleSlots(ctx, 10*time.Minute, protected)
	if err != nil || len(reaped) != 1 || reaped[0].Capability != "slow-tool" {
		t.Fatalf("expected slow-tool reaped at t+31m, got reaped=%+v err=%v", reaped, err)
	}
	snap, err := mgr.SnapshotForTenant("tenant-a", "ws-ttl")
	if err != nil {
		t.Fatalf("SnapshotForTenant: %v", err)
	}
	if len(snap.Slots) != 1 {
		t.Fatalf("expected only protected coding slot remaining, got %+v", snap.Slots)
	}
	if _, ok := snap.Slots[composable.CapabilityCoding]; !ok {
		t.Fatalf("protected coding slot unexpectedly removed")
	}
}

func TestHotReloadTighteningCompositeProviderBlocksStaleControlReuse(t *testing.T) {
	ctx := context.Background()
	enabled := true
	buildReg := func(superViewOnly bool) *composable.Registry {
		t.Helper()
		superCfg := config.CapabilityConfig{
			Enabled:           &enabled,
			Adapter:           "exec",
			Image:             "alpine:3.24",
			Command:           []string{"/bin/sh", "-c", "sleep 3600"},
			CompositeProvides: []string{"tool"},
		}
		if superViewOnly {
			superCfg.WorkspaceMountMode = "ro"
			superCfg.SupportedAccessModes = []string{"view"}
			superCfg.DefaultAccessMode = "view"
		}
		reg, err := composable.Compile(composable.CompileInput{
			Overrides: map[string]config.CapabilityConfig{
				"tool": {
					Enabled:              &enabled,
					Adapter:              "exec",
					Image:                "alpine:3.24",
					Command:              []string{"/bin/sh", "-c", "sleep 3600"},
					SupportedAccessModes: []string{"control"},
					DefaultAccessMode:    "control",
				},
				"super-exec": superCfg,
				"view-comp": {
					Enabled:              &enabled,
					Adapter:              "exec",
					Image:                "alpine:3.24",
					Command:              []string{"/bin/sh", "-c", "sleep 3600"},
					WorkspaceMountMode:   "ro",
					SupportedAccessModes: []string{"view"},
					DefaultAccessMode:    "view",
					CompositeProvides:    []string{"tool"},
				},
			},
		})
		if err != nil {
			t.Fatalf("Compile(superViewOnly=%v): %v", superViewOnly, err)
		}
		return reg
	}

	execStub := &fakeSlotExecutor{}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(buildReg(false)),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithSlotExecutor(execStub),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Workspace 1: super-exec starts in control mode before reload.
	ws1, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-tighten-1",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{"super-exec"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws1: %v", err)
	}
	superSlotID1 := ws1.Slots["super-exec"].SlotID

	// Workspace 2: also starts with super-exec in control mode, used to verify Exec path.
	ws2, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-tighten-2",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{"super-exec"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws2: %v", err)
	}
	superSlotID2 := ws2.Slots["super-exec"].SlotID

	// Workspace 3: reverse matrix — control-only target "tool" with view-only composite "view-comp".
	ws3, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-reverse",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{"view-comp"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws3: %v", err)
	}

	// Hot reload super-exec to view-only while keeping provides: [tool].
	if err := mgr.ReloadRegistry(buildReg(true)); err != nil {
		t.Fatalf("ReloadRegistry tighten super-exec: %v", err)
	}

	// Direct Ensure on super-exec: explicit control -> 400 ErrInvalidWorkspace; omitted mode -> 409 ErrWorkspaceBusy
	// because the attached slot's control mode is no longer allowed by the updated Registry.
	if _, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", ws1.ID, ws1.Generation, "super-exec", composable.AccessModeControl); !errors.Is(err, composable.ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace on tightened super-exec control ensure, got %v", err)
	}
	if _, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", ws1.ID, ws1.Generation, "super-exec", ""); !errors.Is(err, composable.ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy on tightened super-exec omitted-mode ensure, got %v", err)
	}

	// Indirect Ensure("tool", control) MUST skip stale control super-exec and cold-attach "tool" directly.
	ensuredTool, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", ws1.ID, ws1.Generation, "tool", composable.AccessModeControl)
	if err != nil {
		t.Fatalf("EnsureCapability(tool, control) after tightening super-exec: %v", err)
	}
	if ensuredTool.Reused || ensuredTool.ProvidedBy != "tool" || ensuredTool.Slot.SlotID == superSlotID1 {
		t.Fatalf("expected direct cold attach of tool instead of stale super-exec (%s), got %+v", superSlotID1, ensuredTool)
	}

	// Indirect Exec("tool") on ws2 MUST skip stale control super-exec and execute on a freshly attached "tool" slot.
	execRes, err := mgr.ExecInWorkspaceForTenant(ctx, "tenant-a", ws2.ID, ws2.Generation, "tool", instance.ExecRequest{Command: "echo hi"})
	if err != nil {
		t.Fatalf("ExecInWorkspaceForTenant(tool) after tightening super-exec: %v", err)
	}
	if execRes.ProvidedBy != "tool" || !execRes.AutoAttached || execRes.SlotID == superSlotID2 {
		t.Fatalf("expected exec to attach tool directly instead of stale super-exec (%s), got %+v", superSlotID2, execRes)
	}
	execStub.mu.Lock()
	for _, call := range execStub.calls {
		if len(call) >= len(superSlotID2) && call[:len(superSlotID2)] == superSlotID2 {
			t.Fatalf("command unexpectedly executed on tightened super-exec slot %s: %q", superSlotID2, call)
		}
	}
	execStub.mu.Unlock()

	// Reverse matrix on ws3: control-only "tool" with view-only composite "view-comp":
	// 1. Explicit view -> ErrInvalidWorkspace (tool does not support view).
	if _, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", ws3.ID, ws3.Generation, "tool", composable.AccessModeView); !errors.Is(err, composable.ErrInvalidWorkspace) {
		t.Fatalf("expected ErrInvalidWorkspace for tool view mode, got %v", err)
	}
	// 2. Omitted mode -> reuses view-comp (compatibility path).
	omittedRes, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", ws3.ID, ws3.Generation, "tool", "")
	if err != nil || !omittedRes.Reused || omittedRes.ProvidedBy != "view-comp" {
		t.Fatalf("expected omitted mode ensure(tool) to reuse view-comp, got res=%+v err=%v", omittedRes, err)
	}
	// 3. Explicit control -> skips view-comp and cold-attaches tool directly.
	ctrlRes, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", ws3.ID, ws3.Generation, "tool", composable.AccessModeControl)
	if err != nil || ctrlRes.Reused || ctrlRes.ProvidedBy != "tool" {
		t.Fatalf("expected control ensure(tool) to skip view-comp and attach tool, got res=%+v err=%v", ctrlRes, err)
	}
}

func TestIdleReaperExactBoundaryAndDisabledRemovedTTLFallback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)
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
	disabled := false
	ttl120 := 120
	ttl1200 := 1200

	initialReg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"exact-tool": {
				Enabled:              &enabled,
				Adapter:              "exec",
				Image:                "alpine:3.24",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				IdleDetachTTLSeconds: &ttl120,
			},
			"disabled-tool": {
				Enabled:              &enabled,
				Adapter:              "exec",
				Image:                "alpine:3.24",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				IdleDetachTTLSeconds: &ttl1200,
			},
			"removed-tool": {
				Enabled:              &enabled,
				Adapter:              "exec",
				Image:                "alpine:3.24",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				IdleDetachTTLSeconds: &ttl1200,
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile initial: %v", err)
	}

	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(initialReg),
		composable.WithRichAllocator(&noopSlotAllocator{}),
		composable.WithClock(clock),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if _, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-boundary",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityCoding, "exact-tool", "disabled-tool", "removed-tool"},
	}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	protected := []composable.Capability{composable.CapabilityCoding}

	// 1ns before exact 120s TTL: NOT reaped.
	advance(120*time.Second - time.Nanosecond)
	if reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, protected); err != nil || len(reaped) != 0 {
		t.Fatalf("expected 0 reaped 1ns before exact TTL, got reaped=%+v err=%v", reaped, err)
	}
	// At exact idleFor == effectiveTTL (120s): reaped.
	advance(time.Nanosecond)
	reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, protected)
	if err != nil || len(reaped) != 1 || reaped[0].Capability != "exact-tool" {
		t.Fatalf("expected exact-tool reaped at exact 120s boundary, got reaped=%+v err=%v", reaped, err)
	}

	// Hot reload: disable disabled-tool (retaining its 1200s TTL definition) and
	// remove removed-tool completely (falling back to global 10m TTL).
	reloadedReg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"disabled-tool": {
				Enabled:              &disabled,
				Adapter:              "exec",
				Image:                "alpine:3.24",
				Command:              []string{"/bin/sh", "-c", "sleep 3600"},
				IdleDetachTTLSeconds: &ttl1200,
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile reloaded: %v", err)
	}
	if err := mgr.ReloadRegistry(reloadedReg); err != nil {
		t.Fatalf("ReloadRegistry: %v", err)
	}

	// At t+10m (600s): removed-tool falls back to global 10m TTL and is reaped;
	// disabled-tool still retains its 1200s definition TTL and stays alive.
	advance(8 * time.Minute)
	reaped, err = mgr.ReapIdleSlots(ctx, 10*time.Minute, protected)
	if err != nil || len(reaped) != 1 || reaped[0].Capability != "removed-tool" {
		t.Fatalf("expected only removed-tool reaped at 10m fallback, got reaped=%+v err=%v", reaped, err)
	}

	// At t+20m (1200s): disabled-tool reaches its 1200s TTL and is reaped.
	advance(10 * time.Minute)
	reaped, err = mgr.ReapIdleSlots(ctx, 10*time.Minute, protected)
	if err != nil || len(reaped) != 1 || reaped[0].Capability != "disabled-tool" {
		t.Fatalf("expected disabled-tool reaped at 20m, got reaped=%+v err=%v", reaped, err)
	}
}
