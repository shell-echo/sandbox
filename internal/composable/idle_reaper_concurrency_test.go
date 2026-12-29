package composable

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
)

type barrierSlotAllocator struct {
	seq             atomic.Int64
	onDestroyBefore func(slotID string)
}

func (a *barrierSlotAllocator) Allocate(_ context.Context, req AllocationRequest) (AllocationResult, error) {
	n := a.seq.Add(1)
	return AllocationResult{
		SlotID:       fmt.Sprintf("slot-%s-%d", req.Spec.ID, n),
		ResourceKind: ResourceKindComposableSlot,
	}, nil
}

func (a *barrierSlotAllocator) DestroySlot(_ context.Context, slotID string, _ DestroySlotRequest) error {
	if a.onDestroyBefore != nil {
		a.onDestroyBefore(slotID)
	}
	return nil
}

type noopSlotExec struct {
	mu    sync.Mutex
	calls []string
}

func (e *noopSlotExec) ExecInSlot(_ context.Context, slotID, _ string, req instance.ExecRequest) (instance.ExecResult, error) {
	e.mu.Lock()
	e.calls = append(e.calls, slotID+":"+req.Command)
	e.mu.Unlock()
	return instance.ExecResult{Stdout: "ok", ExitCode: 0}, nil
}

type spyInteractiveExec struct {
	calls atomic.Int32
}

func (s *spyInteractiveExec) StartInteractiveInSlot(_ context.Context, _, _ string, _ instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	s.calls.Add(1)
	return nil, errors.New("unexpected StartInteractiveInSlot call")
}

type spyFrameCapturer struct {
	calls atomic.Int32
}

func (s *spyFrameCapturer) CaptureSlotFrame(_ context.Context, _, _ string, _ DriverFrameCaptureRequest) (DriverFrameCaptureResult, error) {
	s.calls.Add(1)
	return DriverFrameCaptureResult{}, errors.New("unexpected CaptureSlotFrame call")
}

func compileTestToolRegistry(t *testing.T, ttlSeconds int) *Registry {
	t.Helper()
	enabled := true
	overrides := map[string]config.CapabilityConfig{
		"tool": {
			Enabled: &enabled,
			Adapter: "exec",
			Image:   "alpine:3.24",
			Command: []string{"/bin/sh", "-c", "sleep 3600"},
		},
	}
	if ttlSeconds > 0 {
		ttl := ttlSeconds
		overrides["tool"] = config.CapabilityConfig{
			Enabled:              &enabled,
			Adapter:              "exec",
			Image:                "alpine:3.24",
			Command:              []string{"/bin/sh", "-c", "sleep 3600"},
			IdleDetachTTLSeconds: &ttl,
		}
	}
	reg, err := Compile(CompileInput{Overrides: overrides})
	if err != nil {
		t.Fatalf("Compile(ttl=%d): %v", ttlSeconds, err)
	}
	return reg
}

func TestIdleReaperConcurrentPinTouchAndReloadBarriersPreventReap(t *testing.T) {
	reg1800 := compileTestToolRegistry(t, 1800)

	cases := []struct {
		name   string
		action func(t *testing.T, mgr *Manager, ws WorkspaceState) func()
	}{
		{
			name: "concurrent_pin_aborts_reap",
			action: func(t *testing.T, mgr *Manager, ws WorkspaceState) func() {
				unpin, ok := mgr.tryPinSlot(ws.Slots["tool"].SlotID)
				if !ok {
					t.Fatalf("expected tryPinSlot to succeed before reap admission")
				}
				return unpin
			},
		},
		{
			name: "concurrent_touch_aborts_reap",
			action: func(_ *testing.T, mgr *Manager, ws WorkspaceState) func() {
				mgr.TouchSlotActivity(ws.TenantID, ws.ID, "tool")
				return func() {}
			},
		},
		{
			name: "concurrent_reload_raising_ttl_aborts_reap",
			action: func(t *testing.T, mgr *Manager, _ WorkspaceState) func() {
				// Subscribe to reloadNotify so we resume detachSlotIfIdle strictly
				// AFTER ReloadRegistry has published reg1800 under m.mu.
				reloaded := make(chan struct{}, 1)
				mgr.mu.Lock()
				if mgr.reloadNotify == nil {
					mgr.reloadNotify = make(map[chan struct{}]struct{})
				}
				mgr.reloadNotify[reloaded] = struct{}{}
				mgr.mu.Unlock()

				reloadErr := make(chan error, 1)
				go func() {
					reloadErr <- mgr.ReloadRegistry(reg1800)
				}()
				select {
				case <-reloaded:
				case <-time.After(2 * time.Second):
					mgr.mu.Lock()
					delete(mgr.reloadNotify, reloaded)
					mgr.mu.Unlock()
					t.Fatalf("timed out waiting for ReloadRegistry to publish new Registry")
				}
				return func() {
					mgr.mu.Lock()
					delete(mgr.reloadNotify, reloaded)
					mgr.mu.Unlock()
					select {
					case err := <-reloadErr:
						if err != nil {
							t.Fatalf("ReloadRegistry: %v", err)
						}
					case <-time.After(2 * time.Second):
						t.Fatalf("timed out waiting for ReloadRegistry completion")
					}
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			now := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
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

			mgr, err := NewManager(nil,
				WithRegistry(compileTestToolRegistry(t, 60)),
				WithRichAllocator(&barrierSlotAllocator{}),
				WithClock(clock),
			)
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
				ID:           "ws-" + tc.name,
				TenantID:     "tenant-a",
				Capabilities: []Capability{CapabilityCoding, "tool"},
			})
			if err != nil {
				t.Fatalf("CreateWorkspace: %v", err)
			}

			advance(2 * time.Minute)

			enteredDecision := make(chan struct{})
			resumeDecision := make(chan struct{})
			var resumeOnce sync.Once
			releaseResume := func() {
				resumeOnce.Do(func() { close(resumeDecision) })
			}
			defer releaseResume()

			var hookOnce sync.Once
			mgr.testHookBeforeIdleDecision = func(capID Capability) {
				if capID != "tool" {
					return
				}
				hookOnce.Do(func() {
					close(enteredDecision)
					<-resumeDecision
				})
			}

			type reapResult struct {
				reaped []ReapedSlot
				err    error
			}
			done := make(chan reapResult, 1)
			go func() {
				r, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, []Capability{CapabilityCoding})
				done <- reapResult{reaped: r, err: err}
			}()

			select {
			case <-enteredDecision:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for idle reaper decision barrier")
			}

			cleanup := tc.action(t, mgr, ws)
			defer cleanup()
			releaseResume()

			var res reapResult
			select {
			case res = <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for ReapIdleSlots completion")
			}
			if res.err != nil {
				t.Fatalf("ReapIdleSlots: %v", res.err)
			}
			if len(res.reaped) != 0 {
				t.Fatalf("expected 0 reaped under %s, got %+v", tc.name, res.reaped)
			}
			snap, err := mgr.SnapshotForTenant("tenant-a", ws.ID)
			if err != nil {
				t.Fatalf("SnapshotForTenant: %v", err)
			}
			if _, ok := snap.Slots["tool"]; !ok {
				t.Fatalf("expected tool slot to survive %s", tc.name)
			}
		})
	}
}

func TestIdleReaperRejectsConcurrentPinWhileSlotIsReaping(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 15, 30, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	destroyStarted := make(chan struct{})
	allowDestroy := make(chan struct{})
	var allowOnce sync.Once
	releaseDestroy := func() {
		allowOnce.Do(func() { close(allowDestroy) })
	}
	defer releaseDestroy()

	var destroyOnce sync.Once
	alloc := &barrierSlotAllocator{
		onDestroyBefore: func(_ string) {
			destroyOnce.Do(func() {
				close(destroyStarted)
				<-allowDestroy
			})
		},
	}

	mgr, err := NewManager(nil,
		WithRegistry(compileTestToolRegistry(t, 60)),
		WithRichAllocator(alloc),
		WithSlotExecutor(&noopSlotExec{}),
		WithClock(clock),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-reaping-block",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding, "tool"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	toolSlot := ws.Slots["tool"]

	clockMu.Lock()
	now = now.Add(2 * time.Minute)
	clockMu.Unlock()

	reapDone := make(chan error, 1)
	go func() {
		reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, []Capability{CapabilityCoding})
		if err != nil {
			reapDone <- err
			return
		}
		if len(reaped) != 1 || reaped[0].Capability != "tool" {
			reapDone <- fmt.Errorf("unexpected reaped: %+v", reaped)
			return
		}
		reapDone <- nil
	}()

	select {
	case <-destroyStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for DestroySlot barrier")
	}

	// While teardown is in flight (after SlotRemoving + reapingSlots admission),
	// tryPinSlot / tryPinSlotForGen MUST fail closed and store state is not Ready.
	if _, ok := mgr.tryPinSlot(toolSlot.SlotID); ok {
		t.Fatalf("expected tryPinSlot to reject slot currently in reapingSlots")
	}
	if _, ok := mgr.tryPinSlotForGen(ctx, toolSlot.SlotID, toolSlot.SlotGeneration, ""); ok {
		t.Fatalf("expected tryPinSlotForGen to reject slot currently in reapingSlots")
	}
	if mgr.isSlotReadyInStore(ws.TenantID, ws.ID, ws.Generation, "tool", toolSlot.SlotID, toolSlot.SlotGeneration) {
		t.Fatalf("expected persisted slot state to no longer be Ready during teardown")
	}

	releaseDestroy()
	select {
	case err := <-reapDone:
		if err != nil {
			t.Fatalf("ReapIdleSlots failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for ReapIdleSlots completion")
	}

	// After teardown completes, reapingSlots entry must be cleaned up.
	mgr.mu.Lock()
	_, stillMarked := mgr.reapingSlots[toolSlot.SlotID]
	mgr.mu.Unlock()
	if stillMarked {
		t.Fatalf("expected reapingSlots entry to be cleared after detachSlotIfIdle returns")
	}
}

func TestEnsureDoesNotReturnDestroyedSlotAfterConcurrentReap(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 15, 45, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	mgr, err := NewManager(nil,
		WithRegistry(compileTestToolRegistry(t, 60)),
		WithRichAllocator(&barrierSlotAllocator{}),
		WithClock(clock),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-ensure-stale-reap",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding, "tool"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	clockMu.Lock()
	now = now.Add(2 * time.Minute)
	clockMu.Unlock()

	ensurePaused := make(chan struct{})
	resumeEnsure := make(chan struct{})
	var resumeOnce sync.Once
	releaseEnsure := func() {
		resumeOnce.Do(func() { close(resumeEnsure) })
	}
	defer releaseEnsure()

	var pauseOnce sync.Once
	mgr.testHookBeforeEnsureReuse = func(capID Capability) {
		if capID != "tool" {
			return
		}
		pauseOnce.Do(func() {
			close(ensurePaused)
			<-resumeEnsure
		})
	}

	type ensureOut struct {
		res EnsureCapabilityResult
		err error
	}
	ensureDone := make(chan ensureOut, 1)
	go func() {
		res, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "tool", AccessModeControl)
		ensureDone <- ensureOut{res: res, err: err}
	}()

	select {
	case <-ensurePaused:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for EnsureCapabilityForTenant pause barrier")
	}

	// Run ReapIdleSlots to FULL completion (destroying the slot and clearing
	// reapingSlots) while EnsureCapabilityForTenant holds the stale Ready snapshot.
	reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, []Capability{CapabilityCoding})
	if err != nil || len(reaped) != 1 || reaped[0].Capability != "tool" {
		t.Fatalf("expected full reap of tool slot, got reaped=%+v err=%v", reaped, err)
	}

	releaseEnsure()

	var out ensureOut
	select {
	case out = <-ensureDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for EnsureCapabilityForTenant completion")
	}
	if !errors.Is(out.err, ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy instead of returning destroyed slot, got res=%+v err=%v", out.res, out.err)
	}
}

func TestExistingCodeContextAndFrameCaptureFailClosedWhenSlotReaping(t *testing.T) {
	ctx := context.Background()
	enabled := true
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetBrowser: {Enabled: &enabled},
			"tool": {
				Enabled: &enabled,
				Adapter: "exec",
				Image:   "alpine:3.24",
				Command: []string{"/bin/sh", "-c", "sleep 3600"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	interactiveSpy := &spyInteractiveExec{}
	frameSpy := &spyFrameCapturer{}
	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithRichAllocator(&barrierSlotAllocator{}),
		WithSlotInteractiveExecutor(interactiveSpy),
		WithSlotFrameCapturer(frameSpy),
		WithFrameCapturePolicy(DefaultFrameCapturePolicy()),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-consumers-reaping",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding, "tool", CapabilityBrowser},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	toolSlot := ws.Slots["tool"]
	browserSlot := ws.Slots[CapabilityBrowser]

	// Seed an existing code context binding on toolSlot and mark BOTH toolSlot
	// and browserSlot as admitted to idle reclamation (reapingSlots) while their
	// persisted store state is still Ready—mirroring the exact window between
	// reaper admission under m.mu and SlotRemoving persistence.
	mgr.mu.Lock()
	mgr.codeBindings["ctx-existing"] = slotCodeBinding{
		tenantID:    ws.TenantID,
		workspaceID: ws.ID,
		wsGen:       ws.Generation,
		capability:  "tool",
		providedBy:  "tool",
		slotID:      toolSlot.SlotID,
		slotGen:     toolSlot.SlotGeneration,
		kind:        toolSlot.ResourceKind,
	}
	if mgr.reapingSlots == nil {
		mgr.reapingSlots = make(map[string]struct{})
	}
	mgr.reapingSlots[toolSlot.SlotID] = struct{}{}
	mgr.reapingSlots[browserSlot.SlotID] = struct{}{}
	mgr.mu.Unlock()
	defer mgr.clearReapingSlot(toolSlot.SlotID)
	defer mgr.clearReapingSlot(browserSlot.SlotID)

	if _, err := mgr.ExecuteWorkspaceCodeForTenant(ctx, "tenant-a", ws.ID, "ctx-existing", instance.CodeExecuteRequest{Code: "1+1"}); !errors.Is(err, ErrSlotMissing) {
		t.Fatalf("expected ErrSlotMissing executing existing code context on reaping slot, got %v", err)
	}
	if _, err := mgr.ResetWorkspaceCodeContextForTenant(ctx, "tenant-a", ws.ID, "ctx-existing"); !errors.Is(err, ErrSlotMissing) {
		t.Fatalf("expected ErrSlotMissing resetting existing code context on reaping slot, got %v", err)
	}
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityBrowser, CaptureFrameOptions{}); !errors.Is(err, ErrSlotMissing) {
		t.Fatalf("expected ErrSlotMissing capturing frame on reaping slot, got %v", err)
	}
	if interactiveSpy.calls.Load() != 0 {
		t.Fatalf("expected 0 interactive executor calls on reaping slot, got %d", interactiveSpy.calls.Load())
	}
	if frameSpy.calls.Load() != 0 {
		t.Fatalf("expected 0 frame capturer calls on reaping slot, got %d", frameSpy.calls.Load())
	}
}

func TestStartAdaptiveIdleReaperResetsRunningTickerOnReload(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	mgr, err := NewManager(nil,
		WithRegistry(compileTestToolRegistry(t, 0)), // uses global 10m initially
		WithRichAllocator(&barrierSlotAllocator{}),
		WithClock(clock),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-adaptive-ticker",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding, "tool"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	// Start adaptive reaper with 1h ticker initially; shrink to 5ms once any
	// capability declares a <= 60s IdleDetachTTL.
	stop := mgr.StartAdaptiveIdleReaper(ctx, 10*time.Minute, []Capability{CapabilityCoding}, func(reg *Registry, _ time.Duration) time.Duration {
		if ttl, ok := reg.IdleDetachTTL("tool"); ok && ttl > 0 && ttl <= time.Minute {
			return 5 * time.Millisecond
		}
		return time.Hour
	})
	defer stop()

	// Advance clock by 2m; initial ticker is 1h and tool TTL is still 10m -> alive.
	clockMu.Lock()
	now = now.Add(2 * time.Minute)
	clockMu.Unlock()

	// Hot reload tool TTL down to 60s: running reaper MUST reset ticker to 5ms
	// and reap the already-idle tool slot promptly without waiting 1h.
	if err := mgr.ReloadRegistry(compileTestToolRegistry(t, 60)); err != nil {
		t.Fatalf("ReloadRegistry: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap, err := mgr.SnapshotForTenant("tenant-a", ws.ID)
		if err != nil {
			t.Fatalf("SnapshotForTenant: %v", err)
		}
		if _, exists := snap.Slots["tool"]; !exists {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("running adaptive idle reaper did not reset ticker and reap tool after ReloadRegistry")
}

func TestReapIdleSlotsDoesNotHoldManagerLockDuringActivityProbe(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	var mgr *Manager
	probeCalled := atomic.Int32{}
	var err error
	mgr, err = NewManager(nil,
		WithRegistry(compileTestToolRegistry(t, 60)),
		WithRichAllocator(&barrierSlotAllocator{}),
		WithClock(clock),
		WithSlotActivityProbe(func(_ string, _ uint64) bool {
			probeCalled.Add(1)
			// Re-entering mgr.TouchSlotActivity acquires m.mu; if ReapIdleSlots
			// or detachSlotIfIdle held m.mu during probe, this would deadlock.
			mgr.TouchSlotActivity("tenant-a", "ws-probe-lock", CapabilityCoding)
			return false
		}),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if _, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-probe-lock",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding, "tool"},
	}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	clockMu.Lock()
	now = now.Add(2 * time.Minute)
	clockMu.Unlock()

	reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, []Capability{CapabilityCoding})
	if err != nil {
		t.Fatalf("ReapIdleSlots: %v", err)
	}
	if len(reaped) != 1 || reaped[0].Capability != "tool" {
		t.Fatalf("expected tool reaped, got %+v", reaped)
	}
	if probeCalled.Load() == 0 {
		t.Fatalf("expected activity probe to be invoked")
	}

	// Also verify EnsureCapabilityForTenant rejects a slot currently marked reaping.
	ws2, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-ensure-reaping",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding, "tool"},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws2: %v", err)
	}
	mgr.mu.Lock()
	if mgr.reapingSlots == nil {
		mgr.reapingSlots = make(map[string]struct{})
	}
	mgr.reapingSlots[ws2.Slots["tool"].SlotID] = struct{}{}
	mgr.mu.Unlock()
	defer mgr.clearReapingSlot(ws2.Slots["tool"].SlotID)

	if _, err := mgr.EnsureCapabilityForTenant(ctx, "tenant-a", ws2.ID, ws2.Generation, "tool", AccessModeControl); !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy when ensuring a slot marked reaping, got %v", err)
	}
}
