package composable

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
)

type fakeSlotFrameCapturer struct {
	calls atomic.Int32
	fn    func(ctx context.Context, slotID, resourceKind string, req DriverFrameCaptureRequest) (DriverFrameCaptureResult, error)
}

func (f *fakeSlotFrameCapturer) CaptureSlotFrame(ctx context.Context, slotID, resourceKind string, req DriverFrameCaptureRequest) (DriverFrameCaptureResult, error) {
	f.calls.Add(1)
	if f.fn != nil {
		return f.fn(ctx, slotID, resourceKind, req)
	}
	ct := "image/png"
	if req.Format == FrameFormatWebP {
		ct = "image/webp"
	}
	return DriverFrameCaptureResult{
		Data:        []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4},
		Format:      req.Format,
		ContentType: ct,
		Surface:     FrameSurfaceDesktopDisplay,
		Width:       1280,
		Height:      720,
	}, nil
}

type frameStubRichAllocator struct{}

func (frameStubRichAllocator) Allocate(_ context.Context, req AllocationRequest) (AllocationResult, error) {
	return AllocationResult{SlotID: req.SlotID}, nil
}

func (frameStubRichAllocator) DestroySlot(_ context.Context, _ string, _ DestroySlotRequest) error {
	return nil
}

func newFrameTestManagerWithFullEnv(t *testing.T, capturer SlotFrameCapturer, policy *FrameCapturePolicy, fullEnv map[string]string) (*Manager, *time.Time, *sync.Mutex) {
	t.Helper()
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetCoding:  {Enabled: boolPtr(true)},
			PresetDesktop: {Enabled: boolPtr(true)},
			PresetBrowser: {Enabled: boolPtr(true)},
			PresetFull:    {Enabled: boolPtr(true), Env: fullEnv},
		},
	})
	if err != nil {
		t.Fatalf("Compile registry: %v", err)
	}
	var clkMu sync.Mutex
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	opts := []ManagerOption{
		WithRegistry(reg),
		WithRichAllocator(frameStubRichAllocator{}),
		WithClock(func() time.Time {
			clkMu.Lock()
			defer clkMu.Unlock()
			return now
		}),
	}
	if capturer != nil {
		opts = append(opts, WithSlotFrameCapturer(capturer))
	}
	if policy != nil {
		opts = append(opts, WithFrameCapturePolicy(*policy))
	}
	mgr, err := NewManager(nil, opts...)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr, &now, &clkMu
}

func newFrameTestManager(t *testing.T, capturer SlotFrameCapturer, policy *FrameCapturePolicy, fullX11 bool) (*Manager, *time.Time, *sync.Mutex) {
	t.Helper()
	fullEnv := map[string]string{}
	if fullX11 {
		fullEnv["FULL_ENABLE_X11"] = "1"
	}
	return newFrameTestManagerWithFullEnv(t, capturer, policy, fullEnv)
}

func TestObservationFeaturesHonesty(t *testing.T) {
	// 1. Without SlotFrameCapturer (e.g. fake/memory driver), EVERY capability must report frame_capture=false.
	mgrNoCap, _, _ := newFrameTestManager(t, nil, nil, true)
	for _, spec := range mgrNoCap.Registry().ListEnabled() {
		obs := mgrNoCap.ObservationFeaturesForSpec(spec)
		if obs.FrameCapture || obs.WebRTC || obs.TerminalStream || obs.HumanControl || obs.Recording {
			t.Fatalf("capability %q must report all observation features false without capturer, got %+v", spec.ID, obs)
		}
	}

	// 2. With capturer but full X11 disabled: desktop & browser true, coding & full false.
	mgrNoFullX11, _, _ := newFrameTestManager(t, &fakeSlotFrameCapturer{}, nil, false)
	codingSpec, _ := mgrNoFullX11.Registry().GetEnabled(PresetCoding)
	desktopSpec, _ := mgrNoFullX11.Registry().GetEnabled(PresetDesktop)
	browserSpec, _ := mgrNoFullX11.Registry().GetEnabled(PresetBrowser)
	fullSpec, _ := mgrNoFullX11.Registry().GetEnabled(PresetFull)

	if obs := mgrNoFullX11.ObservationFeaturesForSpec(codingSpec); obs.FrameCapture {
		t.Fatalf("coding must not report frame_capture=true: %+v", obs)
	}
	if obs := mgrNoFullX11.ObservationFeaturesForSpec(fullSpec); obs.FrameCapture {
		t.Fatalf("full without SANDBOX_FULL_ENABLE_X11=1 must not report frame_capture=true: %+v", obs)
	}
	if obs := mgrNoFullX11.ObservationFeaturesForSpec(desktopSpec); !obs.FrameCapture || !slices.Equal(obs.FrameSurfaces, []string{FrameSurfaceDesktopDisplay}) {
		t.Fatalf("desktop observation features mismatch: %+v", obs)
	}
	if obs := mgrNoFullX11.ObservationFeaturesForSpec(browserSpec); !obs.FrameCapture || !slices.Equal(obs.FrameSurfaces, []string{FrameSurfaceBrowserPage}) {
		t.Fatalf("browser observation features mismatch: %+v", obs)
	}

	// 3. Full profile observation_features must accurately track all 4 (X11, CDP) combinations.
	mgrFullX11Only, _, _ := newFrameTestManagerWithFullEnv(t, &fakeSlotFrameCapturer{}, nil, map[string]string{"FULL_ENABLE_X11": "1"})
	fullSpecX11, _ := mgrFullX11Only.Registry().GetEnabled(PresetFull)
	if obs := mgrFullX11Only.ObservationFeaturesForSpec(fullSpecX11); !obs.FrameCapture || !slices.Equal(obs.FrameSurfaces, []string{FrameSurfaceDesktopDisplay}) {
		t.Fatalf("full with X11-only observation features mismatch: %+v", obs)
	}

	mgrFullCDPOnly, _, _ := newFrameTestManagerWithFullEnv(t, &fakeSlotFrameCapturer{}, nil, map[string]string{"FULL_ENABLE_CDP": "1"})
	fullSpecCDP, _ := mgrFullCDPOnly.Registry().GetEnabled(PresetFull)
	if obs := mgrFullCDPOnly.ObservationFeaturesForSpec(fullSpecCDP); !obs.FrameCapture || !slices.Equal(obs.FrameSurfaces, []string{FrameSurfaceBrowserPage}) {
		t.Fatalf("full with CDP-only observation features mismatch: %+v", obs)
	}

	mgrFullBoth, _, _ := newFrameTestManagerWithFullEnv(t, &fakeSlotFrameCapturer{}, nil, map[string]string{
		"FULL_ENABLE_X11": "1",
		"FULL_ENABLE_CDP": "1",
	})
	fullSpecBoth, _ := mgrFullBoth.Registry().GetEnabled(PresetFull)
	if obs := mgrFullBoth.ObservationFeaturesForSpec(fullSpecBoth); !obs.FrameCapture || !slices.Equal(obs.FrameSurfaces, []string{FrameSurfaceDesktopDisplay, FrameSurfaceBrowserPage}) {
		t.Fatalf("full with X11+CDP enabled observation features mismatch: %+v", obs)
	}

	// 4. Policy disabled forces frame_capture=false across all capabilities.
	disabled := DefaultFrameCapturePolicy()
	disabled.Enabled = false
	mgrDisabled, _, _ := newFrameTestManager(t, &fakeSlotFrameCapturer{}, &disabled, true)
	for _, spec := range mgrDisabled.Registry().ListEnabled() {
		if obs := mgrDisabled.ObservationFeaturesForSpec(spec); obs.FrameCapture {
			t.Fatalf("disabled policy must report frame_capture=false for %q", spec.ID)
		}
	}
}

func TestCaptureSlotFrame_LifecycleRateLimitAndETag(t *testing.T) {
	ctx := context.Background()
	capturer := &fakeSlotFrameCapturer{}
	policy := DefaultFrameCapturePolicy()
	policy.MaxFPSPerSlot = 2 // 500ms min interval
	mgr, nowPtr, clkMu := newFrameTestManager(t, capturer, &policy, true)

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-frame-1",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding, CapabilityDesktop},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	desktopSlot := ws.Slots[CapabilityDesktop]

	// 1. Non-graphical coding slot must fail closed with ErrSlotNotObservable (without calling driver).
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityCoding, CaptureFrameOptions{}); !errors.Is(err, ErrSlotNotObservable) {
		t.Fatalf("expected ErrSlotNotObservable on coding slot, got %v", err)
	}
	if capturer.calls.Load() != 0 {
		t.Fatalf("driver should not be called for non-observable slot")
	}

	// 2. Cross-tenant access fails with ErrWorkspaceMissing.
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-b", ws.ID, CapabilityDesktop, CaptureFrameOptions{}); !errors.Is(err, ErrWorkspaceMissing) {
		t.Fatalf("expected ErrWorkspaceMissing for cross-tenant call, got %v", err)
	}

	// 3. Stale workspace or slot generation fails with ErrStaleGeneration.
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{
		ExpectedWorkspaceGeneration: ws.Generation + 1,
	}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration for stale ws gen, got %v", err)
	}
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{
		ExpectedSlotGeneration: desktopSlot.SlotGeneration + 1,
	}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration for stale slot gen, got %v", err)
	}

	// 4. First capture succeeds with seq=1.
	f1, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{
		ExpectedWorkspaceGeneration: ws.Generation,
		ExpectedSlotGeneration:      desktopSlot.SlotGeneration,
		Format:                      FrameFormatPNG,
		MaxWidth:                    1280,
	})
	if err != nil {
		t.Fatalf("first capture failed: %v", err)
	}
	if f1.FrameSeq != 1 || f1.NotModified || len(f1.Data) == 0 || f1.ETag == "" {
		t.Fatalf("unexpected first frame: %+v", f1)
	}

	// 5. Immediate second capture within 500ms must fail with ErrFrameRateLimited BEFORE calling driver!
	callsBefore := capturer.calls.Load()
	var rlErr *FrameRateLimitError
	_, err = mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{})
	if !errors.As(err, &rlErr) {
		t.Fatalf("expected FrameRateLimitError on rapid repeat, got %v", err)
	}
	if capturer.calls.Load() != callsBefore {
		t.Fatalf("rate limiter must reject BEFORE calling driver")
	}

	// 6. Advance clock by 600ms and send matching If-None-Match -> 304 NotModified with seq=2 and zero Data.
	clkMu.Lock()
	*nowPtr = nowPtr.Add(600 * time.Millisecond)
	clkMu.Unlock()

	f2, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{
		IfNoneMatch: f1.ETag,
	})
	if err != nil {
		t.Fatalf("second capture with If-None-Match failed: %v", err)
	}
	if !f2.NotModified || len(f2.Data) != 0 || f2.FrameSeq != 2 || f2.ETag != f1.ETag {
		t.Fatalf("expected NotModified=true seq=2 empty Data, got %+v", f2)
	}
}

func TestCaptureSlotFrame_MidCaptureDetachCancelsAndRejectsStale(t *testing.T) {
	ctx := context.Background()
	started := make(chan struct{})
	cancelled := make(chan struct{})
	capturer := &fakeSlotFrameCapturer{
		fn: func(capCtx context.Context, _, _ string, _ DriverFrameCaptureRequest) (DriverFrameCaptureResult, error) {
			close(started)
			<-capCtx.Done()
			close(cancelled)
			return DriverFrameCaptureResult{}, capCtx.Err()
		},
	}
	mgr, _, _ := newFrameTestManager(t, capturer, nil, true)

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-frame-revoke",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityDesktop},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, cErr := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{})
		errCh <- cErr
	}()

	<-started
	if err := mgr.DetachSlotForTenant(ctx, "tenant-a", ws.ID, ws.Generation, CapabilityDesktop); err != nil {
		t.Fatalf("DetachSlotForTenant: %v", err)
	}

	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight frame capture context was not cancelled on slot detach")
	}

	if gotErr := <-errCh; !errors.Is(gotErr, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration when slot detaches mid-capture, got %v", gotErr)
	}
}

func TestCaptureSlotFrame_ConcurrencyBudgets(t *testing.T) {
	ctx := context.Background()
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	capturer := &fakeSlotFrameCapturer{
		fn: func(capCtx context.Context, _, _ string, req DriverFrameCaptureRequest) (DriverFrameCaptureResult, error) {
			started <- struct{}{}
			select {
			case <-release:
			case <-capCtx.Done():
				return DriverFrameCaptureResult{}, capCtx.Err()
			}
			return DriverFrameCaptureResult{
				Data:        []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4},
				Format:      req.Format,
				ContentType: "image/png",
				Surface:     FrameSurfaceDesktopDisplay,
				Width:       1280,
				Height:      720,
			}, nil
		},
	}
	policy := DefaultFrameCapturePolicy()
	policy.MaxConcurrentPerSlot = 1
	policy.MaxConcurrentPerTenant = 1
	policy.MaxConcurrentGlobal = 2
	mgr, _, _ := newFrameTestManager(t, capturer, &policy, true)

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-conc",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityDesktop, CapabilityBrowser},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, cErr := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{})
		done <- cErr
	}()
	<-started

	// Same-slot concurrent request rejected with 429.
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{}); !errors.Is(err, ErrFrameRateLimited) {
		t.Fatalf("expected ErrFrameRateLimited for concurrent same-slot capture, got %v", err)
	}
	// Sibling-slot request for same tenant rejected by MaxConcurrentPerTenant=1.
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityBrowser, CaptureFrameOptions{}); !errors.Is(err, ErrFrameRateLimited) {
		t.Fatalf("expected ErrFrameRateLimited for tenant concurrency cap, got %v", err)
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("in-flight capture failed: %v", err)
	}
}

func TestCaptureSlotFrame_FailedCaptureEnforcesRateLimit(t *testing.T) {
	ctx := context.Background()
	capturer := &fakeSlotFrameCapturer{
		fn: func(context.Context, string, string, DriverFrameCaptureRequest) (DriverFrameCaptureResult, error) {
			return DriverFrameCaptureResult{}, ErrFrameSurfaceUnavailable
		},
	}
	policy := DefaultFrameCapturePolicy()
	policy.MaxFPSPerSlot = 2 // 500ms min interval
	mgr, nowPtr, clkMu := newFrameTestManager(t, capturer, &policy, true)

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-fail-rl",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityDesktop},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	// First failed attempt hits the driver once.
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{}); !errors.Is(err, ErrFrameSurfaceUnavailable) {
		t.Fatalf("expected ErrFrameSurfaceUnavailable, got %v", err)
	}
	if got := capturer.calls.Load(); got != 1 {
		t.Fatalf("expected 1 driver call, got %d", got)
	}

	// Immediate retry must be blocked by per-slot rate limit BEFORE invoking driver again.
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{}); !errors.Is(err, ErrFrameRateLimited) {
		t.Fatalf("expected ErrFrameRateLimited after failed capture, got %v", err)
	}
	if got := capturer.calls.Load(); got != 1 {
		t.Fatalf("rate limiter must block retry after failure before calling driver; got %d calls", got)
	}

	// After interval elapses, next attempt reaches driver again.
	clkMu.Lock()
	*nowPtr = nowPtr.Add(600 * time.Millisecond)
	clkMu.Unlock()
	if _, err := mgr.CaptureSlotFrameForTenant(ctx, "tenant-a", ws.ID, CapabilityDesktop, CaptureFrameOptions{}); !errors.Is(err, ErrFrameSurfaceUnavailable) {
		t.Fatalf("expected ErrFrameSurfaceUnavailable after cooldown, got %v", err)
	}
	if got := capturer.calls.Load(); got != 2 {
		t.Fatalf("expected 2 driver calls after cooldown, got %d", got)
	}
}

func TestCaptureSlotFrame_FullSurfaceEnvMatrix(t *testing.T) {
	ctx := context.Background()

	// 1. full with neither X11 nor CDP -> every surface fails closed with ErrSlotNotObservable before hitting driver.
	capNone := &fakeSlotFrameCapturer{}
	mgrNone, _, _ := newFrameTestManagerWithFullEnv(t, capNone, nil, map[string]string{})
	if _, err := mgrNone.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-full-none",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityFull},
	}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	for _, surf := range []string{FrameSurfaceAuto, FrameSurfaceDesktopDisplay, FrameSurfaceBrowserPage} {
		if _, err := mgrNone.CaptureSlotFrameForTenant(ctx, "tenant-a", "ws-full-none", CapabilityFull, CaptureFrameOptions{Surface: surf}); !errors.Is(err, ErrSlotNotObservable) {
			t.Fatalf("full(0,0) surface=%q got %v, want ErrSlotNotObservable", surf, err)
		}
	}
	if capNone.calls.Load() != 0 {
		t.Fatalf("driver must not be called when full has no surfaces enabled")
	}

	// 2. full with X11 only -> auto resolves strictly to desktop_display without browser fallback; browser_page rejected.
	var lastReq DriverFrameCaptureRequest
	capX11 := &fakeSlotFrameCapturer{
		fn: func(_ context.Context, _, _ string, req DriverFrameCaptureRequest) (DriverFrameCaptureResult, error) {
			lastReq = req
			return DriverFrameCaptureResult{
				Data:        []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 1},
				Format:      req.Format,
				ContentType: "image/png",
				Surface:     FrameSurfaceDesktopDisplay,
				Width:       1280,
				Height:      720,
			}, nil
		},
	}
	mgrX11, _, _ := newFrameTestManagerWithFullEnv(t, capX11, nil, map[string]string{"FULL_ENABLE_X11": "1"})
	if _, err := mgrX11.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-full-x11",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityFull},
	}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if _, err := mgrX11.CaptureSlotFrameForTenant(ctx, "tenant-a", "ws-full-x11", CapabilityFull, CaptureFrameOptions{Surface: FrameSurfaceBrowserPage}); !errors.Is(err, ErrSlotNotObservable) {
		t.Fatalf("full(X11-only) browser_page got %v, want ErrSlotNotObservable", err)
	}
	if _, err := mgrX11.CaptureSlotFrameForTenant(ctx, "tenant-a", "ws-full-x11", CapabilityFull, CaptureFrameOptions{TargetID: "page-1"}); !errors.Is(err, ErrSlotNotObservable) {
		t.Fatalf("full(X11-only) target_id got %v, want ErrSlotNotObservable", err)
	}
	if _, err := mgrX11.CaptureSlotFrameForTenant(ctx, "tenant-a", "ws-full-x11", CapabilityFull, CaptureFrameOptions{}); err != nil {
		t.Fatalf("full(X11-only) auto failed: %v", err)
	}
	if lastReq.Surface != FrameSurfaceDesktopDisplay || lastReq.AllowBrowserFallback {
		t.Fatalf("full(X11-only) auto should resolve to desktop_display with AllowBrowserFallback=false, got %+v", lastReq)
	}

	// 3. full with CDP only -> auto resolves directly to browser_page; desktop_display rejected.
	capCDP := &fakeSlotFrameCapturer{
		fn: func(_ context.Context, _, _ string, req DriverFrameCaptureRequest) (DriverFrameCaptureResult, error) {
			lastReq = req
			return DriverFrameCaptureResult{
				Data:        []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 2},
				Format:      req.Format,
				ContentType: "image/png",
				Surface:     FrameSurfaceBrowserPage,
				Width:       1280,
				Height:      720,
			}, nil
		},
	}
	mgrCDP, _, _ := newFrameTestManagerWithFullEnv(t, capCDP, nil, map[string]string{"FULL_ENABLE_CDP": "1"})
	if _, err := mgrCDP.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-full-cdp",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityFull},
	}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if _, err := mgrCDP.CaptureSlotFrameForTenant(ctx, "tenant-a", "ws-full-cdp", CapabilityFull, CaptureFrameOptions{Surface: FrameSurfaceDesktopDisplay}); !errors.Is(err, ErrSlotNotObservable) {
		t.Fatalf("full(CDP-only) desktop_display got %v, want ErrSlotNotObservable", err)
	}
	if _, err := mgrCDP.CaptureSlotFrameForTenant(ctx, "tenant-a", "ws-full-cdp", CapabilityFull, CaptureFrameOptions{}); err != nil {
		t.Fatalf("full(CDP-only) auto failed: %v", err)
	}
	if lastReq.Surface != FrameSurfaceBrowserPage || lastReq.AllowBrowserFallback {
		t.Fatalf("full(CDP-only) auto should resolve directly to browser_page, got %+v", lastReq)
	}

	// 4. full with both X11 and CDP -> auto enables browser fallback.
	capBoth := &fakeSlotFrameCapturer{
		fn: func(_ context.Context, _, _ string, req DriverFrameCaptureRequest) (DriverFrameCaptureResult, error) {
			lastReq = req
			return DriverFrameCaptureResult{
				Data:        []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 3},
				Format:      req.Format,
				ContentType: "image/png",
				Surface:     FrameSurfaceDesktopDisplay,
				Width:       1280,
				Height:      720,
			}, nil
		},
	}
	mgrBoth, _, _ := newFrameTestManagerWithFullEnv(t, capBoth, nil, map[string]string{
		"FULL_ENABLE_X11": "1",
		"FULL_ENABLE_CDP": "1",
	})
	if _, err := mgrBoth.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-full-both",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityFull},
	}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if _, err := mgrBoth.CaptureSlotFrameForTenant(ctx, "tenant-a", "ws-full-both", CapabilityFull, CaptureFrameOptions{}); err != nil {
		t.Fatalf("full(X11+CDP) auto failed: %v", err)
	}
	if lastReq.Surface != FrameSurfaceAuto || !lastReq.AllowBrowserFallback {
		t.Fatalf("full(X11+CDP) auto should allow browser fallback, got %+v", lastReq)
	}
}
