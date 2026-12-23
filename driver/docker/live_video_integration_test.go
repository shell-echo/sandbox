//go:build integration

package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/pion/webrtc/v4/pkg/media/ivfreader"
	"github.com/shell-echo/sandbox/profiles"
)

func TestDockerLiveFull1920x1080_DesktopAndBrowserNativeCDP(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run against Docker Engine")
	}
	img := os.Getenv("SANDBOX_FULL_TEST_IMAGE")
	if img == "" {
		img = "sandbox/full:local"
	}
	if !hasLocalDockerImage(t, img) {
		t.Skipf("local Docker image %s not present; skipping real 1920x1080 live integration test", img)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	drv, err := New(ctx, Options{
		Host:                    os.Getenv("DOCKER_HOST"),
		Image:                   img,
		Namespace:               "it-live-" + fmt.Sprint(time.Now().UnixNano()),
		ControllerID:            "it-live-ctrl",
		PullPolicy:              PullNever,
		MemoryBytes:             1 << 30,
		NanoCPUs:                2_000_000_000,
		PidsLimit:               512,
		User:                    "1000:1000",
		Command:                 []string{"/usr/local/bin/sandbox-full-entrypoint"},
		OperationTimeoutSeconds: 30,
		PullTimeoutSeconds:      60,
		StopTimeoutSeconds:      5,
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	defer func() { _ = drv.Close() }()

	slotID := fmt.Sprintf("slot-live-1920-%d", time.Now().UnixNano()%1_000_000)
	t.Cleanup(func() {
		cCtx, cCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cCancel()
		_ = drv.StopAndRemoveComposableSlot(cCtx, slotID)
	})

	seccompJSON, err := profiles.ChromiumSeccompProfileJSON()
	if err != nil {
		t.Fatalf("ChromiumSeccompProfileJSON: %v", err)
	}

	if err := drv.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:           slotID,
		WorkspaceKeyHash: "itlive1920",
		SessionID:        "sess-it-live-1920",
		SlotGeneration:   1,
		CapabilityID:     "full",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000003",
		Image:            img,
		Command:          []string{"/usr/local/bin/sandbox-full-entrypoint"},
		Env: []string{
			"DISPLAY=:99",
			"FULL_ENABLE_X11=1",
			"FULL_SCREEN=1920x1080x24",
			"FULL_ENABLE_CDP=1",
			"FULL_BROWSER_WINDOW_SIZE=1920,1080",
		},
		WorkingDirectory: "/tmp",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         2_000_000_000,
		PidsLimit:        512,
		SeccompProfile:   seccompJSON,
		Tmpfs: map[string]string{
			"/tmp":           "rw,nosuid,nodev,size=256m,mode=1777",
			"/tmp/.X11-unix": "rw,nosuid,nodev,size=16m,mode=1777",
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	// 1. Cold-start readiness probe for BOTH X11 desktop_display and CDP browser_page
	// (proves entrypoint.sh starts Xvnc + about:blank page target immediately!).
	var probeErr error
	for i := 0; i < 40; i++ {
		probeErr = drv.ProbeComposableSlotFrameSurfaces(ctx, slotID, ResourceKindComposableSlot, SlotFrameProbeRequest{
			Surfaces: []FrameSurface{FrameSurfaceDesktopDisplay, FrameSurfaceBrowserPage},
			Display:  ":99",
			CDPPort:  9222,
			Timeout:  3 * time.Second,
		})
		if probeErr == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if probeErr != nil {
		t.Fatalf("graphical surfaces did not become ready: %v", probeErr)
	}

	// 2. Verify live X11 screen resolution is 1920x1080.
	dw, dh, err := drv.QueryComposableSlotDisplaySize(ctx, slotID, ResourceKindComposableSlot, ":99")
	if err != nil {
		t.Fatalf("QueryComposableSlotDisplaySize: %v", err)
	}
	if dw != 1920 || dh != 1080 {
		t.Fatalf("X11 display size = %dx%d, want 1920x1080", dw, dh)
	}

	// 3. Stream live VP8 IVF video from X11 :99 scaled to 1280x720.
	deskStream, err := drv.OpenComposableSlotVideoStream(ctx, slotID, ResourceKindComposableSlot, SlotVideoOptions{
		Display:        ":99",
		Width:          1280,
		Height:         720,
		MaxFPS:         15,
		MaxBitrateKbps: 1200,
	})
	if err != nil {
		t.Fatalf("OpenComposableSlotVideoStream: %v", err)
	}
	ivfDesk, hdrDesk, err := ivfreader.NewWith(deskStream)
	if err != nil {
		_ = deskStream.Close()
		t.Fatalf("desktop ivfreader.NewWith: %v", err)
	}
	if hdrDesk.Width != 1280 || hdrDesk.Height != 720 {
		_ = deskStream.Close()
		t.Fatalf("desktop IVF dims = %dx%d, want 1280x720", hdrDesk.Width, hdrDesk.Height)
	}
	for i := 0; i < 2; i++ {
		frame, _, err := ivfDesk.ParseNextFrame()
		if err != nil || len(frame) == 0 {
			_ = deskStream.Close()
			t.Fatalf("desktop IVF frame %d failed: len=%d err=%v", i, len(frame), err)
		}
	}
	if err := deskStream.Close(); err != nil {
		t.Fatalf("deskStream.Close: %v", err)
	}

	// 4. Open persistent X11 xdotool - input session and dispatch low-latency actions.
	deskInput, err := drv.OpenComposableSlotDesktopInputSession(ctx, slotID, ResourceKindComposableSlot, ":99")
	if err != nil {
		t.Fatalf("OpenComposableSlotDesktopInputSession: %v", err)
	}
	startIn := time.Now()
	for _, act := range []SlotLiveInputAction{
		{Kind: "pointer", Event: "move", HasCoords: true, X: 960, Y: 540},
		{Kind: "pointer", Event: "click", HasCoords: true, X: 960, Y: 540, Button: 0},
		{Kind: "pointer", Event: "click", HasCoords: true, X: 960, Y: 540, Button: 2},
		{Kind: "wheel", HasCoords: true, X: 960, Y: 540, DeltaY: 120},
		{Kind: "keyboard", Event: "press", Key: "Enter"},
		{Kind: "keyboard", Event: "press", Key: "Control+a"},
		{Kind: "text", Event: "insert_text", Text: "你好世界"},
	} {
		if err := deskInput.Dispatch(ctx, act); err != nil {
			_ = deskInput.Close()
			t.Fatalf("deskInput.Dispatch(%+v): %v", act, err)
		}
	}
	t.Logf("7 persistent desktop xdotool inputs completed in %s", time.Since(startIn))
	if err := deskInput.Close(); err != nil {
		t.Fatalf("deskInput.Close: %v", err)
	}

	// A maximized headed Chromium window includes browser chrome and XFCE panels.
	// Enter fullscreen for the exact 1920x1080 CSS coordinate assertions below.
	for _, key := range []string{"Escape", "F11"} {
		if err := drv.DispatchComposableSlotDesktopInput(ctx, slotID, ResourceKindComposableSlot, ":99",
			SlotLiveInputAction{Kind: "keyboard", Event: "press", Key: key}); err != nil {
			t.Fatalf("prepare fullscreen browser: %v", err)
		}
	}

	// 5. Open native CDP BrowserLiveSession at 1920x1080 source -> 1280x720 VP8 IVF stream!
	browSess, err := drv.OpenComposableSlotBrowserLiveSession(ctx, slotID, ResourceKindComposableSlot, SlotBrowserLiveOptions{
		CDPPort:        9222,
		Width:          1280,
		Height:         720,
		MaxFPS:         15,
		MaxBitrateKbps: 1200,
	})
	if err != nil {
		t.Fatalf("OpenComposableSlotBrowserLiveSession: %v", err)
	}
	defer func() { _ = browSess.Close() }()

	bw, bh := browSess.SourceSize()
	for deadline := time.Now().Add(5 * time.Second); (bw != dw || bh != dh) && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		bw, bh = browSess.SourceSize()
	}
	if bw != 1920 || bh != 1080 {
		t.Fatalf("browser CSS viewport = %dx%d, want 1920x1080", bw, bh)
	}

	// Navigate to an interactive HTML test page covering click coords, wheel, shortcuts, and CJK text.
	testHTML := `<!doctype html><html><body style="margin:0;height:3000px;background:#111;color:#fff">` +
		`<input id="inp" style="position:fixed;left:900px;top:500px;width:200px;height:80px;font-size:24px" />` +
		`<script>window.__clicks=[];window.__wheels=0;` +
		`window.addEventListener('click',e=>window.__clicks.push([e.clientX,e.clientY]));` +
		`window.addEventListener('wheel',()=>{window.__wheels++});</script></body></html>`
	dataURL := "data:text/html;charset=utf-8," + url.PathEscape(testHTML)
	if err := browSess.cdp.callNoResult(ctx, "Page.navigate", map[string]any{"url": dataURL}); err != nil {
		t.Fatalf("Page.navigate: %v", err)
	}
	time.Sleep(400 * time.Millisecond)

	// Verify real VP8 IVF frames from CDP Page.startScreencast -> container ffmpeg.
	ivfBrow, hdrBrow, err := ivfreader.NewWith(browSess.VideoStream())
	if err != nil {
		t.Fatalf("browser ivfreader.NewWith: %v", err)
	}
	if hdrBrow.Width != 1280 || hdrBrow.Height != 720 {
		t.Fatalf("browser IVF dims = %dx%d, want 1280x720", hdrBrow.Width, hdrBrow.Height)
	}
	for i := 0; i < 2; i++ {
		frame, _, err := ivfBrow.ParseNextFrame()
		if err != nil || len(frame) == 0 {
			t.Fatalf("browser IVF frame %d failed: len=%d err=%v", i, len(frame), err)
		}
	}

	// Dispatch pointer click into <input> at (960, 540), type ASCII, select-all + backspace, insert Chinese, and wheel scroll!
	startBrowIn := time.Now()
	for _, act := range []SlotLiveInputAction{
		{Kind: "pointer", Event: "click", HasCoords: true, X: 960, Y: 540, Button: 0},
		{Kind: "text", Event: "insert_text", Text: "old"},
		{Kind: "keyboard", Event: "press", Key: "Control+a"},
		{Kind: "keyboard", Event: "press", Key: "Backspace"},
		{Kind: "text", Event: "insert_text", Text: "你好世界1920"},
		{Kind: "wheel", HasCoords: true, X: 960, Y: 540, DeltaY: 200},
	} {
		if err := browSess.DispatchInput(ctx, act); err != nil {
			t.Fatalf("browSess.DispatchInput(%+v): %v", act, err)
		}
	}
	t.Logf("6 persistent CDP browser inputs completed in %s", time.Since(startBrowIn))

	// Evaluate DOM state inside Chromium to prove click coords, wheel, shortcut, and Chinese text landed!
	evalRaw, err := browSess.cdp.call(ctx, "Runtime.evaluate", map[string]any{
		// Input.dispatchMouseEvent can acknowledge before the compositor delivers the wheel.
		"expression": `(async () => {
			const deadline = performance.now() + 2000;
			while (!window.__wheels && performance.now() < deadline) {
				await new Promise(resolve => setTimeout(resolve, 20));
			}
			return JSON.stringify({val: document.getElementById('inp').value, clicks: window.__clicks, wheels: window.__wheels});
		})()`,
		"awaitPromise":  true,
		"returnByValue": true,
	})
	if err != nil {
		t.Fatalf("Runtime.evaluate: %v", err)
	}
	var evalRes struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(evalRaw, &evalRes); err != nil {
		t.Fatalf("unmarshal evalRes: %v", err)
	}
	var domState struct {
		Val    string  `json:"val"`
		Clicks [][]int `json:"clicks"`
		Wheels int     `json:"wheels"`
	}
	if err := json.Unmarshal([]byte(evalRes.Result.Value), &domState); err != nil {
		t.Fatalf("unmarshal domState (%s): %v", evalRes.Result.Value, err)
	}
	t.Logf("real Chromium 1920x1080 DOM state: %+v", domState)
	if domState.Val != "你好世界1920" {
		t.Fatalf("DOM input value = %q, want %q", domState.Val, "你好世界1920")
	}
	if len(domState.Clicks) == 0 || domState.Clicks[0][0] != 960 || domState.Clicks[0][1] != 540 {
		t.Fatalf("DOM clicks = %v, want [960 540]", domState.Clicks)
	}
	if domState.Wheels < 1 {
		t.Fatalf("DOM wheel events = %d, want >= 1", domState.Wheels)
	}
	if err := browSess.RequestResync(ctx); err != nil {
		t.Fatalf("browSess.RequestResync: %v", err)
	}
}
