//go:build integration

package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

func hasLocalDockerImage(t *testing.T, image string) bool {
	t.Helper()
	cmd := exec.Command("docker", "image", "inspect", image)
	return cmd.Run() == nil
}

func TestCaptureComposableSlotFrame_RealDockerDesktopAndBrowserSameSurface(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run against Docker Engine")
	}
	const testImage = "sandbox-full:local"
	if !hasLocalDockerImage(t, testImage) {
		t.Skipf("local Docker image %s not present; skipping real frame capture integration test", testImage)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	drv, err := New(ctx, Options{
		Host:                    os.Getenv("DOCKER_HOST"),
		Image:                   testImage,
		Namespace:               "it-frame-" + fmt.Sprint(time.Now().UnixNano()),
		ControllerID:            "it-frame-ctrl",
		PullPolicy:              PullNever,
		MemoryBytes:             512 << 20,
		NanoCPUs:                1_000_000_000,
		PidsLimit:               256,
		User:                    "1000:1000",
		Command:                 []string{"/bin/sh", "-c", "sleep 3600"},
		OperationTimeoutSeconds: 30,
		PullTimeoutSeconds:      60,
		StopTimeoutSeconds:      5,
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	defer drv.Close()

	slotID := fmt.Sprintf("slot-frame-it-%d", time.Now().UnixNano()%1_000_000)
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		_ = drv.StopAndRemoveComposableSlot(cleanCtx, slotID)
	})

	// Create a NetworkMode=none composable slot using sandbox-full:local.
	if err := drv.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:           slotID,
		WorkspaceKeyHash: "itframe01",
		SessionID:        "sess-it-frame",
		SlotGeneration:   1,
		CapabilityID:     "full",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000002",
		Image:            testImage,
		Command:          []string{"/usr/local/bin/sandbox-full-entrypoint"},
		Env:              []string{"DISPLAY=:99"},
		WorkingDirectory: "/tmp",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         2_000_000_000,
		PidsLimit:        512,
		Tmpfs: map[string]string{
			"/tmp":           "rw,nosuid,nodev,size=256m,mode=1777",
			"/tmp/.X11-unix": "rw,nosuid,nodev,size=16m,mode=1777",
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	// Start Xvfb :99 and loopback headless Chromium CDP 127.0.0.1:9222 inside the
	// running slot container (detached from exec stdio so exec returns immediately).
	launchRes, err := drv.ExecComposableSlot(ctx, slotID, ResourceKindComposableSlot, instance.ExecRequest{
		Command: `nohup Xvfb :99 -screen 0 1280x720x24 -nolisten tcp >/tmp/xvfb.log 2>&1 </dev/null &
nohup /headless-shell/headless-shell --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run --no-default-browser-check --user-data-dir=/tmp/cdp-profile --remote-debugging-address=127.0.0.1 --remote-debugging-port=9222 "data:text/html,<html><body style='margin:0;background:%23204080;color:white;font-size:48px'>INITIAL</body></html>" >/tmp/chrome.log 2>&1 </dev/null &
sleep 1`,
	})
	if err != nil || launchRes.ExitCode != 0 {
		t.Fatalf("launch Xvfb/Chromium inside slot failed: err=%v exit=%d stderr=%s", err, launchRes.ExitCode, launchRes.Stderr)
	}

	// Wait for Xvfb :99 and Chromium CDP 127.0.0.1:9222 to come up inside the slot.
	readyDeadline := time.Now().Add(25 * time.Second)
	var desktopReady, cdpReady bool
	for time.Now().Before(readyDeadline) && (!desktopReady || !cdpReady) {
		if !desktopReady {
			if _, err := drv.CaptureComposableSlotFrame(ctx, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
				Adapter:  "desktop",
				Surface:  FrameSurfaceDesktopDisplay,
				Format:   FrameFormatPNG,
				MaxWidth: 640,
				Timeout:  5 * time.Second,
			}); err == nil {
				desktopReady = true
			}
		}
		if !cdpReady {
			if _, err := drv.CaptureComposableSlotFrame(ctx, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
				Adapter:  "cdp",
				Surface:  FrameSurfaceBrowserPage,
				Format:   FrameFormatPNG,
				MaxWidth: 640,
				Timeout:  5 * time.Second,
			}); err == nil {
				cdpReady = true
			}
		}
		if !desktopReady || !cdpReady {
			time.Sleep(300 * time.Millisecond)
		}
	}
	if !desktopReady {
		t.Fatal("Xvfb :99 desktop_display did not become capturable in time")
	}
	if !cdpReady {
		t.Fatal("Chromium 127.0.0.1:9222 browser_page did not become capturable in time")
	}

	// 1. Desktop X11 PNG + WebP capture with downscale (1280 -> 640) and zero files left on disk.
	deskPNG, err := drv.CaptureComposableSlotFrame(ctx, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "desktop",
		Surface:  FrameSurfaceDesktopDisplay,
		Format:   FrameFormatPNG,
		MaxWidth: 640,
	})
	if err != nil {
		t.Fatalf("desktop PNG capture: %v", err)
	}
	if deskPNG.Width != 640 || deskPNG.Height != 360 || deskPNG.ContentType != "image/png" {
		t.Fatalf("unexpected desktop PNG result: %dx%d ct=%s len=%d", deskPNG.Width, deskPNG.Height, deskPNG.ContentType, len(deskPNG.Data))
	}
	deskWebP, err := drv.CaptureComposableSlotFrame(ctx, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "desktop",
		Surface:  FrameSurfaceDesktopDisplay,
		Format:   FrameFormatWebP,
		MaxWidth: 640,
	})
	if err != nil {
		t.Fatalf("desktop WebP capture: %v", err)
	}
	if deskWebP.Width != 640 || deskWebP.Height != 360 || deskWebP.ContentType != "image/webp" {
		t.Fatalf("unexpected desktop WebP result: %dx%d ct=%s len=%d", deskWebP.Width, deskWebP.Height, deskWebP.ContentType, len(deskWebP.Data))
	}

	// 2. Browser CDP capture BEFORE exec mutation.
	brBefore, err := drv.CaptureComposableSlotFrame(ctx, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "cdp",
		Surface:  FrameSurfaceBrowserPage,
		Format:   FrameFormatPNG,
		MaxWidth: 800,
	})
	if err != nil {
		t.Fatalf("browser PNG capture before mutation: %v", err)
	}
	if brBefore.TargetID == "" || brBefore.Width == 0 || brBefore.Height == 0 {
		t.Fatalf("unexpected browser capture before mutation: %+v", brBefore)
	}
	imgBefore, err := png.Decode(bytes.NewReader(brBefore.Data))
	if err != nil {
		t.Fatalf("decode browser PNG before: %v", err)
	}

	// 3. Mutate the browser page inside the SAME slot via ExecComposableSlot
	// (opening a bright red page on the shared 127.0.0.1:9222 Chromium instance).
	execRes, err := drv.ExecComposableSlot(ctx, slotID, ResourceKindComposableSlot, instance.ExecRequest{
		Command: `curl -sS -X PUT "http://127.0.0.1:9222/json/new?data:text/html,%3Cbody%20style%3Dbackground:red%3EMUTATED%3C/body%3E"`,
	})
	if err != nil || execRes.ExitCode != 0 {
		t.Fatalf("exec CDP mutation failed: err=%v exit=%d stderr=%s", err, execRes.ExitCode, execRes.Stderr)
	}
	var newTab struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(execRes.Stdout), &newTab); err != nil || newTab.ID == "" {
		t.Fatalf("parse new CDP tab id from %q: %v", execRes.Stdout, err)
	}
	time.Sleep(500 * time.Millisecond)

	// Capture the newly opened tab explicitly by target_id and verify pixels changed
	// (proving /exec and /frame observe the exact same Chromium instance).
	brAfter, err := drv.CaptureComposableSlotFrame(ctx, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "cdp",
		Surface:  FrameSurfaceBrowserPage,
		Format:   FrameFormatPNG,
		MaxWidth: 800,
		TargetID: newTab.ID,
	})
	if err != nil {
		t.Fatalf("browser PNG capture after mutation: %v", err)
	}
	if brAfter.TargetID != newTab.ID {
		t.Fatalf("expected target_id=%q, got %q", newTab.ID, brAfter.TargetID)
	}
	imgAfter, err := png.Decode(bytes.NewReader(brAfter.Data))
	if err != nil {
		t.Fatalf("decode browser PNG after: %v", err)
	}
	r1, _, b1, _ := imgBefore.At(10, 10).RGBA()
	r2, _, b2, _ := imgAfter.At(10, 10).RGBA()
	if !(b1 > r1 && r2 > b2) {
		t.Fatalf("expected shared browser surface color shift from blue (%d,%d) to red (%d,%d)", r1>>8, b1>>8, r2>>8, b2>>8)
	}

	// Browser WebP capture on the same target.
	brWebP, err := drv.CaptureComposableSlotFrame(ctx, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "cdp",
		Surface:  FrameSurfaceBrowserPage,
		Format:   FrameFormatWebP,
		MaxWidth: 800,
		TargetID: newTab.ID,
	})
	if err != nil {
		t.Fatalf("browser WebP capture: %v", err)
	}
	if brWebP.ContentType != "image/webp" || len(brWebP.Data) == 0 {
		t.Fatalf("unexpected browser WebP capture: ct=%s len=%d", brWebP.ContentType, len(brWebP.Data))
	}

	// Non-existent target_id must fail closed with ErrFrameTargetNotFound.
	if _, err := drv.CaptureComposableSlotFrame(ctx, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "cdp",
		Surface:  FrameSurfaceBrowserPage,
		Format:   FrameFormatPNG,
		TargetID: "nonexistent-target-123",
	}); !errors.Is(err, ErrFrameTargetNotFound) {
		t.Fatalf("expected ErrFrameTargetNotFound, got %v", err)
	}

	// Exercise: (a) an explicitly cancelled CDP capture, (b) an explicitly cancelled
	// desktop capture, and (c) an ErrFrameTooLarge desktop capture abort, then verify
	// zero lingering ffmpeg/socat/cat watchdog helper processes remain in the container.
	cancelCDP, cancelCDPFn := context.WithTimeout(ctx, 1*time.Millisecond)
	_, _ = drv.CaptureComposableSlotFrame(cancelCDP, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "cdp",
		Surface:  FrameSurfaceBrowserPage,
		Format:   FrameFormatPNG,
		MaxWidth: 800,
		Timeout:  2 * time.Second,
	})
	cancelCDPFn()

	cancelDesk, cancelDeskFn := context.WithTimeout(ctx, 1*time.Millisecond)
	_, _ = drv.CaptureComposableSlotFrame(cancelDesk, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "desktop",
		Surface:  FrameSurfaceDesktopDisplay,
		Format:   FrameFormatPNG,
		MaxWidth: 1280,
		Timeout:  2 * time.Second,
	})
	cancelDeskFn()

	// Force ErrFrameTooLarge on desktop PNG capture (1280x720 PNG > 4096 bytes when
	// capturing non-trivial output, or verify clean error & process cleanup).
	_, _ = drv.CaptureComposableSlotFrame(ctx, slotID, ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "desktop",
		Surface:  FrameSurfaceDesktopDisplay,
		Format:   FrameFormatPNG,
		MaxWidth: 1280,
		MaxBytes: 4096,
	})
	time.Sleep(500 * time.Millisecond)

	procCheck, err := drv.ExecComposableSlot(ctx, slotID, ResourceKindComposableSlot, instance.ExecRequest{
		Command: `ps -eo comm= | grep -E '^(ffmpeg|socat|cat)$' || true`,
	})
	if err != nil {
		t.Fatalf("check container processes for leaked helpers: %v", err)
	}
	if strings.TrimSpace(procCheck.Stdout) != "" {
		t.Fatalf("expected zero lingering ffmpeg/socat/cat processes after capture & cancellation, found: %q", strings.TrimSpace(procCheck.Stdout))
	}

	// Verify zero screenshot files were created inside /tmp.
	checkTmp, err := drv.ExecComposableSlot(ctx, slotID, ResourceKindComposableSlot, instance.ExecRequest{
		Command: `find /tmp -maxdepth 2 \( -name '*.png' -o -name '*.webp' \)`,
	})
	if err != nil {
		t.Fatalf("check /tmp for leaked screenshots: %v", err)
	}
	if strings.TrimSpace(checkTmp.Stdout) != "" {
		t.Fatalf("expected zero screenshot files persisted in container /tmp, found: %s", checkTmp.Stdout)
	}
	_ = http.StatusOK
}
