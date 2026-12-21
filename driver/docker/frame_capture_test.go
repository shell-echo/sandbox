package docker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/shell-echo/sandbox/instance"
)

func makeTestPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x % 256), G: uint8(y % 256), B: 128, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func makeTestWebPVP8X(w, h int) []byte {
	// Minimal structurally valid RIFF/WEBP VP8X payload (30 bytes total).
	out := make([]byte, 30)
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(out)-8))
	copy(out[8:12], "WEBP")
	copy(out[12:16], "VP8X")
	binary.LittleEndian.PutUint32(out[16:20], 10)
	// Payload bytes 20..29: flags(4) + width-1(3 LE) + height-1(3 LE).
	wm1 := w - 1
	hm1 := h - 1
	out[24] = byte(wm1)
	out[25] = byte(wm1 >> 8)
	out[26] = byte(wm1 >> 16)
	out[27] = byte(hm1)
	out[28] = byte(hm1 >> 8)
	out[29] = byte(hm1 >> 16)
	return out
}

func TestValidateCapturedImage(t *testing.T) {
	pngBytes := makeTestPNG(t, 320, 180)
	w, h, err := validateCapturedImage(pngBytes, FrameFormatPNG, 1280, DefaultFrameMaxBytes)
	if err != nil {
		t.Fatalf("valid png failed: %v", err)
	}
	if w != 320 || h != 180 {
		t.Fatalf("unexpected png dims %dx%d", w, h)
	}

	// Truncated PNG (missing IEND) must be rejected.
	if _, _, err := validateCapturedImage(pngBytes[:len(pngBytes)-6], FrameFormatPNG, 1280, DefaultFrameMaxBytes); !errors.Is(err, ErrFrameInvalidImage) {
		t.Fatalf("expected ErrFrameInvalidImage for truncated png, got %v", err)
	}

	// PNG exceeding maxWidth must be rejected.
	if _, _, err := validateCapturedImage(pngBytes, FrameFormatPNG, 200, DefaultFrameMaxBytes); !errors.Is(err, ErrFrameInvalidImage) {
		t.Fatalf("expected ErrFrameInvalidImage for oversized width, got %v", err)
	}

	// PNG exceeding maxBytes must return ErrFrameTooLarge.
	if _, _, err := validateCapturedImage(pngBytes, FrameFormatPNG, 1280, len(pngBytes)-1); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	// Valid WebP VP8X (including width > 256 to exercise multi-byte LE decoding).
	webpBytes := makeTestWebPVP8X(1280, 720)
	w, h, err = validateCapturedImage(webpBytes, FrameFormatWebP, 1280, DefaultFrameMaxBytes)
	if err != nil {
		t.Fatalf("valid webp failed: %v", err)
	}
	if w != 1280 || h != 720 {
		t.Fatalf("unexpected webp dims %dx%d", w, h)
	}

	// Truncated WebP must be rejected.
	if _, _, err := validateCapturedImage(webpBytes[:len(webpBytes)-2], FrameFormatWebP, 1280, DefaultFrameMaxBytes); !errors.Is(err, ErrFrameInvalidImage) {
		t.Fatalf("expected ErrFrameInvalidImage for truncated webp, got %v", err)
	}
}

func TestSelectCDPPageTarget(t *testing.T) {
	targets := []cdpTargetDescriptor{
		{ID: "blank-1", Type: "page", URL: "about:blank", WebSocketDebuggerURL: "ws://127.0.0.1:9222/devtools/page/blank-1"},
		{ID: "worker-1", Type: "service_worker", URL: "https://example.com/sw.js", WebSocketDebuggerURL: "ws://127.0.0.1:9222/devtools/page/worker-1"},
		{ID: "evil-1", Type: "page", URL: "https://evil.test", WebSocketDebuggerURL: "ws://169.254.169.254:9222/devtools/page/evil-1"},
		{ID: "page-real", Type: "page", URL: "https://app.internal/dashboard", WebSocketDebuggerURL: "ws://127.0.0.1:9222/devtools/page/page-real"},
	}

	got, err := selectCDPPageTarget(targets, 9222, "")
	if err != nil {
		t.Fatalf("selectCDPPageTarget auto failed: %v", err)
	}
	if got.ID != "page-real" {
		t.Fatalf("expected non-blank valid page-real, got %q", got.ID)
	}

	// Explicit target_id must bind deterministically.
	got, err = selectCDPPageTarget(targets, 9222, "blank-1")
	if err != nil || got.ID != "blank-1" {
		t.Fatalf("expected explicit blank-1, got %q err=%v", got.ID, err)
	}

	// Malicious non-loopback target must never be selectable even by explicit ID.
	if _, err := selectCDPPageTarget(targets, 9222, "evil-1"); !errors.Is(err, ErrFrameTargetNotFound) {
		t.Fatalf("expected ErrFrameTargetNotFound for non-loopback ws url, got %v", err)
	}
}

type fakeFrameEngine struct {
	*fakeEngine
	execBinaryFn  func(ctx context.Context, containerID, user string, cmd, env []string, maxStdout, maxStderr int) ([]byte, []byte, int, error)
	directExecFn  func(ctx context.Context, containerID, user string, cmd, env []string) (instance.InteractiveExecProcess, error)
	lastBinaryCmd []string
	lastBinaryEnv []string
	lastDirectCmd []string
}

func (f *fakeFrameEngine) execBinary(ctx context.Context, containerID, user string, cmd, env []string, maxStdout, maxStderr int) ([]byte, []byte, int, error) {
	f.lastBinaryCmd = append([]string(nil), cmd...)
	f.lastBinaryEnv = append([]string(nil), env...)
	return f.execBinaryFn(ctx, containerID, user, cmd, env, maxStdout, maxStderr)
}

func (f *fakeFrameEngine) startDirectInteractiveExec(ctx context.Context, containerID, user string, cmd, env []string) (instance.InteractiveExecProcess, error) {
	f.lastDirectCmd = append([]string(nil), cmd...)
	return f.directExecFn(ctx, containerID, user, cmd, env)
}

type connInteractiveProc struct {
	conn    net.Conn
	stderrR *io.PipeReader
	stderrW *io.PipeWriter
}

func (p *connInteractiveProc) Stdin() io.WriteCloser { return p.conn }
func (p *connInteractiveProc) Stdout() io.Reader     { return p.conn }
func (p *connInteractiveProc) Stderr() io.Reader     { return p.stderrR }
func (p *connInteractiveProc) Close() error {
	_ = p.stderrW.Close()
	_ = p.stderrR.Close()
	return p.conn.Close()
}

func newOwnedComposableSlotDriver(t *testing.T, slotID string, fe *fakeFrameEngine) *Driver {
	t.Helper()
	drv, err := newDriver(fe, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:           slotID,
		WorkspaceKeyHash: "a1b2c3d4",
		SessionID:        "sess-1",
		SlotGeneration:   1,
		CapabilityID:     "desktop",
		SpecDigest:       "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Image:            "sandbox/desktop:local",
		Command:          []string{"/usr/local/bin/desktop-runtime"},
		WorkingDirectory: "/mnt/user-data",
		User:             "1000:1000",
		MemoryBytes:      1 << 30,
		NanoCPUs:         1_000_000_000,
		PidsLimit:        256,
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}
	return drv
}

func TestCaptureComposableSlotFrame_DesktopLargePNGAndWebP(t *testing.T) {
	// Generate a >300 KiB noisy PNG to prove frame capture is NOT capped by
	// instance.MaxExecOutputBytes (256 KiB).
	largeImg := image.NewRGBA(image.Rect(0, 0, 640, 480))
	var seed uint32 = 123456789
	for i := 0; i < len(largeImg.Pix); i++ {
		seed ^= seed << 13
		seed ^= seed >> 17
		seed ^= seed << 5
		largeImg.Pix[i] = byte(seed)
	}
	var largeBuf bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.NoCompression}).Encode(&largeBuf, largeImg); err != nil {
		t.Fatalf("encode large png: %v", err)
	}
	largePNG := largeBuf.Bytes()
	if len(largePNG) <= instance.MaxExecOutputBytes {
		t.Fatalf("test fixture must exceed 256 KiB, got %d bytes", len(largePNG))
	}

	fe := &fakeFrameEngine{
		fakeEngine: newFakeEngine(),
		execBinaryFn: func(_ context.Context, _ string, _ string, cmd, _ []string, maxStdout, _ int) ([]byte, []byte, int, error) {
			if maxStdout <= instance.MaxExecOutputBytes {
				t.Fatalf("expected frame maxStdout > 256 KiB, got %d", maxStdout)
			}
			for _, arg := range cmd {
				if arg == "libwebp" {
					return makeTestWebPVP8X(640, 360), nil, 0, nil
				}
			}
			return largePNG, nil, 0, nil
		},
	}
	drv := newOwnedComposableSlotDriver(t, "slot-desk-1", fe)

	res, err := drv.CaptureComposableSlotFrame(context.Background(), "slot-desk-1", ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "desktop",
		Format:   FrameFormatPNG,
		MaxWidth: 1280,
	})
	if err != nil {
		t.Fatalf("desktop png capture failed: %v", err)
	}
	if res.ContentType != "image/png" || res.Surface != FrameSurfaceDesktopDisplay || res.Width != 640 || res.Height != 480 {
		t.Fatalf("unexpected desktop png result: %+v", res)
	}
	if len(res.Data) != len(largePNG) {
		t.Fatalf("expected full %d-byte png, got %d", len(largePNG), len(res.Data))
	}
	if len(fe.lastBinaryCmd) == 0 || fe.lastBinaryCmd[0] != "ffmpeg" {
		t.Fatalf("expected direct ffmpeg argv passed to execBinary, got %v", fe.lastBinaryCmd)
	}

	// Verify WebP path.
	webpRes, err := drv.CaptureComposableSlotFrame(context.Background(), "slot-desk-1", ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "desktop",
		Format:   FrameFormatWebP,
		MaxWidth: 1280,
	})
	if err != nil {
		t.Fatalf("desktop webp capture failed: %v", err)
	}
	if webpRes.ContentType != "image/webp" || webpRes.Width != 640 || webpRes.Height != 360 {
		t.Fatalf("unexpected desktop webp result: %+v", webpRes)
	}
}

func TestCaptureComposableSlotFrame_BrowserCDP(t *testing.T) {
	pngBytes := makeTestPNG(t, 800, 600)
	var gotClipScale float64

	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]cdpTargetDescriptor{
			{
				ID:                   "page-abc",
				Type:                 "page",
				URL:                  "https://example.org",
				WebSocketDebuggerURL: "ws://127.0.0.1:9222/devtools/page/page-abc",
			},
		})
	})
	mux.HandleFunc("/devtools/page/page-abc", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		for {
			_, raw, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var req struct {
				ID     int            `json:"id"`
				Method string         `json:"method"`
				Params map[string]any `json:"params"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return
			}
			var result any
			switch req.Method {
			case "Page.getLayoutMetrics":
				result = map[string]any{
					"cssLayoutViewport": map[string]any{"clientWidth": 1600, "clientHeight": 1200},
				}
			case "Page.captureScreenshot":
				if clip, ok := req.Params["clip"].(map[string]any); ok {
					if sc, ok := clip["scale"].(float64); ok {
						gotClipScale = sc
					}
				}
				result = map[string]any{
					"data": base64.StdEncoding.EncodeToString(pngBytes),
				}
			}
			resp, _ := json.Marshal(map[string]any{"id": req.ID, "result": result})
			_ = conn.Write(r.Context(), websocket.MessageText, resp)
		}
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	fe := &fakeFrameEngine{
		fakeEngine: newFakeEngine(),
		directExecFn: func(ctx context.Context, _, _ string, cmd, _ []string) (instance.InteractiveExecProcess, error) {
			if strings.Join(cmd, " ") != "/usr/bin/socat -T 10 STDIO TCP:127.0.0.1:9222" {
				t.Fatalf("unexpected cdp bridge cmd: %v", cmd)
			}
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			sr, sw := io.Pipe()
			return &connInteractiveProc{conn: c, stderrR: sr, stderrW: sw}, nil
		},
	}
	drv := newOwnedComposableSlotDriver(t, "slot-browser-1", fe)

	res, err := drv.CaptureComposableSlotFrame(context.Background(), "slot-browser-1", ResourceKindComposableSlot, SlotFrameCaptureRequest{
		Adapter:  "cdp",
		Format:   FrameFormatPNG,
		MaxWidth: 800,
	})
	if err != nil {
		t.Fatalf("browser cdp capture failed: %v", err)
	}
	if res.Surface != FrameSurfaceBrowserPage || res.TargetID != "page-abc" || res.Width != 800 || res.Height != 600 {
		t.Fatalf("unexpected browser capture result: %+v", res)
	}
	if gotClipScale != 0.5 {
		t.Fatalf("expected compositor downscale 0.5 for 1600->800, got %v", gotClipScale)
	}
}

func TestProbeComposableSlotFrameSurfaces_DesktopAndBrowserCDP(t *testing.T) {
	mux := http.NewServeMux()
	targets := []cdpTargetDescriptor{}
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(targets)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	desktopExit := 1
	fe := &fakeFrameEngine{
		fakeEngine: newFakeEngine(),
		execBinaryFn: func(_ context.Context, _ string, _ string, cmd, _ []string, _, _ int) ([]byte, []byte, int, error) {
			if len(cmd) == 0 || cmd[0] != "ffmpeg" {
				t.Fatalf("unexpected desktop probe cmd: %v", cmd)
			}
			if desktopExit != 0 {
				return nil, []byte("cannot open display :99"), desktopExit, nil
			}
			return nil, nil, 0, nil
		},
		directExecFn: func(ctx context.Context, _, _ string, cmd, _ []string) (instance.InteractiveExecProcess, error) {
			if strings.Join(cmd, " ") != "/usr/bin/socat -T 3 STDIO TCP:127.0.0.1:9222" {
				t.Fatalf("unexpected cdp probe cmd: %v", cmd)
			}
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			sr, sw := io.Pipe()
			return &connInteractiveProc{conn: c, stderrR: sr, stderrW: sw}, nil
		},
	}
	drv := newOwnedComposableSlotDriver(t, "slot-probe-1", fe)

	// 1. Desktop probe fails with ErrFrameSurfaceUnavailable until X11 is live.
	if err := drv.ProbeComposableSlotFrameSurfaces(context.Background(), "slot-probe-1", ResourceKindComposableSlot, SlotFrameProbeRequest{
		Surfaces: []FrameSurface{FrameSurfaceDesktopDisplay},
	}); !errors.Is(err, ErrFrameSurfaceUnavailable) {
		t.Fatalf("expected ErrFrameSurfaceUnavailable for unready desktop, got %v", err)
	}
	desktopExit = 0
	if err := drv.ProbeComposableSlotFrameSurfaces(context.Background(), "slot-probe-1", ResourceKindComposableSlot, SlotFrameProbeRequest{
		Surfaces: []FrameSurface{FrameSurfaceDesktopDisplay},
	}); err != nil {
		t.Fatalf("expected ready desktop probe to succeed, got %v", err)
	}

	// 2. Browser CDP probe fails when /json/list has no valid page target, succeeds once a page exists.
	if err := drv.ProbeComposableSlotFrameSurfaces(context.Background(), "slot-probe-1", ResourceKindComposableSlot, SlotFrameProbeRequest{
		Surfaces: []FrameSurface{FrameSurfaceBrowserPage},
	}); !errors.Is(err, ErrFrameSurfaceUnavailable) {
		t.Fatalf("expected ErrFrameSurfaceUnavailable when CDP has no page targets, got %v", err)
	}
	targets = []cdpTargetDescriptor{
		{ID: "page-1", Type: "page", URL: "about:blank", WebSocketDebuggerURL: "ws://127.0.0.1:9222/devtools/page/page-1"},
	}
	if err := drv.ProbeComposableSlotFrameSurfaces(context.Background(), "slot-probe-1", ResourceKindComposableSlot, SlotFrameProbeRequest{
		Surfaces: []FrameSurface{FrameSurfaceDesktopDisplay, FrameSurfaceBrowserPage},
	}); err != nil {
		t.Fatalf("expected combined desktop+browser probe to succeed, got %v", err)
	}
}
