package docker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/shell-echo/sandbox/instance"
)

func TestBuildXdotoolArgvAndNormalizeLiveVideoOptions(t *testing.T) {
	opts, err := normalizeSlotVideoOptions(SlotVideoOptions{
		Display:        ":99",
		Width:          1281,
		Height:         721,
		MaxFPS:         60,
		MaxBitrateKbps: 9000,
	})
	if err != nil {
		t.Fatalf("normalizeSlotVideoOptions: %v", err)
	}
	if opts.Width != 1280 || opts.Height != 720 || opts.MaxFPS != 30 || opts.MaxBitrateKbps != 4000 {
		t.Fatalf("unexpected clamped video opts: %+v", opts)
	}
	if _, err := normalizeSlotVideoOptions(SlotVideoOptions{Display: ":99;id"}); err == nil {
		t.Fatal("expected shell metacharacter display to be rejected")
	}

	argv, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "pointer", Event: "click", HasCoords: true, X: 100, Y: 200, Button: 2})
	if err != nil {
		t.Fatalf("pointer click argv: %v", err)
	}
	if len(argv) != 7 || argv[0] != "/usr/bin/xdotool" || argv[6] != "3" {
		t.Fatalf("unexpected pointer argv: %v", argv)
	}

	// Wheel with optional coordinates positions cursor before scrolling.
	wheelArgv, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "wheel", HasCoords: true, X: 320, Y: 240, DeltaY: 120})
	if err != nil {
		t.Fatalf("wheel argv with coords: %v", err)
	}
	if len(wheelArgv) != 7 || wheelArgv[1] != "mousemove" || wheelArgv[6] != "5" {
		t.Fatalf("unexpected wheel argv: %v", wheelArgv)
	}
	wheelNoCoord, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "wheel", DeltaY: -120})
	if err != nil || len(wheelNoCoord) != 3 || wheelNoCoord[2] != "4" {
		t.Fatalf("unexpected wheel no-coord argv: %v, err=%v", wheelNoCoord, err)
	}

	// Canonical Web DOM KeyboardEvent.key -> X11 keysym mapping & chords.
	keyCases := []struct {
		key       string
		modifiers []string
		want      string
	}{
		{"Return", nil, "Return"},
		{"Enter", nil, "Return"},
		{"Backspace", nil, "BackSpace"},
		{"ArrowUp", nil, "Up"},
		{"ArrowDown", nil, "Down"},
		{"ArrowLeft", nil, "Left"},
		{"ArrowRight", nil, "Right"},
		{" ", nil, "space"},
		{"/", nil, "slash"},
		{"Control+c", nil, "ctrl+c"},
		{"t", []string{"Control", "Shift"}, "ctrl+shift+t"},
		{"Shift+Enter", nil, "shift+Return"},
	}
	for _, tc := range keyCases {
		keyArgv, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "keyboard", Event: "press", Key: tc.key, Modifiers: tc.modifiers})
		if err != nil {
			t.Fatalf("keyboard %q (%v): %v", tc.key, tc.modifiers, err)
		}
		if len(keyArgv) != 4 || keyArgv[2] != "--" || keyArgv[3] != tc.want {
			t.Fatalf("keyboard %q (%v) = %v, want key %q", tc.key, tc.modifiers, keyArgv, tc.want)
		}
	}

	// UTF-8 / CJK text input validation & stdin formatting.
	stdinCmd, err := formatXdotoolStdinCommands(SlotLiveInputAction{
		Kind:  "text",
		Event: "insert_text",
		Text:  "你好 \"世界\"\n第2行\tEnd",
	})
	if err != nil {
		t.Fatalf("formatXdotoolStdinCommands text: %v", err)
	}
	wantLines := []string{
		`type --delay 0 --clearmodifiers "你好 \"世界\""`,
		`key Return`,
		`type --delay 0 --clearmodifiers "第2行"`,
		`key Tab`,
		`type --delay 0 --clearmodifiers "End"`,
	}
	if strings.TrimSpace(stdinCmd) != strings.Join(wantLines, "\n") {
		t.Fatalf("unexpected xdotool stdin text commands:\ngot:\n%s\nwant:\n%s", stdinCmd, strings.Join(wantLines, "\n"))
	}

	// Security rejections.
	if _, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "keyboard", Event: "press", Key: "Return;rm -rf /"}); err == nil {
		t.Fatal("expected unsafe keysym to be rejected")
	}
	if _, err := buildXdotoolArgv(SlotLiveInputAction{Kind: "pointer", Event: "move", X: -1, Y: 10}); err == nil {
		t.Fatal("expected negative pointer coordinate to be rejected")
	}
	if _, err := formatXdotoolStdinCommands(SlotLiveInputAction{Kind: "text", Text: "bad\x00nul"}); err == nil {
		t.Fatal("expected NUL byte in text to be rejected")
	}
	if _, err := formatXdotoolStdinCommands(SlotLiveInputAction{Kind: "text", Text: strings.Repeat("a", maxLiveTextInputBytes+1)}); err == nil {
		t.Fatal("expected oversized text payload to be rejected")
	}
	if _, err := formatXdotoolStdinCommands(SlotLiveInputAction{Kind: "text", Text: string([]byte{0xff, 0xfe})}); err == nil {
		t.Fatal("expected invalid UTF-8 text payload to be rejected")
	}
}

func TestParseX11DisplayDimensions(t *testing.T) {
	xrandrOut := "Screen 0: minimum 1 x 1, current 1920 x 1080, maximum 4096 x 4096\n"
	if w, h, ok := parseX11DisplayDimensions(xrandrOut); !ok || w != 1920 || h != 1080 {
		t.Fatalf("parse xrandr = (%d,%d,%v), want (1920,1080,true)", w, h, ok)
	}
	xdpyOut := "screen #0:\n  dimensions:    1600x900 pixels (423x238 millimeters)\n"
	if w, h, ok := parseX11DisplayDimensions(xdpyOut); !ok || w != 1600 || h != 900 {
		t.Fatalf("parse xdpyinfo = (%d,%d,%v), want (1600,900,true)", w, h, ok)
	}
}

type fakeInteractiveProc struct {
	mu     sync.Mutex
	stdin  bytes.Buffer
	closed bool
}

func (p *fakeInteractiveProc) Stdin() io.WriteCloser {
	return &lockedBufferWriter{mu: &p.mu, buf: &p.stdin}
}
func (p *fakeInteractiveProc) Stdout() io.Reader  { return bytes.NewReader(nil) }
func (p *fakeInteractiveProc) Stderr() io.Reader  { return bytes.NewReader(nil) }
func (p *fakeInteractiveProc) Wait() (int, error) { return 0, nil }
func (p *fakeInteractiveProc) Close() error {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	return nil
}

type lockedBufferWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedBufferWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *lockedBufferWriter) Close() error { return nil }

var _ instance.InteractiveExecProcess = (*fakeInteractiveProc)(nil)

func TestDesktopInputSessionPersistentDispatchAndClose(t *testing.T) {
	proc := &fakeInteractiveProc{}
	sess := &DesktopInputSession{proc: proc}

	ctx := context.Background()
	if err := sess.Dispatch(ctx, SlotLiveInputAction{Kind: "pointer", Event: "move", HasCoords: true, X: 960, Y: 540}); err != nil {
		t.Fatalf("Dispatch move: %v", err)
	}
	if err := sess.Dispatch(ctx, SlotLiveInputAction{Kind: "wheel", HasCoords: true, X: 960, Y: 540, DeltaY: 100}); err != nil {
		t.Fatalf("Dispatch wheel: %v", err)
	}
	if err := sess.Dispatch(ctx, SlotLiveInputAction{Kind: "keyboard", Event: "press", Key: "Control+c"}); err != nil {
		t.Fatalf("Dispatch keyboard: %v", err)
	}
	if err := sess.Dispatch(ctx, SlotLiveInputAction{Kind: "text", Event: "insert_text", Text: "你好"}); err != nil {
		t.Fatalf("Dispatch text: %v", err)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sess.Dispatch(ctx, SlotLiveInputAction{Kind: "pointer", Event: "move", HasCoords: true, X: 1, Y: 1}); err == nil {
		t.Fatal("expected Dispatch after Close to fail")
	}

	proc.mu.Lock()
	got := proc.stdin.String()
	closed := proc.closed
	proc.mu.Unlock()
	if !closed {
		t.Fatal("expected underlying interactive exec process closed")
	}
	for _, want := range []string{"mousemove 960 540", "mousemove 960 540 click 5", "key ctrl+c", `type --delay 0 --clearmodifiers "你好"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected stdin command %q in:\n%s", want, got)
		}
	}
}

func TestBrowserLiveSessionCDPInputScreencastAndViewportTracking(t *testing.T) {
	type cdpCall struct {
		Method string
		Params map[string]any
	}
	var (
		mu    sync.Mutex
		calls []cdpCall
	)
	ackCh := make(chan int, 4)

	// Minimal valid JPEG SOI + EOI bytes.
	minimalJPEG := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9}
	jpegB64 := base64.StdEncoding.EncodeToString(minimalJPEG)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				ID     int64          `json:"id"`
				Method string         `json:"method"`
				Params map[string]any `json:"params"`
			}
			if json.Unmarshal(raw, &req) != nil {
				continue
			}
			mu.Lock()
			calls = append(calls, cdpCall{Method: req.Method, Params: req.Params})
			mu.Unlock()

			if req.Method == "Page.screencastFrameAck" {
				if sid, ok := req.Params["sessionId"].(float64); ok {
					ackCh <- int(sid)
				}
				continue
			}

			result := map[string]any{}
			if req.Method == "Page.captureScreenshot" {
				result["data"] = jpegB64
			}
			respBytes, _ := json.Marshal(map[string]any{
				"id":     req.ID,
				"result": result,
			})
			_ = conn.Write(r.Context(), websocket.MessageText, respBytes)

			// Emit one screencastFrame right after Page.startScreencast to verify viewport tracking & ACK.
			if req.Method == "Page.startScreencast" {
				evBytes, _ := json.Marshal(map[string]any{
					"method": "Page.screencastFrame",
					"params": map[string]any{
						"data":      jpegB64,
						"sessionId": 42,
						"metadata": map[string]any{
							"deviceWidth":  1920,
							"deviceHeight": 1080,
						},
					},
				})
				_ = conn.Write(r.Context(), websocket.MessageText, evBytes)
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial mock CDP: %v", err)
	}

	sess := &BrowserLiveSession{cancel: cancel}
	cdp := newCDPLiveClient(ctx, wsConn, func(w, h int) {
		sess.sourceW.Store(int32(w))
		sess.sourceH.Store(int32(h))
	})
	sess.cdp = cdp
	defer func() { _ = sess.Close() }()

	if err := cdp.callNoResult(ctx, "Page.startScreencast", map[string]any{"format": "jpeg"}); err != nil {
		t.Fatalf("Page.startScreencast: %v", err)
	}
	select {
	case sid := <-ackCh:
		if sid != 42 {
			t.Fatalf("screencast ack sessionId = %d, want 42", sid)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Page.screencastFrameAck")
	}
	if sw, sh := sess.SourceSize(); sw != 1920 || sh != 1080 {
		t.Fatalf("SourceSize = (%d,%d), want (1920,1080)", sw, sh)
	}

	// Dispatch pointer drag, wheel with coords, Control+a keyboard chord, and Chinese insertText.
	actions := []SlotLiveInputAction{
		{Kind: "pointer", Event: "down", HasCoords: true, X: 100, Y: 200, Button: 0},
		{Kind: "pointer", Event: "move", HasCoords: true, X: 300, Y: 400},
		{Kind: "pointer", Event: "up", HasCoords: true, X: 300, Y: 400, Button: 0},
		{Kind: "wheel", HasCoords: true, X: 500, Y: 600, DeltaX: 0, DeltaY: 240},
		{Kind: "keyboard", Event: "press", Key: "Control+a"},
		{Kind: "text", Event: "insert_text", Text: "你好世界"},
	}
	for _, act := range actions {
		if err := sess.DispatchInput(ctx, act); err != nil {
			t.Fatalf("DispatchInput(%+v): %v", act, err)
		}
	}
	if err := sess.RequestResync(ctx); err != nil {
		t.Fatalf("RequestResync: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	var sawDragMoveWithBtn, sawWheel, sawCtrlA, sawInsertText, sawResync bool
	for _, c := range calls {
		switch c.Method {
		case "Input.dispatchMouseEvent":
			if c.Params["type"] == "mouseMoved" && c.Params["x"] == float64(300) && c.Params["buttons"] == float64(1) {
				sawDragMoveWithBtn = true
			}
			if c.Params["type"] == "mouseWheel" && c.Params["x"] == float64(500) && c.Params["deltaY"] == float64(240) {
				sawWheel = true
			}
		case "Input.dispatchKeyEvent":
			if c.Params["type"] == "rawKeyDown" && c.Params["key"] == "a" && c.Params["modifiers"] == float64(cdpModCtrl) {
				sawCtrlA = true
			}
		case "Input.insertText":
			if c.Params["text"] == "你好世界" {
				sawInsertText = true
			}
		case "Page.captureScreenshot":
			sawResync = true
		}
	}
	if !sawDragMoveWithBtn || !sawWheel || !sawCtrlA || !sawInsertText || !sawResync {
		t.Fatalf("missing expected CDP calls: drag=%v wheel=%v ctrlA=%v text=%v resync=%v",
			sawDragMoveWithBtn, sawWheel, sawCtrlA, sawInsertText, sawResync)
	}
}
