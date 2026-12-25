package docker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/jpeg"
	"io"
	"math"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/shell-echo/sandbox/instance"
)

const (
	maxScreencastFrameBytes = 2 << 20 // 2 MiB hard ceiling on one JPEG screencast frame
	browserKeepalivePeriod  = 200 * time.Millisecond
)

// SlotBrowserLiveOptions configures a native CDP browser live session
// (Page.startScreencast -> VP8 IVF + persistent CDP Input).
type SlotBrowserLiveOptions struct {
	CDPPort        int
	TargetID       string
	Width          int
	Height         int
	MaxFPS         int
	MaxBitrateKbps int
}

func normalizeBrowserLiveOptions(opts SlotBrowserLiveOptions) (SlotBrowserLiveOptions, error) {
	out := opts
	if out.CDPPort == 0 {
		out.CDPPort = defaultFrameCDPPort
	}
	if out.CDPPort < 1024 || out.CDPPort > 65535 {
		return SlotBrowserLiveOptions{}, fmt.Errorf("%w: invalid CDP port %d", instance.ErrInvalidSpec, out.CDPPort)
	}
	if out.TargetID != "" && !validTargetIDPattern.MatchString(out.TargetID) {
		return SlotBrowserLiveOptions{}, fmt.Errorf("%w: invalid browser target_id", instance.ErrInvalidSpec)
	}
	if out.Width <= 0 {
		out.Width = defaultLiveVideoWidth
	}
	if out.Height <= 0 {
		out.Height = defaultLiveVideoHeight
	}
	if out.MaxFPS <= 0 {
		out.MaxFPS = defaultLiveVideoFPS
	}
	if out.MaxBitrateKbps <= 0 {
		out.MaxBitrateKbps = defaultLiveVideoBitrateKbps
	}
	out.Width = max(minLiveVideoWidth, min(out.Width, maxLiveVideoWidth)) &^ 1
	out.Height = max(minLiveVideoHeight, min(out.Height, maxLiveVideoHeight)) &^ 1
	out.MaxFPS = max(minLiveVideoFPS, min(out.MaxFPS, maxLiveVideoFPS))
	out.MaxBitrateKbps = max(minLiveVideoBitrateKbps, min(out.MaxBitrateKbps, maxLiveVideoBitrateKbps))
	return out, nil
}

// BrowserLiveSession binds a single persistent CDP WebSocket and a VP8 IVF
// encoder pipeline for low-latency product-browser-live.v1 viewing & control.
type BrowserLiveSession struct {
	cdp         *cdpLiveClient
	encoder     io.Closer
	videoStream io.ReadCloser

	sourceW atomic.Int32
	sourceH atomic.Int32

	inputMu       sync.Mutex
	lastX         int
	lastY         int
	buttonsMask   int
	modifiersMask int

	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
}

// VideoStream returns the IVF VP8 video stream consumed by the WebRTC track pump.
func (s *BrowserLiveSession) VideoStream() io.ReadCloser {
	return s.videoStream
}

// SourceSize returns the latest observed browser CSS viewport dimensions.
func (s *BrowserLiveSession) SourceSize() (int, int) {
	return int(s.sourceW.Load()), int(s.sourceH.Load())
}

// RequestResync captures a fresh JPEG keyframe from Chromium and pushes it into
// the VP8 encoder immediately.
func (s *BrowserLiveSession) RequestResync(ctx context.Context) error {
	if s == nil || s.cdp == nil {
		return errors.New("browser live session is closed")
	}
	w, h, err := s.cdp.captureAndQueueFrame(ctx)
	if err == nil && w > 0 && h > 0 {
		s.sourceW.Store(int32(w))
		s.sourceH.Store(int32(h))
	}
	return err
}

// Close immediately stops screencast, terminates the VP8 encoder, and closes
// the persistent CDP WebSocket + container socat process.
func (s *BrowserLiveSession) Close() error {
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		var errs []error
		if s.cdp != nil {
			if err := s.cdp.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if s.videoStream != nil {
			if err := s.videoStream.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if s.encoder != nil {
			if err := s.encoder.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

// DispatchInput translates a closed, validated SlotLiveInputAction into native
// CDP Input.dispatchMouseEvent / Input.dispatchKeyEvent / Input.insertText
// calls over the persistent CDP WebSocket (zero docker exec forks).
func (s *BrowserLiveSession) DispatchInput(ctx context.Context, action SlotLiveInputAction) error {
	if s == nil || s.cdp == nil {
		return errors.New("browser live session is closed")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	s.inputMu.Lock()
	defer s.inputMu.Unlock()

	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	switch action.Kind {
	case "pointer":
		if action.X < 0 || action.X > 4096 || action.Y < 0 || action.Y > 4096 {
			return fmt.Errorf("%w: pointer coordinates out of bounds", instance.ErrInvalidSpec)
		}
		s.lastX = action.X
		s.lastY = action.Y
		btnName, btnBit := mapCDPMouseButton(action.Button)
		switch action.Event {
		case "move":
			return s.cdp.callNoResult(callCtx, "Input.dispatchMouseEvent", map[string]any{
				"type":      "mouseMoved",
				"x":         action.X,
				"y":         action.Y,
				"button":    "none",
				"buttons":   s.buttonsMask,
				"modifiers": s.modifiersMask,
			})
		case "down":
			s.buttonsMask |= btnBit
			if err := s.cdp.callNoResult(callCtx, "Input.dispatchMouseEvent", map[string]any{
				"type":      "mouseMoved",
				"x":         action.X,
				"y":         action.Y,
				"button":    "none",
				"buttons":   s.buttonsMask,
				"modifiers": s.modifiersMask,
			}); err != nil {
				return err
			}
			return s.cdp.callNoResult(callCtx, "Input.dispatchMouseEvent", map[string]any{
				"type":       "mousePressed",
				"x":          action.X,
				"y":          action.Y,
				"button":     btnName,
				"buttons":    s.buttonsMask,
				"clickCount": 1,
				"modifiers":  s.modifiersMask,
			})
		case "up":
			s.buttonsMask &^= btnBit
			return s.cdp.callNoResult(callCtx, "Input.dispatchMouseEvent", map[string]any{
				"type":       "mouseReleased",
				"x":          action.X,
				"y":          action.Y,
				"button":     btnName,
				"buttons":    s.buttonsMask,
				"clickCount": 1,
				"modifiers":  s.modifiersMask,
			})
		case "click", "double_click":
			clicks := 1
			if action.Event == "double_click" {
				clicks = 2
			}
			if err := s.cdp.callNoResult(callCtx, "Input.dispatchMouseEvent", map[string]any{
				"type":      "mouseMoved",
				"x":         action.X,
				"y":         action.Y,
				"button":    "none",
				"buttons":   s.buttonsMask,
				"modifiers": s.modifiersMask,
			}); err != nil {
				return err
			}
			for c := 1; c <= clicks; c++ {
				if err := s.cdp.callNoResult(callCtx, "Input.dispatchMouseEvent", map[string]any{
					"type":       "mousePressed",
					"x":          action.X,
					"y":          action.Y,
					"button":     btnName,
					"buttons":    s.buttonsMask | btnBit,
					"clickCount": c,
					"modifiers":  s.modifiersMask,
				}); err != nil {
					return err
				}
				if err := s.cdp.callNoResult(callCtx, "Input.dispatchMouseEvent", map[string]any{
					"type":       "mouseReleased",
					"x":          action.X,
					"y":          action.Y,
					"button":     btnName,
					"buttons":    s.buttonsMask,
					"clickCount": c,
					"modifiers":  s.modifiersMask,
				}); err != nil {
					return err
				}
			}
			return nil
		default:
			return fmt.Errorf("%w: unsupported pointer event %q", instance.ErrInvalidSpec, action.Event)
		}

	case "wheel":
		if action.DeltaX == 0 && action.DeltaY == 0 {
			return fmt.Errorf("%w: wheel delta is zero", instance.ErrInvalidSpec)
		}
		x, y := s.lastX, s.lastY
		if action.HasCoords {
			if action.X < 0 || action.X > 4096 || action.Y < 0 || action.Y > 4096 {
				return fmt.Errorf("%w: wheel coordinates out of bounds", instance.ErrInvalidSpec)
			}
			x, y = action.X, action.Y
			s.lastX, s.lastY = x, y
		}
		dx := max(-2400, min(action.DeltaX, 2400))
		dy := max(-2400, min(action.DeltaY, 2400))
		return s.cdp.callNoResult(callCtx, "Input.dispatchMouseEvent", map[string]any{
			"type":      "mouseWheel",
			"x":         x,
			"y":         y,
			"deltaX":    dx,
			"deltaY":    dy,
			"modifiers": s.modifiersMask,
		})

	case "keyboard":
		spec, err := resolveCDPKeySpec(action.Key, action.Modifiers)
		if err != nil {
			return err
		}
		effMods := s.modifiersMask | spec.modifiers
		switch action.Event {
		case "key_down", "down":
			if spec.selfModifierBit != 0 {
				s.modifiersMask |= spec.selfModifierBit
				effMods = s.modifiersMask
			}
			return s.dispatchCDPKeyEvent(callCtx, "down", spec, effMods)
		case "key_up", "up":
			if spec.selfModifierBit != 0 {
				s.modifiersMask &^= spec.selfModifierBit
				effMods = s.modifiersMask
			}
			return s.dispatchCDPKeyEvent(callCtx, "up", spec, effMods)
		case "press", "":
			if err := s.dispatchCDPKeyEvent(callCtx, "down", spec, effMods); err != nil {
				return err
			}
			return s.dispatchCDPKeyEvent(callCtx, "up", spec, effMods)
		default:
			return fmt.Errorf("%w: unsupported keyboard event %q", instance.ErrInvalidSpec, action.Event)
		}

	case "text":
		if action.Event != "" && action.Event != "insert_text" && action.Event != "type" {
			return fmt.Errorf("%w: unsupported text event %q", instance.ErrInvalidSpec, action.Event)
		}
		if err := validateLiveTextInput(action.Text); err != nil {
			return err
		}
		return s.cdp.callNoResult(callCtx, "Input.insertText", map[string]any{
			"text": action.Text,
		})

	default:
		return fmt.Errorf("%w: unsupported browser input kind %q", instance.ErrInvalidSpec, action.Kind)
	}
}

func (s *BrowserLiveSession) dispatchCDPKeyEvent(ctx context.Context, phase string, spec cdpKeySpec, modifiers int) error {
	params := map[string]any{
		"key":                   spec.key,
		"code":                  spec.code,
		"windowsVirtualKeyCode": spec.virtualKeyCode,
		"nativeVirtualKeyCode":  spec.virtualKeyCode,
		"modifiers":             modifiers,
	}
	if phase == "up" {
		params["type"] = "keyUp"
		return s.cdp.callNoResult(ctx, "Input.dispatchKeyEvent", params)
	}
	// When no Ctrl/Alt/Meta shortcut modifier is held and key carries printable text
	// (or Enter/Tab), send "keyDown" with "text" so HTML inputs receive characters cleanly.
	hasShortcutMod := (modifiers & (cdpModAlt | cdpModCtrl | cdpModMeta)) != 0
	if !hasShortcutMod && spec.text != "" {
		params["type"] = "keyDown"
		params["text"] = spec.text
		params["unmodifiedText"] = spec.text
	} else {
		params["type"] = "rawKeyDown"
	}
	return s.cdp.callNoResult(ctx, "Input.dispatchKeyEvent", params)
}

// OpenComposableSlotBrowserLiveSession opens a unified native CDP live session
// against a running browser or CDP-enabled full slot container (zero exposed
// ports; uses container-local socat + CDP Page.startScreencast -> VP8 IVF and
// direct CDP Input over the same persistent WebSocket).
func (d *Driver) OpenComposableSlotBrowserLiveSession(
	ctx context.Context,
	slotID, resourceKind string,
	opts SlotBrowserLiveOptions,
) (*BrowserLiveSession, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return nil, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return nil, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	norm, err := normalizeBrowserLiveOptions(opts)
	if err != nil {
		return nil, err
	}
	runner, ok := d.engine.(directInteractiveExecEngine)
	if !ok {
		return nil, ErrLiveMediaUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, err
	}
	if !info.running {
		return nil, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}

	// 1. Discover active CDP page target via short-lived /json/list over socat.
	discCtx, discCancel := context.WithTimeout(ctx, 5*time.Second)
	listClient, closeList := newCDPHTTPClient(runner, info.id, norm.CDPPort, 5*time.Second)
	targets, err := listCDPTargets(discCtx, listClient, norm.CDPPort)
	closeList()
	discCancel()
	if err != nil {
		return nil, err
	}
	target, err := selectCDPPageTarget(targets, norm.CDPPort, norm.TargetID)
	if err != nil {
		return nil, err
	}

	// 2. Dial persistent CDP WebSocket over container-local socat wrapped with
	// binaryExecWatchdogScript (stays open for session lifetime, dies on Close).
	sessCtx, sessCancel := context.WithCancel(context.Background())
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				sessCancel()
			case <-sessCtx.Done():
			}
		}()
	}

	dialPersistentCDP := func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		// Run socat directly with STDIO attached so WebSocket frames flow cleanly
		// and socat exits immediately on stdin EOF when Close() closes the pipe.
		cmd := []string{"/usr/bin/socat", "STDIO", fmt.Sprintf("TCP:127.0.0.1:%d", norm.CDPPort)}
		proc, pErr := runner.startDirectInteractiveExec(dialCtx, info.id, "", cmd, nil)
		if pErr != nil {
			return nil, pErr
		}
		return newExecNetConn(proc), nil
	}
	wsTransport := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       dialPersistentCDP,
	}
	wsHTTPClient := &http.Client{
		Transport: wsTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	dialCtx, dialCancel := context.WithTimeout(sessCtx, 5*time.Second)
	wsConn, _, err := websocket.Dial(dialCtx, target.WebSocketDebuggerURL, &websocket.DialOptions{
		HTTPClient: wsHTTPClient,
	})
	dialCancel()
	if err != nil {
		sessCancel()
		wsTransport.CloseIdleConnections()
		return nil, fmt.Errorf("%w: failed to dial persistent browser CDP target", ErrFrameSurfaceUnavailable)
	}
	wsConn.SetReadLimit(int64(maxScreencastFrameBytes)*4/3 + 512*1024)

	session := &BrowserLiveSession{
		cancel: sessCancel,
	}
	cdp := newCDPLiveClient(sessCtx, wsConn, func(w, h int) {
		if w > 0 && h > 0 {
			session.sourceW.Store(int32(w))
			session.sourceH.Store(int32(h))
		}
	})
	session.cdp = cdp

	// 3. Query initial browser viewport metrics AND capture one immediate
	// screenshot so static pages (e.g. about:blank) emit a valid VP8 keyframe
	// immediately and source dimensions match the exact rendered pixel grid
	// (including any vertical scrollbar width, e.g. 1920x1080 rather than 1905x1080).
	initCtx, initCancel := context.WithTimeout(sessCtx, 4*time.Second)
	srcW, srcH := cdp.queryViewportSize(initCtx)
	if shotW, shotH, shotErr := cdp.captureAndQueueFrame(initCtx); shotErr == nil && shotW > 0 && shotH > 0 {
		srcW, srcH = shotW, shotH
	}
	if srcW <= 0 || srcH <= 0 {
		srcW, srcH = norm.Width, norm.Height
	}
	session.sourceW.Store(int32(srcW))
	session.sourceH.Store(int32(srcH))

	// 4. Start VP8 IVF encoder (container /usr/bin/ffmpeg preferred; falls back to
	// host ffmpeg only when container lacks ffmpeg, e.g. locked browser image).
	encIn, encOut, encCloser, err := startBrowserVP8Encoder(sessCtx, runner, info.id, norm)
	if err != nil {
		initCancel()
		_ = cdp.Close()
		sessCancel()
		return nil, err
	}
	session.encoder = encCloser
	session.videoStream = encOut

	// 5. Start CDP Page.startScreencast at the negotiated video dimensions.
	if err := cdp.callNoResult(initCtx, "Page.startScreencast", map[string]any{
		"format":        "jpeg",
		"quality":       80,
		"maxWidth":      norm.Width,
		"maxHeight":     norm.Height,
		"everyNthFrame": 1,
	}); err != nil {
		initCancel()
		_ = session.Close()
		return nil, fmt.Errorf("%w: Page.startScreencast failed: %v", ErrFrameSurfaceUnavailable, err)
	}
	initCancel()

	// 6. Pump incoming CDP JPEG frames (+ steady target-FPS keepalive repeats so
	// ffmpeg emits VP8 keyframes every ~1s and WebRTC renders immediately on connect).
	go pumpCDPFramesToEncoder(sessCtx, cdp.done, cdp.frames, encIn, norm.MaxFPS)

	return session, nil
}

func startBrowserVP8Encoder(
	ctx context.Context,
	runner directInteractiveExecEngine,
	containerID string,
	opts SlotBrowserLiveOptions,
) (io.WriteCloser, io.ReadCloser, io.Closer, error) {
	ffmpegArgs := []string{
		"-hide_banner",
		"-loglevel", "error",
		"-filter_threads", "1",
		"-f", "image2pipe",
		"-vcodec", "mjpeg",
		"-framerate", strconv.Itoa(opts.MaxFPS),
		"-i", "pipe:0",
		"-vf", fmt.Sprintf("scale=w=%d:h=%d:force_original_aspect_ratio=decrease,pad=ceil(iw/2)*2:ceil(ih/2)*2", opts.Width, opts.Height),
		"-pix_fmt", "yuv420p",
		"-c:v", "libvpx",
		"-threads", "2",
		"-deadline", "realtime",
		"-cpu-used", "8",
		"-error-resilient", "1",
		"-g", strconv.Itoa(opts.MaxFPS),
		"-b:v", fmt.Sprintf("%dk", opts.MaxBitrateKbps),
		"-f", "ivf",
		"pipe:1",
	}

	// Prefer container-side /usr/bin/ffmpeg (keeps encoding inside container cgroup/seccomp).
	// Check quickly whether /usr/bin/ffmpeg exists in container if binaryExecEngine is available.
	hasContainerFFmpeg := true
	if binRunner, ok := runner.(binaryExecEngine); ok {
		chkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, _, exitCode, chkErr := binRunner.execBinary(chkCtx, containerID, "", []string{"/bin/sh", "-c", "test -x /usr/bin/ffmpeg"}, nil, 256, 256)
		cancel()
		if chkErr != nil || exitCode != 0 {
			hasContainerFFmpeg = false
		}
	}

	if hasContainerFFmpeg {
		// Run ffmpeg directly with pipe:0 attached to stdin; closing stdin
		// immediately signals EOF so ffmpeg flushes and exits cleanly.
		cmd := append([]string{"/usr/bin/ffmpeg"}, ffmpegArgs...)
		proc, err := runner.startDirectInteractiveExec(ctx, containerID, "", cmd, nil)
		if err == nil {
			go func() {
				_, _ = io.Copy(io.Discard, proc.Stderr())
			}()
			st := &slotVideoExecStream{proc: proc}
			return proc.Stdin(), st, st, nil
		}
	}

	// Fallback for locked browser images without container ffmpeg: use host ffmpeg if installed.
	hostFFmpeg, lookErr := exec.LookPath("ffmpeg")
	if lookErr != nil {
		return nil, nil, nil, fmt.Errorf("%w: neither container /usr/bin/ffmpeg nor host ffmpeg is available for browser VP8 encoding", ErrLiveMediaUnsupported)
	}
	cmd := exec.CommandContext(ctx, hostFFmpeg, ffmpegArgs...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, nil, nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, nil, nil, fmt.Errorf("start host ffmpeg browser encoder: %w", err)
	}
	closer := &hostFFmpegCloser{cmd: cmd, stdin: stdin, stdout: stdout}
	return stdin, stdout, closer, nil
}

type hostFFmpegCloser struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	once   sync.Once
}

func (h *hostFFmpegCloser) Close() error {
	h.once.Do(func() {
		_ = h.stdin.Close()
		_ = h.stdout.Close()
		if h.cmd.Process != nil {
			_ = h.cmd.Process.Kill()
		}
		_ = h.cmd.Wait()
	})
	return nil
}

func pumpCDPFramesToEncoder(ctx context.Context, done <-chan struct{}, frames <-chan []byte, dst io.WriteCloser, targetFPS int) {
	defer func() { _ = dst.Close() }()
	period := time.Second / time.Duration(max(5, targetFPS))
	if period > browserKeepalivePeriod {
		period = browserKeepalivePeriod
	}
	ticker := time.NewTicker(period)
	defer ticker.Stop()

	var lastFrame []byte
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case frame, ok := <-frames:
			if !ok {
				return
			}
			if !isValidJPEGFrame(frame) {
				continue
			}
			if lastFrame == nil {
				// Feed the very first frame twice so ffmpeg flushes the IVF header
				// and first VP8 keyframe immediately without waiting for frame 2.
				if _, err := dst.Write(frame); err != nil {
					return
				}
			}
			lastFrame = frame
			if _, err := dst.Write(frame); err != nil {
				return
			}
		case <-ticker.C:
			if len(lastFrame) > 0 {
				if _, err := dst.Write(lastFrame); err != nil {
					return
				}
			}
		}
	}
}

func isValidJPEGFrame(b []byte) bool {
	return len(b) >= 4 && len(b) <= maxScreencastFrameBytes && b[0] == 0xff && b[1] == 0xd8
}

// cdpLiveClient multiplexes concurrent CDP JSON-RPC commands and asynchronous
// Page.screencastFrame notifications over one persistent WebSocket connection.
type cdpLiveClient struct {
	ctx        context.Context
	cancel     context.CancelFunc
	conn       *websocket.Conn
	onViewport func(w, h int)

	writeMu sync.Mutex
	nextID  atomic.Int64

	pendMu  sync.Mutex
	pending map[int64]chan cdpCallResult

	frames    chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

type cdpCallResult struct {
	result json.RawMessage
	err    error
}

func newCDPLiveClient(parent context.Context, conn *websocket.Conn, onViewport func(w, h int)) *cdpLiveClient {
	ctx, cancel := context.WithCancel(parent)
	c := &cdpLiveClient{
		ctx:        ctx,
		cancel:     cancel,
		conn:       conn,
		onViewport: onViewport,
		pending:    make(map[int64]chan cdpCallResult),
		frames:     make(chan []byte, 1),
		done:       make(chan struct{}),
	}
	go c.readLoop()
	return c
}

func (c *cdpLiveClient) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		_ = c.conn.CloseNow()
	})
	return nil
}

func (c *cdpLiveClient) call(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	ch := make(chan cdpCallResult, 1)

	c.pendMu.Lock()
	select {
	case <-c.done:
		c.pendMu.Unlock()
		return nil, errors.New("cdp connection closed")
	default:
		c.pending[id] = ch
	}
	c.pendMu.Unlock()

	defer func() {
		c.pendMu.Lock()
		delete(c.pending, id)
		c.pendMu.Unlock()
	}()

	req := map[string]any{
		"id":     id,
		"method": method,
	}
	if params != nil {
		req["params"] = params
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	c.writeMu.Lock()
	wErr := c.conn.Write(ctx, websocket.MessageText, payload)
	c.writeMu.Unlock()
	if wErr != nil {
		return nil, wErr
	}

	select {
	case res := <-ch:
		return res.result, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, errors.New("cdp connection closed")
	}
}

func (c *cdpLiveClient) callNoResult(ctx context.Context, method string, params map[string]any) error {
	_, err := c.call(ctx, method, params)
	return err
}

func (c *cdpLiveClient) queryViewportSize(ctx context.Context) (int, int) {
	raw, err := c.call(ctx, "Page.getLayoutMetrics", nil)
	if err != nil {
		return 0, 0
	}
	var metrics struct {
		CSSLayoutViewport struct {
			ClientWidth  float64 `json:"clientWidth"`
			ClientHeight float64 `json:"clientHeight"`
		} `json:"cssLayoutViewport"`
		LayoutViewport struct {
			ClientWidth  float64 `json:"clientWidth"`
			ClientHeight float64 `json:"clientHeight"`
		} `json:"layoutViewport"`
	}
	if json.Unmarshal(raw, &metrics) != nil {
		return 0, 0
	}
	w := metrics.CSSLayoutViewport.ClientWidth
	h := metrics.CSSLayoutViewport.ClientHeight
	if w <= 0 || h <= 0 {
		w = metrics.LayoutViewport.ClientWidth
		h = metrics.LayoutViewport.ClientHeight
	}
	return int(math.Round(w)), int(math.Round(h))
}

func (c *cdpLiveClient) captureAndQueueFrame(ctx context.Context) (int, int, error) {
	raw, err := c.call(ctx, "Page.captureScreenshot", map[string]any{
		"format":      "jpeg",
		"quality":     80,
		"fromSurface": true,
	})
	if err != nil {
		return 0, 0, err
	}
	var shot struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &shot); err != nil || shot.Data == "" {
		return 0, 0, ErrFrameInvalidImage
	}
	if base64.StdEncoding.DecodedLen(len(shot.Data)) > maxScreencastFrameBytes+3 {
		return 0, 0, ErrFrameTooLarge
	}
	jpg, err := base64.StdEncoding.DecodeString(shot.Data)
	if err != nil || !isValidJPEGFrame(jpg) {
		return 0, 0, ErrFrameInvalidImage
	}
	var w, h int
	if cfg, decErr := jpeg.DecodeConfig(bytes.NewReader(jpg)); decErr == nil {
		w, h = cfg.Width, cfg.Height
	}
	c.enqueueLatestFrame(jpg)
	return w, h, nil
}

func (c *cdpLiveClient) enqueueLatestFrame(jpg []byte) {
	select {
	case <-c.done:
		return
	default:
	}
	select {
	case c.frames <- jpg:
	case <-c.done:
	default:
		select {
		case <-c.frames:
		default:
		}
		select {
		case c.frames <- jpg:
		case <-c.done:
		default:
		}
	}
}

func (c *cdpLiveClient) readLoop() {
	defer func() {
		close(c.done)
		c.pendMu.Lock()
		for id, ch := range c.pending {
			ch <- cdpCallResult{err: errors.New("cdp connection closed")}
			delete(c.pending, id)
		}
		c.pendMu.Unlock()
	}()

	for {
		msgType, raw, err := c.conn.Read(c.ctx)
		if err != nil {
			return
		}
		if msgType != websocket.MessageText {
			continue
		}
		var env struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &env) != nil {
			continue
		}

		if env.ID > 0 {
			c.pendMu.Lock()
			ch := c.pending[env.ID]
			delete(c.pending, env.ID)
			c.pendMu.Unlock()
			if ch != nil {
				if env.Error != nil {
					ch <- cdpCallResult{err: fmt.Errorf("cdp error %d: %s", env.Error.Code, env.Error.Message)}
				} else {
					ch <- cdpCallResult{result: env.Result}
				}
			}
			continue
		}

		if env.Method == "Page.screencastFrame" {
			var frameEv struct {
				Data      string `json:"data"`
				SessionID int    `json:"sessionId"`
				Metadata  struct {
					DeviceWidth  float64 `json:"deviceWidth"`
					DeviceHeight float64 `json:"deviceHeight"`
				} `json:"metadata"`
			}
			if json.Unmarshal(env.Params, &frameEv) != nil {
				continue
			}
			if frameEv.Metadata.DeviceWidth > 0 && frameEv.Metadata.DeviceHeight > 0 && c.onViewport != nil {
				c.onViewport(int(math.Round(frameEv.Metadata.DeviceWidth)), int(math.Round(frameEv.Metadata.DeviceHeight)))
			}
			if frameEv.Data != "" && base64.StdEncoding.DecodedLen(len(frameEv.Data)) <= maxScreencastFrameBytes+3 {
				if jpg, decErr := base64.StdEncoding.DecodeString(frameEv.Data); decErr == nil && isValidJPEGFrame(jpg) {
					c.enqueueLatestFrame(jpg)
				}
			}
			// Acknowledge screencast frame asynchronously so Chromium keeps streaming.
			if frameEv.SessionID > 0 {
				ackID := c.nextID.Add(1)
				ackPayload, _ := json.Marshal(map[string]any{
					"id":     ackID,
					"method": "Page.screencastFrameAck",
					"params": map[string]any{"sessionId": frameEv.SessionID},
				})
				go func(payload []byte) {
					ackCtx, cancel := context.WithTimeout(c.ctx, time.Second)
					defer cancel()
					c.writeMu.Lock()
					_ = c.conn.Write(ackCtx, websocket.MessageText, payload)
					c.writeMu.Unlock()
				}(ackPayload)
			}
		}
	}
}

const (
	cdpModAlt   = 1
	cdpModCtrl  = 2
	cdpModMeta  = 4
	cdpModShift = 8
)

func mapCDPMouseButton(button int) (name string, bit int) {
	switch button {
	case 1:
		return "middle", 4
	case 2:
		return "right", 2
	default:
		return "left", 1
	}
}

type cdpKeySpec struct {
	key             string
	code            string
	text            string
	virtualKeyCode  int
	modifiers       int
	selfModifierBit int
}

var namedCDPKeys = map[string]cdpKeySpec{
	"Enter":      {key: "Enter", code: "Enter", text: "\r", virtualKeyCode: 13},
	"Return":     {key: "Enter", code: "Enter", text: "\r", virtualKeyCode: 13},
	"Backspace":  {key: "Backspace", code: "Backspace", virtualKeyCode: 8},
	"BackSpace":  {key: "Backspace", code: "Backspace", virtualKeyCode: 8},
	"Tab":        {key: "Tab", code: "Tab", text: "\t", virtualKeyCode: 9},
	"Escape":     {key: "Escape", code: "Escape", virtualKeyCode: 27},
	"Esc":        {key: "Escape", code: "Escape", virtualKeyCode: 27},
	" ":          {key: " ", code: "Space", text: " ", virtualKeyCode: 32},
	"Space":      {key: " ", code: "Space", text: " ", virtualKeyCode: 32},
	"space":      {key: " ", code: "Space", text: " ", virtualKeyCode: 32},
	"Delete":     {key: "Delete", code: "Delete", virtualKeyCode: 46},
	"Insert":     {key: "Insert", code: "Insert", virtualKeyCode: 45},
	"Home":       {key: "Home", code: "Home", virtualKeyCode: 36},
	"End":        {key: "End", code: "End", virtualKeyCode: 35},
	"PageUp":     {key: "PageUp", code: "PageUp", virtualKeyCode: 33},
	"Page_Up":    {key: "PageUp", code: "PageUp", virtualKeyCode: 33},
	"PageDown":   {key: "PageDown", code: "PageDown", virtualKeyCode: 34},
	"Page_Down":  {key: "PageDown", code: "PageDown", virtualKeyCode: 34},
	"ArrowLeft":  {key: "ArrowLeft", code: "ArrowLeft", virtualKeyCode: 37},
	"Left":       {key: "ArrowLeft", code: "ArrowLeft", virtualKeyCode: 37},
	"ArrowUp":    {key: "ArrowUp", code: "ArrowUp", virtualKeyCode: 38},
	"Up":         {key: "ArrowUp", code: "ArrowUp", virtualKeyCode: 38},
	"ArrowRight": {key: "ArrowRight", code: "ArrowRight", virtualKeyCode: 39},
	"Right":      {key: "ArrowRight", code: "ArrowRight", virtualKeyCode: 39},
	"ArrowDown":  {key: "ArrowDown", code: "ArrowDown", virtualKeyCode: 40},
	"Down":       {key: "ArrowDown", code: "ArrowDown", virtualKeyCode: 40},
	"Control":    {key: "Control", code: "ControlLeft", virtualKeyCode: 17, selfModifierBit: cdpModCtrl},
	"Control_L":  {key: "Control", code: "ControlLeft", virtualKeyCode: 17, selfModifierBit: cdpModCtrl},
	"Shift":      {key: "Shift", code: "ShiftLeft", virtualKeyCode: 16, selfModifierBit: cdpModShift},
	"Shift_L":    {key: "Shift", code: "ShiftLeft", virtualKeyCode: 16, selfModifierBit: cdpModShift},
	"Alt":        {key: "Alt", code: "AltLeft", virtualKeyCode: 18, selfModifierBit: cdpModAlt},
	"Alt_L":      {key: "Alt", code: "AltLeft", virtualKeyCode: 18, selfModifierBit: cdpModAlt},
	"Meta":       {key: "Meta", code: "MetaLeft", virtualKeyCode: 91, selfModifierBit: cdpModMeta},
	"Super_L":    {key: "Meta", code: "MetaLeft", virtualKeyCode: 91, selfModifierBit: cdpModMeta},
	"CapsLock":   {key: "CapsLock", code: "CapsLock", virtualKeyCode: 20},
	"F1":         {key: "F1", code: "F1", virtualKeyCode: 112},
	"F2":         {key: "F2", code: "F2", virtualKeyCode: 113},
	"F3":         {key: "F3", code: "F3", virtualKeyCode: 114},
	"F4":         {key: "F4", code: "F4", virtualKeyCode: 115},
	"F5":         {key: "F5", code: "F5", virtualKeyCode: 116},
	"F6":         {key: "F6", code: "F6", virtualKeyCode: 117},
	"F7":         {key: "F7", code: "F7", virtualKeyCode: 118},
	"F8":         {key: "F8", code: "F8", virtualKeyCode: 119},
	"F9":         {key: "F9", code: "F9", virtualKeyCode: 120},
	"F10":        {key: "F10", code: "F10", virtualKeyCode: 121},
	"F11":        {key: "F11", code: "F11", virtualKeyCode: 122},
	"F12":        {key: "F12", code: "F12", virtualKeyCode: 123},
}

func mapCDPModifierBit(mod string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(mod)) {
	case "alt", "option":
		return cdpModAlt, true
	case "ctrl", "control":
		return cdpModCtrl, true
	case "meta", "super", "cmd", "command", "os":
		return cdpModMeta, true
	case "shift":
		return cdpModShift, true
	default:
		return 0, false
	}
}

func resolveCDPKeySpec(rawKey string, modifiers []string) (cdpKeySpec, error) {
	if rawKey == "" || len(rawKey) > 64 {
		return cdpKeySpec{}, fmt.Errorf("%w: invalid keyboard key %q", instance.ErrInvalidSpec, rawKey)
	}
	var modBits int
	for _, m := range modifiers {
		b, ok := mapCDPModifierBit(m)
		if !ok {
			return cdpKeySpec{}, fmt.Errorf("%w: unsupported keyboard modifier %q", instance.ErrInvalidSpec, m)
		}
		modBits |= b
	}

	// Support explicit chord syntax such as "Control+c" or "Ctrl+Shift+T".
	baseKey := rawKey
	if strings.Contains(rawKey, "+") && len(rawKey) > 1 {
		tokens := strings.Split(rawKey, "+")
		if len(tokens) > 5 {
			return cdpKeySpec{}, fmt.Errorf("%w: too many keys in chord %q", instance.ErrInvalidSpec, rawKey)
		}
		for i := 0; i < len(tokens)-1; i++ {
			b, ok := mapCDPModifierBit(tokens[i])
			if !ok {
				return cdpKeySpec{}, fmt.Errorf("%w: invalid modifier %q in chord", instance.ErrInvalidSpec, tokens[i])
			}
			modBits |= b
		}
		baseKey = tokens[len(tokens)-1]
		if baseKey == "" {
			return cdpKeySpec{}, fmt.Errorf("%w: empty key in chord %q", instance.ErrInvalidSpec, rawKey)
		}
	}

	if spec, ok := namedCDPKeys[baseKey]; ok {
		spec.modifiers = modBits
		return spec, nil
	}

	// Single printable ASCII character.
	if len(baseKey) == 1 && baseKey[0] >= 0x20 && baseKey[0] <= 0x7e {
		ch := baseKey[0]
		spec := cdpKeySpec{
			key:       baseKey,
			text:      baseKey,
			modifiers: modBits,
		}
		switch {
		case ch >= 'a' && ch <= 'z':
			upper := ch - 'a' + 'A'
			spec.code = "Key" + string(upper)
			spec.virtualKeyCode = int(upper)
		case ch >= 'A' && ch <= 'Z':
			spec.code = "Key" + string(ch)
			spec.virtualKeyCode = int(ch)
			spec.modifiers |= cdpModShift
		case ch >= '0' && ch <= '9':
			spec.code = "Digit" + string(ch)
			spec.virtualKeyCode = int(ch)
		default:
			spec.virtualKeyCode = int(ch)
		}
		return spec, nil
	}

	return cdpKeySpec{}, fmt.Errorf("%w: unsupported keyboard key %q", instance.ErrInvalidSpec, rawKey)
}
