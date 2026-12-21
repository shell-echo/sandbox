package docker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/shell-echo/sandbox/instance"
)

const (
	// DefaultFrameMaxWidth is the default maximum width for captured slot keyframes.
	DefaultFrameMaxWidth = 1280
	// MinFrameMaxWidth is the minimum allowed width for captured slot keyframes.
	MinFrameMaxWidth = 64
	// HardFrameMaxWidth is the hard ceiling on width for captured slot keyframes.
	HardFrameMaxWidth = 1920
	// HardFrameMaxHeight is the hard ceiling on decoded image height to guard
	// against malformed or oversized graphics outputs.
	HardFrameMaxHeight = 4320
	// HardFrameMaxPixels bounds total decoded pixels per captured frame.
	HardFrameMaxPixels = HardFrameMaxWidth * HardFrameMaxHeight
	// DefaultFrameMaxBytes caps a single captured frame at 2 MiB (compatible
	// with strict 2 MiB HTTP response budgets on upstream callers).
	DefaultFrameMaxBytes = 2 << 20
	// HardFrameMaxBytes is the non-bypassable ceiling on captured frame payload size.
	HardFrameMaxBytes = 2 << 20
	// DefaultFrameCaptureTimeout bounds a single frame capture operation.
	DefaultFrameCaptureTimeout = 10 * time.Second
	// HardFrameCaptureTimeout is the maximum permitted capture timeout.
	HardFrameCaptureTimeout = 15 * time.Second

	defaultFrameDisplay   = ":99"
	defaultFrameCDPPort   = 9222
	maxCaptureStderrBytes = 8 << 10
	maxCDPListBytes       = 256 << 10
)

var (
	// ErrFrameCaptureUnsupported indicates the active Docker engine does not
	// support binary frame capture execution.
	ErrFrameCaptureUnsupported = errors.New("slot frame capture is not supported by the active docker engine")
	// ErrFrameSurfaceUnavailable indicates the target slot does not currently
	// expose a live graphical display or CDP page target.
	ErrFrameSurfaceUnavailable = errors.New("slot graphical display or browser page is not available")
	// ErrFrameTargetNotFound indicates an explicitly requested CDP target_id
	// does not exist on the running browser slot.
	ErrFrameTargetNotFound = errors.New("requested browser page target was not found")
	// ErrFrameTooLarge indicates the captured frame exceeded the configured byte ceiling.
	ErrFrameTooLarge = errors.New("captured frame exceeds maximum permitted byte size")
	// ErrFrameInvalidImage indicates the capture command did not produce a valid,
	// complete PNG or WebP image within dimension bounds.
	ErrFrameInvalidImage = errors.New("captured frame is not a valid image")
)

var (
	validDisplayPattern  = regexp.MustCompile(`^:[0-9]{1,3}(\.[0-9]{1,2})?$`)
	validTargetIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	pngSignature         = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
)

// FrameFormat selects the wire image encoding for slot keyframe capture.
type FrameFormat string

const (
	FrameFormatPNG  FrameFormat = "png"
	FrameFormatWebP FrameFormat = "webp"
)

// ContentType returns the HTTP Content-Type for f.
func (f FrameFormat) ContentType() string {
	switch f {
	case FrameFormatWebP:
		return "image/webp"
	default:
		return "image/png"
	}
}

// FrameSurface selects which graphical surface inside a slot to capture.
type FrameSurface string

const (
	FrameSurfaceAuto           FrameSurface = "auto"
	FrameSurfaceDesktopDisplay FrameSurface = "desktop_display"
	FrameSurfaceBrowserPage    FrameSurface = "browser_page"
)

// SlotFrameCaptureRequest describes a bounded, zero-disk-persistence single
// keyframe capture against a running composable slot container.
type SlotFrameCaptureRequest struct {
	Adapter              string
	Surface              FrameSurface
	AllowBrowserFallback bool
	Format               FrameFormat
	MaxWidth             int
	MaxBytes             int
	Timeout              time.Duration
	Display              string
	CDPPort              int
	TargetID             string
}

// SlotFrameCaptureResult holds the validated image bytes and metadata returned
// by a single slot keyframe capture.
type SlotFrameCaptureResult struct {
	Data        []byte
	Format      FrameFormat
	ContentType string
	Surface     FrameSurface
	Width       int
	Height      int
	TargetID    string
}

func (r *SlotFrameCaptureRequest) normalizeAndValidate() error {
	if r.Format == "" {
		r.Format = FrameFormatPNG
	}
	if r.Format != FrameFormatPNG && r.Format != FrameFormatWebP {
		return fmt.Errorf("%w: unsupported frame format %q", instance.ErrInvalidSpec, r.Format)
	}
	if r.Surface == "" {
		r.Surface = FrameSurfaceAuto
	}
	switch r.Surface {
	case FrameSurfaceAuto, FrameSurfaceDesktopDisplay, FrameSurfaceBrowserPage:
	default:
		return fmt.Errorf("%w: unsupported frame surface %q", instance.ErrInvalidSpec, r.Surface)
	}
	if r.MaxWidth == 0 {
		r.MaxWidth = DefaultFrameMaxWidth
	}
	if r.MaxWidth < MinFrameMaxWidth || r.MaxWidth > HardFrameMaxWidth {
		return fmt.Errorf("%w: max_width must be between %d and %d", instance.ErrInvalidSpec, MinFrameMaxWidth, HardFrameMaxWidth)
	}
	if r.MaxBytes == 0 {
		r.MaxBytes = DefaultFrameMaxBytes
	}
	if r.MaxBytes < 4096 || r.MaxBytes > HardFrameMaxBytes {
		return fmt.Errorf("%w: max_bytes must be between 4096 and %d", instance.ErrInvalidSpec, HardFrameMaxBytes)
	}
	if r.Timeout <= 0 {
		r.Timeout = DefaultFrameCaptureTimeout
	}
	if r.Timeout > HardFrameCaptureTimeout {
		r.Timeout = HardFrameCaptureTimeout
	}
	if r.Display == "" {
		r.Display = defaultFrameDisplay
	}
	if !validDisplayPattern.MatchString(r.Display) {
		return fmt.Errorf("%w: invalid X11 display identifier", instance.ErrInvalidSpec)
	}
	if r.CDPPort == 0 {
		r.CDPPort = defaultFrameCDPPort
	}
	if r.CDPPort < 1024 || r.CDPPort > 65535 {
		return fmt.Errorf("%w: invalid CDP port %d", instance.ErrInvalidSpec, r.CDPPort)
	}
	if r.TargetID != "" {
		if !validTargetIDPattern.MatchString(r.TargetID) {
			return fmt.Errorf("%w: invalid browser target_id", instance.ErrInvalidSpec)
		}
		if r.Surface == FrameSurfaceDesktopDisplay {
			return fmt.Errorf("%w: target_id is only valid for browser_page capture", instance.ErrInvalidSpec)
		}
	}
	return nil
}

// CaptureComposableSlotFrame captures a single bounded keyframe from the live
// display or CDP surface of an owned, running composable slot container without
// writing any temporary file inside the container or on the host.
func (d *Driver) CaptureComposableSlotFrame(
	ctx context.Context,
	slotID, resourceKind string,
	req SlotFrameCaptureRequest,
) (SlotFrameCaptureResult, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return SlotFrameCaptureResult{}, err
	}
	if err := req.normalizeAndValidate(); err != nil {
		return SlotFrameCaptureResult{}, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return SlotFrameCaptureResult{}, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}

	captureCtx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()

	info, err := d.inspectResourceByKind(captureCtx, slotID, resourceKind)
	if err != nil {
		return SlotFrameCaptureResult{}, err
	}
	if !info.running {
		return SlotFrameCaptureResult{}, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}

	surface := req.Surface
	if surface == FrameSurfaceAuto {
		switch {
		case req.TargetID != "":
			surface = FrameSurfaceBrowserPage
		case req.Adapter == "cdp":
			surface = FrameSurfaceBrowserPage
		default:
			surface = FrameSurfaceDesktopDisplay
		}
	}

	switch surface {
	case FrameSurfaceDesktopDisplay:
		res, err := d.captureDesktopDisplayFrame(captureCtx, info.id, req)
		if err != nil && req.Surface == FrameSurfaceAuto && req.AllowBrowserFallback && errors.Is(err, ErrFrameSurfaceUnavailable) {
			return d.captureBrowserPageFrame(captureCtx, info.id, req)
		}
		return res, err
	case FrameSurfaceBrowserPage:
		return d.captureBrowserPageFrame(captureCtx, info.id, req)
	default:
		return SlotFrameCaptureResult{}, fmt.Errorf("%w: unsupported frame surface %q", instance.ErrInvalidSpec, surface)
	}
}

func captureTimeoutSeconds(d time.Duration) int {
	sec := int((d + time.Second - 1) / time.Second)
	if sec < 1 {
		sec = 1
	}
	maxSec := int(HardFrameCaptureTimeout / time.Second)
	if sec > maxSec {
		sec = maxSec
	}
	return sec
}

func desktopFFmpegProbeArgs(display string) []string {
	return []string{
		"ffmpeg",
		"-hide_banner",
		"-loglevel", "error",
		"-nostdin",
		"-f", "x11grab",
		"-i", display,
		"-frames:v", "1",
		"-f", "null", "-",
	}
}

// SlotFrameProbeRequest describes a lightweight readiness probe for declared
// graphical surfaces inside a running composable slot container.
type SlotFrameProbeRequest struct {
	Surfaces []FrameSurface
	Display  string
	CDPPort  int
	Timeout  time.Duration
}

func (r *SlotFrameProbeRequest) normalizeAndValidate() error {
	if len(r.Surfaces) == 0 {
		return fmt.Errorf("%w: at least one frame surface is required for probe", instance.ErrInvalidSpec)
	}
	for _, s := range r.Surfaces {
		if s != FrameSurfaceDesktopDisplay && s != FrameSurfaceBrowserPage {
			return fmt.Errorf("%w: unsupported probe frame surface %q", instance.ErrInvalidSpec, s)
		}
	}
	if r.Display == "" {
		r.Display = defaultFrameDisplay
	}
	if !validDisplayPattern.MatchString(r.Display) {
		return fmt.Errorf("%w: invalid X11 display identifier", instance.ErrInvalidSpec)
	}
	if r.CDPPort == 0 {
		r.CDPPort = defaultFrameCDPPort
	}
	if r.CDPPort < 1024 || r.CDPPort > 65535 {
		return fmt.Errorf("%w: invalid CDP port %d", instance.ErrInvalidSpec, r.CDPPort)
	}
	if r.Timeout <= 0 {
		r.Timeout = 3 * time.Second
	}
	if r.Timeout > HardFrameCaptureTimeout {
		r.Timeout = HardFrameCaptureTimeout
	}
	return nil
}

// ProbeComposableSlotFrameSurfaces verifies that every declared graphical
// surface (X11 display via ffmpeg x11grab and/or Chromium CDP page target via
// loopback socat) is live inside the running composable slot container.
func (d *Driver) ProbeComposableSlotFrameSurfaces(
	ctx context.Context,
	slotID, resourceKind string,
	req SlotFrameProbeRequest,
) error {
	if err := instance.ValidateID(slotID); err != nil {
		return err
	}
	if err := req.normalizeAndValidate(); err != nil {
		return err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}

	probeCtx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()

	info, err := d.inspectResourceByKind(probeCtx, slotID, resourceKind)
	if err != nil {
		return err
	}
	if !info.running {
		return fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}

	for _, surface := range req.Surfaces {
		switch surface {
		case FrameSurfaceDesktopDisplay:
			if err := d.probeDesktopDisplaySurface(probeCtx, info.id, req.Display); err != nil {
				return err
			}
		case FrameSurfaceBrowserPage:
			if err := d.probeBrowserPageSurface(probeCtx, info.id, req.CDPPort, req.Timeout); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *Driver) probeDesktopDisplaySurface(ctx context.Context, containerID, display string) error {
	runner, ok := d.engine.(binaryExecEngine)
	if !ok {
		return ErrFrameCaptureUnsupported
	}
	_, stderr, exitCode, err := runner.execBinary(ctx, containerID, "", desktopFFmpegProbeArgs(display), []string{"DISPLAY=" + display}, 4096, maxCaptureStderrBytes)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrFrameSurfaceUnavailable, err)
	}
	if exitCode == 124 || exitCode == 137 || exitCode == 143 {
		return context.DeadlineExceeded
	}
	if exitCode != 0 {
		diag := strings.TrimSpace(string(stderr))
		if diag != "" {
			return fmt.Errorf("%w: graphical display %s is not ready", ErrFrameSurfaceUnavailable, display)
		}
		return fmt.Errorf("%w: graphical display %s probe exited with status %d", ErrFrameSurfaceUnavailable, display, exitCode)
	}
	return nil
}

func newCDPHTTPClient(runner directInteractiveExecEngine, containerID string, cdpPort int, timeout time.Duration) (*http.Client, func()) {
	timeoutSec := strconv.Itoa(captureTimeoutSeconds(timeout))
	dialCDP := func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		proc, err := runner.startDirectInteractiveExec(
			dialCtx,
			containerID,
			"",
			[]string{"/usr/bin/socat", "-T", timeoutSec, "STDIO", fmt.Sprintf("TCP:127.0.0.1:%d", cdpPort)},
			nil,
		)
		if err != nil {
			return nil, err
		}
		return newExecNetConn(proc), nil
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       dialCDP,
	}
	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return httpClient, transport.CloseIdleConnections
}

func listCDPTargets(ctx context.Context, httpClient *http.Client, cdpPort int) ([]cdpTargetDescriptor, error) {
	listURL := fmt.Sprintf("http://127.0.0.1:%d/json/list", cdpPort)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: browser CDP endpoint is not reachable", ErrFrameSurfaceUnavailable)
	}
	rawList, readErr := io.ReadAll(io.LimitReader(resp.Body, maxCDPListBytes+1))
	_ = resp.Body.Close()
	if readErr != nil || resp.StatusCode != http.StatusOK || len(rawList) > maxCDPListBytes {
		return nil, fmt.Errorf("%w: browser CDP target discovery failed", ErrFrameSurfaceUnavailable)
	}
	var targets []cdpTargetDescriptor
	if err := json.Unmarshal(rawList, &targets); err != nil {
		return nil, fmt.Errorf("%w: malformed CDP target list", ErrFrameSurfaceUnavailable)
	}
	return targets, nil
}

func (d *Driver) probeBrowserPageSurface(ctx context.Context, containerID string, cdpPort int, timeout time.Duration) error {
	runner, ok := d.engine.(directInteractiveExecEngine)
	if !ok {
		return ErrFrameCaptureUnsupported
	}
	httpClient, closeIdle := newCDPHTTPClient(runner, containerID, cdpPort, timeout)
	defer closeIdle()

	targets, err := listCDPTargets(ctx, httpClient, cdpPort)
	if err != nil {
		return err
	}
	if _, err := selectCDPPageTarget(targets, cdpPort, ""); err != nil {
		return err
	}
	return nil
}

func desktopFFmpegArgs(display string, format FrameFormat, maxWidth int) []string {
	scaleFilter := fmt.Sprintf("scale='min(%d,iw)':-2:flags=fast_bilinear", maxWidth)
	args := []string{
		"ffmpeg",
		"-hide_banner",
		"-loglevel", "error",
		"-nostdin",
		"-f", "x11grab",
		"-draw_mouse", "1",
		"-i", display,
		"-frames:v", "1",
		"-vf", scaleFilter,
		"-f", "image2pipe",
	}
	if format == FrameFormatWebP {
		args = append(args, "-vcodec", "libwebp", "-quality", "80", "-compression_level", "2", "pipe:1")
	} else {
		args = append(args, "-vcodec", "png", "-compression_level", "1", "pipe:1")
	}
	return args
}

func (d *Driver) captureDesktopDisplayFrame(ctx context.Context, containerID string, req SlotFrameCaptureRequest) (SlotFrameCaptureResult, error) {
	runner, ok := d.engine.(binaryExecEngine)
	if !ok {
		return SlotFrameCaptureResult{}, ErrFrameCaptureUnsupported
	}
	cmd := desktopFFmpegArgs(req.Display, req.Format, req.MaxWidth)
	env := []string{"DISPLAY=" + req.Display}

	stdout, stderr, exitCode, err := runner.execBinary(ctx, containerID, "", cmd, env, req.MaxBytes, maxCaptureStderrBytes)
	if err != nil {
		if errors.Is(err, ErrFrameTooLarge) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return SlotFrameCaptureResult{}, err
		}
		return SlotFrameCaptureResult{}, fmt.Errorf("%w: %v", ErrFrameSurfaceUnavailable, err)
	}
	if exitCode == 124 || exitCode == 137 || exitCode == 143 {
		return SlotFrameCaptureResult{}, context.DeadlineExceeded
	}
	if exitCode != 0 {
		diag := strings.ToLower(string(stderr))
		if strings.Contains(diag, "cannot open display") ||
			strings.Contains(diag, "could not open") ||
			strings.Contains(diag, "no such file") ||
			strings.Contains(diag, "unable to open") ||
			strings.Contains(diag, "x11grab") {
			return SlotFrameCaptureResult{}, fmt.Errorf("%w: graphical display %s is not active", ErrFrameSurfaceUnavailable, req.Display)
		}
		return SlotFrameCaptureResult{}, fmt.Errorf("%w: desktop frame capture exited with status %d", ErrFrameInvalidImage, exitCode)
	}

	w, h, err := validateCapturedImage(stdout, req.Format, req.MaxWidth, req.MaxBytes)
	if err != nil {
		return SlotFrameCaptureResult{}, err
	}
	return SlotFrameCaptureResult{
		Data:        stdout,
		Format:      req.Format,
		ContentType: req.Format.ContentType(),
		Surface:     FrameSurfaceDesktopDisplay,
		Width:       w,
		Height:      h,
	}, nil
}

type cdpTargetDescriptor struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

func (d *Driver) captureBrowserPageFrame(ctx context.Context, containerID string, req SlotFrameCaptureRequest) (SlotFrameCaptureResult, error) {
	runner, ok := d.engine.(directInteractiveExecEngine)
	if !ok {
		return SlotFrameCaptureResult{}, ErrFrameCaptureUnsupported
	}

	httpClient, closeIdle := newCDPHTTPClient(runner, containerID, req.CDPPort, req.Timeout)
	defer closeIdle()

	targets, err := listCDPTargets(ctx, httpClient, req.CDPPort)
	if err != nil {
		return SlotFrameCaptureResult{}, err
	}

	target, err := selectCDPPageTarget(targets, req.CDPPort, req.TargetID)
	if err != nil {
		return SlotFrameCaptureResult{}, err
	}

	wsConn, _, err := websocket.Dial(ctx, target.WebSocketDebuggerURL, &websocket.DialOptions{
		HTTPClient: httpClient,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return SlotFrameCaptureResult{}, err
		}
		return SlotFrameCaptureResult{}, fmt.Errorf("%w: failed to attach to browser page target", ErrFrameSurfaceUnavailable)
	}
	defer func() { _ = wsConn.CloseNow() }()

	// Base64 inflates binary payloads by ~4/3 plus JSON envelope overhead.
	wsReadLimit := int64(req.MaxBytes)*4/3 + 256*1024
	wsConn.SetReadLimit(wsReadLimit)

	// Query layout metrics so Chromium scales the screenshot inside its compositor
	// before PNG/WebP encoding whenever the CSS viewport exceeds req.MaxWidth.
	var captureParams map[string]any
	metricsRaw, metricsErr := sendCDPCommand(ctx, wsConn, 1, "Page.getLayoutMetrics", nil)
	if metricsErr == nil {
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
		if json.Unmarshal(metricsRaw, &metrics) == nil {
			vw := metrics.CSSLayoutViewport.ClientWidth
			vh := metrics.CSSLayoutViewport.ClientHeight
			if vw <= 0 || vh <= 0 {
				vw = metrics.LayoutViewport.ClientWidth
				vh = metrics.LayoutViewport.ClientHeight
			}
			if vw > 0 && vh > 0 {
				scale := 1.0
				if vw > float64(req.MaxWidth) {
					scale = float64(req.MaxWidth) / vw
				}
				captureParams = map[string]any{
					"format":      string(req.Format),
					"fromSurface": true,
					"clip": map[string]any{
						"x":      0,
						"y":      0,
						"width":  vw,
						"height": vh,
						"scale":  scale,
					},
				}
			}
		}
	}
	if captureParams == nil {
		captureParams = map[string]any{
			"format":      string(req.Format),
			"fromSurface": true,
		}
	}
	if req.Format == FrameFormatWebP {
		captureParams["quality"] = 80
	}

	shotRaw, err := sendCDPCommand(ctx, wsConn, 2, "Page.captureScreenshot", captureParams)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return SlotFrameCaptureResult{}, err
		}
		if strings.Contains(strings.ToLower(err.Error()), "read limited") {
			return SlotFrameCaptureResult{}, ErrFrameTooLarge
		}
		return SlotFrameCaptureResult{}, fmt.Errorf("%w: Page.captureScreenshot failed", ErrFrameSurfaceUnavailable)
	}

	var shot struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(shotRaw, &shot); err != nil || shot.Data == "" {
		return SlotFrameCaptureResult{}, ErrFrameInvalidImage
	}
	if base64.StdEncoding.DecodedLen(len(shot.Data)) > req.MaxBytes+3 {
		return SlotFrameCaptureResult{}, ErrFrameTooLarge
	}
	imgBytes, err := base64.StdEncoding.DecodeString(shot.Data)
	if err != nil {
		return SlotFrameCaptureResult{}, ErrFrameInvalidImage
	}
	if len(imgBytes) > req.MaxBytes {
		return SlotFrameCaptureResult{}, ErrFrameTooLarge
	}

	w, h, err := validateCapturedImage(imgBytes, req.Format, req.MaxWidth, req.MaxBytes)
	if err != nil {
		return SlotFrameCaptureResult{}, err
	}
	return SlotFrameCaptureResult{
		Data:        imgBytes,
		Format:      req.Format,
		ContentType: req.Format.ContentType(),
		Surface:     FrameSurfaceBrowserPage,
		Width:       w,
		Height:      h,
		TargetID:    target.ID,
	}, nil
}

func selectCDPPageTarget(targets []cdpTargetDescriptor, cdpPort int, requestedTargetID string) (cdpTargetDescriptor, error) {
	wsPrefix := fmt.Sprintf("ws://127.0.0.1:%d/devtools/page/", cdpPort)
	validPages := make([]cdpTargetDescriptor, 0, len(targets))
	for _, t := range targets {
		if t.Type != "page" || !validTargetIDPattern.MatchString(t.ID) {
			continue
		}
		if t.WebSocketDebuggerURL != wsPrefix+t.ID {
			continue
		}
		validPages = append(validPages, t)
	}

	if requestedTargetID != "" {
		for _, p := range validPages {
			if p.ID == requestedTargetID {
				return p, nil
			}
		}
		return cdpTargetDescriptor{}, ErrFrameTargetNotFound
	}
	if len(validPages) == 0 {
		return cdpTargetDescriptor{}, fmt.Errorf("%w: no active browser page target", ErrFrameSurfaceUnavailable)
	}
	// Prefer the first active non-blank, non-internal page target when present
	// (Chromium returns targets ordered by most-recently-focused first).
	for _, p := range validPages {
		u := strings.TrimSpace(strings.ToLower(p.URL))
		if u != "" && u != "about:blank" && !strings.HasPrefix(u, "devtools://") && !strings.HasPrefix(u, "chrome://") {
			return p, nil
		}
	}
	return validPages[0], nil
}

func sendCDPCommand(ctx context.Context, conn *websocket.Conn, id int, method string, params map[string]any) (json.RawMessage, error) {
	reqBody := map[string]any{
		"id":     id,
		"method": method,
	}
	if params != nil {
		reqBody["params"] = params
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	if err := conn.Write(ctx, websocket.MessageText, payload); err != nil {
		return nil, err
	}
	for {
		msgType, raw, err := conn.Read(ctx)
		if err != nil {
			return nil, err
		}
		if msgType != websocket.MessageText {
			continue
		}
		var env struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			continue
		}
		if env.ID != id {
			continue
		}
		if env.Error != nil {
			return nil, fmt.Errorf("cdp %s error %d: %s", method, env.Error.Code, env.Error.Message)
		}
		return env.Result, nil
	}
}

// validateCapturedImage verifies structural integrity (preventing truncated
// responses and decompression bombs) and enforces format, byte, and dimension bounds.
func validateCapturedImage(data []byte, format FrameFormat, maxWidth, maxBytes int) (int, int, error) {
	if len(data) == 0 {
		return 0, 0, ErrFrameInvalidImage
	}
	if len(data) > maxBytes {
		return 0, 0, ErrFrameTooLarge
	}

	var (
		w, h int
		err  error
	)
	switch format {
	case FrameFormatPNG:
		w, h, err = validatePNG(data)
	case FrameFormatWebP:
		w, h, err = validateWebP(data)
	default:
		return 0, 0, ErrFrameInvalidImage
	}
	if err != nil {
		return 0, 0, err
	}
	// Allow a 1-pixel rounding tolerance when compositor scale math produces
	// ceil(vw * (maxWidth/vw)) == maxWidth+1, while always enforcing HardFrameMaxWidth.
	effectiveMaxWidth := min(maxWidth+1, HardFrameMaxWidth)
	if w <= 0 || h <= 0 || w > effectiveMaxWidth || h > HardFrameMaxHeight {
		return 0, 0, fmt.Errorf("%w: dimensions %dx%d exceed bounds", ErrFrameInvalidImage, w, h)
	}
	if int64(w)*int64(h) > HardFrameMaxPixels {
		return 0, 0, fmt.Errorf("%w: pixel count exceeds bound", ErrFrameInvalidImage)
	}
	return w, h, nil
}

func validatePNG(data []byte) (int, int, error) {
	if len(data) < len(pngSignature)+12 || !bytes.Equal(data[:len(pngSignature)], pngSignature) {
		return 0, 0, ErrFrameInvalidImage
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return 0, 0, ErrFrameInvalidImage
	}
	// Walk PNG chunks without decoding pixels to guarantee the stream is
	// structurally complete through IEND and not truncated mid-transfer.
	offset := len(pngSignature)
	sawIEND := false
	for offset < len(data) {
		if offset+12 > len(data) {
			return 0, 0, ErrFrameInvalidImage
		}
		chunkLen := binary.BigEndian.Uint32(data[offset : offset+4])
		if chunkLen > math.MaxInt32 {
			return 0, 0, ErrFrameInvalidImage
		}
		chunkType := string(data[offset+4 : offset+8])
		nextOffset := offset + 12 + int(chunkLen)
		if nextOffset < offset || nextOffset > len(data) {
			return 0, 0, ErrFrameInvalidImage
		}
		offset = nextOffset
		if chunkType == "IEND" {
			if chunkLen != 0 || offset != len(data) {
				return 0, 0, ErrFrameInvalidImage
			}
			sawIEND = true
			break
		}
	}
	if !sawIEND {
		return 0, 0, ErrFrameInvalidImage
	}
	return cfg.Width, cfg.Height, nil
}

func validateWebP(data []byte) (int, int, error) {
	if len(data) < 30 {
		return 0, 0, ErrFrameInvalidImage
	}
	if string(data[0:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return 0, 0, ErrFrameInvalidImage
	}
	riffSize := binary.LittleEndian.Uint32(data[4:8])
	if uint64(riffSize)+8 != uint64(len(data)) {
		return 0, 0, ErrFrameInvalidImage
	}
	chunkTag := string(data[12:16])
	chunkSize := binary.LittleEndian.Uint32(data[16:20])
	if uint64(20)+uint64(chunkSize) > uint64(len(data)) {
		return 0, 0, ErrFrameInvalidImage
	}
	payload := data[20 : 20+chunkSize]
	switch chunkTag {
	case "VP8 ":
		if len(payload) < 10 || payload[3] != 0x9d || payload[4] != 0x01 || payload[5] != 0x2a {
			return 0, 0, ErrFrameInvalidImage
		}
		w := int(binary.LittleEndian.Uint16(payload[6:8]) & 0x3fff)
		h := int(binary.LittleEndian.Uint16(payload[8:10]) & 0x3fff)
		return w, h, nil
	case "VP8L":
		if len(payload) < 5 || payload[0] != 0x2f {
			return 0, 0, ErrFrameInvalidImage
		}
		bits := binary.LittleEndian.Uint32(payload[1:5])
		w := int(bits&0x3fff) + 1
		h := int((bits>>14)&0x3fff) + 1
		return w, h, nil
	case "VP8X":
		if len(payload) < 10 {
			return 0, 0, ErrFrameInvalidImage
		}
		w := 1 + (int(payload[4]) | int(payload[5])<<8 | int(payload[6])<<16)
		h := 1 + (int(payload[7]) | int(payload[8])<<8 | int(payload[9])<<16)
		return w, h, nil
	default:
		return 0, 0, ErrFrameInvalidImage
	}
}

// execNetConn adapts an interactive Docker exec stdin/stdout pair (such as
// `/usr/bin/socat STDIO TCP:127.0.0.1:9222`) into a net.Conn for Go HTTP and
// WebSocket clients while draining stderr in the background so the container
// process never blocks on stderr pipe buffers.
type execNetConn struct {
	proc      instance.InteractiveExecProcess
	closeOnce sync.Once
	closeErr  error
}

func newExecNetConn(proc instance.InteractiveExecProcess) *execNetConn {
	go func() {
		_, _ = io.Copy(io.Discard, proc.Stderr())
	}()
	return &execNetConn{proc: proc}
}

func (c *execNetConn) Read(p []byte) (int, error)  { return c.proc.Stdout().Read(p) }
func (c *execNetConn) Write(p []byte) (int, error) { return c.proc.Stdin().Write(p) }
func (c *execNetConn) Close() error {
	c.closeOnce.Do(func() {
		// Delegate directly to proc.Close() so dockerInteractiveExec performs
		// CloseWrite() (instant stdin EOF) before full connection close and
		// exec-exit verification.
		c.closeErr = c.proc.Close()
	})
	return c.closeErr
}
func (c *execNetConn) LocalAddr() net.Addr              { return execDummyAddr("exec-local") }
func (c *execNetConn) RemoteAddr() net.Addr             { return execDummyAddr("exec-remote") }
func (c *execNetConn) SetDeadline(time.Time) error      { return nil }
func (c *execNetConn) SetReadDeadline(time.Time) error  { return nil }
func (c *execNetConn) SetWriteDeadline(time.Time) error { return nil }

type execDummyAddr string

func (a execDummyAddr) Network() string { return "docker-exec" }
func (a execDummyAddr) String() string  { return string(a) }
