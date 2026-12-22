package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/shell-echo/sandbox/instance"
)

const (
	defaultLiveVideoWidth       = 1280
	defaultLiveVideoHeight      = 720
	defaultLiveVideoFPS         = 15
	defaultLiveVideoBitrateKbps = 1200

	minLiveVideoWidth       = 320
	maxLiveVideoWidth       = 1920
	minLiveVideoHeight      = 240
	maxLiveVideoHeight      = 1080
	minLiveVideoFPS         = 5
	maxLiveVideoFPS         = 30
	minLiveVideoBitrateKbps = 200
	maxLiveVideoBitrateKbps = 4000

	maxLiveVideoDurationSeconds = 3600 // upper watchdog bound for single ffmpeg/xdotool exec
	maxLiveTextInputBytes       = 1024
)

// ErrLiveMediaUnsupported indicates the active Docker engine does not support
// interactive exec streaming required for zero-port WebRTC video.
var ErrLiveMediaUnsupported = errors.New("live slot video streaming is not supported by the active runtime")

// SlotVideoOptions configures an on-demand VP8 IVF stream from a graphical slot.
type SlotVideoOptions struct {
	Display                 string
	Width                   int
	Height                  int
	MaxFPS                  int
	MaxBitrateKbps          int
	KeyframeIntervalSeconds int
	EncoderThreads          int
}

// SlotLiveInputAction is a validated, closed desktop or browser input action.
type SlotLiveInputAction struct {
	Kind      string
	Event     string
	HasCoords bool
	X         int
	Y         int
	Button    int
	DeltaX    int
	DeltaY    int
	Key       string
	Modifiers []string
	Text      string
}

var (
	validX11DisplayPattern  = regexp.MustCompile(`^:[0-9]{1,3}(\.[0-9]{1,2})?$`)
	validX11KeySymPattern   = regexp.MustCompile(`^[A-Za-z0-9_+-]{1,64}$`)
	xrandrCurrentDimPattern = regexp.MustCompile(`current\s+([0-9]{3,4})\s*x\s*([0-9]{3,4})`)
	xdpyinfoDimPattern      = regexp.MustCompile(`dimensions:\s*([0-9]{3,4})x([0-9]{3,4})\s+pixels`)
)

func normalizeSlotVideoOptions(opts SlotVideoOptions) (SlotVideoOptions, error) {
	out := opts
	if strings.TrimSpace(out.Display) == "" {
		out.Display = ":99"
	} else if !validX11DisplayPattern.MatchString(out.Display) {
		return SlotVideoOptions{}, fmt.Errorf("%w: invalid X11 display %q", instance.ErrInvalidSpec, out.Display)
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
	out.Width = max(minLiveVideoWidth, min(out.Width, maxLiveVideoWidth))
	out.Height = max(minLiveVideoHeight, min(out.Height, maxLiveVideoHeight))
	// Ensure even dimensions for yuv420p VP8 encoding.
	out.Width &^= 1
	out.Height &^= 1
	out.MaxFPS = max(minLiveVideoFPS, min(out.MaxFPS, maxLiveVideoFPS))
	out.MaxBitrateKbps = max(minLiveVideoBitrateKbps, min(out.MaxBitrateKbps, maxLiveVideoBitrateKbps))
	if out.KeyframeIntervalSeconds <= 0 {
		out.KeyframeIntervalSeconds = 2
	}
	out.KeyframeIntervalSeconds = max(1, min(out.KeyframeIntervalSeconds, 10))
	if out.EncoderThreads < 0 {
		out.EncoderThreads = 0
	} else if out.EncoderThreads > 4 {
		out.EncoderThreads = 4
	}
	return out, nil
}

type slotVideoExecStream struct {
	proc      instance.InteractiveExecProcess
	closeOnce sync.Once
	closeErr  error
}

func (s *slotVideoExecStream) Read(p []byte) (int, error) {
	return s.proc.Stdout().Read(p)
}

func (s *slotVideoExecStream) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.proc.Close()
	})
	return s.closeErr
}

// OpenComposableSlotVideoStream streams real-time VP8 IVF video directly from
// the running slot's Xvfb display over Docker ExecAttach (zero exposed ports,
// zero temp files, wrapped with binaryExecWatchdogScript so Close() immediately
// kills container ffmpeg via stdin EOF).
func (d *Driver) OpenComposableSlotVideoStream(
	ctx context.Context,
	slotID, resourceKind string,
	opts SlotVideoOptions,
) (io.ReadCloser, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return nil, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return nil, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	norm, err := normalizeSlotVideoOptions(opts)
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

	// Wrap ffmpeg with binaryExecWatchdogScript so closing the host stream sends
	// immediate stdin EOF -> SIGTERM/SIGKILL to container ffmpeg.
	cmd := []string{
		"/bin/sh", "-c", binaryExecWatchdogScript, "--",
		strconv.Itoa(maxLiveVideoDurationSeconds),
		"/usr/bin/ffmpeg",
		"-hide_banner",
		"-loglevel", "error",
		"-f", "x11grab",
		"-draw_mouse", "1",
		"-framerate", strconv.Itoa(norm.MaxFPS),
		"-i", norm.Display,
		"-vf", fmt.Sprintf("scale=w=%d:h=%d:force_original_aspect_ratio=decrease,pad=ceil(iw/2)*2:ceil(ih/2)*2", norm.Width, norm.Height),
		"-pix_fmt", "yuv420p",
		"-c:v", "libvpx",
		"-deadline", "realtime",
		"-cpu-used", "8",
		"-auto-alt-ref", "0",
		"-lag-in-frames", "0",
		"-error-resilient", "1",
		"-g", strconv.Itoa(norm.MaxFPS * norm.KeyframeIntervalSeconds),
		"-b:v", fmt.Sprintf("%dk", norm.MaxBitrateKbps),
	}
	if norm.EncoderThreads > 0 {
		cmd = append(cmd, "-threads", strconv.Itoa(norm.EncoderThreads))
	}
	cmd = append(cmd, "-f", "ivf", "pipe:1")
	env := []string{"DISPLAY=" + norm.Display}
	proc, err := runner.startDirectInteractiveExec(ctx, info.id, "", cmd, env)
	if err != nil {
		return nil, fmt.Errorf("start slot VP8 video stream: %w", err)
	}
	// Drain stderr asynchronously so ffmpeg diagnostics never block pipe writes.
	go func() {
		_, _ = io.Copy(io.Discard, proc.Stderr())
	}()
	return &slotVideoExecStream{proc: proc}, nil
}

// QueryComposableSlotDisplaySize queries the live X11 screen dimensions (width x height)
// of a running graphical slot via xrandr (falling back to xdpyinfo).
func (d *Driver) QueryComposableSlotDisplaySize(
	ctx context.Context,
	slotID, resourceKind, display string,
) (int, int, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return 0, 0, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return 0, 0, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	if strings.TrimSpace(display) == "" {
		display = ":99"
	} else if !validX11DisplayPattern.MatchString(display) {
		return 0, 0, fmt.Errorf("%w: invalid X11 display %q", instance.ErrInvalidSpec, display)
	}
	runner, ok := d.engine.(binaryExecEngine)
	if !ok {
		return 0, 0, ErrLiveMediaUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return 0, 0, err
	}
	if !info.running {
		return 0, 0, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}

	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	env := []string{"DISPLAY=" + display}

	// Prefer xrandr (installed via x11-xserver-utils in full); fall back to xdpyinfo (in desktop).
	for _, argv := range [][]string{
		{"/usr/bin/xrandr", "--current"},
		{"/usr/bin/xdpyinfo"},
	} {
		stdout, _, exitCode, execErr := runner.execBinary(probeCtx, info.id, "", argv, env, 32<<10, 4096)
		if execErr != nil || exitCode != 0 {
			continue
		}
		if w, h, ok := parseX11DisplayDimensions(string(stdout)); ok {
			return w, h, nil
		}
	}
	return 0, 0, fmt.Errorf("%w: unable to detect live X11 screen resolution on %s", ErrFrameSurfaceUnavailable, display)
}

func parseX11DisplayDimensions(out string) (int, int, bool) {
	for _, pat := range []*regexp.Regexp{xrandrCurrentDimPattern, xdpyinfoDimPattern} {
		m := pat.FindStringSubmatch(out)
		if len(m) != 3 {
			continue
		}
		w, errW := strconv.Atoi(m[1])
		h, errH := strconv.Atoi(m[2])
		if errW == nil && errH == nil && w >= minLiveVideoWidth && w <= 4096 && h >= minLiveVideoHeight && h <= 4096 {
			return w, h, true
		}
	}
	return 0, 0, false
}

// DesktopInputSession streams validated X11 input commands over a single
// persistent `xdotool -` stdin pipe (zero per-event docker exec fork).
// Close() immediately terminates the container worker via stdin EOF.
type DesktopInputSession struct {
	proc      instance.InteractiveExecProcess
	mu        sync.Mutex
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

// OpenComposableSlotDesktopInputSession starts one persistent container-side
// `/usr/bin/xdotool -` process wrapped with binaryExecWatchdogScript so every
// pointer/wheel/keyboard/text event dispatches in sub-millisecond latency and
// shuts down immediately when the WebRTC control session or ControlLease ends.
func (d *Driver) OpenComposableSlotDesktopInputSession(
	ctx context.Context,
	slotID, resourceKind, display string,
) (*DesktopInputSession, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return nil, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return nil, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	if strings.TrimSpace(display) == "" {
		display = ":99"
	} else if !validX11DisplayPattern.MatchString(display) {
		return nil, fmt.Errorf("%w: invalid X11 display %q", instance.ErrInvalidSpec, display)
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

	// Run xdotool directly with stdin attached; xdotool "-" reads newline commands
	// over a single persistent X11 display connection and exits immediately on
	// stdin EOF when Close() invokes CloseWrite().
	cmd := []string{"/usr/bin/xdotool", "-"}
	env := []string{
		"DISPLAY=" + display,
		"LC_ALL=C.UTF-8",
		"LANG=C.UTF-8",
	}
	proc, err := runner.startDirectInteractiveExec(ctx, info.id, "", cmd, env)
	if err != nil {
		return nil, fmt.Errorf("start persistent desktop input session: %w", err)
	}
	go func() {
		_, _ = io.Copy(io.Discard, proc.Stdout())
	}()
	go func() {
		_, _ = io.Copy(io.Discard, proc.Stderr())
	}()
	return &DesktopInputSession{proc: proc}, nil
}

// Dispatch validates action and writes its xdotool command line(s) to the
// persistent stdin pipe.
func (s *DesktopInputSession) Dispatch(ctx context.Context, action SlotLiveInputAction) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	payload, err := formatXdotoolStdinCommands(action)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("desktop input session is closed")
	}
	if _, err := io.WriteString(s.proc.Stdin(), payload); err != nil {
		return fmt.Errorf("write desktop input command: %w", err)
	}
	return nil
}

// Close immediately closes stdin and terminates the container xdotool worker.
func (s *DesktopInputSession) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.closeErr = s.proc.Close()
	})
	return s.closeErr
}

// DispatchComposableSlotDesktopInput injects one closed, validated pointer,
// keyboard, wheel, or text action into the running graphical slot's X11 display
// via fixed-argv xdotool (never shell interpolation). Prefer
// OpenComposableSlotDesktopInputSession for low-latency WebRTC control streams.
func (d *Driver) DispatchComposableSlotDesktopInput(
	ctx context.Context,
	slotID, resourceKind, display string,
	action SlotLiveInputAction,
) error {
	if err := instance.ValidateID(slotID); err != nil {
		return err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	if strings.TrimSpace(display) == "" {
		display = ":99"
	} else if !validX11DisplayPattern.MatchString(display) {
		return fmt.Errorf("%w: invalid X11 display %q", instance.ErrInvalidSpec, display)
	}
	argv, err := buildXdotoolArgv(action)
	if err != nil {
		return err
	}
	runner, ok := d.engine.(binaryExecEngine)
	if !ok {
		return ErrLiveMediaUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return err
	}
	if !info.running {
		return fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}

	opCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	env := []string{"DISPLAY=" + display, "LC_ALL=C.UTF-8", "LANG=C.UTF-8"}
	_, stderr, exitCode, err := runner.execBinary(opCtx, info.id, "", argv, env, 4096, 4096)
	if err != nil {
		return err
	}
	if exitCode != 0 {
		msg := strings.TrimSpace(string(stderr))
		if len(msg) > 120 {
			msg = msg[:120]
		}
		return fmt.Errorf("desktop input failed (exit %d): %s", exitCode, msg)
	}
	return nil
}

func formatXdotoolStdinCommands(action SlotLiveInputAction) (string, error) {
	switch action.Kind {
	case "pointer":
		if action.X < 0 || action.X > 4096 || action.Y < 0 || action.Y > 4096 {
			return "", fmt.Errorf("%w: pointer coordinates out of bounds", instance.ErrInvalidSpec)
		}
		btn := mapMouseButton(action.Button)
		switch action.Event {
		case "move":
			return fmt.Sprintf("mousemove %d %d\n", action.X, action.Y), nil
		case "down":
			return fmt.Sprintf("mousemove %d %d mousedown %s\n", action.X, action.Y, btn), nil
		case "up":
			return fmt.Sprintf("mousemove %d %d mouseup %s\n", action.X, action.Y, btn), nil
		case "click":
			return fmt.Sprintf("mousemove %d %d click %s\n", action.X, action.Y, btn), nil
		case "double_click":
			return fmt.Sprintf("mousemove %d %d click --repeat 2 --delay 40 %s\n", action.X, action.Y, btn), nil
		default:
			return "", fmt.Errorf("%w: unsupported pointer event %q", instance.ErrInvalidSpec, action.Event)
		}
	case "wheel":
		btn, err := mapWheelButton(action.DeltaX, action.DeltaY)
		if err != nil {
			return "", err
		}
		if action.HasCoords {
			if action.X < 0 || action.X > 4096 || action.Y < 0 || action.Y > 4096 {
				return "", fmt.Errorf("%w: wheel coordinates out of bounds", instance.ErrInvalidSpec)
			}
			return fmt.Sprintf("mousemove %d %d click %s\n", action.X, action.Y, btn), nil
		}
		return fmt.Sprintf("click %s\n", btn), nil
	case "keyboard":
		key, err := normalizeX11KeySym(action.Key, action.Modifiers)
		if err != nil {
			return "", err
		}
		switch action.Event {
		case "key_down", "down":
			return fmt.Sprintf("keydown %s\n", key), nil
		case "key_up", "up":
			return fmt.Sprintf("keyup %s\n", key), nil
		case "press", "":
			return fmt.Sprintf("key %s\n", key), nil
		default:
			return "", fmt.Errorf("%w: unsupported keyboard event %q", instance.ErrInvalidSpec, action.Event)
		}
	case "text":
		if action.Event != "" && action.Event != "insert_text" && action.Event != "type" {
			return "", fmt.Errorf("%w: unsupported text event %q", instance.ErrInvalidSpec, action.Event)
		}
		if err := validateLiveTextInput(action.Text); err != nil {
			return "", err
		}
		var b strings.Builder
		lines := strings.Split(action.Text, "\n")
		for i, seg := range lines {
			if seg != "" {
				// Expand tabs safely into `key Tab` so no control bytes appear in xdotool stdin.
				tabParts := strings.Split(seg, "\t")
				for j, part := range tabParts {
					if part != "" {
						b.WriteString("type --delay 0 --clearmodifiers ")
						b.WriteString(quoteXdotoolStdinArg(part))
						b.WriteByte('\n')
					}
					if j+1 < len(tabParts) {
						b.WriteString("key Tab\n")
					}
				}
			}
			if i+1 < len(lines) {
				b.WriteString("key Return\n")
			}
		}
		return b.String(), nil
	default:
		return "", fmt.Errorf("%w: unsupported desktop input kind %q", instance.ErrInvalidSpec, action.Kind)
	}
}

func quoteXdotoolStdinArg(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' || ch == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(ch)
	}
	b.WriteByte('"')
	return b.String()
}

func buildXdotoolArgv(action SlotLiveInputAction) ([]string, error) {
	switch action.Kind {
	case "pointer":
		if action.X < 0 || action.X > 4096 || action.Y < 0 || action.Y > 4096 {
			return nil, fmt.Errorf("%w: pointer coordinates out of bounds", instance.ErrInvalidSpec)
		}
		btn := mapMouseButton(action.Button)
		switch action.Event {
		case "move":
			return []string{"/usr/bin/xdotool", "mousemove", "--sync", strconv.Itoa(action.X), strconv.Itoa(action.Y)}, nil
		case "down":
			return []string{"/usr/bin/xdotool", "mousemove", "--sync", strconv.Itoa(action.X), strconv.Itoa(action.Y), "mousedown", btn}, nil
		case "up":
			return []string{"/usr/bin/xdotool", "mousemove", "--sync", strconv.Itoa(action.X), strconv.Itoa(action.Y), "mouseup", btn}, nil
		case "click":
			return []string{"/usr/bin/xdotool", "mousemove", "--sync", strconv.Itoa(action.X), strconv.Itoa(action.Y), "click", btn}, nil
		case "double_click":
			return []string{"/usr/bin/xdotool", "mousemove", "--sync", strconv.Itoa(action.X), strconv.Itoa(action.Y), "click", "--repeat", "2", "--delay", "40", btn}, nil
		default:
			return nil, fmt.Errorf("%w: unsupported pointer event %q", instance.ErrInvalidSpec, action.Event)
		}
	case "wheel":
		btn, err := mapWheelButton(action.DeltaX, action.DeltaY)
		if err != nil {
			return nil, err
		}
		if action.HasCoords {
			if action.X < 0 || action.X > 4096 || action.Y < 0 || action.Y > 4096 {
				return nil, fmt.Errorf("%w: wheel coordinates out of bounds", instance.ErrInvalidSpec)
			}
			return []string{"/usr/bin/xdotool", "mousemove", "--sync", strconv.Itoa(action.X), strconv.Itoa(action.Y), "click", btn}, nil
		}
		return []string{"/usr/bin/xdotool", "click", btn}, nil
	case "keyboard":
		key, err := normalizeX11KeySym(action.Key, action.Modifiers)
		if err != nil {
			return nil, err
		}
		switch action.Event {
		case "key_down", "down":
			return []string{"/usr/bin/xdotool", "keydown", "--", key}, nil
		case "key_up", "up":
			return []string{"/usr/bin/xdotool", "keyup", "--", key}, nil
		case "press", "":
			return []string{"/usr/bin/xdotool", "key", "--", key}, nil
		default:
			return nil, fmt.Errorf("%w: unsupported keyboard event %q", instance.ErrInvalidSpec, action.Event)
		}
	case "text":
		if action.Event != "" && action.Event != "insert_text" && action.Event != "type" {
			return nil, fmt.Errorf("%w: unsupported text event %q", instance.ErrInvalidSpec, action.Event)
		}
		if err := validateLiveTextInput(action.Text); err != nil {
			return nil, err
		}
		return []string{"/usr/bin/xdotool", "type", "--delay", "0", "--clearmodifiers", "--", action.Text}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported desktop input kind %q", instance.ErrInvalidSpec, action.Kind)
	}
}

func mapWheelButton(deltaX, deltaY int) (string, error) {
	if deltaY == 0 && deltaX == 0 {
		return "", fmt.Errorf("%w: wheel delta is zero", instance.ErrInvalidSpec)
	}
	if deltaY < 0 {
		return "4", nil // scroll up
	}
	if deltaY > 0 {
		return "5", nil // scroll down
	}
	if deltaX < 0 {
		return "6", nil // scroll left
	}
	return "7", nil // scroll right
}

func validateLiveTextInput(text string) error {
	if text == "" {
		return fmt.Errorf("%w: text payload must not be empty", instance.ErrInvalidSpec)
	}
	if len(text) > maxLiveTextInputBytes {
		return fmt.Errorf("%w: text payload exceeds %d bytes", instance.ErrInvalidSpec, maxLiveTextInputBytes)
	}
	if !utf8.ValidString(text) {
		return fmt.Errorf("%w: text payload must be valid UTF-8", instance.ErrInvalidSpec)
	}
	for _, r := range text {
		if r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: text payload contains forbidden control character", instance.ErrInvalidSpec)
		}
	}
	return nil
}

var domKeyToX11KeySym = map[string]string{
	"Enter":       "Return",
	"Backspace":   "BackSpace",
	"Escape":      "Escape",
	"Esc":         "Escape",
	"Tab":         "Tab",
	" ":           "space",
	"Space":       "space",
	"Spacebar":    "space",
	"Delete":      "Delete",
	"Del":         "Delete",
	"Insert":      "Insert",
	"Home":        "Home",
	"End":         "End",
	"PageUp":      "Page_Up",
	"PageDown":    "Page_Down",
	"ArrowUp":     "Up",
	"ArrowDown":   "Down",
	"ArrowLeft":   "Left",
	"ArrowRight":  "Right",
	"Control":     "Control_L",
	"Shift":       "Shift_L",
	"Alt":         "Alt_L",
	"Meta":        "Super_L",
	"CapsLock":    "Caps_Lock",
	"NumLock":     "Num_Lock",
	"ScrollLock":  "Scroll_Lock",
	"PrintScreen": "Print",
	"Pause":       "Pause",
	"ContextMenu": "Menu",
	"-":           "minus",
	"=":           "equal",
	"[":           "bracketleft",
	"]":           "bracketright",
	"\\":          "backslash",
	";":           "semicolon",
	"'":           "apostrophe",
	",":           "comma",
	".":           "period",
	"/":           "slash",
	"`":           "grave",
	"~":           "asciitilde",
	"!":           "exclam",
	"@":           "at",
	"#":           "numbersign",
	"$":           "dollar",
	"%":           "percent",
	"^":           "asciicircum",
	"&":           "ampersand",
	"*":           "asterisk",
	"(":           "parenleft",
	")":           "parenright",
	"_":           "underscore",
	"+":           "plus",
	"{":           "braceleft",
	"}":           "braceright",
	"|":           "bar",
	":":           "colon",
	"\"":          "quotedbl",
	"<":           "less",
	">":           "greater",
	"?":           "question",
}

func mapModifierToXdotoolPrefix(mod string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mod)) {
	case "ctrl", "control":
		return "ctrl", true
	case "shift":
		return "shift", true
	case "alt", "option":
		return "alt", true
	case "meta", "super", "cmd", "command", "os":
		return "super", true
	default:
		return "", false
	}
}

// normalizeX11KeySym converts standard Web DOM KeyboardEvent.key values (and
// optional modifier lists or "+" combos such as "Control+c" or "Shift+Enter")
// into strictly validated X11 keysym tokens for xdotool.
func normalizeX11KeySym(rawKey string, modifiers []string) (string, error) {
	if rawKey == "" {
		return "", fmt.Errorf("%w: keyboard key must not be empty", instance.ErrInvalidSpec)
	}
	var parts []string
	for _, m := range modifiers {
		prefix, ok := mapModifierToXdotoolPrefix(m)
		if !ok {
			return "", fmt.Errorf("%w: unsupported keyboard modifier %q", instance.ErrInvalidSpec, m)
		}
		parts = append(parts, prefix)
	}

	// Handle single literal space or single printable ASCII punctuation before TrimSpace.
	if mapped, ok := domKeyToX11KeySym[rawKey]; ok {
		parts = append(parts, mapped)
		joined := strings.Join(parts, "+")
		if !validX11KeySymPattern.MatchString(joined) {
			return "", fmt.Errorf("%w: invalid keyboard key %q", instance.ErrInvalidSpec, rawKey)
		}
		return joined, nil
	}

	// Support explicit "+" combinations like "Control+c", "Ctrl+Shift+T", "Alt+F4".
	if strings.Contains(rawKey, "+") && len(rawKey) > 1 {
		tokens := strings.Split(rawKey, "+")
		if len(tokens) > 5 {
			return "", fmt.Errorf("%w: too many keys in chord %q", instance.ErrInvalidSpec, rawKey)
		}
		for i, tok := range tokens {
			if tok == "" {
				return "", fmt.Errorf("%w: empty token in keyboard chord %q", instance.ErrInvalidSpec, rawKey)
			}
			if i < len(tokens)-1 {
				if prefix, ok := mapModifierToXdotoolPrefix(tok); ok {
					parts = append(parts, prefix)
					continue
				}
			}
			if mapped, ok := domKeyToX11KeySym[tok]; ok {
				parts = append(parts, mapped)
			} else if validX11KeySymPattern.MatchString(tok) {
				parts = append(parts, tok)
			} else {
				return "", fmt.Errorf("%w: invalid keyboard key %q", instance.ErrInvalidSpec, rawKey)
			}
		}
		joined := strings.Join(parts, "+")
		if !validX11KeySymPattern.MatchString(joined) {
			return "", fmt.Errorf("%w: invalid keyboard key %q", instance.ErrInvalidSpec, rawKey)
		}
		return joined, nil
	}

	if !validX11KeySymPattern.MatchString(rawKey) {
		return "", fmt.Errorf("%w: invalid keyboard key %q", instance.ErrInvalidSpec, rawKey)
	}
	parts = append(parts, rawKey)
	joined := strings.Join(parts, "+")
	if !validX11KeySymPattern.MatchString(joined) {
		return "", fmt.Errorf("%w: invalid keyboard key %q", instance.ErrInvalidSpec, rawKey)
	}
	return joined, nil
}

func mapMouseButton(button int) string {
	switch button {
	case 1:
		return "2" // middle
	case 2:
		return "3" // right
	default:
		return "1" // left
	}
}
