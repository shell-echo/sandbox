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

	maxLiveVideoDurationSeconds = 3600 // upper watchdog bound for single ffmpeg encoder exec
)

// ErrLiveMediaUnsupported indicates the active Docker engine does not support
// interactive exec streaming required for zero-port WebRTC video.
var ErrLiveMediaUnsupported = errors.New("live slot video streaming is not supported by the active runtime")

// SlotVideoOptions configures an on-demand VP8 IVF stream from a graphical slot.
type SlotVideoOptions struct {
	Display        string
	Width          int
	Height         int
	MaxFPS         int
	MaxBitrateKbps int
}

// SlotLiveInputAction is a validated, closed desktop input action.
type SlotLiveInputAction struct {
	Kind   string
	Event  string
	X      int
	Y      int
	Button int
	DeltaX int
	DeltaY int
	Key    string
}

var (
	validX11DisplayPattern = regexp.MustCompile(`^:[0-9]{1,3}(\.[0-9]{1,2})?$`)
	validX11KeySymPattern  = regexp.MustCompile(`^[A-Za-z0-9_+-]{1,32}$`)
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
		"-error-resilient", "1",
		"-g", strconv.Itoa(norm.MaxFPS * 2),
		"-b:v", fmt.Sprintf("%dk", norm.MaxBitrateKbps),
		"-f", "ivf",
		"pipe:1",
	}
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

// DispatchComposableSlotDesktopInput injects one closed, validated pointer,
// keyboard, or wheel action into the running graphical slot's X11 display via
// fixed-argv xdotool (never shell interpolation).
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
	_, stderr, exitCode, err := runner.execBinary(opCtx, info.id, "", argv, []string{"DISPLAY=" + display}, 4096, 4096)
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
		default:
			return nil, fmt.Errorf("%w: unsupported pointer event %q", instance.ErrInvalidSpec, action.Event)
		}
	case "wheel":
		if action.DeltaY == 0 && action.DeltaX == 0 {
			return nil, fmt.Errorf("%w: wheel delta is zero", instance.ErrInvalidSpec)
		}
		btn := "5" // scroll down
		if action.DeltaY < 0 {
			btn = "4" // scroll up
		} else if action.DeltaY == 0 && action.DeltaX < 0 {
			btn = "6"
		} else if action.DeltaY == 0 && action.DeltaX > 0 {
			btn = "7"
		}
		return []string{"/usr/bin/xdotool", "click", btn}, nil
	case "keyboard":
		key := strings.TrimSpace(action.Key)
		if !validX11KeySymPattern.MatchString(key) {
			return nil, fmt.Errorf("%w: invalid keyboard key %q", instance.ErrInvalidSpec, action.Key)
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
	default:
		return nil, fmt.Errorf("%w: unsupported desktop input kind %q", instance.ErrInvalidSpec, action.Kind)
	}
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
