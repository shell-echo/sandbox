package composable

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

const (
	// CoordinateSpaceVideo interprets pointer/wheel (x, y) in the negotiated
	// WebRTC video frame coordinate space (0..video_width, 0..video_height)
	// and scales proportionally to the container's true source viewport
	// (source_width x source_height). This is the default so standard <video>
	// clients map clicks accurately even on 1920x1080 -> 1280x720 downscaling.
	CoordinateSpaceVideo = "video"
	// CoordinateSpaceSource interprets pointer/wheel (x, y) directly in the
	// container's true source viewport coordinate space (0..source_width, 0..source_height).
	CoordinateSpaceSource = "source"

	// MaxLiveTextInputBytes hard-bounds a single UTF-8 insert_text input payload.
	MaxLiveTextInputBytes = 1024
)

// ErrInvalidLiveInput indicates a malformed, out-of-bounds, or unsupported
// live control input action.
var ErrInvalidLiveInput = errors.New("invalid live input action")

// SlotVideoOptions bounds an on-demand VP8 IVF live stream extracted directly
// from a running graphical composable slot without exposing any container or
// host ports.
type SlotVideoOptions struct {
	Display        string
	Width          int
	Height         int
	MaxFPS         int
	MaxBitrateKbps int
}

// SlotBrowserLiveOptions bounds an on-demand native CDP browser live session
// (Page.startScreencast -> VP8 IVF + persistent CDP Input).
type SlotBrowserLiveOptions struct {
	CDPPort        int
	TargetID       string
	Width          int
	Height         int
	MaxFPS         int
	MaxBitrateKbps int
}

// SlotLiveInputAction is a closed, validated pointer/keyboard/wheel/text action
// dispatched to the running graphical slot only after ControlLease verification.
type SlotLiveInputAction struct {
	Kind            string // "pointer" | "keyboard" | "wheel" | "text"
	Event           string // "move" | "down" | "up" | "click" | "double_click" | "key_down" | "key_up" | "press" | "wheel" | "insert_text"
	HasCoords       bool   // true when X and Y were explicitly provided
	X               int
	Y               int
	Button          int
	DeltaX          int
	DeltaY          int
	Key             string
	Modifiers       []string // optional modifier names ("Control", "Shift", "Alt", "Meta")
	Text            string   // UTF-8 text payload for kind="text"
	CoordinateSpace string   // "" | "video" | "source"
}

// SlotVideoStream produces raw IVF-framed VP8 video packets from a running
// graphical slot container and terminates the container encoder immediately on
// Close().
type SlotVideoStream interface {
	io.ReadCloser
}

// SlotDesktopInputSession represents a single persistent, low-latency X11 input
// channel bound to one WebRTC control session (zero per-event docker exec fork).
// Close() immediately terminates the underlying container input worker.
type SlotDesktopInputSession interface {
	Dispatch(ctx context.Context, action SlotLiveInputAction) error
	Close() error
}

// SlotDesktopInputSessionOpener is an optional capability interface implemented
// by drivers supporting persistent low-latency X11 desktop input sessions and
// live source display resolution discovery.
type SlotDesktopInputSessionOpener interface {
	OpenSlotDesktopInputSession(ctx context.Context, slotID, resourceKind, display string) (SlotDesktopInputSession, error)
	QuerySlotDisplaySize(ctx context.Context, slotID, resourceKind, display string) (width, height int, err error)
}

// SlotBrowserLiveSession binds a single persistent CDP session providing both
// a VP8 IVF live video stream (Page.startScreencast) and millisecond-latency
// CDP input injection (Input.dispatchMouseEvent / dispatchKeyEvent / insertText).
type SlotBrowserLiveSession interface {
	VideoStream() SlotVideoStream
	SourceSize() (width, height int)
	DispatchInput(ctx context.Context, action SlotLiveInputAction) error
	RequestResync(ctx context.Context) error
	Close() error
}

// SlotBrowserLiveOpener is a focused optional capability interface implemented
// by drivers that support native CDP browser live streaming and input.
type SlotBrowserLiveOpener interface {
	OpenSlotBrowserLiveSession(ctx context.Context, slotID, resourceKind string, opts SlotBrowserLiveOptions) (SlotBrowserLiveSession, error)
}

// SlotLiveMediaDriver is a focused optional capability interface implemented by
// runtime drivers that can stream live VP8 video and dispatch bounded input
// actions to a running graphical composable slot without exposing raw ports.
type SlotLiveMediaDriver interface {
	OpenSlotVideoStream(ctx context.Context, slotID, resourceKind string, opts SlotVideoOptions) (SlotVideoStream, error)
	DispatchSlotDesktopInput(ctx context.Context, slotID, resourceKind, display string, action SlotLiveInputAction) error
}

// FitVideoDimensions computes the exact even-aligned video dimensions produced
// when scaling a source viewport (sourceW x sourceH) to fit within maxW x maxH
// while preserving aspect ratio (matching ffmpeg force_original_aspect_ratio=decrease).
func FitVideoDimensions(sourceW, sourceH, maxW, maxH int) (int, int) {
	if sourceW <= 0 || sourceH <= 0 || maxW <= 0 || maxH <= 0 {
		return maxW &^ 1, maxH &^ 1
	}
	scaleW := float64(maxW) / float64(sourceW)
	scaleH := float64(maxH) / float64(sourceH)
	scale := math.Min(scaleW, scaleH)
	if scale > 1.0 {
		scale = 1.0
	}
	w := int(math.Round(float64(sourceW) * scale))
	h := int(math.Round(float64(sourceH) * scale))
	if w < 2 {
		w = 2
	}
	if h < 2 {
		h = 2
	}
	// Match ffmpeg pad=ceil(iw/2)*2:ceil(ih/2)*2 even alignment without exceeding maxW/maxH.
	if w%2 != 0 {
		if w+1 <= maxW {
			w++
		} else {
			w--
		}
	}
	if h%2 != 0 {
		if h+1 <= maxH {
			h++
		} else {
			h--
		}
	}
	return w, h
}

// MapLiveInputCoordinates validates (x, y) against the requested coordinate
// space ("video" default or "source") and maps them proportionally to exact
// source viewport pixel coordinates [0..sourceW-1, 0..sourceH-1].
func MapLiveInputCoordinates(x, y int, coordSpace string, videoW, videoH, sourceW, sourceH int) (int, int, error) {
	space := strings.TrimSpace(strings.ToLower(coordSpace))
	if space == "" {
		space = CoordinateSpaceVideo
	}
	if space != CoordinateSpaceVideo && space != CoordinateSpaceSource {
		return 0, 0, fmt.Errorf("%w: unsupported coordinate_space %q", ErrInvalidLiveInput, coordSpace)
	}
	if sourceW <= 0 || sourceH <= 0 {
		sourceW = videoW
		sourceH = videoH
	}
	if sourceW <= 0 || sourceH <= 0 {
		sourceW, sourceH = 4096, 4096
	}
	if videoW <= 0 || videoH <= 0 {
		videoW, videoH = sourceW, sourceH
	}

	if space == CoordinateSpaceSource {
		if x < 0 || x > sourceW || y < 0 || y > sourceH {
			return 0, 0, fmt.Errorf("%w: source coordinates (%d,%d) out of bounds (%dx%d)", ErrInvalidLiveInput, x, y, sourceW, sourceH)
		}
		if x == sourceW && sourceW > 0 {
			x = sourceW - 1
		}
		if y == sourceH && sourceH > 0 {
			y = sourceH - 1
		}
		return x, y, nil
	}

	// Default: negotiated video coordinate space -> scale to source viewport.
	if x < 0 || x > videoW || y < 0 || y > videoH {
		return 0, 0, fmt.Errorf("%w: video coordinates (%d,%d) out of bounds (%dx%d)", ErrInvalidLiveInput, x, y, videoW, videoH)
	}
	if videoW == sourceW && videoH == sourceH {
		if x == sourceW && sourceW > 0 {
			x = sourceW - 1
		}
		if y == sourceH && sourceH > 0 {
			y = sourceH - 1
		}
		return x, y, nil
	}
	mappedX := int(math.Round(float64(x) * float64(sourceW) / float64(videoW)))
	mappedY := int(math.Round(float64(y) * float64(sourceH) / float64(videoH)))
	if mappedX < 0 {
		mappedX = 0
	} else if mappedX >= sourceW {
		mappedX = sourceW - 1
	}
	if mappedY < 0 {
		mappedY = 0
	} else if mappedY >= sourceH {
		mappedY = sourceH - 1
	}
	return mappedX, mappedY, nil
}
