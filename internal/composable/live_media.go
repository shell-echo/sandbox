package composable

import (
	"context"
	"io"
)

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

// SlotLiveInputAction is a closed, validated pointer/keyboard/wheel action
// dispatched to the running graphical slot only after ControlLease verification.
type SlotLiveInputAction struct {
	Kind   string // "pointer" | "keyboard" | "wheel"
	Event  string // "move" | "down" | "up" | "click" | "key_down" | "key_up" | "press" | "wheel"
	X      int
	Y      int
	Button int
	DeltaX int
	DeltaY int
	Key    string
}

// SlotVideoStream produces raw IVF-framed VP8 video packets from a running
// graphical slot container and terminates the container encoder immediately on
// Close().
type SlotVideoStream interface {
	io.ReadCloser
}

// SlotLiveMediaDriver is a focused optional capability interface implemented by
// runtime drivers that can stream live VP8 video and dispatch bounded input
// actions to a running graphical composable slot without exposing raw ports.
type SlotLiveMediaDriver interface {
	OpenSlotVideoStream(ctx context.Context, slotID, resourceKind string, opts SlotVideoOptions) (SlotVideoStream, error)
	DispatchSlotDesktopInput(ctx context.Context, slotID, resourceKind, display string, action SlotLiveInputAction) error
}
