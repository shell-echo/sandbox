package composable

import (
	"context"
	"io"
)

// SlotRFBOptions configures a zero-port bidirectional RFB byte stream opened
// directly to a running graphical slot's local TigerVNC (Xvnc) listener.
type SlotRFBOptions struct {
	Display string // default ":99"
	Port    int    // container-local Xvnc loopback port (5900..5999, default 5900)
	Socket  string // optional container-local Unix Domain Socket path
}

// SlotRFBStream is a bidirectional byte stream to container-local Xvnc.
// Closing the stream immediately terminates the in-container forwarder.
type SlotRFBStream interface {
	io.ReadWriteCloser
}

// SlotRFBOpener is a focused optional capability interface implemented by
// runtime drivers that can bridge native RFB (product-rfb.v1) streams directly
// into running graphical slots without exposing any container or host ports.
type SlotRFBOpener interface {
	OpenSlotRFB(ctx context.Context, slotID, resourceKind string, opts SlotRFBOptions) (SlotRFBStream, error)
}

// WithSlotRFBOpener wires optional zero-port RFB streaming support into Manager.
func WithSlotRFBOpener(opener SlotRFBOpener) ManagerOption {
	return func(m *Manager) {
		if opener != nil {
			m.rfbOpener = opener
		}
	}
}

// SlotRFBOpener returns the wired SlotRFBOpener (or nil if unsupported).
func (m *Manager) SlotRFBOpener() SlotRFBOpener {
	if m == nil {
		return nil
	}
	return m.rfbOpener
}

// SupportsLiveRFB reports whether spec has a graphical X11 desktop surface
// capable of serving product-rfb.v1 when RFB is active on the host.
func SupportsLiveRFB(spec CapabilitySpec, flags LiveFeatureFlags) bool {
	if !spec.Enabled || !flags.RFB {
		return false
	}
	if spec.Adapter != AdapterDesktop {
		return false
	}
	if isCompositeFullDesktopSpec(spec) {
		return fullSpecHasX11(spec)
	}
	return true
}
