package composable

import (
	"context"
	"slices"
	"strings"
)

// SlotPTYOptions configures an interactive PTY attached inside a running
// composable capability slot container.
type SlotPTYOptions struct {
	Command []string
	Cwd     string
	Env     []string
	Cols    uint
	Rows    uint
}

// SlotPTYProcess represents a bidirectional live Linux PTY attached to a
// running composable slot.
type SlotPTYProcess interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(ctx context.Context, cols, rows uint) error
	Close() error
}

// SlotPTYOpener is a focused optional capability interface implemented by
// runtime drivers that can attach real interactive PTYs inside running
// composable slot containers.
type SlotPTYOpener interface {
	OpenSlotPTY(ctx context.Context, slotID, resourceKind string, opts SlotPTYOptions) (SlotPTYProcess, error)
}

// LiveFeatureFlags declares which live connection capabilities are genuinely
// wired and active on the current server instance (used so GET
// /composable/capabilities reports honest observation_features).
type LiveFeatureFlags struct {
	TerminalStream bool
	RFB            bool
	WebRTCDesktop  bool
	WebRTCBrowser  bool
}

// WithSlotPTYOpener wires optional real container PTY support into Manager.
func WithSlotPTYOpener(opener SlotPTYOpener) ManagerOption {
	return func(m *Manager) {
		if opener != nil {
			m.ptyOpener = opener
		}
	}
}

// WithLiveFeatureFlags records which live streaming transports are active on
// the running host so ObservationFeaturesForSpec never overclaims availability.
func WithLiveFeatureFlags(flags LiveFeatureFlags) ManagerOption {
	return func(m *Manager) {
		m.liveFeatures = flags
	}
}

// SlotPTYOpener returns the wired SlotPTYOpener (or nil if unsupported).
func (m *Manager) SlotPTYOpener() SlotPTYOpener {
	if m == nil {
		return nil
	}
	return m.ptyOpener
}

// LiveFeatures returns the active host live feature flags.
func (m *Manager) LiveFeatures() LiveFeatureFlags {
	if m == nil {
		return LiveFeatureFlags{}
	}
	return m.liveFeatures
}

// SupportsLiveTerminal reports whether spec can serve a live interactive
// product-terminal.v1 PTY stream.
func SupportsLiveTerminal(spec CapabilitySpec) bool {
	if !spec.Enabled {
		return false
	}
	return isExecCapableSpec(spec) || spec.Adapter == AdapterDesktop || spec.Adapter == AdapterCDP
}

// SupportsLiveWebRTC reports whether spec has a graphical display surface that
// can serve product-desktop.v1 or product-browser-live.v1 when WebRTC is active.
func SupportsLiveWebRTC(spec CapabilitySpec, flags LiveFeatureFlags) (desktop bool, browser bool) {
	if !spec.Enabled {
		return false, false
	}
	switch spec.Adapter {
	case AdapterDesktop:
		if isCompositeFullDesktopSpec(spec) {
			if fullSpecHasX11(spec) {
				desktop = flags.WebRTCDesktop
			}
			if slices.Contains(spec.CompositeProvides, PresetBrowser) && fullSpecHasCDP(spec) {
				browser = flags.WebRTCBrowser
			}
			return desktop, browser
		}
		desktop = flags.WebRTCDesktop
		if slices.Contains(spec.CompositeProvides, PresetBrowser) {
			browser = flags.WebRTCBrowser
		}
		return desktop, browser
	case AdapterCDP:
		return false, flags.WebRTCBrowser
	default:
		return false, false
	}
}

func fullSpecHasX11(spec CapabilitySpec) bool {
	return strings.TrimSpace(spec.Env["FULL_ENABLE_X11"]) == "1" || strings.TrimSpace(spec.Env["SANDBOX_FULL_ENABLE_X11"]) == "1"
}

func fullSpecHasCDP(spec CapabilitySpec) bool {
	return strings.TrimSpace(spec.Env["FULL_ENABLE_CDP"]) == "1" || strings.TrimSpace(spec.Env["SANDBOX_FULL_ENABLE_CDP"]) == "1"
}
