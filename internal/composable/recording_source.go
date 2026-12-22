package composable

import (
	"context"
	"slices"
)

const (
	// RecordingProfileWebMVP8 identifies the first-class seekable VP8 WebM
	// recording profile supported by Composable slot recording.
	RecordingProfileWebMVP8 = "webm-vp8"
	// RecordingMimeTypeWebM is the canonical MIME type for VP8 WebM exports.
	RecordingMimeTypeWebM = "video/webm"
	// RecordingCodecVP8 is the canonical codec name for VP8 WebM exports.
	RecordingCodecVP8 = "vp8"
)

// SlotRecordingVideoOptions bounds an independent VP8 IVF recording stream
// opened directly from a running graphical composable slot without viewer
// coupling or input-control privileges.
type SlotRecordingVideoOptions struct {
	Display                 string
	Width                   int
	Height                  int
	MaxFPS                  int
	MaxBitrateKbps          int
	KeyframeIntervalSeconds int
	EncoderThreads          int
}

// RecordingSource is a focused optional read-only capability interface
// implemented by runtime drivers that can capture an independent continuous
// VP8 IVF video stream from a running graphical slot without exposing raw
// container ports or requiring input-control privileges.
type RecordingSource interface {
	OpenRecordingVideoStream(ctx context.Context, slotID, resourceKind string, opts SlotRecordingVideoOptions) (SlotVideoStream, error)
}

// RecordingProfile honestly advertises one supported slot recording profile
// inside ObservationFeatures.
type RecordingProfile struct {
	ID                 string   `json:"id"`
	Surfaces           []string `json:"surfaces"`
	MimeType           string   `json:"mime_type"`
	Codec              string   `json:"codec"`
	Seekable           bool     `json:"seekable"`
	RangeRequests      bool     `json:"range_requests"`
	MaxWidth           int      `json:"max_width"`
	MaxHeight          int      `json:"max_height"`
	MaxFPS             int      `json:"max_fps"`
	MaxDurationSeconds int      `json:"max_duration_seconds"`
	MaxBytes           int64    `json:"max_bytes"`
}

// RecordingFeatureFlags records which slot-level bypass recording components
// are genuinely configured and wired on the active host so capability discovery
// never overclaims availability.
type RecordingFeatureFlags struct {
	Enabled            bool
	SourceReady        bool
	StoreReady         bool
	MaxWidth           int
	MaxHeight          int
	MaxFPS             int
	MaxDurationSeconds int
	MaxBytes           int64
}

// WithRecordingFeatures records host recording availability and profile limits
// on Manager for honest ObservationFeatures capability discovery.
func WithRecordingFeatures(flags RecordingFeatureFlags) ManagerOption {
	return func(m *Manager) {
		m.recordingFeatures = flags
	}
}

// SupportsSlotRecording reports whether spec has a supported continuous
// recording surface (desktop_display on desktop or X11-enabled full slots)
// backed by an enabled recording policy, ready source, and ready store.
func SupportsSlotRecording(spec CapabilitySpec, flags RecordingFeatureFlags) bool {
	if !spec.Enabled || !flags.Enabled || !flags.SourceReady || !flags.StoreReady {
		return false
	}
	surfaces := DeclaredFrameSurfaces(spec)
	return slices.Contains(surfaces, FrameSurfaceDesktopDisplay)
}

// RecordingProfilesForSpec returns the advertised recording profiles for spec
// when SupportsSlotRecording is true.
func RecordingProfilesForSpec(spec CapabilitySpec, flags RecordingFeatureFlags) []RecordingProfile {
	if !SupportsSlotRecording(spec, flags) {
		return nil
	}
	return []RecordingProfile{
		{
			ID:                 RecordingProfileWebMVP8,
			Surfaces:           []string{FrameSurfaceDesktopDisplay},
			MimeType:           RecordingMimeTypeWebM,
			Codec:              RecordingCodecVP8,
			Seekable:           true,
			RangeRequests:      true,
			MaxWidth:           flags.MaxWidth,
			MaxHeight:          flags.MaxHeight,
			MaxFPS:             flags.MaxFPS,
			MaxDurationSeconds: flags.MaxDurationSeconds,
			MaxBytes:           flags.MaxBytes,
		},
	}
}
