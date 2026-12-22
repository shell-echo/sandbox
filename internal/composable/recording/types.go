// Package recording implements Composable slot-level bypass continuous
// recording, crash-safe keyframe-aligned segmented persistence, deterministic
// fencing/state-machine transitions, and Seekable VP8 WebM export buffering.
//
// Recordings bind strictly to (tenant_id, workspace_id, workspace_generation,
// capability, slot_id, slot_generation, recording_id) and never depend on
// viewer connections or RFB/WebRTC sessions.
package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
)

// State is the deterministic lifecycle state of a Composable slot recording.
type State string

const (
	StateStarting   State = "starting"
	StateRecording  State = "recording"
	StateFinalizing State = "finalizing"
	StateReady      State = "ready"
	StateDeleting   State = "deleting"
	StateDeleted    State = "deleted"
	StateFailed     State = "failed"
)

// StopReason identifies why a recording stopped capturing or failed.
type StopReason string

const (
	StopReasonExplicitFinalize      StopReason = "explicit_finalize"
	StopReasonSlotDestroyed         StopReason = "slot_destroyed"
	StopReasonMaxDurationReached    StopReason = "max_duration_reached"
	StopReasonMaxBytesReached       StopReason = "max_bytes_reached"
	StopReasonDiskQuotaExceeded     StopReason = "disk_quota_exceeded"
	StopReasonStreamEnded           StopReason = "stream_ended"
	StopReasonProcessCrashRecovered StopReason = "process_crash_recovered"
	StopReasonSourceError           StopReason = "source_error"
	StopReasonNoKeyframes           StopReason = "no_keyframes"
	StopReasonVerificationFailed    StopReason = "verification_failed"
	StopReasonDeleted               StopReason = "deleted"
)

var (
	ErrRecordingUnsupported = errors.New("composable slot recording is not enabled or supported")
	ErrRecordingNotFound    = errors.New("recording not found")
	ErrRecordingNotReady    = errors.New("recording video is not ready")
	ErrRecordingDeleted     = errors.New("recording has been deleted")
	ErrIdempotencyConflict  = errors.New("idempotency key reused with different request parameters")
	ErrQuotaExceeded        = errors.New("recording concurrency quota exceeded")
	ErrDiskQuotaExceeded    = errors.New("recording disk storage quota exceeded")
	ErrInvalidRequest       = errors.New("invalid recording request")
	ErrSlotUnavailable      = errors.New("target slot is not available for recording")
	ErrStaleGeneration      = errors.New("workspace or slot generation superseded")
	ErrLeaseLost            = errors.New("recording worker lease or fencing token superseded")
)

// Policy bounds slot recording quality, concurrency, retention, and disk usage.
type Policy struct {
	Enabled                 bool
	StorageDir              string
	DefaultWidth            int
	DefaultHeight           int
	MaxWidth                int
	MaxHeight               int
	DefaultFPS              int
	MaxFPS                  int
	DefaultBitrateKbps      int
	MaxBitrateKbps          int
	KeyframeIntervalSeconds int
	EncoderThreads          int
	MaxDurationSeconds      int
	MaxBytes                int64
	MaxConcurrentPerSlot    int
	MaxConcurrentPerTenant  int
	MaxConcurrentGlobal     int
	RetentionSeconds        int
	MaxTenantDiskBytes      int64
	MaxGlobalDiskBytes      int64
	MaxConcurrentDownloads  int
}

// DefaultPolicy returns conservative Plan-A Solo defaults (opt-in disabled,
// 1280x720@15fps, 1.2Mbps, 1 encoder thread, 30min/512MiB max, 1h TTL buffer).
func DefaultPolicy() Policy {
	return Policy{
		Enabled:                 false,
		DefaultWidth:            1280,
		DefaultHeight:           720,
		MaxWidth:                1920,
		MaxHeight:               1080,
		DefaultFPS:              15,
		MaxFPS:                  30,
		DefaultBitrateKbps:      1200,
		MaxBitrateKbps:          2500,
		KeyframeIntervalSeconds: 2,
		EncoderThreads:          1,
		MaxDurationSeconds:      1800,
		MaxBytes:                512 << 20,
		MaxConcurrentPerSlot:    1,
		MaxConcurrentPerTenant:  2,
		MaxConcurrentGlobal:     4,
		RetentionSeconds:        3600,
		MaxTenantDiskBytes:      1 << 30,
		MaxGlobalDiskBytes:      4 << 30,
		MaxConcurrentDownloads:  8,
	}
}

// PolicyFromConfig converts validated ComposableConfig recording settings into
// a normalized Policy.
func PolicyFromConfig(cfg *config.ComposableConfig) Policy {
	p := DefaultPolicy()
	if cfg == nil {
		return p
	}
	rc := cfg.Recording
	p.Enabled = rc.Enabled
	p.StorageDir = strings.TrimSpace(rc.StorageDir)
	if rc.DefaultWidth > 0 {
		p.DefaultWidth = rc.DefaultWidth
	}
	if rc.DefaultHeight > 0 {
		p.DefaultHeight = rc.DefaultHeight
	}
	if rc.MaxWidth > 0 {
		p.MaxWidth = rc.MaxWidth
	}
	if rc.MaxHeight > 0 {
		p.MaxHeight = rc.MaxHeight
	}
	if rc.DefaultFPS > 0 {
		p.DefaultFPS = rc.DefaultFPS
	}
	if rc.MaxFPS > 0 {
		p.MaxFPS = rc.MaxFPS
	}
	if rc.DefaultBitrateKbps > 0 {
		p.DefaultBitrateKbps = rc.DefaultBitrateKbps
	}
	if rc.MaxBitrateKbps > 0 {
		p.MaxBitrateKbps = rc.MaxBitrateKbps
	}
	if rc.KeyframeIntervalSeconds > 0 {
		p.KeyframeIntervalSeconds = rc.KeyframeIntervalSeconds
	}
	if rc.EncoderThreads > 0 {
		p.EncoderThreads = rc.EncoderThreads
	}
	if rc.MaxDurationSeconds > 0 {
		p.MaxDurationSeconds = rc.MaxDurationSeconds
	}
	if rc.MaxBytes > 0 {
		p.MaxBytes = rc.MaxBytes
	}
	if rc.MaxConcurrentPerSlot > 0 {
		p.MaxConcurrentPerSlot = rc.MaxConcurrentPerSlot
	}
	if rc.MaxConcurrentPerTenant > 0 {
		p.MaxConcurrentPerTenant = rc.MaxConcurrentPerTenant
	}
	if rc.MaxConcurrentGlobal > 0 {
		p.MaxConcurrentGlobal = rc.MaxConcurrentGlobal
	}
	if rc.RetentionSeconds > 0 {
		p.RetentionSeconds = rc.RetentionSeconds
	}
	if rc.MaxTenantDiskBytes > 0 {
		p.MaxTenantDiskBytes = rc.MaxTenantDiskBytes
	}
	if rc.MaxGlobalDiskBytes > 0 {
		p.MaxGlobalDiskBytes = rc.MaxGlobalDiskBytes
	}
	return p.Normalized()
}

// Normalized clamps policy fields to safe non-zero defaults.
func (p Policy) Normalized() Policy {
	def := DefaultPolicy()
	if p.DefaultWidth <= 0 {
		p.DefaultWidth = def.DefaultWidth
	}
	if p.DefaultHeight <= 0 {
		p.DefaultHeight = def.DefaultHeight
	}
	if p.MaxWidth < p.DefaultWidth {
		p.MaxWidth = max(p.DefaultWidth, def.MaxWidth)
	}
	if p.MaxHeight < p.DefaultHeight {
		p.MaxHeight = max(p.DefaultHeight, def.MaxHeight)
	}
	p.DefaultWidth &^= 1
	p.DefaultHeight &^= 1
	p.MaxWidth &^= 1
	p.MaxHeight &^= 1
	if p.DefaultFPS <= 0 {
		p.DefaultFPS = def.DefaultFPS
	}
	if p.MaxFPS < p.DefaultFPS {
		p.MaxFPS = max(p.DefaultFPS, def.MaxFPS)
	}
	if p.DefaultBitrateKbps <= 0 {
		p.DefaultBitrateKbps = def.DefaultBitrateKbps
	}
	if p.MaxBitrateKbps < p.DefaultBitrateKbps {
		p.MaxBitrateKbps = max(p.DefaultBitrateKbps, def.MaxBitrateKbps)
	}
	if p.KeyframeIntervalSeconds <= 0 {
		p.KeyframeIntervalSeconds = def.KeyframeIntervalSeconds
	}
	if p.EncoderThreads <= 0 {
		p.EncoderThreads = def.EncoderThreads
	}
	if p.MaxDurationSeconds <= 0 {
		p.MaxDurationSeconds = def.MaxDurationSeconds
	}
	if p.MaxBytes <= 0 {
		p.MaxBytes = def.MaxBytes
	}
	if p.MaxConcurrentPerSlot <= 0 {
		p.MaxConcurrentPerSlot = def.MaxConcurrentPerSlot
	}
	if p.MaxConcurrentPerTenant <= 0 {
		p.MaxConcurrentPerTenant = def.MaxConcurrentPerTenant
	}
	if p.MaxConcurrentGlobal < p.MaxConcurrentPerTenant {
		p.MaxConcurrentGlobal = max(p.MaxConcurrentPerTenant, def.MaxConcurrentGlobal)
	}
	if p.RetentionSeconds <= 0 {
		p.RetentionSeconds = def.RetentionSeconds
	}
	if p.MaxTenantDiskBytes < p.MaxBytes {
		p.MaxTenantDiskBytes = max(p.MaxBytes, def.MaxTenantDiskBytes)
	}
	if p.MaxGlobalDiskBytes < p.MaxTenantDiskBytes {
		p.MaxGlobalDiskBytes = max(p.MaxTenantDiskBytes, def.MaxGlobalDiskBytes)
	}
	if p.MaxConcurrentDownloads <= 0 {
		p.MaxConcurrentDownloads = def.MaxConcurrentDownloads
	}
	return p
}

// FeatureFlags builds composable.RecordingFeatureFlags for honest capability
// discovery in GET /composable/capabilities.
func (p Policy) FeatureFlags(sourceReady, storeReady bool) composable.RecordingFeatureFlags {
	norm := p.Normalized()
	return composable.RecordingFeatureFlags{
		Enabled:            norm.Enabled,
		SourceReady:        sourceReady,
		StoreReady:         storeReady,
		MaxWidth:           norm.MaxWidth,
		MaxHeight:          norm.MaxHeight,
		MaxFPS:             norm.MaxFPS,
		MaxDurationSeconds: norm.MaxDurationSeconds,
		MaxBytes:           norm.MaxBytes,
	}
}

// MediaStart anchors the recording's monotonic media timeline.
type MediaStart struct {
	ClockID    string     `json:"clock_id"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FirstPTSMS uint64     `json:"first_pts_ms"`
}

// Progress reports live capture progress for an active or finalized recording.
type Progress struct {
	MediaTimeMS       uint64 `json:"media_time_ms"`
	BytesWritten      int64  `json:"bytes_written"`
	DroppedFrames     uint64 `json:"dropped_frames"`
	FramesWritten     uint64 `json:"frames_written,omitempty"`
	SegmentsCommitted int    `json:"segments_committed,omitempty"`
}

// MediaInfo describes the finalized seekable WebM artifact.
type MediaInfo struct {
	MimeType          string `json:"mime_type"`
	Codec             string `json:"codec"`
	Width             int    `json:"width"`
	Height            int    `json:"height"`
	DurationMS        uint64 `json:"duration_ms"`
	SizeBytes         int64  `json:"size_bytes"`
	Seekable          bool   `json:"seekable"`
	KeyframeIntervalM int    `json:"keyframe_interval_ms"`
}

// ClockSample is returned by GET /composable/recordings/{recording_id}/clock
// for aligning upstream event timelines against the recording's media clock.
type ClockSample struct {
	ClockID     string    `json:"clock_id"`
	MediaTimeMS uint64    `json:"media_time_ms"`
	State       State     `json:"state"`
	SampledAt   time.Time `json:"sampled_at"`
}

// SegmentMeta records one committed keyframe-aligned binary segment on disk.
type SegmentMeta struct {
	Sequence      int    `json:"sequence"`
	FileName      string `json:"file_name"`
	SizeBytes     int64  `json:"size_bytes"`
	FrameCount    int    `json:"frame_count"`
	FirstPTSMS    uint64 `json:"first_pts_ms"`
	LastPTSMS     uint64 `json:"last_pts_ms"`
	LastFrameDurM uint32 `json:"last_frame_dur_ms"`
	Width         int    `json:"width"`
	Height        int    `json:"height"`
	CRC32         uint32 `json:"crc32"`
}

// Record is the durable metadata record for one slot recording.
type Record struct {
	RecordingID         string                `json:"recording_id"`
	TenantID            string                `json:"tenant_id"`
	WorkspaceID         string                `json:"workspace_id"`
	WorkspaceGeneration uint64                `json:"workspace_generation"`
	Capability          composable.Capability `json:"capability"`
	SlotID              string                `json:"slot_id"`
	SlotGeneration      uint64                `json:"slot_generation"`
	Profile             string                `json:"profile"`
	Surface             string                `json:"surface"`

	State      State      `json:"state"`
	Playable   bool       `json:"playable"`
	Complete   bool       `json:"complete"`
	StopReason StopReason `json:"stop_reason,omitempty"`

	MediaStart MediaStart `json:"media_start"`
	Progress   Progress   `json:"progress"`
	Media      *MediaInfo `json:"media,omitempty"`
	ETag       string     `json:"etag,omitempty"`

	// Effective capture parameters (persisted for recovery & metadata accuracy).
	Width                   int   `json:"width"`
	Height                  int   `json:"height"`
	FPS                     int   `json:"fps"`
	BitrateKbps             int   `json:"bitrate_kbps"`
	KeyframeIntervalSeconds int   `json:"keyframe_interval_seconds"`
	MaxDurationSeconds      int   `json:"max_duration_seconds"`
	MaxBytes                int64 `json:"max_bytes"`
	RetentionSeconds        int   `json:"retention_seconds"`

	// Durable state version & fencing token (for delete vs finalize linearizability).
	Version        uint64    `json:"version"`
	FencingToken   uint64    `json:"fencing_token"`
	LeaseOwner     string    `json:"lease_owner,omitempty"`
	LeaseExpiresAt time.Time `json:"lease_expires_at,omitempty"`

	// Storage accounting (never exposed as host paths).
	SegmentBytes int64 `json:"segment_bytes"`
	VideoBytes   int64 `json:"video_bytes"`

	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	FinalizedAt *time.Time `json:"finalized_at,omitempty"`
	ExpiresAt   time.Time  `json:"expires_at"`
}

// CreateRequest carries validated caller parameters for starting a slot recording.
type CreateRequest struct {
	Profile                 string
	Surface                 string
	Width                   int
	Height                  int
	FPS                     int
	BitrateKbps             int
	KeyframeIntervalSeconds int
	MaxDurationSeconds      int
	MaxBytes                int64
	RetentionSeconds        int
	ExpectedWorkspaceGen    uint64
	ExpectedSlotGen         uint64
}

// NormalizedCreateParams is the canonicalized parameter snapshot used both for
// execution and for deterministic Idempotency-Key conflict detection.
type NormalizedCreateParams struct {
	TenantID                string                `json:"tenant_id"`
	WorkspaceID             string                `json:"workspace_id"`
	Capability              composable.Capability `json:"capability"`
	Profile                 string                `json:"profile"`
	Surface                 string                `json:"surface"`
	Width                   int                   `json:"width"`
	Height                  int                   `json:"height"`
	FPS                     int                   `json:"fps"`
	BitrateKbps             int                   `json:"bitrate_kbps"`
	KeyframeIntervalSeconds int                   `json:"keyframe_interval_seconds"`
	MaxDurationSeconds      int                   `json:"max_duration_seconds"`
	MaxBytes                int64                 `json:"max_bytes"`
	RetentionSeconds        int                   `json:"retention_seconds"`
	ExpectedWorkspaceGen    uint64                `json:"expected_workspace_generation"`
	ExpectedSlotGen         uint64                `json:"expected_slot_generation"`
}

// RequestHash computes a canonical SHA-256 fingerprint of normalized creation parameters.
func (n NormalizedCreateParams) RequestHash() string {
	raw, _ := json.Marshal(n)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// NormalizeAndValidateCreate resolves defaults against policy and rejects out-of-bounds input.
func NormalizeAndValidateCreate(
	tenantID, workspaceID string,
	capID composable.Capability,
	req CreateRequest,
	policy Policy,
) (NormalizedCreateParams, error) {
	pol := policy.Normalized()
	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		profile = composable.RecordingProfileWebMVP8
	}
	if profile != composable.RecordingProfileWebMVP8 {
		return NormalizedCreateParams{}, fmt.Errorf("%w: unsupported recording profile %q", ErrInvalidRequest, req.Profile)
	}
	surface := strings.TrimSpace(req.Surface)
	if surface == "" {
		surface = composable.FrameSurfaceDesktopDisplay
	}
	if surface != composable.FrameSurfaceDesktopDisplay {
		return NormalizedCreateParams{}, fmt.Errorf("%w: unsupported recording surface %q (only %q is supported)", ErrInvalidRequest, req.Surface, composable.FrameSurfaceDesktopDisplay)
	}

	width := req.Width
	if width == 0 {
		width = pol.DefaultWidth
	}
	height := req.Height
	if height == 0 {
		height = pol.DefaultHeight
	}
	if width < 320 || width > pol.MaxWidth || width%2 != 0 {
		return NormalizedCreateParams{}, fmt.Errorf("%w: width must be an even integer between 320 and %d", ErrInvalidRequest, pol.MaxWidth)
	}
	if height < 240 || height > pol.MaxHeight || height%2 != 0 {
		return NormalizedCreateParams{}, fmt.Errorf("%w: height must be an even integer between 240 and %d", ErrInvalidRequest, pol.MaxHeight)
	}

	fps := req.FPS
	if fps == 0 {
		fps = pol.DefaultFPS
	}
	if fps < 5 || fps > pol.MaxFPS {
		return NormalizedCreateParams{}, fmt.Errorf("%w: fps must be between 5 and %d", ErrInvalidRequest, pol.MaxFPS)
	}

	bitrate := req.BitrateKbps
	if bitrate == 0 {
		bitrate = pol.DefaultBitrateKbps
	}
	if bitrate < 200 || bitrate > pol.MaxBitrateKbps {
		return NormalizedCreateParams{}, fmt.Errorf("%w: bitrate_kbps must be between 200 and %d", ErrInvalidRequest, pol.MaxBitrateKbps)
	}

	kfSec := req.KeyframeIntervalSeconds
	if kfSec == 0 {
		kfSec = pol.KeyframeIntervalSeconds
	}
	if kfSec < 1 || kfSec > 10 {
		return NormalizedCreateParams{}, fmt.Errorf("%w: keyframe_interval_seconds must be between 1 and 10", ErrInvalidRequest)
	}

	maxDur := req.MaxDurationSeconds
	if maxDur == 0 {
		maxDur = pol.MaxDurationSeconds
	}
	if maxDur < 1 || maxDur > pol.MaxDurationSeconds {
		return NormalizedCreateParams{}, fmt.Errorf("%w: max_duration_seconds must be between 1 and %d", ErrInvalidRequest, pol.MaxDurationSeconds)
	}

	maxBytes := req.MaxBytes
	if maxBytes == 0 {
		maxBytes = pol.MaxBytes
	}
	if maxBytes < (1<<20) || maxBytes > pol.MaxBytes {
		return NormalizedCreateParams{}, fmt.Errorf("%w: max_bytes must be between 1 MiB and %d", ErrInvalidRequest, pol.MaxBytes)
	}

	retention := req.RetentionSeconds
	if retention == 0 {
		retention = pol.RetentionSeconds
	}
	if retention < 60 || retention > pol.RetentionSeconds {
		return NormalizedCreateParams{}, fmt.Errorf("%w: retention_seconds must be between 60 and %d", ErrInvalidRequest, pol.RetentionSeconds)
	}

	return NormalizedCreateParams{
		TenantID:                tenantID,
		WorkspaceID:             workspaceID,
		Capability:              capID,
		Profile:                 profile,
		Surface:                 surface,
		Width:                   width,
		Height:                  height,
		FPS:                     fps,
		BitrateKbps:             bitrate,
		KeyframeIntervalSeconds: kfSec,
		MaxDurationSeconds:      maxDur,
		MaxBytes:                maxBytes,
		RetentionSeconds:        retention,
		ExpectedWorkspaceGen:    req.ExpectedWorkspaceGen,
		ExpectedSlotGen:         req.ExpectedSlotGen,
	}, nil
}

// ListResult holds one page of tenant-scoped workspace recordings.
type ListResult struct {
	Recordings []Record `json:"recordings"`
	NextCursor string   `json:"next_cursor,omitempty"`
}

// ValidateRecordingID checks that id is a safe server-generated recording ID
// suitable for path-safe storage indexing.
func ValidateRecordingID(id string) error {
	if len(id) < 8 || len(id) > 64 {
		return fmt.Errorf("%w: invalid recording_id", ErrInvalidRequest)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return fmt.Errorf("%w: invalid recording_id", ErrInvalidRequest)
		}
	}
	return nil
}

// ValidateIdempotencyKey validates an optional HTTP Idempotency-Key header.
func ValidateIdempotencyKey(key string) error {
	if key == "" {
		return nil
	}
	if len(key) > 128 {
		return fmt.Errorf("%w: Idempotency-Key exceeds 128 characters", ErrInvalidRequest)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c < 0x21 || c > 0x7e {
			return fmt.Errorf("%w: Idempotency-Key must contain visible ASCII characters only", ErrInvalidRequest)
		}
	}
	return nil
}
