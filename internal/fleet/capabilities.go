package fleet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrCapabilityDisabled   = errors.New("fleet capability is disabled")
	ErrGenerationConflict   = errors.New("workspace or slot generation mismatch")
	ErrReasonRequired       = errors.New("audit reason must be 8..256 printable characters without control characters")
	ErrTicketRequired       = errors.New("break-glass ticket_id is required and must match ^[A-Za-z0-9._:-]{3,64}$")
	ErrUnsupportedSlot      = errors.New("capability is not supported for this slot")
	ErrLiveSessionNotFound  = errors.New("fleet live session not found")
	ErrRateLimited          = errors.New("fleet capability rate or concurrency limit exceeded")
	ErrForbiddenAction      = errors.New("fleet action forbidden for caller or target")
	ErrTicketInvalid        = errors.New("live connection ticket is invalid, expired, or already consumed")
	ErrPlaybackUnauthorized = errors.New("valid session-bound playback grant is required")
)

var validTicketPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{3,64}$`)

// IsValidLiveSessionID reports whether id has the exact "fsess_<24 lowercase hex>" form (L3).
func IsValidLiveSessionID(id string) bool {
	return hasHexRefPrefix(id, "fsess_", 24)
}

// ValidateAuditReason checks that an operator-supplied reason is 8..256
// Unicode characters and free of C0/C1/bidi/invisible control characters (L2).
func ValidateAuditReason(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(trimmed)
	if n < 8 || n > 256 {
		return "", ErrReasonRequired
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || isBidiOrFormatControl(r) {
			return "", ErrReasonRequired
		}
	}
	return trimmed, nil
}

func isBidiOrFormatControl(r rune) bool {
	if r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF {
		return true
	}
	if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
		return true
	}
	return false
}

// ValidateTicketID checks an optional or required break-glass ticket identifier.
func ValidateTicketID(raw string, required bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if required {
			return "", ErrTicketRequired
		}
		return "", nil
	}
	if !validTicketPattern.MatchString(trimmed) {
		return "", ErrTicketRequired
	}
	return trimmed, nil
}

// CapabilityDescriptor reports whether one optional Fleet capability is enabled
// on the server, backed by the runtime, and authorized for the current admin.
type CapabilityDescriptor struct {
	Enabled                 bool `json:"enabled"`
	Authorized              bool `json:"authorized"`
	Available               bool `json:"available"`
	RequireBreakGlassTicket bool `json:"require_breakglass_ticket,omitempty"`
}

// LiveCapabilityDescriptor extends CapabilityDescriptor with takeover posture
// and the exact protocols supported by the Fleet Console bridge.
type LiveCapabilityDescriptor struct {
	Enabled                 bool     `json:"enabled"`
	Authorized              bool     `json:"authorized"`
	Available               bool     `json:"available"`
	AllowTakeover           bool     `json:"allow_takeover"`
	TakeoverAuthorized      bool     `json:"takeover_authorized"`
	RequireBreakGlassTicket bool     `json:"require_breakglass_ticket,omitempty"`
	SupportedProtocols      []string `json:"supported_protocols,omitempty"`
}

// PlaybackCapabilityDescriptor extends CapabilityDescriptor with recording control posture.
type PlaybackCapabilityDescriptor struct {
	Enabled                 bool `json:"enabled"`
	Authorized              bool `json:"authorized"`
	Available               bool `json:"available"`
	AllowControl            bool `json:"allow_control"`
	ControlAuthorized       bool `json:"control_authorized"`
	RequireBreakGlassTicket bool `json:"require_breakglass_ticket,omitempty"`
}

// CapabilitiesSummary is returned by GET /api/v1/capabilities and GET /auth/session.
type CapabilitiesSummary struct {
	AuditLedger  bool                         `json:"audit_ledger"`
	AuditHealthy bool                         `json:"audit_healthy"`
	Ops          CapabilityDescriptor         `json:"ops"`
	FramePreview CapabilityDescriptor         `json:"frame_preview"`
	Live         LiveCapabilityDescriptor     `json:"live"`
	Playback     PlaybackCapabilityDescriptor `json:"playback"`
}

// FencedActionResult summarizes the sanitized outcome of a fenced emergency action.
type FencedActionResult struct {
	OpID                string    `json:"op_id"`
	Action              string    `json:"action"`
	ResourceRef         string    `json:"resource_ref"`
	SlotRef             string    `json:"slot_ref,omitempty"`
	WorkspaceGeneration uint64    `json:"workspace_generation"`
	SlotGeneration      uint64    `json:"slot_generation,omitempty"`
	Outcome             string    `json:"outcome"`
	CompletedAt         time.Time `json:"completed_at"`
}

// OpsController is the focused optional port for generation-fenced emergency
// infrastructure operations (Phase 2A, zero tenant content exposure).
type OpsController interface {
	RevokeWorkspaceAccess(ctx context.Context, wsRef string, expectedWSGen uint64) error
	RevokeSlotAccess(ctx context.Context, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) error
	DetachSlot(ctx context.Context, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) error
	DestroyWorkspace(ctx context.Context, wsRef string, expectedWSGen uint64) error
}

// FramePreviewRequest requests one on-demand keyframe for a single graphical slot.
type FramePreviewRequest struct {
	WorkspaceRef         string
	SlotRef              string
	ExpectedWorkspaceGen uint64 // optional generation fence enforced when non-zero (H11)
	ExpectedSlotGen      uint64 // optional generation fence enforced when non-zero (H11)
	Format               string // "png" | "webp" (default "png")
	MaxWidth             int    // 64..1920 (0 uses runtime default)
}

// FramePreviewResult holds one sanitized binary frame payload.
type FramePreviewResult struct {
	ContentType string
	Data        []byte
	Width       int
	Height      int
	Surface     string
	CapturedAt  time.Time
}

// FramePreviewer is the focused optional port for single-slot on-demand frame
// capture (Phase 2B; zero background thumbnail walls).
type FramePreviewer interface {
	CaptureSlotFrame(ctx context.Context, req FramePreviewRequest) (FramePreviewResult, error)
}

// LiveSessionRequest requests an on-demand live view (or takeover) session
// bound strictly to (FleetSessionID, ActorSubject).
type LiveSessionRequest struct {
	FleetSessionID         string
	WorkspaceRef           string
	SlotRef                string
	ActorSubject           string
	TicketID               string
	ProtocolProfile        string // "auto" | "product-terminal.v1" | "product-rfb.v1"
	AccessMode             AccessMode
	AllowControl           bool
	ExpectedWorkspaceGen   uint64
	ExpectedSlotGen        uint64
	TicketTTLSeconds       int
	ControlLeaseTTLSeconds int
}

// LiveSessionSummary is the sanitized wire DTO for an active Fleet live session.
// Raw internal host/port/container/Live-Authority ticket values never leave the server (H2).
type LiveSessionSummary struct {
	SessionID           string     `json:"session_id"`
	ResourceRef         string     `json:"resource_ref"`
	SlotRef             string     `json:"slot_ref"`
	ProtocolProfile     string     `json:"protocol_profile"`
	AccessMode          AccessMode `json:"access_mode"`
	SupportsDynamicMode bool       `json:"supports_dynamic_mode"`
	ControlFence        uint64     `json:"control_fence,omitempty"`
	WebSocketPath       string     `json:"websocket_path"`
	ConnectSubprotocol  string     `json:"connect_subprotocol"`
	ExpiresAt           time.Time  `json:"expires_at"`
	IdleReclaimPaused   bool       `json:"idle_reclaim_paused"`
}

// LiveModeResult reports the new access posture after a live mode switch.
type LiveModeResult struct {
	SessionID    string     `json:"session_id"`
	AccessMode   AccessMode `json:"access_mode"`
	ControlFence uint64     `json:"control_fence,omitempty"`
	TicketID     string     `json:"ticket_id,omitempty"`
}

// LiveController is the focused optional port for on-demand live view,
// session-bound same-origin WebSocket bridging, fenced human takeover,
// and lifecycle-tied revocation (H1, H2, H3, H7, H8).
type LiveController interface {
	SupportedProtocols() []string
	IssueLiveSession(ctx context.Context, req LiveSessionRequest) (LiveSessionSummary, error)
	ResolveLiveSessionTarget(fleetSessionID, actorSubject, sessionID string) (wsRef, slotRef string, ok bool)
	UpdateLiveSessionMode(ctx context.Context, fleetSessionID, actorSubject, sessionID string, mode AccessMode, allowControl bool, ticketID string) (LiveModeResult, error)
	RevokeLiveSession(ctx context.Context, fleetSessionID, actorSubject, sessionID string) error
	RevokeFleetSession(fleetSessionID string)
	RevokeAllSessions()
	ServeLiveWebSocket(w http.ResponseWriter, r *http.Request, fleetSessionID, actorSubject, sessionID string) error
}

// RecordingSummary is the sanitized Tier 2 DTO for a slot recording (zero host paths).
type RecordingSummary struct {
	RecordingRef string     `json:"recording_ref"`
	ResourceRef  string     `json:"resource_ref"`
	SlotRef      string     `json:"slot_ref,omitempty"`
	State        string     `json:"state"`
	Width        int        `json:"width,omitempty"`
	Height       int        `json:"height,omitempty"`
	FPS          int        `json:"fps,omitempty"`
	DurationMS   uint64     `json:"duration_ms"`
	BytesTotal   int64      `json:"bytes_total"`
	Playable     bool       `json:"playable"`
	CreatedAt    time.Time  `json:"created_at"`
	FinalizedAt  *time.Time `json:"finalized_at,omitempty"`
}

// RecordingFinalizeResponse wraps RecordingSummary with honest async state (M10).
type RecordingFinalizeResponse struct {
	Recording     RecordingSummary `json:"recording"`
	AcceptedAsync bool             `json:"accepted_async"`
}

// RecordingListResponse is returned by GET /api/v1/workspaces/{ref}/slots/{slot_ref}/recordings.
type RecordingListResponse struct {
	ResourceRef string             `json:"resource_ref"`
	SlotRef     string             `json:"slot_ref"`
	Items       []RecordingSummary `json:"items"`
}

// PlaybackGrantSummary is returned by POST /api/v1/recordings/{rec_ref}/playback-grants (H4).
type PlaybackGrantSummary struct {
	GrantID      string    `json:"grant_id"`
	RecordingRef string    `json:"recording_ref"`
	VideoPath    string    `json:"video_path"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// RecordingVideoStream wraps an open seekable VP8 WebM stream plus cleanup.
type RecordingVideoStream struct {
	Reader      io.ReadSeeker
	Close       func() error
	ContentType string
	ModTime     time.Time
	SizeBytes   int64
}

// RecordingController is the focused optional port for sanitized recording
// listing, optional start/finalize control, and bounded HTTP 206 Range playback.
type RecordingController interface {
	ListSlotRecordings(ctx context.Context, wsRef, slotRef string, limit int) (RecordingListResponse, error)
	StartSlotRecording(ctx context.Context, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) (RecordingSummary, error)
	FinalizeRecording(ctx context.Context, recordingRef string) (RecordingSummary, bool, error)
	OpenRecordingVideo(ctx context.Context, recordingRef string) (RecordingVideoStream, error)
}

// VersionedRecordingFinalizer is an optional capability interface implemented
// by RecordingControllers that can atomically verify an expected recording
// version before finalizing (ADR 0065 H04).
type VersionedRecordingFinalizer interface {
	FinalizeRecordingIfVersion(ctx context.Context, recordingRef, expectedVersion string) (RecordingSummary, bool, error)
}

// RecordingInvalidationNotifier is optionally implemented by RecordingControllers
// (such as federation.Router) to push immediate revocation of cached playback
// grants when a remote peer is removed or its catalog is invalidated (ADR 0065 M13).
type RecordingInvalidationNotifier interface {
	OnRecordingInvalidated(fn func(recordingRef string)) func()
}

// RecordingRefValidator is optionally implemented by RecordingControllers
// (such as federation.Router) so Server can pin a recording reference against
// LRU eviction during playback-grant issuance and check lock-free atomic
// invalidation right before activating the grant (ADR 0065 M13).
type RecordingRefValidator interface {
	HasRecordingRef(recordingRef string) bool
	PinRecordingRef(recordingRef string) (isValid func() bool, unpin func(), ok bool)
}

// CanonicalRecordingModTime returns the canonical modification timestamp shared
// by List, Finalize, and OpenRecordingVideo for version/ETag derivation (M11).
func CanonicalRecordingModTime(createdAt time.Time, finalizedAt *time.Time) time.Time {
	if finalizedAt != nil && !finalizedAt.IsZero() {
		return finalizedAt.UTC()
	}
	return createdAt.UTC()
}

// RecordingVersion returns the canonical version token for a recording's size
// and modification timestamp (M11).
func RecordingVersion(sizeBytes int64, modTime time.Time) string {
	return fmt.Sprintf("v1-%d-%d", sizeBytes, modTime.UTC().UnixNano())
}

// SummaryRecordingVersion returns the canonical version token derived from a
// RecordingSummary, matching OpenRecordingVideo's ModTime and SizeBytes (M11).
func SummaryRecordingVersion(rec RecordingSummary) string {
	return RecordingVersion(rec.BytesTotal, CanonicalRecordingModTime(rec.CreatedAt, rec.FinalizedAt))
}
