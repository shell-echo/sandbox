// Package federation provides Hub-Spoke multi-cluster inventory aggregation,
// target-bound Ed25519 delegation, atomic operation deduplication, and
// cross-node routing across Fleet capability ports (ADR 0065).
//
// Containment invariant: this package depends ONLY on Go stdlib,
// internal/fleet, and internal/secretfile (zero third-party dependencies,
// zero config/driver/composable/provider/product/server imports).
package federation

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image/png"
	"time"

	"github.com/shell-echo/sandbox/internal/fleet"
)

const (
	ProtocolVersion        = "fleet-federation.v1"
	MaxFramePayloadBytes   = 8 << 20 // 8 MiB
	MaxFrameDimension      = 1920
	MaxInventoryBodyBytes  = 4 << 20 // 4 MiB
	MaxControlBodyBytes    = 256 << 10
	MaxWorkspacesPerPeer   = 2048
	MaxSlotsPerWorkspace   = 64
	MaxPeerControlLeaseSec = 60
)

var (
	ErrPeerUnavailable    = errors.New("federation peer is unavailable")
	ErrPeerProtocol       = errors.New("federation peer returned invalid response")
	ErrDelegationInvalid  = errors.New("federation delegation token is invalid or expired")
	ErrDuplicateOperation = errors.New("federation operation_id is already in flight or consumed")
	ErrEpochMismatch      = errors.New("federation peer source epoch mismatch")
	ErrRecordingVersion   = errors.New("federation recording version changed during playback")
)

// Federation action constants carried inside signed DelegationClaims.
const (
	ActionOpsRevokeWorkspace = "ops.revoke_workspace"
	ActionOpsRevokeSlot      = "ops.revoke_slot"
	ActionOpsDetachSlot      = "ops.detach_slot"
	ActionOpsDestroyWS       = "ops.destroy_workspace"
	ActionFramePreview       = "frame.preview"
	ActionLiveIssue          = "live.issue"
	ActionLiveMode           = "live.mode"
	ActionLiveRevoke         = "live.revoke"
	ActionLiveConnect        = "live.connect"
	ActionRecordingList      = "recording.list"
	ActionRecordingStart     = "recording.start"
	ActionRecordingFinalize  = "recording.finalize"
	ActionRecordingPlay      = "recording.play"
)

// PeerSlot is the sanitized federation wire DTO for one remote capability slot.
type PeerSlot struct {
	SlotHandle          string    `json:"slot_handle"`
	CapabilityID        string    `json:"capability_id"`
	SlotGeneration      uint64    `json:"slot_generation"`
	AccessMode          string    `json:"access_mode"`
	State               string    `json:"state"`
	WarmHit             bool      `json:"warm_hit,omitempty"`
	MemoryLimitBytes    int64     `json:"memory_limit_bytes,omitempty"`
	EgressPolicyAlias   string    `json:"egress_policy_alias,omitempty"`
	ErrorCategory       string    `json:"error_category,omitempty"`
	CreatedAt           time.Time `json:"created_at,omitempty"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
	LastActivity        time.Time `json:"last_activity,omitempty"`
	LastActivityUnknown bool      `json:"last_activity_unknown,omitempty"`
	Pinned              bool      `json:"pinned,omitempty"`
	ActiveStream        bool      `json:"active_stream,omitempty"`
}

// PeerWorkspace is the sanitized federation wire DTO for one remote workspace.
type PeerWorkspace struct {
	WorkspaceHandle   string                 `json:"workspace_handle"`
	TenantHandle      string                 `json:"tenant_handle"`
	Generation        uint64                 `json:"generation"`
	State             string                 `json:"state"`
	IsolationProfile  fleet.IsolationProfile `json:"isolation_profile"`
	EgressPolicyAlias string                 `json:"egress_policy_alias,omitempty"`
	Quarantined       bool                   `json:"quarantined,omitempty"`
	CreatedAt         time.Time              `json:"created_at,omitempty"`
	UpdatedAt         time.Time              `json:"updated_at,omitempty"`
	Slots             []PeerSlot             `json:"slots"`
}

// PeerQuarantined is the sanitized federation wire DTO for one quarantined slot.
type PeerQuarantined struct {
	SlotHandle      string    `json:"slot_handle"`
	WorkspaceHandle string    `json:"workspace_handle,omitempty"`
	Running         bool      `json:"running"`
	CapabilityID    string    `json:"capability_id,omitempty"`
	ObservedAt      time.Time `json:"observed_at,omitempty"`
}

// InventoryPayload is the dedicated /federation/v1/inventory response schema.
type InventoryPayload struct {
	ProtocolVersion string                   `json:"protocol_version"`
	SourceEpoch     string                   `json:"source_epoch"`
	ObservedAt      time.Time                `json:"observed_at"`
	Degraded        bool                     `json:"degraded,omitempty"`
	Workspaces      []PeerWorkspace          `json:"workspaces"`
	Quarantined     []PeerQuarantined        `json:"quarantined,omitempty"`
	WarmPool        fleet.WarmPoolSnapshot   `json:"warm_pool,omitempty"`
	Quota           fleet.QuotaSummary       `json:"quota,omitempty"`
	Hibernation     fleet.HibernationSummary `json:"hibernation,omitempty"`
	Erasure         fleet.ErasureSummary     `json:"erasure,omitempty"`
}

// OpsActionRequest is sent from Hub to Peer for generation-fenced emergency ops.
type OpsActionRequest struct {
	Action          string `json:"action"`
	WorkspaceHandle string `json:"workspace_handle"`
	SlotHandle      string `json:"slot_handle,omitempty"`
	ExpectedWSGen   uint64 `json:"expected_workspace_generation"`
	ExpectedSlotGen uint64 `json:"expected_slot_generation,omitempty"`
}

// OpsActionResponse is returned by Peer after executing an emergency op.
type OpsActionResponse struct {
	OperationID string    `json:"operation_id"`
	Outcome     string    `json:"outcome"`
	CompletedAt time.Time `json:"completed_at"`
}

// FramePreviewRequest is sent from Hub to Peer for an on-demand single frame.
type FramePreviewRequest struct {
	WorkspaceHandle string `json:"workspace_handle"`
	SlotHandle      string `json:"slot_handle"`
	ExpectedWSGen   uint64 `json:"expected_workspace_generation"`
	ExpectedSlotGen uint64 `json:"expected_slot_generation"`
	Format          string `json:"format"`
	MaxWidth        int    `json:"max_width,omitempty"`
}

// LiveSessionCreateRequest is sent from Hub to Peer to open a live session.
type LiveSessionCreateRequest struct {
	WorkspaceHandle        string           `json:"workspace_handle"`
	SlotHandle             string           `json:"slot_handle"`
	ProtocolProfile        string           `json:"protocol_profile"`
	AccessMode             fleet.AccessMode `json:"access_mode"`
	AllowControl           bool             `json:"allow_control"`
	ExpectedWSGen          uint64           `json:"expected_workspace_generation"`
	ExpectedSlotGen        uint64           `json:"expected_slot_generation"`
	TicketTTLSeconds       int              `json:"ticket_ttl_seconds"`
	ControlLeaseTTLSeconds int              `json:"control_lease_ttl_seconds"`
}

// LiveSessionCreateResponse is returned by Peer; Hub NEVER forwards PeerSessionID
// or PeerConnectToken to the browser.
type LiveSessionCreateResponse struct {
	PeerSessionID       string           `json:"peer_session_id"`
	ProtocolProfile     string           `json:"protocol_profile"`
	AccessMode          fleet.AccessMode `json:"access_mode"`
	SupportsDynamicMode bool             `json:"supports_dynamic_mode"`
	ControlFence        uint64           `json:"control_fence,omitempty"`
	PeerConnectToken    string           `json:"peer_connect_token"`
	ExpiresAt           time.Time        `json:"expires_at"`
	IdleReclaimPaused   bool             `json:"idle_reclaim_paused"`
}

// LiveModeUpdateRequest is sent from Hub to Peer to switch RFB view/control mode.
type LiveModeUpdateRequest struct {
	AccessMode             fleet.AccessMode `json:"access_mode"`
	AllowControl           bool             `json:"allow_control"`
	ControlLeaseTTLSeconds int              `json:"control_lease_ttl_seconds,omitempty"`
}

// LiveModeUpdateResponse is returned by Peer after updating live access mode.
type LiveModeUpdateResponse struct {
	AccessMode   fleet.AccessMode `json:"access_mode"`
	ControlFence uint64           `json:"control_fence,omitempty"`
}

// PeerRecordingItem is the sanitized federation DTO for one remote recording.
type PeerRecordingItem struct {
	RecordingHandle  string     `json:"recording_handle"`
	RecordingVersion string     `json:"recording_version"`
	State            string     `json:"state"`
	Width            int        `json:"width,omitempty"`
	Height           int        `json:"height,omitempty"`
	FPS              int        `json:"fps,omitempty"`
	DurationMS       uint64     `json:"duration_ms"`
	BytesTotal       int64      `json:"bytes_total"`
	Playable         bool       `json:"playable"`
	ContentType      string     `json:"content_type,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	FinalizedAt      *time.Time `json:"finalized_at,omitempty"`
}

// RecordingListResponse is returned by Peer when listing recordings for a slot.
type RecordingListResponse struct {
	Items []PeerRecordingItem `json:"items"`
}

// RecordingStartRequest is sent from Hub to Peer to start recording a slot.
type RecordingStartRequest struct {
	WorkspaceHandle string `json:"workspace_handle"`
	SlotHandle      string `json:"slot_handle"`
	ExpectedWSGen   uint64 `json:"expected_workspace_generation"`
	ExpectedSlotGen uint64 `json:"expected_slot_generation"`
}

// RecordingFinalizeResponse is returned by Peer after finalizing a recording.
type RecordingFinalizeResponse struct {
	Recording     PeerRecordingItem `json:"recording"`
	AcceptedAsync bool              `json:"accepted_async"`
}

// ValidateFrameImage enforces strict MIME allowlist (image/png or image/webp),
// payload size ceiling, and decoded header dimensions <= MaxFrameDimension (ADR 0065 H5).
func ValidateFrameImage(contentType string, data []byte) (int, int, error) {
	if len(data) == 0 || len(data) > MaxFramePayloadBytes {
		return 0, 0, fmt.Errorf("%w: frame size out of bounds", ErrPeerProtocol)
	}
	switch contentType {
	case "image/png":
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return 0, 0, fmt.Errorf("%w: invalid png header", ErrPeerProtocol)
		}
		if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > MaxFrameDimension || cfg.Height > MaxFrameDimension {
			return 0, 0, fmt.Errorf("%w: png dimensions out of bounds", ErrPeerProtocol)
		}
		return cfg.Width, cfg.Height, nil
	case "image/webp":
		w, h, err := parseWebPDimensions(data)
		if err != nil {
			return 0, 0, fmt.Errorf("%w: %v", ErrPeerProtocol, err)
		}
		if w <= 0 || h <= 0 || w > MaxFrameDimension || h > MaxFrameDimension {
			return 0, 0, fmt.Errorf("%w: webp dimensions out of bounds", ErrPeerProtocol)
		}
		return w, h, nil
	default:
		return 0, 0, fmt.Errorf("%w: unsupported frame media type", ErrPeerProtocol)
	}
}

// SanitizeFrameSurface maps peer-reported surface metadata to a closed
// safe enum so an untrusted peer cannot inject paths, IPs, or diagnostics (M07).
func SanitizeFrameSurface(raw string) string {
	switch raw {
	case "", "desktop", "desktop_display", "browser", "terminal", "unknown":
		return raw
	default:
		return "unknown"
	}
}

// SanitizeRecordingState maps peer-reported recording state to a closed enum (M07).
func SanitizeRecordingState(raw string) string {
	switch raw {
	case "starting", "recording", "finalizing", "ready", "finalized", "failed", "deleted":
		return raw
	default:
		return "unknown"
	}
}

// parseWebPDimensions validates RIFF/WEBP framing, container/chunk lengths, and
// extracts width/height from VP8, VP8L, or VP8X headers (with trailing image chunk)
// without trusting peer-reported headers (L03).
func parseWebPDimensions(data []byte) (int, int, error) {
	if len(data) < 30 || string(data[0:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return 0, 0, errors.New("invalid webp container")
	}
	riffSize := int(binary.LittleEndian.Uint32(data[4:8]))
	if riffSize < 22 || riffSize+8 > len(data) {
		return 0, 0, errors.New("truncated webp RIFF payload")
	}
	chunk := string(data[12:16])
	chunkSize := int(binary.LittleEndian.Uint32(data[16:20]))
	if chunkSize <= 0 || 20+chunkSize > riffSize+8 {
		return 0, 0, errors.New("invalid webp chunk size")
	}
	switch chunk {
	case "VP8X":
		if chunkSize != 10 || len(data) < 30 {
			return 0, 0, errors.New("invalid VP8X header")
		}
		w := 1 + (int(data[24]) | (int(data[25]) << 8) | (int(data[26]) << 16))
		h := 1 + (int(data[27]) | (int(data[28]) << 8) | (int(data[29]) << 16))
		// L03: Require a valid trailing VP8/VP8L/ANMF bitstream chunk whose inner
		// image dimensions parse cleanly and fit within the declared VP8X canvas.
		if !hasValidWebPImageChunk(data[30:riffSize+8], w, h) {
			return 0, 0, errors.New("VP8X missing valid image bitstream chunk")
		}
		return w, h, nil
	case "VP8 ":
		if chunkSize < 10 || len(data) < 30 || data[23] != 0x9d || data[24] != 0x01 || data[25] != 0x2a {
			return 0, 0, errors.New("invalid VP8 keyframe signature")
		}
		w := int(binary.LittleEndian.Uint16(data[26:28]) & 0x3fff)
		h := int(binary.LittleEndian.Uint16(data[28:30]) & 0x3fff)
		return w, h, nil
	case "VP8L":
		if chunkSize < 5 || len(data) < 25 || data[20] != 0x2f {
			return 0, 0, errors.New("invalid VP8L signature")
		}
		bits := binary.LittleEndian.Uint32(data[21:25])
		w := int(bits&0x3fff) + 1
		h := int((bits>>14)&0x3fff) + 1
		return w, h, nil
	default:
		return 0, 0, errors.New("unsupported webp chunk")
	}
}

func hasValidWebPImageChunk(rest []byte, canvasW, canvasH int) bool {
	return hasValidWebPImageChunkDepth(rest, canvasW, canvasH, 0)
}

func hasValidWebPImageChunkDepth(rest []byte, canvasW, canvasH, depth int) bool {
	if depth > 1 {
		return false
	}
	for len(rest) >= 8 {
		tag := string(rest[0:4])
		sz := int(binary.LittleEndian.Uint32(rest[4:8]))
		if sz < 0 || 8+sz > len(rest) {
			return false
		}
		payload := rest[8 : 8+sz]
		switch tag {
		case "VP8 ":
			if sz >= 10 && payload[3] == 0x9d && payload[4] == 0x01 && payload[5] == 0x2a {
				iw := int(binary.LittleEndian.Uint16(payload[6:8]) & 0x3fff)
				ih := int(binary.LittleEndian.Uint16(payload[8:10]) & 0x3fff)
				if iw > 0 && ih > 0 && iw <= canvasW && ih <= canvasH {
					return true
				}
			}
			return false
		case "VP8L":
			if sz >= 5 && payload[0] == 0x2f {
				bits := binary.LittleEndian.Uint32(payload[1:5])
				iw := int(bits&0x3fff) + 1
				ih := int((bits>>14)&0x3fff) + 1
				if iw > 0 && ih > 0 && iw <= canvasW && ih <= canvasH {
					return true
				}
			}
			return false
		case "ANMF":
			// L03: Verify both ANMF frame dimensions AND that the embedded frame payload
			// contains a valid VP8 / VP8L image bitstream chunk (non-nested).
			if depth == 0 && sz > 16 {
				fw := 1 + (int(payload[6]) | (int(payload[7]) << 8) | (int(payload[8]) << 16))
				fh := 1 + (int(payload[9]) | (int(payload[10]) << 8) | (int(payload[11]) << 16))
				if fw > 0 && fh > 0 && fw <= canvasW && fh <= canvasH && hasValidWebPImageChunkDepth(payload[16:], fw, fh, depth+1) {
					return true
				}
			}
			return false
		}
		step := 8 + sz
		if step%2 == 1 && step < len(rest) {
			step++
		}
		rest = rest[step:]
	}
	return false
}
