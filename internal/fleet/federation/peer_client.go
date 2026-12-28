package federation

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/shell-echo/sandbox/internal/fleet"
)

// PeerClient is the core read-only inventory port for one remote cluster/node
// participating in Fleet Federation (ADR 0065).
type PeerClient interface {
	PeerID() string
	ClusterAlias() string
	FetchInventory(ctx context.Context) (InventoryPayload, error)
}

// PeerOpsClient is the focused optional capability interface for remote
// generation-fenced emergency operations on a peer.
type PeerOpsClient interface {
	ExecuteOp(ctx context.Context, delegation string, req OpsActionRequest) (OpsActionResponse, error)
}

// PeerFrameClient is the focused optional capability interface for remote
// on-demand single-slot frame capture on a peer.
type PeerFrameClient interface {
	CaptureFrame(ctx context.Context, delegation string, req FramePreviewRequest) (fleet.FramePreviewResult, error)
}

// PeerLiveClient is the focused optional capability interface for remote
// live observation, fenced takeover, and WebSocket bridging on a peer.
type PeerLiveClient interface {
	SupportedProtocols() []string
	IssueLiveSession(ctx context.Context, delegation string, req LiveSessionCreateRequest) (LiveSessionCreateResponse, error)
	UpdateLiveSessionMode(ctx context.Context, delegation string, peerSessionID string, req LiveModeUpdateRequest) (LiveModeUpdateResponse, error)
	RevokeLiveSession(ctx context.Context, delegation string, peerSessionID string) error
	BridgeLiveWebSocket(w http.ResponseWriter, r *http.Request, delegation string, peerSessionID, peerConnectToken, protocol string, livenessCheck func(ctx context.Context) bool) error
}

// PeerRecordingClient is the focused optional capability interface for remote
// recording listing, control, and version-pinned Seekable WebM Range playback.
type PeerRecordingClient interface {
	ListRecordings(ctx context.Context, delegation string, wsHandle, slotHandle string, limit int) (RecordingListResponse, error)
	StartRecording(ctx context.Context, delegation string, req RecordingStartRequest) (PeerRecordingItem, error)
	FinalizeRecording(ctx context.Context, delegation string, wsHandle, slotHandle, recHandle, recVersion string) (RecordingFinalizeResponse, error)
	OpenRecordingVideo(ctx context.Context, signDelegation func(ctx context.Context) (string, error), recHandle, recVersion string, expectedSize int64, livenessCheck func(ctx context.Context) bool) (fleet.RecordingVideoStream, error)
}

// PeerInventorySource adapts any PeerClient into a sanitized fleet.InventorySource
// with Hub-owned source identity, cluster alias, and scoped v2 HMAC refs (ADR 0065).
type PeerInventorySource struct {
	peer         PeerClient
	sourceName   string
	sourceID     string
	clusterAlias string
}

// NewPeerInventorySource constructs a read-only fleet.InventorySource over peer.
func NewPeerInventorySource(peer PeerClient) (*PeerInventorySource, error) {
	if peer == nil {
		return nil, errors.New("federation inventory source requires a non-nil PeerClient")
	}
	peerID := strings.TrimSpace(peer.PeerID())
	if !fleet.IsValidClusterAlias(peerID) {
		return nil, errors.New("federation peer id must match ^[a-z0-9][a-z0-9-]{0,31}$")
	}
	alias := strings.TrimSpace(peer.ClusterAlias())
	if alias == "" {
		alias = peerID
	}
	if !fleet.IsValidClusterAlias(alias) {
		return nil, errors.New("federation cluster_alias must match ^[a-z0-9][a-z0-9-]{0,31}$")
	}
	return &PeerInventorySource{
		peer:         peer,
		sourceName:   "peer-" + peerID,
		sourceID:     peerID,
		clusterAlias: alias,
	}, nil
}

// Descriptor returns Hub-configured source identity and cluster alias.
func (s *PeerInventorySource) Descriptor() fleet.SourceDescriptor {
	return fleet.SourceDescriptor{
		Name:         s.sourceName,
		SourceID:     s.sourceID,
		ClusterAlias: s.clusterAlias,
		ScopedRefs:   true,
	}
}

// Fetch pulls remote inventory from the peer and normalizes it into SourceSnapshot
// without ever trusting peer-supplied source names or cluster aliases.
func (s *PeerInventorySource) Fetch(ctx context.Context) (fleet.SourceSnapshot, error) {
	payload, err := s.peer.FetchInventory(ctx)
	if err != nil {
		return fleet.SourceSnapshot{}, err
	}
	if payload.ProtocolVersion != ProtocolVersion {
		return fleet.SourceSnapshot{}, ErrPeerProtocol
	}
	if strings.TrimSpace(payload.SourceEpoch) == "" || payload.ObservedAt.IsZero() {
		return fleet.SourceSnapshot{}, ErrPeerProtocol
	}
	if len(payload.Workspaces) > MaxWorkspacesPerPeer {
		payload.Workspaces = payload.Workspaces[:MaxWorkspacesPerPeer]
		payload.Degraded = true
	}

	workspaces := make([]fleet.RawWorkspace, 0, len(payload.Workspaces))
	degraded := payload.Degraded
	for _, pw := range payload.Workspaces {
		wsHandle := strings.TrimSpace(pw.WorkspaceHandle)
		tenantHandle := strings.TrimSpace(pw.TenantHandle)
		if wsHandle == "" || tenantHandle == "" {
			degraded = true
			continue
		}
		if len(pw.Slots) > MaxSlotsPerWorkspace {
			pw.Slots = pw.Slots[:MaxSlotsPerWorkspace]
			degraded = true
		}
		slots := make([]fleet.RawSlot, 0, len(pw.Slots))
		for _, ps := range pw.Slots {
			sh := strings.TrimSpace(ps.SlotHandle)
			if sh == "" {
				degraded = true
				continue
			}
			slots = append(slots, fleet.RawSlot{
				SlotID:              sh,
				SlotHandle:          sh,
				CapabilityID:        ps.CapabilityID,
				SlotGeneration:      ps.SlotGeneration,
				AccessMode:          ps.AccessMode,
				State:               ps.State,
				WarmHit:             ps.WarmHit,
				MemoryLimitBytes:    ps.MemoryLimitBytes,
				EgressPolicyRef:     ps.EgressPolicyAlias,
				LastErrorCode:       ps.ErrorCategory,
				CreatedAt:           ps.CreatedAt,
				UpdatedAt:           ps.UpdatedAt,
				LastActivity:        ps.LastActivity,
				LastActivityUnknown: ps.LastActivityUnknown,
				Pinned:              ps.Pinned,
				ActiveStream:        ps.ActiveStream,
			})
		}
		workspaces = append(workspaces, fleet.RawWorkspace{
			WorkspaceID:      wsHandle,
			WorkspaceHandle:  wsHandle,
			TenantID:         tenantHandle,
			Generation:       pw.Generation,
			State:            pw.State,
			IsolationProfile: pw.IsolationProfile,
			NetworkPolicyRef: pw.EgressPolicyAlias,
			WorkspaceKeyHash: wsHandle,
			Quarantined:      pw.Quarantined,
			CreatedAt:        pw.CreatedAt,
			UpdatedAt:        pw.UpdatedAt,
			Slots:            slots,
		})
	}

	quarantined := make([]fleet.RawQuarantinedSlot, 0, len(payload.Quarantined))
	for _, pq := range payload.Quarantined {
		if strings.TrimSpace(pq.SlotHandle) == "" {
			continue
		}
		quarantined = append(quarantined, fleet.RawQuarantinedSlot{
			SlotID:           strings.TrimSpace(pq.SlotHandle),
			Running:          pq.Running,
			WorkspaceKeyHash: strings.TrimSpace(pq.WorkspaceHandle),
			CapabilityID:     pq.CapabilityID,
			ObservedAt:       pq.ObservedAt,
		})
	}

	return fleet.SourceSnapshot{
		ObservedAt:  payload.ObservedAt,
		SourceEpoch: strings.TrimSpace(payload.SourceEpoch),
		Degraded:    degraded,
		Workspaces:  workspaces,
		Quarantined: quarantined,
		WarmPool:    payload.WarmPool,
		Quota:       payload.Quota,
		Hibernation: payload.Hibernation,
		Erasure:     payload.Erasure,
	}, nil
}
