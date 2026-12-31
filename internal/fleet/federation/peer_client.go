package federation

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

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
	if len(payload.Instances) > MaxInstancesPerPeer {
		payload.Instances = payload.Instances[:MaxInstancesPerPeer]
		payload.Degraded = true
	}

	degraded := payload.Degraded
	runtimes := make([]fleet.RawRuntimeSummary, 0, len(payload.Runtimes))
	for _, prt := range payload.Runtimes {
		iso := prt.IsolationProfile
		if !fleet.IsValidIsolationProfile(iso) {
			iso = fleet.IsolationUnknown
		}
		caps := make([]string, 0, len(prt.Capabilities))
		for _, c := range prt.Capabilities {
			if clean := fleet.SanitizeFeatureFlag(c); clean != "" {
				caps = append(caps, clean)
			}
		}
		runtimes = append(runtimes, fleet.RawRuntimeSummary{
			RuntimeKind:      string(fleet.NormalizeRuntimeKind(prt.RuntimeKind)),
			IsolationProfile: iso,
			Healthy:          prt.Healthy,
			Version:          fleet.SanitizeVersion(prt.Version),
			Capabilities:     caps,
			ObservedAt:       prt.ObservedAt,
		})
	}

	workspaces := make([]fleet.RawWorkspace, 0, len(payload.Workspaces))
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
			var slProjected *fleet.RawProjectedMountSummary
			if ps.ProjectedMount != nil {
				slProjected = convertPeerProjectedMount(ps.ProjectedMount)
			}
			var slRes *fleet.RawResourceStats
			if ps.Resources != nil {
				slRes = convertPeerResources(ps.Resources)
			}
			var lease *fleet.RawControlLease
			if ps.ControlLease != nil && ps.ControlLease.Active {
				var exp time.Time
				if ps.ControlLease.ExpiresInSeconds > 0 {
					exp = payload.ObservedAt.Add(time.Duration(ps.ControlLease.ExpiresInSeconds) * time.Second)
				}
				lease = &fleet.RawControlLease{
					Active:       true,
					Holder:       strings.TrimSpace(ps.ControlLease.HolderAlias),
					ControlFence: ps.ControlLease.ControlFence,
					ExpiresAt:    exp,
				}
			}
			var readyAt time.Time
			if ps.UptimeSeconds > 0 && !payload.ObservedAt.IsZero() {
				readyAt = payload.ObservedAt.Add(-time.Duration(ps.UptimeSeconds) * time.Second)
			}
			slots = append(slots, fleet.RawSlot{
				SlotID:              sh,
				SlotHandle:          sh,
				CapabilityID:        fleet.NormalizeCapabilityType(ps.CapabilityID),
				CapabilitySource:    string(fleet.NormalizeCapabilitySource(ps.CapabilitySource)),
				CapabilityVersion:   fleet.SanitizeVersion(ps.CapabilityVersion),
				CapabilityCategory:  fleet.NormalizeCapabilityCategory(ps.Category),
				AdapterKind:         fleet.NormalizeAdapterKind(ps.AdapterKind),
				WorkspaceMountMode:  fleet.NormalizeWorkspaceMountMode(ps.WorkspaceMountMode),
				SpecDigestShort:     fleet.SanitizeShortDigest(ps.SpecDigestShort),
				SlotGeneration:      ps.SlotGeneration,
				AccessMode:          ps.AccessMode,
				State:               ps.State,
				WarmHit:             ps.WarmHit,
				MemoryLimitBytes:    ps.MemoryLimitBytes,
				NanoCPUs:            ps.NanoCPUs,
				PidsLimit:           ps.PidsLimit,
				IdleDetachTTL:       time.Duration(max(int64(0), ps.IdleTTLSeconds)) * time.Second,
				MaxLifetime:         time.Duration(max(int64(0), ps.MaxLifetimeSeconds)) * time.Second,
				ReadyAt:             readyAt,
				EgressPolicyRef:     ps.EgressPolicyAlias,
				LastErrorCode:       ps.ErrorCategory,
				CreatedAt:           ps.CreatedAt,
				UpdatedAt:           ps.UpdatedAt,
				LastActivity:        ps.LastActivity,
				LastActivityUnknown: ps.LastActivityUnknown,
				Pinned:              ps.Pinned,
				ActiveStream:        ps.ActiveStream,
				ProjectedMount:      slProjected,
				Resources:           slRes,
				ActiveExecJobs:      ps.ActiveExecJobs,
				ActiveLiveConns:     ps.ActiveLiveConns,
				ActiveGatewayConns:  ps.ActiveGatewayConns,
				ActiveRecordings:    ps.ActiveRecordings,
				ControlLease:        lease,
			})
		}

		var wsStorage *fleet.RawStorageSummary
		if pw.Storage != nil {
			wsStorage = &fleet.RawStorageSummary{
				Backend:          string(fleet.NormalizeStorageBackend(string(pw.Storage.Backend))),
				SyncState:        string(fleet.NormalizeStorageSyncState(string(pw.Storage.SyncState))),
				DirtyPending:     pw.Storage.DirtyPending,
				Generation:       pw.Storage.StorageGeneration,
				ETagShort:        fleet.SanitizeShortDigest(pw.Storage.ETagShort),
				Tier1Tmpfs:       pw.Storage.Tier1Tmpfs,
				Tier2Local:       pw.Storage.Tier2Local,
				Tier3Cloud:       pw.Storage.Tier3Cloud,
				LastSyncAt:       parseOptionalRFC3339(pw.Storage.LastSyncAt),
				SnapshotCount:    pw.Storage.SnapshotCount,
				SnapshotBytes:    pw.Storage.SnapshotBytes,
				LatestSnapshotAt: parseOptionalRFC3339(pw.Storage.LatestSnapshotAt),
			}
		}
		var wsNet *fleet.RawNetworkSummary
		if pw.Network != nil {
			wsNet = &fleet.RawNetworkSummary{
				Mode:              string(fleet.NormalizeNetworkMode(string(pw.Network.Mode))),
				PolicyRef:         fleet.NormalizeEgressPolicyAlias(pw.Network.PolicyAlias),
				Allowed:           pw.Network.Allowed,
				Denied:            pw.Network.Denied,
				QuotaExceeded:     pw.Network.QuotaExceeded,
				Revoked:           pw.Network.Revoked,
				Errors:            pw.Network.Errors,
				LastBlockedReason: fleet.SanitizeEgressBlockReason(pw.Network.LastBlockedReason),
				LastBlockedAt:     parseOptionalRFC3339(pw.Network.LastBlockedAt),
			}
		}
		var wsProjected *fleet.RawProjectedMountSummary
		if pw.ProjectedMount != nil {
			wsProjected = convertPeerProjectedMount(pw.ProjectedMount)
		}
		recentJobs, jobsTrunc := convertPeerExecJobs(pw.RecentExecJobs)
		if jobsTrunc {
			degraded = true
		}

		workspaces = append(workspaces, fleet.RawWorkspace{
			WorkspaceID:      wsHandle,
			WorkspaceHandle:  wsHandle,
			TenantID:         tenantHandle,
			Generation:       pw.Generation,
			State:            pw.State,
			RuntimeKind:      string(fleet.NormalizeRuntimeKind(pw.RuntimeKind)),
			IsolationProfile: pw.IsolationProfile,
			NetworkPolicyRef: pw.EgressPolicyAlias,
			WorkspaceKeyHash: wsHandle,
			Quarantined:      pw.Quarantined,
			CreatedAt:        pw.CreatedAt,
			UpdatedAt:        pw.UpdatedAt,
			Slots:            slots,
			Storage:          wsStorage,
			Network:          wsNet,
			ProjectedMount:   wsProjected,
			FileSecurity:     pw.FileSecurity,
			ActiveExecJobs:   pw.ActiveExecJobs,
			RecentExecJobs:   recentJobs,
			ActiveGrants:     pw.ActiveGrants,
			ActiveLiveConns:  pw.ActiveLiveConns,
			ActiveRecordings: pw.ActiveRecordings,
		})
	}

	instances := make([]fleet.RawInstance, 0, len(payload.Instances))
	for _, pi := range payload.Instances {
		ih := strings.TrimSpace(pi.InstanceHandle)
		if ih == "" {
			degraded = true
			continue
		}
		recentJobs, jobsTrunc := convertPeerExecJobs(pi.RecentExecJobs)
		if jobsTrunc {
			degraded = true
		}
		instances = append(instances, fleet.RawInstance{
			InstanceID:       ih,
			InstanceHandle:   ih,
			RuntimeKind:      string(fleet.NormalizeRuntimeKind(pi.RuntimeKind)),
			IsolationProfile: pi.IsolationProfile,
			WorkloadType:     fleet.NormalizeWorkloadType(pi.WorkloadType),
			State:            pi.State,
			StorageBackend:   string(fleet.NormalizeStorageBackend(pi.StorageBackend)),
			NetworkMode:      string(fleet.NormalizeNetworkMode(pi.NetworkMode)),
			ProjectedMount:   convertPeerProjectedMount(pi.ProjectedMount),
			Resources:        convertPeerResources(pi.Resources),
			ActiveExecJobs:   pi.ActiveExecJobs,
			RecentExecJobs:   recentJobs,
			FileSecurity:     pi.FileSecurity,
			CreatedAt:        pi.CreatedAt,
			UpdatedAt:        pi.UpdatedAt,
		})
	}

	var catalog *fleet.RawCatalogSummary
	if payload.Catalog != nil && payload.Catalog.Available {
		peerCaps := payload.Catalog.Capabilities
		if len(peerCaps) > MaxCatalogCapabilities {
			peerCaps = peerCaps[:MaxCatalogCapabilities]
			degraded = true
		}
		caps := make([]fleet.RawCatalogCapability, 0, len(peerCaps))
		for _, c := range peerCaps {
			caps = append(caps, fleet.RawCatalogCapability{
				ID:                  fleet.NormalizeCapabilityType(c.CapabilityType),
				Source:              string(fleet.NormalizeCapabilitySource(string(c.Source))),
				Version:             fleet.SanitizeVersion(c.Version),
				Category:            fleet.NormalizeCapabilityCategory(c.Category),
				AdapterKind:         fleet.NormalizeAdapterKind(c.AdapterKind),
				Enabled:             c.Enabled,
				WorkspaceMountMode:  fleet.NormalizeWorkspaceMountMode(c.WorkspaceMountMode),
				SpecDigestShort:     fleet.SanitizeShortDigest(c.SpecDigestShort),
				WarmMaxIdle:         c.WarmMaxIdle,
				MemoryLimitBytes:    c.MemoryLimitBytes,
				NanoCPUs:            c.NanoCPUs,
				PidsLimit:           c.PidsLimit,
				ProjectedTmpfsBytes: c.ProjectedTmpfsBytes,
			})
		}
		catalog = &fleet.RawCatalogSummary{
			Available:    true,
			Revision:     payload.Catalog.Revision,
			LastReloadAt: payload.Catalog.LastReloadAt,
			BuiltinTotal: payload.Catalog.BuiltinTotal,
			PluginTotal:  payload.Catalog.PluginTotal,
			EnabledTotal: payload.Catalog.EnabledTotal,
			Capabilities: caps,
		}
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
		ObservedAt:   payload.ObservedAt,
		SourceEpoch:  strings.TrimSpace(payload.SourceEpoch),
		Degraded:     degraded,
		Runtimes:     runtimes,
		Workspaces:   workspaces,
		Instances:    instances,
		Quarantined:  quarantined,
		WarmPool:     payload.WarmPool,
		Quota:        payload.Quota,
		Hibernation:  payload.Hibernation,
		Erasure:      payload.Erasure,
		Catalog:      catalog,
		Sessions:     payload.Sessions,
		ExecJobs:     payload.ExecJobs,
		FileSecurity: payload.FileSecurity,
		Snapshots:    payload.Snapshots,
	}, nil
}

func convertPeerProjectedMount(in *fleet.ProjectedMountSummary) *fleet.RawProjectedMountSummary {
	if in == nil {
		return nil
	}
	return &fleet.RawProjectedMountSummary{
		MountMode:  string(fleet.NormalizeProjectedMountMode(string(in.MountMode))),
		TmpfsBytes: in.TmpfsBytes,
		ReadOnly:   in.ReadOnly,
		FileCount:  in.FileCount,
		LastSyncAt: parseOptionalRFC3339(in.LastSyncAt),
	}
}

func convertPeerResources(in *fleet.ResourceTelemetry) *fleet.RawResourceStats {
	if in == nil {
		return nil
	}
	return &fleet.RawResourceStats{
		Available:        in.Available,
		CPUPercent:       in.CPUPercent,
		NanoCPUsLimit:    in.NanoCPUsLimit,
		MemoryUsedBytes:  in.MemoryUsedBytes,
		MemoryLimitBytes: in.MemoryLimitBytes,
		PIDsUsed:         in.PIDsUsed,
		PIDsLimit:        in.PIDsLimit,
		SampledAt:        parseOptionalRFC3339(in.SampledAt),
	}
}

func convertPeerExecJobs(in []PeerExecJobSummary) ([]fleet.RawExecJob, bool) {
	if len(in) == 0 {
		return nil, false
	}
	truncated := false
	if len(in) > MaxRecentJobsPerWS {
		in = in[:MaxRecentJobsPerWS]
		truncated = true
	}
	out := make([]fleet.RawExecJob, 0, len(in))
	for _, pj := range in {
		jh := strings.TrimSpace(pj.JobHandle)
		if jh == "" {
			continue
		}
		out = append(out, fleet.RawExecJob{
			JobID:       jh,
			SlotID:      strings.TrimSpace(pj.SlotHandle),
			Capability:  fleet.NormalizeCapabilityType(pj.CapabilityType),
			State:       string(fleet.NormalizeExecJobState(pj.State)),
			ExitCode:    pj.ExitCode,
			OutputBytes: pj.OutputBytes,
			StartedAt:   pj.StartedAt,
			FinishedAt:  pj.FinishedAt,
		})
	}
	return out, truncated
}

func parseOptionalRFC3339(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}
