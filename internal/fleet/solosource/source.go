// Package solosource adapts the Solo Local Composable Manager's read-only
// inventory snapshot and optional WarmPool counters into fleet.InventorySource.
//
// It strictly observes metadata without mutating slot activity timestamps,
// pinning slots, or touching any exec, frame-capture, live, recording, or
// runtime driver interfaces (ADR 0059).
package solosource

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/warmpool"
)

const (
	DefaultSourceName          = "solo_composable"
	DefaultInstancesSourceName = "solo_instances"
)

// WarmPoolObserver exposes read-only warm-pool counters without binding to
// allocation or lifecycle methods.
type WarmPoolObserver interface {
	WarmPoolStats() (warmpool.Stats, bool)
}

// ObservedRuntimeInfo carries sanitized runtime posture supplied by the
// composition root without importing driver or instance packages into solosource.
type ObservedRuntimeInfo struct {
	RuntimeKind      string
	IsolationProfile string
	Healthy          bool
	Version          string
	Capabilities     []string
	ObservedAt       time.Time
}

// RuntimeInfoObserver is a narrow dependency-inverted read-only port for
// runtime health, version, and feature flags.
type RuntimeInfoObserver interface {
	ObserveRuntimeInfo(ctx context.Context) (ObservedRuntimeInfo, error)
}

// ObservedStandaloneExecJob is a strictly sanitized recent async exec job from
// the standalone /instances surface (zero command, cwd, env, or output text).
type ObservedStandaloneExecJob struct {
	JobID       string
	State       string
	ExitCode    *int
	OutputBytes int
	StartedAt   time.Time
	CompletedAt *time.Time
}

// ObservedStandaloneFileSecurity carries file/archive transfer and security
// block counters from the standalone /instances surface.
type ObservedStandaloneFileSecurity struct {
	ReadOps              int64
	WriteOps             int64
	DeleteOps            int64
	ArchivePackOps       int64
	ArchiveExtractOps    int64
	BytesRx              int64
	BytesTx              int64
	SymlinkBlocked       int64
	PathTraversalBlocked int64
	PermissionDenied     int64
	SizeLimitBlocked     int64
	ArchiveRejected      int64
	ProjectedSyncOps     int64
	ProjectedSyncErrors  int64
}

// ObservedStandaloneResourceStats carries cached container resource utilization
// for one standalone /instances sandbox.
type ObservedStandaloneResourceStats struct {
	Available          bool
	CPUPercent         float64
	MemoryUsedBytes    int64
	MemoryLimitBytes   int64
	PIDsUsed           int64
	PIDsLimit          int64
	UptimeSeconds      int64
	NetworkMode        string
	ProjectedMountMode string
	SampledAt          time.Time
}

// ObservedStandaloneInstance carries read-only metadata for one standalone
// /instances sandbox before Fleet HMAC redaction.
type ObservedStandaloneInstance struct {
	ID                  string
	State               string
	WorkloadType        string
	RuntimeKind         string
	IsolationProfile    string
	StorageBackend      string
	ProjectedMountMode  string
	ProjectedTmpfsBytes int64
	NetworkMode         string
	CreatedAt           time.Time
	UpdatedAt           time.Time
	StartedAt           time.Time
	ActiveExecJobs      int
	RecentExecJobs      []ObservedStandaloneExecJob
	FileSecurity        ObservedStandaloneFileSecurity
	ResourceStats       ObservedStandaloneResourceStats
}

// ObservedStandaloneSnapshot is returned by StandaloneInstanceObserver.
type ObservedStandaloneSnapshot struct {
	Runtime      *ObservedRuntimeInfo
	Instances    []ObservedStandaloneInstance
	ExecJobs     fleet.ExecJobsOverview
	FileSecurity ObservedStandaloneFileSecurity
	ObservedAt   time.Time
}

// StandaloneInstanceObserver is a narrow dependency-inverted read-only port
// observing standalone /instances sandboxes without importing instance or driver.
type StandaloneInstanceObserver interface {
	ObserveStandaloneInstances(ctx context.Context) (ObservedStandaloneSnapshot, error)
}

// Source implements fleet.InventorySource over a Solo *composable.Manager
// and/or a standalone /instances observer.
type Source struct {
	name                string
	manager             *composable.Manager
	warmPool            WarmPoolObserver
	standaloneInstances StandaloneInstanceObserver
	runtimeInfo         RuntimeInfoObserver
	runtimeDriver       string
	runtimeKind         fleet.RuntimeKind
	isolationProfile    fleet.IsolationProfile
}

// Options configures the Solo read-only inventory adapter.
type Options struct {
	Name                string
	Manager             *composable.Manager
	WarmPool            WarmPoolObserver
	StandaloneInstances StandaloneInstanceObserver
	RuntimeInfo         RuntimeInfoObserver
	RuntimeDriver       string
	OCIRuntime          string
}

// New constructs a read-only Solo InventorySource supporting composable-only,
// standalone /instances-only, or combined composable + /instances observation.
func New(opts Options) (*Source, error) {
	if opts.Manager == nil && opts.StandaloneInstances == nil {
		return nil, errors.New("solo fleet inventory source requires a composable manager or standalone instance observer")
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		if opts.Manager != nil {
			name = DefaultSourceName
		} else {
			name = DefaultInstancesSourceName
		}
	}
	return &Source{
		name:                name,
		manager:             opts.Manager,
		warmPool:            opts.WarmPool,
		standaloneInstances: opts.StandaloneInstances,
		runtimeInfo:         opts.RuntimeInfo,
		runtimeDriver:       strings.TrimSpace(opts.RuntimeDriver),
		runtimeKind:         fleet.NormalizeRuntimeKind(opts.RuntimeDriver),
		isolationProfile:    fleet.NormalizeIsolationProfile(opts.RuntimeDriver, opts.OCIRuntime),
	}, nil
}

// Descriptor returns the fixed source name.
func (s *Source) Descriptor() fleet.SourceDescriptor {
	return fleet.SourceDescriptor{Name: s.name}
}

// Fetch observes current Solo composable and/or standalone /instances metadata
// without mutating any activity timestamps, pins, or runtime state.
func (s *Source) Fetch(ctx context.Context) (fleet.SourceSnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return fleet.SourceSnapshot{}, ctx.Err()
	}
	if s == nil || (s.manager == nil && s.standaloneInstances == nil) {
		return fleet.SourceSnapshot{}, fleet.ErrUnavailable
	}

	var (
		observedAt   time.Time
		degraded     bool
		rawWS        []fleet.RawWorkspace
		rawQ         []fleet.RawQuarantinedSlot
		rawInstances []fleet.RawInstance
		wp           fleet.WarmPoolSnapshot
		qSummary     fleet.QuotaSummary
		hibSummary   fleet.HibernationSummary
		eraseSummary fleet.ErasureSummary
		catalog      *fleet.RawCatalogSummary
		sessions     *fleet.SessionActivitySummary
		execJobs     fleet.ExecJobsOverview
		hasExecJobs  bool
		fileSec      fleet.FileSecuritySummary
		hasFileSec   bool
		snapshots    *fleet.SnapshotOverview
		runtimeInfo  *fleet.RawRuntimeSummary
	)

	if s.runtimeInfo != nil {
		rt, err := s.runtimeInfo.ObserveRuntimeInfo(ctx)
		if err != nil {
			degraded = true
		} else {
			iso := fleet.IsolationProfile(strings.ToLower(strings.TrimSpace(rt.IsolationProfile)))
			if !fleet.IsValidIsolationProfile(iso) {
				iso = s.isolationProfile
			}
			rk := rt.RuntimeKind
			if strings.TrimSpace(rk) == "" {
				rk = string(s.runtimeKind)
			}
			runtimeInfo = &fleet.RawRuntimeSummary{
				RuntimeKind:      rk,
				IsolationProfile: iso,
				Healthy:          rt.Healthy,
				Version:          rt.Version,
				Capabilities:     append([]string(nil), rt.Capabilities...),
				ObservedAt:       rt.ObservedAt,
			}
		}
	}

	if s.manager != nil {
		inv, err := s.manager.ObserveInventoryContext(ctx)
		if err != nil {
			return fleet.SourceSnapshot{}, err
		}
		observedAt = inv.ObservedAt
		if inv.NeedsRecovery {
			degraded = true
		}

		rkStr := string(s.runtimeKind)
		if runtimeInfo != nil && strings.TrimSpace(runtimeInfo.RuntimeKind) != "" {
			rkStr = runtimeInfo.RuntimeKind
		}

		rawWS = make([]fleet.RawWorkspace, 0, len(inv.Workspaces))
		for _, ws := range inv.Workspaces {
			if ctx != nil && ctx.Err() != nil {
				return fleet.SourceSnapshot{}, ctx.Err()
			}
			slots := make([]fleet.RawSlot, 0, len(ws.Slots))
			for _, sl := range ws.Slots {
				var slProjected *fleet.RawProjectedMountSummary
				if sl.ProjectedMountMode != "" || sl.ProjectedTmpfsBytes > 0 || !sl.LastProjectedSyncAt.IsZero() {
					slProjected = &fleet.RawProjectedMountSummary{
						MountMode:  sl.ProjectedMountMode,
						TmpfsBytes: sl.ProjectedTmpfsBytes,
						ReadOnly:   sl.ProjectedMountMode == "ro",
						FileCount:  sl.ProjectedFileCount,
						LastSyncAt: sl.LastProjectedSyncAt,
					}
				}
				var slRes *fleet.RawResourceStats
				if sl.ResourceStats.Available || sl.NanoCPUs > 0 || sl.PidsLimit > 0 || sl.MemoryBytes > 0 {
					slRes = &fleet.RawResourceStats{
						Available:        sl.ResourceStats.Available,
						CPUPercent:       sl.ResourceStats.CPUPercent,
						NanoCPUsLimit:    sl.NanoCPUs,
						MemoryUsedBytes:  sl.ResourceStats.MemoryUsedBytes,
						MemoryLimitBytes: sl.ResourceStats.MemoryLimitBytes,
						PIDsUsed:         sl.ResourceStats.PIDsUsed,
						PIDsLimit:        sl.ResourceStats.PIDsLimit,
						SampledAt:        sl.ResourceStats.SampledAt,
					}
					if slRes.MemoryLimitBytes == 0 {
						slRes.MemoryLimitBytes = sl.MemoryBytes
					}
					if slRes.PIDsLimit == 0 {
						slRes.PIDsLimit = sl.PidsLimit
					}
				}
				var lease *fleet.RawControlLease
				if sl.ControlLeaseActive {
					lease = &fleet.RawControlLease{
						Active:       true,
						Holder:       sl.ControlHolder,
						ControlFence: sl.ControlFence,
						ExpiresAt:    sl.ControlLeaseExpiry,
					}
				}
				slots = append(slots, fleet.RawSlot{
					SlotID:             sl.SlotID,
					CapabilityID:       sl.CapabilityID,
					CapabilitySource:   sl.CapabilitySource,
					CapabilityVersion:  sl.CapabilityVersion,
					CapabilityCategory: sl.CapabilityCategory,
					AdapterKind:        sl.AdapterKind,
					WorkspaceMountMode: sl.WorkspaceMountMode,
					SpecDigestShort:    sl.SpecDigestShort,
					SlotGeneration:     sl.SlotGeneration,
					AccessMode:         string(sl.AccessMode),
					State:              string(sl.State),
					WarmHit:            sl.WarmHit,
					MemoryLimitBytes:   sl.MemoryBytes,
					NanoCPUs:           sl.NanoCPUs,
					PidsLimit:          sl.PidsLimit,
					IdleDetachTTL:      sl.IdleDetachTTL,
					MaxLifetime:        sl.MaxLifetime,
					ReadyAt:            sl.ReadyAt,
					EgressPolicyRef:    sl.EgressPolicyRef,
					LastErrorCode:      sl.LastErrorCode,
					CreatedAt:          sl.CreatedAt,
					UpdatedAt:          sl.UpdatedAt,
					LastActivity:       sl.LastActivity,
					Pinned:             sl.Pinned,
					ActiveStream:       sl.ActiveStream,
					ProjectedMount:     slProjected,
					Resources:          slRes,
					ActiveExecJobs:     sl.ActiveExecJobs,
					ActiveLiveConns:    sl.ActiveLiveConns,
					ActiveGatewayConns: sl.ActiveGatewayConns,
					ActiveRecordings:   sl.ActiveRecordings,
					ControlLease:       lease,
				})
			}

			var wsStorage *fleet.RawStorageSummary
			if ws.Storage.Backend != "" || ws.Storage.SyncState != "" || ws.Storage.SnapshotCount > 0 {
				wsStorage = &fleet.RawStorageSummary{
					Backend:          ws.Storage.Backend,
					SyncState:        ws.Storage.SyncState,
					DirtyPending:     ws.Storage.DirtyPending,
					Generation:       ws.Storage.Generation,
					ETagShort:        ws.Storage.ETagShort,
					Tier1Tmpfs:       ws.Storage.Tier1Tmpfs,
					Tier2Local:       ws.Storage.Tier2Local,
					Tier3Cloud:       ws.Storage.Tier3Cloud,
					LastSyncAt:       ws.Storage.LastSyncAt,
					SnapshotCount:    ws.Storage.SnapshotCount,
					SnapshotBytes:    ws.Storage.SnapshotBytes,
					LatestSnapshotAt: ws.Storage.LatestSnapshot,
				}
			}
			var wsNet *fleet.RawNetworkSummary
			if ws.Network.Mode != "" || ws.Network.PolicyRef != "" || ws.Network.Allowed > 0 || ws.Network.Denied > 0 || ws.Network.QuotaExceeded > 0 || ws.Network.Revoked > 0 || ws.Network.Errors > 0 {
				wsNet = &fleet.RawNetworkSummary{
					Mode:              ws.Network.Mode,
					PolicyRef:         ws.Network.PolicyRef,
					Allowed:           ws.Network.Allowed,
					Denied:            ws.Network.Denied,
					QuotaExceeded:     ws.Network.QuotaExceeded,
					Revoked:           ws.Network.Revoked,
					Errors:            ws.Network.Errors,
					LastBlockedReason: ws.Network.LastBlockedReason,
					LastBlockedAt:     ws.Network.LastBlockedAt,
				}
			}
			wsFS := convertComposableFileSecurity(ws.FileSecurity)
			var wsFSPtr *fleet.FileSecuritySummary
			if !wsFS.IsZero() {
				wsFSPtr = &wsFS
			}
			recentJobs := make([]fleet.RawExecJob, 0, len(ws.RecentExecJobs))
			for _, rj := range ws.RecentExecJobs {
				recentJobs = append(recentJobs, fleet.RawExecJob{
					JobID:       rj.JobID,
					SlotID:      rj.SlotID,
					Capability:  rj.Capability,
					State:       string(rj.State),
					ExitCode:    rj.ExitCode,
					OutputBytes: rj.OutputBytes,
					StartedAt:   rj.StartedAt,
					FinishedAt:  rj.FinishedAt,
				})
			}

			rawWS = append(rawWS, fleet.RawWorkspace{
				WorkspaceID:      ws.ID,
				TenantID:         ws.TenantID,
				Generation:       ws.Generation,
				State:            string(ws.State),
				RuntimeKind:      rkStr,
				IsolationProfile: s.isolationProfile,
				NetworkPolicyRef: ws.NetworkPolicyRef,
				WorkspaceKeyHash: ws.WorkspaceKeyHash,
				CreatedAt:        ws.CreatedAt,
				UpdatedAt:        ws.UpdatedAt,
				Slots:            slots,
				Storage:          wsStorage,
				Network:          wsNet,
				FileSecurity:     wsFSPtr,
				ActiveExecJobs:   ws.ActiveExecJobs,
				RecentExecJobs:   recentJobs,
				ActiveGrants:     ws.ActiveGrants,
				ActiveLiveConns:  ws.ActiveLiveConns,
				ActiveRecordings: ws.ActiveRecordings,
			})
		}

		rawQ = make([]fleet.RawQuarantinedSlot, 0, len(inv.Quarantined))
		for _, q := range inv.Quarantined {
			rawQ = append(rawQ, fleet.RawQuarantinedSlot{
				SlotID:           q.SlotID,
				Running:          q.Running,
				WorkspaceKeyHash: q.WorkspaceKeyHash,
				CapabilityID:     q.CapabilityID,
				ObservedAt:       q.ObservedAt,
			})
		}

		if inv.Catalog.Revision > 0 || len(inv.Catalog.Capabilities) > 0 {
			caps := make([]fleet.RawCatalogCapability, 0, len(inv.Catalog.Capabilities))
			for _, c := range inv.Catalog.Capabilities {
				caps = append(caps, fleet.RawCatalogCapability{
					ID:                  c.ID,
					Source:              c.Source,
					Version:             c.Version,
					Category:            c.Category,
					AdapterKind:         c.AdapterKind,
					Enabled:             c.Enabled,
					WorkspaceMountMode:  c.WorkspaceMountMode,
					SpecDigestShort:     c.SpecDigestShort,
					WarmMaxIdle:         c.WarmMaxIdle,
					MemoryLimitBytes:    c.MemoryBytes,
					NanoCPUs:            c.NanoCPUs,
					PidsLimit:           c.PidsLimit,
					ProjectedTmpfsBytes: c.ProjectedTmpfsBytes,
				})
			}
			catalog = &fleet.RawCatalogSummary{
				Available:    true,
				Revision:     inv.Catalog.Revision,
				LastReloadAt: inv.Catalog.LastReloadAt,
				BuiltinTotal: inv.Catalog.BuiltinTotal,
				PluginTotal:  inv.Catalog.PluginTotal,
				EnabledTotal: inv.Catalog.EnabledTotal,
				Capabilities: caps,
			}
		}

		sessions = &fleet.SessionActivitySummary{
			ActiveLiveConns:     inv.Sessions.ActiveLiveConns,
			ActiveTerminal:      inv.Sessions.ActiveTerminal,
			ActiveRFB:           inv.Sessions.ActiveRFB,
			ActiveWebRTC:        inv.Sessions.ActiveWebRTC,
			ActiveControlLeases: inv.Sessions.ActiveControlLease,
			ActiveGatewayGrants: inv.Sessions.ActiveGatewayGrant,
			ActiveGatewayConns:  inv.Sessions.ActiveGatewayConns,
			ActiveRecordings:    inv.Sessions.ActiveRecordings,
		}

		execJobs.Add(fleet.ExecJobsOverview{
			Active:       inv.ExecJobs.Active,
			Exited:       inv.ExecJobs.Exited,
			TimedOut:     inv.ExecJobs.TimedOut,
			IdleTimedOut: inv.ExecJobs.IdleTimedOut,
			Cancelled:    inv.ExecJobs.Cancelled,
			Failed:       inv.ExecJobs.Failed,
			Reaped:       inv.ExecJobs.Reaped,
		})
		hasExecJobs = true

		compFS := convertComposableFileSecurity(inv.FileSecurity)
		if !compFS.IsZero() {
			fileSec.Add(compFS)
			hasFileSec = true
		}

		if inv.Snapshots.Available {
			var latestStr string
			if !inv.Snapshots.LatestSnapshotAt.IsZero() {
				latestStr = inv.Snapshots.LatestSnapshotAt.UTC().Format(time.RFC3339Nano)
			}
			snapshots = &fleet.SnapshotOverview{
				Available:          true,
				TotalCount:         inv.Snapshots.TotalCount,
				TotalArchiveBytes:  inv.Snapshots.TotalArchiveBytes,
				TotalExpandedBytes: inv.Snapshots.TotalExpandedBytes,
				EncryptedCount:     inv.Snapshots.EncryptedCount,
				PinnedCount:        inv.Snapshots.PinnedCount,
				LatestSnapshotAt:   latestStr,
			}
		}

		if inv.Quota != nil && inv.Quota.Available {
			qSummary = fleet.QuotaSummary{
				Available:          true,
				Healthy:            inv.Quota.Healthy,
				Revision:           inv.Quota.Revision,
				ActiveReservations: inv.Quota.ActiveReservations,
				ClusterUsage: fleet.QuotaUsageSnapshot{
					Workspaces:        inv.Quota.ClusterUsage.Workspaces,
					NanoCPUs:          inv.Quota.ClusterUsage.NanoCPUs,
					MemoryBytes:       inv.Quota.ClusterUsage.MemoryBytes,
					GUISlots:          inv.Quota.ClusterUsage.GUISlots,
					StorageBytes:      inv.Quota.ClusterUsage.StorageBytes,
					EgressBytesPerSec: inv.Quota.ClusterUsage.EgressBytesPerSec,
				},
				ClusterLimits: fleet.QuotaLimitsSnapshot{
					MaxWorkspaces:        inv.Quota.ClusterLimits.MaxWorkspaces,
					MaxNanoCPUs:          inv.Quota.ClusterLimits.MaxNanoCPUs,
					MaxMemoryBytes:       inv.Quota.ClusterLimits.MaxMemoryBytes,
					MaxGUISlots:          inv.Quota.ClusterLimits.MaxGUISlots,
					MaxStorageBytes:      inv.Quota.ClusterLimits.MaxStorageBytes,
					MaxEgressBytesPerSec: inv.Quota.ClusterLimits.MaxEgressBytesPerSec,
				},
			}
		}

		if inv.Hibernation != nil && inv.Hibernation.Available {
			hibSummary = fleet.HibernationSummary{
				Available:        true,
				Healthy:          inv.Hibernation.Healthy,
				Total:            inv.Hibernation.Total,
				Ready:            inv.Hibernation.Ready,
				Hibernating:      inv.Hibernation.Hibernating,
				Hibernated:       inv.Hibernation.Hibernated,
				Hydrating:        inv.Hibernation.Hydrating,
				HibernateFailed:  inv.Hibernation.HibernateFailed,
				RecoveryRequired: inv.Hibernation.RecoveryRequired,
			}
		}

		if inv.Erasure != nil && inv.Erasure.Available {
			eraseSummary = fleet.ErasureSummary{
				Available:        true,
				Healthy:          inv.Erasure.Healthy,
				InProgress:       inv.Erasure.InProgress,
				Completed:        inv.Erasure.Completed,
				RetainedReceipts: inv.Erasure.RetainedReceipts,
			}
		}
	}

	if s.standaloneInstances != nil {
		stSnap, err := s.standaloneInstances.ObserveStandaloneInstances(ctx)
		if err != nil {
			if s.manager == nil {
				return fleet.SourceSnapshot{}, err
			}
			degraded = true
		} else {
			if !stSnap.ObservedAt.IsZero() && (observedAt.IsZero() || stSnap.ObservedAt.After(observedAt)) {
				observedAt = stSnap.ObservedAt
			}
			if runtimeInfo == nil && stSnap.Runtime != nil {
				iso := fleet.IsolationProfile(strings.ToLower(strings.TrimSpace(stSnap.Runtime.IsolationProfile)))
				if !fleet.IsValidIsolationProfile(iso) {
					iso = s.isolationProfile
				}
				runtimeInfo = &fleet.RawRuntimeSummary{
					RuntimeKind:      stSnap.Runtime.RuntimeKind,
					IsolationProfile: iso,
					Healthy:          stSnap.Runtime.Healthy,
					Version:          stSnap.Runtime.Version,
					Capabilities:     append([]string(nil), stSnap.Runtime.Capabilities...),
					ObservedAt:       stSnap.Runtime.ObservedAt,
				}
			}
			execJobs.Add(stSnap.ExecJobs)
			hasExecJobs = true
			stFS := convertStandaloneFileSecurity(stSnap.FileSecurity)
			if !stFS.IsZero() {
				fileSec.Add(stFS)
				hasFileSec = true
			}
			rawInstances = make([]fleet.RawInstance, 0, len(stSnap.Instances))
			for _, inst := range stSnap.Instances {
				iso := fleet.IsolationProfile(strings.ToLower(strings.TrimSpace(inst.IsolationProfile)))
				if !fleet.IsValidIsolationProfile(iso) {
					iso = s.isolationProfile
				}
				rk := inst.RuntimeKind
				if strings.TrimSpace(rk) == "" {
					rk = string(s.runtimeKind)
				}
				var projected *fleet.RawProjectedMountSummary
				projectedMode := inst.ProjectedMountMode
				if projectedMode == "" && inst.ResourceStats.ProjectedMountMode != "" {
					projectedMode = inst.ResourceStats.ProjectedMountMode
				}
				if projectedMode != "" || inst.ProjectedTmpfsBytes > 0 {
					projected = &fleet.RawProjectedMountSummary{
						MountMode:  projectedMode,
						TmpfsBytes: inst.ProjectedTmpfsBytes,
						ReadOnly:   projectedMode == "ro",
					}
				}
				var res *fleet.RawResourceStats
				if inst.ResourceStats.Available || inst.ResourceStats.MemoryLimitBytes > 0 || inst.ResourceStats.PIDsLimit > 0 {
					res = &fleet.RawResourceStats{
						Available:        inst.ResourceStats.Available,
						CPUPercent:       inst.ResourceStats.CPUPercent,
						MemoryUsedBytes:  inst.ResourceStats.MemoryUsedBytes,
						MemoryLimitBytes: inst.ResourceStats.MemoryLimitBytes,
						PIDsUsed:         inst.ResourceStats.PIDsUsed,
						PIDsLimit:        inst.ResourceStats.PIDsLimit,
						SampledAt:        inst.ResourceStats.SampledAt,
					}
				}
				netMode := inst.NetworkMode
				if netMode == "" {
					netMode = inst.ResourceStats.NetworkMode
				}
				instFS := convertStandaloneFileSecurity(inst.FileSecurity)
				var instFSPtr *fleet.FileSecuritySummary
				if !instFS.IsZero() {
					instFSPtr = &instFS
				}
				recent := make([]fleet.RawExecJob, 0, len(inst.RecentExecJobs))
				for _, rj := range inst.RecentExecJobs {
					recent = append(recent, fleet.RawExecJob{
						JobID:       rj.JobID,
						State:       rj.State,
						ExitCode:    rj.ExitCode,
						OutputBytes: rj.OutputBytes,
						StartedAt:   rj.StartedAt,
						FinishedAt:  rj.CompletedAt,
					})
				}
				rawInstances = append(rawInstances, fleet.RawInstance{
					InstanceID:       inst.ID,
					RuntimeKind:      rk,
					IsolationProfile: iso,
					WorkloadType:     inst.WorkloadType,
					State:            inst.State,
					StorageBackend:   inst.StorageBackend,
					NetworkMode:      netMode,
					ProjectedMount:   projected,
					Resources:        res,
					ActiveExecJobs:   inst.ActiveExecJobs,
					RecentExecJobs:   recent,
					FileSecurity:     instFSPtr,
					CreatedAt:        inst.CreatedAt,
					UpdatedAt:        inst.UpdatedAt,
					StartedAt:        inst.StartedAt,
				})
			}
		}
	}

	if s.warmPool != nil {
		if stats, ok := s.warmPool.WarmPoolStats(); ok {
			wp = fleet.WarmPoolSnapshot{
				Available:       true,
				ReadyByProfile:  stats.ReadyByProfile,
				ClaimHits:       stats.ClaimHits,
				ColdFallbacks:   stats.ColdFallbacks,
				ExpiredRecycled: stats.ExpiredRecycled,
				CreateErrors:    stats.CreateErrors,
			}
		}
	}

	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	if runtimeInfo == nil && (s.runtimeKind != fleet.RuntimeKindUnknown || s.isolationProfile != fleet.IsolationUnknown) {
		runtimeInfo = &fleet.RawRuntimeSummary{
			RuntimeKind:      string(s.runtimeKind),
			IsolationProfile: s.isolationProfile,
			Healthy:          !degraded,
			ObservedAt:       observedAt,
		}
	}

	var execJobsPtr *fleet.ExecJobsOverview
	if hasExecJobs {
		cp := execJobs
		execJobsPtr = &cp
	}
	var fileSecPtr *fleet.FileSecuritySummary
	if hasFileSec {
		cp := fileSec
		fileSecPtr = &cp
	}

	return fleet.SourceSnapshot{
		ObservedAt:   observedAt,
		Degraded:     degraded,
		Runtime:      runtimeInfo,
		Workspaces:   rawWS,
		Instances:    rawInstances,
		Quarantined:  rawQ,
		WarmPool:     wp,
		Quota:        qSummary,
		Hibernation:  hibSummary,
		Erasure:      eraseSummary,
		Catalog:      catalog,
		Sessions:     sessions,
		ExecJobs:     execJobsPtr,
		FileSecurity: fileSecPtr,
		Snapshots:    snapshots,
	}, nil
}

func convertComposableFileSecurity(in composable.ObservedFileSecuritySummary) fleet.FileSecuritySummary {
	return fleet.FileSecuritySummary{
		ReadOps:              in.ReadOps,
		WriteOps:             in.WriteOps,
		DeleteOps:            in.DeleteOps,
		ArchivePackOps:       in.ArchivePackOps,
		ArchiveExtractOps:    in.ArchiveExtractOps,
		BytesRx:              in.BytesRx,
		BytesTx:              in.BytesTx,
		SymlinkBlocked:       in.SymlinkBlocked,
		PathTraversalBlocked: in.PathTraversalBlocked,
		PermissionDenied:     in.PermissionDenied,
		SizeLimitBlocked:     in.SizeLimitBlocked,
		ArchiveRejected:      in.ArchiveRejected,
		ProjectedSyncOps:     in.ProjectedSyncOps,
		ProjectedSyncErrors:  in.ProjectedSyncErrors,
	}
}

func convertStandaloneFileSecurity(in ObservedStandaloneFileSecurity) fleet.FileSecuritySummary {
	return fleet.FileSecuritySummary{
		ReadOps:              in.ReadOps,
		WriteOps:             in.WriteOps,
		DeleteOps:            in.DeleteOps,
		ArchivePackOps:       in.ArchivePackOps,
		ArchiveExtractOps:    in.ArchiveExtractOps,
		BytesRx:              in.BytesRx,
		BytesTx:              in.BytesTx,
		SymlinkBlocked:       in.SymlinkBlocked,
		PathTraversalBlocked: in.PathTraversalBlocked,
		PermissionDenied:     in.PermissionDenied,
		SizeLimitBlocked:     in.SizeLimitBlocked,
		ArchiveRejected:      in.ArchiveRejected,
		ProjectedSyncOps:     in.ProjectedSyncOps,
		ProjectedSyncErrors:  in.ProjectedSyncErrors,
	}
}
