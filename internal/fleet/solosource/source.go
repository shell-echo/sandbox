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

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/warmpool"
)

const DefaultSourceName = "solo_composable"

// WarmPoolObserver exposes read-only warm-pool counters without binding to
// allocation or lifecycle methods.
type WarmPoolObserver interface {
	WarmPoolStats() (warmpool.Stats, bool)
}

// Source implements fleet.InventorySource over a Solo *composable.Manager.
type Source struct {
	name             string
	manager          *composable.Manager
	warmPool         WarmPoolObserver
	isolationProfile fleet.IsolationProfile
}

// Options configures the Solo read-only inventory adapter.
type Options struct {
	Name          string
	Manager       *composable.Manager
	WarmPool      WarmPoolObserver
	RuntimeDriver string
	OCIRuntime    string
}

// New constructs a read-only Solo InventorySource.
func New(opts Options) (*Source, error) {
	if opts.Manager == nil {
		return nil, errors.New("solo fleet inventory source requires a composable manager")
	}
	name := opts.Name
	if name == "" {
		name = DefaultSourceName
	}
	return &Source{
		name:             name,
		manager:          opts.Manager,
		warmPool:         opts.WarmPool,
		isolationProfile: fleet.NormalizeIsolationProfile(opts.RuntimeDriver, opts.OCIRuntime),
	}, nil
}

// Descriptor returns the fixed source name.
func (s *Source) Descriptor() fleet.SourceDescriptor {
	return fleet.SourceDescriptor{Name: s.name}
}

// Fetch observes current Solo composable metadata without mutating any
// activity timestamps, pins, or runtime state.
func (s *Source) Fetch(ctx context.Context) (fleet.SourceSnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return fleet.SourceSnapshot{}, ctx.Err()
	}
	if s == nil || s.manager == nil {
		return fleet.SourceSnapshot{}, fleet.ErrUnavailable
	}

	inv, err := s.manager.ObserveInventoryContext(ctx)
	if err != nil {
		return fleet.SourceSnapshot{}, err
	}
	rawWS := make([]fleet.RawWorkspace, 0, len(inv.Workspaces))
	for _, ws := range inv.Workspaces {
		if ctx != nil && ctx.Err() != nil {
			return fleet.SourceSnapshot{}, ctx.Err()
		}
		slots := make([]fleet.RawSlot, 0, len(ws.Slots))
		for _, sl := range ws.Slots {
			slots = append(slots, fleet.RawSlot{
				SlotID:           sl.SlotID,
				CapabilityID:     sl.CapabilityID,
				SlotGeneration:   sl.SlotGeneration,
				AccessMode:       string(sl.AccessMode),
				State:            string(sl.State),
				WarmHit:          sl.WarmHit,
				MemoryLimitBytes: sl.MemoryBytes,
				EgressPolicyRef:  sl.EgressPolicyRef,
				LastErrorCode:    sl.LastErrorCode,
				CreatedAt:        sl.CreatedAt,
				UpdatedAt:        sl.UpdatedAt,
				LastActivity:     sl.LastActivity,
				Pinned:           sl.Pinned,
				ActiveStream:     sl.ActiveStream,
			})
		}
		rawWS = append(rawWS, fleet.RawWorkspace{
			WorkspaceID:      ws.ID,
			TenantID:         ws.TenantID,
			Generation:       ws.Generation,
			State:            string(ws.State),
			IsolationProfile: s.isolationProfile,
			NetworkPolicyRef: ws.NetworkPolicyRef,
			WorkspaceKeyHash: ws.WorkspaceKeyHash,
			CreatedAt:        ws.CreatedAt,
			UpdatedAt:        ws.UpdatedAt,
			Slots:            slots,
		})
	}

	rawQ := make([]fleet.RawQuarantinedSlot, 0, len(inv.Quarantined))
	for _, q := range inv.Quarantined {
		rawQ = append(rawQ, fleet.RawQuarantinedSlot{
			SlotID:           q.SlotID,
			Running:          q.Running,
			WorkspaceKeyHash: q.WorkspaceKeyHash,
			CapabilityID:     q.CapabilityID,
			ObservedAt:       q.ObservedAt,
		})
	}

	var wp fleet.WarmPoolSnapshot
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

	var qSummary fleet.QuotaSummary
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

	var hibSummary fleet.HibernationSummary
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

	var eraseSummary fleet.ErasureSummary
	if inv.Erasure != nil && inv.Erasure.Available {
		eraseSummary = fleet.ErasureSummary{
			Available:        true,
			Healthy:          inv.Erasure.Healthy,
			InProgress:       inv.Erasure.InProgress,
			Completed:        inv.Erasure.Completed,
			RetainedReceipts: inv.Erasure.RetainedReceipts,
		}
	}

	return fleet.SourceSnapshot{
		ObservedAt:  inv.ObservedAt,
		Degraded:    inv.NeedsRecovery,
		Workspaces:  rawWS,
		Quarantined: rawQ,
		WarmPool:    wp,
		Quota:       qSummary,
		Hibernation: hibSummary,
		Erasure:     eraseSummary,
	}, nil
}
