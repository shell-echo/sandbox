//go:build !nofleet

package cmd

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/shell-echo/sandbox/config"
	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/k8ssource"
)

type k8sDriverPodObserver struct {
	driver *k8sdriver.Driver
}

func (o *k8sDriverPodObserver) ObserveManagedPods(ctx context.Context) (k8ssource.ObservedCluster, error) {
	if o == nil || o.driver == nil {
		return k8ssource.ObservedCluster{}, fleet.ErrUnavailable
	}
	inv, err := o.driver.ObserveClusterInventory(ctx)
	if err != nil {
		return k8ssource.ObservedCluster{}, err
	}

	var (
		rtVersion  string
		rtHealthy  *bool
		rtCaps     []string
		statsByKey map[string]instance.ContainerResourceStats
	)
	if rt, rtErr := o.driver.ObserveRuntimeTelemetry(ctx); rtErr == nil {
		rtVersion = rt.Version
		h := rt.Healthy
		rtHealthy = &h
		rtCaps = append([]string(nil), rt.Capabilities...)
	}

	slotIDs := make([]string, 0, len(inv.Pods))
	for _, p := range inv.Pods {
		if sid := strings.TrimSpace(p.Labels[k8sdriver.LabelSlotID]); sid != "" {
			slotIDs = append(slotIDs, sid)
		}
	}
	if len(slotIDs) > 0 {
		if sampled, sErr := o.driver.ObserveContainerStats(ctx, slotIDs); sErr == nil {
			statsByKey = sampled
		}
	}

	pods := make([]k8ssource.ObservedPod, 0, len(inv.Pods))
	for _, p := range inv.Pods {
		rawGen := strings.TrimSpace(p.Labels[k8sdriver.LabelSlotGeneration])
		slotGen, gErr := strconv.ParseUint(rawGen, 10, 64)
		invalidGen := rawGen == "" || gErr != nil || slotGen == 0
		slotID := p.Labels[k8sdriver.LabelSlotID]
		stat := statsByKey[slotID]
		projectedMode := stat.ProjectedMountMode
		if projectedMode == "" {
			projectedMode = "ro"
		}
		// Intentionally strip PodIP, PodUID, NodeName, Namespace, and raw event text.
		pods = append(pods, k8ssource.ObservedPod{
			ControllerID:          p.Labels[k8sdriver.LabelControllerID],
			TenantHash:            p.Labels[k8sdriver.LabelTenantHash],
			WorkspaceHash:         p.Labels[k8sdriver.LabelWorkspaceHash],
			SlotID:                slotID,
			SlotGeneration:        slotGen,
			InvalidSlotGeneration: invalidGen,
			CapabilityID:          p.Labels[k8sdriver.LabelCapabilityID],
			CapabilitySource:      "builtin",
			IsolationProfile:      p.Labels[k8sdriver.LabelIsolationProfile],
			RuntimeClassName:      p.RuntimeClassName,
			NetworkPolicyRef:      p.Labels[k8sdriver.LabelNetworkPolicyRef],
			StorageBackend:        "pvc",
			StorageSyncState:      "local_only",
			ProjectedMountMode:    projectedMode,
			Phase:                 p.Phase,
			NotReady:              p.NotReady,
			Terminating:           strings.TrimSpace(p.DeletionTimestamp) != "",
			ContainerRestartCount: p.ContainerRestartCount,
			WaitingReason:         p.WaitingReason,
			TerminatedReason:      p.TerminatedReason,
			MemoryLimitBytes:      p.MemoryLimitBytes,
			PidsLimit:             stat.PIDsLimit,
			StatsAvailable:        stat.Available,
			CPUPercent:            stat.CPUPercent,
			MemoryUsedBytes:       stat.MemoryUsedBytes,
			PIDsUsed:              stat.PIDsUsed,
			StatsSampledAt:        stat.SampledAt,
			CreatedAt:             p.CreatedAt,
			StartedAt:             p.StartedAt,
			ReadyTransitionAt:     p.ReadyTransitionAt,
		})
	}
	return k8ssource.ObservedCluster{
		ObservedAt:            inv.ObservedAt,
		Degraded:              inv.Degraded,
		RuntimeVersion:        rtVersion,
		Healthy:               rtHealthy,
		Capabilities:          rtCaps,
		DefaultStorageBackend: "pvc",
		Pods:                  pods,
	}, nil
}

// NewKubernetesFleetSource wraps a Kubernetes Driver into a sanitized read-only
// fleet.InventorySource without leaking PodIP, PodUID, NodeName, or Namespace.
func NewKubernetesFleetSource(drv *k8sdriver.Driver, cfg config.RuntimeKubernetesConfig) (*k8ssource.Source, error) {
	if drv == nil {
		return nil, errors.New("kubernetes fleet source requires driver")
	}
	return k8ssource.New(k8ssource.Options{
		Observer:             &k8sDriverPodObserver{driver: drv},
		ExpectedControllerID: cfg.ControllerID,
		HardenedRuntimeClass: cfg.HardenedRuntimeClass,
		MicroVMRuntimeClass:  cfg.MicroVMRuntimeClass,
	})
}

// NewNamedKubernetesFleetSource wraps a Kubernetes Driver for one named cluster
// in a multi-cluster Enterprise Fleet Console deployment with source-scoped v2
// HMAC references and a Hub-owned cluster_alias (ADR 0065).
func NewNamedKubernetesFleetSource(drv *k8sdriver.Driver, cfg config.RuntimeKubernetesConfig, clusterID, clusterAlias string) (*k8ssource.Source, error) {
	if drv == nil {
		return nil, errors.New("kubernetes fleet source requires driver")
	}
	id := strings.TrimSpace(clusterID)
	if !fleet.IsValidClusterAlias(id) {
		return nil, errors.New("kubernetes fleet cluster_id must match ^[a-z0-9][a-z0-9-]{0,31}$")
	}
	alias := strings.TrimSpace(clusterAlias)
	if alias == "" {
		alias = id
	}
	if !fleet.IsValidClusterAlias(alias) {
		return nil, errors.New("kubernetes fleet cluster_alias must match ^[a-z0-9][a-z0-9-]{0,31}$")
	}
	return k8ssource.New(k8ssource.Options{
		Name:                 "k8s-" + id,
		SourceID:             "k8s-" + id,
		ClusterAlias:         alias,
		ScopedRefs:           true,
		Observer:             &k8sDriverPodObserver{driver: drv},
		ExpectedControllerID: cfg.ControllerID,
		HardenedRuntimeClass: cfg.HardenedRuntimeClass,
		MicroVMRuntimeClass:  cfg.MicroVMRuntimeClass,
	})
}
