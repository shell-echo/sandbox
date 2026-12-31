package kubernetes

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

const (
	maxObservedStatsIDs   = 64
	telemetryProbeTimeout = 2 * time.Second
)

var semverSanitizePattern = regexp.MustCompile(`^v?(\d+\.\d+(?:\.\d+)?)`)

// ClusterVersionDiscoverer is an optional focused interface implemented by
// Kubernetes API clients that can report raw server major.minor version.
type ClusterVersionDiscoverer interface {
	ServerVersion(ctx context.Context) (string, error)
}

// PodResourceUsage carries live resource utilization metrics for one Pod when
// a Kubernetes metrics-server provider is wired.
type PodResourceUsage struct {
	CPUPercent      float64
	MemoryUsedBytes int64
	PIDsUsed        int64
	PIDsLimit       int64
	SampledAt       time.Time
}

// PodMetricsProvider is an optional focused interface for wiring live
// Kubernetes metrics-server telemetry without leaking cluster coordinates.
type PodMetricsProvider interface {
	ObservePodMetrics(ctx context.Context, namespace string, podNames []string) (map[string]PodResourceUsage, error)
}

// SanitizeClusterVersion extracts strictly major.minor(.patch) from a raw
// cluster version string, stripping git commits, build tags, and banners.
func SanitizeClusterVersion(raw string) string {
	m := semverSanitizePattern.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// ObserveRuntimeTelemetry implements instance.RuntimeTelemetryDriver, returning
// strictly sanitized Kubernetes runtime posture, verified isolation profile,
// health, and closed feature capability slugs without leaking PodIP, PodUID,
// NodeName, Namespace, controller ID, API endpoints, or RuntimeClass handlers.
func (d *Driver) ObserveRuntimeTelemetry(ctx context.Context) (instance.RuntimeTelemetryInfo, error) {
	if ctx != nil && ctx.Err() != nil {
		return instance.RuntimeTelemetryInfo{}, ctx.Err()
	}
	now := time.Now().UTC()

	probeCtx := ctx
	if probeCtx == nil {
		probeCtx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(probeCtx, telemetryProbeTimeout)
	defer cancel()

	healthy := true
	if discoverer, ok := d.client.(ClusterCapabilitiesDiscoverer); ok {
		if err := discoverer.CheckAPIHealth(probeCtx); err != nil {
			if ctx != nil && ctx.Err() != nil {
				return instance.RuntimeTelemetryInfo{}, ctx.Err()
			}
			healthy = false
		}
	}

	version := ""
	if verDisc, ok := d.client.(ClusterVersionDiscoverer); ok {
		if rawVer, err := verDisc.ServerVersion(probeCtx); err == nil {
			version = SanitizeClusterVersion(rawVer)
		} else if ctx != nil && ctx.Err() != nil {
			return instance.RuntimeTelemetryInfo{}, ctx.Err()
		}
	}

	d.capsMu.RLock()
	caps := cloneRuntimeCapabilities(d.runtimeCaps)
	verified := !d.capsVerifiedAt.IsZero()
	d.capsMu.RUnlock()

	_, hardenedErr := caps.ResolveK8sRuntimeClass(multitenant.IsolationHardened)
	_, microErr := caps.ResolveK8sRuntimeClass(multitenant.IsolationMicroVM)
	supportsHardened := hardenedErr == nil
	supportsMicroVM := microErr == nil

	isoProfile := "unknown"
	switch {
	case supportsMicroVM:
		isoProfile = string(multitenant.IsolationMicroVM)
	case supportsHardened:
		isoProfile = string(multitenant.IsolationHardened)
	case verified || len(caps.K8sRuntimeClasses) > 0:
		isoProfile = string(multitenant.IsolationStandard)
	}

	featureSlugs := []string{
		"archive_transfer",
		"exec_stream",
		"file_transfer",
		"mtls_supervisor",
		"pod_uid_pinning",
		"projected_tmpfs",
	}
	if supportsHardened {
		featureSlugs = append(featureSlugs, "isolation_hardened")
	}
	if supportsMicroVM {
		featureSlugs = append(featureSlugs, "isolation_microvm")
	}
	if _, ok := d.client.(PreconditionedPodDeleter); ok {
		featureSlugs = append(featureSlugs, "preconditioned_delete")
	}
	if _, ok := d.client.(SecretClient); ok {
		featureSlugs = append(featureSlugs, "secrets_crud")
	}
	slices.Sort(featureSlugs)

	return instance.RuntimeTelemetryInfo{
		Kind:                    instance.RuntimeKindKubernetes,
		IsolationProfile:        isoProfile,
		Healthy:                 healthy,
		Version:                 version,
		Capabilities:            featureSlugs,
		ExecBrokerEnabled:       false,
		ProjectedMountSupported: true,
		ObservedAt:              now,
	}, nil
}

// ObserveContainerStats implements instance.ContainerStatsDriver, projecting
// strictly sanitized, bounded resource telemetry keyed by logical slot/instance
// IDs (NEVER PodUID, PodIP, NodeName, or Namespace). When no PodMetricsProvider
// (metrics-server) is wired, entries report Available: false alongside bounded
// Pod spec limits and uptime.
func (d *Driver) ObserveContainerStats(ctx context.Context, ids []string) (map[string]instance.ContainerResourceStats, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	out := make(map[string]instance.ContainerResourceStats)
	if len(ids) == 0 {
		return out, nil
	}

	// Deduplicate and cap requested logical IDs to enforce strict bounded work.
	wanted := make(map[string]string, min(len(ids), maxObservedStatsIDs)) // safeLabelSlotID -> original logical ID
	for _, rawID := range ids {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		key := safeLabelSlotID(id)
		if _, exists := wanted[key]; exists {
			continue
		}
		wanted[key] = id
		if len(wanted) >= maxObservedStatsIDs {
			break
		}
	}
	if len(wanted) == 0 {
		return out, nil
	}

	statCtx := ctx
	if statCtx == nil {
		statCtx = context.Background()
	}
	statCtx, cancel := context.WithTimeout(statCtx, telemetryProbeTimeout)
	defer cancel()

	now := time.Now().UTC()
	inv, err := d.ObserveClusterInventory(statCtx)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Graceful degraded projection: return Available: false for requested IDs.
		for _, logicalID := range wanted {
			out[logicalID] = instance.ContainerResourceStats{
				Available:          false,
				NetworkMode:        "network_policy",
				ProjectedMountMode: "ro",
				SampledAt:          now,
			}
		}
		return out, nil
	}

	matchedPods := make(map[string]PodStatus, len(wanted)) // logicalID -> PodStatus
	podNames := make([]string, 0, len(wanted))
	for _, pod := range inv.Pods {
		lblID := strings.TrimSpace(pod.Labels[LabelSlotID])
		if lblID == "" {
			continue
		}
		logicalID, ok := wanted[lblID]
		if !ok {
			continue
		}
		matchedPods[logicalID] = pod
		if pod.Name != "" {
			podNames = append(podNames, pod.Name)
		}
	}

	var liveMetrics map[string]PodResourceUsage
	if provider, ok := d.client.(PodMetricsProvider); ok && len(podNames) > 0 {
		if sampled, mErr := provider.ObservePodMetrics(statCtx, d.namespace, podNames); mErr == nil {
			liveMetrics = sampled
		} else if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	for logicalID, pod := range matchedPods {
		var uptime int64
		if pod.Phase == "Running" && !pod.StartedAt.IsZero() {
			if delta := int64(now.Sub(pod.StartedAt).Seconds()); delta > 0 {
				uptime = delta
			}
		}
		stat := instance.ContainerResourceStats{
			Available:          false,
			MemoryLimitBytes:   max(pod.MemoryLimitBytes, 0),
			UptimeSeconds:      uptime,
			NetworkMode:        "network_policy",
			ProjectedMountMode: "ro",
			SampledAt:          now,
		}
		if usage, ok := liveMetrics[pod.Name]; ok {
			stat.Available = true
			if usage.CPUPercent > 0 {
				stat.CPUPercent = usage.CPUPercent
			}
			if usage.MemoryUsedBytes > 0 {
				stat.MemoryUsedBytes = usage.MemoryUsedBytes
			}
			if usage.PIDsUsed > 0 {
				stat.PIDsUsed = usage.PIDsUsed
			}
			if usage.PIDsLimit > 0 {
				stat.PIDsLimit = usage.PIDsLimit
			}
			if !usage.SampledAt.IsZero() {
				stat.SampledAt = usage.SampledAt.UTC()
			}
		}
		out[logicalID] = stat
	}
	return out, nil
}

var (
	_ instance.RuntimeTelemetryDriver = (*Driver)(nil)
	_ instance.ContainerStatsDriver   = (*Driver)(nil)
)
