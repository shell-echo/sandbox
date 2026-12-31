package applecontainer

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

const (
	statsCacheTTL        = 5 * time.Second
	versionCacheTTL      = 30 * time.Second
	statsQueryTimeoutCap = 2 * time.Second
	maxStatsContainers   = 64
)

type cpuSample struct {
	usageUsec int64
	sampledAt time.Time
}

type statsCacheState struct {
	sampledAt time.Time
	byID      map[string]instance.ContainerResourceStats
}

var appleContainerCapabilities = []string{
	"archive_transfer",
	"composable_slots",
	"container_stats",
	"exec",
	"exec_stream",
	"file_transfer",
	"interactive_exec",
	"microvm_isolation",
	"projected_tmpfs",
	"slot_exec_mux",
	"workspace_bind_mount",
	"workspace_volume_mount",
}

// ObserveRuntimeTelemetry implements instance.RuntimeTelemetryDriver, returning
// strictly sanitized Apple Container posture, semver version, health, and
// closed feature capabilities without exposing host paths or daemon diagnostics.
func (d *Driver) ObserveRuntimeTelemetry(ctx context.Context) (instance.RuntimeTelemetryInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return instance.RuntimeTelemetryInfo{}, err
	}
	now := d.now().UTC()

	qCtx, cancel := context.WithTimeout(ctx, statsQueryTimeoutCap)
	defer cancel()

	status, statusErr := d.cli.systemStatus(qCtx)
	if ctx.Err() != nil {
		return instance.RuntimeTelemetryInfo{}, ctx.Err()
	}
	healthy := statusErr == nil && status.Running

	ver := d.cachedVersion(qCtx, now)
	if ctx.Err() != nil {
		return instance.RuntimeTelemetryInfo{}, ctx.Err()
	}

	return instance.RuntimeTelemetryInfo{
		Kind:                    instance.RuntimeKindAppleContainer,
		IsolationProfile:        "microvm",
		Healthy:                 healthy,
		Version:                 ver,
		Capabilities:            append([]string(nil), appleContainerCapabilities...),
		ExecBrokerEnabled:       false,
		ProjectedMountSupported: true,
		ObservedAt:              now,
	}, nil
}

func (d *Driver) cachedVersion(ctx context.Context, now time.Time) string {
	d.telemetryMu.Lock()
	cached := d.cachedVer
	fresh := cached != "" && !d.verLoadedAt.IsZero() && now.Sub(d.verLoadedAt) < versionCacheTTL
	d.telemetryMu.Unlock()
	if fresh {
		return cached
	}
	ver, err := d.cli.version(ctx)
	if err != nil || ver == "" {
		return cached
	}
	d.telemetryMu.Lock()
	d.cachedVer = ver
	d.verLoadedAt = now
	d.telemetryMu.Unlock()
	return ver
}

// ObserveContainerStats implements instance.ContainerStatsDriver using a single
// bounded, cached batched `container stats --no-stream --format json` call.
// Returned map keys are strictly logical instance or slot IDs (never raw
// backend container names or host paths).
func (d *Driver) ObserveContainerStats(ctx context.Context, ids []string) (map[string]instance.ContainerResourceStats, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wanted := sanitizeRequestedIDs(ids)
	if len(wanted) == 0 {
		return map[string]instance.ContainerResourceStats{}, nil
	}
	now := d.now().UTC()

	d.telemetryMu.Lock()
	if !d.statsCache.sampledAt.IsZero() && now.Sub(d.statsCache.sampledAt) < statsCacheTTL {
		out := projectStatsSubset(d.statsCache.byID, wanted)
		d.telemetryMu.Unlock()
		return out, nil
	}
	d.telemetryMu.Unlock()

	qCtx, cancel := context.WithTimeout(ctx, statsQueryTimeoutCap)
	defer cancel()

	records, err := d.cli.listAll(qCtx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return map[string]instance.ContainerResourceStats{}, nil
	}

	type ownedMeta struct {
		logicalID          string
		containerName      string
		running            bool
		startedAt          time.Time
		memoryLimit        int64
		projectedMountMode string
	}
	ownedByName := make(map[string]ownedMeta, len(records))
	ownedByLogical := make(map[string]ownedMeta, len(records))
	runningNames := make([]string, 0, min(len(records), maxStatsContainers))

	for _, rec := range records {
		if !d.isOwnedContainer(rec.Labels) {
			continue
		}
		logicalID := logicalIDFromLabels(rec.Labels)
		if logicalID == "" {
			continue
		}
		meta := ownedMeta{
			logicalID:          logicalID,
			containerName:      rec.Name,
			running:            rec.Running,
			startedAt:          rec.StartedAt,
			memoryLimit:        rec.MemoryBytes,
			projectedMountMode: sanitizeProjectedMountMode(rec.Labels[LabelProjectedMode]),
		}
		ownedByName[rec.Name] = meta
		ownedByLogical[logicalID] = meta
	}

	// Collect up to maxStatsContainers owned running containers for 1 batched stats call.
	logicalOrder := make([]string, 0, len(ownedByLogical))
	for lid, meta := range ownedByLogical {
		if meta.running {
			logicalOrder = append(logicalOrder, lid)
		}
	}
	slices.Sort(logicalOrder)
	for _, lid := range logicalOrder {
		if len(runningNames) >= maxStatsContainers {
			break
		}
		runningNames = append(runningNames, ownedByLogical[lid].containerName)
	}

	sampledByLogical := make(map[string]instance.ContainerResourceStats, len(ownedByLogical))
	if len(runningNames) > 0 {
		statsList, statsErr := d.cli.statsNoStream(qCtx, runningNames)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if statsErr == nil {
			d.telemetryMu.Lock()
			activeSet := make(map[string]struct{}, len(statsList))
			for _, st := range statsList {
				meta, ok := ownedByName[st.ID]
				if !ok {
					// Also handle cases where stats emits logical ID directly.
					meta, ok = ownedByLogical[st.ID]
					if !ok {
						continue
					}
				}
				activeSet[meta.logicalID] = struct{}{}
				cpuPct := d.computeCPUPercentLocked(meta.logicalID, st, now)
				memLimit := st.MemoryLimitBytes
				if memLimit <= 0 {
					memLimit = meta.memoryLimit
				}
				if memLimit <= 0 {
					memLimit = d.cfg.MemoryBytes
				}
				var uptime int64
				if !meta.startedAt.IsZero() && now.After(meta.startedAt) {
					uptime = int64(now.Sub(meta.startedAt).Seconds())
				}
				sampledByLogical[meta.logicalID] = instance.ContainerResourceStats{
					Available:          true,
					CPUPercent:         cpuPct,
					MemoryUsedBytes:    st.MemoryUsageBytes,
					MemoryLimitBytes:   memLimit,
					PIDsUsed:           st.NumProcesses,
					PIDsLimit:          d.cfg.PIDsLimit,
					UptimeSeconds:      uptime,
					NetworkMode:        d.cfg.NetworkMode,
					ProjectedMountMode: meta.projectedMountMode,
					SampledAt:          now,
				}
			}
			// Prune stale CPU delta baselines for containers no longer active.
			for lid := range d.prevCPU {
				if _, alive := activeSet[lid]; !alive {
					delete(d.prevCPU, lid)
				}
			}
			d.statsCache = statsCacheState{
				sampledAt: now,
				byID:      sampledByLogical,
			}
			d.telemetryMu.Unlock()
		}
	} else {
		d.telemetryMu.Lock()
		d.statsCache = statsCacheState{
			sampledAt: now,
			byID:      sampledByLogical,
		}
		clear(d.prevCPU)
		d.telemetryMu.Unlock()
	}

	return projectStatsSubset(sampledByLogical, wanted), nil
}

func (d *Driver) computeCPUPercentLocked(logicalID string, st containerStatRecord, now time.Time) float64 {
	if st.HasCPUUtil {
		pct := st.CPUUtilization * 100.0
		if pct < 0 {
			return 0
		}
		return pct
	}
	if !st.HasCPUUsageUsec {
		return 0
	}
	prev, ok := d.prevCPU[logicalID]
	d.prevCPU[logicalID] = cpuSample{usageUsec: st.CPUUsageUsec, sampledAt: now}
	if !ok || !now.After(prev.sampledAt) || st.CPUUsageUsec < prev.usageUsec {
		return 0
	}
	wallUsec := float64(now.Sub(prev.sampledAt).Microseconds())
	if wallUsec <= 0 {
		return 0
	}
	deltaUsec := float64(st.CPUUsageUsec - prev.usageUsec)
	pct := (deltaUsec / wallUsec) * 100.0
	if pct < 0 {
		return 0
	}
	return pct
}

func sanitizeRequestedIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, min(len(ids), maxStatsContainers))
	out := make([]string, 0, min(len(ids), maxStatsContainers))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || instance.ValidateID(id) != nil {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
		if len(out) >= maxStatsContainers {
			break
		}
	}
	return out
}

func projectStatsSubset(all map[string]instance.ContainerResourceStats, wanted []string) map[string]instance.ContainerResourceStats {
	out := make(map[string]instance.ContainerResourceStats, len(wanted))
	for _, id := range wanted {
		if st, ok := all[id]; ok {
			out[id] = st
		}
	}
	return out
}

func logicalIDFromLabels(labels map[string]string) string {
	switch labels[LabelResourceKind] {
	case ResourceKindComposableSlot, ResourceKindWarmIdle:
		if id := labels[LabelComposableSlotID]; instance.ValidateID(id) == nil {
			return id
		}
	default:
		if id := labels[LabelInstanceID]; instance.ValidateID(id) == nil {
			return id
		}
		if id := labels[LabelComposableSlotID]; instance.ValidateID(id) == nil {
			return id
		}
	}
	return ""
}

func sanitizeProjectedMountMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "host_dir", "tmpfs", "disabled":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "disabled"
	}
}

var (
	_ instance.RuntimeTelemetryDriver = (*Driver)(nil)
	_ instance.ContainerStatsDriver   = (*Driver)(nil)
)
