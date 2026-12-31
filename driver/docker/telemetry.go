package docker

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

const (
	defaultTelemetryCacheTTL  = 5 * time.Second
	telemetryOpTimeout        = 2 * time.Second
	maxObservedContainers     = 64
	maxStatsWorkers           = 8
	maxContainerStatsBodySize = 1 << 20 // 1 MiB safety cap for single ContainerStats JSON
	maxPrevCPUEntries         = 256
)

var semverExtractPattern = regexp.MustCompile(`^v?(\d+\.\d+(?:\.\d+)?)`)

type cachedRuntimeTelemetry struct {
	info      instance.RuntimeTelemetryInfo
	expiresAt time.Time
}

type prevCPUSample struct {
	totalUsage  uint64
	systemUsage uint64
	readAt      time.Time
}

type containerStatsSample struct {
	cpuTotalUsage    uint64
	cpuSystemUsage   uint64
	preCPUTotalUsage uint64
	preSystemUsage   uint64
	onlineCPUs       uint32
	memoryUsage      uint64
	memoryCache      uint64
	memoryLimit      uint64
	pidsCurrent      uint64
	pidsLimit        uint64
	readAt           time.Time
}

type containerStatsEngine interface {
	containerStats(ctx context.Context, containerID string) (containerStatsSample, error)
}

func (e *mobyEngine) containerStats(ctx context.Context, containerID string) (containerStatsSample, error) {
	res, err := e.client.ContainerStats(ctx, containerID, client.ContainerStatsOptions{
		Stream:                false,
		IncludePreviousSample: false,
	})
	if err != nil {
		return containerStatsSample{}, err
	}
	defer func() { _ = res.Body.Close() }()

	var raw container.StatsResponse
	dec := json.NewDecoder(io.LimitReader(res.Body, maxContainerStatsBodySize))
	if err := dec.Decode(&raw); err != nil {
		return containerStatsSample{}, err
	}

	onlineCPUs := raw.CPUStats.OnlineCPUs
	if onlineCPUs == 0 {
		onlineCPUs = uint32(len(raw.CPUStats.CPUUsage.PercpuUsage))
	}
	if onlineCPUs == 0 {
		onlineCPUs = 1
	}

	var memCache uint64
	if raw.MemoryStats.Stats != nil {
		switch {
		case raw.MemoryStats.Stats["inactive_file"] > 0:
			memCache = raw.MemoryStats.Stats["inactive_file"]
		case raw.MemoryStats.Stats["total_inactive_file"] > 0:
			memCache = raw.MemoryStats.Stats["total_inactive_file"]
		case raw.MemoryStats.Stats["cache"] > 0:
			memCache = raw.MemoryStats.Stats["cache"]
		}
	}

	return containerStatsSample{
		cpuTotalUsage:    raw.CPUStats.CPUUsage.TotalUsage,
		cpuSystemUsage:   raw.CPUStats.SystemUsage,
		preCPUTotalUsage: raw.PreCPUStats.CPUUsage.TotalUsage,
		preSystemUsage:   raw.PreCPUStats.SystemUsage,
		onlineCPUs:       onlineCPUs,
		memoryUsage:      raw.MemoryStats.Usage,
		memoryCache:      memCache,
		memoryLimit:      raw.MemoryStats.Limit,
		pidsCurrent:      raw.PidsStats.Current,
		pidsLimit:        raw.PidsStats.Limit,
		readAt:           raw.Read,
	}, nil
}

// ObserveRuntimeTelemetry returns sanitized Docker runtime health, version,
// isolation profile, and capability flags without exposing socket paths,
// hostnames, OS banners, or daemon diagnostic strings.
func (d *Driver) ObserveRuntimeTelemetry(ctx context.Context) (instance.RuntimeTelemetryInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return instance.RuntimeTelemetryInfo{}, err
	}

	now := d.telemetryNow()
	d.telemetryMu.Lock()
	if d.telemetryCache != nil && now.Before(d.telemetryCache.expiresAt) {
		cached := cloneRuntimeTelemetryInfo(d.telemetryCache.info)
		d.telemetryMu.Unlock()
		return cached, nil
	}
	ttl := d.telemetryTTL
	d.telemetryMu.Unlock()

	opCtx, cancel := context.WithTimeout(ctx, telemetryOpTimeout)
	defer cancel()

	pingErr := d.engine.ping(opCtx)
	if ctx.Err() != nil {
		return instance.RuntimeTelemetryInfo{}, ctx.Err()
	}

	healthy := pingErr == nil
	version := ""
	if healthy {
		if querier, ok := d.engine.(platformInfoEngine); ok {
			if pInfo, infoErr := querier.info(opCtx); infoErr == nil {
				version = sanitizeDockerSemver(pInfo.ServerVersion)
			}
		}
	}

	caps := d.runtimeCapabilities()
	observed := instance.RuntimeTelemetryInfo{
		Kind:                    instance.RuntimeKindDocker,
		IsolationProfile:        classifyDockerIsolationProfile(d.options.OCIRuntime),
		Healthy:                 healthy,
		Version:                 version,
		Capabilities:            caps,
		ExecBrokerEnabled:       d.ExecBrokerEnabled(),
		ProjectedMountSupported: d.options.ProjectedTmpfsBytes > 0,
		ObservedAt:              now,
	}

	if ttl > 0 {
		d.telemetryMu.Lock()
		d.telemetryCache = &cachedRuntimeTelemetry{
			info:      cloneRuntimeTelemetryInfo(observed),
			expiresAt: now.Add(ttl),
		}
		d.telemetryMu.Unlock()
	}
	return observed, nil
}

// ObserveContainerStats samples bounded, sanitized per-container resource
// telemetry (delta CPU %, memory used/limit, PIDs used/limit, uptime, network
// mode, projected mount mode) for up to 64 logical instance/slot IDs within a 2s
// overall deadline. It NEVER exposes 64-hex container IDs, host paths, or
// daemon stderr.
func (d *Driver) ObserveContainerStats(ctx context.Context, ids []string) (map[string]instance.ContainerResourceStats, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result := make(map[string]instance.ContainerResourceStats)
	if len(ids) == 0 {
		return result, nil
	}

	statsRunner, hasStats := d.engine.(containerStatsEngine)
	if !hasStats {
		return result, nil
	}

	// Deduplicate, validate, sort deterministically, and enforce the 64-container cap.
	seen := make(map[string]struct{}, min(len(ids), maxObservedContainers))
	targets := make([]string, 0, min(len(ids), maxObservedContainers))
	for _, id := range ids {
		if err := instance.ValidateID(id); err != nil {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		targets = append(targets, id)
	}
	slices.Sort(targets)
	if len(targets) > maxObservedContainers {
		targets = targets[:maxObservedContainers]
	}
	if len(targets) == 0 {
		return result, nil
	}

	opCtx, cancel := context.WithTimeout(ctx, telemetryOpTimeout)
	defer cancel()

	workerCount := min(len(targets), maxStatsWorkers)
	jobs := make(chan string, len(targets))
	for _, id := range targets {
		jobs <- id
	}
	close(jobs)

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if opCtx.Err() != nil {
					return
				}
				stat, ok := d.sampleSingleContainerStats(opCtx, statsRunner, id)
				if !ok {
					continue
				}
				mu.Lock()
				result[id] = stat
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return result, nil
}

func (d *Driver) sampleSingleContainerStats(
	ctx context.Context,
	statsRunner containerStatsEngine,
	id string,
) (instance.ContainerResourceStats, bool) {
	info, err := d.inspectOwnedTelemetryTarget(ctx, id)
	if err != nil || !info.running {
		return instance.ContainerResourceStats{}, false
	}
	sample, err := statsRunner.containerStats(ctx, info.id)
	if err != nil {
		return instance.ContainerResourceStats{}, false
	}

	now := d.telemetryNow()
	sampledAt := sample.readAt.UTC()
	if sampledAt.IsZero() {
		sampledAt = now
	}

	cpuPct := d.computeCPUPercent(id, sample, sampledAt)

	memUsed := sample.memoryUsage
	if sample.memoryCache < memUsed {
		memUsed -= sample.memoryCache
	}
	memLimit := sample.memoryLimit
	if memLimit == 0 && info.memoryLimit > 0 {
		memLimit = uint64(info.memoryLimit)
	}

	pidsUsed := clampUint64ToInt64(sample.pidsCurrent)
	pidsLimit := clampUint64ToInt64(sample.pidsLimit)
	if pidsLimit == 0 && info.pidsLimit > 0 {
		pidsLimit = info.pidsLimit
	}

	var uptimeSec int64
	if !info.startedAt.IsZero() && now.After(info.startedAt) {
		uptimeSec = int64(now.Sub(info.startedAt).Seconds())
	}

	return instance.ContainerResourceStats{
		Available:          true,
		CPUPercent:         cpuPct,
		MemoryUsedBytes:    clampUint64ToInt64(memUsed),
		MemoryLimitBytes:   clampUint64ToInt64(memLimit),
		PIDsUsed:           pidsUsed,
		PIDsLimit:          pidsLimit,
		UptimeSeconds:      uptimeSec,
		NetworkMode:        sanitizeNetworkMode(info.networkMode),
		ProjectedMountMode: classifyProjectedMountMode(info, d.projectedMountPath()),
		SampledAt:          sampledAt,
	}, true
}

func (d *Driver) inspectOwnedTelemetryTarget(ctx context.Context, id string) (containerInfo, error) {
	info, err := d.engine.inspect(ctx, containerName(id))
	if err != nil {
		return containerInfo{}, err
	}
	if info.labels[managedLabel] != "true" ||
		info.labels[namespaceLabel] != d.options.Namespace ||
		info.labels[controllerLabel] != d.options.ControllerID {
		return containerInfo{}, instance.ErrOwnershipMismatch
	}
	if isInstanceContainer(info.labels) && info.labels[instanceLabel] == id {
		return info, nil
	}
	kind := info.labels[resourceKindLabel]
	if (kind == ResourceKindComposableSlot || kind == ResourceKindWarmIdle) && info.labels[LabelComposableSlotID] == id {
		return info, nil
	}
	return containerInfo{}, instance.ErrOwnershipMismatch
}

func (d *Driver) computeCPUPercent(id string, sample containerStatsSample, sampledAt time.Time) float64 {
	cpus := float64(max(sample.onlineCPUs, 1))

	// Fast path: when Docker daemon supplied PreCPUStats, compute delta directly.
	if sample.preSystemUsage > 0 && sample.cpuSystemUsage > sample.preSystemUsage && sample.cpuTotalUsage >= sample.preCPUTotalUsage {
		cpuDelta := float64(sample.cpuTotalUsage - sample.preCPUTotalUsage)
		sysDelta := float64(sample.cpuSystemUsage - sample.preSystemUsage)
		d.storePrevCPU(id, prevCPUSample{
			totalUsage:  sample.cpuTotalUsage,
			systemUsage: sample.cpuSystemUsage,
			readAt:      sampledAt,
		})
		return clampCPUPercent((cpuDelta / sysDelta) * cpus * 100.0)
	}

	// One-shot path: compute delta against cached prior sample for this logical ID.
	d.telemetryMu.Lock()
	prev, hasPrev := d.prevCPU[id]
	if d.prevCPU == nil {
		d.prevCPU = make(map[string]prevCPUSample)
	}
	if len(d.prevCPU) >= maxPrevCPUEntries && !hasPrev {
		clear(d.prevCPU)
	}
	if sample.cpuTotalUsage > 0 || sample.cpuSystemUsage > 0 {
		d.prevCPU[id] = prevCPUSample{
			totalUsage:  sample.cpuTotalUsage,
			systemUsage: sample.cpuSystemUsage,
			readAt:      sampledAt,
		}
	}
	d.telemetryMu.Unlock()

	if !hasPrev || sample.cpuTotalUsage < prev.totalUsage {
		return 0
	}
	cpuDelta := float64(sample.cpuTotalUsage - prev.totalUsage)
	if sample.cpuSystemUsage > prev.systemUsage {
		sysDelta := float64(sample.cpuSystemUsage - prev.systemUsage)
		return clampCPUPercent((cpuDelta / sysDelta) * cpus * 100.0)
	}
	if !sampledAt.IsZero() && !prev.readAt.IsZero() && sampledAt.After(prev.readAt) {
		wallNs := float64(sampledAt.Sub(prev.readAt).Nanoseconds())
		if wallNs > 0 {
			return clampCPUPercent((cpuDelta / wallNs) * 100.0)
		}
	}
	return 0
}

func (d *Driver) storePrevCPU(id string, sample prevCPUSample) {
	d.telemetryMu.Lock()
	defer d.telemetryMu.Unlock()
	if d.prevCPU == nil {
		d.prevCPU = make(map[string]prevCPUSample)
	}
	if _, exists := d.prevCPU[id]; !exists && len(d.prevCPU) >= maxPrevCPUEntries {
		clear(d.prevCPU)
	}
	d.prevCPU[id] = sample
}

func (d *Driver) clearPrevCPU(id string) {
	d.telemetryMu.Lock()
	delete(d.prevCPU, id)
	d.telemetryMu.Unlock()
}

func (d *Driver) telemetryNow() time.Time {
	if d.nowFn != nil {
		return d.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (d *Driver) runtimeCapabilities() []string {
	caps := []string{
		"archive_transfer",
		"container_stats",
		"exec",
		"exec_stream",
		"file_transfer",
		"interactive_exec",
		"workspace_mount",
	}
	if d.ExecBrokerEnabled() {
		caps = append(caps, "exec_broker")
	}
	if d.options.ProjectedTmpfsBytes > 0 {
		caps = append(caps, "projected_tmpfs")
	}
	slices.Sort(caps)
	return caps
}

func classifyDockerIsolationProfile(ociRuntime string) string {
	switch strings.ToLower(strings.TrimSpace(ociRuntime)) {
	case "", "runc":
		return "standard"
	case "runsc":
		return "hardened"
	case "kata", "kata-runtime", "kata-qemu", "kata-qemu-runtime-rs", "kata-clh", "kata-clh-runtime-rs", "kata-dragonball", "kata-fc":
		return "microvm"
	default:
		return "unknown"
	}
}

func sanitizeDockerSemver(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	matches := semverExtractPattern.FindStringSubmatch(trimmed)
	if len(matches) < 2 {
		return ""
	}
	return matches[1]
}

func sanitizeNetworkMode(raw string) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case trimmed == "":
		return "unknown"
	case trimmed == "none":
		return "none"
	case trimmed == "bridge" || trimmed == "default":
		return "bridge"
	case trimmed == "host":
		return "host"
	case strings.HasPrefix(trimmed, EgressGatewayNetworkPrefix):
		return "restricted"
	default:
		return "custom"
	}
}

func classifyProjectedMountMode(info containerInfo, projectedPath string) string {
	target := instance.EffectiveProjectedMountPath(projectedPath)
	if _, ok := info.tmpfs[target]; ok {
		return "tmpfs"
	}
	for _, m := range info.mounts {
		if m.destination != target {
			continue
		}
		if string(m.kind) == "tmpfs" {
			return "tmpfs"
		}
		if m.rw {
			return "rw"
		}
		return "ro"
	}
	return "disabled"
}

func clampCPUPercent(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return math.Round(v*100) / 100
}

func clampUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func cloneRuntimeTelemetryInfo(in instance.RuntimeTelemetryInfo) instance.RuntimeTelemetryInfo {
	out := in
	if len(in.Capabilities) > 0 {
		out.Capabilities = append([]string(nil), in.Capabilities...)
	}
	return out
}

var (
	_ instance.RuntimeTelemetryDriver = (*Driver)(nil)
	_ instance.ContainerStatsDriver   = (*Driver)(nil)
	_ containerStatsEngine            = (*mobyEngine)(nil)
)
