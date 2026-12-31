package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

type fakeTelemetryEngine struct {
	*fakeEngine
	mu          sync.Mutex
	pingCalls   int
	pingErr     error
	pInfo       PlatformInfo
	infoErr     error
	statsFn     func(ctx context.Context, containerID string) (containerStatsSample, error)
	statsCalled atomic.Int32
}

func (e *fakeTelemetryEngine) ping(_ context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pingCalls++
	return e.pingErr
}

func (e *fakeTelemetryEngine) info(_ context.Context) (PlatformInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pInfo, e.infoErr
}

func (e *fakeTelemetryEngine) containerStats(ctx context.Context, containerID string) (containerStatsSample, error) {
	e.statsCalled.Add(1)
	if e.statsFn != nil {
		return e.statsFn(ctx, containerID)
	}
	return containerStatsSample{}, nil
}

func TestObserveRuntimeTelemetrySanitizationIsolationAndCache(t *testing.T) {
	elfPath := writeMinimalTestELF(t)

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	eng := &fakeTelemetryEngine{
		fakeEngine: newFakeEngine(),
		pInfo: PlatformInfo{
			OSType:        "linux",
			ServerVersion: "27.5.1-ce (Ubuntu 24.04 unix:///Users/alice/.colima/default/docker.sock)",
		},
	}

	opts := testOptions()
	opts.OCIRuntime = "runsc"
	opts.ProjectedTmpfsBytes = 32 << 20
	drv, err := newDriver(eng, opts, WithExecBrokerBinary(elfPath))
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	drv.nowFn = func() time.Time { return now }

	info, err := drv.ObserveRuntimeTelemetry(context.Background())
	if err != nil {
		t.Fatalf("ObserveRuntimeTelemetry: %v", err)
	}
	if info.Kind != instance.RuntimeKindDocker {
		t.Fatalf("Kind = %q, want docker", info.Kind)
	}
	if info.IsolationProfile != "hardened" {
		t.Fatalf("IsolationProfile = %q, want hardened", info.IsolationProfile)
	}
	if !info.Healthy || info.Version != "27.5.1" {
		t.Fatalf("Healthy=%v Version=%q, want true / 27.5.1", info.Healthy, info.Version)
	}
	if !info.ExecBrokerEnabled || !info.ProjectedMountSupported {
		t.Fatalf("flags ExecBrokerEnabled=%v ProjectedMountSupported=%v, want true/true", info.ExecBrokerEnabled, info.ProjectedMountSupported)
	}
	if !slices.Contains(info.Capabilities, "exec_broker") || !slices.Contains(info.Capabilities, "projected_tmpfs") {
		t.Fatalf("Capabilities = %v, expected exec_broker and projected_tmpfs", info.Capabilities)
	}
	if strings.Contains(info.Version, "colima") || strings.Contains(info.Version, "Ubuntu") {
		t.Fatalf("Version leaked banner/path: %q", info.Version)
	}

	// Second call within 5s TTL must hit cache (pingCalls stays 1).
	if _, err := drv.ObserveRuntimeTelemetry(context.Background()); err != nil {
		t.Fatalf("cached ObserveRuntimeTelemetry: %v", err)
	}
	eng.mu.Lock()
	calls := eng.pingCalls
	eng.mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected cached telemetry to avoid repeat ping, got pingCalls=%d", calls)
	}

	// Advance clock past TTL and simulate unhealthy daemon with raw sensitive stderr.
	now = now.Add(6 * time.Second)
	eng.mu.Lock()
	eng.pingErr = errors.New("dial unix /Users/alice/.colima/default/docker.sock: permission denied")
	eng.mu.Unlock()

	unhealthy, err := drv.ObserveRuntimeTelemetry(context.Background())
	if err != nil {
		t.Fatalf("unhealthy ObserveRuntimeTelemetry returned error instead of Healthy=false: %v", err)
	}
	if unhealthy.Healthy || unhealthy.Kind != instance.RuntimeKindDocker || unhealthy.Version != "" {
		t.Fatalf("unexpected unhealthy telemetry: %+v", unhealthy)
	}

	// Verify isolation profile classification across OCI runtimes.
	for oci, want := range map[string]string{
		"":                     "standard",
		"runc":                 "standard",
		"runsc":                "hardened",
		"kata-clh":             "microvm",
		"kata-qemu-runtime-rs": "microvm",
		"sysbox-runc":          "unknown",
	} {
		if got := classifyDockerIsolationProfile(oci); got != want {
			t.Errorf("classifyDockerIsolationProfile(%q) = %q, want %q", oci, got, want)
		}
	}
}

func TestObserveContainerStatsMobyDeltaCPUAndSanitization(t *testing.T) {
	const fullHexID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var (
		mu             sync.Mutex
		statsCallCount int
		sawStreamFalse bool
		sawOneShotTrue bool
	)

	startedAt := time.Now().UTC().Add(-125 * time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.55/containers/sandbox-inst-1/json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Id": fullHexID,
				"Config": map[string]any{
					"Labels": map[string]string{
						managedLabel:      "true",
						resourceKindLabel: ResourceKindInstance,
						instanceLabel:     "inst-1",
						namespaceLabel:    testOptions().Namespace,
						controllerLabel:   testOptions().ControllerID,
					},
				},
				"State": map[string]any{
					"Status":    "running",
					"Running":   true,
					"StartedAt": startedAt.Format(time.RFC3339Nano),
				},
				"HostConfig": map[string]any{
					"NetworkMode": EgressGatewayNetworkPrefix + "tenant-secret-net",
					"Memory":      256 << 20,
					"PidsLimit":   128,
					"Tmpfs": map[string]string{
						"/tmp":                              "rw,noexec,size=64m",
						instance.DefaultProjectedTargetPath: "rw,size=64m",
					},
				},
				"Mounts": []map[string]any{
					{
						"Type":        "bind",
						"Source":      "/srv/host/secret-workspace-path",
						"Destination": instance.WorkspaceTargetPath,
						"RW":          true,
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1.55/containers/"+fullHexID+"/stats":
			mu.Lock()
			statsCallCount++
			call := statsCallCount
			if r.URL.Query().Get("stream") == "0" || r.URL.Query().Get("stream") == "false" {
				sawStreamFalse = true
			}
			if r.URL.Query().Get("one-shot") == "1" || r.URL.Query().Get("one-shot") == "true" {
				sawOneShotTrue = true
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			// Simulate two consecutive one-shot samples (no PreCPUStats from daemon):
			// Sample 1: total=100_000_000, sys=1_000_000_000
			// Sample 2: total=350_000_000 (+250M), sys=2_000_000_000 (+1B) across 2 CPUs -> 50.0%
			totalCPU := uint64(100_000_000)
			sysCPU := uint64(1_000_000_000)
			if call >= 2 {
				totalCPU = 350_000_000
				sysCPU = 2_000_000_000
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":   fullHexID,
				"name": "/sandbox-inst-1",
				"read": time.Now().UTC().Format(time.RFC3339Nano),
				"cpu_stats": map[string]any{
					"cpu_usage":        map[string]any{"total_usage": totalCPU},
					"system_cpu_usage": sysCPU,
					"online_cpus":      2,
				},
				"memory_stats": map[string]any{
					"usage": 100 << 20,
					"limit": 256 << 20,
					"stats": map[string]uint64{
						"inactive_file": 20 << 20,
					},
				},
				"pids_stats": map[string]any{
					"current": 14,
					"limit":   128,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	apiClient, err := client.New(client.WithHost(srv.URL), client.WithAPIVersion("1.55"))
	if err != nil {
		t.Fatal(err)
	}
	eng := &mobyEngine{client: apiClient}
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatal(err)
	}

	// First one-shot poll establishes baseline (CPUPercent=0), populates mem/pids/uptime/network/projected.
	stats1, err := drv.ObserveContainerStats(context.Background(), []string{"inst-1"})
	if err != nil {
		t.Fatalf("ObserveContainerStats #1: %v", err)
	}
	s1, ok := stats1["inst-1"]
	if !ok || !s1.Available {
		t.Fatalf("missing stats for inst-1: %+v", stats1)
	}
	if s1.MemoryUsedBytes != 80<<20 || s1.MemoryLimitBytes != 256<<20 {
		t.Fatalf("memory = (%d/%d), want (%d/%d)", s1.MemoryUsedBytes, s1.MemoryLimitBytes, 80<<20, 256<<20)
	}
	if s1.PIDsUsed != 14 || s1.PIDsLimit != 128 {
		t.Fatalf("pids = (%d/%d), want (14/128)", s1.PIDsUsed, s1.PIDsLimit)
	}
	if s1.UptimeSeconds < 120 {
		t.Fatalf("UptimeSeconds = %d, want >= 120", s1.UptimeSeconds)
	}
	if s1.NetworkMode != "restricted" || s1.ProjectedMountMode != "tmpfs" {
		t.Fatalf("NetworkMode=%q ProjectedMountMode=%q, want restricted/tmpfs", s1.NetworkMode, s1.ProjectedMountMode)
	}

	// Ensure NO 64-hex container ID or host path leaks anywhere in serialized stats.
	rawJSON, _ := json.Marshal(stats1)
	if strings.Contains(string(rawJSON), fullHexID) || strings.Contains(string(rawJSON), "/srv/host") || strings.Contains(string(rawJSON), "tenant-secret-net") {
		t.Fatalf("container stats leaked sensitive internal metadata: %s", string(rawJSON))
	}

	// Second one-shot poll computes exact delta CPU % (50.0%).
	stats2, err := drv.ObserveContainerStats(context.Background(), []string{"inst-1"})
	if err != nil {
		t.Fatalf("ObserveContainerStats #2: %v", err)
	}
	if math.Abs(stats2["inst-1"].CPUPercent-50.0) > 0.01 {
		t.Fatalf("delta CPUPercent = %v, want 50.0", stats2["inst-1"].CPUPercent)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawStreamFalse || !sawOneShotTrue {
		t.Fatalf("expected ContainerStats query stream=0&one-shot=1, got streamFalse=%v oneShotTrue=%v", sawStreamFalse, sawOneShotTrue)
	}
}

func TestObserveContainerStatsBoundsCapOwnershipAndSlotSupport(t *testing.T) {
	eng := &fakeTelemetryEngine{
		fakeEngine: newFakeEngine(),
		statsFn: func(_ context.Context, _ string) (containerStatsSample, error) {
			return containerStatsSample{
				cpuTotalUsage:    200_000_000,
				cpuSystemUsage:   2_000_000_000,
				preCPUTotalUsage: 100_000_000,
				preSystemUsage:   1_000_000_000,
				onlineCPUs:       1,
				memoryUsage:      64 << 20,
				memoryLimit:      128 << 20,
				pidsCurrent:      5,
				pidsLimit:        64,
				readAt:           time.Now().UTC(),
			}, nil
		},
	}
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatal(err)
	}

	// Plant 70 running owned containers + 1 foreign container + 1 composable slot.
	ids := make([]string, 0, 72)
	for i := 0; i < 70; i++ {
		id := fmt.Sprintf("inst-%03d", i)
		ids = append(ids, id)
		eng.containers[containerName(id)] = containerInfo{
			id:          fmt.Sprintf("%064x", i+1),
			status:      "running",
			running:     true,
			networkMode: "none",
			labels: map[string]string{
				managedLabel:      "true",
				resourceKindLabel: ResourceKindInstance,
				instanceLabel:     id,
				namespaceLabel:    testOptions().Namespace,
				controllerLabel:   testOptions().ControllerID,
			},
		}
	}
	// Foreign controller container must be ignored.
	ids = append(ids, "foreign-1")
	eng.containers[containerName("foreign-1")] = containerInfo{
		id:      strings.Repeat("f", 64),
		status:  "running",
		running: true,
		labels: map[string]string{
			managedLabel:      "true",
			resourceKindLabel: ResourceKindInstance,
			instanceLabel:     "foreign-1",
			namespaceLabel:    testOptions().Namespace,
			controllerLabel:   "other-controller",
		},
	}

	res, err := drv.ObserveContainerStats(context.Background(), ids)
	if err != nil {
		t.Fatalf("ObserveContainerStats(71 ids): %v", err)
	}
	if len(res) > maxObservedContainers {
		t.Fatalf("sampled %d containers, exceeds max cap %d", len(res), maxObservedContainers)
	}
	if _, leaked := res["foreign-1"]; leaked {
		t.Fatal("foreign container was included in stats")
	}
	if got := eng.statsCalled.Load(); got > maxObservedContainers {
		t.Fatalf("engine.containerStats called %d times, exceeds cap %d", got, maxObservedContainers)
	}

	// Composable slot is also observable when owned.
	eng.containers[containerName("slot-code-1")] = containerInfo{
		id:          strings.Repeat("a", 64),
		status:      "running",
		running:     true,
		networkMode: "none",
		mounts: []containerMount{
			{kind: instance.WorkspaceMountBind, destination: instance.DefaultProjectedTargetPath, rw: false},
		},
		labels: map[string]string{
			managedLabel:          "true",
			resourceKindLabel:     ResourceKindComposableSlot,
			LabelComposableSlotID: "slot-code-1",
			namespaceLabel:        testOptions().Namespace,
			controllerLabel:       testOptions().ControllerID,
		},
	}
	slotRes, err := drv.ObserveContainerStats(context.Background(), []string{"slot-code-1"})
	if err != nil {
		t.Fatalf("ObserveContainerStats(slot): %v", err)
	}
	ss, ok := slotRes["slot-code-1"]
	if !ok || !ss.Available || math.Abs(ss.CPUPercent-10.0) > 0.01 || ss.ProjectedMountMode != "ro" {
		t.Fatalf("unexpected slot stats: %+v", ss)
	}

	// Custom ProjectedMountPath classification matches configured target path.
	if got := classifyProjectedMountMode(containerInfo{
		tmpfs: map[string]string{"/mnt/assets": "rw,size=16m"},
	}, "/mnt/assets"); got != "tmpfs" {
		t.Fatalf("classifyProjectedMountMode(/mnt/assets) = %q, want tmpfs", got)
	}
}
