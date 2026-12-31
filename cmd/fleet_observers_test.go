//go:build !nofleet

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/gateway"
	"github.com/shell-echo/sandbox/internal/composable/live"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/dockervolume"
)

type stubStatsDriver struct {
	mu           sync.Mutex
	delay        time.Duration
	maxInFlight  int32
	curInFlight  atomic.Int32
	calls        atomic.Int32
	blockUntilCh chan struct{}
	statsFn      func(ids []string) map[string]instance.ContainerResourceStats
}

func (s *stubStatsDriver) ObserveContainerStats(ctx context.Context, ids []string) (map[string]instance.ContainerResourceStats, error) {
	s.calls.Add(1)
	cur := s.curInFlight.Add(1)
	defer s.curInFlight.Add(-1)
	s.mu.Lock()
	if cur > s.maxInFlight {
		s.maxInFlight = cur
	}
	delay := s.delay
	ch := s.blockUntilCh
	fn := s.statsFn
	s.mu.Unlock()

	if ch != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ch:
		}
	} else if delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
	if fn != nil {
		return fn(ids), nil
	}
	out := make(map[string]instance.ContainerResourceStats, len(ids))
	for _, id := range ids {
		out[id] = instance.ContainerResourceStats{
			Available:        true,
			CPUPercent:       12.5,
			MemoryUsedBytes:  64 << 20,
			MemoryLimitBytes: 512 << 20,
			PIDsUsed:         5,
			PIDsLimit:        256,
			SampledAt:        time.Now().UTC(),
		}
	}
	return out, nil
}

func TestAsyncContainerStatsCacheNonBlockingBoundedAndEvicting(t *testing.T) {
	// 1. Slow driver MUST NOT block ObserveSlotStats / ObserveContainerStats;
	// background refresh caps out at refreshTimeout and populates cache on fast driver.
	stalled := &stubStatsDriver{blockUntilCh: make(chan struct{})}
	cacheSlow := newAsyncContainerStatsCacheWithOptions(
		context.Background(),
		stalled,
		2,
		80*time.Millisecond,
		2*time.Second,
		256,
		nil,
	)
	defer cacheSlow.Close()

	start := time.Now()
	got := cacheSlow.ObserveSlotStats(context.Background(), []string{"slot-a"})
	if elapsed := time.Since(start); elapsed > 40*time.Millisecond {
		t.Fatalf("ObserveSlotStats blocked for %v, expected immediate cache return", elapsed)
	}
	if len(got) != 0 {
		t.Fatalf("expected cold cache miss to return empty map, got %+v", got)
	}
	// Wait for the 80ms hard cap to cancel the stalled refresh cleanly.
	time.Sleep(150 * time.Millisecond)
	if stalled.curInFlight.Load() != 0 {
		t.Fatalf("expected stalled stats refresh to abort on timeout cap, curInFlight=%d", stalled.curInFlight.Load())
	}

	// 2. Fast driver populates cache asynchronously, fires onNewSample, and enforces
	// maxConcurrency <= 8 and maxEntries <= 256.
	fast := &stubStatsDriver{delay: 5 * time.Millisecond}
	cacheFast := newAsyncContainerStatsCacheWithOptions(
		context.Background(),
		fast,
		8,
		1500*time.Millisecond,
		10*time.Second,
		256,
		nil,
	)
	defer cacheFast.Close()

	notified := make(chan struct{}, 16)
	cacheFast.SetOnNewSample(func() {
		select {
		case notified <- struct{}{}:
		default:
		}
	})

	// Prime 300 distinct IDs in batches of 50 to verify both concurrency cap and 256-entry eviction cap.
	for b := 0; b < 6; b++ {
		batch := make([]string, 0, 50)
		for i := 0; i < 50; i++ {
			batch = append(batch, fmt.Sprintf("slot-%03d", b*50+i))
		}
		_, _ = cacheFast.ObserveContainerStats(context.Background(), batch)
		time.Sleep(20 * time.Millisecond)
	}
	// Wait for notification and background completion.
	select {
	case <-notified:
	case <-time.After(2 * time.Second):
		t.Fatal("expected onNewSample callback to fire")
	}
	deadline := time.Now().Add(2 * time.Second)
	for fast.curInFlight.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fast.maxInFlight > 8 {
		t.Fatalf("concurrency exceeded bound: maxInFlight=%d > 8", fast.maxInFlight)
	}
	if n := cacheFast.cachedCount(); n == 0 || n > 256 {
		t.Fatalf("cachedCount = %d, want in [1..256]", n)
	}

	// Cached entry returns immediately with live metrics.
	slotStats := cacheFast.ObserveSlotStats(context.Background(), []string{"slot-299"})
	st, ok := slotStats["slot-299"]
	if !ok || !st.Available || st.MemoryUsedBytes != 64<<20 || st.PIDsUsed != 5 {
		t.Fatalf("unexpected cached slot stats: %+v", slotStats)
	}
}

type stubRuntimeTelemetryDriver struct {
	info instance.RuntimeTelemetryInfo
}

func (s stubRuntimeTelemetryDriver) ObserveRuntimeTelemetry(context.Context) (instance.RuntimeTelemetryInfo, error) {
	return s.info, nil
}

type stubLiveSlotVerifier struct{}

func (stubLiveSlotVerifier) VerifyLiveSlot(context.Context, string, string, uint64, composable.Capability, string, uint64) (live.SlotBinding, error) {
	return live.SlotBinding{}, live.ErrSlotUnavailable
}
func (stubLiveSlotVerifier) TouchSlotActivity(string, string, composable.Capability) {}

type stubGatewaySlotResolver struct{}

func (stubGatewaySlotResolver) ResolveLiveSlot(context.Context, string, string, string, uint64) (gateway.SlotEndpoint, error) {
	return gateway.SlotEndpoint{}, gateway.ErrSlotUnavailable
}

func TestFleetObserverBridgesStandaloneRuntimeSessionsAndStorage(t *testing.T) {
	ctx := context.Background()
	metrics := telemetry.NewRuntimeMetricsRecorder()

	// 1. Standalone instance observer bridge updates Prometheus and projects instances.
	repo := memory.NewRepository()
	drv := fake.NewDriver()
	svc, err := instance.NewService(repo, drv, instance.WithObserveMetadata("docker_volume", "rw", 64<<20))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	inst, err := svc.Create(ctx, instance.Spec{Name: "solo-box", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}
	standaloneBridge := &standaloneInstanceObserverBridge{
		observer:    svc.(instance.InstanceInventoryObserver),
		metrics:     metrics,
		runtimeKind: "docker",
	}
	snap, err := standaloneBridge.ObserveStandaloneInstances(ctx)
	if err != nil {
		t.Fatalf("ObserveStandaloneInstances: %v", err)
	}
	if len(snap.Instances) != 1 || snap.Instances[0].ID != inst.ID || snap.Instances[0].StorageBackend != "docker_volume" || snap.Instances[0].ProjectedMountMode != "rw" {
		t.Fatalf("unexpected standalone snapshot: %+v", snap)
	}

	// 2. Runtime info bridge caches and records Prometheus runtime info.
	rtBridge := &runtimeInfoObserverBridge{
		driver: stubRuntimeTelemetryDriver{
			info: instance.RuntimeTelemetryInfo{
				Kind:             instance.RuntimeKindDocker,
				IsolationProfile: "standard",
				Healthy:          true,
				Version:          "29.10",
				Capabilities:     []string{"file_transfer", "exec_stream"},
			},
		},
		fallbackKind:      "docker",
		fallbackIsolation: "standard",
		metrics:           metrics,
	}
	rtInfo, err := rtBridge.ObserveRuntimeInfo(ctx)
	if err != nil || rtInfo.Version != "29.10" || !rtInfo.Healthy {
		t.Fatalf("ObserveRuntimeInfo = (%+v, %v)", rtInfo, err)
	}

	// 3. Session telemetry bridge works safely with live/gateway/recording nil or active.
	auth, err := live.NewAuthority(live.AuthorityConfig{
		Host:     "127.0.0.1",
		Port:     18998,
		Verifier: stubLiveSlotVerifier{},
	})
	if err != nil {
		t.Fatalf("live.NewAuthority: %v", err)
	}
	gw, err := gateway.NewServer(gateway.ServerConfig{
		Host:     "127.0.0.1",
		Port:     18999,
		Resolver: stubGatewaySlotResolver{},
		DialSlot: func(context.Context, gateway.SlotEndpoint) (net.Conn, error) {
			return nil, errors.New("unused")
		},
	})
	if err != nil {
		t.Fatalf("gateway.NewServer: %v", err)
	}
	sessBridge := &sessionTelemetryObserverBridge{
		liveAuth: auth,
		gateway:  gw,
		metrics:  metrics,
	}
	totals, bySlot, grantsByWS := sessBridge.ObserveSessions(ctx)
	if totals.ActiveLiveConns != 0 || len(bySlot) != 0 || len(grantsByWS) != 0 {
		t.Fatalf("unexpected initial sessions: totals=%+v bySlot=%+v grants=%+v", totals, bySlot, grantsByWS)
	}

	// 4. Workspace storage observer bridge maps storage/workspace.Manager into composable summary.
	reg, err := workspace.OpenRegistry("")
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	defer reg.Close()
	wsMgr, err := workspace.NewManager("default", dockervolume.New(), reg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	sess, err := wsMgr.OpenSession(ctx, "ws-obs-1", "alice", "tenant-1")
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	wsBridge := &workspaceStorageObserverBridge{mgr: wsMgr}
	wsObs := wsBridge.ObserveWorkspaceStorage(ctx, "tenant-1", "ws-obs-1", sess.SessionID)
	if wsObs.Backend != "docker_volume" || wsObs.SyncState != "local_only" || !wsObs.Tier2Local || wsObs.Tier3Cloud {
		t.Fatalf("unexpected workspace storage observation: %+v", wsObs)
	}

	// Verify Prometheus text includes runtime_info & instances_active.
	var prom bytes.Buffer
	if err := metrics.WritePrometheus(&prom); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	out := prom.String()
	for _, want := range []string{
		`sandbox_runtime_info{runtime_kind="docker",isolation_profile="standard"} 1`,
		`sandbox_runtime_healthy{runtime_kind="docker"} 1`,
		`sandbox_instances_active{runtime_kind="docker",state="running"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("Prometheus output missing %q:\n%s", want, out)
		}
	}
}
