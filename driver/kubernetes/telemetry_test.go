package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

type telemetryFakeClient struct {
	*fakePodClient
	healthErr   error
	rawVersion  string
	metricsByNm map[string]PodResourceUsage
	enableMetr  bool
	listErr     error
}

func (c *telemetryFakeClient) CheckAPIHealth(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return c.healthErr
}

func (c *telemetryFakeClient) ListRuntimeClasses(context.Context) ([]string, error) {
	return []string{"gvisor", "kata-clh"}, nil
}

func (c *telemetryFakeClient) ListRuntimeClassInfos(context.Context) ([]RuntimeClassInfo, error) {
	return []RuntimeClassInfo{
		{Name: "gvisor", Handler: "runsc"},
		{Name: "kata-clh", Handler: "kata-clh"},
	}, nil
}

func (c *telemetryFakeClient) ServerVersion(context.Context) (string, error) {
	return c.rawVersion, nil
}

func (c *telemetryFakeClient) ListManagedPods(ctx context.Context, ns, ctrl string) ([]PodStatus, error) {
	if c.listErr != nil {
		return nil, c.listErr
	}
	return c.fakePodClient.ListManagedPods(ctx, ns, ctrl)
}

type telemetryMetricsClient struct {
	*telemetryFakeClient
}

func (c *telemetryMetricsClient) ObservePodMetrics(_ context.Context, _ string, podNames []string) (map[string]PodResourceUsage, error) {
	out := make(map[string]PodResourceUsage, len(podNames))
	for _, nm := range podNames {
		if u, ok := c.metricsByNm[nm]; ok {
			out[nm] = u
		}
	}
	return out, nil
}

func TestKubernetesRuntimeTelemetrySanitizationAndStatsProjection(t *testing.T) {
	base := newFakePodClient()
	client := &telemetryFakeClient{
		fakePodClient: base,
		rawVersion:    "v1.31.4+k3s1-secret-internal-node",
	}

	const (
		secretNS       = "tenant-secret-ns"
		secretCtrl     = "ctrl-secret-99"
		secretPodIP    = "10.244.88.77"
		secretPodUID   = "uid-leak-check-12345"
		secretNodeName = "ip-10-0-42-99.internal"
	)

	drv, err := NewDriver(Config{
		Namespace:    secretNS,
		ControllerID: secretCtrl,
		Client:       client,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor"},
		},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}

	// Seed a managed Pod containing sensitive cluster internals.
	started := time.Now().UTC().Add(-45 * time.Second)
	podName := podNameForOwnedSlot("tenant-1", "ws-1", "slot-obs-1")
	base.pods[secretNS+"/"+podName] = PodStatus{
		UID:              secretPodUID,
		Name:             podName,
		Namespace:        secretNS,
		Phase:            "Running",
		PodIP:            secretPodIP,
		NodeName:         secretNodeName,
		RuntimeClassName: "gvisor",
		MemoryLimitBytes: 2 << 30,
		StartedAt:        started,
		Labels: map[string]string{
			LabelManaged:      "true",
			LabelControllerID: secretCtrl,
			LabelSlotID:       "slot-obs-1",
		},
	}

	// 1. ObserveRuntimeTelemetry reports hardened posture, sanitized version,
	//    capabilities, and ZERO cluster internals.
	info, err := drv.ObserveRuntimeTelemetry(context.Background())
	if err != nil {
		t.Fatalf("ObserveRuntimeTelemetry: %v", err)
	}
	if info.Kind != instance.RuntimeKindKubernetes || info.IsolationProfile != "hardened" || !info.Healthy {
		t.Fatalf("unexpected RuntimeTelemetryInfo: %+v", info)
	}
	if info.Version != "1.31.4" || info.ExecBrokerEnabled || !info.ProjectedMountSupported {
		t.Fatalf("unexpected sanitized version/flags: %+v", info)
	}
	for _, wantCap := range []string{"archive_transfer", "exec_stream", "file_transfer", "isolation_hardened", "projected_tmpfs"} {
		if !slices.Contains(info.Capabilities, wantCap) {
			t.Fatalf("missing capability %q in %v", wantCap, info.Capabilities)
		}
	}

	// After DiscoverAndVerifyCluster discovers kata-clh, IsolationProfile upgrades to microvm.
	if _, err := drv.DiscoverAndVerifyCluster(context.Background()); err != nil {
		t.Fatalf("DiscoverAndVerifyCluster: %v", err)
	}
	infoMicro, err := drv.ObserveRuntimeTelemetry(context.Background())
	if err != nil {
		t.Fatalf("ObserveRuntimeTelemetry(microvm): %v", err)
	}
	if infoMicro.IsolationProfile != "microvm" || !slices.Contains(infoMicro.Capabilities, "isolation_microvm") {
		t.Fatalf("expected microvm isolation after discovery, got %+v", infoMicro)
	}

	// Unhealthy API probe marks Healthy=false without failing closed on observation.
	client.healthErr = errors.New("apiserver /readyz 503 at https://10.96.0.1:443")
	infoUnhealthy, err := drv.ObserveRuntimeTelemetry(context.Background())
	if err != nil || infoUnhealthy.Healthy {
		t.Fatalf("expected Healthy=false on probe failure, got (%+v, %v)", infoUnhealthy, err)
	}
	client.healthErr = nil

	// 2. ObserveContainerStats without metrics-server returns graceful
	//    Available=false projection with MemoryLimitBytes + UptimeSeconds, keyed
	//    strictly by logical slot ID and leaking ZERO PodIP/PodUID/NodeName/Namespace.
	stats, err := drv.ObserveContainerStats(context.Background(), []string{"slot-obs-1", "slot-missing"})
	if err != nil {
		t.Fatalf("ObserveContainerStats: %v", err)
	}
	st, ok := stats["slot-obs-1"]
	if !ok {
		t.Fatalf("expected stats entry for slot-obs-1, got %+v", stats)
	}
	if st.Available || st.MemoryLimitBytes != 2<<30 || st.UptimeSeconds < 40 || st.NetworkMode != "network_policy" || st.ProjectedMountMode != "ro" {
		t.Fatalf("unexpected non-metrics projection: %+v", st)
	}

	// Verify zero leaks across JSON serialization of BOTH telemetry structs.
	serializedInfo, _ := json.Marshal(infoMicro)
	serializedStats, _ := json.Marshal(stats)
	combined := string(serializedInfo) + "\n" + string(serializedStats)
	for _, forbidden := range []string{secretNS, secretCtrl, secretPodIP, secretPodUID, secretNodeName, podName, "runsc", "k3s1"} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("telemetry output leaked forbidden internal value %q:\n%s", forbidden, combined)
		}
	}

	// 3. With PodMetricsProvider wired, Available becomes true with live metrics.
	mClient := &telemetryMetricsClient{telemetryFakeClient: client}
	mClient.metricsByNm = map[string]PodResourceUsage{
		podName: {
			CPUPercent:      37.5,
			MemoryUsedBytes: 512 << 20,
			PIDsUsed:        14,
			PIDsLimit:       256,
		},
	}
	mDrv, err := NewDriver(Config{Namespace: secretNS, ControllerID: secretCtrl, Client: mClient})
	if err != nil {
		t.Fatalf("NewDriver(metrics): %v", err)
	}
	mStats, err := mDrv.ObserveContainerStats(context.Background(), []string{"slot-obs-1"})
	if err != nil {
		t.Fatalf("ObserveContainerStats(metrics): %v", err)
	}
	mst := mStats["slot-obs-1"]
	if !mst.Available || mst.CPUPercent != 37.5 || mst.MemoryUsedBytes != 512<<20 || mst.PIDsUsed != 14 {
		t.Fatalf("expected live metrics projection, got %+v", mst)
	}

	// 4. Bounded ID cap (<= 64) even if caller passes > 64 IDs.
	manyIDs := make([]string, 0, 80)
	for i := 0; i < 80; i++ {
		id := fmt.Sprintf("slot-cap-%02d", i)
		manyIDs = append(manyIDs, id)
	}
	client.listErr = errors.New("api degraded")
	degradedStats, err := drv.ObserveContainerStats(context.Background(), manyIDs)
	if err != nil {
		t.Fatalf("ObserveContainerStats(degraded): %v", err)
	}
	if len(degradedStats) != maxObservedStatsIDs {
		t.Fatalf("expected bounded %d degraded entries, got %d", maxObservedStatsIDs, len(degradedStats))
	}
}
