package k8ssource

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/fleet"
)

type fakeObserver struct {
	cluster ObservedCluster
	err     error
}

func (f *fakeObserver) ObserveManagedPods(_ context.Context) (ObservedCluster, error) {
	return f.cluster, f.err
}

func TestKubernetesFleetSourceSanitizationIsolationAndDegradedStatus(t *testing.T) {
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	obs := &fakeObserver{
		cluster: ObservedCluster{
			ObservedAt: now,
			Pods: []ObservedPod{
				{
					TenantHash:       "aaaa1111aaaa1111",
					WorkspaceHash:    "1111aaaa1111aaaa",
					SlotID:           "slot-1",
					SlotGeneration:   1,
					CapabilityID:     "coding",
					IsolationProfile: "hardened",
					RuntimeClassName: "gvisor",
					NetworkPolicyRef: "strict-corp",
					Phase:            "Running",
					MemoryLimitBytes: 2 << 30,
					CreatedAt:        now.Add(-5 * time.Minute),
					StartedAt:        now.Add(-4 * time.Minute),
				},
				{
					TenantHash:            "bbbb2222bbbb2222",
					WorkspaceHash:         "2222bbbb2222bbbb",
					SlotID:                "slot-2",
					SlotGeneration:        2,
					CapabilityID:          "browser",
					IsolationProfile:      "microvm",
					RuntimeClassName:      "kata-clh",
					NetworkPolicyRef:      "public-web",
					Phase:                 "Failed",
					TerminatedReason:      "OOMKilled",
					ContainerRestartCount: 1,
					MemoryLimitBytes:      4 << 30,
					CreatedAt:             now.Add(-2 * time.Minute),
				},
				{
					// Mismatched RuntimeClass (declared hardened but running default runc) -> anomaly!
					TenantHash:       "cccc3333cccc3333",
					WorkspaceHash:    "3333cccc3333cccc",
					SlotID:           "slot-3",
					SlotGeneration:   1,
					CapabilityID:     "coding",
					IsolationProfile: "hardened",
					RuntimeClassName: "",
					NetworkPolicyRef: "strict-corp",
					Phase:            "Running",
					MemoryLimitBytes: 1 << 30,
					CreatedAt:        now.Add(-1 * time.Minute),
				},
			},
		},
	}

	src, err := New(Options{Observer: obs})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	proj, err := fleet.NewProjection(fleet.ProjectionConfig{Clock: func() time.Time { return now }}, []fleet.InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatalf("NewProjection: %v", err)
	}
	proj.SyncOnce(context.Background())

	ov := proj.Overview()
	if ov.WorkspacesTotal != 3 || ov.AnomalyWorkspaces != 2 || ov.Projection.Completeness != fleet.CompletenessComplete {
		t.Fatalf("unexpected overview: %+v", ov)
	}
	if ov.WorkspacesByIsolation["hardened"] != 1 || ov.WorkspacesByIsolation["microvm"] != 1 || ov.WorkspacesByIsolation["unknown"] != 1 {
		t.Fatalf("unexpected isolation breakdown: %+v", ov.WorkspacesByIsolation)
	}

	// Ensure zero raw hash identifiers or smuggled label values leak verbatim in JSON output (M-08).
	listResp, err := proj.ListWorkspaces(fleet.WorkspaceFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListWorkspaces: %v", err)
	}
	raw, _ := json.Marshal(listResp)
	for _, forbidden := range []string{"aaaa1111aaaa1111", "1111aaaa1111aaaa", "slot-1", "OOMKilled", "strict-corp", "public-web"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("Fleet list leaked raw identifier %q in %s", forbidden, string(raw))
		}
	}
	// Pod timestamps must NOT fabricate idle seconds (M-10).
	for _, item := range listResp.Items {
		if item.MaxIdleSeconds != 0 {
			t.Fatalf("expected MaxIdleSeconds=0 when LastActivity is unknown for K8s Pods, got %d", item.MaxIdleSeconds)
		}
	}

	// Degraded cluster API health surfaces partial completeness honestly!
	obs.cluster.Degraded = true
	obs.cluster.ObservedAt = now.Add(time.Second)
	proj.SyncOnce(context.Background())
	ovDegraded := proj.Overview()
	if ovDegraded.Projection.Completeness != fleet.CompletenessPartial || ovDegraded.Projection.Freshness != fleet.FreshnessStale {
		t.Fatalf("expected degraded cluster to report partial/stale, got %+v", ovDegraded.Projection)
	}
}

func TestKubernetesFleetSourceHonestAggregationSmuggledLabelsAndDegradedAttribution(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	const (
		t1      = "1111111111111111"
		t2      = "2222222222222222"
		wsDone  = "aaaaaaaaaaaaaaaa"
		wsStuck = "bbbbbbbbbbbbbbbb"
		wsAlias = "cccccccccccccccc"
		wsBlip  = "dddddddddddddddd"
		wsFor   = "eeeeeeeeeeeeeeee"
	)
	obs := &fakeObserver{
		cluster: ObservedCluster{
			ObservedAt: now,
			Pods: []ObservedPod{
				{
					// All-Succeeded workspace MUST aggregate to "destroyed", NOT "ready" (M-10).
					ControllerID:     "ctrl-ent",
					TenantHash:       t1,
					WorkspaceHash:    wsDone,
					SlotID:           "slot-done",
					SlotGeneration:   1,
					CapabilityID:     "secret-node-07.internal", // malicious smuggled capability label (M-08)
					IsolationProfile: "hardened",
					RuntimeClassName: "gvisor",
					NetworkPolicyRef: "uid-secret-999-policy", // malicious smuggled policy label (M-08)
					Phase:            "Succeeded",
					CreatedAt:        now.Add(-10 * time.Minute),
				},
				{
					// Prolonged Running+NotReady (> 2m since ReadyTransitionAt) MUST escalate to failed (M-04).
					ControllerID:      "ctrl-ent",
					TenantHash:        t1,
					WorkspaceHash:     wsStuck,
					SlotID:            "slot-stuck",
					SlotGeneration:    1,
					CapabilityID:      "coding",
					IsolationProfile:  "microvm",
					RuntimeClassName:  "kata-clh",
					NetworkPolicyRef:  "air-gapped",
					Phase:             "Running",
					NotReady:          true,
					ReadyTransitionAt: now.Add(-5 * time.Minute),
					StartedAt:         now.Add(-2 * time.Hour),
					CreatedAt:         now.Add(-2 * time.Hour),
				},
				{
					// Long-running Pod that ONLY transitioned NotReady 15s ago stays "creating", NOT "failed" (M-04).
					ControllerID:      "ctrl-ent",
					TenantHash:        t1,
					WorkspaceHash:     wsBlip,
					SlotID:            "slot-blip",
					SlotGeneration:    1,
					CapabilityID:      "coding",
					IsolationProfile:  "hardened",
					RuntimeClassName:  "gvisor",
					NetworkPolicyRef:  "strict-egress",
					Phase:             "Running",
					NotReady:          true,
					ReadyTransitionAt: now.Add(-15 * time.Second),
					StartedAt:         now.Add(-3 * time.Hour),
					CreatedAt:         now.Add(-3 * time.Hour),
				},
				{
					// Unconfigured kata alias MUST NOT match microvm when kata-clh is configured (H-03).
					ControllerID:     "ctrl-ent",
					TenantHash:       t1,
					WorkspaceHash:    wsAlias,
					SlotID:           "slot-alias",
					SlotGeneration:   1,
					CapabilityID:     "coding",
					IsolationProfile: "microvm",
					RuntimeClassName: "kata-qemu",
					NetworkPolicyRef: "strict-egress",
					Phase:            "Running",
					CreatedAt:        now.Add(-1 * time.Minute),
				},
				{
					// Non-16-hex hash MUST be dropped and degrade source (M-05).
					ControllerID:     "ctrl-ent",
					TenantHash:       "not-a-hex-hash",
					WorkspaceHash:    "ws-bad-format",
					SlotID:           "slot-bad",
					SlotGeneration:   1,
					IsolationProfile: "hardened",
					RuntimeClassName: "gvisor",
					Phase:            "Running",
				},
				{
					// Wrong controller ID MUST be dropped and mark source degraded (M-09).
					ControllerID:     "ctrl-other",
					TenantHash:       t2,
					WorkspaceHash:    wsFor,
					SlotID:           "slot-foreign",
					SlotGeneration:   1,
					IsolationProfile: "hardened",
					RuntimeClassName: "gvisor",
					Phase:            "Running",
				},
			},
		},
	}

	src, err := New(Options{
		Observer:             obs,
		ExpectedControllerID: "ctrl-ent",
		HardenedRuntimeClass: "gvisor",
		MicroVMRuntimeClass:  "kata-clh",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	snap, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !snap.Degraded {
		t.Fatal("expected Degraded=true when invalid-hash or wrong-controller pods are dropped")
	}
	if len(snap.Workspaces) != 4 {
		t.Fatalf("expected 4 attributed workspaces, got %d", len(snap.Workspaces))
	}

	byID := map[string]fleet.RawWorkspace{}
	for _, ws := range snap.Workspaces {
		byID[ws.WorkspaceID] = ws
	}
	if byID[wsDone].State != "destroyed" {
		t.Fatalf("all-Succeeded workspace must be destroyed, got %q", byID[wsDone].State)
	}
	if byID[wsDone].Slots[0].CapabilityID != "custom" || byID[wsDone].NetworkPolicyRef != "restricted" {
		t.Fatalf("smuggled labels were not sanitized: cap=%q net=%q", byID[wsDone].Slots[0].CapabilityID, byID[wsDone].NetworkPolicyRef)
	}
	if byID[wsStuck].State != "failed" {
		t.Fatalf("prolonged NotReady workspace must escalate to failed, got %q", byID[wsStuck].State)
	}
	if byID[wsBlip].State != "creating" {
		t.Fatalf("brief NotReady on long-running pod must remain creating, got %q", byID[wsBlip].State)
	}
	if byID[wsAlias].State != "outcome_unknown" || byID[wsAlias].IsolationProfile != fleet.IsolationUnknown {
		t.Fatalf("unconfigured kata-qemu alias must fail isolation match, got state=%q iso=%q", byID[wsAlias].State, byID[wsAlias].IsolationProfile)
	}
}

type mockK8sPodObserver struct {
	cluster ObservedCluster
}

func (m *mockK8sPodObserver) ObserveManagedPods(_ context.Context) (ObservedCluster, error) {
	return m.cluster, nil
}

func TestK8sSourceRuntimeStorageProjectedMountAndStats(t *testing.T) {
	now := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	obs := &mockK8sPodObserver{
		cluster: ObservedCluster{
			ObservedAt:     now,
			RuntimeVersion: "v1.31.4",
			Capabilities:   []string{"file_transfer", "projected_tmpfs", "not_allowed_flag"},
			Pods: []ObservedPod{
				{
					ControllerID:        "ctrl-prod",
					TenantHash:          "0123456789abcdef",
					WorkspaceHash:       "fedcba9876543210",
					SlotID:              "slot-cd-01",
					SlotGeneration:      2,
					CapabilityID:        "coding-data",
					CapabilitySource:    "plugin",
					CapabilityVersion:   "1.2.3",
					IsolationProfile:    "hardened",
					RuntimeClassName:    "gvisor",
					NetworkPolicyRef:    "strict-egress",
					StorageBackend:      "pvc",
					StorageSyncState:    "hydrated",
					ProjectedMountMode:  "ro",
					ProjectedTmpfsBytes: 16 << 20,
					Phase:               "Running",
					MemoryLimitBytes:    1 << 30,
					NanoCPUs:            2_000_000_000,
					PidsLimit:           512,
					StatsAvailable:      true,
					CPUPercent:          33.5,
					MemoryUsedBytes:     256 << 20,
					PIDsUsed:            18,
					StatsSampledAt:      now,
					ActiveExecJobs:      2,
					FileSecurity:        fleet.FileSecuritySummary{ReadOps: 5, SymlinkBlocked: 1},
					CreatedAt:           now.Add(-5 * time.Minute),
					StartedAt:           now.Add(-5 * time.Minute),
					ReadyTransitionAt:   now.Add(-4 * time.Minute),
				},
			},
		},
	}
	src, err := New(Options{
		Observer:             obs,
		ExpectedControllerID: "ctrl-prod",
		HardenedRuntimeClass: "gvisor",
		MicroVMRuntimeClass:  "kata-clh",
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Runtime == nil || snap.Runtime.RuntimeKind != "kubernetes" || snap.Runtime.Version != "1.31.4" || len(snap.Runtime.Capabilities) != 2 {
		t.Fatalf("unexpected k8s Runtime summary: %+v", snap.Runtime)
	}
	if len(snap.Workspaces) != 1 {
		t.Fatalf("expected 1 workspace, got %d", len(snap.Workspaces))
	}
	ws := snap.Workspaces[0]
	if ws.RuntimeKind != "kubernetes" || ws.Storage == nil || ws.Storage.Backend != "pvc" || ws.ActiveExecJobs != 2 {
		t.Fatalf("unexpected k8s workspace telemetry: %+v", ws)
	}
	sl := ws.Slots[0]
	if sl.CapabilityID != "coding-data" || sl.CapabilitySource != "plugin" || sl.ProjectedMount == nil || sl.ProjectedMount.MountMode != "ro" || sl.Resources == nil || !sl.Resources.Available {
		t.Fatalf("unexpected k8s slot telemetry: %+v", sl)
	}
}
