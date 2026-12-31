package solosource_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/solosource"
	"github.com/shell-echo/sandbox/internal/warmpool"
)

type stubDirectDriver struct {
	mu    sync.Mutex
	slots map[string]composable.DirectSlotObservation
}

func (d *stubDirectDriver) CreateSlot(_ context.Context, req composable.DirectSlotCreateRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.slots == nil {
		d.slots = make(map[string]composable.DirectSlotObservation)
	}
	d.slots[req.SlotID] = composable.DirectSlotObservation{
		SlotID:           req.SlotID,
		ResourceKind:     composable.ResourceKindComposableSlot,
		Present:          true,
		Running:          true,
		WorkspaceKeyHash: req.WorkspaceKeyHash,
		SessionID:        req.SessionID,
		SlotGeneration:   req.SlotGeneration,
		CapabilityID:     req.CapabilityID,
		SpecDigest:       req.SpecDigest,
	}
	return nil
}

func (d *stubDirectDriver) InspectSlot(_ context.Context, slotID string) (composable.DirectSlotObservation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if obs, ok := d.slots[slotID]; ok {
		return obs, nil
	}
	return composable.DirectSlotObservation{SlotID: slotID, Present: false}, nil
}

func (d *stubDirectDriver) StopAndRemoveSlot(_ context.Context, slotID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.slots, slotID)
	return nil
}

func (d *stubDirectDriver) ListSlots(_ context.Context) ([]composable.RuntimeSlotInfo, error) {
	return nil, nil
}

type stubWarmPool struct {
	stats warmpool.Stats
}

func (w stubWarmPool) WarmPoolStats() (warmpool.Stats, bool) { return w.stats, true }

func TestSoloSourceBypassIsolationPreservesIdleReclamationAndSanitizes(t *testing.T) {
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	presets := composable.DefaultPresets("1000:1000")
	codingSpec := presets[composable.PresetCoding]
	codingSpec.WorkspaceMountMode = composable.MountNone
	presets[composable.PresetCoding] = codingSpec
	browserSpec := presets[composable.PresetBrowser]
	browserSpec.Enabled = true
	browserSpec.WorkspaceMountMode = composable.MountNone
	presets[composable.PresetBrowser] = browserSpec

	reg, err := composable.Compile(composable.CompileInput{Presets: presets})
	if err != nil {
		t.Fatalf("Compile registry: %v", err)
	}
	store, err := composable.OpenStore("")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	alloc, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: &stubDirectDriver{},
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStore(store),
		composable.WithRichAllocator(alloc),
		composable.WithClock(clock),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	ws, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-sensitive-customer-01",
		OwnerSubject: "alice@example.internal",
		TenantID:     "tenant-secret-acme",
		Capabilities: []composable.Capability{composable.CapabilityCoding, composable.CapabilityBrowser},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	src, err := solosource.New(solosource.Options{
		Manager:       mgr,
		WarmPool:      stubWarmPool{stats: warmpool.Stats{ReadyByProfile: map[string]int{"coding": 3}, ClaimHits: 7}},
		RuntimeDriver: "docker",
		OCIRuntime:    "runc",
	})
	if err != nil {
		t.Fatalf("solosource.New: %v", err)
	}

	proj, err := fleet.NewProjection(fleet.ProjectionConfig{
		Clock:      clock,
		StaleAfter: 30 * time.Second,
	}, []fleet.InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatalf("NewProjection: %v", err)
	}

	// Capture initial browser LastActivity before heavy Fleet observation.
	invBefore := mgr.ObserveInventory()
	if len(invBefore.Workspaces) != 1 || len(invBefore.Workspaces[0].Slots) != 2 {
		t.Fatalf("unexpected initial inventory: %+v", invBefore)
	}
	var initialBrowserActivity time.Time
	for _, sl := range invBefore.Workspaces[0].Slots {
		if sl.CapabilityID == "browser" {
			initialBrowserActivity = sl.LastActivity
		}
	}

	// Hammer Fleet observation continuously across 11 minutes (past 10m idle TTL).
	for i := 0; i < 66; i++ {
		advance(10 * time.Second)
		proj.SyncOnce(ctx)
		_ = proj.Overview()
		list, listErr := proj.ListWorkspaces(fleet.WorkspaceFilter{Limit: 50})
		if listErr != nil || len(list.Items) != 1 {
			t.Fatalf("ListWorkspaces iter %d: err=%v items=%d", i, listErr, len(list.Items))
		}
		detail, detErr := proj.GetWorkspace(list.Items[0].ResourceRef)
		if detErr != nil {
			t.Fatalf("GetWorkspace iter %d: %v", i, detErr)
		}
		// Regression: assert ZERO sensitive fields leak into JSON.
		raw, _ := json.Marshal(detail)
		for _, forbidden := range []string{
			"ws-sensitive-customer-01",
			"tenant-secret-acme",
			"alice@example.internal",
			"docker-container-coding",
			"docker-container-browser",
			ws.Slots[composable.CapabilityCoding].SlotID,
			ws.Slots[composable.CapabilityBrowser].SlotID,
		} {
			if forbidden != "" && strings.Contains(string(raw), forbidden) {
				t.Fatalf("Fleet detail leaked sensitive value %q: %s", forbidden, string(raw))
			}
		}
	}

	// Verify LastActivity NEVER moved and no slot was pinned.
	invAfter := mgr.ObserveInventory()
	for _, sl := range invAfter.Workspaces[0].Slots {
		if sl.Pinned {
			t.Fatalf("Fleet observation must never pin slot %s", sl.CapabilityID)
		}
		if sl.CapabilityID == "browser" && !sl.LastActivity.Equal(initialBrowserActivity) {
			t.Fatalf("Fleet observation mutated browser LastActivity: before=%v after=%v", initialBrowserActivity, sl.LastActivity)
		}
	}

	// CRITICAL BYPASS-ISOLATION ASSERTION:
	// Idle reaper MUST still reclaim the idle browser slot on its original 10m TTL
	// despite continuous high-frequency Fleet Console polling!
	reaped, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, []composable.Capability{composable.CapabilityCoding})
	if err != nil {
		t.Fatalf("ReapIdleSlots: %v", err)
	}
	if len(reaped) != 1 || reaped[0].Capability != composable.CapabilityBrowser {
		t.Fatalf("expected idle browser slot to be reaped on schedule, got %+v", reaped)
	}

	// Next projection sync sees only the protected coding slot remaining.
	proj.SyncOnce(ctx)
	ov := proj.Overview()
	if ov.SlotsTotal != 1 || ov.WarmPool.TotalReady != 3 || ov.WarmPool.ClaimHits != 7 {
		t.Fatalf("unexpected overview after reap: %+v", ov)
	}

	// Regression for quarantine correlation: persist a QuarantinedSlotRecord
	// with the workspace's canonical WorkspaceKeyHash and verify Fleet marks
	// the workspace Quarantined=true, HealthStatus=quarantined, and filterable.
	wsKeyHash := mgr.ObserveInventory().Workspaces[0].WorkspaceKeyHash
	if wsKeyHash == "" {
		t.Fatal("expected non-empty WorkspaceKeyHash from ObserveInventory")
	}
	if err := store.SetQuarantined(ctx, []composable.QuarantinedSlotRecord{
		{
			SlotID:           "docker-orphan-quarantined-99",
			Running:          true,
			WorkspaceKeyHash: wsKeyHash,
			CapabilityID:     "browser",
			ObservedAt:       clock(),
		},
	}); err != nil {
		t.Fatalf("SetQuarantined: %v", err)
	}
	proj.SyncOnce(ctx)
	qTrue := true
	qList, err := proj.ListWorkspaces(fleet.WorkspaceFilter{Quarantined: &qTrue, Limit: 10})
	if err != nil {
		t.Fatalf("ListWorkspaces quarantined=true: %v", err)
	}
	if len(qList.Items) != 1 || !qList.Items[0].Quarantined || qList.Items[0].HealthStatus != fleet.HealthQuarantined || !qList.Items[0].Anomaly {
		t.Fatalf("expected quarantined workspace match, got %+v", qList.Items)
	}
	rawQJSON, _ := json.Marshal(qList)
	if strings.Contains(string(rawQJSON), wsKeyHash) || strings.Contains(string(rawQJSON), "docker-orphan-quarantined-99") {
		t.Fatalf("quarantined workspace JSON leaked raw key hash or slot ID: %s", string(rawQJSON))
	}
}

type stubStandaloneObserver struct {
	snap solosource.ObservedStandaloneSnapshot
}

func (s stubStandaloneObserver) ObserveStandaloneInstances(_ context.Context) (solosource.ObservedStandaloneSnapshot, error) {
	return s.snap, nil
}

type stubRuntimeInfoObserver struct {
	info solosource.ObservedRuntimeInfo
}

func (s stubRuntimeInfoObserver) ObserveRuntimeInfo(_ context.Context) (solosource.ObservedRuntimeInfo, error) {
	return s.info, nil
}

func TestSoloSourceStandaloneInstancesOnlyMode(t *testing.T) {
	now := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	exitCode := 0
	doneAt := now.Add(-5 * time.Second)
	src, err := solosource.New(solosource.Options{
		RuntimeDriver: "apple_container",
		RuntimeInfo: stubRuntimeInfoObserver{
			info: solosource.ObservedRuntimeInfo{
				RuntimeKind:      "apple_container",
				IsolationProfile: "microvm",
				Healthy:          true,
				Version:          "1.5.0",
				Capabilities:     []string{"file_transfer", "projected_tmpfs", "exec_stream"},
				ObservedAt:       now,
			},
		},
		StandaloneInstances: stubStandaloneObserver{
			snap: solosource.ObservedStandaloneSnapshot{
				ObservedAt: now,
				ExecJobs:   fleet.ExecJobsOverview{Active: 1, Exited: 2},
				FileSecurity: solosource.ObservedStandaloneFileSecurity{
					WriteOps:       3,
					SymlinkBlocked: 1,
				},
				Instances: []solosource.ObservedStandaloneInstance{
					{
						ID:                  "inst-raw-secret-01",
						State:               "running",
						WorkloadType:        "coding-data",
						RuntimeKind:         "apple_container",
						IsolationProfile:    "microvm",
						StorageBackend:      "posix",
						ProjectedMountMode:  "ro",
						ProjectedTmpfsBytes: 16 << 20,
						NetworkMode:         "air_gapped",
						CreatedAt:           now.Add(-2 * time.Minute),
						StartedAt:           now.Add(-2 * time.Minute),
						ActiveExecJobs:      1,
						RecentExecJobs: []solosource.ObservedStandaloneExecJob{
							{JobID: "job-raw-secret-1", State: "exited", ExitCode: &exitCode, OutputBytes: 128, StartedAt: now.Add(-10 * time.Second), CompletedAt: &doneAt},
						},
						FileSecurity: solosource.ObservedStandaloneFileSecurity{WriteOps: 3, SymlinkBlocked: 1},
						ResourceStats: solosource.ObservedStandaloneResourceStats{
							Available:        true,
							CPUPercent:       15.0,
							MemoryUsedBytes:  64 << 20,
							MemoryLimitBytes: 512 << 20,
							PIDsUsed:         4,
							PIDsLimit:        128,
							SampledAt:        now,
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("New standalone-only solosource: %v", err)
	}
	if src.Descriptor().Name != solosource.DefaultInstancesSourceName {
		t.Fatalf("Descriptor.Name = %q, want %q", src.Descriptor().Name, solosource.DefaultInstancesSourceName)
	}

	proj, err := fleet.NewProjection(fleet.ProjectionConfig{
		StaleAfter: time.Minute,
		Clock:      func() time.Time { return now },
	}, []fleet.InventorySource{src}, nil, fleet.NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	proj.SyncOnce(context.Background())

	ov := proj.Overview()
	if ov.InstancesTotal != 1 || ov.WorkspacesTotal != 0 || len(ov.Runtimes) != 1 || ov.Runtimes[0].RuntimeKind != fleet.RuntimeKindAppleContainer {
		t.Fatalf("unexpected standalone overview: %+v", ov)
	}
	list, err := proj.ListInstances(fleet.InstanceFilter{Limit: 10})
	if err != nil || len(list.Items) != 1 {
		t.Fatalf("ListInstances: %+v err=%v", list, err)
	}
	det, err := proj.GetInstance(list.Items[0].InstanceRef)
	if err != nil {
		t.Fatalf("GetInstance: %v", err)
	}
	raw, _ := json.Marshal(det)
	for _, forbidden := range []string{"inst-raw-secret-01", "job-raw-secret-1"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("standalone instance JSON leaked %q: %s", forbidden, string(raw))
		}
	}
}
