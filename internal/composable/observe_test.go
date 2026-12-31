package composable

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/egresscore"
)

type recordingLifecycleMetrics struct {
	mu          sync.Mutex
	slotHistory []struct {
		capID string
		iso   string
		delta int64
	}
}

func (r *recordingLifecycleMetrics) AddActiveWorkspaces(int64) {}
func (r *recordingLifecycleMetrics) AddActiveSlot(capID, iso string, delta int64) {
	r.mu.Lock()
	r.slotHistory = append(r.slotHistory, struct {
		capID string
		iso   string
		delta int64
	}{capID: capID, iso: iso, delta: delta})
	r.mu.Unlock()
}
func (r *recordingLifecycleMetrics) RecordQuotaRejection(string, string) {}

type spyFileSecuritySink struct {
	mu            sync.Mutex
	fileOps       []string
	bytesRx       int64
	bytesTx       int64
	blocks        []string
	projectedSync []string
}

func (s *spyFileSecuritySink) RecordFileOp(surface, operation, targetRoot, result string) {
	s.mu.Lock()
	s.fileOps = append(s.fileOps, surface+":"+operation+":"+targetRoot+":"+result)
	s.mu.Unlock()
}
func (s *spyFileSecuritySink) AddFileTransferBytes(_, _, direction string, n int64) {
	s.mu.Lock()
	if direction == "rx" {
		s.bytesRx += n
	} else if direction == "tx" {
		s.bytesTx += n
	}
	s.mu.Unlock()
}
func (s *spyFileSecuritySink) RecordSecurityBlock(surface, kind string) {
	s.mu.Lock()
	s.blocks = append(s.blocks, surface+":"+kind)
	s.mu.Unlock()
}
func (s *spyFileSecuritySink) RecordProjectedSync(surface, mode, result string) {
	s.mu.Lock()
	s.projectedSync = append(s.projectedSync, surface+":"+mode+":"+result)
	s.mu.Unlock()
}

type stubSlotStatsObserver struct {
	onObserve func()
	stats     map[string]ObservedSlotResourceStats
}

func (s *stubSlotStatsObserver) ObserveSlotStats(_ context.Context, slotIDs []string) map[string]ObservedSlotResourceStats {
	if s.onObserve != nil {
		s.onObserve()
	}
	out := make(map[string]ObservedSlotResourceStats, len(slotIDs))
	for _, id := range slotIDs {
		if st, ok := s.stats[id]; ok {
			out[id] = st
		}
	}
	return out
}

type stubSessionTelemetryObserver struct {
	totals ObservedSessionTotals
	bySlot map[string]ObservedSlotSessionInfo
	grants map[string]int
}

func (s *stubSessionTelemetryObserver) ObserveSessions(_ context.Context) (ObservedSessionTotals, map[string]ObservedSlotSessionInfo, map[string]int) {
	return s.totals, s.bySlot, s.grants
}

type stubStorageObserver struct {
	summary ObservedStorageSummary
}

func (s *stubStorageObserver) ObserveWorkspaceStorage(_ context.Context, _, _, _ string) ObservedStorageSummary {
	return s.summary
}

type fakeSlotStreamExec struct{}

func (fakeSlotStreamExec) ExecStreamInSlot(_ context.Context, _, _ string, _ instance.ExecRequest, stdout, _ io.Writer) (int, error) {
	_, _ = io.WriteString(stdout, "hello-world")
	return 0, nil
}

func TestManagerWithIsolationProfileReplacesHardcodedStandard(t *testing.T) {
	ctx := context.Background()
	presets := DefaultPresets("1000:1000")
	sp := presets[PresetCoding]
	sp.Enabled = true
	sp.WorkspaceMountMode = MountNone
	presets[PresetCoding] = sp
	reg, err := Compile(CompileInput{Presets: presets})
	if err != nil {
		t.Fatal(err)
	}
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: newFakeDirectDriver(),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingLifecycleMetrics{}
	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithRichAllocator(alloc),
		WithLifecycleMetrics(rec),
		WithIsolationProfile("microvm"),
	)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-iso",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if err := mgr.DestroyWorkspaceForTenant(ctx, "tenant-a", "ws-iso", ws.Generation); err != nil {
		t.Fatalf("DestroyWorkspaceForTenant: %v", err)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.slotHistory) != 2 {
		t.Fatalf("expected 2 AddActiveSlot calls (+1, -1), got %+v", rec.slotHistory)
	}
	for _, ev := range rec.slotHistory {
		if ev.iso != "microvm" {
			t.Fatalf("expected isolation profile microvm, got %+v", ev)
		}
	}
}

func TestEgressEventStoreObserveCountsClosedEnumAndSanitized(t *testing.T) {
	store := NewEgressEventStore()
	ctx := context.Background()
	ts := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

	_ = store.Emit(ctx, egresscore.AuditEvent{
		Timestamp:   ts,
		TenantID:    "t1",
		WorkspaceID: "ws-1",
		Decision:    egresscore.DecisionAllow,
		Reason:      "policy_match",
		Host:        "api.github.com",
	})
	_ = store.Emit(ctx, egresscore.AuditEvent{
		Timestamp:   ts.Add(time.Second),
		TenantID:    "t1",
		WorkspaceID: "ws-1",
		Decision:    egresscore.DecisionDeny,
		Reason:      "policy_denied",
		Host:        "169.254.169.254",
		SNI:         "secret.internal.local",
	})
	_ = store.Emit(ctx, egresscore.AuditEvent{
		Timestamp:   ts.Add(2 * time.Second),
		TenantID:    "t1",
		WorkspaceID: "ws-1",
		Decision:    egresscore.DecisionQuotaExceeded,
		Reason:      "raw host 10.0.0.5 exceeded",
		Host:        "10.0.0.5",
	})
	_ = store.Emit(ctx, egresscore.AuditEvent{
		Timestamp:   ts.Add(3 * time.Second),
		TenantID:    "t1",
		WorkspaceID: "ws-1",
		Decision:    egresscore.DecisionRevoke,
		Reason:      "lease_revoked",
	})
	_ = store.Emit(ctx, egresscore.AuditEvent{
		Timestamp:   ts.Add(4 * time.Second),
		TenantID:    "t1",
		WorkspaceID: "ws-1",
		Decision:    egresscore.DecisionError,
		Reason:      "upstream_timeout",
	})

	counts := store.ObserveCounts("t1", "ws-1")
	if counts.Allowed != 1 || counts.Denied != 1 || counts.QuotaExceeded != 1 || counts.Revoked != 1 || counts.Errors != 1 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
	if counts.LastBlockedReason != "upstream_timeout" || !counts.LastBlockedAt.Equal(ts.Add(4*time.Second)) {
		t.Fatalf("unexpected last blocked metadata: %+v", counts)
	}

	// Non-allowlisted reason must be scrubbed to "other".
	_ = store.Emit(ctx, egresscore.AuditEvent{
		Timestamp:   ts.Add(5 * time.Second),
		TenantID:    "t1",
		WorkspaceID: "ws-1",
		Decision:    egresscore.DecisionDeny,
		Reason:      "denied host=evil.internal ip=10.20.30.40",
		Host:        "evil.internal",
	})
	counts2 := store.ObserveCounts("t1", "ws-1")
	if counts2.LastBlockedReason != "other" {
		t.Fatalf("expected non-allowlisted reason scrubbed to 'other', got %q", counts2.LastBlockedReason)
	}
	if strings.Contains(counts2.LastBlockedReason, "evil") || strings.Contains(counts2.LastBlockedReason, "10.20") {
		t.Fatalf("raw host/IP leaked in LastBlockedReason: %q", counts2.LastBlockedReason)
	}
}

func TestObserveInventoryContextRichTelemetryAndLockInversionSafety(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	presets := DefaultPresets("1000:1000")
	coding := presets[PresetCoding]
	coding.Enabled = true
	coding.WorkspaceMountMode = MountNone
	coding.Tmpfs["/mnt/projected"] = "rw,nosuid,nodev,size=16m"
	presets[PresetCoding] = coding
	reg, err := Compile(CompileInput{Presets: presets})
	if err != nil {
		t.Fatal(err)
	}
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: newFakeDirectDriver(),
	})
	if err != nil {
		t.Fatal(err)
	}
	egStore := NewEgressEventStore()
	snapStore, err := OpenSnapshotStore("")
	if err != nil {
		t.Fatal(err)
	}
	snapStore.records["snap-01"] = WorkspaceSnapshot{
		SnapshotID:    "snap-01",
		TenantID:      "tenant-a",
		WorkspaceID:   "ws-rich",
		SHA256:        "sha256:" + strings.Repeat("a", 64),
		ArchiveBytes:  4096,
		ExpandedBytes: 8192,
		Encrypted:     true,
		CreatedAt:     now.Add(-5 * time.Minute),
	}

	sink := &spyFileSecuritySink{}
	var mgr *Manager
	statsObs := &stubSlotStatsObserver{
		onObserve: func() {
			// Verify m.mu and Store.RLock are NOT held during external observer call.
			if mgr != nil {
				_ = mgr.Registry()
				_, _, _ = mgr.store.ObserveAtomic()
			}
		},
		stats: map[string]ObservedSlotResourceStats{},
	}
	storageObs := &stubStorageObserver{
		summary: ObservedStorageSummary{
			Backend:      "s3",
			SyncState:    "hydrated",
			DirtyPending: true,
			Generation:   7,
			ETagShort:    "abcdef123456",
			Tier1Tmpfs:   true,
			Tier2Local:   true,
			Tier3Cloud:   true,
			LastSyncAt:   now.Add(-2 * time.Minute),
		},
	}

	store, err := OpenStore("")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err = NewManager(nil,
		WithRegistry(reg),
		WithStore(store),
		WithRichAllocator(alloc),
		WithEgressEvents(egStore),
		WithNetworkPolicies([]NetworkPolicySummary{{Ref: "dev-web", Mode: "allowlist"}}, true),
		WithSlotStreamExecutor(fakeSlotStreamExec{}),
		WithSlotStatsObserver(statsObs),
		WithWorkspaceStorageObserver(storageObs),
		WithFileSecurityMetricsSink(sink),
		WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatal(err)
	}
	mgr.snapshots = snapStore

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-rich",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	store.mu.Lock()
	if pws, ok := store.workspaces[WorkspaceStoreKey("tenant-a", "ws-rich")]; ok {
		pws.NetworkPolicyRef = "dev-web"
	}
	store.mu.Unlock()
	slotID := ws.Slots[CapabilityCoding].SlotID
	statsObs.stats[slotID] = ObservedSlotResourceStats{
		Available:        true,
		CPUPercent:       42.5,
		MemoryUsedBytes:  128 << 20,
		MemoryLimitBytes: 512 << 20,
		PIDsUsed:         12,
		PIDsLimit:        256,
		SampledAt:        now,
	}
	mgr.SetSessionTelemetryObserver(&stubSessionTelemetryObserver{
		totals: ObservedSessionTotals{
			ActiveLiveConns:    2,
			ActiveTerminal:     1,
			ActiveRFB:          1,
			ActiveControlLease: 1,
			ActiveGatewayGrant: 1,
			ActiveGatewayConns: 1,
			ActiveRecordings:   1,
		},
		bySlot: map[string]ObservedSlotSessionInfo{
			slotID: {
				ActiveLiveConns:     2,
				ActiveGatewayConns:  1,
				ActiveRecordings:    1,
				ControlLeaseActive:  true,
				ControlFence:        9,
				ControlHolder:       "alice@corp",
				ControlLeaseExpires: now.Add(30 * time.Second),
			},
		},
		grants: map[string]int{
			WorkspaceStoreKey("tenant-a", "ws-rich"): 1,
		},
	})

	// Record egress, file ops, projected mount sync, and 10 exec jobs (verify cap at 8).
	_ = egStore.Emit(ctx, egresscore.AuditEvent{
		Timestamp:   now,
		TenantID:    "tenant-a",
		WorkspaceID: "ws-rich",
		Decision:    egresscore.DecisionDeny,
		Reason:      "policy_denied",
		Host:        "blocked.example.com",
	})
	mgr.RecordWorkspaceFileOp("tenant-a", "ws-rich", "write", "workspace", 1024, 0, nil)
	mgr.RecordWorkspaceFileOp("tenant-a", "ws-rich", "read", "workspace", 0, 0, instance.ErrFileSymlinkBlocked)
	mgr.RecordWorkspaceProjectedSync("tenant-a", "ws-rich", true, 5, nil)

	for i := 0; i < 10; i++ {
		startedJob, err := mgr.StartWorkspaceExecJobForTenant(ctx, "tenant-a", "ws-rich", ws.Generation, CapabilityCoding, instance.ExecJobRequest{
			Command: fmt.Sprintf("echo job-%d", i),
		})
		if err != nil {
			t.Fatalf("StartWorkspaceExecJob %d: %v", i, err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			snap, pollErr := mgr.PollWorkspaceExecJobForTenant(ctx, "tenant-a", "ws-rich", startedJob.JobID, 0)
			if pollErr != nil {
				t.Fatalf("PollWorkspaceExecJob %d: %v", i, pollErr)
			}
			if snap.State != instance.ExecJobRunning {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	inv, err := mgr.ObserveInventoryContext(ctx)
	if err != nil {
		t.Fatalf("ObserveInventoryContext: %v", err)
	}
	if inv.Catalog.Revision != 1 || inv.Catalog.BuiltinTotal == 0 || inv.Catalog.EnabledTotal == 0 {
		t.Fatalf("unexpected catalog summary: %+v", inv.Catalog)
	}
	if !inv.Snapshots.Available || inv.Snapshots.TotalCount != 1 || inv.Snapshots.EncryptedCount != 1 {
		t.Fatalf("unexpected snapshot totals: %+v", inv.Snapshots)
	}
	if inv.Sessions.ActiveControlLease != 1 || inv.Sessions.ActiveRecordings != 1 {
		t.Fatalf("unexpected session totals: %+v", inv.Sessions)
	}
	if inv.FileSecurity.WriteOps != 1 || inv.FileSecurity.SymlinkBlocked != 1 || inv.FileSecurity.ProjectedSyncOps != 1 {
		t.Fatalf("unexpected file security totals: %+v", inv.FileSecurity)
	}
	if len(inv.Workspaces) != 1 {
		t.Fatalf("expected 1 workspace, got %d", len(inv.Workspaces))
	}
	ows := inv.Workspaces[0]
	if ows.Storage.Backend != "s3" || ows.Storage.SyncState != "hydrated" || ows.Storage.SnapshotCount != 1 {
		t.Fatalf("unexpected workspace storage: %+v", ows.Storage)
	}
	if ows.Network.Mode != "allowlist" || ows.Network.Denied != 1 || ows.Network.LastBlockedReason != "policy_denied" {
		t.Fatalf("unexpected workspace network: %+v", ows.Network)
	}
	if len(ows.RecentExecJobs) != instance.MaxObservedRecentExecJobs {
		t.Fatalf("expected recent exec jobs capped at %d, got %d", instance.MaxObservedRecentExecJobs, len(ows.RecentExecJobs))
	}
	if ows.ActiveGrants != 1 || ows.ActiveLiveConns != 2 || ows.ActiveRecordings != 1 {
		t.Fatalf("unexpected workspace session counts: grants=%d live=%d rec=%d", ows.ActiveGrants, ows.ActiveLiveConns, ows.ActiveRecordings)
	}
	if len(ows.Slots) != 1 {
		t.Fatalf("expected 1 slot, got %d", len(ows.Slots))
	}
	osl := ows.Slots[0]
	if osl.CapabilitySource != "builtin" || osl.AdapterKind != string(AdapterExec) || osl.SpecDigestShort == "" {
		t.Fatalf("missing slot provenance: %+v", osl)
	}
	if osl.ProjectedMountMode != "ro" || osl.ProjectedTmpfsBytes != 16<<20 || osl.ProjectedFileCount != 5 {
		t.Fatalf("unexpected slot projected mount status: %+v", osl)
	}
	if !osl.ResourceStats.Available || osl.ResourceStats.CPUPercent != 42.5 {
		t.Fatalf("unexpected slot stats: %+v", osl.ResourceStats)
	}
	if !osl.ControlLeaseActive || osl.ControlFence != 9 || osl.ControlHolder != "alice@corp" || !osl.ActiveStream {
		t.Fatalf("unexpected slot lease/stream: %+v", osl)
	}

	// Verify SIGHUP reload bumps catalog revision automatically on next observe.
	reg2, err := Compile(CompileInput{Presets: presets})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.ReloadRegistry(reg2); err != nil {
		t.Fatalf("ReloadRegistry: %v", err)
	}
	inv2, err := mgr.ObserveInventoryContext(ctx)
	if err != nil {
		t.Fatalf("ObserveInventoryContext after reload: %v", err)
	}
	if inv2.Catalog.Revision != 2 || inv2.Catalog.LastReloadAt.IsZero() {
		t.Fatalf("expected catalog revision=2 with non-zero LastReloadAt, got %+v", inv2.Catalog)
	}

	// Verify FileSecurityMetricsSink received forwarded events.
	sink.mu.Lock()
	if len(sink.fileOps) != 2 || sink.bytesRx != 1024 || len(sink.blocks) != 1 || len(sink.projectedSync) != 1 {
		t.Fatalf("unexpected file security sink calls: ops=%v rx=%d blocks=%v projected=%v", sink.fileOps, sink.bytesRx, sink.blocks, sink.projectedSync)
	}
	sink.mu.Unlock()
}

func TestFileSecurityTrackerBoundedLRU1024(t *testing.T) {
	tr := newFileSecurityTracker(maxFileSecurityTrackedWorkspaces)
	for i := 0; i < maxFileSecurityTrackedWorkspaces+100; i++ {
		tr.recordFileOp(fmt.Sprintf("tenant:ws-%04d", i), "read", 0, 10, nil)
	}
	totals, byWS := tr.snapshot()
	if len(byWS) != maxFileSecurityTrackedWorkspaces {
		t.Fatalf("expected bounded LRU size %d, got %d", maxFileSecurityTrackedWorkspaces, len(byWS))
	}
	if totals.ReadOps != maxFileSecurityTrackedWorkspaces+100 {
		t.Fatalf("expected cumulative global ReadOps=%d, got %d", maxFileSecurityTrackedWorkspaces+100, totals.ReadOps)
	}
}
