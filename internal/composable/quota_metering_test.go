package composable

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type spyQuotaController struct {
	mu         sync.Mutex
	maxWS      int64
	maxGUI     int64
	active     map[string]QuotaAllocation
	committed  map[string]bool
	reconciles int
	rejections int
	revision   uint64
}

func newSpyQuotaController(maxWS, maxGUI int64) *spyQuotaController {
	return &spyQuotaController{
		maxWS:     maxWS,
		maxGUI:    maxGUI,
		active:    make(map[string]QuotaAllocation),
		committed: make(map[string]bool),
	}
}

func (s *spyQuotaController) totalsLocked() QuotaDelta {
	var sum QuotaDelta
	for _, a := range s.active {
		sum.Workspaces += a.Delta.Workspaces
		sum.NanoCPUs += a.Delta.NanoCPUs
		sum.MemoryBytes += a.Delta.MemoryBytes
		sum.GUISlots += a.Delta.GUISlots
	}
	return sum
}

func (s *spyQuotaController) Reserve(_ context.Context, alloc QuotaAllocation) (*QuotaRejection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.active[alloc.ReservationID]; ok {
		return nil, nil
	}
	cur := s.totalsLocked()
	if s.maxWS > 0 && alloc.Delta.Workspaces > 0 && cur.Workspaces+alloc.Delta.Workspaces > s.maxWS {
		s.rejections++
		return &QuotaRejection{Tier: "cluster", Resource: "workspaces"}, errors.New("workspace quota exceeded")
	}
	if s.maxGUI > 0 && alloc.Delta.GUISlots > 0 && cur.GUISlots+alloc.Delta.GUISlots > s.maxGUI {
		s.rejections++
		return &QuotaRejection{Tier: "tenant", Resource: "gui_slots"}, errors.New("gui quota exceeded")
	}
	s.active[alloc.ReservationID] = alloc
	s.revision++
	return nil, nil
}

func (s *spyQuotaController) Commit(_ context.Context, reservationID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.committed[reservationID] = true
	s.revision++
	return nil
}

func (s *spyQuotaController) Release(_ context.Context, reservationID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, reservationID)
	delete(s.committed, reservationID)
	s.revision++
	return nil
}

func (s *spyQuotaController) Reconcile(_ context.Context, active []QuotaAllocation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reconciles++
	s.active = make(map[string]QuotaAllocation, len(active))
	s.committed = make(map[string]bool, len(active))
	for _, a := range active {
		s.active[a.ReservationID] = a
		s.committed[a.ReservationID] = true
	}
	s.revision++
	return nil
}

func (s *spyQuotaController) Snapshot() ObservedQuotaSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ObservedQuotaSummary{
		Available:          true,
		Healthy:            true,
		Revision:           s.revision,
		ActiveReservations: len(s.active),
		ClusterUsage:       s.totalsLocked(),
		ClusterLimits:      QuotaLimits{MaxWorkspaces: s.maxWS, MaxGUISlots: s.maxGUI},
	}
}

type spyUsageSink struct {
	mu      sync.Mutex
	records []UsageRecord
}

func (s *spyUsageSink) RecordUsage(rec UsageRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, rec)
	return nil
}

type spyMetrics struct {
	mu          sync.Mutex
	activeWS    int64
	activeSlots int64
	rejections  int
}

func (m *spyMetrics) AddActiveWorkspaces(delta int64) {
	m.mu.Lock()
	m.activeWS += delta
	m.mu.Unlock()
}

func (m *spyMetrics) AddActiveSlot(_, _ string, delta int64) {
	m.mu.Lock()
	m.activeSlots += delta
	m.mu.Unlock()
}

func (m *spyMetrics) RecordQuotaRejection(_, _ string) {
	m.mu.Lock()
	m.rejections++
	m.mu.Unlock()
}

func TestManagerQuotaEnforcementUsageMeteringAndRecoveryReconcile(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	presets := DefaultPresets("1000:1000")
	for _, k := range []string{PresetCoding, PresetBrowser, PresetDesktop} {
		sp := presets[k]
		sp.Enabled = true
		sp.WorkspaceMountMode = MountNone
		presets[k] = sp
	}
	reg, err := Compile(CompileInput{Presets: presets})
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore("")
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
	qCtrl := newSpyQuotaController(1, 1) // cap: 1 workspace, 1 GUI slot
	uSink := &spyUsageSink{}
	metrics := &spyMetrics{}

	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store),
		WithRichAllocator(alloc),
		WithQuotaController(qCtrl),
		WithUsageSink(uSink),
		WithLifecycleMetrics(metrics),
		WithClock(clock),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if qCtrl.reconciles != 1 {
		t.Fatalf("expected Recover to invoke QuotaController.Reconcile once, got %d", qCtrl.reconciles)
	}

	// Create ws-1 with coding + browser (1 GUI slot) -> succeeds.
	ws1, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-1",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding, CapabilityBrowser},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace ws-1: %v", err)
	}

	// Second workspace blocked by workspace quota ceiling -> returns ErrCapacityExceeded & increments metric!
	if _, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-2",
		OwnerSubject: "bob",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding},
	}); !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded on ws-2, got %v", err)
	}
	// Second GUI slot (desktop) in ws-1 blocked by GUI quota ceiling!
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", "ws-1", ws1.Generation, CapabilityDesktop); !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded on second GUI slot, got %v", err)
	}
	if metrics.rejections != 2 {
		t.Fatalf("expected 2 quota rejections recorded, got %d", metrics.rejections)
	}

	// Sanitized ObserveInventoryContext exposes aggregate Quota watermark.
	inv := mgr.ObserveInventory()
	if inv.Quota == nil || !inv.Quota.Available || inv.Quota.ClusterUsage.Workspaces != 1 || inv.Quota.ClusterUsage.GUISlots != 1 {
		t.Fatalf("unexpected ObservedInventory.Quota: %+v", inv.Quota)
	}

	// Advance clock by 60s, detach browser slot -> emits deterministic UsageRecord and frees GUI quota!
	advance(60 * time.Second)
	if err := mgr.DetachSlotForTenant(ctx, "tenant-a", "ws-1", ws1.Generation, CapabilityBrowser); err != nil {
		t.Fatalf("DetachSlotForTenant browser: %v", err)
	}
	if len(uSink.records) != 1 || uSink.records[0].GUISlotSeconds != 60 || uSink.records[0].CPUCoreSeconds <= 0 {
		t.Fatalf("unexpected usage record on browser detach: %+v", uSink.records)
	}
	// Now desktop GUI slot attaches cleanly because GUI quota was released!
	if _, err := mgr.AttachSlotForTenant(ctx, "tenant-a", "ws-1", ws1.Generation, CapabilityDesktop); err != nil {
		t.Fatalf("AttachSlot desktop after browser release: %v", err)
	}

	// Advance 30s and destroy workspace -> emits remaining slot usage records and returns ALL quota to 0!
	advance(30 * time.Second)
	if err := mgr.DestroyWorkspaceForTenant(ctx, "tenant-a", "ws-1", ws1.Generation); err != nil {
		t.Fatalf("DestroyWorkspaceForTenant: %v", err)
	}
	if len(uSink.records) != 3 {
		t.Fatalf("expected 3 total slot usage records (browser + coding + desktop), got %d", len(uSink.records))
	}
	snapAfter := qCtrl.Snapshot()
	if snapAfter.ActiveReservations != 0 || snapAfter.ClusterUsage.Workspaces != 0 || snapAfter.ClusterUsage.GUISlots != 0 {
		t.Fatalf("quota leaked after workspace destroy: %+v", snapAfter)
	}
	if metrics.activeWS != 0 || metrics.activeSlots != 0 {
		t.Fatalf("metrics leaked after destroy: activeWS=%d activeSlots=%d", metrics.activeWS, metrics.activeSlots)
	}
}
