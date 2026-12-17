package composable

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/warmpool"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/dockervolume"
)

type fakeDirectDriver struct {
	mu           sync.Mutex
	created      map[string]DirectSlotCreateRequest
	forceWrongRW bool
	forceStopped bool
}

func newFakeDirectDriver() *fakeDirectDriver {
	return &fakeDirectDriver{created: make(map[string]DirectSlotCreateRequest)}
}

func (d *fakeDirectDriver) CreateSlot(_ context.Context, req DirectSlotCreateRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.created[req.SlotID] = req
	return nil
}

func (d *fakeDirectDriver) InspectSlot(_ context.Context, slotID string) (DirectSlotObservation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	req, ok := d.created[slotID]
	if !ok {
		return DirectSlotObservation{SlotID: slotID, Present: false}, nil
	}
	var ev instance.WorkspaceMountEvidence
	if req.WorkspaceMount != nil {
		rw := !req.WorkspaceMount.ReadOnly
		if d.forceWrongRW {
			rw = !rw
		}
		ev = instance.WorkspaceMountEvidence{
			Present:   true,
			Kind:      req.WorkspaceMount.Kind,
			Source:    req.WorkspaceMount.Source,
			Target:    req.WorkspaceMount.Target,
			ReadWrite: rw,
			Labels:    req.WorkspaceMount.Labels,
		}
	}
	return DirectSlotObservation{
		SlotID:            slotID,
		Present:           true,
		Running:           !d.forceStopped,
		ContainerPID:      4242,
		WorkspaceKeyHash:  req.WorkspaceKeyHash,
		SessionID:         req.SessionID,
		SlotGeneration:    req.SlotGeneration,
		CapabilityID:      req.CapabilityID,
		SpecDigest:        req.SpecDigest,
		WorkspaceEvidence: ev,
	}, nil
}

func (d *fakeDirectDriver) StopAndRemoveSlot(_ context.Context, slotID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.created, slotID)
	return nil
}

func (d *fakeDirectDriver) ListSlots(_ context.Context) ([]RuntimeSlotInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]RuntimeSlotInfo, 0, len(d.created))
	for _, req := range d.created {
		out = append(out, RuntimeSlotInfo{
			SlotID:         req.SlotID,
			Present:        true,
			Running:        true,
			SessionID:      req.SessionID,
			SlotGeneration: req.SlotGeneration,
			CapabilityID:   req.CapabilityID,
			SpecDigest:     req.SpecDigest,
		})
	}
	return out, nil
}

type fakeSocketDirProvisioner struct {
	mu      sync.Mutex
	root    string
	active  map[string]bool
	cleaned []string
}

func (p *fakeSocketDirProvisioner) PrepareSlotDir(slotID string, slotGen uint64) (string, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rel := filepath.Join(slotID, "g1")
	p.active[rel] = true
	return filepath.Join(p.root, rel), rel, nil
}

func (p *fakeSocketDirProvisioner) CleanupSlotDir(relDir string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.active, relDir)
	p.cleaned = append(p.cleaned, relDir)
	return nil
}

func TestDualSlotAllocatorZeroWarmPoolWhenAllOnDemand(t *testing.T) {
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode:  {Enabled: boolPtr(true)},
			PresetJupyter: {Enabled: boolPtr(false)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	warmFactoryCalled := false
	wsReg, _ := workspace.OpenRegistry("")
	wsMgr, err := workspace.NewManager("default", dockervolume.New(), wsReg)
	if err != nil {
		t.Fatalf("workspace.NewManager: %v", err)
	}
	direct := newFakeDirectDriver()
	sockProv := &fakeSocketDirProvisioner{root: t.TempDir(), active: make(map[string]bool)}

	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:       reg,
		DirectDriver:   direct,
		SessionMembers: wsMgr,
		SocketDirs:     sockProv,
		WebProber:      &fakeWebProber{},
		WarmPoolFactory: func([]CapabilitySpec) (*warmpool.Pool, error) {
			warmFactoryCalled = true
			return nil, errors.New("should never be called for 0/0 or mounted/UDS capabilities")
		},
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}
	defer func() { _ = alloc.Close(context.Background()) }()

	if warmFactoryCalled || alloc.HasWarmPool() {
		t.Fatal("0/0 on-demand and mounted/UDS capabilities must NOT construct any WarmPool")
	}

	ctx := context.Background()
	sess, err := wsMgr.OpenSession(ctx, "ws-1", "alice", "tenant-1")
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	// Allocate vscode directly with workspace mount + UDS socket directory.
	vscodeSpec, _ := reg.GetEnabled(PresetVSCode)
	res, err := alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 1,
		TenantID:            "tenant-1",
		SessionID:           sess.SessionID,
		SlotID:              "slot-vscode-a",
		SlotGeneration:      1,
		Spec:                vscodeSpec,
	})
	if err != nil {
		t.Fatalf("Allocate vscode: %v", err)
	}
	if res.WarmHit || res.SocketRelDir == "" {
		t.Fatalf("expected direct UDS allocation, got %+v", res)
	}

	// Disabled jupyter fails closed without touching direct driver.
	jupSpec, _ := reg.Get(PresetJupyter)
	if _, err := alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID: "ws-1", SessionID: sess.SessionID, SlotID: "slot-jup", SlotGeneration: 2, Spec: jupSpec,
	}); !errors.Is(err, ErrCapabilityDisabled) {
		t.Fatalf("expected ErrCapabilityDisabled for jupyter, got %v", err)
	}

	// Destroy cleans up container, WorkspaceSession member, and UDS dir.
	if err := alloc.DestroySlot(ctx, "slot-vscode-a", DestroySlotRequest{
		WorkspaceID:  "ws-1",
		SessionID:    sess.SessionID,
		CapabilityID: PresetVSCode,
		SlotGen:      1,
		SocketRelDir: res.SocketRelDir,
	}); err != nil {
		t.Fatalf("DestroySlot: %v", err)
	}
	if len(sockProv.active) != 0 || len(sockProv.cleaned) != 1 {
		t.Fatalf("expected UDS dir cleaned up, active=%v cleaned=%v", sockProv.active, sockProv.cleaned)
	}
	if err := wsMgr.CloseSession(ctx, sess.SessionID); err != nil {
		t.Fatalf("CloseSession after slot destroy: %v", err)
	}
}

func TestDualSlotAllocatorFailsClosedOnROMountEvidenceMismatch(t *testing.T) {
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"ro-reader": {
				Enabled:            boolPtr(true),
				Image:              "alpine:3.23",
				Command:            []string{"/bin/sh", "-c", "sleep 3600"},
				WorkspaceMountMode: "ro",
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	wsReg, _ := workspace.OpenRegistry("")
	wsMgr, _ := workspace.NewManager("default", dockervolume.New(), wsReg)
	direct := newFakeDirectDriver()
	direct.forceWrongRW = true // simulate runtime mounting RW when RO was planned

	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:       reg,
		DirectDriver:   direct,
		SessionMembers: wsMgr,
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}

	ctx := context.Background()
	sess, _ := wsMgr.OpenSession(ctx, "ws-ro", "alice", "tenant-1")
	roSpec, _ := reg.GetEnabled("ro-reader")
	_, err = alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID: "ws-ro", SessionID: sess.SessionID, SlotID: "slot-ro-1", SlotGeneration: 1, Spec: roSpec,
	})
	if !errors.Is(err, workspace.ErrQuarantined) {
		t.Fatalf("expected ErrQuarantined when RO slot runs RW, got %v", err)
	}
	// Failed container must have been torn down cleanly.
	if obs, _ := direct.InspectSlot(ctx, "slot-ro-1"); obs.Present {
		t.Fatal("container with invalid mount evidence must be torn down immediately")
	}
}

func TestWarmPoolZeroZeroStartsNoGoroutines(t *testing.T) {
	backend := newMemPoolBackend()
	pool, err := warmpool.New(warmpool.Config{
		Profiles: []warmpool.ProfileConfig{
			{Profile: "on-demand", MinReady: 0, MaxIdle: 0},
		},
		ReplenishInterval: 10 * time.Millisecond,
	}, backend)
	if err != nil {
		t.Fatalf("warmpool.New 0/0: %v", err)
	}
	defer func() { _ = pool.Close(context.Background()) }()
	pool.ReplenishOnce(context.Background())
	if got := pool.Stats().ReadyByProfile["on-demand"]; got != 0 {
		t.Fatalf("expected 0 ready for 0/0 profile, got %d", got)
	}
}

type fakeWebProber struct {
	err error
}

func (p *fakeWebProber) ProbeReady(_ context.Context, _ string, _ string, _ int) error {
	return p.err
}

func TestDualSlotAllocatorFailsClosedOnExitedContainerOrFailedWebReadiness(t *testing.T) {
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetVSCode: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	wsReg, _ := workspace.OpenRegistry("")
	wsMgr, _ := workspace.NewManager("default", dockervolume.New(), wsReg)
	direct := newFakeDirectDriver()
	sockProv := &fakeSocketDirProvisioner{root: t.TempDir(), active: make(map[string]bool)}
	prober := &fakeWebProber{}

	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:       reg,
		DirectDriver:   direct,
		SessionMembers: wsMgr,
		SocketDirs:     sockProv,
		WebProber:      prober,
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}

	ctx := context.Background()
	sess, err := wsMgr.OpenSession(ctx, "ws-p011", "alice", "tenant-1")
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	vscodeSpec, _ := reg.GetEnabled(PresetVSCode)

	// Case 1: Container exited immediately (Running=false) -> must fail closed and tear down.
	direct.forceStopped = true
	if _, err := alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID: "ws-p011", SessionID: sess.SessionID, SlotID: "slot-stopped", SlotGeneration: 1, Spec: vscodeSpec,
	}); err == nil {
		t.Fatal("expected Allocate to fail when container is not running")
	}
	if obs, _ := direct.InspectSlot(ctx, "slot-stopped"); obs.Present {
		t.Fatal("stopped container must be torn down on failed Allocate")
	}
	if len(sockProv.active) != 0 {
		t.Fatalf("UDS dir must be cleaned on failed Allocate, active=%v", sockProv.active)
	}

	// Case 2: Container running, but WebReadinessProber fails -> must fail closed and tear down.
	direct.forceStopped = false
	prober.err = errors.New("socket not ready")
	shortCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	if _, err := alloc.Allocate(shortCtx, AllocationRequest{
		WorkspaceID: "ws-p011", SessionID: sess.SessionID, SlotID: "slot-unready", SlotGeneration: 2, Spec: vscodeSpec,
	}); err == nil {
		t.Fatal("expected Allocate to fail when WebReadinessProber never succeeds")
	}
	if obs, _ := direct.InspectSlot(ctx, "slot-unready"); obs.Present {
		t.Fatal("unready web container must be torn down on failed readiness probe")
	}
	if len(sockProv.active) != 0 {
		t.Fatalf("UDS dir must be cleaned on failed readiness probe, active=%v", sockProv.active)
	}

	// Case 3 (P1-D): Missing WebProber for UDS capability MUST fail closed.
	allocNoProber, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:       reg,
		DirectDriver:   direct,
		SessionMembers: wsMgr,
		SocketDirs:     sockProv,
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator no prober: %v", err)
	}
	if _, err := allocNoProber.Allocate(ctx, AllocationRequest{
		WorkspaceID: "ws-p011", SessionID: sess.SessionID, SlotID: "slot-noprober", SlotGeneration: 3, Spec: vscodeSpec,
	}); err == nil {
		t.Fatal("P1-D: expected Allocate to fail closed when RequiresUDS and WebProber is nil")
	}

	// Case 4 (P0-C & P0-A): DestroySlot fails closed when SocketRelDir != "" and SocketDirs == nil;
	// VerifyMountedSlot fails closed when SessionMembers == nil.
	allocNoCleaner, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: direct,
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator no cleaner: %v", err)
	}
	if err := allocNoCleaner.DestroySlot(ctx, "slot-orphan-uds", DestroySlotRequest{
		WorkspaceID:  "ws-p011",
		CapabilityID: PresetVSCode,
		SocketRelDir: "abc/g1",
	}); err == nil {
		t.Fatal("P0-C: DestroySlot MUST fail closed when SocketRelDir is set but SocketDirs is nil")
	}
	if err := allocNoCleaner.VerifyMountedSlot(ctx, sess.SessionID, "slot-1", instance.WorkspaceMountEvidence{}); err == nil {
		t.Fatal("P0-A: VerifyMountedSlot MUST fail closed when SessionMembers is nil")
	}
}
