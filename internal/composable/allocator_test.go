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

type fakeFrameSurfaceProber struct {
	mu           sync.Mutex
	calls        int
	lastSurfaces []string
	fn           func(attempt int, slotID string, surfaces []string) error
}

func (p *fakeFrameSurfaceProber) ProbeFrameSurfaces(_ context.Context, slotID string, _ CapabilitySpec, surfaces []string) error {
	p.mu.Lock()
	p.calls++
	attempt := p.calls
	p.lastSurfaces = append([]string(nil), surfaces...)
	fn := p.fn
	p.mu.Unlock()
	if fn != nil {
		return fn(attempt, slotID, surfaces)
	}
	return nil
}

func TestDualSlotAllocatorFrameSurfaceReadiness(t *testing.T) {
	ctx := context.Background()
	tBool := true
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetBrowser: {Enabled: &tBool},
			PresetDesktop: {Enabled: &tBool},
			PresetFull:    {Enabled: &tBool},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	browserSpec, _ := reg.GetEnabled(PresetBrowser)
	fullNoSurfSpec, _ := reg.GetEnabled(PresetFull)

	wsReg, _ := workspace.OpenRegistry("")
	wsMgr, err := workspace.NewManager("default", dockervolume.New(), wsReg)
	if err != nil {
		t.Fatalf("workspace.NewManager: %v", err)
	}
	sess, err := wsMgr.OpenSession(ctx, "ws-frame-ready", "alice", "tenant-a")
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	direct := newFakeDirectDriver()
	prober := &fakeFrameSurfaceProber{}
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:         reg,
		DirectDriver:     direct,
		SessionMembers:   wsMgr,
		FrameProber:      prober,
		ReadinessTimeout: 400 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}

	// 1. full with neither X11 nor CDP skips frame probing entirely.
	if _, err := alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID: "ws-frame-ready", SessionID: sess.SessionID, SlotID: "slot-full-nosurf", SlotGeneration: 1, Spec: fullNoSurfSpec,
	}); err != nil {
		t.Fatalf("Allocate full(0,0) failed: %v", err)
	}
	if prober.calls != 0 {
		t.Fatalf("expected 0 probe calls for full without X11/CDP, got %d", prober.calls)
	}

	// 2. browser slot retries until CDP target becomes ready, then succeeds.
	prober.fn = func(attempt int, _ string, _ []string) error {
		if attempt < 2 {
			return ErrFrameSurfaceUnavailable
		}
		return nil
	}
	if _, err := alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID: "ws-frame-ready", SessionID: sess.SessionID, SlotID: "slot-browser-ok", SlotGeneration: 2, Spec: browserSpec,
	}); err != nil {
		t.Fatalf("Allocate browser retry failed: %v", err)
	}
	if prober.calls != 2 || len(prober.lastSurfaces) != 1 || prober.lastSurfaces[0] != FrameSurfaceBrowserPage {
		t.Fatalf("unexpected probe history: calls=%d surfaces=%v", prober.calls, prober.lastSurfaces)
	}

	// 3. Unready surface that never comes up times out and tears down the slot.
	prober.mu.Lock()
	prober.calls = 0
	prober.fn = func(int, string, []string) error { return ErrFrameSurfaceUnavailable }
	prober.mu.Unlock()
	if _, err := alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID: "ws-frame-ready", SessionID: sess.SessionID, SlotID: "slot-browser-timeout", SlotGeneration: 3, Spec: browserSpec,
	}); err == nil {
		t.Fatal("expected Allocate to fail when frame surface never becomes ready")
	}
	if obs, _ := direct.InspectSlot(ctx, "slot-browser-timeout"); obs.Present {
		t.Fatal("unready graphical container must be torn down on probe timeout")
	}

	// 4. Container exiting mid-probe fails fast and cleans up.
	prober.mu.Lock()
	prober.calls = 0
	prober.fn = func(int, string, []string) error {
		direct.mu.Lock()
		direct.forceStopped = true
		direct.mu.Unlock()
		return ErrFrameSurfaceUnavailable
	}
	prober.mu.Unlock()
	if _, err := alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID: "ws-frame-ready", SessionID: sess.SessionID, SlotID: "slot-browser-exit", SlotGeneration: 4, Spec: browserSpec,
	}); err == nil {
		t.Fatal("expected Allocate to fail when container exits during frame readiness probe")
	}
	if obs, _ := direct.InspectSlot(ctx, "slot-browser-exit"); obs.Present {
		t.Fatal("exited graphical container must be torn down on failed probe")
	}
}

type fakeGatewayEgressProvisioner struct {
	mu      sync.Mutex
	started []SlotGatewayAttachment
	stopped []SlotGatewayAttachment
}

func (p *fakeGatewayEgressProvisioner) StartSlotGateway(_ context.Context, _, _, slotID string, slotGen uint64, policyRef string) (SlotGatewayAttachment, error) {
	att := SlotGatewayAttachment{
		NetworkName:      "sandbox-egnet-" + slotID,
		GatewayContainer: "sandbox-egw-" + slotID,
		GatewayAddress:   "10.200.0.2",
		WorkloadAddress:  "10.200.0.3",
		Subnet:           "10.200.0.0/29",
		LeaseID:          "lease-" + slotID,
		PolicyRef:        policyRef,
		PolicyDigest:     "sha256:test",
	}
	p.mu.Lock()
	p.started = append(p.started, att)
	p.mu.Unlock()
	return att, nil
}

func (p *fakeGatewayEgressProvisioner) StopSlotGateway(_ context.Context, att SlotGatewayAttachment) error {
	p.mu.Lock()
	p.stopped = append(p.stopped, att)
	p.mu.Unlock()
	return nil
}

func TestDualSlotAllocatorTransparentEgressGatewayLifecycle(t *testing.T) {
	ctx := context.Background()
	tBool := true
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetBrowser: {Enabled: &tBool},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	browserSpec, _ := reg.GetEnabled(PresetBrowser)
	wsReg, _ := workspace.OpenRegistry("")
	wsMgr, err := workspace.NewManager("default", dockervolume.New(), wsReg)
	if err != nil {
		t.Fatalf("workspace.NewManager: %v", err)
	}
	sess, err := wsMgr.OpenSession(ctx, "ws-gw-egress", "alice", "tenant-a")
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	direct := newFakeDirectDriver()
	gwProv := &fakeGatewayEgressProvisioner{}
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:       reg,
		DirectDriver:   direct,
		SessionMembers: wsMgr,
		GatewayEgress:  gwProv,
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}

	// 1. Allocate with network_policy_ref wires restricted network + DNS + IP and returns persisted attachment.
	res, err := alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID:      "ws-gw-egress",
		TenantID:         "tenant-a",
		SessionID:        sess.SessionID,
		SlotID:           "slot-gw-ok",
		SlotGeneration:   1,
		NetworkPolicyRef: "public-research",
		Spec:             browserSpec,
	})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if res.EgressGateway == nil || res.EgressGateway.NetworkName != "sandbox-egnet-slot-gw-ok" {
		t.Fatalf("expected persisted EgressGateway attachment, got %+v", res.EgressGateway)
	}
	direct.mu.Lock()
	createdReq := direct.created["slot-gw-ok"]
	direct.mu.Unlock()
	if createdReq.RestrictedNetworkName != "sandbox-egnet-slot-gw-ok" || createdReq.RestrictedNetworkDNS != "10.200.0.2" || createdReq.RestrictedNetworkIP != "10.200.0.3" {
		t.Fatalf("expected restricted network passed to DirectSlotDriver, got %+v", createdReq)
	}

	// 2. DestroySlot cuts gateway container/uplink first, then removes workload,
	// then removes the internal /29 network & quarantines subnet.
	if err := alloc.DestroySlot(ctx, "slot-gw-ok", DestroySlotRequest{
		WorkspaceID:   "ws-gw-egress",
		SessionID:     sess.SessionID,
		CapabilityID:  PresetBrowser,
		SlotGen:       1,
		EgressGateway: res.EgressGateway,
	}); err != nil {
		t.Fatalf("DestroySlot: %v", err)
	}
	if len(gwProv.stopped) != 2 ||
		gwProv.stopped[0].GatewayContainer != "sandbox-egw-slot-gw-ok" ||
		gwProv.stopped[0].NetworkName != "" ||
		gwProv.stopped[1].NetworkName != "sandbox-egnet-slot-gw-ok" {
		t.Fatalf("expected two-phase cut-first then full StopSlotGateway on DestroySlot, got %+v", gwProv.stopped)
	}

	// 3. Failed container startup compensates by cutting gateway first, then tearing down internal network.
	direct.forceStopped = true
	if _, err := alloc.Allocate(ctx, AllocationRequest{
		WorkspaceID:      "ws-gw-egress",
		TenantID:         "tenant-a",
		SessionID:        sess.SessionID,
		SlotID:           "slot-gw-fail",
		SlotGeneration:   2,
		NetworkPolicyRef: "public-research",
		Spec:             browserSpec,
	}); err == nil {
		t.Fatal("expected Allocate failure when workload exits early")
	}
	if len(gwProv.stopped) != 4 ||
		gwProv.stopped[2].GatewayContainer != "sandbox-egw-slot-gw-fail" ||
		gwProv.stopped[3].NetworkName != "sandbox-egnet-slot-gw-fail" {
		t.Fatalf("expected failed Allocate to cut and clean up gateway, got %+v", gwProv.stopped)
	}
}
