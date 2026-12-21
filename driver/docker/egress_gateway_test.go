package docker

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

func TestSubnetAllocator_OverlapCollisionRetryAndQuarantine(t *testing.T) {
	// Reject non-RFC1918 and oversized prefixes.
	if _, err := NewSubnetAllocator("8.8.0.0/16", time.Second); err == nil {
		t.Fatal("expected public supernet rejected")
	}
	if _, err := NewSubnetAllocator("10.200.0.0/28", time.Second); err == nil {
		t.Fatal("expected /28 supernet too small rejected")
	}

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	alloc, err := NewSubnetAllocator("10.200.0.0/24", 5*time.Second)
	if err != nil {
		t.Fatalf("NewSubnetAllocator: %v", err)
	}
	alloc.now = func() time.Time { return now }

	// Occupy the first /25 so allocator must skip overlapping prefixes and pick in the upper half.
	occupied := []netip.Prefix{netip.MustParsePrefix("10.200.0.0/25")}
	s1, err := alloc.Allocate("seed-alpha", occupied)
	if err != nil {
		t.Fatalf("Allocate 1: %v", err)
	}
	if s1.Prefix.Bits() != 29 || s1.Prefix.Overlaps(occupied[0]) {
		t.Fatalf("allocated overlapping or non-/29 subnet: %+v", s1)
	}
	if s1.BridgeGateway == s1.GatewayIP || s1.GatewayIP == s1.WorkloadIP {
		t.Fatalf("expected distinct bridge/gateway/workload IPs: %+v", s1)
	}

	// Same seed collides with active s1 -> allocator transparently retries to next free /29!
	s2, err := alloc.Allocate("seed-alpha", occupied)
	if err != nil {
		t.Fatalf("Allocate collision retry: %v", err)
	}
	if s2.Prefix == s1.Prefix {
		t.Fatalf("collision retry returned duplicate prefix %v", s2.Prefix)
	}

	// Release s1 -> enters quarantine for 5s, so immediate re-allocation must NOT reuse s1.Prefix.
	alloc.Release(s1.Prefix)
	s3, err := alloc.Allocate("seed-alpha", occupied)
	if err != nil {
		t.Fatalf("Allocate during quarantine: %v", err)
	}
	if s3.Prefix == s1.Prefix {
		t.Fatalf("quarantined subnet %v was reused prematurely", s1.Prefix)
	}

	// After quarantine expires, s1.Prefix becomes reusable again.
	now = now.Add(6 * time.Second)
	s4, err := alloc.Allocate("seed-alpha", occupied)
	if err != nil {
		t.Fatalf("Allocate after quarantine expiry: %v", err)
	}
	if s4.Prefix != s1.Prefix {
		t.Fatalf("expected expired quarantine subnet %v to be reused, got %v", s1.Prefix, s4.Prefix)
	}
}

type fakeEgressGatewayEngine struct {
	mu           sync.Mutex
	networks     map[string]egressNetworkInfo
	containers   map[string]egressContainerInfo
	stoppedNames []string
	disconnected []string
}

func newFakeEgressGatewayEngine() *fakeEgressGatewayEngine {
	return &fakeEgressGatewayEngine{
		networks: map[string]egressNetworkInfo{
			"sandbox-uplink": {
				id:       "net-uplink",
				name:     "sandbox-uplink",
				driver:   "bridge",
				internal: false,
				subnets:  []netip.Prefix{netip.MustParsePrefix("172.30.0.0/16")},
			},
		},
		containers: make(map[string]egressContainerInfo),
	}
}

func (f *fakeEgressGatewayEngine) listNetworks(context.Context) ([]egressNetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]egressNetworkInfo, 0, len(f.networks))
	for _, n := range f.networks {
		out = append(out, n)
	}
	return out, nil
}

func (f *fakeEgressGatewayEngine) inspectNetwork(_ context.Context, name string) (egressNetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.networks[name]
	if !ok {
		return egressNetworkInfo{}, cerrdefs.ErrNotFound
	}
	return n, nil
}

func (f *fakeEgressGatewayEngine) createInternalNetwork(_ context.Context, name string, subnet SlotSubnet, labels map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networks[name] = egressNetworkInfo{
		id:       "id-" + name,
		name:     name,
		driver:   "bridge",
		internal: true,
		labels:   labels,
		subnets:  []netip.Prefix{subnet.Prefix},
	}
	return nil
}

func (f *fakeEgressGatewayEngine) removeNetwork(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.networks, name)
	return nil
}

func (f *fakeEgressGatewayEngine) ensureImage(context.Context, string, PullPolicy) error { return nil }

func (f *fakeEgressGatewayEngine) createGatewayContainer(_ context.Context, req gatewayContainerCreateReq) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.containers[req.name] = egressContainerInfo{
		id:      "cid-" + req.name,
		name:    req.name,
		running: false,
		health:  "starting",
		labels:  req.labels,
	}
	return nil
}

func (f *fakeEgressGatewayEngine) connectNetwork(context.Context, string, string, int) error {
	return nil
}

func (f *fakeEgressGatewayEngine) disconnectNetwork(_ context.Context, netName, containerName string, _ bool) error {
	f.mu.Lock()
	f.disconnected = append(f.disconnected, netName+":"+containerName)
	f.mu.Unlock()
	return nil
}

func (f *fakeEgressGatewayEngine) startContainer(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.containers[name]
	c.running = true
	c.health = "healthy"
	f.containers[name] = c
	return nil
}

func (f *fakeEgressGatewayEngine) stopContainer(_ context.Context, name string, _ int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stoppedNames = append(f.stoppedNames, name)
	if c, ok := f.containers[name]; ok {
		c.running = false
		f.containers[name] = c
	}
	return nil
}

func (f *fakeEgressGatewayEngine) inspectContainer(_ context.Context, name string) (egressContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.containers[name]
	if !ok {
		return egressContainerInfo{}, cerrdefs.ErrNotFound
	}
	return c, nil
}

func (f *fakeEgressGatewayEngine) listGatewayContainers(context.Context) ([]egressContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]egressContainerInfo, 0, len(f.containers))
	for _, c := range f.containers {
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeEgressGatewayEngine) removeContainer(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.containers, name)
	return nil
}

func (f *fakeEgressGatewayEngine) close() error { return nil }

func TestEgressGatewayProvisioner_LifecycleRevokeAndOwnershipConflict(t *testing.T) {
	ctx := context.Background()
	pol, err := egresscore.Compile(egresscore.PolicySpec{
		Ref:         "public-web",
		Transport:   egresscore.TransportRestrictedGateway,
		Mode:        egresscore.ModePublicWeb,
		DeniedHosts: []string{"internal.example.com"},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	eng := newFakeEgressGatewayEngine()
	// Reject default "bridge" uplink.
	if _, err := newEgressGatewayProvisionerWithEngine(ctx, eng, EgressGatewayOptions{
		GatewayImage:  "sandbox/egress-gateway:local",
		UplinkNetwork: "bridge",
		Namespace:     "dev",
		ControllerID:  "ctrl-1",
		Policies:      map[string]egresscore.CompiledPolicy{"public-web": pol},
	}); err == nil {
		t.Fatal("expected default bridge uplink rejected")
	}

	prov, err := newEgressGatewayProvisionerWithEngine(ctx, eng, EgressGatewayOptions{
		GatewayImage:  "sandbox/egress-gateway:local",
		UplinkNetwork: "sandbox-uplink",
		Supernet:      "10.200.0.0/16",
		Namespace:     "dev",
		ControllerID:  "ctrl-1",
		Policies:      map[string]egresscore.CompiledPolicy{"public-web": pol},
	})
	if err != nil {
		t.Fatalf("newEgressGatewayProvisionerWithEngine: %v", err)
	}

	// 1. Start slot gateway -> provisions /29 internal bridge + healthy gateway.
	att, err := prov.StartSlotGateway(ctx, SlotGatewayRequest{
		SlotID:         "slot-browser-1",
		SlotGeneration: 1,
		TenantID:       "tenant-a",
		WorkspaceID:    "ws-1",
		PolicyRef:      "public-web",
	})
	if err != nil {
		t.Fatalf("StartSlotGateway: %v", err)
	}
	if att.NetworkName == "" || att.GatewayContainer == "" || att.PolicyDigest != pol.Digest() {
		t.Fatalf("unexpected attachment: %+v", att)
	}

	// 2. Ownership drift on gateway container MUST halt StopSlotGateway without deleting!
	eng.mu.Lock()
	drifted := eng.containers[att.GatewayContainer]
	drifted.labels = map[string]string{namespaceLabel: "other-ns"}
	eng.containers[att.GatewayContainer] = drifted
	eng.mu.Unlock()
	if err := prov.StopSlotGateway(ctx, att); !errors.Is(err, ErrEgressOwnershipConflict) {
		t.Fatalf("expected ErrEgressOwnershipConflict on label drift, got %v", err)
	}
	if _, ok := eng.containers[att.GatewayContainer]; !ok {
		t.Fatal("drifted container must NOT be deleted")
	}

	// 2b. LeaseID mismatch on otherwise-owned container MUST also fail closed!
	eng.mu.Lock()
	wrongLease := eng.containers[att.GatewayContainer]
	wrongLease.labels = map[string]string{
		managedLabel:            "true",
		resourceKindLabel:       ResourceKindEgressGateway,
		namespaceLabel:          "dev",
		controllerLabel:         "ctrl-1",
		LabelEgressLeaseID:      "eglease-different-slot",
		LabelEgressPolicyDigest: att.PolicyDigest,
	}
	eng.containers[att.GatewayContainer] = wrongLease
	eng.mu.Unlock()
	if err := prov.StopSlotGateway(ctx, att); !errors.Is(err, ErrEgressOwnershipConflict) {
		t.Fatalf("expected ErrEgressOwnershipConflict on lease mismatch, got %v", err)
	}

	// Restore valid ownership and execute clean Revoke -> Stop -> Remove -> Absent.
	eng.mu.Lock()
	restored := eng.containers[att.GatewayContainer]
	restored.labels = map[string]string{
		managedLabel:            "true",
		resourceKindLabel:       ResourceKindEgressGateway,
		namespaceLabel:          "dev",
		controllerLabel:         "ctrl-1",
		LabelEgressLeaseID:      att.LeaseID,
		LabelEgressPolicyDigest: att.PolicyDigest,
	}
	eng.containers[att.GatewayContainer] = restored
	eng.mu.Unlock()

	receipt, err := prov.Revoke(ctx, egresscore.Target{
		LeaseID:    att.LeaseID,
		SlotID:     "slot-browser-1",
		Generation: 1,
		Fence:      1,
	}, egresscore.ReasonSlotDetached)
	if err != nil || !receipt.ConfirmedAbsent {
		t.Fatalf("Revoke failed: receipt=%+v err=%v", receipt, err)
	}
	if len(eng.stoppedNames) != 1 || eng.stoppedNames[0] != att.GatewayContainer {
		t.Fatalf("expected graceful ContainerStop before removal, got %v", eng.stoppedNames)
	}
	if _, exists := eng.containers[att.GatewayContainer]; exists {
		t.Fatal("gateway container should be absent after Revoke")
	}
	if _, exists := eng.networks[att.NetworkName]; exists {
		t.Fatal("internal network should be absent after Revoke")
	}
}

func TestSlotCreatePlan_RestrictedNetworkValidation(t *testing.T) {
	eng := newFakeEngine()
	drv, err := newDriver(eng, testOptions())
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	validPlan := SlotCreatePlan{
		SlotID:                "slot-gw-1",
		WorkspaceKeyHash:      "a1b2c3d4",
		SessionID:             "sess-1",
		SlotGeneration:        1,
		CapabilityID:          "browser",
		SpecDigest:            "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Image:                 "sandbox/browser:local",
		Command:               []string{"/usr/local/bin/browser-runtime"},
		WorkingDirectory:      "/mnt/user-data",
		User:                  "1000:1000",
		MemoryBytes:           1 << 30,
		NanoCPUs:              1_000_000_000,
		PidsLimit:             256,
		RestrictedNetworkName: EgressGatewayNetworkPrefix + "abc12345",
		RestrictedNetworkDNS:  "10.200.0.2",
		RestrictedNetworkIP:   "10.200.0.3",
	}
	if err := drv.CreateComposableSlot(context.Background(), validPlan); err != nil {
		t.Fatalf("CreateComposableSlot with restricted network: %v", err)
	}
	if eng.lastCreate.restrictedNetworkName != validPlan.RestrictedNetworkName || eng.lastCreate.restrictedNetworkDNS != "10.200.0.2" {
		t.Fatalf("expected restricted network forwarded to engine, got %+v", eng.lastCreate)
	}

	// Unmanaged network name rejected.
	badNet := validPlan
	badNet.SlotID = "slot-gw-2"
	badNet.RestrictedNetworkName = "bridge"
	if err := drv.CreateComposableSlot(context.Background(), badNet); err == nil {
		t.Fatal("expected non-managed restricted network rejected")
	}

	// Mixing restricted network with UDS egress rejected.
	mixed := validPlan
	mixed.SlotID = "slot-gw-3"
	mixed.EgressSocketHostDir = "/tmp/egress/s1"
	if err := drv.CreateComposableSlot(context.Background(), mixed); err == nil {
		t.Fatal("expected mixing restricted network and UDS egress rejected")
	}
}

func TestEgressGatewayProvisioner_SweepOrphanedGateways(t *testing.T) {
	ctx := context.Background()
	pol, err := egresscore.Compile(egresscore.PolicySpec{
		Ref:       "public-web",
		Transport: egresscore.TransportRestrictedGateway,
		Mode:      egresscore.ModePublicWeb,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	eng := newFakeEgressGatewayEngine()
	prov, err := newEgressGatewayProvisionerWithEngine(ctx, eng, EgressGatewayOptions{
		GatewayImage:  "sandbox/egress-gateway:local",
		UplinkNetwork: "sandbox-uplink",
		Supernet:      "10.200.0.0/16",
		Namespace:     "dev",
		ControllerID:  "ctrl-1",
		Policies:      map[string]egresscore.CompiledPolicy{"public-web": pol},
	})
	if err != nil {
		t.Fatalf("newEgressGatewayProvisionerWithEngine: %v", err)
	}

	// Start two slots: slot-keep stays active, slot-orphan simulates a crash orphan.
	keepAtt, err := prov.StartSlotGateway(ctx, SlotGatewayRequest{SlotID: "slot-keep", SlotGeneration: 1, PolicyRef: "public-web"})
	if err != nil {
		t.Fatalf("StartSlotGateway keep: %v", err)
	}
	orphanAtt, err := prov.StartSlotGateway(ctx, SlotGatewayRequest{SlotID: "slot-orphan", SlotGeneration: 1, PolicyRef: "public-web"})
	if err != nil {
		t.Fatalf("StartSlotGateway orphan: %v", err)
	}

	// Plant a foreign-controller gateway that MUST NEVER be touched.
	eng.mu.Lock()
	eng.containers["sandbox-egw-foreign"] = egressContainerInfo{
		id:      "cid-foreign",
		name:    "sandbox-egw-foreign",
		running: true,
		labels: map[string]string{
			managedLabel:       "true",
			resourceKindLabel:  ResourceKindEgressGateway,
			namespaceLabel:     "dev",
			controllerLabel:    "other-controller",
			LabelEgressLeaseID: "lease-foreign",
		},
	}
	eng.mu.Unlock()

	removedC, removedN, err := prov.SweepOrphanedGateways(ctx, map[string]struct{}{keepAtt.LeaseID: {}})
	if err != nil {
		t.Fatalf("SweepOrphanedGateways: %v", err)
	}
	if removedC != 1 || removedN != 1 {
		t.Fatalf("expected 1 container & 1 network swept, got c=%d n=%d", removedC, removedN)
	}
	if _, ok := eng.containers[keepAtt.GatewayContainer]; !ok {
		t.Fatal("active gateway container was mistakenly swept")
	}
	if _, ok := eng.networks[keepAtt.NetworkName]; !ok {
		t.Fatal("active internal network was mistakenly swept")
	}
	if _, ok := eng.containers[orphanAtt.GatewayContainer]; ok {
		t.Fatal("orphaned gateway container was not swept")
	}
	if _, ok := eng.networks[orphanAtt.NetworkName]; ok {
		t.Fatal("orphaned internal network was not swept")
	}
	if _, ok := eng.containers["sandbox-egw-foreign"]; !ok {
		t.Fatal("foreign controller gateway must NEVER be deleted")
	}

	// Orphaned network with an attached unmanaged container MUST fail closed with ErrEgressOwnershipConflict.
	busyNet := EgressGatewayNetworkPrefix + "busy1234"
	eng.mu.Lock()
	eng.networks[busyNet] = egressNetworkInfo{
		id:         "id-busy",
		name:       busyNet,
		internal:   true,
		containers: []string{"rogue-workload"},
		labels: map[string]string{
			managedLabel:       "true",
			resourceKindLabel:  ResourceKindEgressGateway,
			namespaceLabel:     "dev",
			controllerLabel:    "ctrl-1",
			LabelEgressLeaseID: "lease-stale",
		},
	}
	eng.mu.Unlock()
	if _, _, err := prov.SweepOrphanedGateways(ctx, map[string]struct{}{keepAtt.LeaseID: {}}); !errors.Is(err, ErrEgressOwnershipConflict) {
		t.Fatalf("expected ErrEgressOwnershipConflict for non-empty orphaned network, got %v", err)
	}
	if _, ok := eng.networks[busyNet]; !ok {
		t.Fatal("non-empty internal network must not be deleted")
	}
}
