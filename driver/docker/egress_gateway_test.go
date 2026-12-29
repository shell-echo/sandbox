package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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
	mu            sync.Mutex
	networks      map[string]egressNetworkInfo
	containers    map[string]egressContainerInfo
	createReqs    map[string]gatewayContainerCreateReq
	stderrLogs    map[string]string
	streamHook    func(ctx context.Context, name string) (io.ReadCloser, error)
	stopErr       error
	inspectCtrErr error
	stoppedNames  []string
	disconnected  []string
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
		createReqs: make(map[string]gatewayContainerCreateReq),
		stderrLogs: make(map[string]string),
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
	if f.createReqs == nil {
		f.createReqs = make(map[string]gatewayContainerCreateReq)
	}
	f.createReqs[req.name] = req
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
	if f.stopErr != nil {
		return f.stopErr
	}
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
	if f.inspectCtrErr != nil {
		return egressContainerInfo{}, f.inspectCtrErr
	}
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

func (f *fakeEgressGatewayEngine) streamContainerStderr(ctx context.Context, name string) (io.ReadCloser, error) {
	f.mu.Lock()
	hook := f.streamHook
	data := f.stderrLogs[name]
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, name)
	}
	if data == "" {
		return nil, nil
	}
	return io.NopCloser(strings.NewReader(data)), nil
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

type testGatewayAuditSink struct {
	mu     sync.Mutex
	events []egresscore.AuditEvent
	ch     chan egresscore.AuditEvent
}

func (s *testGatewayAuditSink) Emit(_ context.Context, ev egresscore.AuditEvent) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	select {
	case s.ch <- ev:
	default:
	}
	return nil
}

func TestEgressGatewayProvisioner_UplinkDriverSecretMountsAndAuditStreaming(t *testing.T) {
	ctx := context.Background()
	pol, err := egresscore.Compile(egresscore.PolicySpec{
		Ref:          "corp-up",
		Transport:    egresscore.TransportRestrictedGateway,
		Mode:         egresscore.ModeAllowlist,
		AllowedHosts: []string{"api.github.com"},
		AllowedPorts: []uint16{443},
		Upstream: &egresscore.UpstreamSpec{
			Placement: egresscore.UpstreamNetwork,
			Scheme:    "http",
			Host:      "proxy.corp.example.com",
			Port:      3128,
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// 1. Non-bridge uplink driver MUST fail closed.
	eng := newFakeEgressGatewayEngine()
	eng.networks["macvlan-uplink"] = egressNetworkInfo{
		id:       "net-mv",
		name:     "macvlan-uplink",
		driver:   "macvlan",
		internal: false,
	}
	if _, err := newEgressGatewayProvisionerWithEngine(ctx, eng, EgressGatewayOptions{
		GatewayImage:  "sandbox/egress-gateway:local",
		UplinkNetwork: "macvlan-uplink",
		Namespace:     "dev",
		ControllerID:  "ctrl-1",
		Policies:      map[string]egresscore.CompiledPolicy{"corp-up": pol},
	}); err == nil {
		t.Fatal("expected non-bridge uplink driver rejected")
	}

	// 2. Read-only secret mount for upstream_proxy_credentials_file + stderr AuditEvent streaming.
	credsFile := filepath.Join(t.TempDir(), "upstream.creds")
	if err := os.WriteFile(credsFile, []byte("svcuser:svcpass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stagingDir := filepath.Join(t.TempDir(), "staged-creds")
	sink := &testGatewayAuditSink{ch: make(chan egresscore.AuditEvent, 4)}
	prov, err := newEgressGatewayProvisionerWithEngine(ctx, eng, EgressGatewayOptions{
		GatewayImage:    "sandbox/egress-gateway:local",
		UplinkNetwork:   "sandbox-uplink",
		Namespace:       "dev",
		ControllerID:    "ctrl-1",
		CredsStagingDir: stagingDir,
		Policies:        map[string]egresscore.CompiledPolicy{"corp-up": pol},
		PolicyMounts: map[string]EgressPolicySecretMounts{
			"corp-up": {UpstreamCredentialsFile: credsFile},
		},
		AuditSink: sink,
	})
	if err != nil {
		t.Fatalf("newEgressGatewayProvisionerWithEngine: %v", err)
	}
	defer func() { _ = prov.Close() }()

	// Fail closed when creds file cannot be chowned to gateway UID 65532.
	prov.credsChown = func(string, int, int) error { return errors.New("operation not permitted") }
	if _, err := prov.StartSlotGateway(ctx, SlotGatewayRequest{
		SlotID:         "slot-gw-audit",
		SlotGeneration: 1,
		TenantID:       "tenant-x",
		WorkspaceID:    "ws-audit",
		PolicyRef:      "corp-up",
	}); err == nil {
		t.Fatal("expected StartSlotGateway to fail closed when credentials cannot be made readable by UID 65532")
	}

	// Succeed when staging transfers ownership to gateway UID 65532 (0400) and clean up on StopSlotGateway.
	var stagedUID, stagedGID int
	prov.credsChown = func(_ string, uid, gid int) error {
		stagedUID, stagedGID = uid, gid
		return nil
	}

	tok := gatewayResourceToken("dev", "slot-gw-audit", 1)
	gwName := EgressGatewayContainerPrefix + tok
	auditLine, _ := json.Marshal(egresscore.AuditEvent{
		PolicyRef: "corp-up",
		Proto:     "tls",
		Host:      "evil.example.com",
		Port:      443,
		Decision:  egresscore.DecisionDeny,
		Reason:    "sni_denied",
	})
	eng.stderrLogs[gwName] = string(auditLine) + "\n"

	att, err := prov.StartSlotGateway(ctx, SlotGatewayRequest{
		SlotID:         "slot-gw-audit",
		SlotGeneration: 1,
		TenantID:       "tenant-x",
		WorkspaceID:    "ws-audit",
		PolicyRef:      "corp-up",
	})
	if err != nil {
		t.Fatalf("StartSlotGateway: %v", err)
	}
	expectedStaged := filepath.Join(stagingDir, gwName+".creds")
	if stagedUID != int(egressGatewayUID) || stagedGID != int(egressGatewayGID) {
		t.Fatalf("expected chown to %d:%d, got %d:%d", egressGatewayUID, egressGatewayGID, stagedUID, stagedGID)
	}
	req := eng.createReqs[gwName]
	if len(req.mounts) != 1 || !req.mounts[0].ReadOnly || req.mounts[0].Source != expectedStaged || req.mounts[0].Target != containerUpstreamCredsPath {
		t.Fatalf("expected single read-only staged credential bind mount %q, got %+v", expectedStaged, req.mounts)
	}
	for _, env := range req.env {
		if strings.Contains(env, "svcpass") {
			t.Fatalf("gateway env leaked credential secret: %q", env)
		}
	}

	select {
	case ev := <-sink.ch:
		if ev.TenantID != "tenant-x" || ev.WorkspaceID != "ws-audit" || ev.Decision != egresscore.DecisionDeny || ev.Host != "evil.example.com" {
			t.Fatalf("unexpected streamed audit event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for streamed gateway AuditEvent")
	}

	if err := prov.StopSlotGateway(ctx, att); err != nil {
		t.Fatalf("StopSlotGateway: %v", err)
	}
	if _, statErr := os.Stat(expectedStaged); !os.IsNotExist(statErr) {
		t.Fatalf("expected staged credentials file %q to be deleted after StopSlotGateway, statErr=%v", expectedStaged, statErr)
	}
}

func TestEgressGatewayProvisioner_AuditStreamerM4StopFailureAndM5GenerationSafety(t *testing.T) {
	ctx := context.Background()
	eng := newFakeEgressGatewayEngine()
	pol, err := egresscore.Compile(egresscore.PolicySpec{
		Ref:          "web-ok",
		Transport:    egresscore.TransportRestrictedGateway,
		Mode:         egresscore.ModeAllowlist,
		AllowedHosts: []string{"example.com"},
		AllowedPorts: []uint16{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	sink := &testGatewayAuditSink{ch: make(chan egresscore.AuditEvent, 8)}
	prov, err := newEgressGatewayProvisionerWithEngine(ctx, eng, EgressGatewayOptions{
		GatewayImage:  "sandbox/egress-gateway:local",
		UplinkNetwork: "sandbox-uplink",
		Namespace:     "dev",
		ControllerID:  "ctrl-1",
		Policies:      map[string]egresscore.CompiledPolicy{"web-ok": pol},
		AuditSink:     sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prov.Close() }()

	// Stream 1 blocks on a pipe until explicitly released (simulating delayed old goroutine exit).
	pr1, pw1 := io.Pipe()
	pr2, pw2 := io.Pipe()
	defer func() { _ = pw1.Close(); _ = pw2.Close() }()
	var stream1Ctx, stream2Ctx context.Context
	var callNum int
	streamStarted := make(chan int, 2)
	eng.streamHook = func(sCtx context.Context, _ string) (io.ReadCloser, error) {
		callNum++
		if callNum == 1 {
			stream1Ctx = sCtx
			streamStarted <- 1
			return pr1, nil
		}
		stream2Ctx = sCtx
		streamStarted <- 2
		return pr2, nil
	}

	att, err := prov.StartSlotGateway(ctx, SlotGatewayRequest{
		SlotID:         "slot-m45",
		SlotGeneration: 1,
		TenantID:       "tenant-1",
		WorkspaceID:    "ws-1",
		PolicyRef:      "web-ok",
	})
	if err != nil {
		t.Fatalf("StartSlotGateway: %v", err)
	}
	<-streamStarted

	// M4: Failing StopSlotGateway (container stop fails) MUST NOT cancel the live audit stream!
	eng.stopErr = errors.New("transient docker stop error")
	if err := prov.StopSlotGateway(ctx, att); err == nil {
		t.Fatal("expected StopSlotGateway to fail when stopContainer errors")
	}
	select {
	case <-stream1Ctx.Done():
		t.Fatal("M4 regression: failed StopSlotGateway prematurely cancelled active audit stream")
	default:
	}

	// M5: Re-registering streamer for the same gwName and letting stream 1 exit later MUST NOT cancel stream 2!
	prov.startAuditStreamer(att.GatewayContainer, SlotGatewayRequest{
		SlotID: "slot-m45", SlotGeneration: 1, TenantID: "tenant-1", WorkspaceID: "ws-1", PolicyRef: "web-ok",
	}, att.LeaseID)
	<-streamStarted
	<-stream1Ctx.Done()
	// Close pipe 1 so old goroutine runs its defer AFTER stream 2 is registered.
	_ = pw1.Close()
	time.Sleep(50 * time.Millisecond)
	select {
	case <-stream2Ctx.Done():
		t.Fatal("M5 regression: exiting old audit goroutine cancelled replacement audit stream")
	default:
	}

	// Clean StopSlotGateway (now succeeding) stops stream 2 cleanly.
	eng.stopErr = nil
	if err := prov.StopSlotGateway(ctx, att); err != nil {
		t.Fatalf("clean StopSlotGateway: %v", err)
	}
	select {
	case <-stream2Ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("expected successful StopSlotGateway to cancel audit stream")
	}

	// M6: Orphan network sweep removes staged credentials even when container is already absent.
	orphanTok := "deadbeef00112233"
	orphanNet := EgressGatewayNetworkPrefix + orphanTok
	orphanGW := EgressGatewayContainerPrefix + orphanTok
	orphanCreds := prov.stagedCredsPath(orphanGW)
	if err := os.MkdirAll(filepath.Dir(orphanCreds), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanCreds, []byte("u:p\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	eng.networks[orphanNet] = egressNetworkInfo{
		id:       "net-orphan",
		name:     orphanNet,
		driver:   "bridge",
		internal: true,
		labels: map[string]string{
			managedLabel:       "true",
			resourceKindLabel:  ResourceKindEgressGateway,
			namespaceLabel:     "dev",
			controllerLabel:    "ctrl-1",
			LabelEgressLeaseID: "lease-orphan-only-net",
		},
	}
	// Round 3 M6: If container inspect transiently fails during orphan network sweep,
	// preserve the network and return ErrOutcomeUnknown so a retry cleans up BOTH staged creds and network.
	eng.inspectCtrErr = errors.New("transient docker inspect timeout")
	_, removedNets, sweepErr := prov.SweepOrphanedGateways(ctx, nil)
	if !errors.Is(sweepErr, egresscore.ErrOutcomeUnknown) || removedNets != 0 {
		t.Fatalf("M6 regression: expected ErrOutcomeUnknown and 0 removed networks on transient inspect error, got nets=%d err=%v", removedNets, sweepErr)
	}
	if _, stillExists := eng.networks[orphanNet]; !stillExists {
		t.Fatal("M6 regression: orphan network was deleted despite transient container inspect failure")
	}
	if _, statErr := os.Stat(orphanCreds); statErr != nil {
		t.Fatalf("expected staged creds preserved until retry: %v", statErr)
	}

	// Round 4 M6: If staged credentials deletion fails (e.g., non-empty dir/read-only parent),
	// orphan network sweep MUST return ErrOutcomeUnknown and preserve the network for retry!
	if os.Geteuid() != 0 {
		if err := os.Chmod(filepath.Dir(orphanCreds), 0o500); err != nil {
			t.Fatal(err)
		}
		eng.inspectCtrErr = nil
		_, removedNets, sweepErr = prov.SweepOrphanedGateways(ctx, nil)
		_ = os.Chmod(filepath.Dir(orphanCreds), 0o700)
		if !errors.Is(sweepErr, egresscore.ErrOutcomeUnknown) || removedNets != 0 {
			t.Fatalf("M6 regression: expected ErrOutcomeUnknown and 0 removed networks when creds removal fails, got nets=%d err=%v", removedNets, sweepErr)
		}
		if _, stillExists := eng.networks[orphanNet]; !stillExists {
			t.Fatal("M6 regression: orphan network was deleted despite staged creds removal failure")
		}
	}

	// Retry once transient errors clear -> cleans up BOTH staged creds and orphan network!
	eng.inspectCtrErr = nil
	_, removedNets, sweepErr = prov.SweepOrphanedGateways(ctx, nil)
	if sweepErr != nil || removedNets != 1 {
		t.Fatalf("SweepOrphanedGateways retry = nets=%d err=%v", removedNets, sweepErr)
	}
	if _, statErr := os.Stat(orphanCreds); !os.IsNotExist(statErr) {
		t.Fatalf("M6 regression: orphan network sweep did not remove staged creds %q (err=%v)", orphanCreds, statErr)
	}
}
