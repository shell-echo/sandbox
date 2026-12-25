package kubernetes

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/shell-echo/sandbox/internal/multitenant"
)

type fakePodClient struct {
	mu      sync.Mutex
	nextUID int
	pods    map[string]PodStatus
	spec    map[string]PodSpec
}

func newFakePodClient() *fakePodClient {
	return &fakePodClient{
		pods: make(map[string]PodStatus),
		spec: make(map[string]PodSpec),
	}
}

func (f *fakePodClient) CreatePod(_ context.Context, spec PodSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextUID++
	key := spec.Namespace + "/" + spec.Name
	f.spec[key] = spec
	f.pods[key] = PodStatus{
		UID:       fmt.Sprintf("uid-%d", f.nextUID),
		Name:      spec.Name,
		Namespace: spec.Namespace,
		Labels:    spec.Labels,
		Phase:     "Running",
		PodIP:     "10.244.3.42",
		NodeName:  "worker-gui-01",
	}
	return nil
}

func (f *fakePodClient) GetPod(_ context.Context, ns, name string) (PodStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.pods[ns+"/"+name]
	if !ok {
		return PodStatus{}, ErrPodNotFound
	}
	return st, nil
}

func (f *fakePodClient) DeletePod(_ context.Context, ns, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.pods, ns+"/"+name)
	delete(f.spec, ns+"/"+name)
	return nil
}

func (f *fakePodClient) ListManagedPods(_ context.Context, ns, controllerID string) ([]PodStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []PodStatus
	for _, st := range f.pods {
		if st.Namespace == ns && st.Labels[LabelControllerID] == controllerID {
			out = append(out, st)
		}
	}
	return out, nil
}

type fakePVCVerifier struct {
	err error
}

func (v *fakePVCVerifier) VerifyWorkspacePVC(_ context.Context, _, _, _, _ string, _ int64) error {
	return v.err
}

func TestKubernetesPodSchedulingSecurityContextAndLiveRouting(t *testing.T) {
	client := newFakePodClient()
	pvcVerifier := &fakePVCVerifier{}
	drv, err := NewDriver(Config{
		Namespace:    "sandbox-workloads",
		ControllerID: "ctrl-prod-1",
		Client:       client,
		PVCVerifier:  pvcVerifier,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor", "kata-clh"},
		},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}

	// 1. GUI desktop slot routes to GUI pool + hardened gvisor RuntimeClass + Chromium seccomp + RO rootfs + non-root 1000 + server-derived PVC + NetworkPolicyRef label.
	guiSpec, err := drv.CreateSlotPod(context.Background(), SlotPlan{
		TenantID:                  "tenant-acme",
		WorkspaceID:               "ws-1",
		SlotID:                    "slot-gui-1",
		SlotGeneration:            2,
		CapabilityID:              "desktop",
		IsolationProfile:          multitenant.IsolationHardened,
		NetworkPolicyRef:          "acme-allowlist",
		Image:                     "sandbox/desktop-rfb:v1",
		Command:                   []string{"/usr/local/bin/desktop-rfb-entrypoint"},
		NanoCPUs:                  2_000_000_000,
		MemoryBytes:               2 << 30,
		EphemeralStorageBytes:     4 << 30,
		MountWorkspacePVC:         true,
		WorkspacePVCCapacityBytes: 10 << 30,
		NeedsChromiumSeccomp:      true,
		ChromiumSeccompLocalhost:  "profiles/chromium-seccomp.json",
	})
	if err != nil {
		t.Fatalf("CreateSlotPod(gui): %v", err)
	}
	if guiSpec.RuntimeClassName != "gvisor" || guiSpec.NodeSelector[LabelNodePool] != "gui" {
		t.Fatalf("unexpected GUI RuntimeClass/pool: rc=%q sel=%v", guiSpec.RuntimeClassName, guiSpec.NodeSelector)
	}
	if guiSpec.Labels[LabelNetworkPolicyRef] != "acme-allowlist" || guiSpec.NetworkPolicyRef != "acme-allowlist" {
		t.Fatalf("missing network policy ref binding: %+v", guiSpec.Labels)
	}
	if guiSpec.EphemeralStorageRequestBytes != 4<<30 || guiSpec.EphemeralStorageLimitBytes != 4<<30 {
		t.Fatalf("ephemeral storage request/limit mismatch: %d/%d", guiSpec.EphemeralStorageRequestBytes, guiSpec.EphemeralStorageLimitBytes)
	}
	wantPVC := DeterministicWorkspacePVCName("tenant-acme", "ws-1")
	if guiSpec.WorkspacePVCName != wantPVC || guiSpec.WorkspacePVCCapacityBytes != 10<<30 {
		t.Fatalf("unexpected workspace PVC binding: name=%q cap=%d", guiSpec.WorkspacePVCName, guiSpec.WorkspacePVCCapacityBytes)
	}
	sc := guiSpec.SecurityContext
	if !sc.RunAsNonRoot || sc.RunAsUser != 1000 || sc.RunAsGroup != 1000 || !sc.ReadOnlyRootFilesystem || sc.AllowPrivilegeEscalation ||
		guiSpec.AutomountServiceAccountToken || guiSpec.HostNetwork || guiSpec.HostPID || sc.SeccompProfileType != "Localhost" {
		t.Fatalf("hardened PodSecurityContext invariant violated: %+v", guiSpec)
	}

	// 2. MicroVM coding slot routes to microvm pool + kata-clh RuntimeClass.
	mvmSpec, err := drv.BuildPodSpec(SlotPlan{
		TenantID:         "tenant-bank",
		WorkspaceID:      "ws-9",
		SlotID:           "slot-mvm-1",
		SlotGeneration:   1,
		CapabilityID:     "coding",
		IsolationProfile: multitenant.IsolationMicroVM,
		NetworkPolicyRef: multitenant.NetworkPolicyAirGapped,
		Image:            "sandbox/coding:v1",
		Command:          []string{"/bin/sh", "-c", "sleep infinity"},
		NanoCPUs:         1_000_000_000,
		MemoryBytes:      512 << 20,
	})
	if err != nil {
		t.Fatalf("BuildPodSpec(microvm): %v", err)
	}
	if mvmSpec.RuntimeClassName != "kata-clh" || mvmSpec.NodeSelector[LabelNodePool] != "microvm" {
		t.Fatalf("unexpected microVM scheduling: rc=%q sel=%v", mvmSpec.RuntimeClassName, mvmSpec.NodeSelector)
	}

	// 3. Fail closed: empty IsolationProfile must NOT default to standard!
	if _, err := drv.BuildPodSpec(SlotPlan{
		TenantID: "tenant-bank", WorkspaceID: "ws-9", SlotID: "slot-no-iso", SlotGeneration: 1,
		CapabilityID: "coding", NetworkPolicyRef: multitenant.NetworkPolicyAirGapped,
		Image: "sandbox/coding:v1", Command: []string{"/bin/sh"}, NanoCPUs: 1_000_000_000, MemoryBytes: 256 << 20,
	}); !errors.Is(err, ErrInvalidPodPlan) {
		t.Fatalf("expected ErrInvalidPodPlan for empty isolation_profile, got %v", err)
	}

	// 4. Fail closed: missing NetworkPolicyRef rejected.
	if _, err := drv.BuildPodSpec(SlotPlan{
		TenantID: "tenant-bank", WorkspaceID: "ws-9", SlotID: "slot-no-net", SlotGeneration: 1,
		CapabilityID: "coding", IsolationProfile: multitenant.IsolationStandard,
		Image: "sandbox/coding:v1", Command: []string{"/bin/sh"}, NanoCPUs: 1_000_000_000, MemoryBytes: 256 << 20,
	}); !errors.Is(err, ErrInvalidPodPlan) {
		t.Fatalf("expected ErrInvalidPodPlan for missing network_policy_ref, got %v", err)
	}

	// 5. Fail closed: cross-tenant / arbitrary WorkspacePVCName rejected!
	if _, err := drv.BuildPodSpec(SlotPlan{
		TenantID: "tenant-acme", WorkspaceID: "ws-1", SlotID: "slot-pvc-spoof", SlotGeneration: 1,
		CapabilityID: "coding", IsolationProfile: multitenant.IsolationStandard, NetworkPolicyRef: "air-gapped",
		Image: "sandbox/coding:v1", Command: []string{"/bin/sh"}, NanoCPUs: 1_000_000_000, MemoryBytes: 256 << 20,
		WorkspacePVCName: "pvc-tenant-victim-ws-secret", WorkspacePVCCapacityBytes: 2 << 30,
	}); !errors.Is(err, ErrPVCOwnership) {
		t.Fatalf("expected ErrPVCOwnership for spoofed PVC name, got %v", err)
	}

	// 6. PVCVerifier rejection aborts CreateSlotPod before Pod creation.
	pvcVerifier.err = errors.New("pvc owner label mismatch")
	if _, err := drv.CreateSlotPod(context.Background(), SlotPlan{
		TenantID: "tenant-acme", WorkspaceID: "ws-1", SlotID: "slot-pvc-bad-lbl", SlotGeneration: 1,
		CapabilityID: "coding", IsolationProfile: multitenant.IsolationStandard, NetworkPolicyRef: "air-gapped",
		Image: "sandbox/coding:v1", Command: []string{"/bin/sh"}, NanoCPUs: 1_000_000_000, MemoryBytes: 256 << 20,
		MountWorkspacePVC: true, WorkspacePVCCapacityBytes: 2 << 30,
	}); !errors.Is(err, ErrPVCOwnership) {
		t.Fatalf("expected ErrPVCOwnership from PVCVerifier, got %v", err)
	}
	pvcVerifier.err = nil

	// 6b. Fail closed when mounting a PVC with nil PVCVerifier (H-08).
	noPVCDrv, _ := NewDriver(Config{
		Namespace:           "sandbox-workloads",
		ControllerID:        "ctrl-prod-1",
		Client:              client,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{K8sRuntimeClasses: []string{"gvisor"}},
	})
	if _, err := noPVCDrv.CreateSlotPod(context.Background(), SlotPlan{
		TenantID: "tenant-acme", WorkspaceID: "ws-1", SlotID: "slot-pvc-nil-ver", SlotGeneration: 1,
		CapabilityID: "coding", IsolationProfile: multitenant.IsolationStandard, NetworkPolicyRef: "air-gapped",
		Image: "sandbox/coding:v1", Command: []string{"/bin/sh"}, NanoCPUs: 1_000_000_000, MemoryBytes: 256 << 20,
		MountWorkspacePVC: true, WorkspacePVCCapacityBytes: 2 << 30,
	}); !errors.Is(err, ErrPVCOwnership) {
		t.Fatalf("expected ErrPVCOwnership when PVCVerifier is nil, got %v", err)
	}

	// 7. Stateless Live Gateway routing verifies exact tenant + workspace + slot_generation.
	ep, err := drv.ResolveLiveEndpoint(context.Background(), "tenant-acme", "ws-1", "slot-gui-1", 2)
	if err != nil || ep.PodIP != "10.244.3.42" || ep.RFBPort != 5900 {
		t.Fatalf("ResolveLiveEndpoint = (%+v, %v)", ep, err)
	}
	if _, err := drv.ResolveLiveEndpoint(context.Background(), "tenant-other", "ws-1", "slot-gui-1", 2); !errors.Is(err, ErrPodNotFound) && !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("cross-tenant ResolveLiveEndpoint = %v, want ErrPodNotFound or ErrOwnershipMismatch", err)
	}
	if _, err := drv.ResolveLiveEndpoint(context.Background(), "tenant-acme", "ws-1", "slot-gui-1", 1); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("stale-generation ResolveLiveEndpoint = %v, want ErrOwnershipMismatch", err)
	}

	// 8. Cluster without kata-clh MUST fail closed on microvm isolation profile!
	noMicroVMDrv, _ := NewDriver(Config{
		Namespace:           "sandbox-workloads",
		ControllerID:        "ctrl-dev",
		Client:              client,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{K8sRuntimeClasses: []string{"gvisor"}},
	})
	if _, err := noMicroVMDrv.BuildPodSpec(SlotPlan{
		TenantID: "tenant-bank", WorkspaceID: "ws-9", SlotID: "slot-mvm-2", SlotGeneration: 1,
		CapabilityID: "coding", IsolationProfile: multitenant.IsolationMicroVM, NetworkPolicyRef: "air-gapped",
		Image: "sandbox/coding:v1", Command: []string{"/bin/sh"}, NanoCPUs: 1_000_000_000, MemoryBytes: 256 << 20,
	}); !errors.Is(err, multitenant.ErrIsolationRuntimeUnavailable) {
		t.Fatalf("expected ErrIsolationRuntimeUnavailable without kata-clh, got %v", err)
	}
}

type preconditionedPodClient struct {
	*fakePodClient
	precondCalls int
}

func (p *preconditionedPodClient) DeletePodWithPreconditions(_ context.Context, ns, name, expectedUID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.precondCalls++
	key := ns + "/" + name
	st, ok := p.pods[key]
	if !ok {
		return ErrPodNotFound
	}
	if st.UID != expectedUID {
		return ErrPodUIDMismatch
	}
	delete(p.pods, key)
	delete(p.spec, key)
	return nil
}

func TestKubernetesUIDPreconditionedDeleteRestartPolicyAndTerminalReplacement(t *testing.T) {
	base := newFakePodClient()
	client := &preconditionedPodClient{fakePodClient: base}
	drv, err := NewDriver(Config{
		Namespace:    "sandbox-workloads",
		ControllerID: "ctrl-prod-1",
		Client:       client,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor"},
		},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}

	plan := SlotPlan{
		TenantID:         "tenant-acme",
		WorkspaceID:      "ws-1",
		SlotID:           "slot-uid-1",
		SlotGeneration:   1,
		CapabilityID:     "coding",
		IsolationProfile: multitenant.IsolationHardened,
		NetworkPolicyRef: "air-gapped",
		Image:            "sandbox/coding:v1",
		Command:          []string{"/usr/local/bin/sandbox-pod-runtime", "supervisor"},
		NanoCPUs:         1_000_000_000,
		MemoryBytes:      512 << 20,
	}

	spec, err := drv.CreateSlotPod(context.Background(), plan)
	if err != nil {
		t.Fatalf("CreateSlotPod: %v", err)
	}
	if spec.RestartPolicy != "Never" || spec.ShareProcessNamespace {
		t.Fatalf("expected RestartPolicy=Never and ShareProcessNamespace=false, got %+v", spec)
	}

	ep, err := drv.ResolveLiveEndpoint(context.Background(), "tenant-acme", "ws-1", "slot-uid-1", 1)
	if err != nil || ep.PodUID == "" {
		t.Fatalf("ResolveLiveEndpoint = (%+v, %v)", ep, err)
	}
	origUID := ep.PodUID

	// Deleting with a stale/wrong UID must fail closed without touching the live Pod.
	if err := drv.DeleteSlotPodWithUID(context.Background(), "tenant-acme", "ws-1", "slot-uid-1", "uid-stale"); !errors.Is(err, ErrPodUIDMismatch) {
		t.Fatalf("expected ErrPodUIDMismatch, got %v", err)
	}
	if client.precondCalls != 1 {
		t.Fatalf("expected PreconditionedPodDeleter to be invoked once, got %d", client.precondCalls)
	}

	// Stale/same SlotGeneration must fail closed with ErrOwnershipMismatch (P0-17).
	if _, err := drv.ReplaceTerminalSlotPod(context.Background(), plan); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch for same generation, got %v", err)
	}
	// Newer generation still refuses to replace an active Running Pod (ErrPodAlreadyActive).
	nextPlan := plan
	nextPlan.SlotGeneration = 2
	if _, err := drv.ReplaceTerminalSlotPod(context.Background(), nextPlan); !errors.Is(err, ErrPodAlreadyActive) {
		t.Fatalf("expected ErrPodAlreadyActive, got %v", err)
	}

	// If a container unexpectedly restarts in-place, ResolveLiveEndpoint must fail closed with ErrContainerRestarted.
	key := "sandbox-workloads/" + spec.Name
	base.mu.Lock()
	st := base.pods[key]
	st.ContainerRestartCount = 1
	base.pods[key] = st
	base.mu.Unlock()
	if _, err := drv.ResolveLiveEndpoint(context.Background(), "tenant-acme", "ws-1", "slot-uid-1", 1); !errors.Is(err, ErrContainerRestarted) || !errors.Is(err, ErrPodNotRunning) {
		t.Fatalf("expected ErrContainerRestarted + ErrPodNotRunning, got %v", err)
	}

	// Mark Pod terminal (Failed) -> ResolveLiveEndpoint reports ErrPodTerminal, and ReplaceTerminalSlotPod replaces it with a new UID.
	base.mu.Lock()
	st = base.pods[key]
	st.Phase = "Failed"
	st.ContainerRestartCount = 0
	st.TerminatedReason = "Error"
	base.pods[key] = st
	base.mu.Unlock()
	if _, err := drv.ResolveLiveEndpoint(context.Background(), "tenant-acme", "ws-1", "slot-uid-1", 1); !errors.Is(err, ErrPodTerminal) || !errors.Is(err, ErrPodNotRunning) {
		t.Fatalf("expected ErrPodTerminal + ErrPodNotRunning, got %v", err)
	}

	plan.SlotGeneration = 2
	if _, err := drv.ReplaceTerminalSlotPod(context.Background(), plan); err != nil {
		t.Fatalf("ReplaceTerminalSlotPod: %v", err)
	}
	newEP, err := drv.ResolveLiveEndpoint(context.Background(), "tenant-acme", "ws-1", "slot-uid-1", 2)
	if err != nil {
		t.Fatalf("ResolveLiveEndpoint after replacement: %v", err)
	}
	if newEP.PodUID == origUID {
		t.Fatalf("expected new Pod UID after replacement, got same %q", newEP.PodUID)
	}

	// Client without PreconditionedPodDeleter MUST fail closed with ErrPreconditionUnsupported (P0-17).
	fallbackDrv, err := NewDriver(Config{
		Namespace:    "sandbox-workloads",
		ControllerID: "ctrl-prod-1",
		Client:       base,
	})
	if err != nil {
		t.Fatalf("fallback NewDriver: %v", err)
	}
	if err := fallbackDrv.DeleteSlotPodWithUID(context.Background(), "tenant-acme", "ws-1", "slot-uid-1", newEP.PodUID); !errors.Is(err, ErrPreconditionUnsupported) {
		t.Fatalf("expected ErrPreconditionUnsupported when client lacks atomic UID precondition, got %v", err)
	}
}
