package k8sruntime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/multitenant"
	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podclient "github.com/shell-echo/sandbox/podruntime/client"
	podsup "github.com/shell-echo/sandbox/podruntime/supervisor"
)

type fakeK8sPodClient struct {
	mu           sync.Mutex
	nextUID      int
	pods         map[string]k8sdriver.PodStatus
	specs        map[string]k8sdriver.RuntimePodSpec
	deletedUIDs  []string
	degradedList bool
	transientGet error
}

func newFakeK8sPodClient() *fakeK8sPodClient {
	return &fakeK8sPodClient{
		pods:  make(map[string]k8sdriver.PodStatus),
		specs: make(map[string]k8sdriver.RuntimePodSpec),
	}
}

func (f *fakeK8sPodClient) CreatePod(_ context.Context, _ k8sdriver.PodSpec) error {
	return errors.New("unexpected legacy CreatePod")
}

func (f *fakeK8sPodClient) CreateRuntimePod(_ context.Context, spec k8sdriver.RuntimePodSpec) error {
	_, err := f.CreateRuntimePodWithUID(context.Background(), spec)
	return err
}

func (f *fakeK8sPodClient) CreateRuntimePodWithUID(_ context.Context, spec k8sdriver.RuntimePodSpec) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextUID++
	uid := fmt.Sprintf("uid-pod-%d", f.nextUID)
	key := spec.Namespace + "/" + spec.Name
	ready := false
	for _, c := range spec.Containers {
		if c.Name == "supervisor" {
			for _, arg := range c.Args {
				if arg == "--initial-ready=true" {
					ready = true
				}
			}
		}
	}
	f.specs[key] = spec
	f.pods[key] = k8sdriver.PodStatus{
		UID:              uid,
		Name:             spec.Name,
		Namespace:        spec.Namespace,
		Labels:           spec.Labels,
		Phase:            "Running",
		NotReady:         !ready,
		PodIP:            "10.244.1.10",
		NodeName:         "node-1",
		RuntimeClassName: spec.RuntimeClassName,
		SupervisorPort:   8443,
	}
	return uid, nil
}

func (f *fakeK8sPodClient) SetPodReady(ns, name string, ready bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ns + "/" + name
	if st, ok := f.pods[key]; ok {
		st.NotReady = !ready
		f.pods[key] = st
	}
}

func (f *fakeK8sPodClient) GetPod(_ context.Context, ns, name string) (k8sdriver.PodStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.transientGet != nil {
		return k8sdriver.PodStatus{}, f.transientGet
	}
	st, ok := f.pods[ns+"/"+name]
	if !ok {
		return k8sdriver.PodStatus{}, k8sdriver.ErrPodNotFound
	}
	return st, nil
}

func (f *fakeK8sPodClient) DeletePod(_ context.Context, ns, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.pods, ns+"/"+name)
	delete(f.specs, ns+"/"+name)
	return nil
}

func (f *fakeK8sPodClient) DeletePodWithPreconditions(_ context.Context, ns, name, expectedUID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ns + "/" + name
	st, ok := f.pods[key]
	if !ok {
		return k8sdriver.ErrPodNotFound
	}
	if expectedUID != "" && st.UID != expectedUID {
		return fmt.Errorf("%w: pod uid mismatch %q != %q", k8sdriver.ErrPodUIDMismatch, st.UID, expectedUID)
	}
	f.deletedUIDs = append(f.deletedUIDs, st.UID)
	delete(f.pods, key)
	delete(f.specs, key)
	return nil
}

func (f *fakeK8sPodClient) ListManagedPods(_ context.Context, ns, controllerID string) ([]k8sdriver.PodStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.degradedList {
		return nil, errors.New("apiserver timeout")
	}
	var out []k8sdriver.PodStatus
	for _, st := range f.pods {
		if st.Namespace == ns && st.Labels[k8sdriver.LabelControllerID] == controllerID {
			out = append(out, st)
		}
	}
	return out, nil
}

type fakeSecretProv struct {
	mu      sync.Mutex
	cleaned int
	keys    map[string]k8sdriver.SlotKeyMaterial // keyed by slotID
}

func (s *fakeSecretProv) EnsureSlotSecrets(_ context.Context, _, _, slotID string, _ uint64, instanceID, bootGen string) (SlotSecrets, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		s.keys = make(map[string]k8sdriver.SlotKeyMaterial)
	}
	if existing, ok := s.keys[slotID]; ok {
		existing.InstanceID = instanceID
		existing.BootGeneration = bootGen
		s.keys[slotID] = existing
	}
	return SlotSecrets{
		SupervisorAuthSecretName: "sec-auth-" + slotID,
		BootstrapTokenSecretName: "sec-boot-" + slotID,
	}, nil
}

func (s *fakeSecretProv) CleanupSlotSecrets(_ context.Context, _, _, _ string, _ uint64) error {
	s.mu.Lock()
	s.cleaned++
	s.mu.Unlock()
	return nil
}

type testKeyResolver struct {
	mu   sync.Mutex
	byID map[string]k8sdriver.SlotKeyMaterial
}

func (r *testKeyResolver) ResolveSlotKeys(_ context.Context, _, _, slotID string, _ uint64, _ string) (k8sdriver.SlotKeyMaterial, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.byID[slotID]
	if !ok {
		return k8sdriver.SlotKeyMaterial{}, errors.New("keys not found")
	}
	return m, nil
}

type fakeDevRWBackendCtrl struct {
	mu      sync.Mutex
	started map[string]string // slotID -> socketPath
	stopped []string
}

func (c *fakeDevRWBackendCtrl) StartBackend(_ context.Context, _ *podclient.Client, _ DevRWHostSlot, req composable.AllocationRequest, socketPath string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started == nil {
		c.started = make(map[string]string)
	}
	c.started[req.SlotID] = socketPath
	return nil
}

func (c *fakeDevRWBackendCtrl) StopBackend(_ context.Context, _ *podclient.Client, _, slotID string, _ uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.started, slotID)
	c.stopped = append(c.stopped, slotID)
	return nil
}

func TestK8sRuntimeNonDisruptiveAttachViewBFFSlotPreparedAndExtensions(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	wsDir := filepath.Join(tmpDir, "ws")
	stagingDir := filepath.Join(tmpDir, "staging")
	stateDir := filepath.Join(tmpDir, "state")
	extDir := filepath.Join(tmpDir, "extensions")
	for _, d := range []string{wsDir, stagingDir, stateDir, extDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(wsDir, "hello.txt"), []byte("hello-from-k8s-pod"), 0o600); err != nil {
		t.Fatal(err)
	}

	callerPub, callerPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)

	podClient := newFakeK8sPodClient()

	var (
		supMu     sync.Mutex
		supSrvMap = make(map[string]*httptest.Server)
		supMap    = make(map[string]*podsup.Server)
	)
	defer func() {
		supMu.Lock()
		for _, srv := range supSrvMap {
			srv.Close()
		}
		for _, sup := range supMap {
			_ = sup.Close()
		}
		supMu.Unlock()
	}()

	keyRes := &testKeyResolver{byID: make(map[string]k8sdriver.SlotKeyMaterial)}
	secrets := &fakeSecretProv{}

	var hostSlotMu sync.Mutex
	var activeHost *DevRWHostSlot
	backends := &fakeDevRWBackendCtrl{}

	// Helper to spin up real supervisor matching a created Pod.
	startSupervisorFor := func(slotID, podUID, instID, bootGen string, initialReady bool) *podsup.Server {
		sup, err := podsup.NewServer(podsup.Config{
			InstanceID:     instID,
			PodUID:         podUID,
			BootGeneration: bootGen,
			CallerPubKey:   callerPub,
			ServerPrivKey:  serverPriv,
			WorkspaceDir:   wsDir,
			StagingDir:     stagingDir,
			StateDir:       stateDir,
			ExtensionsDir:  extDir,
			InitialReady:   initialReady,
		})
		if err != nil {
			t.Fatalf("podsup.NewServer: %v", err)
		}
		if !initialReady {
			sup.Probes().SetState(podboot.StateRestoreReady)
		}
		srv := httptest.NewServer(sup.Handler())
		supMu.Lock()
		supMap[podUID] = sup
		supSrvMap[podUID] = srv
		supMu.Unlock()
		keyRes.mu.Lock()
		keyRes.byID[slotID] = k8sdriver.SlotKeyMaterial{
			InstanceID:     instID,
			BootGeneration: bootGen,
			CallerPrivKey:  callerPriv,
			ServerPubKey:   serverPub,
		}
		keyRes.mu.Unlock()
		return sup
	}

	// Wrap podClient with auto-supervisor hook so Allocate's VerifyPeerIdentity runs against a real supervisor!
	hookedClient := &supervisorHookedPodClient{
		fakeK8sPodClient: podClient,
		onCreate: func(spec k8sdriver.RuntimePodSpec, uid string) {
			slotID := spec.Labels[k8sdriver.LabelSlotID]
			var instID, bootGen string
			initialReady := false
			for _, c := range spec.Containers {
				if c.Name == "supervisor" {
					instID = c.Env["SANDBOX_INSTANCE_ID"]
					bootGen = c.Env["SANDBOX_BOOT_GENERATION"]
					for _, a := range c.Args {
						if a == "--initial-ready=true" {
							initialReady = true
						}
					}
				}
			}
			startSupervisorFor(slotID, uid, instID, bootGen, initialReady)
		},
	}

	drv2, err := k8sdriver.NewDriver(k8sdriver.Config{
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-1",
		Client:       hookedClient,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor", "kata-clh"},
		},
	})
	if err != nil {
		t.Fatalf("k8sdriver.NewDriver(2): %v", err)
	}
	exec2, err := k8sdriver.NewRuntimePodExecutor(k8sdriver.RuntimePodExecutorConfig{
		Driver:                drv2,
		Keys:                  keyRes,
		Scheme:                "http",
		RequireIdentityAnchor: true,
		EndpointAddress: func(ep k8sdriver.SupervisorEndpoint) string {
			supMu.Lock()
			srv := supSrvMap[ep.PodUID]
			supMu.Unlock()
			u, _ := url.Parse(srv.URL)
			return u.Host
		},
	})
	if err != nil {
		t.Fatalf("NewRuntimePodExecutor(2): %v", err)
	}

	rt, err := New(Config{
		Driver:        drv2,
		Executor:      exec2,
		Secrets:       secrets,
		DevRWBackends: backends,
		HostLookup: func(_ context.Context, _, _ string) (DevRWHostSlot, bool, error) {
			hostSlotMu.Lock()
			defer hostSlotMu.Unlock()
			if activeHost == nil {
				return DevRWHostSlot{}, false, nil
			}
			return *activeHost, true, nil
		},
		PollInterval: 5 * time.Millisecond,
		ReadyTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("k8sruntime.New: %v", err)
	}

	// 1. Allocate coding Peer Pod.
	codingRes, err := rt.Allocate(ctx, composable.AllocationRequest{
		TenantID:       "tenant-1",
		WorkspaceID:    "ws-k8s-1",
		SlotID:         "slot-coding-1",
		SlotGeneration: 1,
		Spec: composable.CapabilitySpec{
			ID:          composable.PresetCoding,
			Adapter:     composable.AdapterExec,
			Image:       "sandbox/coding:v1",
			MemoryBytes: 512 << 20,
			NanoCPUs:    1_000_000_000,
			SpecDigest:  "sha256:coding",
		},
	})
	if err != nil {
		t.Fatalf("Allocate(coding): %v", err)
	}
	codingData, err := DecodeRuntimeRef(codingRes.RuntimeRef)
	if err != nil || codingData.AttachmentMode != AttachmentPeerPod || codingData.PodUID == "" {
		t.Fatalf("unexpected coding RuntimeRef: %+v err=%v", codingData, err)
	}
	hostSlotMu.Lock()
	activeHost = &DevRWHostSlot{SlotID: "slot-coding-1", SlotGeneration: 1, RuntimeData: codingData}
	hostSlotMu.Unlock()

	// 2. Non-disruptive attach of vscode(control) -> launches co-located backend
	// WITHOUT creating a second Pod or rolling coding!
	podsBeforeIDE := len(hookedClient.pods)
	vscodeRes, err := rt.Allocate(ctx, composable.AllocationRequest{
		TenantID:       "tenant-1",
		WorkspaceID:    "ws-k8s-1",
		SlotID:         "slot-vscode-1",
		SlotGeneration: 2,
		AccessMode:     composable.AccessModeControl,
		Spec: composable.CapabilitySpec{
			ID:          composable.PresetVSCode,
			Adapter:     composable.AdapterWebVSCode,
			Image:       "sandbox/vscode:v1",
			MemoryBytes: 1 << 30,
			NanoCPUs:    1_000_000_000,
			SpecDigest:  "sha256:vscode",
		},
	})
	if err != nil {
		t.Fatalf("Allocate(vscode control): %v", err)
	}
	vscodeData, err := DecodeRuntimeRef(vscodeRes.RuntimeRef)
	if err != nil || vscodeData.AttachmentMode != AttachmentDevRWProcess || vscodeData.PodUID != codingData.PodUID {
		t.Fatalf("expected AttachmentDevRWProcess sharing coding PodUID, got %+v err=%v", vscodeData, err)
	}
	if len(hookedClient.pods) != podsBeforeIDE {
		t.Fatalf("expected zero extra Pods for dev-rw vscode attach, got %d vs %d", len(hookedClient.pods), podsBeforeIDE)
	}
	if backends.started["slot-vscode-1"] != "/run/sandbox/cap-slot-vscode-1.sock" {
		t.Fatalf("expected private UDS backend started, got %+v", backends.started)
	}

	// Detaching vscode(control) stops ONLY the backend and leaves coding Pod alive!
	if err := rt.DestroySlot(ctx, "slot-vscode-1", composable.DestroySlotRequest{RuntimeRef: vscodeRes.RuntimeRef}); err != nil {
		t.Fatalf("DestroySlot(vscode): %v", err)
	}
	if len(backends.stopped) != 1 || backends.stopped[0] != "slot-vscode-1" {
		t.Fatalf("expected backend stopped, got %v", backends.stopped)
	}
	if _, ok := hookedClient.pods[codingData.Namespace+"/"+codingData.PodName]; !ok {
		t.Fatal("detaching dev-rw vscode unexpectedly deleted the coding host Pod!")
	}

	// 3. Stateless read-only vscode(view) -> 0 containers, served by ViewFilesHandler!
	viewRes, err := rt.Allocate(ctx, composable.AllocationRequest{
		TenantID:       "tenant-1",
		WorkspaceID:    "ws-k8s-1",
		SlotID:         "slot-view-1",
		SlotGeneration: 3,
		AccessMode:     composable.AccessModeView,
		Spec: composable.CapabilitySpec{
			ID:          composable.PresetVSCode,
			Adapter:     composable.AdapterWebVSCode,
			Image:       "sandbox/vscode:v1",
			MemoryBytes: 512 << 20,
			NanoCPUs:    500_000_000,
			SpecDigest:  "sha256:vscode",
		},
	})
	if err != nil {
		t.Fatalf("Allocate(vscode view): %v", err)
	}
	viewData, _ := DecodeRuntimeRef(viewRes.RuntimeRef)
	if viewData.AttachmentMode != AttachmentExternalView || len(hookedClient.pods) != podsBeforeIDE {
		t.Fatalf("expected AttachmentExternalView with 0 extra Pods, got %+v pods=%d", viewData, len(hookedClient.pods))
	}

	viewBFF, err := NewViewFilesHandler(exec2, func(_ *http.Request) (ViewSessionTarget, error) {
		return ViewSessionTarget{
			TenantID:    "tenant-1",
			WorkspaceID: "ws-k8s-1",
			HostSlotID:  "slot-coding-1",
			HostSlotGen: 1,
		}, nil
	})
	if err != nil {
		t.Fatalf("NewViewFilesHandler: %v", err)
	}
	bffSrv := httptest.NewServer(viewBFF)
	defer bffSrv.Close()

	// POST/DELETE MUST fail closed with 405 Method Not Allowed.
	respPost, err := http.Post(bffSrv.URL+"/files/content?path=hello.txt", "text/plain", strings.NewReader("evil"))
	if err != nil {
		t.Fatalf("POST view BFF: %v", err)
	}
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST view BFF status = %d, want 405", respPost.StatusCode)
	}

	// GET /files/content reads workspace file over mutually authenticated supervisor RPC.
	respGet, err := http.Get(bffSrv.URL + "/files/content?path=hello.txt")
	if err != nil {
		t.Fatalf("GET view BFF: %v", err)
	}
	body, _ := io.ReadAll(respGet.Body)
	_ = respGet.Body.Close()
	if respGet.StatusCode != http.StatusOK || string(body) != "hello-from-k8s-pod" {
		t.Fatalf("GET view BFF = (%d, %q)", respGet.StatusCode, string(body))
	}
	respList, err := http.Get(bffSrv.URL + "/files/list")
	if err != nil {
		t.Fatalf("GET /files/list: %v", err)
	}
	listBody, _ := io.ReadAll(respList.Body)
	_ = respList.Body.Close()
	if respList.StatusCode != http.StatusOK || !strings.Contains(string(listBody), "hello.txt") {
		t.Fatalf("GET /files/list = (%d, %q)", respList.StatusCode, string(listBody))
	}
	respSearch, err := http.Get(bffSrv.URL + "/files/search?pattern=hello-from-k8s")
	if err != nil {
		t.Fatalf("GET /files/search: %v", err)
	}
	searchBody, _ := io.ReadAll(respSearch.Body)
	_ = respSearch.Body.Close()
	if respSearch.StatusCode != http.StatusOK || !strings.Contains(string(searchBody), "hello.txt") {
		t.Fatalf("GET /files/search = (%d, %q)", respSearch.StatusCode, string(searchBody))
	}

	// 4. Tier-2 ExtensionRuntime install & remove over supervisor without Pod restart!
	digest, err := rt.InstallExtension(ctx, "slot-coding-1", codingRes.RuntimeRef, composable.ExtensionBundleSpec{
		Name:       "my-bundle",
		Version:    "1.0.0",
		Provenance: "registry:internal/my-bundle",
		Files: []composable.ExtensionBundleFile{
			{Path: "run.sh", Executable: true, Content: []byte("#!/bin/sh\necho bundle\n")},
		},
	})
	if err != nil || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("InstallExtension = (%q, %v)", digest, err)
	}
	if err := rt.RemoveExtension(ctx, "slot-coding-1", codingRes.RuntimeRef, "my-bundle"); err != nil {
		t.Fatalf("RemoveExtension: %v", err)
	}

	// 5. SlotPrepared workspace-bound pre-warming -> StateRestoreReady -> PromotePreparedSlot -> StateReady!
	prepRes, err := rt.PrepareWorkspaceSlot(ctx, composable.AllocationRequest{
		TenantID:       "tenant-1",
		WorkspaceID:    "ws-k8s-1",
		SlotID:         "slot-prep-1",
		SlotGeneration: 1,
		Spec: composable.CapabilitySpec{
			ID:          composable.PresetCoding,
			Adapter:     composable.AdapterExec,
			Image:       "sandbox/coding:v1",
			MemoryBytes: 512 << 20,
			NanoCPUs:    1_000_000_000,
			SpecDigest:  "sha256:coding",
		},
	})
	if err != nil {
		t.Fatalf("PrepareWorkspaceSlot: %v", err)
	}
	prepData, _ := DecodeRuntimeRef(prepRes.RuntimeRef)
	if !prepData.Prepared || prepData.PodUID == "" {
		t.Fatalf("expected Prepared=true, got %+v", prepData)
	}
	// Mark kubelet Ready once supervisor enters StateReady (simulating kubelet /readyz probe).
	go func() {
		supMu.Lock()
		sup := supMap[prepData.PodUID]
		supMu.Unlock()
		for i := 0; i < 100; i++ {
			if sup.Probes().State() == podboot.StateReady {
				hookedClient.SetPodReady(prepData.Namespace, prepData.PodName, true)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	promotedRef, err := rt.PromotePreparedSlot(ctx, prepRes.RuntimeRef, 1, 0, 0)
	if err != nil {
		t.Fatalf("PromotePreparedSlot: %v", err)
	}
	promotedData, _ := DecodeRuntimeRef(promotedRef)
	if promotedData.Prepared {
		t.Fatal("expected Prepared=false after promotion")
	}

	// 6. Atomic DeleteSlotPodWithUID refuses stale UID (cannot delete a recreated Pod with same name).
	if err := drv2.DeleteSlotPodWithUID(ctx, "tenant-1", "ws-k8s-1", "slot-prep-1", "uid-stale-wrong"); !errors.Is(err, k8sdriver.ErrPodUIDMismatch) {
		t.Fatalf("expected ErrPodUIDMismatch on stale UID delete, got %v", err)
	}
	if err := rt.DestroySlot(ctx, "slot-prep-1", composable.DestroySlotRequest{RuntimeRef: promotedRef}); err != nil {
		t.Fatalf("DestroySlot(slot-prep-1): %v", err)
	}

	// 7. Degraded cluster inventory fails closed on ListLiveSlots.
	hookedClient.mu.Lock()
	hookedClient.degradedList = true
	hookedClient.mu.Unlock()
	if _, err := rt.ListLiveSlots(ctx); err == nil {
		t.Fatal("expected ListLiveSlots to fail closed when cluster inventory is degraded")
	}

	// 8. ViewFilesHandler rejects int64 overflow ranges cleanly without overflowing (H-6).
	respOverflow, err := http.Get(bffSrv.URL + "/files/content?path=hello.txt&start=0&end=9223372036854775807")
	if err != nil {
		t.Fatalf("GET overflow end: %v", err)
	}
	_ = respOverflow.Body.Close()
	if respOverflow.StatusCode != http.StatusBadRequest {
		t.Fatalf("overflow end status = %d, want 400", respOverflow.StatusCode)
	}
}

func TestK8sRuntimeRecoveryPreservesReadyPodFailClosesTransientAPIErrorsAndBlocksHostDetach(t *testing.T) {
	ctx := context.Background()
	podClient := newFakeK8sPodClient()
	drv, err := k8sdriver.NewDriver(k8sdriver.Config{
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-rec",
		Client:       podClient,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor"},
		},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}
	secrets := &fakeSecretProv{}
	store, err := composable.OpenStore(filepath.Join(t.TempDir(), "k8s-state.json"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	var rt *Runtime
	rt, err = New(Config{
		Driver:  drv,
		Secrets: secrets,
		HostLookup: func(_ context.Context, tenantID, workspaceID string) (DevRWHostSlot, bool, error) {
			ws, ok := store.GetWorkspaceExact(tenantID, workspaceID)
			if !ok {
				return DevRWHostSlot{}, false, nil
			}
			sl, exists := ws.Slots[composable.PresetCoding]
			if !exists || sl.State != composable.SlotReady || sl.RuntimeRef == nil {
				return DevRWHostSlot{}, false, nil
			}
			d, decErr := DecodeRuntimeRef(sl.RuntimeRef)
			if decErr != nil {
				return DevRWHostSlot{}, false, decErr
			}
			return DevRWHostSlot{SlotID: sl.SlotID, SlotGeneration: sl.SlotGeneration, RuntimeData: d}, true, nil
		},
		PollInterval: 5 * time.Millisecond,
		ReadyTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("k8sruntime.New: %v", err)
	}

	boolTrue := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetCoding: {Enabled: &boolTrue},
			composable.PresetVSCode: {Enabled: &boolTrue},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStore(store),
		composable.WithRichAllocator(rt),
		composable.WithRuntimeReconciler(rt),
		composable.WithRequireRecovery(true),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("initial Recover: %v", err)
	}

	ws, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-k8s-rec",
		TenantID:     "tenant-rec",
		OwnerSubject: "alice",
		Capabilities: []composable.Capability{composable.PresetCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	codingSlot := ws.Slots[composable.PresetCoding]

	// 1. Re-running Manager.Recover(ctx) MUST preserve the healthy Ready K8s Pod (C01)!
	if err := mgr.Recover(ctx); err != nil {
		t.Fatalf("Recover with healthy K8s Pod failed: %v", err)
	}
	snap, err := mgr.SnapshotForTenant("tenant-rec", ws.ID)
	if err != nil {
		t.Fatalf("SnapshotForTenant after Recover: %v", err)
	}
	if got := snap.Slots[composable.PresetCoding]; got.SlotID != codingSlot.SlotID || got.State != composable.SlotReady {
		t.Fatalf("healthy K8s coding slot was NOT preserved on Recover: %+v", got)
	}
	if len(podClient.deletedUIDs) != 0 {
		t.Fatalf("expected 0 deleted Pods on healthy Recover, got %v", podClient.deletedUIDs)
	}

	// 2. Attach vscode(view) referencing coding via HostSlotID -> detaching coding MUST fail with ErrWorkspaceBusy (H05)!
	if _, err := mgr.AttachSlotWithAccessMode(ctx, "tenant-rec", ws.ID, ws.Generation, composable.PresetVSCode, composable.AccessModeView); err != nil {
		t.Fatalf("AttachSlot(vscode view): %v", err)
	}
	if err := mgr.DetachSlotForTenant(ctx, "tenant-rec", ws.ID, ws.Generation, composable.PresetCoding); !errors.Is(err, composable.ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy when detaching coding host with active vscode(view), got %v", err)
	}
	if err := mgr.DetachSlotForTenant(ctx, "tenant-rec", ws.ID, ws.Generation, composable.PresetVSCode); err != nil {
		t.Fatalf("DetachSlot(vscode view): %v", err)
	}

	// 3. Transient K8s API error during Recover MUST mark SlotOutcomeUnknown and NOT delete the healthy Pod (C-2)!
	podClient.mu.Lock()
	podClient.transientGet = errors.New("apiserver temporary 503")
	podClient.mu.Unlock()
	if err := mgr.Recover(ctx); err == nil {
		t.Fatal("expected Recover to fail closed on transient K8s API error")
	}
	if len(podClient.deletedUIDs) != 0 {
		t.Fatalf("transient K8s API error unexpectedly deleted healthy Pod! deleted=%v", podClient.deletedUIDs)
	}
	persisted, ok := store.GetWorkspaceExact("tenant-rec", ws.ID)
	if !ok || persisted.Slots[composable.PresetCoding].State != composable.SlotOutcomeUnknown {
		t.Fatalf("expected SlotOutcomeUnknown on transient API error, got %+v", persisted)
	}
	podClient.mu.Lock()
	podClient.transientGet = nil
	podClient.mu.Unlock()

	// 4. DestroySlot on already-deleted Pod (ErrPodNotFound) succeeds idempotently (C-3)!
	codingRef := persisted.Slots[composable.PresetCoding].RuntimeRef
	codingData, _ := DecodeRuntimeRef(codingRef)
	_ = podClient.DeletePod(ctx, codingData.Namespace, codingData.PodName)
	if err := rt.DestroySlot(ctx, codingSlot.SlotID, composable.DestroySlotRequest{RuntimeRef: codingRef}); err != nil {
		t.Fatalf("DestroySlot on already-absent Pod should succeed idempotently, got %v", err)
	}
}

func TestK8sRuntimeRefLoaderErrorFailsClosedAcrossDestroyInspectAndList(t *testing.T) {
	ctx := context.Background()
	podClient := newFakeK8sPodClient()
	drv, err := k8sdriver.NewDriver(k8sdriver.Config{
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-ref-err",
		Client:       podClient,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor"},
		},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}

	dbErr := errors.New("postgres connection refused")
	type ctxKey struct{}
	var seenCtxVal any
	rt, err := New(Config{
		Driver:  drv,
		Secrets: &fakeSecretProv{},
		RefLoader: func(loadCtx context.Context, _ string) (*composable.RuntimeRef, bool, error) {
			seenCtxVal = loadCtx.Value(ctxKey{})
			return nil, false, dbErr
		},
	})
	if err != nil {
		t.Fatalf("k8sruntime.New: %v", err)
	}

	taggedCtx := context.WithValue(ctx, ctxKey{}, "trace-123")
	if err := rt.DestroySlot(taggedCtx, "slot-db-down", composable.DestroySlotRequest{}); !errors.Is(err, dbErr) {
		t.Fatalf("DestroySlot during RefLoader error = %v, want %v", err, dbErr)
	}
	if seenCtxVal != "trace-123" {
		t.Fatalf("RefLoader did not receive caller context, got %v", seenCtxVal)
	}
	if _, err := rt.InspectLiveSlot(taggedCtx, "slot-db-down"); !errors.Is(err, dbErr) {
		t.Fatalf("InspectLiveSlot during RefLoader error = %v, want %v", err, dbErr)
	}

	// Place a live managed Pod not in local cache; ListLiveSlots must fail closed when RefLoader errors.
	podClient.mu.Lock()
	podClient.pods["sandbox-prod/pod-unhydrated"] = k8sdriver.PodStatus{
		UID:       "uid-live-1",
		Name:      "pod-unhydrated",
		Namespace: "sandbox-prod",
		Phase:     "Running",
		Labels: map[string]string{
			k8sdriver.LabelControllerID:   "ctrl-ref-err",
			k8sdriver.LabelSlotID:         "slot-unhydrated",
			k8sdriver.LabelSlotGeneration: "1",
			k8sdriver.LabelCapabilityID:   "coding",
		},
	}
	podClient.mu.Unlock()
	if _, err := rt.ListLiveSlots(taggedCtx); !errors.Is(err, dbErr) {
		t.Fatalf("ListLiveSlots during RefLoader error = %v, want %v", err, dbErr)
	}

	// Genuine absence (nil, false, nil) still allows idempotent DestroySlot.
	rt.SetRefLoader(func(_ context.Context, _ string) (*composable.RuntimeRef, bool, error) {
		return nil, false, nil
	})
	if err := rt.DestroySlot(ctx, "slot-truly-absent", composable.DestroySlotRequest{}); err != nil {
		t.Fatalf("DestroySlot for genuinely absent slot = %v, want nil", err)
	}
}

type supervisorHookedPodClient struct {
	*fakeK8sPodClient
	onCreate func(spec k8sdriver.RuntimePodSpec, uid string)
}

func (c *supervisorHookedPodClient) CreateRuntimePodWithUID(ctx context.Context, spec k8sdriver.RuntimePodSpec) (string, error) {
	uid, err := c.fakeK8sPodClient.CreateRuntimePodWithUID(ctx, spec)
	if err != nil {
		return "", err
	}
	if c.onCreate != nil {
		c.onCreate(spec, uid)
	}
	return uid, nil
}
