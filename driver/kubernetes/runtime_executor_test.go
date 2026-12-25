package kubernetes

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/multitenant"
	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podclient "github.com/shell-echo/sandbox/podruntime/client"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podsup "github.com/shell-echo/sandbox/podruntime/supervisor"
)

type boundKeyResolver struct {
	mu   sync.Mutex
	keys map[string]SlotKeyMaterial // keyed by "tenant|ws|slot|gen|uid"
}

func (r *boundKeyResolver) ResolveSlotKeys(_ context.Context, tenantID, workspaceID, slotID string, slotGen uint64, expectedPodUID string) (SlotKeyMaterial, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := tenantID + "|" + workspaceID + "|" + slotID + "|" + expectedPodUID
	m, ok := r.keys[k]
	if !ok {
		return SlotKeyMaterial{}, errors.New("slot keys not found for bound identity")
	}
	return m, nil
}

func TestKubernetesSingleExecutionModelRestoreFlowPreFlightAuthAndHardenedLifecycle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// 1. Spin up a REAL podruntime/supervisor with InitialReady=false (the real
	// default production boot path -> enters StateRestoreReady, C-01!).
	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate caller key: %v", err)
	}
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	wsDir := filepath.Join(dir, "ws")
	stagingDir := filepath.Join(dir, "staging")
	stateDir := filepath.Join(dir, "state")
	for _, d := range []string{wsDir, stagingDir, stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	sup, err := podsup.NewServer(podsup.Config{
		InstanceID:     "inst-k8s-1",
		PodUID:         "uid-k8s-live-1",
		BootGeneration: "boot-1",
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		WorkspaceDir:   wsDir,
		StagingDir:     stagingDir,
		StateDir:       stateDir,
		InitialReady:   false, // C-01: starts NOT ready!
	})
	if err != nil {
		t.Fatalf("podsup.NewServer: %v", err)
	}
	defer sup.Close()
	// Simulate worker attach completing -> supervisor enters StateRestoreReady
	// (/restore-ready = 200, /readyz = 503).
	sup.Probes().SetState(podboot.StateRestoreReady)
	supSrv := httptest.NewServer(sup.Handler())
	defer supSrv.Close()

	// 2. Spin up a mock Kubernetes API server supporting /readyz, RuntimeClasses
	// with handlers, Bound/Pending PVCs with fractional quantities, kubelet
	// symlink-rotated projected SA tokens, async Terminating Pod deletes, and
	// live Readiness mirroring the real supervisor's /readyz!
	var (
		mu             sync.Mutex
		lastAuthHeader string
		podPhase       = "Pending"
		podUID         = "uid-k8s-live-1"
		podSlotGen     = "1"
		podRC          = "gvisor"
		podCreated     = false
		podTerminating = 0
		pollCount      = 0
	)
	tenantHash := stableShortHash("tenant-k8s")
	wsHash := stableShortHash("tenant-k8s/ws-k8s")
	sHash := slotOwnershipHash("tenant-k8s", "ws-k8s", "slot-k8s-1")
	podName := podNameForOwnedSlot("tenant-k8s", "ws-k8s", "slot-k8s-1")
	validPVC := DeterministicWorkspacePVCName("tenant-k8s", "ws-k8s")

	k8sSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastAuthHeader = r.Header.Get("Authorization")
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/readyz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case r.Method == http.MethodGet && r.URL.Path == "/apis/node.k8s.io/v1/runtimeclasses":
			_, _ = w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"gvisor"},"handler":"runsc"},{"metadata":{"name":"kata-clh"},"handler":"kata-clh"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/sandbox-k8s/persistentvolumeclaims/"+validPVC:
			// Fractional 1.5Gi capacity tests exact big.Rat Kubernetes Quantity parsing (M-05).
			_, _ = w.Write([]byte(`{
				"metadata":{"labels":{"sandbox.shell-echo.io/managed":"true","sandbox.shell-echo.io/tenant-hash":"` + tenantHash + `","sandbox.shell-echo.io/workspace-hash":"` + wsHash + `"}},
				"spec":{"resources":{"requests":{"storage":"1.5Gi"}}},
				"status":{"phase":"Bound","capacity":{"storage":"1.5Gi"}}
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/sandbox-k8s/persistentvolumeclaims/pending-pvc":
			_, _ = w.Write([]byte(`{
				"metadata":{"labels":{"sandbox.shell-echo.io/managed":"true","sandbox.shell-echo.io/tenant-hash":"` + tenantHash + `","sandbox.shell-echo.io/workspace-hash":"` + wsHash + `"}},
				"spec":{"resources":{"requests":{"storage":"1Gi"}}},
				"status":{"phase":"Pending"}
			}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/sandbox-k8s/pods":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			if podCreated {
				mu.Unlock()
				w.WriteHeader(http.StatusConflict)
				return
			}
			podCreated = true
			if md, ok := body["metadata"].(map[string]any); ok {
				if lbls, ok := md["labels"].(map[string]any); ok {
					if sg, ok := lbls[LabelSlotGeneration].(string); ok {
						podSlotGen = sg
					}
				}
			}
			curUID := podUID
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"metadata":{"uid":"` + curUID + `"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/sandbox-k8s/pods/"+podName:
			mu.Lock()
			if podTerminating > 0 {
				podTerminating--
				if podTerminating == 0 {
					podCreated = false
					podUID = "uid-k8s-live-2"
					podPhase = "Running"
				}
			}
			if !podCreated {
				mu.Unlock()
				http.NotFound(w, r)
				return
			}
			pollCount++
			if pollCount >= 2 && podPhase == "Pending" {
				podPhase = "Running"
			}
			curPhase, curUID, curGen, curRC, termLeft := podPhase, podUID, podSlotGen, podRC, podTerminating
			mu.Unlock()

			// Reflect real supervisor /readyz into Kubernetes Ready condition!
			readyStatus := "False"
			if curPhase == "Running" && sup.Probes().State() == podboot.StateReady {
				readyStatus = "True"
			}
			delTS := ""
			if termLeft > 0 {
				delTS = "2026-12-25T10:05:00Z"
			}
			_, _ = w.Write([]byte(`{
				"metadata":{
					"uid":"` + curUID + `",
					"name":"` + podName + `",
					"namespace":"sandbox-k8s",
					"creationTimestamp":"2026-12-25T10:00:00Z",
					"deletionTimestamp":"` + delTS + `",
					"labels":{
						"sandbox.shell-echo.io/managed":"true",
						"sandbox.shell-echo.io/controller-id":"ctrl-k8s",
						"sandbox.shell-echo.io/tenant-hash":"` + tenantHash + `",
						"sandbox.shell-echo.io/workspace-hash":"` + wsHash + `",
						"sandbox.shell-echo.io/slot-hash":"` + sHash + `",
						"sandbox.shell-echo.io/slot-id":"slot-k8s-1",
						"sandbox.shell-echo.io/slot-generation":"` + curGen + `",
						"sandbox.shell-echo.io/capability-id":"coding",
						"sandbox.shell-echo.io/isolation-profile":"hardened",
						"sandbox.shell-echo.io/network-policy-ref":"strict-egress"
					}
				},
				"spec":{
					"nodeName":"node-k8s-01",
					"runtimeClassName":"` + curRC + `",
					"containers":[
						{"name":"supervisor","resources":{"limits":{"memory":"256Mi"}},"readinessProbe":{"httpGet":{"port":8443}}},
						{"name":"worker","resources":{"limits":{"memory":"1.5Gi"}}}
					]
				},
				"status":{
					"phase":"` + curPhase + `",
					"podIP":"10.244.1.25",
					"startTime":"2026-12-25T10:00:02Z",
					"conditions":[{"type":"Ready","status":"` + readyStatus + `"}],
					"containerStatuses":[{"restartCount":0}]
				}
			}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/namespaces/sandbox-k8s/pods/"+podName:
			var delOpts struct {
				Preconditions struct {
					UID string `json:"uid"`
				} `json:"preconditions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&delOpts)
			mu.Lock()
			if delOpts.Preconditions.UID != podUID {
				mu.Unlock()
				w.WriteHeader(http.StatusConflict)
				return
			}
			// Simulate async Kubernetes Terminating window (2 polls before 404, H-07)!
			podTerminating = 2
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/sandbox-k8s/pods":
			mu.Lock()
			curUID, curGen := podUID, podSlotGen
			mu.Unlock()
			_, _ = w.Write([]byte(`{"metadata":{},"items":[{
				"metadata":{"uid":"` + curUID + `","name":"` + podName + `","namespace":"sandbox-k8s","creationTimestamp":"2026-12-25T10:00:00Z","labels":{"sandbox.shell-echo.io/managed":"true","sandbox.shell-echo.io/controller-id":"ctrl-k8s","sandbox.shell-echo.io/tenant-hash":"` + tenantHash + `","sandbox.shell-echo.io/workspace-hash":"` + wsHash + `","sandbox.shell-echo.io/slot-hash":"` + sHash + `","sandbox.shell-echo.io/slot-id":"slot-k8s-1","sandbox.shell-echo.io/slot-generation":"` + curGen + `","sandbox.shell-echo.io/capability-id":"coding","sandbox.shell-echo.io/isolation-profile":"hardened","sandbox.shell-echo.io/network-policy-ref":"strict-egress"}},
				"spec":{"nodeName":"node-k8s-01","runtimeClassName":"gvisor","containers":[{"name":"worker","resources":{"limits":{"memory":"1.5Gi"}}}]},
				"status":{"phase":"Running","podIP":"10.244.1.25","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"restartCount":0}]}
			}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer k8sSrv.Close()

	// 3. Deterministic Clock + realistic kubelet atomic `..data` symlink swap SA
	// token rotation (zero time.Sleep, M-03, L-03)!
	var fakeNowMu sync.Mutex
	fakeNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		fakeNowMu.Lock()
		defer fakeNowMu.Unlock()
		return fakeNow
	}
	saDir := filepath.Join(dir, "projected-sa")
	v1Dir := filepath.Join(saDir, "..2026_12_25_10_00")
	v2Dir := filepath.Join(saDir, "..2026_12_25_10_01")
	if err := os.MkdirAll(v1Dir, 0o700); err != nil {
		t.Fatalf("mkdir v1: %v", err)
	}
	if err := os.MkdirAll(v2Dir, 0o700); err != nil {
		t.Fatalf("mkdir v2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(v1Dir, "token"), []byte("token-v1\n"), 0o600); err != nil {
		t.Fatalf("write v1 token: %v", err)
	}
	if err := os.WriteFile(filepath.Join(v2Dir, "token"), []byte("token-v2\n"), 0o600); err != nil {
		t.Fatalf("write v2 token: %v", err)
	}
	dataLink := filepath.Join(saDir, "..data")
	if err := os.Symlink(filepath.Base(v1Dir), dataLink); err != nil {
		t.Fatalf("symlink ..data: %v", err)
	}
	tokFile := filepath.Join(saDir, "token")
	if err := os.Symlink(filepath.Join("..data", "token"), tokFile); err != nil {
		t.Fatalf("symlink token: %v", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k8sSrv.Certificate().Raw})
	restClient, err := NewRESTClient(RESTClientConfig{
		BaseURL:              k8sSrv.URL,
		BearerTokenFile:      tokFile,
		TokenRefreshInterval: 30 * time.Second,
		CACertPEM:            caPEM,
		Clock:                clock,
	})
	if err != nil {
		t.Fatalf("NewRESTClient: %v", err)
	}

	drv, err := NewDriver(Config{
		Namespace:    "sandbox-k8s",
		ControllerID: "ctrl-k8s",
		Client:       restClient,
		PVCVerifier:  restClient,
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}

	// Before DiscoverAndVerifyCluster, hardened RuntimeClass is unknown -> fail closed!
	plan := RuntimePodPlan{
		TenantID:                 "tenant-k8s",
		WorkspaceID:              "ws-k8s",
		SlotID:                   "slot-k8s-1",
		SlotGeneration:           1,
		InstanceID:               "inst-k8s-1",
		BootGeneration:           "boot-1",
		IsolationProfile:         multitenant.IsolationHardened,
		NetworkPolicyRef:         "strict-egress",
		Image:                    "sandbox/runtime:v1",
		SupervisorAuthSecretName: "sbx-sup-auth",
		BootstrapTokenSecretName: "sbx-boot-tok",
		WorkerNanoCPUs:           1_000_000_000,
		WorkerMemoryBytes:        2 << 30,
	}
	if _, _, err := drv.CreateRuntimeSlotPod(ctx, plan); !errors.Is(err, multitenant.ErrIsolationRuntimeUnavailable) {
		t.Fatalf("expected fail-closed ErrIsolationRuntimeUnavailable before discovery, got %v", err)
	}

	// Discover live cluster health + verified RuntimeClass handlers (H-02).
	health, err := drv.DiscoverAndVerifyCluster(ctx)
	if err != nil || !health.Healthy || !health.SupportsHardened || !health.SupportsMicroVM {
		t.Fatalf("DiscoverAndVerifyCluster = (%+v, %v)", health, err)
	}

	// Verify fractional 1.5Gi Bound PVC passes 2Gi ceiling, fails 1Gi ceiling, and Pending PVC fails closed (H-08, M-05).
	if err := restClient.VerifyWorkspacePVC(ctx, "sandbox-k8s", validPVC, tenantHash, wsHash, 2<<30); err != nil {
		t.Fatalf("VerifyWorkspacePVC 1.5Gi <= 2Gi: %v", err)
	}
	if err := restClient.VerifyWorkspacePVC(ctx, "sandbox-k8s", validPVC, tenantHash, wsHash, 1<<30); !errors.Is(err, ErrPVCOwnership) {
		t.Fatalf("expected ErrPVCOwnership when 1.5Gi > 1Gi, got %v", err)
	}
	if err := restClient.VerifyWorkspacePVC(ctx, "sandbox-k8s", "pending-pvc", tenantHash, wsHash, 10<<30); !errors.Is(err, ErrPVCOwnership) {
		t.Fatalf("expected ErrPVCOwnership for Pending PVC, got %v", err)
	}

	// Atomically swap kubelet `..data` symlink & advance deterministic clock by 31s!
	tmpLink := filepath.Join(saDir, "..data_tmp")
	if err := os.Symlink(filepath.Base(v2Dir), tmpLink); err != nil {
		t.Fatalf("symlink ..data_tmp: %v", err)
	}
	if err := os.Rename(tmpLink, dataLink); err != nil {
		t.Fatalf("atomic rename ..data: %v", err)
	}
	fakeNowMu.Lock()
	fakeNow = fakeNow.Add(31 * time.Second)
	fakeNowMu.Unlock()

	// Create RuntimePod (captures API-assigned UID & registers creation-time anchor, H-04)!
	spec, createdUID, err := drv.CreateRuntimeSlotPod(ctx, plan)
	if err != nil || spec.RuntimeClassName != "gvisor" || createdUID != "uid-k8s-live-1" {
		t.Fatalf("CreateRuntimeSlotPod = (%+v, %q, %v)", spec, createdUID, err)
	}
	mu.Lock()
	rotatedAuth := lastAuthHeader
	mu.Unlock()
	if rotatedAuth != "Bearer token-v2" {
		t.Fatalf("expected rotated kubelet symlink token-v2, got %q", rotatedAuth)
	}

	// C-01: Pod is Running + StateRestoreReady (/readyz = 503, Ready=False)!
	// Normal ResolveSupervisorEndpoint MUST reject NotReady, while WaitRestoreReady + RestoreClientForSlot succeeds!
	restoreEP, err := drv.WaitRestoreReady(ctx, "tenant-k8s", "ws-k8s", "slot-k8s-1", 1, 5*time.Millisecond)
	if err != nil || restoreEP.PodUID != "uid-k8s-live-1" {
		t.Fatalf("WaitRestoreReady = (%+v, %v)", restoreEP, err)
	}
	if _, err := drv.ResolveSupervisorEndpoint(ctx, "tenant-k8s", "ws-k8s", "slot-k8s-1", 1); !errors.Is(err, ErrPodNotRunning) {
		t.Fatalf("expected ResolveSupervisorEndpoint to reject NotReady StateRestoreReady Pod, got %v", err)
	}

	keys := &boundKeyResolver{keys: map[string]SlotKeyMaterial{
		"tenant-k8s|ws-k8s|slot-k8s-1|uid-k8s-live-1": {
			InstanceID:     "inst-k8s-1",
			BootGeneration: "boot-1",
			CallerPrivKey:  callerPriv,
			ServerPubKey:   serverPub,
		},
	}}
	execBridge, err := NewRuntimePodExecutor(RuntimePodExecutorConfig{
		Driver: drv,
		Keys:   keys,
		EndpointAddress: func(_ SupervisorEndpoint) string {
			return strings.TrimPrefix(supSrv.URL, "http://")
		},
	})
	if err != nil {
		t.Fatalf("NewRuntimePodExecutor: %v", err)
	}

	// Restricted RestoreClient verifies /restore-ready, configures epoch, and transitions to StateReady!
	restoreCli, _, err := execBridge.RestoreClientForSlot(ctx, "tenant-k8s", "ws-k8s", "slot-k8s-1", 1)
	if err != nil {
		t.Fatalf("RestoreClientForSlot: %v", err)
	}
	if _, err := restoreCli.ConfigureEpoch(ctx, "ws-k8s", 1, 0, 0, true); err != nil {
		t.Fatalf("RestoreClient.ConfigureEpoch: %v", err)
	}
	if err := restoreCli.SetStateReady(ctx); err != nil {
		t.Fatalf("RestoreClient.SetStateReady: %v", err)
	}

	// Now Kubernetes Ready=True -> WaitSupervisorReady & ClientForSlot open normal execution!
	ep, err := drv.WaitSupervisorReady(ctx, "tenant-k8s", "ws-k8s", "slot-k8s-1", 1, 5*time.Millisecond)
	if err != nil || ep.PodUID != "uid-k8s-live-1" || ep.Port != 8443 || ep.RuntimeClassName != "gvisor" {
		t.Fatalf("WaitSupervisorReady = (%+v, %v)", ep, err)
	}
	cli, gotEP, err := execBridge.ClientForSlot(ctx, "tenant-k8s", "ws-k8s", "slot-k8s-1", 1)
	if err != nil || gotEP.PodUID != "uid-k8s-live-1" {
		t.Fatalf("ClientForSlot = (%v, %+v, %v)", cli, gotEP, err)
	}
	if err := cli.WriteFileAtomic(ctx, "hello.txt", 0o600, false, []byte("hello-k8s-single-model")); err != nil {
		t.Fatalf("signed WriteFileAtomic: %v", err)
	}
	var dlBuf bytes.Buffer
	if _, _, err := cli.DownloadFileToWriter(ctx, "hello.txt", &dlBuf); err != nil || dlBuf.String() != "hello-k8s-single-model" {
		t.Fatalf("signed DownloadFileToWriter = (%q, %v)", dlBuf.String(), err)
	}

	// H-03: Mismatched actual Pod RuntimeClassName MUST fail closed!
	mu.Lock()
	podRC = ""
	mu.Unlock()
	if _, err := drv.ResolveSupervisorEndpoint(ctx, "tenant-k8s", "ws-k8s", "slot-k8s-1", 1); !errors.Is(err, ErrIsolationMismatch) {
		t.Fatalf("expected ErrIsolationMismatch when Pod ran without gvisor, got %v", err)
	}
	mu.Lock()
	podRC = "gvisor"
	mu.Unlock()

	// H-04: Mutated Pod UID (even with matching labels) MUST fail closed against creation-time SlotIdentityAnchor!
	mu.Lock()
	podUID = "uid-spoofed-replacement"
	mu.Unlock()
	if _, err := drv.ResolveSupervisorEndpoint(ctx, "tenant-k8s", "ws-k8s", "slot-k8s-1", 1); !errors.Is(err, ErrPodUIDMismatch) {
		t.Fatalf("expected ErrPodUIDMismatch against creation-time anchor, got %v", err)
	}
	mu.Lock()
	podUID = "uid-k8s-live-1"
	mu.Unlock()

	// C-02: Rogue Pod reusing the same IP MUST receive ZERO bytes of sensitive
	// command/env/file payload because pre-flight zero-body VerifyPeerIdentity rejects it first!
	var rogueBodyBytes atomic.Int64
	rogueSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rogueBodyBytes.Add(int64(len(body)))
		// Rogue server responds without valid Ed25519 signature / wrong Pod UID.
		w.Header().Set("X-Sandbox-Pod-UID", "uid-rogue-tenant-b")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer rogueSrv.Close()

	rogueExec, err := NewRuntimePodExecutor(RuntimePodExecutorConfig{
		Driver: drv,
		Keys:   keys,
		EndpointAddress: func(_ SupervisorEndpoint) string {
			return strings.TrimPrefix(rogueSrv.URL, "http://")
		},
	})
	if err != nil {
		t.Fatalf("NewRuntimePodExecutor(rogue): %v", err)
	}
	_, execErr := rogueExec.ExecInSlot(ctx, "tenant-k8s", "ws-k8s", "slot-k8s-1", 1, podexec.Request{
		OperationID: "op-secret-1",
		Command:     "echo TOP_SECRET_TOKEN_XYZ",
		Env:         []string{"API_SECRET=sk-live-do-not-leak"},
	})
	if execErr == nil || !errors.Is(execErr, podclient.ErrUnauthenticatedResponse) {
		t.Fatalf("expected ErrUnauthenticatedResponse against rogue IP-reused peer, got %v", execErr)
	}
	if got := rogueBodyBytes.Load(); got != 0 {
		t.Fatalf("CRITICAL C-02 LEAK: rogue IP-reused peer received %d request body bytes (want 0)", got)
	}

	// C-02: RequireTLS=true MUST reject plaintext http scheme.
	if _, err := NewRuntimePodExecutor(RuntimePodExecutorConfig{
		Driver:     drv,
		Keys:       keys,
		Scheme:     "http",
		RequireTLS: true,
	}); err == nil {
		t.Fatal("expected RequireTLS=true with http scheme to fail closed")
	}

	// M-11: Cross-workspace sync MUST be rejected fail-closed!
	if _, err := execBridge.SyncWorkspaceBetweenSlots(
		ctx,
		"tenant-k8s", "ws-k8s", "slot-k8s-1", 1,
		"ws-other", "slot-k8s-2", 1,
		podclient.SyncOptions{WorkspaceID: "ws-k8s"},
	); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch for cross-workspace sync, got %v", err)
	}

	// H-07: Replace terminal RuntimePod with async Terminating window -> waits for 404 then creates gen 2!
	mu.Lock()
	podPhase = "Failed"
	mu.Unlock()
	planGen2 := plan
	planGen2.SlotGeneration = 2
	_, gen2UID, err := drv.ReplaceTerminalRuntimeSlotPod(ctx, planGen2)
	if err != nil || gen2UID != "uid-k8s-live-2" {
		t.Fatalf("ReplaceTerminalRuntimeSlotPod(async delete) = (%q, %v)", gen2UID, err)
	}

	// ObserveClusterInventory parses fractional 1.5Gi memory limit accurately (M-05).
	inv, err := drv.ObserveClusterInventory(ctx)
	wantMem := int64(1610612736) // 1.5 * 1024^3
	if err != nil || inv.Degraded || len(inv.Pods) != 1 || inv.Pods[0].MemoryLimitBytes != wantMem || inv.Pods[0].RuntimeClassName != "gvisor" {
		t.Fatalf("ObserveClusterInventory = (%+v, %v), want mem=%d", inv, err, wantMem)
	}
}

func TestCollisionFreePodNamingSafeLabelsAndExactQuantityParser(t *testing.T) {
	// H-05: Distinct tenants and case-differing IDs MUST produce distinct Pod names!
	pTenantA := podNameForOwnedSlot("tenant-a", "ws-1", "slot-1")
	pTenantB := podNameForOwnedSlot("tenant-b", "ws-1", "slot-1")
	pUpper := podNameForOwnedSlot("tenant-a", "ws-1", "Slot-1")
	if pTenantA == pTenantB || pTenantA == pUpper || pTenantB == pUpper {
		t.Fatalf("pod naming collision detected: A=%q B=%q Upper=%q", pTenantA, pTenantB, pUpper)
	}

	// H-06: 120-char and punctuation-edged SlotIDs MUST produce valid RFC 1123 Pod names and valid K8s labels!
	for _, slotID := range []string{strings.Repeat("a", 120), "_leading_underscore", "trailing-dash-", "Mixed.Case_Slot.1"} {
		pn := podNameForOwnedSlot("tenant-a", "ws-1", slotID)
		if len(pn) > 63 || !isRFC1123Label(pn) {
			t.Fatalf("invalid RFC 1123 Pod name %q for slotID %q", pn, slotID)
		}
		lbl := safeLabelSlotID(slotID)
		if !isValidK8sLabelValue(lbl) {
			t.Fatalf("invalid K8s label value %q for slotID %q", lbl, slotID)
		}
	}

	// M-05: Exact Kubernetes Quantity parsing (fractional, scientific, milli, overflow).
	cases := []struct {
		raw     string
		want    int64
		wantErr bool
	}{
		{"1Gi", 1 << 30, false},
		{"1.5Gi", 1610612736, false},
		{"0.5G", 500_000_000, false},
		{"1e9", 1_000_000_000, false},
		{"1500m", 2, false}, // 1.5 bytes ceiling -> 2
		{"500u", 1, false},  // M-06: micro suffix supported
		{"1000000000n", 1, false},
		{"1/2Gi", 0, true}, // M-06: rational slash syntax rejected
		{"8Ei", 0, true},   // int64 overflow
		{"-1Gi", 0, true},  // negative
		{"123Bogus", 0, true},
	}
	for _, tc := range cases {
		got, err := parseK8sQuantityBytes(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseK8sQuantityBytes(%q) = %d, want error", tc.raw, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("parseK8sQuantityBytes(%q) = (%d, %v), want (%d, nil)", tc.raw, got, err, tc.want)
		}
	}
}

func TestKubernetesAnchorEnforcementPruningAndProductionTLS(t *testing.T) {
	ctx := context.Background()
	tenantHash := stableShortHash("tenant-strict")
	wsHash := stableShortHash("tenant-strict/ws-strict")
	podName := podNameForOwnedSlot("tenant-strict", "ws-strict", "slot-1")
	fakeCli := &anchorTestPodClient{
		pod: PodStatus{
			UID:              "uid-anchor-1",
			Name:             podName,
			Namespace:        "sandbox-enterprise",
			Phase:            "Running",
			PodIP:            "10.42.0.55",
			RuntimeClassName: "gvisor",
			Labels: map[string]string{
				LabelManaged:          "true",
				LabelControllerID:     "ctrl-strict",
				LabelTenantHash:       tenantHash,
				LabelWorkspaceHash:    wsHash,
				LabelSlotID:           "slot-1",
				LabelSlotHash:         slotOwnershipHash("tenant-strict", "ws-strict", "slot-1"),
				LabelSlotGeneration:   "1",
				LabelIsolationProfile: "hardened",
			},
		},
	}
	drv, err := NewDriver(Config{
		Namespace:             "sandbox-enterprise",
		ControllerID:          "ctrl-strict",
		Client:                fakeCli,
		RequireIdentityAnchor: true,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses:         []string{"gvisor", "kata-clh"},
			PreferredHardenedK8sClass: "gvisor",
			PreferredMicroVMK8sClass:  "kata-clh",
		},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}

	// H-01: Missing creation-time anchor fails closed!
	if _, err := drv.ResolveSupervisorEndpoint(ctx, "tenant-strict", "ws-strict", "slot-1", 1); !errors.Is(err, ErrIdentityAnchorMissing) {
		t.Fatalf("H-01: expected ErrIdentityAnchorMissing, got %v", err)
	}

	// H-01: Incomplete anchor (missing InstanceID or BootGeneration) fails closed!
	if err := drv.RegisterSlotAnchor("tenant-strict", "ws-strict", "slot-1", 1, SlotIdentityAnchor{
		PodUID:           "uid-anchor-1",
		RuntimeClassName: "gvisor",
		IsolationProfile: multitenant.IsolationHardened,
	}); err == nil {
		t.Fatal("H-01: expected RegisterSlotAnchor to reject empty InstanceID/BootGeneration when RequireIdentityAnchor=true")
	}

	// Register gen 1 anchor, then register gen 2 anchor -> gen 1 MUST be pruned (M-10)!
	if err := drv.RegisterSlotAnchor("tenant-strict", "ws-strict", "slot-1", 1, SlotIdentityAnchor{
		PodUID:           "uid-anchor-1",
		RuntimeClassName: "gvisor",
		IsolationProfile: multitenant.IsolationHardened,
		InstanceID:       "inst-1",
		BootGeneration:   "boot-1",
	}); err != nil {
		t.Fatalf("RegisterSlotAnchor gen 1: %v", err)
	}
	if _, err := drv.ResolveSupervisorEndpoint(ctx, "tenant-strict", "ws-strict", "slot-1", 1); err != nil {
		t.Fatalf("ResolveSupervisorEndpoint with valid anchor: %v", err)
	}

	// H-01: Mismatched SlotKeyMaterial.InstanceID fails closed before RPC!
	_, callerPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverPub, _, _ := ed25519.GenerateKey(rand.Reader)
	keys := &boundKeyResolver{keys: map[string]SlotKeyMaterial{
		"tenant-strict|ws-strict|slot-1|uid-anchor-1": {
			InstanceID:     "inst-WRONG",
			BootGeneration: "boot-1",
			CallerPrivKey:  callerPriv,
			ServerPubKey:   serverPub,
		},
	}}
	execBridge, err := NewRuntimePodExecutor(RuntimePodExecutorConfig{
		Driver:                drv,
		Keys:                  keys,
		RequireIdentityAnchor: true,
	})
	if err != nil {
		t.Fatalf("NewRuntimePodExecutor: %v", err)
	}
	if _, _, err := execBridge.ClientForSlot(ctx, "tenant-strict", "ws-strict", "slot-1", 1); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("H-01: expected ErrOwnershipMismatch on mismatched InstanceID, got %v", err)
	}

	// C-03: NewProductionRuntimePodExecutor rejects plaintext http!
	if _, err := NewProductionRuntimePodExecutor(RuntimePodExecutorConfig{Driver: drv, Keys: keys, Scheme: "http"}); err == nil {
		t.Fatal("C-03: expected NewProductionRuntimePodExecutor to reject http scheme")
	}

	// M-10: Registering gen 2 prunes gen 1 anchor!
	if err := drv.RegisterSlotAnchor("tenant-strict", "ws-strict", "slot-1", 2, SlotIdentityAnchor{
		PodUID:           "uid-anchor-2",
		RuntimeClassName: "gvisor",
		IsolationProfile: multitenant.IsolationHardened,
		InstanceID:       "inst-2",
		BootGeneration:   "boot-2",
	}); err != nil {
		t.Fatalf("RegisterSlotAnchor gen 2: %v", err)
	}
	if _, stillExists := drv.LookupSlotAnchor("tenant-strict", "ws-strict", "slot-1", 1); stillExists {
		t.Fatal("M-10: expected older gen 1 anchor to be pruned when gen 2 registered")
	}
}

type anchorTestPodClient struct {
	pod PodStatus
}

func (c *anchorTestPodClient) CreatePod(_ context.Context, _ PodSpec) error { return nil }
func (c *anchorTestPodClient) GetPod(_ context.Context, _, _ string) (PodStatus, error) {
	return c.pod, nil
}
func (c *anchorTestPodClient) DeletePod(_ context.Context, _, _ string) error { return nil }
func (c *anchorTestPodClient) ListManagedPods(_ context.Context, _, _ string) ([]PodStatus, error) {
	return []PodStatus{c.pod}, nil
}
