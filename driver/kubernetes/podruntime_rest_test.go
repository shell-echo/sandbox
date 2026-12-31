package kubernetes

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shell-echo/sandbox/internal/multitenant"
)

func TestBuildRuntimePodSpecThreeContainersSecretsExtensionsAndRESTClient(t *testing.T) {
	var (
		mu               sync.Mutex
		gotCreatePayload map[string]any
		gotDeleteUID     string
		gotAuthHeader    string
	)

	wantPodName := podNameForOwnedSlot("tenant-1", "ws-1", "slot-rt-1")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuthHeader = r.Header.Get("Authorization")
		mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/sandbox-prod/pods":
			var parsed map[string]any
			_ = json.Unmarshal(body, &parsed)
			mu.Lock()
			gotCreatePayload = parsed
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"metadata":{"uid":"uid-k8s-1"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/sandbox-prod/pods/"+wantPodName:
			_, _ = w.Write([]byte(`{
				"metadata":{"uid":"uid-k8s-1","name":"` + wantPodName + `","namespace":"sandbox-prod","labels":{"sandbox.shell-echo.io/managed":"true","sandbox.shell-echo.io/controller-id":"ctrl-1"}},
				"spec":{"nodeName":"node-c"},
				"status":{"phase":"Running","podIP":"10.244.9.10","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"restartCount":0}]}
			}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/namespaces/sandbox-prod/pods/"+wantPodName:
			var delOpts struct {
				Preconditions struct {
					UID string `json:"uid"`
				} `json:"preconditions"`
			}
			_ = json.Unmarshal(body, &delOpts)
			mu.Lock()
			gotDeleteUID = delOpts.Preconditions.UID
			mu.Unlock()
			if delOpts.Preconditions.UID != "uid-k8s-1" {
				w.WriteHeader(http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/sandbox-prod/pods":
			if r.URL.Query().Get("continue") == "" {
				_, _ = w.Write([]byte(`{"metadata":{"continue":"page-2"},"items":[{"metadata":{"uid":"uid-k8s-1","name":"` + wantPodName + `","namespace":"sandbox-prod"},"spec":{"nodeName":"node-c"},"status":{"phase":"Running","podIP":"10.244.9.10"}}]}`))
			} else {
				_, _ = w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"uid":"uid-k8s-2","name":"sbx-slot-rt-2","namespace":"sandbox-prod"},"spec":{"nodeName":"node-d"},"status":{"phase":"Running","podIP":"10.244.9.11"}}]}`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Plaintext non-loopback HTTP with bearer token MUST fail closed (P1-17).
	if _, err := NewRESTClient(RESTClientConfig{
		BaseURL:     "http://kubernetes.default.svc",
		BearerToken: "secret-token",
	}); err == nil {
		t.Fatalf("expected plaintext non-loopback HTTP with bearer token to fail")
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	restClient, err := NewRESTClient(RESTClientConfig{
		BaseURL:     srv.URL,
		BearerToken: "sa-token-xyz",
		CACertPEM:   caPEM,
	})
	if err != nil {
		t.Fatalf("NewRESTClient: %v", err)
	}

	drv, err := NewDriver(Config{
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-1",
		Client:       restClient,
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor"},
		},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}

	spec, err := drv.BuildRuntimePodSpec(RuntimePodPlan{
		TenantID:                 "tenant-1",
		WorkspaceID:              "ws-1",
		SlotID:                   "slot-rt-1",
		SlotGeneration:           1,
		InstanceID:               "inst-global-uuid-1",
		BootGeneration:           "boot-1",
		IsolationProfile:         multitenant.IsolationHardened,
		NetworkPolicyRef:         "strict-egress",
		Image:                    "sandbox/runtime:v1",
		SupervisorAuthSecretName: "sbx-sup-auth-1",
		BootstrapTokenSecretName: "sbx-boot-tok-1",
		EnableBrowser:            true,
		WorkerNanoCPUs:           2_000_000_000,
		WorkerMemoryBytes:        2 << 30,
		WorkerSeccompLocalhost:   "profiles/worker-seccomp.json",
		BrowserSeccompLocalhost:  "profiles/chromium-seccomp.json",
		ExtraContainers: []ExtraContainerPlan{
			{
				Name:             "custom-tool",
				Image:            "acme/custom-tool:1.0",
				Command:          []string{"/usr/local/bin/tool-server"},
				NanoCPUs:         500_000_000,
				MemoryBytes:      256 << 20,
				MountWorkspaceRO: true,
				MountExtensions:  true,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildRuntimePodSpec: %v", err)
	}
	if len(spec.Containers) != 4 || len(spec.SecretVolumes) != 2 || spec.RestartPolicy != "Never" || spec.ShareProcessNamespace || spec.EnableServiceLinks {
		t.Fatalf("unexpected RuntimePodSpec invariants: containers=%d secrets=%d", len(spec.Containers), len(spec.SecretVolumes))
	}
	// Verify supervisor mounts auth secret RO, worker does NOT mount supervisor-auth and mounts /uploads + /extensions RO!
	var workerUploadsRO, workerExtRO, workerHasAuthSecret, workerHasBrowserUDS bool
	for _, m := range spec.Containers[1].VolumeMounts {
		if m.MountPath == "/uploads" && m.ReadOnly {
			workerUploadsRO = true
		}
		if m.MountPath == "/extensions" && m.ReadOnly {
			workerExtRO = true
		}
		if m.Name == "supervisor-auth" {
			workerHasAuthSecret = true
		}
		if m.Name == "browser-uds" || m.MountPath == "/run/sandbox-browser" {
			workerHasBrowserUDS = true
		}
	}
	if !workerUploadsRO || !workerExtRO || workerHasAuthSecret || workerHasBrowserUDS {
		t.Fatalf("worker mount invariants violated: uploadsRO=%v extRO=%v authSecret=%v browserUDS=%v", workerUploadsRO, workerExtRO, workerHasAuthSecret, workerHasBrowserUDS)
	}
	// ADR 0066: browser CDP proxy runs over supervisor+browser-only private UDS,
	// never mounted into worker or extra sidecars and never bound to Pod loopback TCP.
	var supHasBrowserUDS, browserHasUDS, extraHasBrowserUDS bool
	for _, m := range spec.Containers[0].VolumeMounts {
		if m.Name == "browser-uds" && m.MountPath == "/run/sandbox-browser" {
			supHasBrowserUDS = true
		}
	}
	for _, m := range spec.Containers[2].VolumeMounts {
		if m.Name == "browser-uds" && m.MountPath == "/run/sandbox-browser" {
			browserHasUDS = true
		}
	}
	for _, m := range spec.Containers[3].VolumeMounts {
		if m.Name == "browser-uds" || m.MountPath == "/run/sandbox-browser" {
			extraHasBrowserUDS = true
		}
	}
	if !supHasBrowserUDS || !browserHasUDS || extraHasBrowserUDS {
		t.Fatalf("browser-uds mount isolation violated: sup=%v browser=%v extra=%v", supHasBrowserUDS, browserHasUDS, extraHasBrowserUDS)
	}
	supArgStr := strings.Join(spec.Containers[0].Args, " ")
	browserArgStr := strings.Join(spec.Containers[2].Args, " ")
	if !strings.Contains(supArgStr, "--browser-cdp-socket /run/sandbox-browser/cdp.sock") {
		t.Fatalf("supervisor missing --browser-cdp-socket arg: %v", spec.Containers[0].Args)
	}
	if !strings.Contains(browserArgStr, "--listen-socket /run/sandbox-browser/cdp.sock") || strings.Contains(browserArgStr, "--listen 127.0.0.1:") {
		t.Fatalf("browser must listen on private UDS instead of loopback TCP: %v", spec.Containers[2].Args)
	}

	// TLS supervisor switches browser --public-ws-base to wss:// and AccessMode=view sets RO /workspace.
	tlsSpec, err := drv.BuildRuntimePodSpec(RuntimePodPlan{
		TenantID:                 "tenant-1",
		WorkspaceID:              "ws-1",
		SlotID:                   "slot-rt-tls",
		SlotGeneration:           1,
		InstanceID:               "inst-tls-1",
		BootGeneration:           "boot-1",
		IsolationProfile:         multitenant.IsolationHardened,
		NetworkPolicyRef:         "strict-egress",
		Image:                    "sandbox/runtime:v1",
		SupervisorAuthSecretName: "sbx-sup-auth-1",
		BootstrapTokenSecretName: "sbx-boot-tok-1",
		SupervisorTLSSecretName:  "sbx-sup-tls-1",
		EnableBrowser:            true,
		AccessMode:               "view",
		WorkerNanoCPUs:           1_000_000_000,
		WorkerMemoryBytes:        1 << 30,
		BrowserSeccompLocalhost:  "profiles/chromium-seccomp.json",
	})
	if err != nil {
		t.Fatalf("BuildRuntimePodSpec(TLS+view): %v", err)
	}
	if !strings.Contains(strings.Join(tlsSpec.Containers[2].Args, " "), "--public-ws-base wss://127.0.0.1:8443/v1/ext/cdp") {
		t.Fatalf("TLS supervisor must configure wss:// public-ws-base: %v", tlsSpec.Containers[2].Args)
	}
	if tlsSpec.Containers[1].Env["SANDBOX_ACCESS_MODE"] != "view" {
		t.Fatalf("expected SANDBOX_ACCESS_MODE=view, got %q", tlsSpec.Containers[1].Env["SANDBOX_ACCESS_MODE"])
	}
	wsRO := false
	for _, m := range tlsSpec.Containers[1].VolumeMounts {
		if m.MountPath == "/workspace" && m.ReadOnly {
			wsRO = true
		}
	}
	if !wsRO {
		t.Fatal("expected /workspace mounted ReadOnly when AccessMode=view")
	}
	// Custom user sidecar inherits hardened non-root readOnlyRootFilesystem baseline!
	if !spec.Containers[3].SecurityContext.ReadOnlyRootFilesystem || !spec.Containers[3].SecurityContext.RunAsNonRoot {
		t.Fatalf("custom sidecar must inherit hardened security baseline")
	}

	ctx := context.Background()
	if err := restClient.CreateRuntimePod(ctx, spec); err != nil {
		t.Fatalf("CreateRuntimePod: %v", err)
	}
	mu.Lock()
	authHdr := gotAuthHeader
	payload := gotCreatePayload
	mu.Unlock()
	if authHdr != "Bearer sa-token-xyz" || payload == nil {
		t.Fatalf("unexpected auth/create payload: auth=%q", authHdr)
	}

	st, err := restClient.GetPod(ctx, "sandbox-prod", wantPodName)
	if err != nil || st.UID != "uid-k8s-1" || st.NodeName != "node-c" || st.NotReady {
		t.Fatalf("GetPod = (%+v, %v)", st, err)
	}

	// Verify paginated ListManagedPods collects both pages.
	list, err := restClient.ListManagedPods(ctx, "sandbox-prod", "ctrl-1")
	if err != nil || len(list) != 2 {
		t.Fatalf("ListManagedPods pagination = (%+v, %v)", list, err)
	}

	if err := drv.DeleteSlotPodWithUID(ctx, "tenant-1", "ws-1", "slot-rt-1", "uid-wrong"); !errors.Is(err, ErrPodUIDMismatch) {
		t.Fatalf("expected ErrPodUIDMismatch, got %v", err)
	}
	mu.Lock()
	delUID := gotDeleteUID
	mu.Unlock()
	if delUID != "uid-wrong" {
		t.Fatalf("expected preconditions.uid sent in DELETE body, got %q", delUID)
	}
	if err := drv.DeleteSlotPodWithUID(ctx, "tenant-1", "ws-1", "slot-rt-1", "uid-k8s-1"); err != nil {
		t.Fatalf("DeleteSlotPodWithUID matching: %v", err)
	}

	// Fail closed when required auth secrets are omitted or identical (P0-18 / P0-N06).
	_, err = drv.BuildRuntimePodSpec(RuntimePodPlan{
		TenantID: "t1", WorkspaceID: "w1", SlotID: "slot-rt-2", SlotGeneration: 1,
		InstanceID: "i2", BootGeneration: "b2", IsolationProfile: multitenant.IsolationHardened,
		NetworkPolicyRef: "strict-egress", Image: "sandbox/runtime:v1",
		WorkerNanoCPUs: 1_000_000_000, WorkerMemoryBytes: 512 << 20,
	})
	if err == nil || !strings.Contains(err.Error(), "secret_name") {
		t.Fatalf("expected missing secret validation failure, got %v", err)
	}
	_, err = drv.BuildRuntimePodSpec(RuntimePodPlan{
		TenantID: "t1", WorkspaceID: "w1", SlotID: "slot-rt-3", SlotGeneration: 1,
		InstanceID: "i3", BootGeneration: "b3", IsolationProfile: multitenant.IsolationHardened,
		NetworkPolicyRef: "strict-egress", Image: "sandbox/runtime:v1",
		SupervisorAuthSecretName: "shared-secret", BootstrapTokenSecretName: "shared-secret",
		WorkerNanoCPUs: 1_000_000_000, WorkerMemoryBytes: 512 << 20,
	})
	if err == nil || !strings.Contains(err.Error(), "distinct secrets") {
		t.Fatalf("expected distinct secret validation failure, got %v", err)
	}
}

func TestBuildRuntimePodSpecProjectedROAndUserDataMountParity(t *testing.T) {
	drv, err := NewDriver(Config{
		Namespace:    "sandbox-prod",
		ControllerID: "ctrl-parity",
		Client:       &fakePodClient{},
		RuntimeCapabilities: multitenant.RuntimeCapabilities{
			K8sRuntimeClasses: []string{"gvisor"},
		},
	})
	if err != nil {
		t.Fatalf("NewDriver: %v", err)
	}

	basePlan := func() RuntimePodPlan {
		return RuntimePodPlan{
			TenantID:                 "tenant-p",
			WorkspaceID:              "ws-p",
			SlotID:                   "slot-parity-1",
			SlotGeneration:           1,
			InstanceID:               "inst-p-1",
			BootGeneration:           "boot-p-1",
			IsolationProfile:         multitenant.IsolationHardened,
			NetworkPolicyRef:         "strict-egress",
			Image:                    "sandbox/runtime:v1",
			SupervisorAuthSecretName: "sbx-auth-p",
			BootstrapTokenSecretName: "sbx-boot-p",
			EnableBrowser:            true,
			BrowserSeccompLocalhost:  "profiles/chromium-seccomp.json",
			WorkerNanoCPUs:           1_000_000_000,
			WorkerMemoryBytes:        1 << 30,
			ExtraContainers: []ExtraContainerPlan{
				{
					Name:        "helper-sidecar",
					Image:       "acme/helper:1.0",
					Command:     []string{"/usr/local/bin/helper"},
					NanoCPUs:    250_000_000,
					MemoryBytes: 128 << 20,
				},
			},
		}
	}

	// 1. ProjectedSizeLimitBytes bounds validation (0 | 1..256 MiB) and ProjectedMountPath validation.
	for _, bad := range []int64{-1, 512 << 10, MaxProjectedSizeLimitBytes + 1} {
		p := basePlan()
		p.ProjectedSizeLimitBytes = bad
		if _, err := drv.BuildRuntimePodSpec(p); !errors.Is(err, ErrInvalidPodPlan) {
			t.Fatalf("expected ErrInvalidPodPlan for ProjectedSizeLimitBytes=%d, got %v", bad, err)
		}
	}
	for _, badPath := range []string{"/etc/bad", "/mnt/user-data", "/mnt/a/b"} {
		p := basePlan()
		p.ProjectedMountPath = badPath
		if _, err := drv.BuildRuntimePodSpec(p); !errors.Is(err, ErrInvalidPodPlan) {
			t.Fatalf("expected ErrInvalidPodPlan for ProjectedMountPath=%q, got %v", badPath, err)
		}
	}

	// 2. When ProjectedSizeLimitBytes == 0, projected-vol is omitted, while worker
	//    still mounts workspace-vol at BOTH /workspace and /mnt/user-data.
	p0 := basePlan()
	spec0, err := drv.BuildRuntimePodSpec(p0)
	if err != nil {
		t.Fatalf("BuildRuntimePodSpec(projected=0): %v", err)
	}
	for _, v := range spec0.Volumes {
		if v.Name == "projected-vol" {
			t.Fatalf("unexpected projected-vol when ProjectedSizeLimitBytes=0")
		}
	}
	var hasWS, hasUserData bool
	for _, m := range spec0.Containers[1].VolumeMounts {
		if m.Name == "workspace-vol" && m.MountPath == "/workspace" && !m.ReadOnly {
			hasWS = true
		}
		if m.Name == "workspace-vol" && m.MountPath == "/mnt/user-data" && !m.ReadOnly {
			hasUserData = true
		}
	}
	if !hasWS || !hasUserData {
		t.Fatalf("worker must mount workspace-vol RW at /workspace and /mnt/user-data: ws=%v userData=%v", hasWS, hasUserData)
	}

	// 3. When ProjectedSizeLimitBytes > 0 (default 64 MiB), projected-vol is Memory
	//    emptyDir mounted RW on supervisor (+ --projected-dir /mnt/projected) and
	//    kernel-enforced ReadOnly=true on worker, browser, and ExtraContainers.
	p1 := basePlan()
	p1.ProjectedSizeLimitBytes = DefaultProjectedSizeLimitBytes
	p1.AccessMode = "view"
	spec1, err := drv.BuildRuntimePodSpec(p1)
	if err != nil {
		t.Fatalf("BuildRuntimePodSpec(projected=64MiB): %v", err)
	}

	var foundProjectedVol bool
	for _, v := range spec1.Volumes {
		if v.Name == "projected-vol" {
			foundProjectedVol = true
			if v.Medium != "Memory" || v.SizeLimitBytes != DefaultProjectedSizeLimitBytes {
				t.Fatalf("projected-vol = %+v, want Memory %d", v, DefaultProjectedSizeLimitBytes)
			}
		}
	}
	if !foundProjectedVol {
		t.Fatal("missing projected-vol emptyDir volume")
	}

	supArgs := strings.Join(spec1.Containers[0].Args, " ")
	if !strings.Contains(supArgs, "--projected-dir /mnt/projected") {
		t.Fatalf("supervisor missing --projected-dir /mnt/projected: %v", spec1.Containers[0].Args)
	}
	assertMount := func(c ContainerSpec, mountPath, volName string, wantRO bool) {
		t.Helper()
		for _, m := range c.VolumeMounts {
			if m.MountPath == mountPath {
				if m.Name != volName || m.ReadOnly != wantRO {
					t.Fatalf("container %s mount %s = {name:%q ro:%v}, want {name:%q ro:%v}",
						c.Name, mountPath, m.Name, m.ReadOnly, volName, wantRO)
				}
				return
			}
		}
		t.Fatalf("container %s missing mount %s", c.Name, mountPath)
	}

	assertMount(spec1.Containers[0], "/mnt/projected", "projected-vol", false)
	assertMount(spec1.Containers[1], "/mnt/projected", "projected-vol", true)
	assertMount(spec1.Containers[1], "/workspace", "workspace-vol", true)
	assertMount(spec1.Containers[1], "/mnt/user-data", "workspace-vol", true)
	assertMount(spec1.Containers[2], "/mnt/projected", "projected-vol", true)
	assertMount(spec1.Containers[3], "/mnt/projected", "projected-vol", true)

	// 4. Custom ProjectedMountPath mounts projected-vol at /mnt/assets across all containers.
	pCustom := basePlan()
	pCustom.ProjectedSizeLimitBytes = DefaultProjectedSizeLimitBytes
	pCustom.ProjectedMountPath = "/mnt/assets"
	specCustom, err := drv.BuildRuntimePodSpec(pCustom)
	if err != nil {
		t.Fatalf("BuildRuntimePodSpec(projected=/mnt/assets): %v", err)
	}
	if !strings.Contains(strings.Join(specCustom.Containers[0].Args, " "), "--projected-dir /mnt/assets") {
		t.Fatalf("supervisor missing --projected-dir /mnt/assets: %v", specCustom.Containers[0].Args)
	}
	assertMount(specCustom.Containers[0], "/mnt/assets", "projected-vol", false)
	assertMount(specCustom.Containers[1], "/mnt/assets", "projected-vol", true)
	assertMount(specCustom.Containers[2], "/mnt/assets", "projected-vol", true)
	assertMount(specCustom.Containers[3], "/mnt/assets", "projected-vol", true)
}
