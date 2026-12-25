//go:build !nofleet

package cmd

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/fleet"
)

func TestNewKubernetesDriverAndFleetSourceEndToEndSanitized(t *testing.T) {
	dir := t.TempDir()
	k8sSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/readyz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case r.URL.Path == "/apis/node.k8s.io/v1/runtimeclasses":
			_, _ = w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"gvisor"},"handler":"runsc"},{"metadata":{"name":"kata-clh"},"handler":"kata-clh"}]}`))
		case r.URL.Path == "/api/v1/namespaces/sandbox-ent/pods":
			_, _ = w.Write([]byte(`{"metadata":{},"items":[{
				"metadata":{
					"uid":"uid-secret-999",
					"name":"sbx-slot-ent-1",
					"namespace":"sandbox-ent",
					"creationTimestamp":"2026-12-25T10:00:00Z",
					"labels":{
						"sandbox.shell-echo.io/managed":"true",
						"sandbox.shell-echo.io/controller-id":"ctrl-ent",
						"sandbox.shell-echo.io/tenant-hash":"a1b2c3d4e5f60001",
						"sandbox.shell-echo.io/workspace-hash":"f6e5d4c3b2a10002",
						"sandbox.shell-echo.io/slot-id":"slot-ent-1",
						"sandbox.shell-echo.io/slot-generation":"3",
						"sandbox.shell-echo.io/capability-id":"coding",
						"sandbox.shell-echo.io/isolation-profile":"hardened",
						"sandbox.shell-echo.io/network-policy-ref":"strict-ent"
					}
				},
				"spec":{
					"nodeName":"secret-worker-node-07.internal",
					"runtimeClassName":"gvisor",
					"containers":[{"name":"worker","resources":{"limits":{"memory":"2Gi"}}}]
				},
				"status":{
					"phase":"Running",
					"podIP":"10.244.88.77",
					"conditions":[{"type":"Ready","status":"True"}],
					"containerStatuses":[{"restartCount":0}]
				}
			}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer k8sSrv.Close()

	caPath := filepath.Join(dir, "ca.crt")
	tokPath := filepath.Join(dir, "token")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k8sSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	if err := os.WriteFile(tokPath, []byte("sa-ent-token"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	k8sCfg := config.RuntimeKubernetesConfig{
		APIBaseURL:              k8sSrv.URL,
		Namespace:               "sandbox-ent",
		ControllerID:            "ctrl-ent",
		BearerTokenFile:         tokPath,
		CACertFile:              caPath,
		RuntimeImage:            "registry.internal/sandbox/runtime:v1",
		SupervisorAuthSecret:    "sbx-sup-auth",
		BootstrapTokenSecret:    "sbx-boot-tok",
		SupervisorPort:          8443,
		HardenedRuntimeClass:    "gvisor",
		MicroVMRuntimeClass:     "kata-clh",
		DefaultIsolationProfile: "hardened",
		OperationTimeoutSeconds: 15,
		VerifyRuntimeClasses:    true,
	}
	drv, health, err := NewKubernetesDriverFromConfig(context.Background(), k8sCfg)
	if err != nil || !health.Healthy || !health.SupportsHardened || !health.SupportsMicroVM {
		t.Fatalf("NewKubernetesDriverFromConfig = (%v, %+v, %v)", drv, health, err)
	}
	src, err := NewKubernetesFleetSource(drv, k8sCfg)
	if err != nil {
		t.Fatalf("NewKubernetesFleetSource: %v", err)
	}
	proj, err := fleet.NewProjection(fleet.ProjectionConfig{}, []fleet.InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatalf("NewProjection: %v", err)
	}
	proj.SyncOnce(context.Background())

	ov := proj.Overview()
	if ov.WorkspacesTotal != 1 || ov.WorkspacesByIsolation["hardened"] != 1 || ov.AnomalyWorkspaces != 0 {
		t.Fatalf("unexpected K8s Fleet Overview: %+v", ov)
	}
	listResp, err := proj.ListWorkspaces(fleet.WorkspaceFilter{Limit: 10})
	if err != nil || len(listResp.Items) != 1 {
		t.Fatalf("ListWorkspaces = (%+v, %v)", listResp, err)
	}
	detail, err := proj.GetWorkspace(listResp.Items[0].ResourceRef)
	if err != nil {
		t.Fatalf("GetWorkspace: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{"overview": ov, "list": listResp, "detail": detail})
	for _, forbidden := range []string{
		"10.244.88.77",
		"uid-secret-999",
		"secret-worker-node-07.internal",
		"sandbox-ent",
		"sa-ent-token",
		"sbx-slot-ent-1",
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("K8s Fleet projection leaked sensitive runtime string %q in %s", forbidden, string(raw))
		}
	}
}
