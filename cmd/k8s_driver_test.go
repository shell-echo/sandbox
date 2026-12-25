package cmd

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/config"
)

// TestNewKubernetesDriverFromConfigCoreNoFleet verifies that Core Kubernetes
// driver construction compiles and enforces fail-closed RuntimeClass handler
// checks, non-empty CA validation, and DefaultIsolationProfile availability
// even under `-tags nofleet` (H-01, H-02, H-09, M-06).
func TestNewKubernetesDriverFromConfigCoreNoFleet(t *testing.T) {
	dir := t.TempDir()
	rcPayload := `{"metadata":{},"items":[{"metadata":{"name":"gvisor"},"handler":"runsc"}]}`
	k8sSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/readyz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/apis/node.k8s.io/v1/runtimeclasses":
			_, _ = w.Write([]byte(rcPayload))
		default:
			http.NotFound(w, r)
		}
	}))
	defer k8sSrv.Close()

	caPath := filepath.Join(dir, "ca.crt")
	emptyCAPath := filepath.Join(dir, "empty-ca.crt")
	tokPath := filepath.Join(dir, "token")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k8sSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	if err := os.WriteFile(emptyCAPath, []byte("   \n"), 0o600); err != nil {
		t.Fatalf("write empty ca: %v", err)
	}
	if err := os.WriteFile(tokPath, []byte("sa-core-token"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	baseCfg := config.RuntimeKubernetesConfig{
		APIBaseURL:              k8sSrv.URL,
		Namespace:               "sandbox-core",
		ControllerID:            "ctrl-core",
		BearerTokenFile:         tokPath,
		CACertFile:              caPath,
		RuntimeImage:            "registry.internal/sandbox/runtime:v1",
		SupervisorAuthSecret:    "sbx-sup-auth",
		BootstrapTokenSecret:    "sbx-boot-tok",
		SupervisorPort:          8443,
		HardenedRuntimeClass:    "gvisor",
		MicroVMRuntimeClass:     "kata-clh",
		DefaultIsolationProfile: "hardened",
		OperationTimeoutSeconds: 10,
		VerifyRuntimeClasses:    true,
	}

	// 1. Valid hardened cluster succeeds.
	if drv, health, err := NewKubernetesDriverFromConfig(context.Background(), baseCfg); err != nil || drv == nil || !health.SupportsHardened {
		t.Fatalf("NewKubernetesDriverFromConfig valid = (%v, %+v, %v)", drv, health, err)
	}

	// 2. Empty CA file MUST fail closed instead of falling back to system CAs (H-09).
	badCA := baseCfg
	badCA.CACertFile = emptyCAPath
	if _, _, err := NewKubernetesDriverFromConfig(context.Background(), badCA); err == nil {
		t.Fatal("expected empty CA cert file to fail closed")
	}

	// 3. DefaultIsolationProfile="microvm" when cluster only has gVisor MUST fail closed at startup (M-06).
	missingMicro := baseCfg
	missingMicro.DefaultIsolationProfile = "microvm"
	if _, _, err := NewKubernetesDriverFromConfig(context.Background(), missingMicro); err == nil || !strings.Contains(err.Error(), "default_isolation_profile") {
		t.Fatalf("expected missing default_isolation_profile failure, got %v", err)
	}

	// 4. Untrusted RuntimeClass handler (gvisor backed by runc) MUST fail closed (H-02).
	rcPayload = `{"metadata":{},"items":[{"metadata":{"name":"gvisor"},"handler":"runc"}]}`
	if _, _, err := NewKubernetesDriverFromConfig(context.Background(), baseCfg); err == nil {
		t.Fatal("expected untrusted gvisor->runc handler to fail closed")
	}
}
