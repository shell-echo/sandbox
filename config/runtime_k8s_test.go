package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeKubernetesConfigValidation(t *testing.T) {
	dir := t.TempDir()
	loadCfg := func(body string) error {
		snapshotGlobals(t)
		chdirTemp(t)
		p := filepath.Join(dir, "config.toml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		return Load(p)
	}

	tokFile := filepath.Join(dir, "token")
	caFile := filepath.Join(dir, "ca.crt")

	// Valid external HTTPS Kubernetes configuration.
	if err := loadCfg(`
[runtime]
driver = "kubernetes"

[runtime.kubernetes]
api_base_url = "https://k8s.example.internal:6443"
namespace = "sandbox-prod"
controller_id = "ctrl-k8s-1"
bearer_token_file = "` + tokFile + `"
ca_cert_file = "` + caFile + `"
runtime_image = "registry.internal/sandbox/runtime:v1"
supervisor_auth_secret = "sbx-sup-auth"
bootstrap_token_secret = "sbx-boot-token"
default_isolation_profile = "microvm"
`); err != nil {
		t.Fatalf("valid kubernetes config failed: %v", err)
	}
	if Runtime.Driver != RuntimeKubernetesDriver || Runtime.Kubernetes.Namespace != "sandbox-prod" || Runtime.Kubernetes.DefaultIsolationProfile != "microvm" {
		t.Fatalf("unexpected kubernetes config: %+v", Runtime.Kubernetes)
	}

	// Valid in_cluster configuration.
	if err := loadCfg(`
[runtime]
driver = "kubernetes"

[runtime.kubernetes]
in_cluster = true
namespace = "sandbox-prod"
controller_id = "ctrl-k8s-1"
runtime_image = "registry.internal/sandbox/runtime:v1"
supervisor_auth_secret = "sbx-sup-auth"
bootstrap_token_secret = "sbx-boot-token"
`); err != nil {
		t.Fatalf("valid in_cluster config failed: %v", err)
	}

	// Reject plaintext non-loopback HTTP API URL.
	if err := loadCfg(`
[runtime]
driver = "kubernetes"

[runtime.kubernetes]
api_base_url = "http://k8s.example.internal:6443"
namespace = "sandbox-prod"
controller_id = "ctrl-k8s-1"
runtime_image = "registry.internal/sandbox/runtime:v1"
supervisor_auth_secret = "sbx-sup-auth"
bootstrap_token_secret = "sbx-boot-token"
`); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected plaintext http rejection, got %v", err)
	}

	// Reject identical supervisor_auth_secret and bootstrap_token_secret.
	if err := loadCfg(`
[runtime]
driver = "kubernetes"

[runtime.kubernetes]
in_cluster = true
namespace = "sandbox-prod"
controller_id = "ctrl-k8s-1"
runtime_image = "registry.internal/sandbox/runtime:v1"
supervisor_auth_secret = "same-secret"
bootstrap_token_secret = "same-secret"
`); err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("expected distinct secrets error, got %v", err)
	}

	// Reject unknown TOML key in [runtime.kubernetes].
	if err := loadCfg(`
[runtime]
driver = "kubernetes"

[runtime.kubernetes]
in_cluster = true
namespace = "sandbox-prod"
controller_id = "ctrl-k8s-1"
runtime_image = "registry.internal/sandbox/runtime:v1"
supervisor_auth_secret = "sbx-sup-auth"
bootstrap_token_secret = "sbx-boot-token"
bogus_field = true
`); err == nil {
		t.Fatal("expected unknown key in runtime.kubernetes to fail closed")
	}

	// Reject relative bearer_token_file even when driver != kubernetes.
	if err := loadCfg(`
[runtime.kubernetes]
bearer_token_file = "relative/token"
`); err == nil {
		t.Fatal("expected relative bearer_token_file to fail closed")
	}

	// Reject invalid Kubernetes label controller_id (M-06).
	if err := loadCfg(`
[runtime]
driver = "kubernetes"

[runtime.kubernetes]
in_cluster = true
namespace = "sandbox-prod"
controller_id = "-bad/controller-"
runtime_image = "registry.internal/sandbox/runtime:v1"
supervisor_auth_secret = "sbx-sup-auth"
bootstrap_token_secret = "sbx-boot-token"
`); err == nil {
		t.Fatal("expected invalid controller_id label value to fail closed")
	}

	// Reject traversal/absolute seccomp profile path (M-06).
	if err := loadCfg(`
[runtime.kubernetes]
worker_seccomp_profile = "../etc/passwd"
`); err == nil {
		t.Fatal("expected seccomp traversal path to fail closed")
	}

	// Reject identical hardened and microvm RuntimeClasses (H-02, M-06).
	if err := loadCfg(`
[runtime]
driver = "kubernetes"

[runtime.kubernetes]
in_cluster = true
namespace = "sandbox-prod"
controller_id = "ctrl-k8s-1"
runtime_image = "registry.internal/sandbox/runtime:v1"
supervisor_auth_secret = "sbx-sup-auth"
bootstrap_token_secret = "sbx-boot-token"
hardened_runtime_class = "gvisor"
microvm_runtime_class = "gvisor"
`); err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("expected identical runtimeclasses error, got %v", err)
	}
}
