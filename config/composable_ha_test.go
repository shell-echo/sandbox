package config

import (
	"strings"
	"testing"
)

func validComposableHATOML() string {
	return `
[application]
mode = "production"

[runtime]
driver = "kubernetes"

[runtime.kubernetes]
in_cluster = false
api_base_url = "https://k8s.example.internal:6443"
namespace = "sandbox-ha"
controller_id = "ctrl-ha-1"
bearer_token_file = "/run/sandbox/k8s/token"
ca_cert_file = "/run/sandbox/k8s/ca.crt"
runtime_image = "registry.example.internal/sandbox-pod-runtime@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
supervisor_auth_secret = "sbx-auth"
bootstrap_token_secret = "sbx-boot"
verify_runtime_classes = true

[composable_ha]
enabled = true
replica_id = "ha-replica-1"

[composable_ha.api]
host = "0.0.0.0"
port = 8445
tls_cert_file = "/run/sandbox/ha/api.crt"
tls_key_file = "/run/sandbox/ha/api.key"
auth_credentials_file = "/run/sandbox/ha/local-auth.json"

[composable_ha.postgres]
dsn_file = "/run/sandbox/ha/pg.dsn"
max_connections = 24
min_connections = 2

[composable_ha.supervisor_tls]
ca_file = "/run/sandbox/ha/sup-ca.crt"
client_cert_file = "/run/sandbox/ha/sup-client.crt"
client_key_file = "/run/sandbox/ha/sup-client.key"
secret_name = "sbx-supervisor-tls"
`
}

func TestComposableHAConfigLoadValidAndFailClosed(t *testing.T) {
	snapshotGlobals(t)
	chdirTemp(t)

	if err := Load(writeConfig(t, validComposableHATOML())); err != nil {
		t.Fatalf("Load valid composable_ha config: %v", err)
	}
	if !ComposableHA.Enabled || ComposableHA.ReplicaID != "ha-replica-1" || ComposableHA.Postgres.MaxConnections != 24 {
		t.Fatalf("unexpected ComposableHA: %+v", ComposableHA)
	}
	if !ComposableHA.SupervisorTLS.EffectiveRequireClientAuth() {
		t.Fatal("expected SupervisorTLS.EffectiveRequireClientAuth() default true")
	}

	// Unknown field in [composable_ha] MUST fail closed (UnmarshalExact).
	unknownField := validComposableHATOML() + "\nbogus_flag = true\n"
	if err := Load(writeConfig(t, unknownField)); err == nil {
		t.Fatal("expected UnmarshalExact error for unknown field in [composable_ha]")
	}

	// Non-kubernetes runtime MUST fail closed.
	nonK8s := strings.Replace(validComposableHATOML(), `driver = "kubernetes"`, `driver = "docker"`, 1) + "\n[runtime.docker]\ncontroller_id = \"ctrl-docker-1\"\n"
	if err := Load(writeConfig(t, nonK8s)); err == nil || !strings.Contains(err.Error(), "kubernetes") {
		t.Fatalf("expected kubernetes requirement error, got %v", err)
	}

	// verify_runtime_classes=false MUST fail closed.
	noVerify := strings.Replace(validComposableHATOML(), `verify_runtime_classes = true`, `verify_runtime_classes = false`, 1)
	if err := Load(writeConfig(t, noVerify)); err == nil || !strings.Contains(err.Error(), "verify_runtime_classes") {
		t.Fatalf("expected verify_runtime_classes failure, got %v", err)
	}

	// Non-loopback API without TLS cert/key MUST fail closed.
	noTLS := strings.Replace(validComposableHATOML(), `tls_cert_file = "/run/sandbox/ha/api.crt"`, `tls_cert_file = ""`, 1)
	noTLS = strings.Replace(noTLS, `tls_key_file = "/run/sandbox/ha/api.key"`, `tls_key_file = ""`, 1)
	if err := Load(writeConfig(t, noTLS)); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("expected non-loopback TLS failure, got %v", err)
	}

	// Partial TLS cert without key MUST fail closed even on loopback.
	partialTLS := strings.Replace(validComposableHATOML(), `host = "0.0.0.0"`, `host = "127.0.0.1"`, 1)
	partialTLS = strings.Replace(partialTLS, `tls_key_file = "/run/sandbox/ha/api.key"`, `tls_key_file = ""`, 1)
	if err := Load(writeConfig(t, partialTLS)); err == nil || !strings.Contains(err.Error(), "tls_cert_file") {
		t.Fatalf("expected partial TLS failure, got %v", err)
	}

	// Missing supervisor mTLS client key MUST fail closed.
	noSupKey := strings.Replace(validComposableHATOML(), `client_key_file = "/run/sandbox/ha/sup-client.key"`, `client_key_file = ""`, 1)
	if err := Load(writeConfig(t, noSupKey)); err == nil || !strings.Contains(err.Error(), "supervisor_tls.client_key_file") {
		t.Fatalf("expected supervisor_tls.client_key_file failure, got %v", err)
	}

	// Secret file aliasing between postgres.dsn_file and api.tls_key_file MUST fail closed.
	aliased := strings.Replace(validComposableHATOML(), `dsn_file = "/run/sandbox/ha/pg.dsn"`, `dsn_file = "/run/sandbox/ha/api.key"`, 1)
	if err := Load(writeConfig(t, aliased)); err == nil || !strings.Contains(err.Error(), "distinct files") {
		t.Fatalf("expected distinct files failure, got %v", err)
	}

	// Optional Valkey non-loopback with tls_required=false MUST fail closed.
	badValkey := validComposableHATOML() + `
[composable_ha.valkey]
enabled = true
address = "valkey.internal:6379"
tls_required = false
`
	if err := Load(writeConfig(t, badValkey)); err == nil || !strings.Contains(err.Error(), "tls_required") {
		t.Fatalf("expected valkey non-loopback plaintext failure, got %v", err)
	}

	// Optional Valkey with TLS enabled succeeds.
	goodValkey := validComposableHATOML() + `
[composable_ha.valkey]
enabled = true
address = "valkey.internal:6379"
tls_required = true
password_file = "/run/sandbox/ha/valkey.pass"
ca_file = "/run/sandbox/ha/valkey-ca.crt"
`
	if err := Load(writeConfig(t, goodValkey)); err != nil {
		t.Fatalf("Load valid composable_ha + valkey: %v", err)
	}
	if !ComposableHA.Valkey.Enabled || !ComposableHA.Valkey.EffectiveTLSRequired() {
		t.Fatalf("unexpected Valkey config: %+v", ComposableHA.Valkey)
	}
}
