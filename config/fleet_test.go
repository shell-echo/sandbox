package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestFleetConfigDefaultsInert(t *testing.T) {
	snapshotGlobals(t)
	chdirTemp(t)

	if err := Load(""); err != nil {
		t.Fatalf("Load defaults failed: %v", err)
	}
	if Fleet == nil {
		t.Fatal("Fleet config should be initialized")
	}
	if Fleet.Enabled {
		t.Fatal("Fleet.Enabled must default to false")
	}
	if Fleet.IsNonDefault() {
		t.Fatal("default FleetConfig must report IsNonDefault() == false")
	}
	gotOrigins := Fleet.EffectiveAllowedOrigins()
	if len(gotOrigins) != 1 || gotOrigins[0] != "http://127.0.0.1:8088" {
		t.Fatalf("EffectiveAllowedOrigins = %v, want [http://127.0.0.1:8088]", gotOrigins)
	}
}

func TestFleetConfigValidationFailClosed(t *testing.T) {
	credsPath := filepath.Join(t.TempDir(), "fleet-admins.json")
	localCreds := filepath.Join(t.TempDir(), "local-auth.json")

	cases := []struct {
		name    string
		toml    string
		wantErr string
	}{
		{
			name: "enabled without auth",
			toml: `
[fleet]
enabled = true
`,
			wantErr: "fleet.auth.mode",
		},
		{
			name: "enabled with non-loopback host",
			toml: `
[fleet]
enabled = true
host = "0.0.0.0"
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "loopback",
		},
		{
			name: "enabled with localhost hostname instead of literal loopback ip",
			toml: `
[fleet]
enabled = true
host = "localhost"
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "loopback",
		},
		{
			name: "enabled with relative credentials file",
			toml: `
[fleet]
enabled = true
[fleet.auth]
mode = "bearer_file"
credentials_file = "./fleet-admins.json"
`,
			wantErr: "absolute path",
		},
		{
			name: "enabled with wildcard origin",
			toml: `
[fleet]
enabled = true
allowed_origins = ["*"]
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "non-wildcard",
		},
		{
			name: "enabled with localhost origin in solo http mode",
			toml: `
[fleet]
enabled = true
allowed_origins = ["http://localhost:8088"]
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "literal loopback IP",
		},
		{
			name: "enabled with mismatched port origin",
			toml: `
[fleet]
enabled = true
port = 8088
allowed_origins = ["http://127.0.0.1:9090"]
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "must match fleet.port",
		},
		{
			name: "unknown key in fleet section rejected",
			toml: `
[fleet]
enabled = false
bogus_key = true
`,
			wantErr: "unknown",
		},
		{
			name: "production rejects fleet enabled",
			toml: `
[application]
mode = "production"
[fleet]
enabled = true
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "production mode rejects Local Solo Fleet Console",
		},
		{
			name: "production rejects stray disabled fleet section",
			toml: `
[application]
mode = "production"
[fleet]
enabled = false
`,
			wantErr: "production mode rejects Local Solo Fleet Console",
		},
		{
			name: "uppercase FLEET section rejected in development",
			toml: `
[FLEET]
enabled = false
bogus_key = true
`,
			wantErr: "non-canonical section key",
		},
		{
			name: "uppercase FLEET section rejected in production",
			toml: `
[application]
mode = "production"
[FLEET]
enabled = false
`,
			wantErr: "non-canonical section key",
		},
		{
			name: "non-canonical IPv6 host rejected",
			toml: `
[fleet]
enabled = true
host = "0:0:0:0:0:0:0:1"
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "canonical literal loopback IP",
		},
		{
			name: "quoted dotted top-level fleet key rejected",
			toml: `
"fleet.port" = 8088
`,
			wantErr: "dotted top-level key",
		},
		{
			name: "min_sync_interval_ms greater than sync_interval_seconds rejected",
			toml: `
[fleet]
enabled = true
sync_interval_seconds = 5
min_sync_interval_ms = 60000
stale_after_seconds = 15
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "min_sync_interval_ms",
		},
		{
			name: "default HTTP port 80 rejected in Solo mode",
			toml: `
[fleet]
enabled = true
port = 80
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "port 80",
		},
		{
			name: "shared credentials file with local api_auth rejected",
			toml: `
[server.api_auth]
mode = "bearer_file"
credentials_file = "` + localCreds + `"
[fleet]
enabled = true
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + localCreds + `"
`,
			wantErr: "must be distinct",
		},
		{
			name: "capabilities cannot be enabled while fleet is disabled",
			toml: `
[fleet]
enabled = false
[fleet.capabilities.ops]
enabled = true
`,
			wantErr: "cannot be enabled while fleet.enabled=false",
		},
		{
			name: "live allow_takeover requires live enabled",
			toml: `
[fleet]
enabled = true
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
[fleet.capabilities.live]
enabled = false
allow_takeover = true
`,
			wantErr: "allow_takeover requires",
		},
		{
			name: "unknown key in fleet.capabilities.ops rejected",
			toml: `
[fleet]
enabled = true
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
[fleet.capabilities.ops]
enabled = true
unknown_flag = true
`,
			wantErr: "unknown or non-canonical key",
		},
		{
			name: "relative audit_log_file rejected",
			toml: `
[fleet]
enabled = true
audit_log_file = "relative/audit.jsonl"
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`,
			wantErr: "audit_log_file must be a clean non-root absolute path",
		},
		{
			name: "live max_ticket_ttl_seconds above 60 rejected (L1)",
			toml: `
[fleet]
enabled = true
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
[fleet.capabilities.live]
enabled = true
max_ticket_ttl_seconds = 61
`,
			wantErr: "max_ticket_ttl_seconds",
		},
		{
			name: "production rejects fleet capability ops block",
			toml: `
[application]
mode = "production"
[fleet.capabilities.ops]
enabled = true
`,
			wantErr: "production mode rejects Local Solo Fleet Console",
		},
		{
			name: "production rejects fleet audit_log_file",
			toml: `
[application]
mode = "production"
[fleet]
audit_log_file = "` + filepath.Join(t.TempDir(), "audit.jsonl") + `"
`,
			wantErr: "production mode rejects Local Solo Fleet Console",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapshotGlobals(t)
			err := Load(writeConfig(t, tc.toml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("got error %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestFleetConfigValidSoloEnabled(t *testing.T) {
	snapshotGlobals(t)
	credsPath := filepath.Join(t.TempDir(), "fleet-admins.json")
	cfgTOML := `
[application]
mode = "development"

[fleet]
enabled = true
host = "127.0.0.1"
port = 8091
allowed_origins = ["http://127.0.0.1:8091", "http://[::1]:8091"]
session_ttl_seconds = 1800
idle_ttl_seconds = 600
max_sessions = 32

[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
`
	if err := Load(writeConfig(t, cfgTOML)); err != nil {
		t.Fatalf("Load valid Fleet config failed: %v", err)
	}
	if !Fleet.Enabled || Fleet.Port != 8091 || Fleet.MaxSessions != 32 {
		t.Fatalf("unexpected Fleet config: %+v", Fleet)
	}
}

func TestFleetConfigProductionRejectsEnvOverride(t *testing.T) {
	for _, envKey := range []string{"SANDBOX_FLEET_HOST", "SANDBOX_FLEET_CAPABILITIES_OPS_ENABLED"} {
		t.Run(envKey, func(t *testing.T) {
			snapshotGlobals(t)
			t.Setenv(envKey, "true")
			err := Load(writeConfig(t, `
[application]
mode = "production"
`))
			if err == nil || !strings.Contains(err.Error(), "production mode rejects Local Solo Fleet Console") {
				t.Fatalf("expected production rejection for %s env, got %v", envKey, err)
			}
		})
	}
}

func TestFleetConfigMaxTicketTTL60Accepted(t *testing.T) {
	snapshotGlobals(t)
	credsPath := filepath.Join(t.TempDir(), "fleet-admins.json")
	cfgTOML := `
[application]
mode = "development"

[fleet]
enabled = true
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + credsPath + `"
[fleet.capabilities.live]
enabled = true
max_ticket_ttl_seconds = 60
`
	if err := Load(writeConfig(t, cfgTOML)); err != nil {
		t.Fatalf("expected max_ticket_ttl_seconds=60 to pass: %v", err)
	}
	if Fleet.Capabilities.Live.MaxTicketTTLSeconds != 60 {
		t.Fatalf("got %d want 60", Fleet.Capabilities.Live.MaxTicketTTLSeconds)
	}
}

func TestFleetConfigEnterpriseProductionMode(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	caFile := filepath.Join(dir, "client-ca.crt")
	jwksFile := filepath.Join(dir, "jwks.json")
	mtlsPolicy := filepath.Join(dir, "mtls-admins.json")
	auditFile := filepath.Join(dir, "audit.jsonl")
	keyringFile := filepath.Join(dir, "bg-keyring.json")
	consumedFile := filepath.Join(dir, "bg-consumed.jsonl")

	// 1. Valid Enterprise production OIDC + TLS + BreakGlass + Metrics + K8s source.
	snapshotGlobals(t)
	validOIDC := `
[application]
mode = "production"

[fleet]
enabled = true
mode = "enterprise"
host = "0.0.0.0"
port = 8448
allowed_origins = ["https://fleet.example.internal:8448"]
audit_log_file = "` + auditFile + `"

[fleet.tls]
enabled = true
cert_file = "` + certFile + `"
key_file = "` + keyFile + `"

[fleet.auth]
mode = "oidc_jwt"
oidc_issuer = "https://idp.example.internal"
oidc_audience = "sandbox-fleet"
oidc_jwks_file = "` + jwksFile + `"

[fleet.breakglass]
mode = "ed25519_dual_approval"
keyring_file = "` + keyringFile + `"
consumed_file = "` + consumedFile + `"

[fleet.metrics]
enabled = true
host = "127.0.0.1"
port = 9088

[runtime.kubernetes]
in_cluster = true
namespace = "sandbox-enterprise"
controller_id = "ctrl-prod-1"
runtime_image = "registry.internal/sandbox/pod-runtime:v1"
supervisor_auth_secret = "sbx-sup-auth"
bootstrap_token_secret = "sbx-boot-tok"

[fleet.enterprise_source]
kubernetes_enabled = true

[fleet.capabilities.frame_preview]
enabled = true
require_breakglass_ticket = true
`
	if err := Load(writeConfig(t, validOIDC)); err != nil {
		t.Fatalf("expected valid Enterprise production Fleet config to pass, got %v", err)
	}
	if Fleet.EffectiveMode() != FleetModeEnterprise || !Fleet.TLS.Enabled || !Fleet.Metrics.Enabled {
		t.Fatalf("unexpected Enterprise Fleet config: %+v", Fleet)
	}

	// 2. Valid Enterprise production mTLS config.
	snapshotGlobals(t)
	validMTLS := `
[application]
mode = "production"

[fleet]
enabled = true
mode = "enterprise"
host = "127.0.0.1"
port = 8448
allowed_origins = ["https://127.0.0.1:8448"]

[fleet.tls]
enabled = true
cert_file = "` + certFile + `"
key_file = "` + keyFile + `"
client_ca_file = "` + caFile + `"

[fleet.auth]
mode = "mtls"
credentials_file = "` + mtlsPolicy + `"
`
	if err := Load(writeConfig(t, validMTLS)); err != nil {
		t.Fatalf("expected valid Enterprise mTLS config to pass, got %v", err)
	}

	// 3. Enterprise fail-closed gates.
	failCases := []struct {
		name    string
		toml    string
		wantErr string
	}{
		{
			name: "enterprise without TLS rejected",
			toml: `
[application]
mode = "production"
[fleet]
enabled = true
mode = "enterprise"
allowed_origins = ["https://fleet.example.internal:8448"]
[fleet.auth]
mode = "oidc_jwt"
oidc_issuer = "https://idp.example.internal"
oidc_audience = "sandbox-fleet"
oidc_jwks_file = "` + jwksFile + `"
`,
			wantErr: "fleet.tls.enabled=true",
		},
		{
			name: "enterprise with http origin rejected",
			toml: `
[application]
mode = "production"
[fleet]
enabled = true
mode = "enterprise"
port = 8448
allowed_origins = ["http://fleet.example.internal:8448"]
[fleet.tls]
enabled = true
cert_file = "` + certFile + `"
key_file = "` + keyFile + `"
[fleet.auth]
mode = "oidc_jwt"
oidc_issuer = "https://idp.example.internal"
oidc_audience = "sandbox-fleet"
oidc_jwks_file = "` + jwksFile + `"
`,
			wantErr: "https://",
		},
		{
			name: "enterprise sensitive capability without require_breakglass_ticket rejected",
			toml: `
[application]
mode = "production"
[fleet]
enabled = true
mode = "enterprise"
port = 8448
allowed_origins = ["https://fleet.example.internal:8448"]
audit_log_file = "` + auditFile + `"
[fleet.tls]
enabled = true
cert_file = "` + certFile + `"
key_file = "` + keyFile + `"
[fleet.auth]
mode = "oidc_jwt"
oidc_issuer = "https://idp.example.internal"
oidc_audience = "sandbox-fleet"
oidc_jwks_file = "` + jwksFile + `"
[fleet.capabilities.frame_preview]
enabled = true
require_breakglass_ticket = false
`,
			wantErr: "require_breakglass_ticket=true",
		},
		{
			name: "enterprise kubernetes_enabled without valid runtime.kubernetes rejected even if runtime.driver!=kubernetes (M-03)",
			toml: `
[application]
mode = "production"
[fleet]
enabled = true
mode = "enterprise"
port = 8448
allowed_origins = ["https://fleet.example.internal:8448"]
[fleet.tls]
enabled = true
cert_file = "` + certFile + `"
key_file = "` + keyFile + `"
[fleet.auth]
mode = "oidc_jwt"
oidc_issuer = "https://idp.example.internal"
oidc_audience = "sandbox-fleet"
oidc_jwks_file = "` + jwksFile + `"
[fleet.enterprise_source]
kubernetes_enabled = true
`,
			wantErr: "runtime.kubernetes",
		},
		{
			name: "solo fleet.metrics.enabled rejected fail-closed (M-07)",
			toml: `
[fleet]
enabled = true
mode = "solo"
host = "127.0.0.1"
port = 8088
[fleet.auth]
mode = "bearer_file"
credentials_file = "` + mtlsPolicy + `"
[fleet.metrics]
enabled = true
host = "127.0.0.1"
port = 9088
`,
			wantErr: `fleet.mode="enterprise"`,
		},
		{
			name: "enterprise wildcard metrics host without allowed_hosts rejected (M-09)",
			toml: `
[application]
mode = "production"
[fleet]
enabled = true
mode = "enterprise"
port = 8448
allowed_origins = ["https://fleet.example.internal:8448"]
[fleet.tls]
enabled = true
cert_file = "` + certFile + `"
key_file = "` + keyFile + `"
[fleet.auth]
mode = "oidc_jwt"
oidc_issuer = "https://idp.example.internal"
oidc_audience = "sandbox-fleet"
oidc_jwks_file = "` + jwksFile + `"
[fleet.metrics]
enabled = true
host = "0.0.0.0"
port = 9088
`,
			wantErr: "fleet.metrics.allowed_hosts",
		},
		{
			name: "enterprise capability without durable audit_log_file rejected",
			toml: `
[application]
mode = "production"
[fleet]
enabled = true
mode = "enterprise"
port = 8448
allowed_origins = ["https://fleet.example.internal:8448"]
[fleet.tls]
enabled = true
cert_file = "` + certFile + `"
key_file = "` + keyFile + `"
[fleet.auth]
mode = "oidc_jwt"
oidc_issuer = "https://idp.example.internal"
oidc_audience = "sandbox-fleet"
oidc_jwks_file = "` + jwksFile + `"
[fleet.capabilities.ops]
enabled = true
`,
			wantErr: "audit_log_file",
		},
		{
			name: "enterprise mtls without client_ca_file rejected",
			toml: `
[application]
mode = "production"
[fleet]
enabled = true
mode = "enterprise"
port = 8448
allowed_origins = ["https://fleet.example.internal:8448"]
[fleet.tls]
enabled = true
cert_file = "` + certFile + `"
key_file = "` + keyFile + `"
[fleet.auth]
mode = "mtls"
credentials_file = "` + mtlsPolicy + `"
`,
			wantErr: "client_ca_file",
		},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			snapshotGlobals(t)
			err := Load(writeConfig(t, tc.toml))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got err=%v, want substring %q", err, tc.wantErr)
			}
		})
	}

	// Verify the shipped Enterprise example config parses & validates cleanly!
	t.Run("shipped enterprise.example.toml validates cleanly", func(t *testing.T) {
		snapshotGlobals(t)
		examplePath := filepath.Join("..", "examples", "fleet-console", "enterprise.example.toml")
		if err := Load(examplePath); err != nil {
			t.Fatalf("Load(%s): %v", examplePath, err)
		}
		if !Fleet.Enabled || Fleet.EffectiveMode() != FleetModeEnterprise || Runtime.Kubernetes.Namespace != "sandbox-enterprise" {
			t.Fatalf("unexpected example config state: fleet=%+v k8s=%+v", Fleet, Runtime.Kubernetes)
		}
	})
}
