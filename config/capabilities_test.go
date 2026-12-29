package config

import (
	"strings"
	"testing"
)

func TestParseCapabilitiesTOMLStrict(t *testing.T) {
	validTOML := []byte(`
[capabilities.vscode]
enabled = false
adapter = "web-vscode"
image = "sandbox/vscode:local"
workspace_mount_mode = "rw"
memory_bytes = 2147483648
nano_cpus = 2000000000
pids_limit = 512
warm_min_ready = 0
warm_max_idle = 0

[capabilities.vscode.tmpfs]
"/tmp" = "rw,nosuid,nodev,size=128m,mode=1777"

[capabilities.python-ml]
enabled = true
adapter = "exec"
image = "python:3.12-slim"
command = ["/bin/sh", "-c", "sleep 3600"]
workspace_mount_mode = "ro"
user = "1000:1000"
`)
	parsed, err := ParseCapabilitiesTOML(validTOML)
	if err != nil {
		t.Fatalf("ParseCapabilitiesTOML valid failed: %v", err)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(parsed))
	}
	if parsed["vscode"].Enabled == nil || *parsed["vscode"].Enabled {
		t.Fatalf("expected vscode.enabled=false, got %+v", parsed["vscode"].Enabled)
	}
	if parsed["python-ml"].Enabled == nil || !*parsed["python-ml"].Enabled {
		t.Fatalf("expected python-ml.enabled=true")
	}

	invalidCases := map[string]string{
		"unknown_field": `
[capabilities.coding]
enabled = true
bogus_flag = 1
`,
		"uppercase_key": `
[capabilities.VSCode]
enabled = false
`,
		"case_collision": `
[capabilities.vscode]
enabled = false
[capabilities.VSCODE]
enabled = true
`,
		"weak_typed_bool": `
[capabilities.coding]
enabled = "true"
`,
		"weak_typed_int": `
[capabilities.coding]
memory_bytes = "512"
`,
		"root_user": `
[capabilities.coding]
user = "0:0"
`,
		"named_user": `
[capabilities.coding]
user = "sandbox:sandbox"
`,
		"bad_mount_mode": `
[capabilities.coding]
workspace_mount_mode = "rwx"
`,
		"bad_adapter": `
[capabilities.coding]
adapter = "arbitrary-root-shell"
`,
		"zero_memory": `
[capabilities.coding]
memory_bytes = 0
`,
		"unexpected_nested_table": `
[capabilities.coding.extra]
foo = "bar"
`,
		"uppercase_section": `
[Capabilities.coding]
enabled = true
`,
		"uppercase_field_casing": `
[capabilities.coding]
Enabled = true
`,
	}

	for name, body := range invalidCases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCapabilitiesTOML([]byte(body)); err == nil {
				t.Fatalf("expected error for invalid TOML case %s", name)
			}
		})
	}
}

func TestComposableConfigStrictLoadAndValidation(t *testing.T) {
	snapshotGlobals(t)

	valid := validConfig + `
[composable]
enabled = true
default_workload_user = "1000:1000"
max_total_slots = 16
max_total_memory_bytes = 8589934592
max_workspace_slots = 4
max_workspace_memory_bytes = 4294967296

[composable.uds]
socket_root = "/tmp/sbx-uds"

[composable.gateway]
enabled = true
host = "127.0.0.1"
port = 8085
base_domain = "localhost"
grant_ttl_seconds = 60
session_ttl_seconds = 1800
max_request_body_bytes = 33554432
max_connections_per_slot = 16
idle_timeout_seconds = 120
`
	if err := Load(writeConfig(t, valid)); err != nil {
		t.Fatalf("Load valid composable config: %v", err)
	}
	if !Composable.Enabled || !Composable.Gateway.Enabled || Composable.Gateway.Port != 8085 {
		t.Fatalf("unexpected Composable config: %+v", Composable)
	}

	invalidCases := map[string]string{
		"unknown_composable_field": validConfig + `
[composable]
enabled = true
unknown_key = true
`,
		"gateway_without_composable": validConfig + `
[composable]
enabled = false
[composable.gateway]
enabled = true
`,
		"gateway_non_loopback": validConfig + `
[composable]
enabled = true
[composable.gateway]
enabled = true
host = "0.0.0.0"
`,
		"uds_root_too_long": validConfig + `
[composable]
enabled = true
[composable.uds]
socket_root = "/tmp/` + strings.Repeat("a", 70) + `"
`,
		"deployment_unknown_field": validConfig + `
[deployment]
mode = "compact"
bogus = 123
`,
	}
	for name, body := range invalidCases {
		t.Run(name, func(t *testing.T) {
			if err := Load(writeConfig(t, body)); err == nil {
				t.Fatalf("expected Load error for %s", name)
			}
		})
	}
}

func TestLoadExampleComposableConfig(t *testing.T) {
	snapshotGlobals(t)
	if err := Load("../examples/composable/config.example.toml"); err != nil {
		t.Fatalf("Load examples/composable/config.example.toml: %v", err)
	}
	if !Composable.Enabled || !Composable.Gateway.Enabled || !Composable.Live.Enabled {
		t.Fatalf("expected composable, gateway, and live enabled in example config: %+v", Composable)
	}
	if Composable.Live.WebRTCEnabled {
		t.Fatalf("expected webrtc_enabled default false in example config: %+v", Composable.Live)
	}
	if !Composable.FrameCapture.EffectiveEnabled() {
		t.Fatalf("expected frame_capture enabled in example config: %+v", Composable.FrameCapture)
	}
	if Capabilities["vscode"].Enabled == nil || !*Capabilities["vscode"].Enabled {
		t.Fatalf("expected vscode enabled in example config: %+v", Capabilities["vscode"])
	}
	if Capabilities["jupyter"].Enabled == nil || !*Capabilities["jupyter"].Enabled {
		t.Fatalf("expected jupyter enabled in example config: %+v", Capabilities["jupyter"])
	}
}

func TestLoadDeerFlowComposableConfig(t *testing.T) {
	snapshotGlobals(t)
	if err := Load("../examples/deerflow/sandbox-composable-config.toml"); err != nil {
		t.Fatalf("Load examples/deerflow/sandbox-composable-config.toml: %v", err)
	}
	if !Composable.Enabled || !Composable.Live.Enabled || !Composable.FrameCapture.EffectiveEnabled() {
		t.Fatalf("expected composable, live, and frame_capture enabled in deerflow config: %+v", Composable)
	}
	if Composable.Live.WebRTCEnabled {
		t.Fatalf("expected webrtc_enabled default false in deerflow config: %+v", Composable.Live)
	}
}

func TestLoadDefaultConfigTemplate(t *testing.T) {
	snapshotGlobals(t)
	if err := Load("../config.tpl.toml"); err != nil {
		t.Fatalf("Load config.tpl.toml: %v", err)
	}
	if Composable.Enabled || Composable.Live.Enabled || Composable.Live.WebRTCEnabled {
		t.Fatalf("expected composable and live disabled by default in config.tpl.toml: %+v", Composable)
	}
	if !Composable.FrameCapture.EffectiveEnabled() {
		t.Fatalf("expected frame_capture defaults valid in config.tpl.toml: %+v", Composable.FrameCapture)
	}
}

func TestLoadRejectsComposableAndCapabilitiesInProductionMode(t *testing.T) {
	snapshotGlobals(t)
	prodBase := strings.Replace(validConfig, `mode = "development"`, `mode = "production"`, 1)
	if prodBase == validConfig {
		prodBase = strings.Replace(validConfig, `[application]`, "[application]\nmode = \"production\"", 1)
	}

	for name, suffix := range map[string]string{
		"composable_enabled": `
[composable]
enabled = true
`,
		"capability_enabled": `
[capabilities.vscode]
enabled = true
`,
		"blocks_dir_set": `
[composable]
enabled = false
blocks_dir = "/opt/sandbox-blocks"
`,
		"plugins_dir_set": `
[composable]
enabled = false
plugins_dir = "/opt/sandbox-plugins"
`,
		"enabled_plugins_set": `
[composable]
enabled = false
enabled_plugins = ["flutter"]
`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := Load(writeConfig(t, prodBase+suffix)); err == nil {
				t.Fatalf("expected Load to fail closed in production mode for %s", name)
			}
		})
	}
}

func TestCapabilityEnvAndPluginsDirConfig(t *testing.T) {
	snapshotGlobals(t)
	cfg := validConfig + `
[composable]
enabled = true
plugins_dir = "/tmp/sandbox-plugins"
enabled_plugins = ["flutter"]

[capabilities.flutter]
enabled = true
adapter = "exec"
image = "sandbox/flutter:local"
command = ["/bin/sh", "-c", "sleep 60"]
[capabilities.flutter.env]
PUB_CACHE = "/home/sandbox/.cache/pub-cache"
FLUTTER_SUPPRESS_ANALYTICS = "true"
`
	if err := Load(writeConfig(t, cfg)); err != nil {
		t.Fatalf("Load valid plugin/env config failed: %v", err)
	}
	if Composable.PluginsDir != "/tmp/sandbox-plugins" || len(Composable.EnabledPlugins) != 1 || Composable.EnabledPlugins[0] != "flutter" {
		t.Fatalf("unexpected Composable plugin config: %+v", Composable)
	}
	if Capabilities["flutter"].Env["PUB_CACHE"] != "/home/sandbox/.cache/pub-cache" {
		t.Fatalf("unexpected flutter env: %+v", Capabilities["flutter"].Env)
	}

	// Forbidden env key must fail TOML parsing.
	badEnv := validConfig + `
[capabilities.flutter]
enabled = true
[capabilities.flutter.env]
SANDBOX_ACCESS_MODE = "control"
`
	if err := Load(writeConfig(t, badEnv)); err == nil {
		t.Fatal("expected Load error for forbidden SANDBOX_ACCESS_MODE env key")
	}
}

func TestComposableNetworkPolicyModesValidation(t *testing.T) {
	snapshotGlobals(t)
	validPub := validConfig + `
[composable]
enabled = true

[composable.network_policies.public-research]
mode = "public_web"
denied_hosts = ["blocked.example.com", "*.corp.example.org"]
allow_redirects = true
`
	if err := Load(writeConfig(t, validPub)); err != nil {
		t.Fatalf("Load valid public_web policy failed: %v", err)
	}
	pol := Composable.NetworkPolicies["public-research"]
	if pol.EffectiveMode() != NetworkPolicyModePublicWeb {
		t.Fatalf("EffectiveMode() = %q, want public_web", pol.EffectiveMode())
	}
	if ports := pol.EffectiveAllowedPorts(); len(ports) != 2 || ports[0] != 80 || ports[1] != 443 {
		t.Fatalf("EffectiveAllowedPorts() = %v, want [80 443]", ports)
	}

	validWildcardWithDenied := validConfig + `
[composable]
enabled = true

[composable.network_policies.github-scoped]
mode = "allowlist"
allowed_hosts = ["github.com", "*.github.com"]
denied_hosts = ["gist.github.com"]
allowed_ports = [443]
idle_timeout_seconds = 90
max_tunnel_duration_seconds = 600
max_slot_bytes_total = 1073741824
`
	if err := Load(writeConfig(t, validWildcardWithDenied)); err != nil {
		t.Fatalf("Load valid allowlist with wildcard + denied_hosts failed: %v", err)
	}
	if got := Composable.NetworkPolicies["github-scoped"]; got.IdleTimeoutSeconds != 90 || got.MaxSlotBytesTotal != 1073741824 {
		t.Fatalf("unexpected committed extended policy fields: %+v", got)
	}

	validUpstream := validConfig + `
[composable]
enabled = true

[composable.network_policies.public-with-up]
mode = "public_web"
upstream_proxy = "http://127.0.0.1:7890"
upstream_resolve_dns = true
`
	if err := Load(writeConfig(t, validUpstream)); err != nil {
		t.Fatalf("Load valid upstream_proxy policy failed: %v", err)
	}

	for name, snippet := range map[string]string{
		"upstream_resolve_dns_without_proxy": `
[composable.network_policies.bad]
mode = "public_web"
upstream_resolve_dns = true
`,
		"upstream_proxy_bad_scheme": `
[composable.network_policies.bad]
mode = "public_web"
upstream_proxy = "ftp://127.0.0.1:7890"
`,
		"upstream_proxy_with_path": `
[composable.network_policies.bad]
mode = "public_web"
upstream_proxy = "http://127.0.0.1:7890/path"
`,
		"egress_bridge_without_socket_root": `
[composable.uds]
egress_bridge_binary = "/usr/local/bin/sandbox-egress-bridge"
`,
		"egress_bridge_port_without_binary": `
[composable.uds]
egress_socket_root = "/tmp/egress"
egress_bridge_port = 18080
`,
		"egress_bridge_port_privileged": `
[composable.uds]
egress_socket_root = "/tmp/egress"
egress_bridge_binary = "/usr/local/bin/sandbox-egress-bridge"
egress_bridge_port = 80
`,
		"unknown_mode": `
[composable.network_policies.bad]
mode = "open_all"
`,
		"public_web_with_allowed_hosts": `
[composable.network_policies.bad]
mode = "public_web"
allowed_hosts = ["docs.python.org"]
`,
		"unsafe_wildcard_public_suffix": `
[composable.network_policies.bad]
mode = "allowlist"
allowed_hosts = ["*.github.io"]
allowed_ports = [443]
`,
		"unsafe_wildcard_icann_suffix": `
[composable.network_policies.bad]
mode = "allowlist"
allowed_hosts = ["*.co.uk"]
allowed_ports = [443]
`,
		"max_response_bytes_too_small": `
[composable.network_policies.bad]
mode = "public_web"
max_response_bytes = 512
`,
		"timeout_seconds_above_60": `
[composable.network_policies.bad]
mode = "public_web"
timeout_seconds = 90
`,
		"upstream_creds_file_without_proxy": `
[composable.network_policies.bad]
mode = "public_web"
upstream_proxy_credentials_file = "/etc/sandbox/proxy.creds"
`,
		"upstream_creds_file_relative_path": `
[composable.network_policies.bad]
mode = "public_web"
upstream_proxy = "http://127.0.0.1:7890"
upstream_proxy_credentials_file = "relative/proxy.creds"
`,
		"upstream_dual_credentials": `
[composable.network_policies.bad]
mode = "public_web"
upstream_proxy = "http://u:p@127.0.0.1:7890"
upstream_proxy_credentials_file = "/etc/sandbox/proxy.creds"
`,
		"invalid_denied_host_ip": `
[composable.network_policies.bad]
mode = "public_web"
denied_hosts = ["10.0.0.1"]
`,
		"invalid_denied_host_single_label": `
[composable.network_policies.bad]
mode = "public_web"
denied_hosts = ["localhost"]
`,
		"invalid_denied_host_uppercase": `
[composable.network_policies.bad]
mode = "public_web"
denied_hosts = ["Evil.Example.com"]
`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig + "\n[composable]\nenabled = true\n" + snippet
			if err := Load(writeConfig(t, cfg)); err == nil {
				t.Fatalf("expected Load to reject invalid network policy %s", name)
			}
		})
	}
}

func TestComposableEgressGatewayValidation(t *testing.T) {
	validGW := validConfig + `
[composable]
enabled = true

[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
uplink_network = "sandbox-uplink"
supernet = "10.200.0.0/16"
drain_timeout_seconds = 3

[composable.network_policies.public-research]
mode = "public_web"
allowed_ports = [80, 443]
denied_hosts = ["internal.example.com"]
max_tunnels_per_slot = 8
max_tunnel_bytes_total = 67108864
max_slot_bytes_total = 536870912
max_tunnel_bytes_per_second = 1048576
max_dns_qps = 20
max_connect_qps = 10

[composable.network_policies.corp-proxied]
mode = "allowlist"
allowed_hosts = ["pypi.org", "*.pythonhosted.org"]
allowed_ports = [443]
upstream_proxy = "https://proxy.corp.example.com:8443"
upstream_proxy_credentials_file = "/etc/sandbox/corp-proxy.creds"
upstream_proxy_ca_file = "/etc/sandbox/corp-ca.pem"
upstream_resolve_dns = true
`
	if err := Load(writeConfig(t, validGW)); err != nil {
		t.Fatalf("expected valid egress_gateway config accepted, got: %v", err)
	}
	if !Composable.EgressGateway.Enabled || Composable.EgressGateway.UplinkNetwork != "sandbox-uplink" {
		t.Fatalf("unexpected committed egress_gateway config: %+v", Composable.EgressGateway)
	}
	if pol := Composable.NetworkPolicies["public-research"]; pol.MaxTunnelsPerSlot != 8 || pol.MaxDNSQPS != 20 || pol.MaxTunnelBytesPerSecond != 1048576 {
		t.Fatalf("unexpected committed quota fields: %+v", pol)
	}

	for name, snippet := range map[string]string{
		"conflict_with_uds_egress": `
[composable.uds]
egress_socket_root = "/tmp/egress"
[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
uplink_network = "sandbox-uplink"
`,
		"missing_image": `
[composable.egress_gateway]
enabled = true
uplink_network = "sandbox-uplink"
`,
		"default_bridge_uplink": `
[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
uplink_network = "bridge"
`,
		"public_supernet": `
[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
uplink_network = "sandbox-uplink"
supernet = "8.8.0.0/16"
`,
		"unknown_key": `
[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
uplink_network = "sandbox-uplink"
mystery = true
`,
		"gateway_invalid_port_8443": `
[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
uplink_network = "sandbox-uplink"
[composable.network_policies.bad-port]
mode = "allowlist"
allowed_hosts = ["github.com"]
allowed_ports = [8443]
`,
		"gateway_upstream_loopback_rejected": `
[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
uplink_network = "sandbox-uplink"
[composable.network_policies.bad-up]
mode = "public_web"
upstream_proxy = "http://127.0.0.1:7890"
`,
		"gateway_upstream_embedded_creds_rejected": `
[composable.egress_gateway]
enabled = true
image = "sandbox/egress-gateway:local"
uplink_network = "sandbox-uplink"
[composable.network_policies.bad-up-creds]
mode = "public_web"
upstream_proxy = "http://user:pass@proxy.corp.example.com:3128"
`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig + "\n[composable]\nenabled = true\n" + snippet
			if err := Load(writeConfig(t, cfg)); err == nil {
				t.Fatalf("expected invalid egress_gateway config %s rejected", name)
			}
		})
	}
}

func TestComposableLiveWebRTCMaxFPS(t *testing.T) {
	cfg := defaultComposableConfig()
	for _, fps := range []int{-1, 0, 4, 5, 15, 30, 31} {
		cfg.Live.WebRTCMaxFPS = fps
		valid := fps == 0 || (fps >= 5 && fps <= 30)
		if err := cfg.Validate(); (err == nil) != valid {
			t.Errorf("webrtc_max_fps=%d validation error %v", fps, err)
		}
	}
}
