package stack

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadConfigRejectsTrailingAndUnknownInput(t *testing.T) {
	t.Parallel()
	valid := validConfig(t)
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		content string
	}{
		{name: "trailing object", content: string(encoded) + `{}`},
		{name: "trailing scalar", content: string(encoded) + ` true`},
		{name: "unknown field", content: strings.TrimSuffix(string(encoded), "}") + `,"unknown":true}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "stack.json")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(path); err == nil {
				t.Fatal("LoadConfig() succeeded for invalid input")
			}
		})
	}
}

func TestConfigValidateRejectsAmbiguousIdentityInputs(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "duplicate URI", mutate: func(config *Config) { config.AllowedClientURIs[1] = config.AllowedClientURIs[0] }},
		{name: "duplicate key ID", mutate: func(config *Config) { config.TrustedJWSKeys[1].ID = config.TrustedJWSKeys[0].ID }},
		{name: "unsupported key algorithm", mutate: func(config *Config) { config.TrustedJWSKeys[0].Algorithm = "ES256" }},
		{name: "missing issuer", mutate: func(config *Config) { config.JWSIssuer = "" }},
		{name: "legacy issuer", mutate: func(config *Config) { config.JWSIssuer = "agent-platform" }},
		{name: "fragment issuer", mutate: func(config *Config) { config.JWSIssuer += "#fragment" }},
		{name: "non loopback Provider", mutate: func(config *Config) { config.ProviderAddress = "0.0.0.0:10443" }},
		{name: "same listener", mutate: func(config *Config) { config.GatewayAddress = config.ProviderAddress }},
		{name: "missing Gateway listener limit", mutate: func(config *Config) { config.GatewayListenerLimit = 0 }},
		{name: "excessive Gateway listener limit", mutate: func(config *Config) { config.GatewayListenerLimit = 257 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := validConfig(t)
			test.mutate(&config)
			if err := config.Validate(); err == nil {
				t.Fatal("Validate() succeeded for invalid input")
			}
		})
	}
}

func TestConfigValidateRequiresCompleteBrowserProfile(t *testing.T) {
	t.Parallel()
	valid := validBrowserConfig(t)
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid Browser config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"missing Browser":        func(config *Config) { config.Browser = nil },
		"terminal fallback":      func(config *Config) { config.TerminalBrokerPath = "/bin/sh" },
		"relative manifest":      func(config *Config) { config.Browser.ManifestPath = "manifest.json" },
		"missing provenance pin": func(config *Config) { config.Browser.ProvenanceExecutableDigest = "" },
		"unsupported architecture": func(config *Config) {
			config.Browser.RuntimeArchitecture = "riscv64"
		},
		"broadened hosts": func(config *Config) { config.Browser.AllowedHosts = []string{"example.com", "example.net"} },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := validBrowserConfig(t)
			mutate(&candidate)
			if err := candidate.Validate(); err == nil {
				t.Fatal("invalid Browser config was accepted")
			}
		})
	}
}

func TestBrowserCapabilitySourceAdvertisesExactReferenceProfile(t *testing.T) {
	t.Parallel()
	source, err := browserCapabilitySource("browser-provider-revision-1", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := source.CapabilitySnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Capabilities) != 1 || snapshot.Capabilities[0].ID != "sandbox.browser" ||
		len(snapshot.Capabilities[0].Versions) != 1 || snapshot.Capabilities[0].Versions[0] != "1.0.0" ||
		len(snapshot.Capabilities[0].Profiles) != 1 || snapshot.Capabilities[0].Profiles[0] != "browser-v1" ||
		len(snapshot.RuntimeProfiles) != 1 || snapshot.RuntimeProfiles[0].ID != "sandbox-browser-v1" ||
		len(snapshot.RuntimeProfiles[0].Architecture) != 1 || snapshot.RuntimeProfiles[0].Architecture[0] != "arm64" ||
		len(snapshot.RuntimeProfiles[0].CapabilityProfileIDs) != 1 || snapshot.RuntimeProfiles[0].CapabilityProfileIDs[0] != "browser-v1" ||
		len(snapshot.SnapshotRestoreProfiles) != 1 {
		t.Fatalf("Browser reference snapshot = %#v", snapshot)
	}
}

func TestCodingShellCapabilitySourceAdvertisesLifecycleControls(t *testing.T) {
	t.Parallel()
	source, err := capabilitySource("provider-revision-e2e-v1")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := source.CapabilitySnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{"sandbox.exec", "sandbox.terminal", "sandbox.lifecycle-control", "sandbox.terminal-control", "sandbox.terminal-connect"}
	if len(snapshot.Capabilities) != len(wantIDs) || len(snapshot.RuntimeProfiles) != 1 {
		t.Fatalf("coding/shell capability snapshot = %#v", snapshot)
	}
	for index, want := range wantIDs {
		if snapshot.Capabilities[index].ID != want {
			t.Fatalf("capability[%d] = %q, want %q", index, snapshot.Capabilities[index].ID, want)
		}
	}
	wantProfiles := []string{"exec-v1", "terminal-v1", "lifecycle-control-v1", "terminal-control-v1", "terminal-connect-v1"}
	if !reflect.DeepEqual(snapshot.RuntimeProfiles[0].CapabilityProfileIDs, wantProfiles) {
		t.Fatalf("coding/shell capability profiles = %v, want %v", snapshot.RuntimeProfiles[0].CapabilityProfileIDs, wantProfiles)
	}
}

func TestSplitAddress(t *testing.T) {
	t.Parallel()
	host, port, err := splitAddress("127.0.0.1:10443")
	if err != nil || host != "127.0.0.1" || port != 10443 {
		t.Fatalf("splitAddress() = (%q, %d, %v)", host, port, err)
	}
	for _, value := range []string{"localhost:10443", "127.0.0.1", "[::1]:10443", "127.0.0.1:0", "127.0.0.1:65536"} {
		if _, _, err := splitAddress(value); err == nil {
			t.Fatalf("splitAddress(%q) succeeded", value)
		}
	}
}

func validConfig(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	return Config{
		Profile:         ProfileCodingShell,
		ProviderAddress: "127.0.0.1:10443", GatewayAddress: "127.0.0.1:10444",
		ProviderCertificateFile: filepath.Join(root, "provider.pem"), ProviderPrivateKeyFile: filepath.Join(root, "provider-key.pem"),
		GatewayCertificateFile: filepath.Join(root, "gateway.pem"), GatewayPrivateKeyFile: filepath.Join(root, "gateway-key.pem"),
		ClientCAFile:      filepath.Join(root, "ca.pem"),
		AllowedClientURIs: []string{"spiffe://reference-caller/controller-a", "spiffe://reference-caller/controller-b"},
		TrustedJWSKeys: []TrustedJWSKey{
			{ID: "controller-a", Algorithm: "EdDSA", Path: filepath.Join(root, "a.pem")},
			{ID: "controller-b", Algorithm: "EdDSA", Path: filepath.Join(root, "b.pem")},
		},
		JWSIssuer:          "https://reference-caller.sandbox.test",
		ProviderRevisionID: "provider-revision-e2e-v1", ProviderInstanceAudience: "urn:shell-echo:sandbox:provider-instance:e2e",
		StateRoot: filepath.Join(root, "state"), RuntimeDataRoot: filepath.Join(root, "runtime"),
		RuntimeImage: "example.invalid/alpine@sha256:" + strings.Repeat("a", 64), RuntimeControllerID: "reference-e2e-controller",
		TerminalBrokerPath: filepath.Join(root, "terminal-broker"),
		GatewayPrincipals: []GatewayPrincipal{
			{Token: "token-a", CallerID: "caller-a", TenantID: "tenant-a"},
			{Token: "token-b", CallerID: "caller-b", TenantID: "tenant-b"},
		},
		GatewayAdminToken: "admin-token", GatewayAuditFile: filepath.Join(root, "gateway.jsonl"),
		GatewayListenerLimit: 32,
	}
}

func validBrowserConfig(t *testing.T) Config {
	t.Helper()
	config := validConfig(t)
	config.Profile = ProfileBrowser
	config.TerminalBrokerPath = ""
	config.Browser = &BrowserConfig{
		GatewayImage: "sha256:" + strings.Repeat("b", 64), UplinkNetwork: "browser-uplink",
		Namespace: "reference-browser-e2e", RuntimeArchitecture: "arm64", ManifestPath: filepath.Join(t.TempDir(), "manifest.json"),
		SeccompPath: filepath.Join(t.TempDir(), "seccomp.json"), ProvenanceExecutablePath: filepath.Join(t.TempDir(), "gh"),
		ProvenanceExecutableDigest: "sha256:" + strings.Repeat("c", 64), NetworkPolicyReference: "browser-egress-policy-1",
		AllowedHosts: []string{"example.com"},
	}
	return config
}
