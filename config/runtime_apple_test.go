package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeAppleContainerConfigValidationAndStrictDecode(t *testing.T) {
	snapshotGlobals(t)
	chdirTemp(t)

	valid := *defaultRuntimeConfig()
	valid.Driver = RuntimeAppleContainerDriver
	valid.AppleContainer.ControllerID = "apple-ctrl-1"
	if err := valid.validate(); err != nil {
		t.Fatalf("valid apple_container config rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*RuntimeConfig)
	}{
		{"missing controller_id", func(c *RuntimeConfig) { c.AppleContainer.ControllerID = "" }},
		{"relative binary_path", func(c *RuntimeConfig) { c.AppleContainer.BinaryPath = "container" }},
		{"empty image", func(c *RuntimeConfig) { c.AppleContainer.Image = "" }},
		{"bad pull policy", func(c *RuntimeConfig) { c.AppleContainer.PullPolicy = "sometimes" }},
		{"zero cpus", func(c *RuntimeConfig) { c.AppleContainer.CPUs = 0 }},
		{"too many cpus", func(c *RuntimeConfig) { c.AppleContainer.CPUs = 65 }},
		{"zero memory", func(c *RuntimeConfig) { c.AppleContainer.MemoryBytes = 0 }},
		{"zero pids", func(c *RuntimeConfig) { c.AppleContainer.PidsLimit = 0 }},
		{"root user", func(c *RuntimeConfig) { c.AppleContainer.User = "0:0" }},
		{"non-numeric user", func(c *RuntimeConfig) { c.AppleContainer.User = "sandbox" }},
		{"empty command", func(c *RuntimeConfig) { c.AppleContainer.Command = nil }},
		{"bad arch", func(c *RuntimeConfig) { c.AppleContainer.Arch = "riscv64" }},
		{"bad network mode", func(c *RuntimeConfig) { c.AppleContainer.NetworkMode = "bridge" }},
		{"relative projected_backing_root", func(c *RuntimeConfig) { c.AppleContainer.ProjectedBackingRoot = "rel/projected" }},
		{"relative slot_shim_binary", func(c *RuntimeConfig) { c.AppleContainer.SlotShimBinary = "rel/shim" }},
		{"relative exec_broker_binary", func(c *RuntimeConfig) { c.AppleContainer.ExecBrokerBinary = "rel/broker" }},
		{"projected_tmpfs below min", func(c *RuntimeConfig) { c.AppleContainer.ProjectedTmpfsBytes = 1024 }},
		{"bad projected_mount_path", func(c *RuntimeConfig) { c.AppleContainer.ProjectedMountPath = "/etc/bad" }},
		{"negative stop timeout", func(c *RuntimeConfig) { c.AppleContainer.StopTimeoutSeconds = -1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.mutate(&cfg)
			if err := cfg.validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	// Strict UnmarshalExact rejects unknown fields in [runtime.apple_container].
	badTOML := `
[runtime]
driver = "apple_container"

[runtime.apple_container]
controller_id = "apple-ctrl-1"
unknown_field = true
`
	if err := Load(writeConfig(t, badTOML)); err == nil {
		t.Fatal("expected strict decode error for unknown field in [runtime.apple_container]")
	}

	// Production mode rejects apple_container fail-closed (ADR 0047).
	prodTOML := `
[application]
mode = "production"

[runtime]
driver = "apple_container"

[runtime.apple_container]
controller_id = "apple-ctrl-1"
`
	if err := Load(writeConfig(t, prodTOML)); err == nil || !strings.Contains(err.Error(), "apple_container") {
		t.Fatalf("expected production fail-closed error for apple_container, got %v", err)
	}

	// Valid TOML + Docker exec_broker_binary & auto_detect_socket override.
	goodTOML := `
[runtime]
driver = "apple_container"

[runtime.apple_container]
controller_id = "apple-dev-1"
cpus = 2
arch = "arm64"
rosetta = false
projected_tmpfs_bytes = 67108864
projected_mount_path = "/mnt/assets"
exec_broker_binary = "/usr/local/bin/sandbox-exec-broker"
`
	if err := Load(writeConfig(t, goodTOML)); err != nil {
		t.Fatalf("Load valid apple_container TOML: %v", err)
	}
	if Runtime.Driver != RuntimeAppleContainerDriver || Runtime.AppleContainer.CPUs != 2 || Runtime.AppleContainer.Arch != "arm64" {
		t.Fatalf("unexpected Runtime.AppleContainer: %+v", Runtime.AppleContainer)
	}
}

func TestRuntimeDockerExecBrokerAndAutoDetectConfig(t *testing.T) {
	snapshotGlobals(t)
	chdirTemp(t)

	tomlDoc := `
[runtime]
driver = "docker"

[runtime.docker]
controller_id = "docker-dev-1"
exec_broker_binary = "/usr/local/bin/sandbox-exec-broker"
auto_detect_socket = false
`
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte(tomlDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Load(cfgPath); err != nil {
		t.Fatalf("Load docker config: %v", err)
	}
	if Runtime.Docker.ExecBrokerBinary != "/usr/local/bin/sandbox-exec-broker" {
		t.Fatalf("ExecBrokerBinary = %q", Runtime.Docker.ExecBrokerBinary)
	}
	if Runtime.Docker.EffectiveAutoDetectSocket() {
		t.Fatal("expected EffectiveAutoDetectSocket() == false")
	}

	// Relative exec_broker_binary must fail closed.
	bad := *defaultRuntimeConfig()
	bad.Driver = RuntimeDockerDriver
	bad.Docker.ControllerID = "docker-dev-1"
	bad.Docker.ExecBrokerBinary = "relative/broker"
	if err := bad.validate(); err == nil {
		t.Fatal("expected relative docker.exec_broker_binary to fail validation")
	}
}
