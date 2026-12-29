package config

import (
	"strings"
	"testing"
)

func TestComposableGatewayTransportValidation(t *testing.T) {
	validBase := func() ComposableConfig {
		cfg := *defaultComposableConfig()
		cfg.Enabled = true
		cfg.Gateway.Enabled = true
		return cfg
	}

	// Default transport is linux_uds and passes validation without slot_shim_binary.
	cfg := validBase()
	if got := cfg.Gateway.EffectiveTransport(); got != GatewayTransportLinuxUDS {
		t.Fatalf("EffectiveTransport() = %q, want %q", got, GatewayTransportLinuxUDS)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default linux_uds config should validate, got %v", err)
	}

	// Unknown transport fails closed.
	cfg = validBase()
	cfg.Gateway.Transport = "tcp_port_forward"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "composable.gateway.transport") {
		t.Fatalf("expected transport validation error, got %v", err)
	}

	// docker_exec_mux without slot_shim_binary fails closed.
	cfg = validBase()
	cfg.Gateway.Transport = GatewayTransportDockerExecMux
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "slot_shim_binary") {
		t.Fatalf("expected slot_shim_binary requirement error, got %v", err)
	}

	// Non-absolute or unclean slot_shim_binary fails closed.
	cfg = validBase()
	cfg.Gateway.Transport = GatewayTransportDockerExecMux
	cfg.Gateway.SlotShimBinary = "bin/sandbox-slot-shim"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "clean non-root absolute path") {
		t.Fatalf("expected clean absolute path error, got %v", err)
	}

	// Valid docker_exec_mux passes validation.
	cfg = validBase()
	cfg.Gateway.Transport = GatewayTransportDockerExecMux
	cfg.Gateway.SlotShimBinary = "/usr/local/libexec/sandbox-slot-shim"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid docker_exec_mux config failed validation: %v", err)
	}

	// Strict TOML parser accepts transport & slot_shim_binary under [composable.gateway].
	raw := []byte(`
[composable]
enabled = true

[composable.gateway]
enabled = true
transport = "docker_exec_mux"
slot_shim_binary = "/usr/local/libexec/sandbox-slot-shim"
`)
	if err := validateStrictComposableTOML(raw); err != nil {
		t.Fatalf("validateStrictComposableTOML failed for docker_exec_mux fields: %v", err)
	}
}
