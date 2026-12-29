package main

import (
	"testing"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressgateway"
	"github.com/shell-echo/sandbox/provider/browser/network/gateway"
)

func TestRunDualRejectsAmbiguousBothEnvVars(t *testing.T) {
	legacy, err := gateway.EncodeConfig(gateway.Config{
		GatewayAddress: "10.88.0.2",
		Policy:         gateway.Policy{Reference: "p1", AllowedHosts: []string{"example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	unified, err := egressgateway.EncodeConfig(egressgateway.Config{
		GatewayAddress: "10.88.0.2",
		LeaseID:        "lease-1",
		Policy: egresscore.PolicySpec{
			Ref:          "p1",
			Transport:    egresscore.TransportRestrictedGateway,
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"example.com"},
			AllowedPorts: []uint16{80, 443},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runDual([]string{"healthcheck"}, legacy, unified); err == nil {
		t.Fatal("expected fail-closed rejection when both legacy and unified env vars are set")
	}
	if err := runDual([]string{"healthcheck"}, "", ""); err == nil {
		t.Fatal("expected fail-closed rejection when neither env var is set")
	}
}
