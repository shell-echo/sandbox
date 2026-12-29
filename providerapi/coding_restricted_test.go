package providerapi

import (
	"errors"
	"testing"

	"github.com/shell-echo/sandbox/provider/lifecycle"
	providerv1 "github.com/shell-echo/sandbox/providerapi/v1"
)

func TestCodingRestrictedNetworkOptInAdmissionGate(t *testing.T) {
	reqTrue := true
	spec := providerv1.SandboxSpec{
		RuntimeProfile: lifecycle.CodingShellRuntimeProfile,
		Network: providerv1.NetworkPolicy{
			Mode:                  providerv1.NetworkRestricted,
			PolicyReference:       "corp-pypi",
			EgressGatewayRequired: &reqTrue,
		},
	}

	// 1. Default (no opt-in pin) MUST reject restricted coding.
	if _, err := projectCreateNetworkPolicy(spec); err == nil {
		t.Fatal("default projectCreateNetworkPolicy must reject restricted coding")
	}

	// 2. Pin with empty AllowedNetworkPolicies MUST still reject restricted coding.
	if _, err := projectCreateNetworkPolicyWithPin(spec, &CodingCreateSpecPin{ImageReference: "img"}); err == nil {
		t.Fatal("empty AllowedNetworkPolicies must reject restricted coding")
	}

	// 3. Pin enabling "corp-pypi" admits it; unconfigured policy returns errUnsupportedCreateCapability.
	pin := &CodingCreateSpecPin{AllowedNetworkPolicies: []string{"corp-pypi", "corp-npm"}}
	got, err := projectCreateNetworkPolicyWithPin(spec, pin)
	if err != nil {
		t.Fatalf("expected opted-in coding policy admitted, got %v", err)
	}
	if got.Mode != lifecycle.NetworkRestricted || got.PolicyReference != "corp-pypi" || !got.EgressGatewayRequired {
		t.Fatalf("unexpected projected policy: %+v", got)
	}

	unlisted := spec
	unlisted.Network.PolicyReference = "not-configured"
	if _, err := projectCreateNetworkPolicyWithPin(unlisted, pin); !errors.Is(err, errUnsupportedCreateCapability) {
		t.Fatalf("unlisted coding policy err = %v, want errUnsupportedCreateCapability", err)
	}
}
