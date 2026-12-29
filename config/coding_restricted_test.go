package config

import (
	"strings"
	"testing"
)

func TestProviderCodingRestrictedNetworkV2OptInAndV3FailClosed(t *testing.T) {
	// 1. Coding v3 MUST reject restricted_network fail-closed.
	v3 := defaultProviderProcessConfig()
	v3.SchemaVersion = ProviderProductionSchemaV3
	v3.Profile = ProviderProcessCodingShellProfile
	v3.Coding.PrivateServices = &ProviderCodingPrivateServicesConfig{
		ControlAddress:     "10.10.0.10:8443",
		ScannerAddress:     "10.10.0.11:8443",
		ReceiptBindingJSON: `{"ok":true}`,
	}
	v3.Coding.RestrictedNetwork = &ProviderBrowserNetworkConfig{
		GatewayImage:            "example/gw@sha256:" + strings.Repeat("a", 64),
		UplinkNetwork:           "coding-uplink",
		Namespace:               "prod",
		ControllerID:            "ctrl-1",
		MemoryBytes:             64 << 20,
		NanoCPUs:                500_000_000,
		PidsLimit:               64,
		OperationTimeoutSeconds: 30,
		StopTimeoutSeconds:      5,
		Policies:                []ProviderBrowserNetworkPolicyConfig{{Reference: "corp-pypi", AllowedHosts: []string{"pypi.org"}}},
	}
	if err := v3.validateCoding(); err == nil || !strings.Contains(err.Error(), "Coding v3 forbids restricted_network") {
		t.Fatalf("expected Coding v3 to reject restricted_network, got %v", err)
	}

	// 2. Product coding_profile accepts valid optional network_policy_reference and rejects malformed value.
	validProfile := ProductProviderCodingProfileConfig{
		ProductProfileID:       "coding-standard",
		RuntimeProfileID:       ProviderCodingShellRuntimeProfileID,
		ImageReference:         "registry.example.com/coding@sha256:" + strings.Repeat("a", 64),
		ImageDigest:            "sha256:" + strings.Repeat("a", 64),
		Architecture:           "amd64",
		CPUMillis:              1000,
		MemoryBytes:            512 << 20,
		EphemeralBytes:         512 << 20,
		PIDsLimit:              256,
		BaseRevisionID:         "rev-1",
		BaseRevisionDigest:     "sha256:" + strings.Repeat("b", 64),
		PolicyDigest:           "sha256:" + strings.Repeat("c", 64),
		NetworkPolicyReference: "corp-pypi",
	}
	if err := validProfile.validate(); err != nil {
		t.Fatalf("valid coding_profile with network_policy_reference failed: %v", err)
	}
	badProfile := validProfile
	badProfile.NetworkPolicyReference = "../bad/ref"
	if err := badProfile.validate(); err == nil {
		t.Fatal("expected invalid coding_profile.network_policy_reference rejected")
	}
}
