package multitenant

import (
	"errors"
	"testing"
)

func TestIsolationProfileFailClosedRouting(t *testing.T) {
	caps := RuntimeCapabilities{
		DockerRuntimes:    []string{"runc"},
		K8sRuntimeClasses: []string{},
	}

	if rt, err := caps.ResolveDockerRuntime(IsolationStandard); err != nil || rt != "" {
		t.Fatalf("standard Docker runtime = (%q, %v)", rt, err)
	}
	if _, err := caps.ResolveDockerRuntime(IsolationHardened); !errors.Is(err, ErrIsolationRuntimeUnavailable) {
		t.Fatalf("expected fail-closed ErrIsolationRuntimeUnavailable for missing runsc, got %v", err)
	}
	if _, err := caps.ResolveDockerRuntime(IsolationMicroVM); !errors.Is(err, ErrIsolationRuntimeUnavailable) {
		t.Fatalf("expected fail-closed ErrIsolationRuntimeUnavailable for missing kata, got %v", err)
	}
	if _, err := caps.ResolveK8sRuntimeClass(IsolationHardened); !errors.Is(err, ErrIsolationRuntimeUnavailable) {
		t.Fatalf("expected fail-closed for missing gvisor RuntimeClass, got %v", err)
	}
	if _, err := caps.ResolveK8sRuntimeClass(IsolationMicroVM); !errors.Is(err, ErrIsolationRuntimeUnavailable) {
		t.Fatalf("expected fail-closed for missing kata-clh RuntimeClass, got %v", err)
	}

	fullCaps := RuntimeCapabilities{
		DockerRuntimes:    []string{"runc", "runsc", "kata-clh"},
		K8sRuntimeClasses: []string{"gvisor", "kata-clh"},
	}
	if rt, err := fullCaps.ResolveDockerRuntime(IsolationHardened); err != nil || rt != "runsc" {
		t.Fatalf("hardened Docker runtime = (%q, %v), want runsc", rt, err)
	}
	if rt, err := fullCaps.ResolveDockerRuntime(IsolationMicroVM); err != nil || rt != "kata-clh" {
		t.Fatalf("microvm Docker runtime = (%q, %v), want kata-clh", rt, err)
	}
	if rc, err := fullCaps.ResolveK8sRuntimeClass(IsolationHardened); err != nil || rc != "gvisor" {
		t.Fatalf("hardened K8s class = (%q, %v), want gvisor", rc, err)
	}
	if rc, err := fullCaps.ResolveK8sRuntimeClass(IsolationMicroVM); err != nil || rc != "kata-clh" {
		t.Fatalf("microvm K8s class = (%q, %v), want kata-clh", rc, err)
	}
}

func TestWorkspaceStoragePrefixRejectsEscape(t *testing.T) {
	prefix, err := WorkspaceStoragePrefix("tenant-acme", "ws-agent-01")
	if err != nil || prefix != "tenant-acme/ws-agent-01" {
		t.Fatalf("valid prefix = (%q, %v)", prefix, err)
	}
	for _, bad := range [][2]string{
		{"../other", "ws-1"},
		{"tenant-a", "../escape"},
		{"tenant/a", "ws-1"},
		{"", "ws-1"},
		{"tenant-a", "ws..1"},
	} {
		if _, err := WorkspaceStoragePrefix(bad[0], bad[1]); !errors.Is(err, ErrInvalidStorageScope) {
			t.Fatalf("expected ErrInvalidStorageScope for %v, got %v", bad, err)
		}
	}
}

func TestPolicyCatalogSoloAndMultiTenantIsolation(t *testing.T) {
	solo, err := NewSoloPolicyCatalog("", []string{"dev-web"})
	if err != nil {
		t.Fatalf("NewSoloPolicyCatalog: %v", err)
	}
	eff, err := solo.EvaluateAdmission(WorkspaceAdmissionRequest{
		Principal:        Principal{TenantID: DefaultSoloTenantID, PrincipalID: "solo-user"},
		NetworkPolicyRef: "dev-web",
	})
	if err != nil || eff.IsolationProfile != IsolationStandard || eff.NetworkPolicyRef != "dev-web" {
		t.Fatalf("solo admission = (%+v, %v)", eff, err)
	}

	mt, err := NewMultiTenantPolicyCatalog([]TenantPolicy{
		{
			TenantID:                 "tenant-bank",
			DefaultIsolationProfile:  IsolationMicroVM,
			AllowedIsolationProfiles: []IsolationProfile{IsolationHardened, IsolationMicroVM},
			DefaultNetworkPolicyRef:  NetworkPolicyAirGapped,
			AllowedNetworkPolicyRefs: []string{NetworkPolicyAirGapped, "bank-allowlist"},
			UpstreamProxyRef:         "bank-proxy",
			DefaultDiskQuotaBytes:    4 << 30,
			MaxDiskQuotaBytes:        8 << 30,
			RequireOwnerMatch:        true,
		},
		{
			TenantID:                 "tenant-startup",
			DefaultIsolationProfile:  IsolationStandard,
			AllowedIsolationProfiles: []IsolationProfile{IsolationStandard},
			DefaultNetworkPolicyRef:  "public-web",
			AllowedNetworkPolicyRefs: []string{NetworkPolicyAirGapped, "public-web"},
			MaxDiskQuotaBytes:        2 << 30,
		},
	})
	if err != nil {
		t.Fatalf("NewMultiTenantPolicyCatalog: %v", err)
	}

	// Unenrolled tenant rejected.
	if _, err := mt.EvaluateAdmission(WorkspaceAdmissionRequest{
		Principal: Principal{TenantID: "tenant-unknown", PrincipalID: "u1"},
	}); !errors.Is(err, ErrTenantPolicyDenied) {
		t.Fatalf("expected ErrTenantPolicyDenied for unknown tenant, got %v", err)
	}

	// Tenant cannot downgrade below allowed isolation profile.
	if _, err := mt.EvaluateAdmission(WorkspaceAdmissionRequest{
		Principal:        Principal{TenantID: "tenant-bank", PrincipalID: "alice"},
		IsolationProfile: "standard",
	}); !errors.Is(err, ErrTenantPolicyDenied) {
		t.Fatalf("expected ErrTenantPolicyDenied when bank requests standard, got %v", err)
	}

	// Tenant cannot inject arbitrary IP/domain or reference another tenant's network policy.
	for _, badNet := range []string{"public-web", "1.2.3.4", "evil.example.com/path"} {
		if _, err := mt.EvaluateAdmission(WorkspaceAdmissionRequest{
			Principal:        Principal{TenantID: "tenant-bank", PrincipalID: "alice"},
			NetworkPolicyRef: badNet,
		}); !errors.Is(err, ErrTenantPolicyDenied) {
			t.Fatalf("expected ErrTenantPolicyDenied for network_policy_ref=%q, got %v", badNet, err)
		}
	}

	// Disk quota exceeding tenant ceiling fails closed.
	if _, err := mt.EvaluateAdmission(WorkspaceAdmissionRequest{
		Principal:      Principal{TenantID: "tenant-bank", PrincipalID: "alice"},
		DiskQuotaBytes: 16 << 30,
	}); !errors.Is(err, ErrTenantPolicyDenied) {
		t.Fatalf("expected ErrTenantPolicyDenied for oversized disk quota, got %v", err)
	}

	// Cross-tenant and cross-owner authorization checks.
	if err := mt.AuthorizeResource(Principal{TenantID: "tenant-startup", PrincipalID: "mallory"}, "tenant-bank", "alice"); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("cross-tenant authz = %v, want ErrTenantMismatch", err)
	}
	if err := mt.AuthorizeResource(Principal{TenantID: "tenant-bank", PrincipalID: "bob"}, "tenant-bank", "alice"); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("cross-owner authz = %v, want ErrTenantMismatch", err)
	}
	if err := mt.AuthorizeResource(Principal{TenantID: "tenant-bank", PrincipalID: "admin", IsAdmin: true}, "tenant-bank", "alice"); err != nil {
		t.Fatalf("same-tenant admin authz = %v, want nil", err)
	}

	// DefaultNetworkPolicyRef MUST be validated even when AllowedNetworkPolicyRefs is empty.
	for _, badDef := range []string{"../evil", "a/b", "policy..bad", "bad policy"} {
		if _, err := NewMultiTenantPolicyCatalog([]TenantPolicy{
			{
				TenantID:                "tenant-bad-net",
				DefaultIsolationProfile: IsolationStandard,
				DefaultNetworkPolicyRef: badDef,
			},
		}); err == nil {
			t.Fatalf("expected invalid DefaultNetworkPolicyRef %q to fail closed", badDef)
		}
	}
}
