package governance

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestRestrictedAPIKeyRBACOverridesCIDRRotationAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ks := NewKeyStore(func() time.Time { return now })

	runtimeSecret, _, err := ks.Issue(IssueKeyRequest{
		KeyID:        "key-runtime-1",
		TenantID:     "tenant-a",
		TeamID:       "team-copilot",
		Role:         KeyRoleRuntime,
		Locks:        ConfigOverrideLocks{AllowResourceOverride: false, AllowNetworkOverride: false},
		AllowedCIDRs: []string{"10.20.0.0/16"},
		TTL:          30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	okIP := netip.MustParseAddr("10.20.1.5")
	badIP := netip.MustParseAddr("198.51.100.7")

	// Allowed runtime action with zero template overrides succeeds.
	if _, err := ks.Authorize(runtimeSecret, okIP, ActionSandboxCreate, LaunchOverrides{}); err != nil {
		t.Fatalf("expected authorized sandbox create, got %v", err)
	}
	// Caller IP outside allowlist fails closed.
	if _, err := ks.Authorize(runtimeSecret, badIP, ActionSandboxCreate, LaunchOverrides{}); !errors.Is(err, ErrCallerIPDenied) {
		t.Fatalf("expected ErrCallerIPDenied, got %v", err)
	}
	// Runtime key cannot build templates.
	if _, err := ks.Authorize(runtimeSecret, okIP, ActionTemplateBuild, LaunchOverrides{}); !errors.Is(err, ErrActionForbidden) {
		t.Fatalf("expected ErrActionForbidden for builder action, got %v", err)
	}
	// Runtime key cannot override locked network policy.
	if _, err := ks.Authorize(runtimeSecret, okIP, ActionSandboxCreate, LaunchOverrides{OverridesNetwork: true}); !errors.Is(err, ErrConfigOverrideForbidden) {
		t.Fatalf("expected ErrConfigOverrideForbidden, got %v", err)
	}

	// Policy-preserving secret rotation invalidates old secret and keeps locks/CIDRs.
	rotatedSecret, _, err := ks.RotateSecret("key-runtime-1", "tenant-a")
	if err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if _, err := ks.Authorize(runtimeSecret, okIP, ActionSandboxCreate, LaunchOverrides{}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected old secret rejected after rotation, got %v", err)
	}
	if _, err := ks.Authorize(rotatedSecret, okIP, ActionSandboxCreate, LaunchOverrides{}); err != nil {
		t.Fatalf("expected rotated secret authorized, got %v", err)
	}
	if _, err := ks.Authorize(rotatedSecret, okIP, ActionSandboxCreate, LaunchOverrides{OverridesStorage: true}); !errors.Is(err, ErrConfigOverrideForbidden) {
		t.Fatalf("expected override locks preserved after rotation, got %v", err)
	}

	// Expiry fails closed.
	now = now.Add(31 * time.Minute)
	if _, err := ks.Authorize(rotatedSecret, okIP, ActionSandboxCreate, LaunchOverrides{}); !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("expected ErrKeyExpired, got %v", err)
	}
}
