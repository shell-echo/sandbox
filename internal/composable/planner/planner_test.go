package planner

import (
	"errors"
	"testing"
)

func TestPlanActivationOrderingAndFencing(t *testing.T) {
	// 1. Direct reuse wins over everything else.
	plan, err := PlanActivation(ActivationInput{
		RequestedCapability: "coding",
		RequestedAccessMode: "control",
		ReadySlots: []ReadySlotCandidate{
			{CapabilityID: "coding", AccessMode: "control", Enabled: true},
			{CapabilityID: "full", AccessMode: "control", Enabled: true, CompositeProvides: []string{"coding", "browser"}},
		},
	})
	if err != nil || plan.Kind != ActivateReuse || plan.ProvidedBy != "coding" || !plan.Reused {
		t.Fatalf("direct reuse = (%+v, %v)", plan, err)
	}

	// 2. Direct slot with conflicting access_mode fails closed.
	if _, err := PlanActivation(ActivationInput{
		RequestedCapability: "vscode",
		RequestedAccessMode: "control",
		ReadySlots: []ReadySlotCandidate{
			{CapabilityID: "vscode", AccessMode: "view", Enabled: true},
		},
	}); !errors.Is(err, ErrAccessModeConflict) {
		t.Fatalf("expected ErrAccessModeConflict, got %v", err)
	}

	// 3. Unique enabled composite reuse.
	plan, err = PlanActivation(ActivationInput{
		RequestedCapability: "browser",
		ReadySlots: []ReadySlotCandidate{
			{CapabilityID: "full", AccessMode: "control", Enabled: true, CompositeProvides: []string{"coding", "browser", "desktop"}},
		},
	})
	if err != nil || plan.Kind != ActivateCompositeReuse || plan.ProvidedBy != "full" || !plan.Reused {
		t.Fatalf("composite reuse = (%+v, %v)", plan, err)
	}

	// 4. Multiple matching enabled composites fail closed with ErrAmbiguousProvider.
	if _, err := PlanActivation(ActivationInput{
		RequestedCapability: "browser",
		ReadySlots: []ReadySlotCandidate{
			{CapabilityID: "full-b", AccessMode: "control", Enabled: true, CompositeProvides: []string{"browser"}},
			{CapabilityID: "full-a", AccessMode: "control", Enabled: true, CompositeProvides: []string{"browser"}},
		},
	}); !errors.Is(err, ErrAmbiguousProvider) {
		t.Fatalf("expected ErrAmbiguousProvider, got %v", err)
	}

	// 5. Bundle > Process > Prepared > Cold priority when no active slot matches.
	plan, err = PlanActivation(ActivationInput{
		RequestedCapability: "rust-cli",
		BundleCapable:       true,
		ProcessHostSlot:     "coding",
	})
	if err != nil || plan.Kind != ActivateBundle || plan.Reused {
		t.Fatalf("bundle plan = (%+v, %v)", plan, err)
	}

	plan, err = PlanActivation(ActivationInput{
		RequestedCapability: "vscode",
		ProcessHostSlot:     "coding",
	})
	if err != nil || plan.Kind != ActivateProcess || plan.ProvidedBy != "coding" {
		t.Fatalf("process plan = (%+v, %v)", plan, err)
	}

	plan, err = PlanActivation(ActivationInput{
		RequestedCapability: "browser",
		RequestedAccessMode: "control",
		TargetSpecDigest:    "sha256:v2",
		PreparedSlots: []PreparedSlotCandidate{
			{CapabilityID: "browser", AccessMode: "control", SpecDigest: "sha256:v1"},
			{CapabilityID: "browser", AccessMode: "control", SpecDigest: "sha256:v2"},
		},
	})
	if err != nil || plan.Kind != ActivatePrepared || plan.ProvidedBy != "browser" {
		t.Fatalf("prepared plan = (%+v, %v)", plan, err)
	}

	plan, err = PlanActivation(ActivationInput{RequestedCapability: "desktop"})
	if err != nil || plan.Kind != ActivateCold || plan.ProvidedBy != "desktop" || plan.Reused {
		t.Fatalf("cold plan = (%+v, %v)", plan, err)
	}
}

func TestClassifyTrustDomain(t *testing.T) {
	if got := ClassifyTrustDomain("web-vscode", "view"); got != TrustDomainViewOnly {
		t.Fatalf("view mode = %q, want view_only", got)
	}
	for _, adapter := range []string{"exec", "web-vscode", "web-jupyter"} {
		if got := ClassifyTrustDomain(adapter, "control"); got != TrustDomainDevRW {
			t.Fatalf("adapter %s control = %q, want dev_rw", adapter, got)
		}
	}
	for _, adapter := range []string{"cdp", "desktop", "web-http"} {
		if got := ClassifyTrustDomain(adapter, "control"); got != TrustDomainIsolated {
			t.Fatalf("adapter %s control = %q, want isolated", adapter, got)
		}
	}
}
