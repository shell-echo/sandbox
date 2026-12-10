package phase6security

import (
	"encoding/json"
	"testing"
)

func TestSlice6EvidenceV2RejectsInvalidProfileAndWrongCount(t *testing.T) {
	p := testCompleteV2Fields(t)
	if err := p.Validate(); err != nil {
		t.Fatalf("complete v2 profile: %v", err)
	}
	if len(p.Principals) != 82 {
		t.Fatalf("expected 82 principals, got %d", len(p.Principals))
	}
	for _, name := range []string{
		"provider-docker-control",
		"provider-docker-control-tls-agent",
		"provider-artifact-scanner",
		"provider-artifact-scanner-tls-agent",
	} {
		target, err := slice6V2ImageTarget(name)
		if err != nil || target == "" {
			t.Fatalf("slice6V2ImageTarget(%s) = %q, %v", name, target, err)
		}
	}
	var empty Slice6EvidenceV2
	if empty.Validate() == nil {
		t.Fatal("empty Slice6EvidenceV2 admitted")
	}
	raw, _ := json.Marshal(empty)
	if _, err := VerifySlice6EvidenceV2(raw); err == nil {
		t.Fatal("VerifySlice6EvidenceV2 admitted empty document")
	}
	// Verify count82 criterion enforces 82 for ProfileV2 and rejects 78.
	proj := Slice6Evidence{Profile: p.validatedEvidenceView()}
	spec := slice6ProbeSpecs["complete_container_inventory"]
	m82 := slice6ScenarioMeasurement{Assertion: "complete_container_inventory", ProbeKind: spec.Kind,
		Source: spec.Source, Target: spec.Target, Result: "observed", Count: 82}
	if !validSlice6ScenarioCriterion(m82, spec, proj) {
		t.Fatal("count82 criterion rejected 82 for 82-principal ProfileV2")
	}
	m78 := m82
	m78.Count = 78
	if validSlice6ScenarioCriterion(m78, spec, proj) {
		t.Fatal("count82 criterion accepted 78 for 82-principal ProfileV2")
	}
}
