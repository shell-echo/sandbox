package deploymentprofile

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSlice13AdversarialMatrixReceiptValidationAndFailClosed(t *testing.T) {
	cases := make([]AdversarialMatrixCase, 0, len(requiredSlice13Categories))
	for _, cat := range requiredSlice13Categories {
		cases = append(cases, AdversarialMatrixCase{
			Category:       cat,
			Outcome:        "passed",
			EvidenceDigest: "sha256:" + strings.Repeat("a", 64),
		})
	}
	rec := AdversarialMatrixReceipt{
		Version:             1,
		RunID:               "slice13-adv-20261210",
		ObservedAt:          time.Now().UTC().Format(time.RFC3339Nano),
		SanitizerRacePassed: true,
		LeakedResources:     0,
		Cases:               cases,
		NonClaims:           []string{"hostile_workload_isolation"},
	}
	rec.ReceiptDigest = rec.CanonicalDigest()
	if err := rec.Validate(); err != nil {
		t.Fatalf("valid Slice 13 receipt rejected: %v", err)
	}

	for name, mutate := range map[string]func(*AdversarialMatrixReceipt){
		"missing category": func(r *AdversarialMatrixReceipt) { r.Cases = r.Cases[:8]; r.ReceiptDigest = r.CanonicalDigest() },
		"leaked resource":  func(r *AdversarialMatrixReceipt) { r.LeakedResources = 1; r.ReceiptDigest = r.CanonicalDigest() },
		"race not passed": func(r *AdversarialMatrixReceipt) {
			r.SanitizerRacePassed = false
			r.ReceiptDigest = r.CanonicalDigest()
		},
		"missing non-claim": func(r *AdversarialMatrixReceipt) { r.NonClaims = nil; r.ReceiptDigest = r.CanonicalDigest() },
		"tampered digest":   func(r *AdversarialMatrixReceipt) { r.RunID = "tampered" },
	} {
		t.Run(name, func(t *testing.T) {
			cand := rec
			mutate(&cand)
			if err := cand.Validate(); !errors.Is(err, ErrInvalidAdversarialMatrix) {
				t.Fatalf("Validate() err = %v, want ErrInvalidAdversarialMatrix", err)
			}
		})
	}
}

func TestSlice14SignedRCManifestValidationAndTamperRejection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scenarios := make([]ReleaseCandidateScenario, 0, len(requiredSlice14BlackBoxScenarios))
	for _, sc := range requiredSlice14BlackBoxScenarios {
		scenarios = append(scenarios, ReleaseCandidateScenario{
			Name:              sc,
			Outcome:           "passed",
			ObservationDigest: "sha256:" + strings.Repeat("b", 64),
		})
	}
	m := ReleaseCandidateManifest{
		Version:        1,
		RunID:          "slice14-rc-20261210",
		ObservedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		ProfileDigest:  "sha256:" + strings.Repeat("1", 64),
		ConfigDigest:   "sha256:" + strings.Repeat("2", 64),
		IdentityDigest: "sha256:" + strings.Repeat("3", 64),
		TopologyDigest: "sha256:" + strings.Repeat("4", 64),
		Scenarios:      scenarios,
		NonClaims:      []string{"hostile_multi_tenant_vm_isolation"},
	}
	m.ManifestDigest = m.CanonicalDigest()
	payload, err := m.CanonicalPayload()
	if err != nil {
		t.Fatal(err)
	}
	m.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, payload))

	if err := m.ValidateAndVerify(pub); err != nil {
		t.Fatalf("valid signed Slice 14 RC manifest rejected: %v", err)
	}

	// Tampered scenario fails signature verification.
	tampered := m
	tampered.RunID = "tampered-run"
	tampered.ManifestDigest = tampered.CanonicalDigest()
	if err := tampered.ValidateAndVerify(pub); !errors.Is(err, ErrInvalidRCManifest) {
		t.Fatalf("tampered RC manifest err = %v, want ErrInvalidRCManifest", err)
	}

	// Wrong public key fails verification.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := m.ValidateAndVerify(otherPub); !errors.Is(err, ErrInvalidRCManifest) {
		t.Fatalf("wrong pubkey err = %v, want ErrInvalidRCManifest", err)
	}

	// Missing mandatory black-box E2E scenario fails even when re-signed.
	incomplete := m
	incomplete.Scenarios = incomplete.Scenarios[:len(incomplete.Scenarios)-1]
	incomplete.ManifestDigest = incomplete.CanonicalDigest()
	p2, _ := incomplete.CanonicalPayload()
	incomplete.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, p2))
	if err := incomplete.ValidateAndVerify(pub); !errors.Is(err, ErrInvalidRCManifest) {
		t.Fatalf("incomplete E2E scenarios err = %v, want ErrInvalidRCManifest", err)
	}
}
