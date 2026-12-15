package deploymentprofile

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

var (
	ErrInvalidAdversarialMatrix = errors.New("invalid Slice 13 adversarial resilience matrix receipt")
	ErrInvalidRCManifest        = errors.New("invalid Slice 14 release candidate manifest")
)

var requiredSlice13Categories = []string{
	"auth_confusion",
	"cleanup_under_failure",
	"cross_tenant_access",
	"dependency_partition",
	"egress_bypass",
	"malformed_oversized_input",
	"replay_and_fencing",
	"resource_exhaustion",
	"storage_corruption",
}

var requiredSlice14BlackBoxScenarios = []string{
	"backup_restore_e2e",
	"dependency_loss_e2e",
	"development_e2e",
	"encrypted_recording_e2e",
	"files_e2e",
	"slo_collection_e2e",
	"transfer_e2e",
	"upgrade_canary_rollback_e2e",
	"zero_cleanup_e2e",
}

// AdversarialMatrixCase records one fixed Slice 13 adversarial probe outcome.
type AdversarialMatrixCase struct {
	Category       string `json:"category"`
	Outcome        string `json:"outcome"` // must be "passed"
	EvidenceDigest string `json:"evidence_digest"`
}

// AdversarialMatrixReceipt binds the complete Slice 13 hostile-input and
// resilience campaign with explicit non-claims.
type AdversarialMatrixReceipt struct {
	Version             int                     `json:"version"`
	RunID               string                  `json:"run_id"`
	ObservedAt          string                  `json:"observed_at"`
	SanitizerRacePassed bool                    `json:"sanitizer_race_passed"`
	LeakedResources     int                     `json:"leaked_resources"`
	Cases               []AdversarialMatrixCase `json:"cases"`
	NonClaims           []string                `json:"non_claims"`
	ReceiptDigest       string                  `json:"receipt_digest"`
}

func (r AdversarialMatrixReceipt) CanonicalDigest() string {
	r.ReceiptDigest = ""
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte("sandbox-runtime/phase6-slice13/adversarial-matrix/v1\x00"), raw...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (r AdversarialMatrixReceipt) Validate() error {
	if r.Version != 1 || strings.TrimSpace(r.RunID) == "" || len(r.RunID) > 64 || strings.ContainsAny(r.RunID, "\x00\r\n") {
		return ErrInvalidAdversarialMatrix
	}
	if _, err := time.Parse(time.RFC3339Nano, r.ObservedAt); err != nil {
		return ErrInvalidAdversarialMatrix
	}
	if !r.SanitizerRacePassed || r.LeakedResources != 0 {
		return ErrInvalidAdversarialMatrix
	}
	if len(r.Cases) != len(requiredSlice13Categories) {
		return ErrInvalidAdversarialMatrix
	}
	for i, wantCat := range requiredSlice13Categories {
		c := r.Cases[i]
		if c.Category != wantCat || c.Outcome != "passed" || !digestPattern.MatchString(c.EvidenceDigest) {
			return ErrInvalidAdversarialMatrix
		}
	}
	if !slices.Contains(r.NonClaims, "hostile_workload_isolation") {
		return ErrInvalidAdversarialMatrix
	}
	if r.ReceiptDigest != r.CanonicalDigest() {
		return ErrInvalidAdversarialMatrix
	}
	return nil
}

// ReleaseCandidateScenario records one mandatory Slice 14 black-box E2E gate.
type ReleaseCandidateScenario struct {
	Name              string `json:"name"`
	Outcome           string `json:"outcome"` // must be "passed"
	ObservationDigest string `json:"observation_digest"`
}

// ReleaseCandidateManifest is the strict signed Slice 14 evidence manifest
// binding published immutable artifacts, configuration, identities, topology,
// mandatory black-box E2E scenarios, and explicit non-claims.
type ReleaseCandidateManifest struct {
	Version        int                        `json:"version"`
	RunID          string                     `json:"run_id"`
	ObservedAt     string                     `json:"observed_at"`
	ProfileDigest  string                     `json:"profile_digest"`
	ConfigDigest   string                     `json:"config_digest"`
	IdentityDigest string                     `json:"identity_digest"`
	TopologyDigest string                     `json:"topology_digest"`
	Scenarios      []ReleaseCandidateScenario `json:"scenarios"`
	NonClaims      []string                   `json:"non_claims"`
	ManifestDigest string                     `json:"manifest_digest"`
	SignatureHex   string                     `json:"signature_hex"`
}

func (m ReleaseCandidateManifest) CanonicalPayload() ([]byte, error) {
	copyM := m
	copyM.ManifestDigest = ""
	copyM.SignatureHex = ""
	raw, err := json.Marshal(copyM)
	if err != nil {
		return nil, err
	}
	return append([]byte("sandbox-runtime/phase6-slice14/rc-manifest/v1\x00"), raw...), nil
}

func (m ReleaseCandidateManifest) CanonicalDigest() string {
	payload, err := m.CanonicalPayload()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (m ReleaseCandidateManifest) ValidateAndVerify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrInvalidRCManifest
	}
	if m.Version != 1 || strings.TrimSpace(m.RunID) == "" || len(m.RunID) > 64 || strings.ContainsAny(m.RunID, "\x00\r\n") {
		return ErrInvalidRCManifest
	}
	if _, err := time.Parse(time.RFC3339Nano, m.ObservedAt); err != nil {
		return ErrInvalidRCManifest
	}
	for _, d := range []string{m.ProfileDigest, m.ConfigDigest, m.IdentityDigest, m.TopologyDigest} {
		if !digestPattern.MatchString(d) {
			return ErrInvalidRCManifest
		}
	}
	if len(m.Scenarios) != len(requiredSlice14BlackBoxScenarios) {
		return ErrInvalidRCManifest
	}
	for i, want := range requiredSlice14BlackBoxScenarios {
		sc := m.Scenarios[i]
		if sc.Name != want || sc.Outcome != "passed" || !digestPattern.MatchString(sc.ObservationDigest) {
			return ErrInvalidRCManifest
		}
	}
	if len(m.NonClaims) == 0 {
		return ErrInvalidRCManifest
	}
	if m.ManifestDigest != m.CanonicalDigest() {
		return ErrInvalidRCManifest
	}
	sig, err := hex.DecodeString(m.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidRCManifest
	}
	payload, err := m.CanonicalPayload()
	if err != nil || !ed25519.Verify(pub, payload, sig) {
		return ErrInvalidRCManifest
	}
	return nil
}
