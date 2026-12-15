package runtimeadmission

import (
	"context"
	"path/filepath"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// CandidateInputsV2 are private operator-owned paths for verifying a sealed
// ProfileV2 (82-principal) Slice 6 evidence bundle and its clean source roots.
type CandidateInputsV2 struct {
	RuntimeSourceRoot  string
	EvidenceSourceRoot string
	ManifestPath       string
	BundleRoot         string
}

// VerifyV2 verifies a sealed 82-principal ProfileV2 Slice 6 evidence bundle
// (manifest + receipt index + all raw/envelope receipts + clean runtime and
// evidence source checkouts). Passing this verifier establishes bundle and
// source integrity; execution provenance still requires the trusted live gate.
func VerifyV2(ctx context.Context, inputs CandidateInputsV2) (securityprofile.Slice6EvidenceV2, error) {
	if ctx == nil || ctx.Err() != nil ||
		!absolutePath(inputs.BundleRoot) ||
		inputs.ManifestPath != filepath.Join(inputs.BundleRoot, "manifest.json") ||
		!absolutePath(inputs.RuntimeSourceRoot) ||
		!absolutePath(inputs.EvidenceSourceRoot) {
		return securityprofile.Slice6EvidenceV2{}, ErrInvalidAdmission
	}
	evidence, err := securityprofile.VerifySlice6EvidenceBundleV2(inputs.ManifestPath, inputs.BundleRoot)
	if err != nil {
		return securityprofile.Slice6EvidenceV2{}, ErrInvalidAdmission
	}
	if verifySource(ctx, inputs.RuntimeSourceRoot, evidence.RuntimeRevision, evidence.RuntimeTreeDigest) != nil ||
		verifySource(ctx, inputs.EvidenceSourceRoot, evidence.EvidenceRevision, evidence.EvidenceTreeDigest) != nil ||
		evidence.Profile.Validate() != nil {
		return securityprofile.Slice6EvidenceV2{}, ErrInvalidAdmission
	}
	return evidence, nil
}
