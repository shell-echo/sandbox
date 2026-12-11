package phase6slice6admission

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestVerifyV2RejectsInvalidInputsAndMissingBundle(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cases := []struct {
		name   string
		ctx    context.Context
		inputs CandidateInputsV2
	}{
		{
			name:   "nil context",
			ctx:    nil,
			inputs: CandidateInputsV2{RuntimeSourceRoot: tmp, EvidenceSourceRoot: tmp, BundleRoot: tmp, ManifestPath: filepath.Join(tmp, "manifest.json")},
		},
		{
			name:   "relative bundle root",
			ctx:    ctx,
			inputs: CandidateInputsV2{RuntimeSourceRoot: tmp, EvidenceSourceRoot: tmp, BundleRoot: "relative", ManifestPath: "relative/manifest.json"},
		},
		{
			name:   "manifest outside bundle root",
			ctx:    ctx,
			inputs: CandidateInputsV2{RuntimeSourceRoot: tmp, EvidenceSourceRoot: tmp, BundleRoot: tmp, ManifestPath: filepath.Join(tmp, "other.json")},
		},
		{
			name:   "missing manifest file",
			ctx:    ctx,
			inputs: CandidateInputsV2{RuntimeSourceRoot: tmp, EvidenceSourceRoot: tmp, BundleRoot: tmp, ManifestPath: filepath.Join(tmp, "manifest.json")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyV2(tc.ctx, tc.inputs); !errors.Is(err, ErrInvalidAdmission) {
				t.Fatalf("VerifyV2() err = %v, want %v", err, ErrInvalidAdmission)
			}
		})
	}
}
