package phase6profilebuilder

import (
	"context"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

// Slice6V2ControlImageInputs names the original material for three of the
// Profile v2 deployments. Both images are built from the same source.
type Slice6V2ControlImageInputs struct {
	Control      phase6rolecandidate.ControlArtifactInput      `json:"control"`
	DedicatedTLS phase6rolecandidate.DedicatedTLSArtifactInput `json:"dedicated_tls"`
}

// Slice6V2ControlImageReview is the held Control and dedicated TLS portion
// of Profile v2 image supply. The full freeze must reopen the original paths.
type Slice6V2ControlImageReview struct {
	Admission    string                                         `json:"admission"`
	Control      phase6rolecandidate.ControlArtifactReview      `json:"control"`
	DedicatedTLS phase6rolecandidate.DedicatedTLSArtifactReview `json:"dedicated_tls"`
	Images       map[string]ImageBinding                        `json:"images"`
}

// ReviewSlice6V2ControlImages opens the exact Control and TLS originals and
// derives their three fixed deployment bindings. The TLS agents share the
// image identity while their subjects and private configuration are distinct.
func ReviewSlice6V2ControlImages(ctx context.Context, in Slice6V2ControlImageInputs) (Slice6V2ControlImageReview, error) {
	if ctx == nil || ctx.Err() != nil || in.Control.IndexDigest == in.DedicatedTLS.IndexDigest {
		return Slice6V2ControlImageReview{}, ErrInvalidImageSupply
	}
	control, err := phase6rolecandidate.ReviewControlArtifact(ctx, in.Control)
	if err != nil {
		return Slice6V2ControlImageReview{}, err
	}
	tls, err := phase6rolecandidate.ReviewDedicatedTLSArtifact(ctx, in.Control, in.DedicatedTLS)
	if err != nil || ctx.Err() != nil {
		return Slice6V2ControlImageReview{}, ErrInvalidImageSupply
	}
	if control.Source.SourceRevision != tls.Source.SourceRevision || control.Source.SourceTreeDigest != tls.Source.SourceTreeDigest ||
		control.Source.Platform != tls.Source.Platform || control.Source.ToolchainDigest != tls.Source.ToolchainDigest ||
		control.InheritedBase.BaseManifestDigest != tls.InheritedBase.BaseManifestDigest ||
		control.InheritedBase.BaseConfigDigest != tls.InheritedBase.BaseConfigDigest || control.LoaderDigest != tls.LoaderDigest {
		return Slice6V2ControlImageReview{}, ErrInvalidImageSupply
	}
	tlsBinding := localControlImageBinding(tls.InheritedBase)
	return Slice6V2ControlImageReview{Admission: "held-not-a-permit", Control: control, DedicatedTLS: tls,
		Images: map[string]ImageBinding{
			"provider-docker-control":             localControlImageBinding(control.InheritedBase),
			"provider-docker-control-tls-agent":   tlsBinding,
			"provider-artifact-scanner-tls-agent": tlsBinding,
		}}, nil
}

func localControlImageBinding(proof phase6rolecandidate.InheritedBaseCorrespondence) ImageBinding {
	return ImageBinding{Reference: proof.CandidateDigest, Digest: proof.CandidateDigest, Location: "local",
		Kind: phase6security.ImageIdentityOCIIndex, Platform: proof.Platform, SelectedManifestDigest: proof.CandidateSelectedManifestDigest,
		ConfigDigest: proof.CandidateConfigDigest}
}

// Slice6V2RoleImageInputs adds the Scanner main image to the three Control
// and TLS deployment bindings.
type Slice6V2RoleImageInputs struct {
	Slice6V2ControlImageInputs
	Scanner        phase6rolecandidate.ScannerArtifactInput `json:"scanner"`
	ScannerRules   *Slice6V2ScannerRuleInputs               `json:"scanner_rules,omitempty"`
	Profile        string                                   `json:"profile,omitempty"`
	ControlStorage *Slice6V2ControlStorageInputs            `json:"control_storage,omitempty"`
}

// Slice6V2RoleImageReview supplies four held image bindings. The rule
// snapshot, runtime launch and remaining Profile inputs have their own gates.
type Slice6V2RoleImageReview struct {
	Slice6V2ControlImageReview
	Scanner      phase6rolecandidate.ScannerArtifactReview `json:"scanner"`
	ScannerRules *Slice6V2ScannerRuleReview                `json:"scanner_rules,omitempty"`
	Profile      *Slice6V2RoleProfileReview                `json:"profile,omitempty"`
}

func ReviewSlice6V2RoleImages(ctx context.Context, in Slice6V2RoleImageInputs) (Slice6V2RoleImageReview, error) {
	if ctx == nil || ctx.Err() != nil {
		return Slice6V2RoleImageReview{}, ErrInvalidImageSupply
	}
	if in.Profile != "" {
		return reviewSlice6V2RoleProfile(ctx, in)
	}
	if in.ControlStorage != nil {
		return Slice6V2RoleImageReview{}, ErrInvalidControlStorageSupply
	}
	return reviewSlice6V2RoleMaterials(ctx, in)
}

func reviewSlice6V2RoleMaterials(ctx context.Context, in Slice6V2RoleImageInputs) (Slice6V2RoleImageReview, error) {
	if in.ScannerRules != nil {
		switch in.Control.SourceRevision {
		case scannerRuleOriginalSourceRevision, scannerRuleSuccessorSourceRevision, scannerRuleProfileV2AdmittedSourceRevision:
		default:
			return Slice6V2RoleImageReview{}, ErrInvalidScannerRuleSupply
		}
	}
	if in.Scanner.IndexDigest == in.Control.IndexDigest || in.Scanner.IndexDigest == in.DedicatedTLS.IndexDigest ||
		in.Scanner.Archive == in.Control.Archive || in.Scanner.Archive == in.DedicatedTLS.Archive {
		return Slice6V2RoleImageReview{}, ErrInvalidImageSupply
	}
	review, err := ReviewSlice6V2ControlImages(ctx, in.Slice6V2ControlImageInputs)
	if err != nil {
		return Slice6V2RoleImageReview{}, err
	}
	scanner, err := phase6rolecandidate.ReviewScannerArtifact(ctx, in.Control, in.Scanner)
	if err != nil || ctx.Err() != nil {
		return Slice6V2RoleImageReview{}, ErrInvalidImageSupply
	}
	source := review.Control.Source
	if scanner.Source.SourceRevision != source.SourceRevision || scanner.Source.SourceTreeDigest != source.SourceTreeDigest ||
		scanner.Source.Platform != source.Platform || scanner.Source.ToolchainDigest != source.ToolchainDigest {
		return Slice6V2RoleImageReview{}, ErrInvalidImageSupply
	}
	var rules *Slice6V2ScannerRuleReview
	if in.ScannerRules != nil {
		verified, err := ReviewSlice6V2ScannerRules(ctx, *in.ScannerRules, time.Now().UTC())
		if err != nil || verified.EngineManifestDigest != scanner.InheritedBase.BaseManifestDigest {
			return Slice6V2RoleImageReview{}, ErrInvalidScannerRuleSupply
		}
		rules = &verified
	}
	review.Images[phase6security.ScannerArtifactTarget] = localControlImageBinding(scanner.InheritedBase)
	return Slice6V2RoleImageReview{Slice6V2ControlImageReview: review, Scanner: scanner, ScannerRules: rules}, nil
}
