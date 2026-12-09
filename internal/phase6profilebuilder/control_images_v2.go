package phase6profilebuilder

import (
	"context"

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
