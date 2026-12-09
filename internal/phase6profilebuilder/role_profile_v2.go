package phase6profilebuilder

import (
	"context"
	"encoding/json"
	"errors"
	"maps"

	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

var ErrInvalidRoleProfile = errors.New("invalid Phase 6 Profile v2 role correspondence")

// Slice6V2RoleProfileReview names the exact held declaration that matched the
// reopened role images, rule material and Control public-key pin.
type Slice6V2RoleProfileReview struct {
	ProfileDigest      string `json:"profile_digest"`
	ProfileBytesDigest string `json:"profile_bytes_digest"`
	RuleStorageID      string `json:"rule_storage_id"`
	SourceIntentDigest string `json:"source_intent_digest"`
	DeclaredSealDigest string `json:"declared_seal_digest"`
	VerifiedSealDigest string `json:"verified_seal_digest,omitempty"`
}

type slice6V2RoleDeclaration struct {
	profile   phase6security.ProfileV2
	bootstrap phase6security.ControlBootstrapReview
}

func reviewSlice6V2RoleProfile(ctx context.Context, in Slice6V2RoleImageInputs) (Slice6V2RoleImageReview, error) {
	if in.ScannerRules == nil || !cleanAbsolute(in.Profile) ||
		!outsideSource(in.Control.SourceRoot, in.Profile) {
		return Slice6V2RoleImageReview{}, ErrInvalidRoleProfile
	}
	var out Slice6V2RoleImageReview
	var materialErr error
	originals, err := slice6RoleProfileOriginals(in)
	if err != nil {
		return out, err
	}
	var storageErr error
	err = phase6rolecandidate.ReviewPrivateOriginals(ctx, originals, func(documents [][]byte) error {
		declaration, err := decodeSlice6V2RoleDeclaration(documents[0])
		if err != nil {
			return err
		}
		if in.ControlStorage != nil {
			storageErr = verifySlice6V2ControlStorage(declaration.bootstrap.Source.Source, documents[1], documents[2])
			if storageErr != nil {
				return storageErr
			}
		}
		out, materialErr = reviewSlice6V2RoleMaterials(ctx, in)
		if materialErr != nil {
			return materialErr
		}
		out.Profile, err = declaration.bind(out)
		if err == nil && in.ControlStorage != nil {
			out.Profile.VerifiedSealDigest = out.Profile.DeclaredSealDigest
		}
		return err
	})
	if materialErr != nil {
		return Slice6V2RoleImageReview{}, materialErr
	}
	if storageErr != nil {
		return Slice6V2RoleImageReview{}, storageErr
	}
	if err != nil {
		return Slice6V2RoleImageReview{}, ErrInvalidRoleProfile
	}
	return out, nil
}

func decodeSlice6V2RoleDeclaration(document []byte) (slice6V2RoleDeclaration, error) {
	var declaration slice6V2RoleDeclaration
	bootstrap, err := phase6security.ReviewControlBootstrap(document)
	if err != nil || bootstrap.Bootstrap.Target != phase6security.ControlTrustTarget ||
		bootstrap.Source == nil || json.Unmarshal(document, &declaration.profile) != nil {
		return slice6V2RoleDeclaration{}, ErrInvalidRoleProfile
	}
	declaration.bootstrap = bootstrap
	return declaration, nil
}

func (d slice6V2RoleDeclaration) bind(images Slice6V2RoleImageReview) (*Slice6V2RoleProfileReview, error) {
	p := d.profile
	bootstrap := d.bootstrap
	if images.ScannerRules == nil || bootstrap.Source == nil || len(images.Images) != 4 ||
		p.ArtifactScanner.RuleManifestDigest != images.ScannerRules.ManifestDigest ||
		bootstrap.Bootstrap.KeyDigest != images.Control.PublicKeyDigest {
		return nil, ErrInvalidRoleProfile
	}
	expected := maps.Clone(images.Images)
	for _, principal := range p.Principals {
		want, selected := expected[principal.Name]
		if !selected {
			continue
		}
		if v2PrincipalImage(principal) != want {
			return nil, ErrInvalidRoleProfile
		}
		delete(expected, principal.Name)
	}
	if len(expected) != 0 || !matchesV2RoleLaunches(bootstrap.Bootstrap.Launches, images) {
		return nil, ErrInvalidRoleProfile
	}
	return &Slice6V2RoleProfileReview{ProfileDigest: bootstrap.ProfileDigest,
		ProfileBytesDigest: bootstrap.ProfileBytesDigest, RuleStorageID: p.ArtifactScanner.RuleStorageID,
		SourceIntentDigest: bootstrap.Source.Source.IntentDigest, DeclaredSealDigest: bootstrap.Source.Source.SealDigest}, nil
}

func v2PrincipalImage(principal phase6security.Principal) ImageBinding {
	platform := principal.ImagePlatform
	if platform == "linux/arm64" {
		platform = "linux/arm64/v8"
	}
	return ImageBinding{Reference: principal.ImageReference, Digest: principal.ImageDigest,
		Location: principal.ImageLocation, Kind: principal.ImageIdentityKind, Platform: platform,
		SelectedManifestDigest: principal.ImageSelectedManifestDigest, ConfigDigest: principal.ImageConfigDigest}
}

func matchesV2RoleLaunches(launches []phase6security.ControlServiceLaunchV1, images Slice6V2RoleImageReview) bool {
	source := images.Control.Source
	var control, tls bool
	for _, launch := range launches {
		if launch.SourceRevision != source.SourceRevision || launch.SourceTreeDigest != source.SourceTreeDigest {
			return false
		}
		switch launch.Deployment {
		case "provider-docker-control":
			control = launch.Target == phase6security.ControlTrustTarget && launch.ExecutableDigest == images.Control.RoleDigest &&
				launch.LoaderDigest == images.Control.LoaderDigest && launch.ProbeDigest == images.Control.ProbeDigest
		case "provider-docker-control-tls-agent":
			tls = launch.Target == "workload-tls-agent" && launch.ExecutableDigest == images.DedicatedTLS.RoleDigest &&
				launch.LoaderDigest == images.DedicatedTLS.LoaderDigest && launch.ProbeDigest == ""
		}
	}
	return control && tls
}
