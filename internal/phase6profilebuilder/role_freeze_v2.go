package phase6profilebuilder

import (
	"context"
	"encoding/json"
	"maps"

	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

// FreezeSlice6V2RoleProfile completes the material bindings in a canonical
// v2 topology draft. It emits the held Profile only after reopening the
// original images, rules, intent and seal and validating the full field chain.
func FreezeSlice6V2RoleProfile(ctx context.Context, in Slice6V2RoleImageInputs) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || in.ScannerRules == nil || in.ControlStorage == nil ||
		!cleanAbsolute(in.Profile) || !outsideSource(in.Control.SourceRoot, in.Profile) {
		return nil, ErrInvalidRoleProfile
	}
	originals, err := slice6RoleProfileOriginals(in)
	if err != nil {
		return nil, err
	}
	var document []byte
	err = phase6rolecandidate.ReviewPrivateOriginals(ctx, originals, func(raw [][]byte) error {
		var draft phase6security.ProfileV2
		if phase6fdloader.DecodeCanonical(raw[0], &draft) != nil || draft.Protocol != phase6security.ProtocolIDV2 ||
			draft.Version != phase6security.VersionV2 || draft.ProfileDigest != "" || draft.DockerControl.SourceAccess == nil {
			return ErrInvalidRoleProfile
		}
		if err := verifySlice6V2ControlStorage(*draft.DockerControl.SourceAccess, raw[1], raw[2]); err != nil {
			return err
		}
		materials, err := reviewSlice6V2RoleMaterials(ctx, in)
		if err != nil {
			return err
		}
		document, err = freezeV2RoleDraft(draft, materials)
		return err
	})
	if err != nil {
		clear(document)
		return nil, err
	}
	return document, nil
}

func freezeV2RoleDraft(draft phase6security.ProfileV2, material Slice6V2RoleImageReview) ([]byte, error) {
	if draft.ProfileDigest != "" || len(material.Images) != 4 || material.ScannerRules == nil ||
		draft.CodingExecution == nil || draft.DockerControl.OperatorBootstrap == nil || draft.DockerControl.SourceAccess == nil {
		return nil, ErrInvalidRoleProfile
	}
	pending := maps.Clone(material.Images)
	for i := range draft.Principals {
		p := &draft.Principals[i]
		want, found := pending[p.Name]
		if !found {
			continue
		}
		if !fillV2RoleImage(p, want) {
			return nil, ErrInvalidRoleProfile
		}
		delete(pending, p.Name)
	}
	bootstrap := draft.DockerControl.OperatorBootstrap
	if len(pending) != 0 || bootstrap.Target != phase6security.ControlTrustTarget ||
		!fillV2RoleValue(&bootstrap.KeyDigest, material.Control.PublicKeyDigest) ||
		!fillV2RoleValue(&draft.ArtifactScanner.RuleManifestDigest, material.ScannerRules.ManifestDigest) {
		return nil, ErrInvalidRoleProfile
	}
	for i := range bootstrap.Launches {
		claim := &bootstrap.Launches[i]
		switch claim.Deployment {
		case "provider-docker-control":
			if !fillV2Launch(claim, material.Control.Source, material.Control.RoleDigest, material.Control.LoaderDigest, material.Control.ProbeDigest) {
				return nil, ErrInvalidRoleProfile
			}
		case "provider-docker-control-tls-agent":
			if !fillV2Launch(claim, material.DedicatedTLS.Source, material.DedicatedTLS.RoleDigest, material.DedicatedTLS.LoaderDigest, "") {
				return nil, ErrInvalidRoleProfile
			}
		}
	}
	budget, err := phase6security.CalculateCodingExecutionProfileBudget(draft.Principals, draft.SandboxIdentitySlots,
		draft.CodingExecution.Template, draft.SandboxGatewayLimits, draft.ExternalResourceLimits)
	if err != nil || draft.CodingExecution.Budget != (phase6security.CodingExecutionProfileBudget{}) && draft.CodingExecution.Budget != budget {
		return nil, ErrInvalidRoleProfile
	}
	draft.CodingExecution.Budget = budget
	draft.ProfileDigest = draft.Digest()
	document, err := json.Marshal(draft)
	if err != nil {
		return nil, ErrInvalidRoleProfile
	}
	declaration, err := decodeSlice6V2RoleDeclaration(document)
	if err != nil {
		return nil, err
	}
	if _, err := declaration.bind(material); err != nil {
		return nil, err
	}
	return document, nil
}

func fillV2RoleImage(principal *phase6security.Principal, image ImageBinding) bool {
	platform := v2PrincipalImage(*principal).Platform
	if !fillV2RoleValue(&platform, image.Platform) ||
		!fillV2RoleValue(&principal.ImageReference, image.Reference) ||
		!fillV2RoleValue(&principal.ImageDigest, image.Digest) ||
		!fillV2RoleValue(&principal.ImageLocation, image.Location) ||
		!fillV2RoleValue(&principal.ImageIdentityKind, image.Kind) ||
		!fillV2RoleValue(&principal.ImageSelectedManifestDigest, image.SelectedManifestDigest) ||
		!fillV2RoleValue(&principal.ImageConfigDigest, image.ConfigDigest) {
		return false
	}
	if principal.ImagePlatform == "" {
		principal.ImagePlatform = platform
	}
	return true
}

func fillV2Launch(claim *phase6security.ControlServiceLaunchV1, source phase6rolecandidate.SourceInputs, role, loader, probe string) bool {
	return fillV2RoleValue(&claim.SourceRevision, source.SourceRevision) &&
		fillV2RoleValue(&claim.SourceTreeDigest, source.SourceTreeDigest) &&
		fillV2RoleValue(&claim.ExecutableDigest, role) &&
		fillV2RoleValue(&claim.LoaderDigest, loader) &&
		fillV2RoleValue(&claim.ProbeDigest, probe)
}

func fillV2RoleValue(field *string, value string) bool {
	if *field != "" && *field != value {
		return false
	}
	*field = value
	return true
}
