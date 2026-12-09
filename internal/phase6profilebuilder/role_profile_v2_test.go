package phase6profilebuilder

import (
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

func TestSlice6V2RoleDeclarationBindsReopenedMaterial(t *testing.T) {
	const controlName = "provider-docker-control"
	const controlAgent = "provider-docker-control-tls-agent"
	const scannerAgent = "provider-artifact-scanner-tls-agent"
	const scannerName = phase6security.ScannerArtifactTarget
	tests := []struct {
		name   string
		change func(*slice6V2RoleDeclaration, *Slice6V2RoleImageReview)
	}{
		{name: "matching sources"},
		{name: "same ARM64 platform", change: func(d *slice6V2RoleDeclaration, _ *Slice6V2RoleImageReview) {
			d.profile.Principals[0].ImagePlatform = "linux/arm64"
		}},
		{name: "different Scanner OCI config", change: func(d *slice6V2RoleDeclaration, _ *Slice6V2RoleImageReview) {
			d.profile.Principals[2].ImageConfigDigest = "different"
		}},
		{name: "missing Scanner TLS principal", change: func(d *slice6V2RoleDeclaration, _ *Slice6V2RoleImageReview) {
			d.profile.Principals = d.profile.Principals[:3]
		}},
		{name: "different Control key pin", change: func(d *slice6V2RoleDeclaration, _ *Slice6V2RoleImageReview) {
			d.bootstrap.Bootstrap.KeyDigest = "different"
		}},
		{name: "different Control probe bytes", change: func(d *slice6V2RoleDeclaration, _ *Slice6V2RoleImageReview) {
			d.bootstrap.Bootstrap.Launches[0].ProbeDigest = "different"
		}},
		{name: "different Control TLS executable", change: func(d *slice6V2RoleDeclaration, _ *Slice6V2RoleImageReview) {
			d.bootstrap.Bootstrap.Launches[1].ExecutableDigest = "different"
		}},
		{name: "different Provider launch source", change: func(d *slice6V2RoleDeclaration, _ *Slice6V2RoleImageReview) {
			d.bootstrap.Bootstrap.Launches[2].SourceRevision = "different"
		}},
		{name: "different rule digest", change: func(d *slice6V2RoleDeclaration, _ *Slice6V2RoleImageReview) {
			d.profile.ArtifactScanner.RuleManifestDigest = "different"
		}},
		{name: "missing rules proof", change: func(_ *slice6V2RoleDeclaration, material *Slice6V2RoleImageReview) {
			material.ScannerRules = nil
		}},
	}
	for index, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var d slice6V2RoleDeclaration
			d.profile.ArtifactScanner = phase6security.ArtifactScannerAuthorityV2{RuleManifestDigest: "rules", RuleStorageID: "rule-storage"}
			d.bootstrap = phase6security.ControlBootstrapReview{ProfileDigest: "profile", ProfileBytesDigest: "profile-bytes",
				Source: &phase6security.ControlSourceReview{Source: phase6security.ControlSourceAccessV1{
					IntentDigest: "source-intent", SealDigest: "declared-seal",
				}},
				Bootstrap: phase6security.ControlOperatorBootstrapV1{KeyDigest: "bootstrap-key",
					Launches: []phase6security.ControlServiceLaunchV1{
						{Deployment: controlName, Target: phase6security.ControlTrustTarget, SourceRevision: "rev", SourceTreeDigest: "tree",
							ExecutableDigest: "control-role", LoaderDigest: "loader", ProbeDigest: "probe"},
						{Deployment: controlAgent, Target: "workload-tls-agent", SourceRevision: "rev", SourceTreeDigest: "tree",
							ExecutableDigest: "tls-role", LoaderDigest: "loader"},
						{Deployment: "provider-runtime", Target: "core", SourceRevision: "rev", SourceTreeDigest: "tree"},
					}}}
			material := Slice6V2RoleImageReview{ScannerRules: &Slice6V2ScannerRuleReview{ManifestDigest: "rules"},
				Slice6V2ControlImageReview: Slice6V2ControlImageReview{
					Control: phase6rolecandidate.ControlArtifactReview{PublicKeyDigest: "bootstrap-key",
						Source:     phase6rolecandidate.SourceInputs{SourceRevision: "rev", SourceTreeDigest: "tree"},
						RoleDigest: "control-role", LoaderDigest: "loader", ProbeDigest: "probe"},
					DedicatedTLS: phase6rolecandidate.DedicatedTLSArtifactReview{RoleDigest: "tls-role", LoaderDigest: "loader"},
					Images:       make(map[string]ImageBinding),
				}}
			for _, name := range []string{controlName, controlAgent, scannerName, scannerAgent} {
				identity := name
				if name == scannerAgent {
					identity = controlAgent
				}
				binding := ImageBinding{Location: "local", Kind: phase6security.ImageIdentityOCIIndex,
					Reference: identity, Digest: identity, Platform: "linux/arm64/v8",
					SelectedManifestDigest: identity + "-manifest", ConfigDigest: identity + "-config"}
				material.Images[name] = binding
				d.profile.Principals = append(d.profile.Principals, phase6security.Principal{Name: name,
					ImageReference: binding.Reference, ImageDigest: binding.Digest, ImageLocation: binding.Location,
					ImageIdentityKind: binding.Kind, ImagePlatform: binding.Platform,
					ImageSelectedManifestDigest: binding.SelectedManifestDigest, ImageConfigDigest: binding.ConfigDigest})
			}
			if tc.change != nil {
				tc.change(&d, &material)
			}
			got, err := d.bind(material)
			if index < 2 {
				want := Slice6V2RoleProfileReview{ProfileDigest: "profile", ProfileBytesDigest: "profile-bytes", RuleStorageID: "rule-storage",
					SourceIntentDigest: "source-intent", DeclaredSealDigest: "declared-seal"}
				if err != nil || got == nil || *got != want {
					t.Fatalf("matching role declaration refused: %v", err)
				}
			} else if err == nil || got != nil {
				t.Fatal("mismatched declaration produced a role binding")
			}
		})
	}
}
