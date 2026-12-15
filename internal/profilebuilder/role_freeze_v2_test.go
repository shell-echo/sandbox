package profilebuilder

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/rolecandidate"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// TestExportControlSourceCandidateProfile supplies a complete synthetic
// trust-v4 declaration for this cross-package construction test.
func TestSlice6V2RoleFreezeResolvesCanonicalDraft(t *testing.T) {
	dir := os.Getenv("SANDBOX_RUNTIME_CONTROL_SOURCE_PROFILE_OUTPUT")
	if dir == "" {
		t.Skip("explicit synthetic declaration export")
	}
	original, err := os.ReadFile(filepath.Join(dir, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	read := func() (securityprofile.ProfileV2, Slice6V2RoleImageReview) {
		t.Helper()
		var draft securityprofile.ProfileV2
		if err := json.Unmarshal(original, &draft); err != nil {
			t.Fatal(err)
		}
		bootstrap := draft.DockerControl.OperatorBootstrap
		material := Slice6V2RoleImageReview{
			Slice6V2ControlImageReview: Slice6V2ControlImageReview{Images: make(map[string]ImageBinding)},
			ScannerRules:               &Slice6V2ScannerRuleReview{ManifestDigest: draft.ArtifactScanner.RuleManifestDigest},
		}
		draft.ProfileDigest = ""
		draft.ArtifactScanner.RuleManifestDigest = ""
		draft.CodingExecution.Budget = securityprofile.CodingExecutionProfileBudget{}
		material.Control.PublicKeyDigest, bootstrap.KeyDigest = bootstrap.KeyDigest, ""
		for i := range draft.Principals {
			p := &draft.Principals[i]
			switch p.Name {
			case "provider-docker-control", "provider-docker-control-tls-agent", "provider-artifact-scanner-tls-agent",
				securityprofile.ScannerArtifactTarget:
				material.Images[p.Name] = v2PrincipalImage(*p)
				p.ImageReference, p.ImageDigest, p.ImageLocation = "", "", ""
				p.ImageIdentityKind, p.ImagePlatform, p.ImageSelectedManifestDigest, p.ImageConfigDigest = "", "", "", ""
			}
		}
		for i := range bootstrap.Launches {
			claim := &bootstrap.Launches[i]
			source := rolecandidate.SourceInputs{SourceRevision: claim.SourceRevision, SourceTreeDigest: claim.SourceTreeDigest}
			switch claim.Deployment {
			case "provider-docker-control":
				material.Control.Source = source
				material.Control.RoleDigest, material.Control.LoaderDigest, material.Control.ProbeDigest = claim.ExecutableDigest, claim.LoaderDigest, claim.ProbeDigest
			case "provider-docker-control-tls-agent":
				material.DedicatedTLS.Source = source
				material.DedicatedTLS.RoleDigest, material.DedicatedTLS.LoaderDigest = claim.ExecutableDigest, claim.LoaderDigest
			default:
				continue
			}
			claim.SourceRevision, claim.SourceTreeDigest, claim.ExecutableDigest, claim.LoaderDigest, claim.ProbeDigest = "", "", "", "", ""
		}
		return draft, material
	}
	draft, material := read()
	document, err := freezeV2RoleDraft(draft, material)
	if err != nil || !bytes.Equal(document, original) {
		t.Fatal("held freeze did not reproduce the complete canonical declaration", err)
	}
	if _, err := securityprofile.DecodeV2(document); err == nil {
		t.Fatal("held result was admitted through the public decoder")
	}
	draft, material = read()
	for i := range draft.Principals {
		p := &draft.Principals[i]
		if p.Name != securityprofile.ScannerArtifactTarget {
			continue
		}
		image := material.Images[p.Name]
		image.Platform = "linux/arm64/v8"
		material.Images[p.Name] = image
		p.ImagePlatform, p.ImageDigest = "linux/arm64", image.Digest
	}
	document, err = freezeV2RoleDraft(draft, material)
	if err != nil {
		t.Fatal("matching partial Scanner identity refused", err)
	}
	var frozen securityprofile.ProfileV2
	if err := json.Unmarshal(document, &frozen); err != nil {
		t.Fatal(err)
	}
	for _, principal := range frozen.Principals {
		if principal.Name == securityprofile.ScannerArtifactTarget && principal.ImagePlatform != "linux/arm64" {
			t.Fatal("rewrote a matching Scanner platform declaration")
		}
	}
	for name, change := range map[string]func(*securityprofile.ProfileV2){
		"frozen document": func(p *securityprofile.ProfileV2) { p.ProfileDigest = "already bound" },
		"rule conflict": func(p *securityprofile.ProfileV2) {
			p.ArtifactScanner.RuleManifestDigest = "sha256:" + strings.Repeat("1", 64)
		},
		"key conflict": func(p *securityprofile.ProfileV2) {
			p.DockerControl.OperatorBootstrap.KeyDigest = "sha256:" + strings.Repeat("1", 64)
		},
		"budget conflict": func(p *securityprofile.ProfileV2) { p.CodingExecution.Budget.ResidentContainers = 5 },
		"other topology":  func(p *securityprofile.ProfileV2) { p.ProviderDatabases = nil },
	} {
		t.Run(name, func(t *testing.T) {
			draft, material := read()
			change(&draft)
			if document, err := freezeV2RoleDraft(draft, material); err == nil || document != nil {
				t.Fatal("conflicting draft produced a held Profile")
			}
		})
	}
}
