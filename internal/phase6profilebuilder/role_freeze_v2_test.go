package phase6profilebuilder

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/phase6rolecandidate"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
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
	read := func() (phase6security.ProfileV2, Slice6V2RoleImageReview) {
		t.Helper()
		var draft phase6security.ProfileV2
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
		draft.CodingExecution.Budget = phase6security.CodingExecutionProfileBudget{}
		material.Control.PublicKeyDigest, bootstrap.KeyDigest = bootstrap.KeyDigest, ""
		for i := range draft.Principals {
			p := &draft.Principals[i]
			switch p.Name {
			case "provider-docker-control", "provider-docker-control-tls-agent", "provider-artifact-scanner-tls-agent",
				phase6security.ScannerArtifactTarget:
				material.Images[p.Name] = v2PrincipalImage(*p)
				p.ImageReference, p.ImageDigest, p.ImageLocation = "", "", ""
				p.ImageIdentityKind, p.ImagePlatform, p.ImageSelectedManifestDigest, p.ImageConfigDigest = "", "", "", ""
			}
		}
		for i := range bootstrap.Launches {
			claim := &bootstrap.Launches[i]
			source := phase6rolecandidate.SourceInputs{SourceRevision: claim.SourceRevision, SourceTreeDigest: claim.SourceTreeDigest}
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
	if _, err := phase6security.DecodeV2(document); err == nil {
		t.Fatal("held result was admitted through the public decoder")
	}
	draft, material = read()
	for i := range draft.Principals {
		p := &draft.Principals[i]
		if p.Name != phase6security.ScannerArtifactTarget {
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
	var frozen phase6security.ProfileV2
	if err := json.Unmarshal(document, &frozen); err != nil {
		t.Fatal(err)
	}
	for _, principal := range frozen.Principals {
		if principal.Name == phase6security.ScannerArtifactTarget && principal.ImagePlatform != "linux/arm64" {
			t.Fatal("rewrote a matching Scanner platform declaration")
		}
	}
	for name, change := range map[string]func(*phase6security.ProfileV2){
		"frozen document": func(p *phase6security.ProfileV2) { p.ProfileDigest = "already bound" },
		"rule conflict": func(p *phase6security.ProfileV2) {
			p.ArtifactScanner.RuleManifestDigest = "sha256:" + strings.Repeat("1", 64)
		},
		"key conflict": func(p *phase6security.ProfileV2) {
			p.DockerControl.OperatorBootstrap.KeyDigest = "sha256:" + strings.Repeat("1", 64)
		},
		"budget conflict": func(p *phase6security.ProfileV2) { p.CodingExecution.Budget.ResidentContainers = 5 },
		"other topology":  func(p *phase6security.ProfileV2) { p.ProviderDatabases = nil },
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
