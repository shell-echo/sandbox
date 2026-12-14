package phase6supplychain

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func sha256Hex(label string) string {
	sum := sha256.Sum256([]byte(label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validTestBundle(t *testing.T) Bundle {
	t.Helper()
	indexDigest := sha256Hex("app-index")
	b := Bundle{
		Protocol:               BundleProtocol,
		Version:                BundleVersion,
		Revision:               "3c4cced261809f882e77d9cd4e5f27d6b16c8b16",
		SourceTreeDigest:       sha256Hex("source-tree"),
		BuilderBaseDigest:      "sha256:51a7c389a5ddaf82f527191a1e9bff9928655130a44e4975dd1d7e0acf59f1ae",
		RuntimeBaseDigest:      "sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6",
		SourceDateEpoch:        0,
		ReproducibleBuildFlags: []string{"-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid="},
		Images: []ReleaseImage{
			{
				Role:           "product",
				ImageLocation:  "registry",
				ImageReference: "ghcr.io/shell-echo/sandbox-runtime@" + indexDigest,
				IndexDigest:    indexDigest,
				Platforms: []PlatformArtifact{
					{
						Platform:           "linux/amd64",
						ManifestDigest:     sha256Hex("amd64-manifest"),
						ConfigDigest:       sha256Hex("amd64-config"),
						RunningImageID:     sha256Hex("amd64-running-id"),
						BinaryDigest:       sha256Hex("amd64-bin"),
						ReproBuildVerified: true,
						SBOMDigest:         sha256Hex("amd64-sbom"),
						ProvenanceDigest:   sha256Hex("amd64-prov"),
					},
					{
						Platform:           "linux/arm64/v8",
						ManifestDigest:     sha256Hex("arm64-manifest"),
						ConfigDigest:       sha256Hex("arm64-config"),
						RunningImageID:     sha256Hex("arm64-running-id"),
						BinaryDigest:       sha256Hex("arm64-bin"),
						ReproBuildVerified: true,
						SBOMDigest:         sha256Hex("arm64-sbom"),
						ProvenanceDigest:   sha256Hex("arm64-prov"),
					},
				},
			},
		},
		LicenseCompliance: LicenseComplianceRecord{
			DistributionReady: true,
			Entries: []LicenseEntry{
				{
					Component:        "alpine:3",
					Category:         "base",
					Version:          "3.23",
					UpstreamSource:   "https://alpinelinux.org/",
					SPDXExpression:   "MIT",
					NoticeTextDigest: sha256Hex("alpine-notice"),
				},
				{
					Component:                "busybox",
					Category:                 "apk",
					Version:                  "1.37.0-r31",
					UpstreamSource:           "https://busybox.net/",
					SPDXExpression:           "GPL-2.0-only",
					NoticeTextDigest:         sha256Hex("busybox-notice"),
					Copyleft:                 true,
					CorrespondingSourceOffer: "https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.23-stable/main/busybox",
				},
				{
					Component:        "github.com/gin-gonic/gin",
					Category:         "go_module",
					Version:          "v1.12.0",
					UpstreamSource:   "https://github.com/gin-gonic/gin",
					SPDXExpression:   "MIT",
					NoticeTextDigest: sha256Hex("gin-notice"),
				},
			},
		},
		NonClaims: []string{"component supply-chain verification does not replace live deployment smoke"},
	}
	if err := b.Freeze(); err != nil {
		t.Fatalf("Freeze() = %v", err)
	}
	return b
}

func TestBundleSignAndVerifyFiles(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle := validTestBundle(t)
	sig, err := SignBundle(bundle, priv)
	if err != nil {
		t.Fatalf("SignBundle() = %v", err)
	}
	dir := t.TempDir()
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, "bundle.json")
	sigPath := filepath.Join(dir, "bundle.sig")
	pubPath := filepath.Join(dir, "bundle.pub")
	for _, f := range []struct {
		p string
		d []byte
	}{{bundlePath, raw}, {sigPath, sig}, {pubPath, pub}} {
		if err := os.WriteFile(f.p, f.d, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := VerifyFiles(bundlePath, sigPath, pubPath, true)
	if err != nil {
		t.Fatalf("VerifyFiles() = %v", err)
	}
	if got.BundleDigest != bundle.BundleDigest {
		t.Fatalf("BundleDigest = %s, want %s", got.BundleDigest, bundle.BundleDigest)
	}

	// 1-byte tamper on signature must fail.
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0x01
	if err := os.WriteFile(sigPath, badSig, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFiles(bundlePath, sigPath, pubPath, true); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered sig err = %v, want ErrInvalidSignature", err)
	}

	// Unknown JSON field must fail.
	if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	badJSON := append(raw[:len(raw)-1], []byte(`,"extra":true}`)...)
	if err := os.WriteFile(bundlePath, badJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFiles(bundlePath, sigPath, pubPath, true); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("unknown field err = %v, want ErrInvalidBundle", err)
	}
}

func TestBundleRejectsMutableTagsLocalImagesAndLicenseGaps(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Bundle)
		wantErr error
		dist    bool
	}{
		{
			name: "mutable tag latest",
			mutate: func(b *Bundle) {
				b.Images[0].ImageReference = "ghcr.io/shell-echo/sandbox-runtime:latest"
			},
			wantErr: ErrMutableReference,
		},
		{
			name: "tag plus digest rejected",
			mutate: func(b *Bundle) {
				b.Images[0].ImageReference = "ghcr.io/shell-echo/sandbox-runtime:v1@" + b.Images[0].IndexDigest
			},
			wantErr: ErrMutableReference,
		},
		{
			name: "local non-release image rejected",
			mutate: func(b *Bundle) {
				b.Images[0].ImageLocation = "local"
			},
			wantErr: ErrNonReleaseImage,
		},
		{
			name: "missing arm64 architecture",
			mutate: func(b *Bundle) {
				b.Images[0].Platforms = b.Images[0].Platforms[:1]
			},
			wantErr: ErrInvalidBundle,
		},
		{
			name: "unverified reproducibility",
			mutate: func(b *Bundle) {
				b.Images[0].Platforms[0].ReproBuildVerified = false
			},
			wantErr: ErrInvalidBundle,
		},
		{
			name: "unresolved custom license rejected",
			mutate: func(b *Bundle) {
				b.LicenseCompliance.Entries[0].SPDXExpression = "custom"
			},
			wantErr: ErrLicenseBlocked,
			dist:    true,
		},
		{
			name: "copyleft missing source offer blocks distribution",
			mutate: func(b *Bundle) {
				b.LicenseCompliance.Entries[1].CorrespondingSourceOffer = ""
			},
			wantErr: ErrLicenseBlocked,
			dist:    true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := validTestBundle(t)
			tc.mutate(&b)
			_ = b.Freeze()
			if err := b.Validate(tc.dist); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Validate() = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestVerifySBOMAndProvenanceDocuments(t *testing.T) {
	sbom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"github.com/gin-gonic/gin","version":"v1.12.0","purl":"pkg:golang/github.com/gin-gonic/gin@v1.12.0"}]}`)
	sbomSum := sha256.Sum256(sbom)
	sbomDigest := "sha256:" + hex.EncodeToString(sbomSum[:])
	if err := VerifySBOMDocument(sbom, sbomDigest); err != nil {
		t.Fatalf("VerifySBOMDocument() = %v", err)
	}
	tamperedSBOM := append([]byte(nil), sbom...)
	tamperedSBOM[len(tamperedSBOM)-2] = 'X'
	if err := VerifySBOMDocument(tamperedSBOM, sbomDigest); !errors.Is(err, ErrInvalidSBOM) {
		t.Fatalf("tampered SBOM err = %v, want ErrInvalidSBOM", err)
	}

	subjectDigest := sha256Hex("app-index")
	subjectHex := subjectDigest[len("sha256:"):]
	commit := "3c4cced261809f882e77d9cd4e5f27d6b16c8b16"
	prov := []byte(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":"ghcr.io/shell-echo/sandbox-runtime","digest":{"sha256":"` + subjectHex + `"}}],"predicate":{"buildDefinition":{"buildType":"https://github.com/shell-echo/sandbox-runtime/application-image/v1","resolvedDependencies":[{"uri":"git+https://github.com/shell-echo/sandbox-runtime","digest":{"gitCommit":"` + commit + `"}}]}}}`)
	provSum := sha256.Sum256(prov)
	provDigest := "sha256:" + hex.EncodeToString(provSum[:])
	if err := VerifyProvenanceDocument(prov, provDigest, commit, subjectDigest); err != nil {
		t.Fatalf("VerifyProvenanceDocument() = %v", err)
	}
	if err := VerifyProvenanceDocument(prov, provDigest, "0000000000000000000000000000000000000000", subjectDigest); !errors.Is(err, ErrInvalidProvenance) {
		t.Fatalf("wrong commit provenance err = %v, want ErrInvalidProvenance", err)
	}
}
