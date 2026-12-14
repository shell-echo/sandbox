package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/phase6supplychain"
)

func digestBytes(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func TestVerifySlice7CLIAndTamperRejection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sbomDir := filepath.Join(dir, "sboms")
	provDir := filepath.Join(dir, "prov")
	if err := os.MkdirAll(sbomDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(provDir, 0o700); err != nil {
		t.Fatal(err)
	}
	commit := "3c4cced261809f882e77d9cd4e5f27d6b16c8b16"
	indexDigest := digestBytes([]byte("multi-arch-index"))
	indexHex := strings.TrimPrefix(indexDigest, "sha256:")

	sbom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"github.com/gin-gonic/gin","version":"v1.12.0","purl":"pkg:golang/github.com/gin-gonic/gin@v1.12.0"}]}`)
	prov := []byte(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":"ghcr.io/shell-echo/sandbox-runtime","digest":{"sha256":"` + indexHex + `"}}],"predicate":{"buildDefinition":{"buildType":"https://github.com/shell-echo/sandbox-runtime/application-image/v1","resolvedDependencies":[{"uri":"git+https://github.com/shell-echo/sandbox-runtime","digest":{"gitCommit":"` + commit + `"}}]}}}`)
	for _, slug := range []string{"product-linux-amd64", "product-linux-arm64-v8"} {
		if err := os.WriteFile(filepath.Join(sbomDir, slug+".cdx.json"), sbom, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(provDir, slug+".slsa.json"), prov, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	bundle := phase6supplychain.Bundle{
		Protocol:               phase6supplychain.BundleProtocol,
		Version:                phase6supplychain.BundleVersion,
		Revision:               commit,
		SourceTreeDigest:       digestBytes([]byte("tree")),
		BuilderBaseDigest:      "sha256:51a7c389a5ddaf82f527191a1e9bff9928655130a44e4975dd1d7e0acf59f1ae",
		RuntimeBaseDigest:      "sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6",
		SourceDateEpoch:        0,
		ReproducibleBuildFlags: []string{"-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid="},
		Images: []phase6supplychain.ReleaseImage{
			{
				Role:           "product",
				ImageLocation:  "registry",
				ImageReference: "ghcr.io/shell-echo/sandbox-runtime@" + indexDigest,
				IndexDigest:    indexDigest,
				Platforms: []phase6supplychain.PlatformArtifact{
					{
						Platform:           "linux/amd64",
						ManifestDigest:     digestBytes([]byte("m-amd64")),
						ConfigDigest:       digestBytes([]byte("c-amd64")),
						RunningImageID:     digestBytes([]byte("r-amd64")),
						BinaryDigest:       digestBytes([]byte("b-amd64")),
						ReproBuildVerified: true,
						SBOMDigest:         digestBytes(sbom),
						ProvenanceDigest:   digestBytes(prov),
					},
					{
						Platform:           "linux/arm64/v8",
						ManifestDigest:     digestBytes([]byte("m-arm64")),
						ConfigDigest:       digestBytes([]byte("c-arm64")),
						RunningImageID:     digestBytes([]byte("r-arm64")),
						BinaryDigest:       digestBytes([]byte("b-arm64")),
						ReproBuildVerified: true,
						SBOMDigest:         digestBytes(sbom),
						ProvenanceDigest:   digestBytes(prov),
					},
				},
			},
		},
		LicenseCompliance: phase6supplychain.LicenseComplianceRecord{
			DistributionReady: true,
			Entries: []phase6supplychain.LicenseEntry{
				{
					Component:        "alpine:3",
					Category:         "base",
					Version:          "3.23",
					UpstreamSource:   "https://alpinelinux.org/",
					SPDXExpression:   "MIT",
					NoticeTextDigest: digestBytes([]byte("mit-notice")),
				},
			},
		},
	}
	if err := bundle.Freeze(); err != nil {
		t.Fatal(err)
	}
	sig, err := phase6supplychain.SignBundle(bundle, priv)
	if err != nil {
		t.Fatal(err)
	}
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

	var out bytes.Buffer
	if err := run([]string{
		"-bundle", bundlePath,
		"-signature", sigPath,
		"-public-key", pubPath,
		"-sbom-dir", sbomDir,
		"-provenance-dir", provDir,
	}, &out); err != nil {
		t.Fatalf("run() = %v", err)
	}
	if !strings.Contains(out.String(), "verified Slice 7 supply-chain bundle") || !strings.Contains(out.String(), "sboms=2 provenances=2") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	// Tampering one SBOM file must fail closed.
	if err := os.WriteFile(filepath.Join(sbomDir, "product-linux-arm64-v8.cdx.json"), append(sbom, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{
		"-bundle", bundlePath,
		"-signature", sigPath,
		"-public-key", pubPath,
		"-sbom-dir", sbomDir,
		"-provenance-dir", provDir,
	}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected tampered SBOM to be rejected")
	}
}
