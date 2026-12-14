package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/artifactverify"
)

func TestVerifyConfiguredStartupArtifacts(t *testing.T) {
	// Unconfigured passes cleanly.
	t.Setenv(envArtifactManifest, "")
	t.Setenv(envArtifactSignature, "")
	t.Setenv(envArtifactPublicKey, "")
	if err := verifyConfiguredStartupArtifacts(); err != nil {
		t.Fatalf("unconfigured err = %v", err)
	}

	// Partial configuration fails closed.
	t.Setenv(envArtifactManifest, "/nonexistent/manifest.json")
	if err := verifyConfiguredStartupArtifacts(); err == nil {
		t.Fatal("expected partial configuration to fail closed")
	}

	// Valid signed mode-0600 artifact manifest passes.
	dir := t.TempDir()
	payload := []byte("immutable-release-config")
	payloadPath := filepath.Join(dir, "release.cfg")
	if err := os.WriteFile(payloadPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	m := artifactverify.Manifest{
		Version:  1,
		Revision: "3c4cced261809f882e77d9cd4e5f27d6b16c8b16",
		Artifacts: []artifactverify.File{
			{Name: "release.cfg", Path: payloadPath, Digest: "sha256:" + hex.EncodeToString(sum[:]), Mode: 0o600},
		},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, raw)
	mPath := filepath.Join(dir, "manifest.json")
	sPath := filepath.Join(dir, "manifest.sig")
	pPath := filepath.Join(dir, "manifest.pub")
	for _, f := range []struct {
		p string
		d []byte
	}{{mPath, raw}, {sPath, sig}, {pPath, pub}} {
		if err := os.WriteFile(f.p, f.d, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(envArtifactManifest, mPath)
	t.Setenv(envArtifactSignature, sPath)
	t.Setenv(envArtifactPublicKey, pPath)
	if err := verifyConfiguredStartupArtifacts(); err != nil {
		t.Fatalf("valid manifest err = %v", err)
	}

	// Tampered payload fails closed.
	if err := os.WriteFile(payloadPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyConfiguredStartupArtifacts(); err == nil {
		t.Fatal("expected tampered artifact to fail closed")
	}
}
