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
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/deploymentprofile"
)

func d(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestVerifySlice14RCCLIAndTamperRejection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := deploymentprofile.ReleaseCandidateManifest{
		Version:        1,
		RunID:          "slice14-rc-20261215",
		ObservedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		ProfileDigest:  d("profile"),
		ConfigDigest:   d("config"),
		IdentityDigest: d("identity"),
		TopologyDigest: d("topology"),
		Scenarios: []deploymentprofile.ReleaseCandidateScenario{
			{Name: "backup_restore_e2e", Outcome: "passed", ObservationDigest: d("s1")},
			{Name: "dependency_loss_e2e", Outcome: "passed", ObservationDigest: d("s2")},
			{Name: "development_e2e", Outcome: "passed", ObservationDigest: d("s3")},
			{Name: "encrypted_recording_e2e", Outcome: "passed", ObservationDigest: d("s4")},
			{Name: "files_e2e", Outcome: "passed", ObservationDigest: d("s5")},
			{Name: "slo_collection_e2e", Outcome: "passed", ObservationDigest: d("s6")},
			{Name: "transfer_e2e", Outcome: "passed", ObservationDigest: d("s7")},
			{Name: "upgrade_canary_rollback_e2e", Outcome: "passed", ObservationDigest: d("s8")},
			{Name: "zero_cleanup_e2e", Outcome: "passed", ObservationDigest: d("s9")},
		},
		NonClaims: []string{"hostile_workload_isolation"},
	}
	m.ManifestDigest = m.CanonicalDigest()
	payload, err := m.CanonicalPayload()
	if err != nil {
		t.Fatal(err)
	}
	m.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, payload))

	dir := t.TempDir()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	mPath := filepath.Join(dir, "rc-manifest.json")
	pPath := filepath.Join(dir, "rc-manifest.pub")
	if err := os.WriteFile(mPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pPath, pub, 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := run([]string{"-manifest", mPath, "-public-key", pPath}, &out); err != nil {
		t.Fatalf("run() = %v", err)
	}
	if !strings.Contains(out.String(), "verified Slice 14 RC manifest") || !strings.Contains(out.String(), "scenarios=9") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	// Tampered manifest must be rejected.
	tampered := bytes.Replace(raw, []byte("slice14-rc-20261215"), []byte("slice14-rc-TAMPERED"), 1)
	if err := os.WriteFile(mPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-manifest", mPath, "-public-key", pPath}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected tampered RC manifest to be rejected")
	}
}
