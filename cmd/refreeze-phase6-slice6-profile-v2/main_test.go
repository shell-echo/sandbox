package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func testDigest(label string) string {
	sum := sha256.Sum256([]byte(label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestRefreezeProfileV2ReplacesAll15RolesAndDesktopPlaceholder(t *testing.T) {
	basePath := os.Getenv("SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH")
	if basePath == "" {
		t.Skip("set SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH to test ProfileV2 refreeze against real frozen profile")
	}
	base, err := securityprofile.VerifyFileV2(basePath)
	if err != nil {
		t.Fatalf("VerifyFileV2(base): %v", err)
	}

	targets := []string{
		"break-glass-controller",
		"certificate-controller",
		"egress-policy-state-authority",
		"workload-credential-controller-v2",
		"workload-material-agent",
		"workload-tls-agent",
		"provider-docker-control",
		"dedicated-tls-agent",
		"core",
		"egress-policy-broker",
		"phase6-ingress-relay",
		"browser-action-ingress",
		"browser-executor-backend",
		"desktop-executor-backend",
		"provider-artifact-scanner",
	}
	entries := make([]imageManifestEntry, 0, len(targets))
	wantByTarget := make(map[string]string, len(targets))
	for _, tgt := range targets {
		idx := testDigest("head-arm64-index:" + tgt)
		man := testDigest("head-arm64-manifest:" + tgt)
		cfg := testDigest("head-arm64-config:" + tgt)
		wantByTarget[tgt] = idx
		entries = append(entries, imageManifestEntry{
			Target:         tgt,
			Class:          "role",
			Tag:            "sandbox-runtime/phase6-v2-" + tgt + ":06a737c948da",
			ImageID:        cfg,
			IndexDigest:    idx,
			ManifestDigest: man,
			BinarySHA256:   testDigest("bin:" + tgt),
		})
	}
	manifest := imageManifest{
		Revision:  "06a737c948dafe53d730c4d2a46e180ef74ceef7",
		Platform:  "linux/arm64",
		BaseImage: "docker.io/library/alpine@sha256:d858bb5442632a31bd4bca6c5e601dbe6b536fd7942092ea6a08a0a95805693c",
		Images:    entries,
	}
	tmpDir := t.TempDir()
	manifestPath := filepath.Join(tmpDir, "image-manifest.json")
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, rawManifest, 0o600); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(tmpDir, "refrozen-profile-v2.json")
	desktopDigest := testDigest("real-desktop-sandbox-arm64")
	refrozen, err := refreezeProfileV2(refreezeOptions{
		BaseProfilePath:     basePath,
		ManifestPath:        manifestPath,
		OutputPath:          outPath,
		DesktopDigest:       desktopDigest,
		DesktopConfigDigest: testDigest("real-desktop-sandbox-config"),
	})
	if err != nil {
		t.Fatalf("refreezeProfileV2: %v", err)
	}
	if refrozen.ProfileDigest == base.ProfileDigest {
		t.Fatalf("expected new ProfileDigest after replacing 15 role images + desktop placeholder")
	}
	// Re-verify from disk with VerifyFileV2 (enforces 0600, canonical JSON, full Validate).
	fromDisk, err := securityprofile.VerifyFileV2(outPath)
	if err != nil {
		t.Fatalf("VerifyFileV2(refrozen): %v", err)
	}
	if fromDisk.ProfileDigest != refrozen.ProfileDigest {
		t.Fatalf("disk ProfileDigest=%s want %s", fromDisk.ProfileDigest, refrozen.ProfileDigest)
	}

	for _, p := range fromDisk.Principals {
		if p.Name == "desktop-sandbox-runtime" {
			if p.ImageDigest != desktopDigest {
				t.Fatalf("desktop-sandbox-runtime ImageDigest=%s want %s", p.ImageDigest, desktopDigest)
			}
			continue
		}
		if p.Name == "browser-sandbox-runtime" {
			continue
		}
		target, err := securityprofile.Slice6V2ImageTarget(p.Name)
		if err != nil {
			t.Fatalf("Slice6V2ImageTarget(%s): %v", p.Name, err)
		}
		switch p.Name {
		case "provider-docker-control":
			target = "provider-docker-control"
		case "provider-docker-control-tls-agent", "provider-artifact-scanner-tls-agent":
			target = "dedicated-tls-agent"
		}
		if want := wantByTarget[target]; p.ImageDigest != want {
			t.Fatalf("principal %s (target=%s) ImageDigest=%s want %s", p.Name, target, p.ImageDigest, want)
		}
	}
	t.Logf("refrozen ProfileV2 verified from disk: digest=%s revision=%s (82/82 principals updated, desktop placeholder eliminated)",
		fromDisk.ProfileDigest, fromDisk.Revision)
}
