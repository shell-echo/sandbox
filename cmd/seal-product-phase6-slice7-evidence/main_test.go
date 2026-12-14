package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/phase6supplychain"
)

func testDigest(label string) string {
	s := sha256.Sum256([]byte(label))
	return "sha256:" + hex.EncodeToString(s[:])
}

func TestSealSlice7EvidenceEndToEnd(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	var buf bytes.Buffer
	err = run([]string{
		"-source-root", root,
		"-out-dir", outDir,
		"-revision", "16f731f3f5ab34687c970ef5c090a42913527d30",
		"-image-name", "ghcr.io/shell-echo/sandbox-runtime",
		"-index-digest", testDigest("index"),
		"-builder-base-digest", "sha256:51a7c389a5ddaf82f527191a1e9bff9928655130a44e4975dd1d7e0acf59f1ae",
		"-runtime-base-digest", "sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6",
		"-amd64-manifest-digest", testDigest("amd64-m"),
		"-amd64-config-digest", testDigest("amd64-c"),
		"-amd64-running-id", testDigest("amd64-r"),
		"-amd64-binary-digest", testDigest("amd64-b"),
		"-arm64-manifest-digest", testDigest("arm64-m"),
		"-arm64-config-digest", testDigest("arm64-c"),
		"-arm64-running-id", testDigest("arm64-r"),
		"-arm64-binary-digest", testDigest("arm64-b"),
	}, &buf)
	if err != nil {
		t.Fatalf("run() = %v", err)
	}
	if !strings.Contains(buf.String(), "sealed Slice 7 supply-chain bundle") {
		t.Fatalf("unexpected output: %s", buf.String())
	}
	if _, err := phase6supplychain.VerifyFiles(
		filepath.Join(outDir, "bundle.json"),
		filepath.Join(outDir, "bundle.sig"),
		filepath.Join(outDir, "bundle.pub"),
		true,
	); err != nil {
		t.Fatalf("VerifyFiles() = %v", err)
	}
}
