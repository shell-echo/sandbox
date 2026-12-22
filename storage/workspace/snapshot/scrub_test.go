package snapshot

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestScrubTarStreamRemovesSensitiveCredentialsAndKeepsSourceFiles(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()

	files := map[string]string{
		"main.go":                 "package main\n",
		".env":                    "OPENAI_API_KEY=sk-secret\n",
		".env.production":         "DB_PASS=secret\n",
		".env.example":            "OPENAI_API_KEY=placeholder\n",
		".git-credentials":        "https://user:pass@github.com\n",
		".aws/credentials":        "[default]\naws_secret_access_key=xxx\n",
		".ssh/id_ed25519":         "PRIVATE KEY",
		"browser/Default/Cookies": "sqlite-cookies",
		"certs/server.key":        "private-key",
		"docs/readme.md":          "# Hello\n",
	}
	for rel, body := range files {
		full := filepath.Join(srcDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var rawTar bytes.Buffer
	if _, err := Archive(ctx, srcDir, &rawTar, DefaultLimits()); err != nil {
		t.Fatalf("Archive: %v", err)
	}

	var scrubbed bytes.Buffer
	report, err := ScrubTarStream(ctx, bytes.NewReader(rawTar.Bytes()), &scrubbed, DefaultLimits(), nil)
	if err != nil {
		t.Fatalf("ScrubTarStream: %v", err)
	}
	if len(report.RemovedPaths) < 8 {
		t.Fatalf("expected >=8 scrubbed sensitive entries, got %v", report.RemovedPaths)
	}

	manifest, err := TarManifest(ctx, bytes.NewReader(scrubbed.Bytes()), DefaultLimits())
	if err != nil {
		t.Fatalf("TarManifest: %v", err)
	}
	var kept []string
	for _, e := range manifest {
		kept = append(kept, e.Path)
	}
	wantKept := []string{".env.example", "docs/readme.md", "main.go"}
	if !slices.Equal(kept, wantKept) {
		t.Fatalf("kept files = %v, want %v", kept, wantKept)
	}
}

func TestDiffManifestsComputesAddedModifiedDeleted(t *testing.T) {
	base := []FileManifestEntry{
		{Path: "a.txt", Size: 3, SHA256: "sha256:111"},
		{Path: "b.txt", Size: 3, SHA256: "sha256:222"},
	}
	cur := []FileManifestEntry{
		{Path: "a.txt", Size: 3, SHA256: "sha256:111"},
		{Path: "b.txt", Size: 4, SHA256: "sha256:999"},
		{Path: "c.txt", Size: 2, SHA256: "sha256:333"},
	}
	// Delete a.txt in second test
	cur2 := []FileManifestEntry{
		{Path: "b.txt", Size: 4, SHA256: "sha256:999"},
		{Path: "c.txt", Size: 2, SHA256: "sha256:333"},
	}
	diff := DiffManifests(base, cur)
	if !slices.Equal(diff.Added, []string{"c.txt"}) || !slices.Equal(diff.Modified, []string{"b.txt"}) || len(diff.Deleted) != 0 {
		t.Fatalf("unexpected diff1: %+v", diff)
	}
	diff2 := DiffManifests(base, cur2)
	if !slices.Equal(diff2.Added, []string{"c.txt"}) || !slices.Equal(diff2.Modified, []string{"b.txt"}) || !slices.Equal(diff2.Deleted, []string{"a.txt"}) {
		t.Fatalf("unexpected diff2: %+v", diff2)
	}
}
