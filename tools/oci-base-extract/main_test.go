package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fixture struct {
	path, archiveDigest, manifestDigest, configDigest string
	manifest, config                                  []byte
	size                                              int64
}

func TestRunExtractsPinnedBaseDocuments(t *testing.T) {
	f := writeFixture(t)
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	outputDirectory := filepath.Join(parent, "base")
	raw, err := json.Marshal(input{
		Archive: f.path, ArchiveSHA256: f.archiveDigest, ArchiveSize: f.size, Platform: "linux/amd64",
		OutputDirectory: outputDirectory, ExpectedManifestDigest: f.manifestDigest,
		ExpectedConfigDigest: f.configDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := run(t.Context(), nil, bytes.NewReader(raw), &output); err != nil {
		t.Fatalf("run: %v", err)
	}
	var got result
	if json.Unmarshal(output.Bytes(), &got) != nil {
		t.Fatal("invalid output")
	}
	if got.Admission != "held-not-a-permit" || got.Classification != "oci-base-extract-only" ||
		got.ManifestDigest != f.manifestDigest || got.ConfigDigest != f.configDigest ||
		got.ManifestPath != filepath.Join(outputDirectory, "base_manifest.json") ||
		got.ConfigPath != filepath.Join(outputDirectory, "base_config.json") ||
		got.ControlBase.BaseManifest != got.ManifestPath || got.ControlBase.BaseConfig != got.ConfigPath ||
		len(got.NonClaims) != 3 {
		t.Fatalf("unexpected result: %#v", got)
	}
	dirInfo, err := os.Lstat(outputDirectory)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("output directory mode: %v %v", dirInfo, err)
	}
	for _, tc := range []struct {
		path string
		data []byte
	}{
		{got.ManifestPath, f.manifest}, {got.ConfigPath, f.config},
	} {
		info, err := os.Lstat(tc.path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode: %v %v", tc.path, info, err)
		}
		data, err := os.ReadFile(tc.path)
		if err != nil || !bytes.Equal(data, tc.data) {
			t.Fatalf("%s content mismatch", tc.path)
		}
	}
	// The tool must not overwrite an existing directory.
	if err := run(t.Context(), nil, bytes.NewReader(raw), io.Discard); err == nil {
		t.Fatal("existing output directory admitted")
	}
}

func TestRunRejectsBasePinsAndUnsafeOutput(t *testing.T) {
	f := writeFixture(t)
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	base := func() input {
		return input{Archive: f.path, ArchiveSHA256: f.archiveDigest, ArchiveSize: f.size,
			Platform: "linux/amd64", OutputDirectory: filepath.Join(parent, "new"),
			ExpectedManifestDigest: f.manifestDigest, ExpectedConfigDigest: f.configDigest}
	}
	for _, tc := range []struct {
		name string
		edit func(*input)
	}{
		{"manifest pin", func(i *input) { i.ExpectedManifestDigest = "sha256:" + strings.Repeat("a", 64) }},
		{"config pin", func(i *input) { i.ExpectedConfigDigest = "sha256:" + strings.Repeat("b", 64) }},
		{"archive digest", func(i *input) { i.ArchiveSHA256 = "sha256:" + strings.Repeat("c", 64) }},
		{"archive size", func(i *input) { i.ArchiveSize++ }},
		{"relative output", func(i *input) { i.OutputDirectory = "relative" }},
		{"root output", func(i *input) { i.OutputDirectory = "/" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := base()
			tc.edit(&value)
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := run(t.Context(), nil, bytes.NewReader(raw), io.Discard); err == nil {
				t.Fatal("invalid extraction admitted")
			}
		})
	}
	// Existing destination is rejected before creating files.
	existing := filepath.Join(parent, "existing")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	value := base()
	value.OutputDirectory = existing
	raw, _ := json.Marshal(value)
	if err := run(t.Context(), nil, bytes.NewReader(raw), io.Discard); err == nil {
		t.Fatal("existing destination admitted")
	}
	// A non-private parent is rejected.
	public := filepath.Join(parent, "public")
	if err := os.Mkdir(public, 0o755); err != nil {
		t.Fatal(err)
	}
	value = base()
	value.OutputDirectory = filepath.Join(public, "new")
	raw, _ = json.Marshal(value)
	if err := run(t.Context(), nil, bytes.NewReader(raw), io.Discard); err == nil {
		t.Fatal("public parent admitted")
	}
	// Unknown input fields are rejected.
	raw, _ = json.Marshal(map[string]any{"archive": f.path, "unknown": true})
	if err := run(t.Context(), nil, bytes.NewReader(raw), io.Discard); err == nil {
		t.Fatal("unknown field admitted")
	}
}

func writeFixture(t *testing.T) fixture {
	t.Helper()
	encode := func(value any) []byte {
		document, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return document
	}
	layer := []byte("synthetic base extraction layer")
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(layer); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	compressedDigest, diffID := digestBytes(compressed.Bytes()), digestBytes(layer)
	config := encode(map[string]any{"os": "linux", "architecture": "amd64",
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{diffID}}})
	configDigest := digestBytes(config)
	manifest := encode(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest": configDigest, "size": len(config)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
			"digest": compressedDigest, "size": compressed.Len()}},
	})
	manifestDigest := digestBytes(manifest)
	wrapper := encode(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest": manifestDigest, "size": len(manifest),
			"platform": map[string]any{"os": "linux", "architecture": "amd64"}}},
	})
	wrapperDigest := digestBytes(wrapper)
	blobs := map[string][]byte{
		"blobs/sha256/" + compressedDigest[len("sha256:"):]: compressed.Bytes(),
		"blobs/sha256/" + configDigest[len("sha256:"):]:     config,
		"blobs/sha256/" + manifestDigest[len("sha256:"):]:   manifest,
		"blobs/sha256/" + wrapperDigest[len("sha256:"):]:    wrapper,
	}
	var archive bytes.Buffer
	tarWriter := tar.NewWriter(&archive)
	write := func(name string, data []byte) {
		if err := tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	write("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	write("index.json", wrapper)
	for name, data := range blobs {
		write(name, data)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image.oci.tar")
	if err := os.WriteFile(path, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return fixture{path: path, archiveDigest: digestBytes(archive.Bytes()), manifestDigest: manifestDigest,
		configDigest: configDigest, manifest: manifest, config: config, size: int64(archive.Len())}
}
