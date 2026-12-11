package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	path, archiveDigest, configDigest, manifestDigest, indexDigest string
	size                                                           int64
	blobCount                                                      int
	blobDigests                                                    []string
}

func TestRunVerifiesSyntheticOCIArchive(t *testing.T) {
	f := writeFixture(t, false)
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	resultDirectory := filepath.Join(parent, "result")
	raw, err := json.Marshal(input{
		Archive:                        f.path,
		ArchiveSHA256:                  f.archiveDigest,
		ArchiveSize:                    f.size,
		Platform:                       "linux/amd64",
		ExpectedTargetKind:             "oci_manifest",
		ExpectedTargetDigest:           f.manifestDigest,
		ExpectedSelectedManifestDigest: f.manifestDigest,
		ExpectedConfigDigest:           f.configDigest,
		ExpectedBlobCount:              4,
		ExpectedBlobDigests:            f.blobDigests,
		ExpectedLayerCount:             1,
		ResultDirectory:                resultDirectory,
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
	if got.Admission != "held-not-a-permit" || got.Classification != "oci-layout-archive-preflight-only" ||
		got.ArchiveDigest != f.archiveDigest || got.TargetDigest != f.manifestDigest ||
		got.SelectedManifestDigest != f.manifestDigest || got.ConfigDigest != f.configDigest ||
		got.BlobCount != 4 || got.LayerCount != 1 || !got.VerifiedLayers || got.DescriptorProofDigest == "" ||
		!got.BlobClosurePinned || !equalStrings(got.BlobDigests, f.blobDigests) || len(got.NonClaims) != 3 ||
		got.ToolRevision == "" || len(got.Layers) != 1 || got.Layers[0].Size < 1 || got.Layers[0].Digest == "" ||
		got.Layers[0].MediaType != "application/vnd.oci.image.layer.v1.tar+gzip" {
		t.Fatalf("unexpected result: %#v", got)
	}
	if _, err := time.Parse(time.RFC3339Nano, got.ObservedAt); err != nil {
		t.Fatalf("invalid observed time: %v", err)
	}
	if got.ResultPath != filepath.Join(resultDirectory, "preflight-result.json") || got.ResultSize < 1 || got.ResultDigest == "" {
		t.Fatalf("missing result metadata: %#v", got)
	}
	dirInfo, err := os.Lstat(resultDirectory)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("result directory mode: %v %v", dirInfo, err)
	}
	fileInfo, err := os.Lstat(got.ResultPath)
	if err != nil || !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm() != 0o600 || fileInfo.Size() != got.ResultSize {
		t.Fatalf("result file mode: %v %v", fileInfo, err)
	}
	document, err := os.ReadFile(got.ResultPath)
	if err != nil || digestBytes(document) != got.ResultDigest {
		t.Fatalf("result file digest: %v", err)
	}
	var fileResult result
	if json.Unmarshal(document, &fileResult) != nil || fileResult.ResultPath != "" || fileResult.ResultDigest != "" {
		t.Fatalf("result file carried output-only fields: %#v", fileResult)
	}
	if err := run(t.Context(), nil, bytes.NewReader(raw), io.Discard); err == nil {
		t.Fatal("existing result directory admitted")
	}
}

func TestRunVerifiesIndexTarget(t *testing.T) {
	f := writeFixture(t, true)
	raw, err := json.Marshal(input{
		Archive: f.path, ArchiveSHA256: f.archiveDigest, ArchiveSize: f.size, Platform: "linux/amd64",
		ExpectedTargetKind: "oci_index", ExpectedTargetDigest: f.indexDigest,
		ExpectedSelectedManifestDigest: f.manifestDigest, ExpectedConfigDigest: f.configDigest,
		ExpectedBlobCount: 5, ExpectedBlobDigests: f.blobDigests, ExpectedLayerCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := run(t.Context(), nil, bytes.NewReader(raw), &output); err != nil {
		t.Fatalf("index target run: %v", err)
	}
	var got result
	if json.Unmarshal(output.Bytes(), &got) != nil {
		t.Fatal("invalid output")
	}
	if got.TargetKind != "oci_index" || got.TargetDigest != f.indexDigest ||
		got.SelectedManifestDigest != f.manifestDigest || got.BlobCount != 5 || got.LayerCount != 1 ||
		!got.BlobClosurePinned || !equalStrings(got.BlobDigests, f.blobDigests) ||
		got.ToolRevision == "" || len(got.Layers) != 1 {
		t.Fatalf("unexpected index result: %#v", got)
	}
}

func TestRunRejectsMismatchedPins(t *testing.T) {
	f := writeFixture(t, false)
	base := func() input {
		return input{Archive: f.path, ArchiveSHA256: f.archiveDigest, ArchiveSize: f.size, Platform: "linux/amd64",
			ExpectedTargetKind: "oci_manifest", ExpectedTargetDigest: f.manifestDigest,
			ExpectedSelectedManifestDigest: f.manifestDigest, ExpectedConfigDigest: f.configDigest,
			ExpectedBlobCount: 4, ExpectedBlobDigests: f.blobDigests, ExpectedLayerCount: 1}
	}
	for _, tc := range []struct {
		name string
		edit func(*input)
	}{
		{"archive digest", func(i *input) { i.ArchiveSHA256 = "sha256:" + strings.Repeat("a", 64) }},
		{"archive size", func(i *input) { i.ArchiveSize++ }},
		{"target kind", func(i *input) { i.ExpectedTargetKind = "oci_index" }},
		{"target digest", func(i *input) { i.ExpectedTargetDigest = "sha256:" + strings.Repeat("b", 64) }},
		{"selected manifest", func(i *input) { i.ExpectedSelectedManifestDigest = "sha256:" + strings.Repeat("c", 64) }},
		{"config digest", func(i *input) { i.ExpectedConfigDigest = "sha256:" + strings.Repeat("d", 64) }},
		{"blob count", func(i *input) { i.ExpectedBlobCount++ }},
		{"layer count", func(i *input) { i.ExpectedLayerCount++ }},
		{"negative blob count", func(i *input) { i.ExpectedBlobCount = -1 }},
		{"negative layer count", func(i *input) { i.ExpectedLayerCount = -1 }},
		{"invalid target kind", func(i *input) { i.ExpectedTargetKind = "other" }},
		{"extra blob digest", func(i *input) {
			i.ExpectedBlobCount = 0
			i.ExpectedBlobDigests = append(i.ExpectedBlobDigests, "sha256:"+strings.Repeat("e", 64))
		}},
		{"missing blob digest", func(i *input) {
			i.ExpectedBlobCount = 0
			i.ExpectedBlobDigests = i.ExpectedBlobDigests[1:]
		}},
		{"wrong blob digest", func(i *input) {
			i.ExpectedBlobDigests = append([]string(nil), i.ExpectedBlobDigests...)
			i.ExpectedBlobDigests[0] = "sha256:" + strings.Repeat("f", 64)
		}},
		{"duplicate blob digest", func(i *input) {
			i.ExpectedBlobCount = 0
			i.ExpectedBlobDigests = append(i.ExpectedBlobDigests, i.ExpectedBlobDigests[0])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := base()
			tc.edit(&value)
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := run(t.Context(), nil, bytes.NewReader(raw), io.Discard); err == nil {
				t.Fatal("mismatched pin admitted")
			}
		})
	}
	raw, err := json.Marshal(map[string]any{"archive": f.path, "unknown": true})
	if err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), nil, bytes.NewReader(raw), io.Discard); err == nil {
		t.Fatal("unknown field admitted")
	}
}

func TestRunRequiresCompleteContainerdExportPins(t *testing.T) {
	f := writeFixture(t, false)
	complete := input{
		Archive: f.path, ArchiveSHA256: f.archiveDigest, ArchiveSize: f.size, Platform: "linux/amd64",
		ArchiveFormat: "containerd-export", ExpectedTargetKind: "oci_manifest", ExpectedTargetDigest: f.manifestDigest,
		ExpectedSelectedManifestDigest: f.manifestDigest, ExpectedConfigDigest: f.configDigest,
		ExpectedBlobCount: f.blobCount, ExpectedBlobDigests: f.blobDigests, ExpectedLayerCount: 1,
		ResultDirectory: filepath.Join(t.TempDir(), "result"),
	}
	for _, tc := range []struct {
		name string
		edit func(*input)
	}{
		{"target kind", func(i *input) { i.ExpectedTargetKind = "" }},
		{"target digest", func(i *input) { i.ExpectedTargetDigest = "" }},
		{"selected manifest", func(i *input) { i.ExpectedSelectedManifestDigest = "" }},
		{"config", func(i *input) { i.ExpectedConfigDigest = "" }},
		{"blob count", func(i *input) { i.ExpectedBlobCount = 0 }},
		{"blob digests", func(i *input) { i.ExpectedBlobDigests = nil }},
		{"layer count", func(i *input) { i.ExpectedLayerCount = 0 }},
		{"result directory", func(i *input) { i.ResultDirectory = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := complete
			tc.edit(&request)
			raw, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			err = run(t.Context(), nil, bytes.NewReader(raw), &output)
			if err == nil || err.Error() != "containerd export requires complete pins and a private result directory" || output.Len() != 0 {
				t.Fatalf("incomplete input: %v, %d output bytes", err, output.Len())
			}
		})
	}
}

func TestRunRequiresCompleteBuildKitExportPins(t *testing.T) {
	f := writeFixture(t, true)
	request := input{
		Archive: f.path, ArchiveSHA256: f.archiveDigest, ArchiveSize: f.size, Platform: "linux/amd64",
		ArchiveFormat: "buildkit-oci-export", ExpectedTargetKind: "oci_index", ExpectedTargetDigest: f.indexDigest,
		ExpectedSelectedManifestDigest: f.manifestDigest, ExpectedConfigDigest: f.configDigest,
		ExpectedBlobCount: f.blobCount, ExpectedLayerCount: 1, ResultDirectory: filepath.Join(t.TempDir(), "result"),
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err = run(t.Context(), nil, bytes.NewReader(raw), &output)
	if err == nil || err.Error() != "buildkit oci export requires complete pins and a private result directory" || output.Len() != 0 {
		t.Fatalf("incomplete input: %v, %d output bytes", err, output.Len())
	}
}

func writeFixture(t *testing.T, indexTarget bool) fixture {
	t.Helper()
	encode := func(value any) []byte {
		document, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return document
	}
	layer := []byte("synthetic recovery preflight layer")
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
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": configDigest, "size": len(config)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
			"digest": compressedDigest, "size": compressed.Len()}},
	})
	manifestDigest := digestBytes(manifest)
	index := encode(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest": manifestDigest, "size": len(manifest),
			"platform": map[string]any{"os": "linux", "architecture": "amd64"}}},
	})
	indexDigest := digestBytes(index)
	targetMediaType, targetDigest, targetSize := "application/vnd.oci.image.manifest.v1+json", manifestDigest, len(manifest)
	if indexTarget {
		targetMediaType, targetDigest, targetSize = "application/vnd.oci.image.index.v1+json", indexDigest, len(index)
	}
	wrapper := encode(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{"mediaType": targetMediaType,
			"digest": targetDigest, "size": targetSize,
			"platform": map[string]any{"os": "linux", "architecture": "amd64"}}},
	})
	wrapperDigest := digestBytes(wrapper)
	blobs := map[string][]byte{
		"blobs/sha256/" + compressedDigest[len("sha256:"):]: compressed.Bytes(),
		"blobs/sha256/" + configDigest[len("sha256:"):]:     config,
		"blobs/sha256/" + manifestDigest[len("sha256:"):]:   manifest,
		"blobs/sha256/" + wrapperDigest[len("sha256:"):]:    wrapper,
	}
	if indexTarget {
		blobs["blobs/sha256/"+indexDigest[len("sha256:"):]] = index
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
	blobCount := 4
	if indexTarget {
		blobCount = 5
	}
	blobDigests := make([]string, 0, len(blobs))
	for name := range blobs {
		blobDigests = append(blobDigests, "sha256:"+strings.TrimPrefix(name, "blobs/sha256/"))
	}
	sort.Strings(blobDigests)
	return fixture{path: path, archiveDigest: digestBytes(archive.Bytes()), configDigest: configDigest,
		manifestDigest: manifestDigest, indexDigest: indexDigest, size: int64(archive.Len()), blobCount: blobCount,
		blobDigests: blobDigests}
}

func TestRunWithoutBlobPinsIsPartial(t *testing.T) {
	f := writeFixture(t, false)
	raw, err := json.Marshal(input{Archive: f.path, ArchiveSHA256: f.archiveDigest, ArchiveSize: f.size,
		Platform: "linux/amd64", ExpectedTargetKind: "oci_manifest", ExpectedTargetDigest: f.manifestDigest,
		ExpectedConfigDigest: f.configDigest, ExpectedLayerCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := run(t.Context(), nil, bytes.NewReader(raw), &output); err != nil {
		t.Fatalf("partial run: %v", err)
	}
	var got result
	if json.Unmarshal(output.Bytes(), &got) != nil {
		t.Fatal("invalid output")
	}
	if got.Classification != "oci-layout-archive-preflight-partial" || got.BlobClosurePinned {
		t.Fatalf("unpinned closure admitted as full: %#v", got)
	}
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func digestBytes(data []byte) string {
	hash := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(hash[:])
}
