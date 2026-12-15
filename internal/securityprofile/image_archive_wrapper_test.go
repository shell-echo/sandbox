package securityprofile

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type wrapperTarEntry struct {
	name     string
	data     []byte
	mode     int64
	typeflag byte
	linkname string
}

func TestReadOCIArchiveWrapperBindsStoreTarget(t *testing.T) {
	for _, indexTarget := range []bool{false, true} {
		shape := "manifest-target"
		if indexTarget {
			shape = "index-target"
		}
		t.Run(shape, func(t *testing.T) {
			path, expected := writeOCIWrapperFixture(t, indexTarget)
			archive, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ReadOCIArchiveWrapper(path, hashImageBytes(archive), int64(len(archive)), "linux/amd64", OCIArchiveLayout)
			if err != nil {
				t.Fatalf("wrapper: %v", err)
			}
			wantDigest, wantKind, wantBlobs := expected.manifestDigest, ImageIdentityOCIManifest, 4
			if indexTarget {
				wantDigest, wantKind, wantBlobs = expected.indexDigest, ImageIdentityOCIIndex, 5
			}
			if got.Target.Digest != wantDigest || got.TargetKind != wantKind || got.LayoutVersion != "1.0.0" ||
				got.WrapperDigest != expected.wrapperDigest || got.DeclaredPlatform != "linux/amd64" ||
				got.SelectedManifestDigest != expected.manifestDigest || got.ArtifactDescriptors != 0 ||
				got.BlobCount != wantBlobs || len(got.BlobDigests) != wantBlobs ||
				!sort.StringsAreSorted(got.BlobDigests) || got.Target.Size < 1 || got.Target.MediaType == "" {
				t.Fatalf("unexpected wrapper result: %#v", got)
			}
		})
	}
}

func TestReadOCIArchiveWrapperContainerdExport(t *testing.T) {
	path, fixture := writeOCIWrapperFixture(t, false)
	entries := filterEntry(readOCIWrapperEntries(t, path), ociBlobPath(fixture.wrapperDigest))
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	addBlob := func(mediaType string, data []byte) ociArchiveDescriptor {
		descriptor := ociArchiveDescriptor{MediaType: mediaType, Digest: hashImageBytes(data), Size: int64(len(data))}
		entries = append(entries, wrapperTarEntry{name: ociBlobPath(descriptor.Digest), data: data})
		return descriptor
	}
	runtime := entries[indexOfEntry(t, entries, ociBlobPath(fixture.manifestDigest))]
	var image struct {
		Config ociArchiveDescriptor   `json:"config"`
		Layers []ociArchiveDescriptor `json:"layers"`
	}
	if err := json.Unmarshal(runtime.data, &image); err != nil {
		t.Fatal(err)
	}
	attachmentConfig := addBlob("application/vnd.oci.image.config.v1+json", []byte(`{"os":"unknown","architecture":"unknown"}`))
	statement := addBlob("application/vnd.in-toto+json", []byte("synthetic opaque statement"))
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	provenance := addBlob("application/vnd.in-toto+json", []byte("synthetic opaque provenance"))
	attachment := addBlob(manifestType, encode(map[string]any{
		"schemaVersion": 2, "mediaType": manifestType, "config": attachmentConfig, "layers": []ociArchiveDescriptor{statement, provenance},
	}))
	index := func(subject, indexType, targetType, artifactType string) []byte {
		return encode(map[string]any{
			"schemaVersion": 2, "mediaType": indexType,
			"manifests": []any{
				map[string]any{"mediaType": targetType, "artifactType": artifactType, "digest": fixture.manifestDigest, "size": len(runtime.data),
					"platform": map[string]string{"os": "linux", "architecture": "amd64"}},
				map[string]any{"mediaType": attachment.MediaType, "digest": attachment.Digest, "size": attachment.Size,
					"annotations": map[string]string{containerdManifestSubject: subject}},
			},
		})
	}
	layerPaths := make([]string, 0, len(image.Layers))
	for _, layer := range image.Layers {
		layerPaths = append(layerPaths, ociBlobPath(layer.Digest))
	}
	legacy := func(config string, layers, tags []string) []byte {
		return encode([]any{map[string]any{"Config": config, "Layers": layers, "RepoTags": tags}})
	}
	configPath := ociBlobPath(image.Config.Digest)
	const indexType = "application/vnd.oci.image.index.v1+json"
	entries = mutateEntry(entries, "index.json", func(e wrapperTarEntry) wrapperTarEntry {
		e.data = index(fixture.manifestDigest, indexType, manifestType, "")
		return e
	})
	entries = append(entries, wrapperTarEntry{name: "manifest.json", data: legacy(configPath, layerPaths, nil)})
	replace := func(name string, data []byte) []wrapperTarEntry {
		return mutateEntry(entries, name, func(e wrapperTarEntry) wrapperTarEntry { e.data = data; return e })
	}
	for _, tc := range []struct {
		name    string
		entries []wrapperTarEntry
		format  OCIArchiveFormat
		ok      bool
	}{
		{"bound export", entries, OCIArchiveContainerdExport, true},
		{"explicit opt in required", entries, OCIArchiveLayout, false},
		{"legacy manifest missing", filterEntry(entries, "manifest.json"), OCIArchiveContainerdExport, false},
		{"legacy tag", replace("manifest.json", legacy(configPath, layerPaths, []string{"other:latest"})), OCIArchiveContainerdExport, false},
		{"legacy config mismatch", replace("manifest.json", legacy(ociBlobPath(attachmentConfig.Digest), layerPaths, nil)), OCIArchiveContainerdExport, false},
		{"legacy layer mismatch", replace("manifest.json", legacy(configPath, []string{ociBlobPath(statement.Digest)}, nil)), OCIArchiveContainerdExport, false},
		{"unrelated attachment", replace("index.json", index(statement.Digest, indexType, manifestType, "")), OCIArchiveContainerdExport, false},
		{"Docker index", replace("index.json", index(fixture.manifestDigest, "application/vnd.docker.distribution.manifest.list.v2+json", manifestType, "")), OCIArchiveContainerdExport, false},
		{"Docker target", replace("index.json", index(fixture.manifestDigest, indexType, "application/vnd.docker.distribution.manifest.v2+json", "")), OCIArchiveContainerdExport, false},
		{"artifact target", replace("index.json", index(fixture.manifestDigest, indexType, manifestType, "application/example")), OCIArchiveContainerdExport, false},
		{"tampered attachment", replace(ociBlobPath(statement.Digest), bytes.Repeat([]byte("x"), int(statement.Size))), OCIArchiveContainerdExport, false},
		{"unreferenced blob", append(append([]wrapperTarEntry(nil), entries...), wrapperTarEntry{name: ociBlobPath(hashImageBytes([]byte("extra"))), data: []byte("extra")}), OCIArchiveContainerdExport, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := writeOCIWrapperEntries(t, tc.entries)
			raw, err := os.ReadFile(candidate)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ReadOCIArchiveWrapper(candidate, hashImageBytes(raw), int64(len(raw)), "linux/amd64", tc.format)
			if !tc.ok {
				if !errors.Is(err, ErrInvalidImageDescriptor) {
					t.Fatalf("invalid export admitted: %v", err)
				}
				return
			}
			if err != nil || got.Target.Digest != fixture.manifestDigest || got.ArtifactDescriptors != 1 || got.BlobCount != 7 {
				t.Fatalf("export binding: %#v %v", got, err)
			}
		})
	}
}

func TestContainerdExportTarPadding(t *testing.T) {
	path, _ := writeOCIWrapperFixture(t, false)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		suffix []byte
		reject bool
	}{
		{name: "zero padding", suffix: make([]byte, 512)},
		{name: "nonzero bytes", suffix: []byte{0, 0, 1}, reject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := append(append([]byte(nil), raw...), tc.suffix...)
			_, _, _, _, err := readOCIArchiveWrapperMembers(bytes.NewReader(data), OCIArchiveContainerdExport)
			if (err != nil) != tc.reject {
				t.Fatalf("tar padding check: %v", err)
			}
		})
	}
}

func TestReadOCIArchiveWrapperRejectsInvalidArchives(t *testing.T) {
	path, expected := writeOCIWrapperFixture(t, false)
	archive, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	entries := readOCIWrapperEntries(t, path)
	targetName := "blobs/sha256/" + strings.TrimPrefix(expected.manifestDigest, "sha256:")
	targetSize := entrySize(t, entries, targetName)
	wrapper := func(t *testing.T, manifests []any) []byte {
		document, err := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.index.v1+json",
			"manifests":     manifests,
		})
		if err != nil {
			t.Fatal(err)
		}
		return document
	}
	descriptor := func(mediaType string, size int64, platform map[string]any) map[string]any {
		value := map[string]any{"mediaType": mediaType, "digest": expected.manifestDigest, "size": size}
		if platform != nil {
			value["platform"] = platform
		}
		return value
	}
	amd64 := map[string]any{"os": "linux", "architecture": "amd64"}
	targetDescriptor := func() map[string]any {
		return descriptor("application/vnd.oci.image.manifest.v1+json", targetSize, amd64)
	}
	duplicateJSON := strings.Replace(string(wrapper(t, []any{targetDescriptor()})),
		`"schemaVersion":2`, `"schemaVersion":2,"schemaVersion":2`, 1)
	for _, tc := range []struct {
		name   string
		path   string
		digest string
		size   int64
	}{
		{"valid control", path, hashImageBytes(archive), int64(len(archive))},
		{"wrong archive digest", path, hashImageBytes([]byte("other")), int64(len(archive))},
		{"wrong archive size", path, hashImageBytes(archive), int64(len(archive)) + 1},
		{"bad layout", writeOCIWrapperEntries(t, mutateEntry(entries, "oci-layout", func(entry wrapperTarEntry) wrapperTarEntry {
			entry.data = []byte(`{"imageLayoutVersion":"2.0.0"}`)
			return entry
		})), "", 0},
		{"missing target blob", writeOCIWrapperEntries(t, filterEntry(entries, targetName)), "", 0},
		{"tampered target blob", writeOCIWrapperEntries(t, mutateEntry(entries, targetName, func(entry wrapperTarEntry) wrapperTarEntry {
			entry.data = append([]byte(nil), entry.data...)
			entry.data[0] ^= 1
			return entry
		})), "", 0},
		{"ambiguous targets", writeOCIWrapperEntries(t, mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			entry.data = wrapper(t, []any{targetDescriptor(), targetDescriptor()})
			return entry
		})), "", 0},
		{"subject does not hide ambiguity", writeOCIWrapperEntries(t, mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			hidden := targetDescriptor()
			hidden["subject"] = map[string]any{}
			entry.data = wrapper(t, []any{targetDescriptor(), hidden})
			return entry
		})), "", 0},
		{"non-image media type", writeOCIWrapperEntries(t, mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			entry.data = wrapper(t, []any{descriptor("application/vnd.oci.image.config.v1+json", targetSize, amd64)})
			return entry
		})), "", 0},
		{"descriptor size mismatch", writeOCIWrapperEntries(t, mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			entry.data = wrapper(t, []any{descriptor("application/vnd.oci.image.manifest.v1+json", targetSize+1, amd64)})
			return entry
		})), "", 0},
		{"artifact only", writeOCIWrapperEntries(t, mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			artifact := targetDescriptor()
			artifact["artifactType"] = "application/vnd.example"
			entry.data = wrapper(t, []any{artifact})
			return entry
		})), "", 0},
		{"missing platform", writeOCIWrapperEntries(t, mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			entry.data = wrapper(t, []any{descriptor("application/vnd.oci.image.manifest.v1+json", targetSize, nil)})
			return entry
		})), "", 0},
		{"duplicate JSON member", writeOCIWrapperEntries(t, mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			entry.data = []byte(duplicateJSON)
			return entry
		})), "", 0},
		{"unsafe member", writeOCIWrapperEntries(t, mutateEntry(entries, "oci-layout", func(entry wrapperTarEntry) wrapperTarEntry {
			entry.name = "../oci-layout"
			return entry
		})), "", 0},
		{"duplicate blob member", writeOCIWrapperEntries(t, append(entries, entries[indexOfEntry(t, entries, targetName)])), "", 0},
		{"symlink target blob", writeOCIWrapperEntries(t, mutateEntry(entries, targetName, func(entry wrapperTarEntry) wrapperTarEntry {
			entry.typeflag, entry.linkname, entry.data = tar.TypeSymlink, targetName+".other", nil
			return entry
		})), "", 0},
		{"hardlink index", writeOCIWrapperEntries(t, mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			entry.typeflag, entry.linkname, entry.data = tar.TypeLink, targetName, nil
			return entry
		})), "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest, size := tc.digest, tc.size
			if digest == "" {
				data, err := os.ReadFile(tc.path)
				if err != nil {
					t.Fatal(err)
				}
				digest, size = hashImageBytes(data), int64(len(data))
			}
			_, err := ReadOCIArchiveWrapper(tc.path, digest, size, "linux/amd64", OCIArchiveLayout)
			if tc.name == "valid control" {
				if err != nil {
					t.Fatalf("valid control rejected: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidImageDescriptor) {
				t.Fatalf("invalid archive admitted: %v", err)
			}
		})
	}
}

func TestReadOCIArchiveWrapperSelectsDeclaredPlatform(t *testing.T) {
	path, expected := writeOCIWrapperFixture(t, false)
	entries := readOCIWrapperEntries(t, path)
	targetName := "blobs/sha256/" + strings.TrimPrefix(expected.manifestDigest, "sha256:")
	targetSize := entrySize(t, entries, targetName)
	descriptor := func(architecture, variant string) map[string]any {
		platform := map[string]any{"os": "linux", "architecture": architecture}
		if variant != "" {
			platform["variant"] = variant
		}
		return map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest": expected.manifestDigest, "size": targetSize, "platform": platform}
	}
	rewrite := func(manifests []any) string {
		entries = mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			document, err := json.Marshal(map[string]any{
				"schemaVersion": 2,
				"mediaType":     "application/vnd.oci.image.index.v1+json",
				"manifests":     manifests,
			})
			if err != nil {
				t.Fatal(err)
			}
			entry.data = document
			return entry
		})
		return writeOCIWrapperEntries(t, entries)
	}
	path = rewrite([]any{descriptor("amd64", ""), descriptor("arm64", "v8")})
	archive, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest, size := hashImageBytes(archive), int64(len(archive))
	for _, tc := range []struct {
		platform, declared string
	}{
		{"linux/amd64", "linux/amd64"}, {"linux/arm64/v8", "linux/arm64/v8"},
	} {
		got, err := ReadOCIArchiveWrapper(path, digest, size, tc.platform, OCIArchiveLayout)
		if err != nil || got.Target.Digest != expected.manifestDigest || got.DeclaredPlatform != tc.declared ||
			got.SelectedManifestDigest != expected.manifestDigest {
			t.Fatalf("%s selection: %#v, %v", tc.platform, got, err)
		}
	}
	for _, platform := range []string{"linux/386", "linux/arm64"} {
		if _, err := ReadOCIArchiveWrapper(path, digest, size, platform, OCIArchiveLayout); !errors.Is(err, ErrInvalidImageDescriptor) {
			t.Fatalf("%s platform admitted: %v", platform, err)
		}
	}
	// A wrapper with only one arm64/v8 image must not satisfy an amd64 pin.
	path = rewrite([]any{descriptor("arm64", "v8")})
	archive, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOCIArchiveWrapper(path, hashImageBytes(archive), int64(len(archive)), "linux/amd64", OCIArchiveLayout); !errors.Is(err, ErrInvalidImageDescriptor) {
		t.Fatalf("platform mismatch admitted: %v", err)
	}
	// An omitted arm64 variant normalizes differently from the explicit v8
	// pin only when the pin itself is v8.
	entries = readOCIWrapperEntries(t, path)
	path = rewrite([]any{descriptor("arm64", "")})
	archive, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOCIArchiveWrapper(path, hashImageBytes(archive), int64(len(archive)), "linux/amd64", OCIArchiveLayout); !errors.Is(err, ErrInvalidImageDescriptor) {
		t.Fatalf("amd64 pin admitted arm64: %v", err)
	}
	got, err := ReadOCIArchiveWrapper(path, hashImageBytes(archive), int64(len(archive)), "linux/arm64/v8", OCIArchiveLayout)
	if err != nil || got.DeclaredPlatform != "linux/arm64" || got.SelectedManifestDigest != expected.manifestDigest {
		t.Fatalf("arm64 v8 pin/omitted variant: %#v, %v", got, err)
	}
}

func TestReadOCIArchiveWrapperIndexSelectionRefusals(t *testing.T) {
	path, expected := writeOCIWrapperFixture(t, true)
	entries := readOCIWrapperEntries(t, path)
	baseEntries := append([]wrapperTarEntry(nil), entries...)
	targetName := "blobs/sha256/" + strings.TrimPrefix(expected.manifestDigest, "sha256:")
	targetSize := entrySize(t, entries, targetName)
	manifestDocument := append([]byte(nil), entries[indexOfEntry(t, entries, targetName)].data...)
	manifestDescriptor := func(platform map[string]any, size int64, digest string) map[string]any {
		return map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest": digest, "size": size, "platform": platform}
	}
	amd64 := map[string]any{"os": "linux", "architecture": "amd64"}
	arm64 := map[string]any{"os": "linux", "architecture": "arm64", "variant": "v8"}
	rewrite := func(inner []byte, dropManifest bool) string {
		newDigest := hashImageBytes(inner)
		result := filterEntry(baseEntries, "blobs/sha256/"+strings.TrimPrefix(expected.indexDigest, "sha256:"))
		result = append(result, wrapperTarEntry{name: "blobs/sha256/" + strings.TrimPrefix(newDigest, "sha256:"), data: inner, mode: 0o600})
		if dropManifest {
			result = filterEntry(result, targetName)
		}
		document, err := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.index.v1+json",
			"manifests": []any{map[string]any{
				"mediaType": "application/vnd.oci.image.index.v1+json",
				"digest":    newDigest, "size": len(inner), "platform": amd64,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		result = mutateEntry(result, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
			entry.data = document
			return entry
		})
		return writeOCIWrapperEntries(t, result)
	}
	indexDocument := func(manifests []any) []byte {
		document, err := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.index.v1+json",
			"manifests":     manifests,
		})
		if err != nil {
			t.Fatal(err)
		}
		return document
	}
	read := func(t *testing.T, path string) error {
		t.Helper()
		archive, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ReadOCIArchiveWrapper(path, hashImageBytes(archive), int64(len(archive)), "linux/amd64", OCIArchiveLayout)
		return err
	}
	for _, tc := range []struct {
		name         string
		inner        []byte
		dropManifest bool
		wantOK       bool
	}{
		{"no matching platform", indexDocument([]any{manifestDescriptor(arm64, targetSize, expected.manifestDigest)}), false, false},
		{"duplicate matching platform", indexDocument([]any{
			manifestDescriptor(amd64, targetSize, expected.manifestDigest),
			manifestDescriptor(amd64, targetSize, expected.manifestDigest),
		}), false, false},
		{"selected size mismatch", indexDocument([]any{manifestDescriptor(amd64, targetSize+1, expected.manifestDigest)}), false, false},
		{"selected blob missing", indexDocument([]any{manifestDescriptor(amd64, targetSize, expected.manifestDigest)}), true, false},
		{"inner document is manifest", manifestDocument, false, false},
		{"nonmatching missing blob accepted", indexDocument([]any{
			manifestDescriptor(amd64, targetSize, expected.manifestDigest),
			manifestDescriptor(arm64, 1, "sha256:"+strings.Repeat("0", 64)),
		}), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := rewrite(tc.inner, tc.dropManifest)
			err := read(t, path)
			if tc.wantOK && err != nil {
				t.Fatalf("valid index selection rejected: %v", err)
			}
			if !tc.wantOK && !errors.Is(err, ErrInvalidImageDescriptor) {
				t.Fatalf("invalid index selection admitted: %v", err)
			}
		})
	}
}

func TestReadOCIArchiveWrapperIgnoresArtifactDescriptors(t *testing.T) {
	path, expected := writeOCIWrapperFixture(t, false)
	entries := readOCIWrapperEntries(t, path)
	targetName := "blobs/sha256/" + strings.TrimPrefix(expected.manifestDigest, "sha256:")
	targetSize := entrySize(t, entries, targetName)
	entries = mutateEntry(entries, "index.json", func(entry wrapperTarEntry) wrapperTarEntry {
		document, err := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.index.v1+json",
			"manifests": []any{
				map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest": "sha256:" + strings.Repeat("0", 64), "size": 1, "artifactType": "application/vnd.example"},
				map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json",
					"digest": expected.manifestDigest, "size": targetSize,
					"platform": map[string]any{"os": "linux", "architecture": "amd64"}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		entry.data = document
		return entry
	})
	path = writeOCIWrapperEntries(t, entries)
	archive, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadOCIArchiveWrapper(path, hashImageBytes(archive), int64(len(archive)), "linux/amd64", OCIArchiveLayout)
	if err != nil || got.Target.Digest != expected.manifestDigest || got.ArtifactDescriptors != 1 ||
		got.SelectedManifestDigest != expected.manifestDigest {
		t.Fatalf("artifact wrapper: %#v, %v", got, err)
	}
}

func TestValidOCIArchiveMemberName(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"oci-layout", true}, {"index.json", true}, {"blobs/", true},
		{"blobs/sha256/" + strings.Repeat("a", 64), true},
		{"", false}, {"../index.json", false}, {"/index.json", false},
		{"blobs/../index.json", false}, {"blobs//index.json", false},
	} {
		if got := validOCIArchiveMemberName(tc.name); got != tc.ok {
			t.Fatalf("%q: got %v want %v", tc.name, got, tc.ok)
		}
	}
}

func readOCIWrapperEntries(t *testing.T, path string) []wrapperTarEntry {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var entries []wrapperTarEntry
	reader := tar.NewReader(file)
	for {
		header, nextErr := reader.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			t.Fatal(nextErr)
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, wrapperTarEntry{name: header.Name, data: data, mode: header.Mode,
			typeflag: header.Typeflag, linkname: header.Linkname})
	}
	return entries
}

func writeOCIWrapperEntries(t *testing.T, entries []wrapperTarEntry) string {
	t.Helper()
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	for _, entry := range entries {
		mode := entry.mode
		if mode == 0 {
			mode = 0o600
		}
		typeflag := entry.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		if err := writer.WriteHeader(&tar.Header{Name: entry.name, Mode: mode, Size: int64(len(entry.data)),
			Typeflag: typeflag, Linkname: entry.linkname}); err != nil {
			t.Fatal(err)
		}
		if len(entry.data) > 0 {
			if _, err := writer.Write(entry.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image.oci.tar")
	if err := os.WriteFile(path, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mutateEntry(entries []wrapperTarEntry, name string, mutate func(wrapperTarEntry) wrapperTarEntry) []wrapperTarEntry {
	result := append([]wrapperTarEntry(nil), entries...)
	for index := range result {
		if result[index].name == name {
			result[index] = mutate(result[index])
		}
	}
	return result
}

func filterEntry(entries []wrapperTarEntry, name string) []wrapperTarEntry {
	result := make([]wrapperTarEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.name != name {
			result = append(result, entry)
		}
	}
	return result
}

func indexOfEntry(t *testing.T, entries []wrapperTarEntry, name string) int {
	t.Helper()
	for index, entry := range entries {
		if entry.name == name {
			return index
		}
	}
	t.Fatalf("entry %q not found", name)
	return 0
}

func entrySize(t *testing.T, entries []wrapperTarEntry, name string) int64 {
	t.Helper()
	for _, entry := range entries {
		if entry.name == name {
			return int64(len(entry.data))
		}
	}
	t.Fatalf("entry %q not found", name)
	return 0
}
