package rolecandidate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

type inheritedFixture struct {
	input                              InheritedBaseInput
	baseLayers, candidateLayers        []map[string]any
	baseIDs, candidateIDs              []string
	blobs                              map[string][]byte
	baseManifest, baseConfig           func([]byte) []byte
	candidateManifest, candidateConfig func([]byte) []byte
	index                              func([]byte) []byte
	missing, corrupt                   string
}

func inheritedJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func inheritedDescriptor(raw []byte, media string) map[string]any {
	return map[string]any{"mediaType": media, "digest": hashBytes(raw), "size": len(raw)}
}

func newInheritedFixture(t *testing.T) *inheritedFixture {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("original candidate custody is Darwin/Linux only")
	}
	root := candidateTestDirectory(t)
	f := &inheritedFixture{input: InheritedBaseInput{
		BaseManifestPath: filepath.Join(root, "base-manifest.json"), BaseConfigPath: filepath.Join(root, "base-config.json"),
		CandidateArchivePath: filepath.Join(root, "candidate.oci.tar"), CandidateKind: securityprofile.ImageIdentityOCIIndex,
		Platform: "linux/arm64/v8",
	}, blobs: map[string][]byte{}}
	for i, name := range []string{"base-first", "base-last", "copy-role"} {
		var raw bytes.Buffer
		writer := tar.NewWriter(&raw)
		payload := []byte("independently constructed fixture: " + name)
		if writer.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(payload))}) != nil {
			t.Fatal("fixture layer header")
		}
		if _, err := writer.Write(payload); err != nil {
			t.Fatal(err)
		}
		if writer.Close() != nil {
			t.Fatal("fixture layer close")
		}
		blob, media := raw.Bytes(), "application/vnd.oci.image.layer.v1.tar"
		if i == 0 {
			var compressed bytes.Buffer
			gzipWriter := gzip.NewWriter(&compressed)
			if _, err := gzipWriter.Write(blob); err != nil {
				t.Fatal(err)
			}
			if gzipWriter.Close() != nil {
				t.Fatal("fixture gzip close")
			}
			blob, media = compressed.Bytes(), "application/vnd.oci.image.layer.v1.tar+gzip"
		}
		descriptor := inheritedDescriptor(blob, media)
		if i < 2 {
			descriptor["annotations"] = map[string]any{"purpose": name, "Size": "opaque annotation"}
			f.baseLayers = append(f.baseLayers, descriptor)
			f.baseIDs = append(f.baseIDs, hashBytes(raw.Bytes()))
		}
		var independent map[string]any
		if json.Unmarshal(inheritedJSON(t, descriptor), &independent) != nil {
			t.Fatal("descriptor copy")
		}
		f.candidateLayers = append(f.candidateLayers, independent)
		f.candidateIDs = append(f.candidateIDs, hashBytes(raw.Bytes()))
		f.blobs[hashBytes(blob)] = append([]byte(nil), blob...)
	}
	return f
}

func (f *inheritedFixture) write(t *testing.T) {
	t.Helper()
	config := func(ids []string, transform func([]byte) []byte) []byte {
		raw := inheritedJSON(t, map[string]any{"os": "linux", "architecture": "arm64", "variant": "v8", "rootfs": map[string]any{"type": "layers", "diff_ids": ids}})
		if transform != nil {
			raw = transform(raw)
		}
		return raw
	}
	manifest := func(config []byte, layers []map[string]any, transform func([]byte) []byte) []byte {
		raw := inheritedJSON(t, map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
			"config": inheritedDescriptor(config, "application/vnd.oci.image.config.v1+json"), "layers": layers})
		if transform != nil {
			raw = transform(raw)
		}
		return raw
	}
	baseConfig := config(f.baseIDs, f.baseConfig)
	baseManifest := manifest(baseConfig, f.baseLayers, f.baseManifest)
	candidateConfig := config(f.candidateIDs, f.candidateConfig)
	candidateManifest := manifest(candidateConfig, f.candidateLayers, f.candidateManifest)
	f.input.BaseManifestDigest, f.input.BaseConfigDigest = hashBytes(baseManifest), hashBytes(baseConfig)
	f.input.CandidateConfigDigest = hashBytes(candidateConfig)
	selected := inheritedDescriptor(candidateManifest, "application/vnd.oci.image.manifest.v1+json")
	selected["platform"] = map[string]any{"os": "linux", "architecture": "arm64", "variant": "v8"}
	index := inheritedJSON(t, map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []any{selected}})
	if f.index != nil {
		index = f.index(index)
	}
	f.input.CandidateDigest, f.input.CandidateSelectedManifestDigest = hashBytes(index), hashBytes(candidateManifest)
	if f.input.CandidateKind == securityprofile.ImageIdentityOCIManifest {
		f.input.CandidateDigest, f.input.CandidateSelectedManifestDigest = hashBytes(candidateManifest), ""
	}
	objects := map[string][]byte{}
	for digest, raw := range f.blobs {
		objects[digest] = raw
	}
	for _, raw := range [][]byte{index, candidateManifest, candidateConfig} {
		objects[hashBytes(raw)] = raw
	}
	var names []string
	for digest := range objects {
		names = append(names, digest)
	}
	sort.Strings(names)
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	for _, digest := range names {
		if digest == f.missing {
			continue
		}
		raw := objects[digest]
		if digest == f.corrupt {
			raw = append([]byte(nil), raw...)
			raw[len(raw)-1] ^= 1
		}
		if writer.WriteHeader(&tar.Header{Name: "blobs/sha256/" + digest[7:], Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(raw))}) != nil {
			t.Fatal("fixture archive header")
		}
		if _, err := writer.Write(raw); err != nil {
			t.Fatal(err)
		}
	}
	if writer.Close() != nil {
		t.Fatal("fixture archive close")
	}
	candidateTestWrite(t, f.input.BaseManifestPath, baseManifest)
	candidateTestWrite(t, f.input.BaseConfigPath, baseConfig)
	candidateTestWrite(t, f.input.CandidateArchivePath, archive.Bytes())
}

func TestInheritedBaseCorrespondenceBindsCompleteTwoLayerPrefix(t *testing.T) {
	for _, kind := range []string{securityprofile.ImageIdentityOCIIndex, securityprofile.ImageIdentityOCIManifest} {
		t.Run(kind, func(t *testing.T) {
			f := newInheritedFixture(t)
			f.input.CandidateKind = kind
			f.write(t)
			result, err := ReviewInheritedBaseCorrespondence(t.Context(), f.input)
			archive, readErr := os.ReadFile(f.input.CandidateArchivePath)
			if err != nil || readErr != nil || result.BaseLayers != 2 || result.CandidateLayers != 3 ||
				result.BaseManifestDigest != f.input.BaseManifestDigest || result.BaseConfigDigest != f.input.BaseConfigDigest ||
				result.CandidateDigest != f.input.CandidateDigest || result.CandidateConfigDigest != f.input.CandidateConfigDigest ||
				result.ArchiveDigest != hashBytes(archive) || result.ArchiveSize != int64(len(archive)) || !validDigest(result.CorrespondenceDigest) ||
				result.Admission != "held-not-a-permit" || result.Classification != "inherited-base-byte-correspondence-only" {
				t.Fatal("complete inherited byte chain", result, err, readErr)
			}
			if _, err := decodeCanonicalManifest(inheritedJSON(t, result)); err == nil {
				t.Fatal("correspondence converted to ordinary manifest")
			}
			if _, err := recipeForTarget(securityprofile.ControlTrustTarget); err == nil {
				t.Fatal("ordinary Control recipe enabled")
			}
			previous := result.CorrespondenceDigest
			f.candidateConfig = func(raw []byte) []byte { return append([]byte(" \n"), raw...) }
			f.write(t)
			result, err = ReviewInheritedBaseCorrespondence(t.Context(), f.input)
			if err != nil || result.CorrespondenceDigest == previous {
				t.Fatal("proof failed to bind exact original config bytes", err)
			}
		})
	}
}

func TestInheritedBaseCorrespondenceRejectsPrefixAndTrailingBlobChanges(t *testing.T) {
	cases := map[string]func(*inheritedFixture){
		"equal length": func(f *inheritedFixture) {
			f.candidateLayers, f.candidateIDs = f.candidateLayers[:2], f.candidateIDs[:2]
		},
		"short candidate": func(f *inheritedFixture) {
			f.candidateLayers, f.candidateIDs = f.candidateLayers[:1], f.candidateIDs[:1]
		},
		"empty base": func(f *inheritedFixture) { f.baseLayers, f.baseIDs = nil, nil },
		"reordered prefix": func(f *inheritedFixture) {
			f.candidateLayers[0], f.candidateLayers[1] = f.candidateLayers[1], f.candidateLayers[0]
			f.candidateIDs[0], f.candidateIDs[1] = f.candidateIDs[1], f.candidateIDs[0]
		},
		"only first matches": func(f *inheritedFixture) {
			f.candidateLayers[1], f.candidateLayers[2] = f.candidateLayers[2], f.candidateLayers[1]
			f.candidateIDs[1], f.candidateIDs[2] = f.candidateIDs[2], f.candidateIDs[1]
		},
		"media conversion": func(f *inheritedFixture) {
			f.candidateLayers[0]["mediaType"] = "application/vnd.docker.image.rootfs.diff.tar.gzip"
		},
		"optional annotation":      func(f *inheritedFixture) { f.candidateLayers[1]["annotations"] = map[string]any{"purpose": "changed"} },
		"unknown descriptor field": func(f *inheritedFixture) { f.candidateLayers[1]["extra"] = true },
		"prefix size":              func(f *inheritedFixture) { f.candidateLayers[1]["size"] = 1 },
		"prefix digest":            func(f *inheritedFixture) { f.candidateLayers[1]["digest"] = hashBytes([]byte("different base")) },
		"prefix diffID":            func(f *inheritedFixture) { f.candidateIDs[1] = hashBytes([]byte("different expansion")) },
		"missing trailing blob":    func(f *inheritedFixture) { f.missing = f.candidateLayers[2]["digest"].(string) },
		"corrupt trailing blob":    func(f *inheritedFixture) { f.corrupt = f.candidateLayers[2]["digest"].(string) },
		"trailing size":            func(f *inheritedFixture) { f.candidateLayers[2]["size"] = 1 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newInheritedFixture(t)
			change(f)
			f.write(t)
			assertInheritedRefusal(t, t.Context(), f.input)
		})
	}
}

func assertInheritedRefusal(t *testing.T, ctx context.Context, input InheritedBaseInput) {
	t.Helper()
	result, err := ReviewInheritedBaseCorrespondence(ctx, input)
	if !errors.Is(err, ErrInheritedBaseCorrespondence) || result != (InheritedBaseCorrespondence{}) {
		t.Fatal("invalid chain returned correspondence", result, err)
	}
}

func TestInheritedBaseCorrespondenceRejectsIdentityAndCustodyChanges(t *testing.T) {
	for name, change := range map[string]func(*InheritedBaseInput){
		"base manifest pin":    func(i *InheritedBaseInput) { i.BaseManifestDigest = hashBytes([]byte("wrong independent base")) },
		"base config pin":      func(i *InheritedBaseInput) { i.BaseConfigDigest = hashBytes([]byte("wrong independent config")) },
		"candidate top":        func(i *InheritedBaseInput) { i.CandidateDigest = hashBytes([]byte("wrong top")) },
		"candidate selected":   func(i *InheritedBaseInput) { i.CandidateSelectedManifestDigest = hashBytes([]byte("wrong selected")) },
		"candidate config":     func(i *InheritedBaseInput) { i.CandidateConfigDigest = hashBytes([]byte("wrong config")) },
		"wrong platform":       func(i *InheritedBaseInput) { i.Platform = "linux/amd64" },
		"unsupported platform": func(i *InheritedBaseInput) { i.Platform = "linux/arm64/v9" },
		"config-only identity": func(i *InheritedBaseInput) { i.CandidateKind = securityprofile.ImageIdentityLocalConfig },
		"relative base":        func(i *InheritedBaseInput) { i.BaseManifestPath = "relative" },
		"relative archive":     func(i *InheritedBaseInput) { i.CandidateArchivePath = "relative" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newInheritedFixture(t)
			f.write(t)
			change(&f.input)
			assertInheritedRefusal(t, t.Context(), f.input)
		})
	}
	f := newInheritedFixture(t)
	f.write(t)
	assertInheritedRefusal(t, nil, f.input)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assertInheritedRefusal(t, ctx, f.input)
	if os.Chmod(f.input.BaseConfigPath, 0o644) != nil {
		t.Fatal("fixture permission")
	}
	assertInheritedRefusal(t, t.Context(), f.input)
	if os.Chmod(f.input.BaseConfigPath, 0o600) != nil {
		t.Fatal("restore fixture permission")
	}
	candidateTestWrite(t, f.input.BaseManifestPath, bytes.Repeat([]byte(" "), inheritedDocumentBytes+1))
	assertInheritedRefusal(t, t.Context(), f.input)
}

func TestInheritedBaseCorrespondenceRejectsJSONAliasesAndDuplicates(t *testing.T) {
	replace := func(old, new string) func([]byte) []byte {
		return func(raw []byte) []byte { return bytes.Replace(raw, []byte(old), []byte(new), 1) }
	}
	for name, change := range map[string]func(*inheritedFixture){
		"base root alias":              func(f *inheritedFixture) { f.baseManifest = replace(`"layers":`, `"Layers":`) },
		"candidate root alias":         func(f *inheritedFixture) { f.candidateManifest = replace(`"layers":`, `"Layers":`) },
		"descriptor alias":             func(f *inheritedFixture) { f.candidateManifest = replace(`"digest":`, `"Digest":`) },
		"rootfs alias":                 func(f *inheritedFixture) { f.baseConfig = replace(`"rootfs":`, `"RootFS":`) },
		"diffID alias":                 func(f *inheritedFixture) { f.candidateConfig = replace(`"diff_ids":`, `"DIFF_IDS":`) },
		"index alias":                  func(f *inheritedFixture) { f.index = replace(`"manifests":`, `"Manifests":`) },
		"platform alias":               func(f *inheritedFixture) { f.index = replace(`"architecture":`, `"Architecture":`) },
		"conflicting manifest aliases": func(f *inheritedFixture) { f.candidateManifest = replace(`"layers":`, `"Layers":[],"layers":`) },
		"duplicate key": func(f *inheritedFixture) {
			f.baseManifest = replace(`"schemaVersion":2`, `"schemaVersion":2,"schemaVersion":2`)
		},
		"duplicate nested key": func(f *inheritedFixture) {
			f.candidateConfig = replace(`"type":"layers"`, `"type":"layers","type":"layers"`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInheritedFixture(t)
			change(f)
			f.write(t)
			assertInheritedRefusal(t, t.Context(), f.input)
		})
	}
}

func TestInheritedBaseCorrespondencePreservesStructuralDescriptorMeaningAndJSONBound(t *testing.T) {
	f := newInheritedFixture(t)
	f.candidateManifest = func(raw []byte) []byte {
		var indented bytes.Buffer
		if json.Indent(&indented, raw, "", "  ") != nil {
			t.Fatal("format fixture")
		}
		// Reverse the three mandatory fields in the first candidate descriptor.
		digest := f.candidateLayers[0]["digest"].(string)
		changed := strings.Replace(indented.String(), `"digest": "`+digest+`"`, `"size": `+string(inheritedJSON(t, f.candidateLayers[0]["size"])), 1)
		changed = strings.Replace(changed, `"size": `+string(inheritedJSON(t, f.candidateLayers[0]["size"]))+"\n", `"digest": "`+digest+`"`+"\n", 1)
		return []byte(changed)
	}
	f.write(t)
	if _, err := ReviewInheritedBaseCorrespondence(t.Context(), f.input); err != nil {
		t.Fatal("descriptor member order/whitespace changed correspondence", err)
	}
	f.candidateManifest = func(raw []byte) []byte { return append(bytes.Repeat([]byte(" "), inheritedDocumentBytes), raw...) }
	f.write(t)
	assertInheritedRefusal(t, t.Context(), f.input)
}
