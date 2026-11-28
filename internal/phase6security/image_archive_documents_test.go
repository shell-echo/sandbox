package phase6security

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The recovered archive is an OCI layout: index.json is only an archive-root
// wrapper, while the image target is the descriptor inside it. These fixtures
// lock the separation without requiring the private archive.
func TestReadOCIArchiveDocumentsSupportsOCILayoutWrapper(t *testing.T) {
	for _, shape := range []string{"manifest-target", "index-target"} {
		t.Run(shape, func(t *testing.T) {
			path, expected := writeOCIWrapperFixture(t, shape == "index-target")
			if shape == "manifest-target" {
				documents, err := ReadOCIArchiveDocuments(path, ImageIdentityOCIManifest,
					expected.manifestDigest, expected.manifestDigest, expected.configDigest)
				if err != nil {
					t.Fatalf("manifest-target documents: %v", err)
				}
				proof, err := VerifyImageDescriptorDocuments("local", ImageIdentityOCIManifest,
					expected.manifestDigest, expected.manifestDigest, expected.platform, "", expected.configDigest, documents)
				if err != nil || proof.ConfigDigest != expected.configDigest || proof.ProofDigest == "" {
					t.Fatalf("manifest-target proof: %v", err)
				}
				if err := VerifyOCIArchiveLayers(path, documents.Manifest, documents.Config); err != nil {
					t.Fatalf("manifest-target layers: %v", err)
				}
				chain, chainProof, err := ReadOCIArchiveDescriptorChain(path, "registry", ImageIdentityOCIManifest,
					"example.com/base@"+expected.manifestDigest, expected.manifestDigest, expected.platform, "")
				if err != nil || chainProof.ConfigDigest != expected.configDigest || len(chain.Manifest) == 0 {
					t.Fatalf("manifest-target descriptor chain: %v", err)
				}
			} else {
				documents, err := ReadOCIArchiveDocuments(path, ImageIdentityOCIIndex,
					expected.indexDigest, expected.manifestDigest, expected.configDigest)
				if err != nil {
					t.Fatalf("index-target documents: %v", err)
				}
				proof, err := VerifyImageDescriptorDocuments("local", ImageIdentityOCIIndex,
					expected.indexDigest, expected.indexDigest, expected.platform, expected.manifestDigest, expected.configDigest, documents)
				if err != nil || proof.ConfigDigest != expected.configDigest || proof.ProofDigest == "" {
					t.Fatalf("index-target proof: %v", err)
				}
				if err := VerifyOCIArchiveLayers(path, documents.Manifest, documents.Config); err != nil {
					t.Fatalf("index-target layers: %v", err)
				}
				chain, chainProof, err := ReadOCIArchiveDescriptorChain(path, "registry", ImageIdentityOCIIndex,
					"example.com/base@"+expected.indexDigest, expected.indexDigest, expected.platform, expected.manifestDigest)
				if err != nil || chainProof.ConfigDigest != expected.configDigest || len(chain.Index) == 0 {
					t.Fatalf("index-target descriptor chain: %v", err)
				}
			}
			// index.json may also be ingested as a separate content blob after
			// import, but it is not the image target. Both identity kinds must
			// refuse the wrapper digest as the store identity.
			for _, kind := range []string{ImageIdentityOCIManifest, ImageIdentityOCIIndex} {
				selected := ""
				if kind == ImageIdentityOCIIndex {
					selected = expected.manifestDigest
				}
				documents, err := ReadOCIArchiveDocuments(path, kind,
					expected.wrapperDigest, selectedOrStore(kind, expected.wrapperDigest, selected), expected.configDigest)
				if err != nil {
					if kind == ImageIdentityOCIIndex {
						t.Fatalf("index wrapper read failed before identity check: %v", err)
					}
					continue
				}
				if _, err := VerifyImageDescriptorDocuments("local", kind,
					expected.wrapperDigest, expected.wrapperDigest, expected.platform, selected, expected.configDigest, documents); err == nil {
					t.Fatalf("%s wrapper digest admitted as store identity", kind)
				}
			}
		})
	}
}

func selectedOrStore(kind, store, selected string) string {
	if kind == ImageIdentityOCIIndex {
		return selected
	}
	return store
}

type ociWrapperFixture struct {
	platform, configDigest, manifestDigest, indexDigest, wrapperDigest string
}

func writeOCIWrapperFixture(t *testing.T, indexTarget bool) (string, ociWrapperFixture) {
	t.Helper()
	encode := func(value any) []byte {
		document, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return document
	}
	layer := []byte("synthetic OCI wrapper layer bytes")
	var compressed bytes.Buffer
	compressor := gzip.NewWriter(&compressed)
	if _, err := compressor.Write(layer); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	layerDigest, diffID := hashImageBytes(compressed.Bytes()), hashImageBytes(layer)
	const ociGzip = "application/vnd.oci.image.layer.v1.tar+gzip"
	config := encode(map[string]any{
		"os": "linux", "architecture": "amd64",
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{diffID}},
	})
	configDigest := hashImageBytes(config)
	manifest := encode(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    configDigest, "size": len(config),
		},
		"layers": []any{map[string]any{
			"mediaType": ociGzip, "digest": layerDigest, "size": compressed.Len(),
		}},
	})
	manifestDigest := hashImageBytes(manifest)
	index := encode(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    manifestDigest, "size": len(manifest),
			"platform": map[string]any{"os": "linux", "architecture": "amd64"},
		}},
	})
	indexDigest := hashImageBytes(index)
	targetMediaType, targetDigest, targetSize := "application/vnd.oci.image.manifest.v1+json", manifestDigest, len(manifest)
	if indexTarget {
		targetMediaType, targetDigest, targetSize = "application/vnd.oci.image.index.v1+json", indexDigest, len(index)
	}
	wrapper := encode(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{
			"mediaType": targetMediaType, "digest": targetDigest, "size": targetSize,
		}},
	})
	wrapperDigest := hashImageBytes(wrapper)
	blobs := map[string][]byte{
		"blobs/sha256/" + layerDigest[len("sha256:"):]:    compressed.Bytes(),
		"blobs/sha256/" + configDigest[len("sha256:"):]:   config,
		"blobs/sha256/" + manifestDigest[len("sha256:"):]: manifest,
		"blobs/sha256/" + wrapperDigest[len("sha256:"):]:  wrapper,
	}
	if indexTarget {
		blobs["blobs/sha256/"+indexDigest[len("sha256:"):]] = index
	}
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	write := func(name string, contents []byte) {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(contents)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(contents); err != nil {
			t.Fatal(err)
		}
	}
	write("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	write("index.json", wrapper)
	for name, contents := range blobs {
		write(name, contents)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image.oci.tar")
	if err := os.WriteFile(path, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, ociWrapperFixture{platform: "linux/amd64", configDigest: configDigest, manifestDigest: manifestDigest,
		indexDigest: indexDigest, wrapperDigest: wrapperDigest}
}
