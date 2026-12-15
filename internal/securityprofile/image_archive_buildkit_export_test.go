package securityprofile

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

func TestReadOCIArchiveWrapperBuildKitExport(t *testing.T) {
	base, fixture := writeOCIWrapperFixture(t, false)
	original := filterEntry(readOCIWrapperEntries(t, base), ociBlobPath(fixture.wrapperDigest))
	marshal := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	index := func(entries ...map[string]any) []byte {
		return marshal(map[string]any{"schemaVersion": 2, "mediaType": buildKitIndexType, "manifests": entries})
	}
	for _, scenario := range []struct {
		name   string
		format OCIArchiveFormat
		alter  string
		wantOK bool
	}{
		{"export", OCIArchiveBuildKitExport, "", true},
		{"explicit format required", OCIArchiveLayout, "", false},
		{"wrong attestation annotation", OCIArchiveBuildKitExport, "annotation", false},
		{"wrong manifest subject", OCIArchiveBuildKitExport, "subject", false},
		{"wrong inline config", OCIArchiveBuildKitExport, "inline", false},
		{"wrong attachment platform", OCIArchiveBuildKitExport, "platform", false},
		{"tampered attestation blob", OCIArchiveBuildKitExport, "corrupt", false},
		{"unreferenced blob", OCIArchiveBuildKitExport, "extra", false},
		{"legacy manifest forbidden", OCIArchiveBuildKitExport, "legacy", false},
		{"ambiguous inner image", OCIArchiveBuildKitExport, "ambiguous", false},
		{"outer subject", OCIArchiveBuildKitExport, "outer-subject", false},
		{"inner subject", OCIArchiveBuildKitExport, "inner-subject", false},
		{"outer artifact type", OCIArchiveBuildKitExport, "outer-artifact", false},
		{"inner artifact type", OCIArchiveBuildKitExport, "inner-artifact", false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			entries := append([]wrapperTarEntry(nil), original...)
			add := func(mediaType string, data []byte) map[string]any {
				digest := hashImageBytes(data)
				entries = append(entries, wrapperTarEntry{name: ociBlobPath(digest), data: data})
				return map[string]any{"mediaType": mediaType, "digest": digest, "size": len(data)}
			}
			imageSize := entrySize(t, entries, ociBlobPath(fixture.manifestDigest))
			image := map[string]any{
				"mediaType": buildKitManifestType, "digest": fixture.manifestDigest, "size": imageSize,
				"platform": map[string]string{"os": "linux", "architecture": "amd64"},
			}
			empty := add(buildKitEmptyConfigType, []byte("{}"))
			empty["data"] = []byte("{}")
			statement := add(buildKitInTotoType, []byte("opaque-synthetic"))
			subject := map[string]any{"mediaType": buildKitManifestType, "digest": fixture.manifestDigest, "size": imageSize}
			if scenario.alter == "subject" {
				subject["size"] = imageSize + 1
			}
			if scenario.alter == "inline" {
				empty["data"] = []byte("[]")
			}
			attachment := add(buildKitManifestType, marshal(map[string]any{
				"schemaVersion": 2, "mediaType": buildKitManifestType, "artifactType": buildKitAttestationType,
				"subject": subject, "config": empty, "layers": []map[string]any{statement},
			}))
			attachment["platform"] = map[string]string{"os": "unknown", "architecture": "unknown"}
			annotations := map[string]string{
				buildKitReferenceDigest: fixture.manifestDigest, buildKitReferenceType: buildKitAttestationReference,
			}
			attachment["annotations"] = annotations
			if scenario.alter == "annotation" {
				annotations[buildKitReferenceType] = "another-type"
			}
			if scenario.alter == "platform" {
				attachment["platform"] = map[string]string{"os": "linux", "architecture": "arm64"}
			}
			children := []map[string]any{image, attachment}
			if scenario.alter == "ambiguous" {
				children = append(children, image)
			}
			indexWithField := func(raw []byte, prefix string) []byte {
				fields := make(map[string]any)
				if err := json.Unmarshal(raw, &fields); err != nil {
					t.Fatal(err)
				}
				switch scenario.alter {
				case prefix + "-subject":
					fields["subject"] = map[string]any{"mediaType": buildKitManifestType,
						"digest": hashImageBytes([]byte("missing subject blob")), "size": 20}
				case prefix + "-artifact":
					fields["artifactType"] = buildKitAttestationType
				default:
					return raw
				}
				return marshal(fields)
			}
			target := add(buildKitIndexType, indexWithField(index(children...), "inner"))
			wrapper := indexWithField(index(target), "outer")
			entries = mutateEntry(entries, "index.json", func(e wrapperTarEntry) wrapperTarEntry {
				e.data = wrapper
				return e
			})
			switch scenario.alter {
			case "corrupt":
				entries = mutateEntry(entries, ociBlobPath(statement["digest"].(string)), func(e wrapperTarEntry) wrapperTarEntry {
					e.data = []byte("opaque-synthetix")
					return e
				})
			case "extra":
				add("application/octet-stream", []byte("unrelated"))
			case "legacy":
				entries = append(entries, wrapperTarEntry{name: "manifest.json", data: []byte("[]")})
			}
			path := writeOCIWrapperEntries(t, entries)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ReadOCIArchiveWrapper(path, hashImageBytes(raw), int64(len(raw)), "linux/amd64", scenario.format)
			if !scenario.wantOK {
				if !errors.Is(err, ErrInvalidImageDescriptor) {
					t.Fatalf("invalid export accepted: %#v, %v", got, err)
				}
				return
			}
			if err != nil || got.Target.Digest != target["digest"] || got.TargetKind != ImageIdentityOCIIndex ||
				got.WrapperDigest != hashImageBytes(wrapper) || got.SelectedManifestDigest != fixture.manifestDigest ||
				got.ArtifactDescriptors != 1 || got.BlobCount != 7 || got.DeclaredPlatform != "linux/amd64" {
				t.Fatalf("unexpected export result: %#v, %v", got, err)
			}
		})
	}
}
