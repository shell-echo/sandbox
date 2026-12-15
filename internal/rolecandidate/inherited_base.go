package rolecandidate

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const inheritedDocumentBytes = 1 << 20

var ErrInheritedBaseCorrespondence = errors.New("invalid inherited base correspondence")

// InheritedBaseInput contains independently selected expectations and private
// original paths. The caller must establish the expectations' authority; this
// component cannot discover a trusted base from candidate labels or metadata.
type InheritedBaseInput struct {
	BaseManifestPath                string `json:"base_manifest"`
	BaseConfigPath                  string `json:"base_config"`
	BaseManifestDigest              string `json:"base_manifest_digest"`
	BaseConfigDigest                string `json:"base_config_digest"`
	CandidateArchivePath            string `json:"candidate_archive"`
	CandidateKind                   string `json:"candidate_kind"`
	CandidateDigest                 string `json:"candidate_digest"`
	CandidateSelectedManifestDigest string `json:"candidate_selected_manifest_digest"`
	CandidateConfigDigest           string `json:"candidate_config_digest"`
	Platform                        string `json:"platform"`
}

// InheritedBaseCorrespondence proves byte correspondence for a build route
// that preserves complete base layer descriptors. It is neither an ordinary
// candidate Manifest nor publisher, source, signature, scan or runtime admission.
// Later layers may modify base files despite a matching layer prefix.
type InheritedBaseCorrespondence struct {
	Admission, Classification                              string
	BaseManifestDigest, BaseConfigDigest                   string
	CandidateKind, CandidateDigest                         string
	CandidateSelectedManifestDigest, CandidateConfigDigest string
	Platform, ArchiveDigest, CorrespondenceDigest          string
	ArchiveSize                                            int64
	BaseLayers, CandidateLayers                            int
}

// ReviewInheritedBaseCorrespondence checks raw base commitments and every
// candidate blob before comparing the complete ordered descriptor/DiffID prefix.
// It does not change the held Control reader or grant access to ImageSupply.
// As with the existing candidate reader, the operator must provide a separate
// hard wall supervisor for filesystem syscalls that context cannot interrupt.
func ReviewInheritedBaseCorrespondence(ctx context.Context, input InheritedBaseInput) (out InheritedBaseCorrespondence, err error) {
	defer func() {
		if err != nil || ctx != nil && ctx.Err() != nil {
			out, err = InheritedBaseCorrespondence{}, ErrInheritedBaseCorrespondence
		}
	}()
	if ctx == nil || ctx.Err() != nil || !validDigest(input.BaseManifestDigest) || !validDigest(input.BaseConfigDigest) ||
		!validDigest(input.CandidateDigest) || !validDigest(input.CandidateConfigDigest) ||
		(input.Platform != "linux/arm64/v8" && input.Platform != "linux/amd64") ||
		(input.CandidateKind != securityprofile.ImageIdentityOCIIndex && input.CandidateKind != securityprofile.ImageIdentityOCIManifest) ||
		(input.CandidateKind == securityprofile.ImageIdentityOCIIndex && !validDigest(input.CandidateSelectedManifestDigest)) ||
		(input.CandidateKind == securityprofile.ImageIdentityOCIManifest && input.CandidateSelectedManifestDigest != "") {
		return out, ErrInheritedBaseCorrespondence
	}
	var opened []*candidateFile
	defer func() {
		for _, file := range opened {
			if file.Close() != nil {
				err = ErrInheritedBaseCorrespondence
			}
		}
	}()
	open := func(path string, maximum int64) (*candidateFile, error) {
		file, e := openCandidateFile(path, maximum)
		if e == nil {
			opened = append(opened, file)
		}
		return file, e
	}
	manifest, err := open(input.BaseManifestPath, inheritedDocumentBytes)
	if err != nil {
		return out, err
	}
	config, err := open(input.BaseConfigPath, inheritedDocumentBytes)
	if err != nil {
		return out, err
	}
	var manifestBytes, configBytes bytes.Buffer
	manifestDigest, err := manifest.copy(ctx, &manifestBytes)
	if err != nil || manifestDigest != input.BaseManifestDigest {
		return out, ErrInheritedBaseCorrespondence
	}
	configDigest, err := config.copy(ctx, &configBytes)
	if err != nil || configDigest != input.BaseConfigDigest {
		return out, ErrInheritedBaseCorrespondence
	}
	base := securityprofile.ImageDescriptorDocuments{Manifest: manifestBytes.Bytes(), Config: configBytes.Bytes()}
	if inheritedDocumentAliases(base) != nil {
		return out, ErrInheritedBaseCorrespondence
	}
	if _, err := securityprofile.VerifyImageDescriptorDocuments("registry", securityprofile.ImageIdentityOCIManifest,
		"alpine@"+input.BaseManifestDigest, input.BaseManifestDigest, input.Platform, "", input.BaseConfigDigest, base); err != nil {
		return out, err
	}
	original, err := open(input.CandidateArchivePath, controlArchiveBytes)
	if err != nil {
		return out, err
	}
	work, err := os.MkdirTemp("", "sandbox-runtime-inherited-base-")
	if err != nil {
		return out, err
	}
	identity, statErr := os.Lstat(work)
	defer func() {
		actual, e := os.Lstat(work)
		if statErr != nil || e != nil || !os.SameFile(identity, actual) || !actual.IsDir() || actual.Mode().Perm() != 0o700 {
			err = ErrInheritedBaseCorrespondence // Preserve an unknown replacement.
			return
		}
		if os.RemoveAll(work) != nil {
			err = ErrInheritedBaseCorrespondence
		}
	}()
	physical, err := filepath.EvalSymlinks(work)
	if err != nil || statErr != nil {
		return out, ErrInheritedBaseCorrespondence
	}
	work = physical
	snapshotPath := filepath.Join(work, "candidate.oci.tar")
	destination, err := os.OpenFile(snapshotPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return out, err
	}
	archiveDigest, copyErr := original.copy(ctx, destination)
	syncErr, closeErr := destination.Sync(), destination.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		return out, ErrInheritedBaseCorrespondence
	}
	snapshot, err := open(snapshotPath, controlArchiveBytes)
	if err != nil {
		return out, err
	}
	if digest, e := snapshot.copy(ctx, nil); e != nil || digest != archiveDigest {
		return out, ErrInheritedBaseCorrespondence
	}
	selected := input.CandidateSelectedManifestDigest
	if input.CandidateKind == securityprofile.ImageIdentityOCIManifest {
		selected = input.CandidateDigest
	}
	if inheritedDescriptorBounds(ctx, snapshotPath, input.CandidateDigest, selected, input.CandidateConfigDigest) != nil {
		return out, ErrInheritedBaseCorrespondence
	}
	candidate, err := securityprofile.ReadOCIArchiveDocuments(snapshotPath, input.CandidateKind, input.CandidateDigest, selected, input.CandidateConfigDigest)
	if err != nil || inheritedDocumentAliases(candidate) != nil || ctx.Err() != nil {
		return out, ErrInheritedBaseCorrespondence
	}
	if _, err := securityprofile.VerifyImageDescriptorDocuments("local", input.CandidateKind, input.CandidateDigest,
		input.CandidateDigest, input.Platform, input.CandidateSelectedManifestDigest, input.CandidateConfigDigest, candidate); err != nil {
		return out, err
	}
	baseCount, candidateCount, err := inheritedLayerPrefix(base, candidate)
	if err != nil || securityprofile.VerifyOCIArchiveLayers(snapshotPath, candidate.Manifest, candidate.Config) != nil || ctx.Err() != nil {
		return out, ErrInheritedBaseCorrespondence
	}
	for _, item := range []struct {
		file   *candidateFile
		digest string
	}{{manifest, manifestDigest}, {config, configDigest}, {original, archiveDigest}, {snapshot, archiveDigest}} {
		if digest, e := item.file.copy(ctx, nil); e != nil || digest != item.digest {
			return out, ErrInheritedBaseCorrespondence
		}
	}
	if ctx.Err() != nil {
		return out, ErrInheritedBaseCorrespondence
	}
	return InheritedBaseCorrespondence{
		Admission: "held-not-a-permit", Classification: "inherited-base-byte-correspondence-only",
		BaseManifestDigest: manifestDigest, BaseConfigDigest: configDigest,
		CandidateKind: input.CandidateKind, CandidateDigest: input.CandidateDigest,
		CandidateSelectedManifestDigest: input.CandidateSelectedManifestDigest, CandidateConfigDigest: input.CandidateConfigDigest,
		Platform: input.Platform, ArchiveDigest: archiveDigest, ArchiveSize: original.size(), BaseLayers: baseCount, CandidateLayers: candidateCount,
		CorrespondenceDigest: hashFields("sandbox-runtime/inherited-base-correspondence/v1", []byte(input.Platform),
			[]byte(input.CandidateKind), []byte(input.CandidateDigest), []byte(archiveDigest),
			base.Manifest, base.Config, candidate.Index, candidate.Manifest, candidate.Config),
	}, nil
}

// Reject oversized selected JSON before the unchanged archive reader can read
// it. All bytes come from the same owned snapshot, rechecked before publication.
func inheritedDescriptorBounds(ctx context.Context, path string, digests ...string) (err error) {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		if file.Close() != nil {
			err = ErrInheritedBaseCorrespondence
		}
	}()
	wanted := make(map[string]bool, len(digests))
	for _, digest := range digests {
		wanted["blobs/sha256/"+strings.TrimPrefix(digest, "sha256:")] = true
	}
	reader := tar.NewReader(file)
	for {
		if ctx.Err() != nil {
			return ErrInheritedBaseCorrespondence
		}
		header, nextErr := reader.Next()
		if errors.Is(nextErr, io.EOF) {
			return nil
		}
		if nextErr != nil || wanted[header.Name] && (header.Size < 1 || header.Size > inheritedDocumentBytes) {
			return ErrInheritedBaseCorrespondence
		}
	}
}

// Alias checks apply only where the existing typed readers consume keys.
// Annotation keys and other opaque maps retain their original semantics.
func inheritedObject(raw []byte, keys ...string) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if len(raw) == 0 || len(raw) > inheritedDocumentBytes || json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, ErrInheritedBaseCorrespondence
	}
	for actual := range object {
		for _, expected := range keys {
			if actual != expected && strings.EqualFold(actual, expected) {
				return nil, ErrInheritedBaseCorrespondence
			}
		}
	}
	return object, nil
}

func inheritedDocumentAliases(docs securityprofile.ImageDescriptorDocuments) error {
	manifest, err := inheritedObject(docs.Manifest, "schemaVersion", "mediaType", "config", "layers")
	if err != nil {
		return err
	}
	config, err := inheritedObject(docs.Config, "architecture", "os", "variant", "rootfs", "config")
	if err != nil {
		return err
	}
	if _, err := inheritedObject(config["rootfs"], "type", "diff_ids"); err != nil {
		return err
	}
	var layers []json.RawMessage
	if json.Unmarshal(manifest["layers"], &layers) != nil {
		return ErrInheritedBaseCorrespondence
	}
	descriptors := append(layers, manifest["config"])
	if len(docs.Index) != 0 {
		index, err := inheritedObject(docs.Index, "schemaVersion", "mediaType", "manifests")
		if err != nil {
			return err
		}
		var selected []json.RawMessage
		if json.Unmarshal(index["manifests"], &selected) != nil {
			return ErrInheritedBaseCorrespondence
		}
		descriptors = append(descriptors, selected...)
	}
	for _, raw := range descriptors {
		descriptor, err := inheritedObject(raw, "mediaType", "digest", "size", "platform", "urls", "annotations", "data", "artifactType")
		if err != nil {
			return err
		}
		if platform, ok := descriptor["platform"]; ok {
			if _, err := inheritedObject(platform, "os", "architecture", "variant"); err != nil {
				return err
			}
		}
	}
	return nil
}

// Documents must first pass their independent descriptor identities and alias
// checks. Compare complete values, preserving optional fields and numbers.
func inheritedLayerPrefix(base, candidate securityprofile.ImageDescriptorDocuments) (int, int, error) {
	decode := func(docs securityprofile.ImageDescriptorDocuments) ([]any, []string, error) {
		var manifest struct{ Layers []any }
		decoder := json.NewDecoder(bytes.NewReader(docs.Manifest))
		decoder.UseNumber()
		var config struct {
			RootFS struct {
				DiffIDs []string `json:"diff_ids"`
			} `json:"rootfs"`
		}
		if decoder.Decode(&manifest) != nil || json.Unmarshal(docs.Config, &config) != nil ||
			len(manifest.Layers) < 1 || len(manifest.Layers) != len(config.RootFS.DiffIDs) {
			return nil, nil, ErrInheritedBaseCorrespondence
		}
		return manifest.Layers, config.RootFS.DiffIDs, nil
	}
	baseLayers, baseIDs, err := decode(base)
	if err != nil {
		return 0, 0, err
	}
	layers, ids, err := decode(candidate)
	if err != nil || len(layers) <= len(baseLayers) {
		return 0, 0, ErrInheritedBaseCorrespondence
	}
	for i := range baseLayers {
		if !reflect.DeepEqual(baseLayers[i], layers[i]) || baseIDs[i] != ids[i] {
			return 0, 0, ErrInheritedBaseCorrespondence
		}
	}
	return len(baseLayers), len(layers), nil
}
