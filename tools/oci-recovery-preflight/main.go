// oci-recovery-preflight is an operator-only offline check for the retained
// Phase 6 OCI archive. It requires caller-pinned archive SHA-256/size, platform
// and expected identities; it never opens Docker, writes an image or grants
// runtime admission.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/securityprofile"
)

const maxInputBytes = 64 << 10

type input struct {
	Archive                        string                           `json:"archive"`
	ArchiveSHA256                  string                           `json:"archive_sha256"`
	ArchiveSize                    int64                            `json:"archive_size"`
	Platform                       string                           `json:"platform"`
	ArchiveFormat                  securityprofile.OCIArchiveFormat `json:"archive_format,omitempty"`
	ExpectedTargetKind             string                           `json:"expected_target_kind,omitempty"`
	ExpectedTargetDigest           string                           `json:"expected_target_digest,omitempty"`
	ExpectedSelectedManifestDigest string                           `json:"expected_selected_manifest_digest,omitempty"`
	ExpectedConfigDigest           string                           `json:"expected_config_digest,omitempty"`
	ExpectedBlobCount              int                              `json:"expected_blob_count,omitempty"`
	ExpectedBlobDigests            []string                         `json:"expected_blob_digests,omitempty"`
	ExpectedLayerCount             int                              `json:"expected_layer_count,omitempty"`
	ResultDirectory                string                           `json:"result_directory,omitempty"`
}

type layerResult struct {
	MediaType string `json:"media_type"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type result struct {
	Admission              string                           `json:"admission"`
	ObservedAt             string                           `json:"observed_at"`
	ToolRevision           string                           `json:"tool_revision"`
	Classification         string                           `json:"classification"`
	ArchiveDigest          string                           `json:"archive_digest"`
	ArchiveSize            int64                            `json:"archive_size"`
	LayoutVersion          string                           `json:"layout_version"`
	WrapperDigest          string                           `json:"wrapper_digest"`
	TargetKind             string                           `json:"target_kind"`
	TargetDigest           string                           `json:"target_digest"`
	TargetSize             int64                            `json:"target_size"`
	TargetMediaType        string                           `json:"target_media_type"`
	SelectedManifestDigest string                           `json:"selected_manifest_digest"`
	ConfigDigest           string                           `json:"config_digest"`
	DescriptorProofDigest  string                           `json:"descriptor_proof_digest"`
	Platform               string                           `json:"platform"`
	ArchiveFormat          securityprofile.OCIArchiveFormat `json:"archive_format,omitempty"`
	BlobCount              int                              `json:"blob_count"`
	BlobDigests            []string                         `json:"blob_digests"`
	BlobClosurePinned      bool                             `json:"blob_closure_pinned"`
	LayerCount             int                              `json:"layer_count"`
	Layers                 []layerResult                    `json:"layers"`
	ArtifactDescriptors    int                              `json:"artifact_descriptors"`
	VerifiedLayers         bool                             `json:"verified_layers"`
	ResultPath             string                           `json:"result_path,omitempty"`
	ResultDigest           string                           `json:"result_digest,omitempty"`
	ResultSize             int64                            `json:"result_size,omitempty"`
	NonClaims              []string                         `json:"non_claims"`
}

func run(ctx context.Context, args []string, raw io.Reader, output io.Writer) error {
	if ctx == nil || ctx.Err() != nil || len(args) != 0 {
		return errors.New("invalid invocation")
	}
	document, err := io.ReadAll(io.LimitReader(raw, maxInputBytes+1))
	if err != nil || len(document) == 0 || len(document) > maxInputBytes {
		return errors.New("invalid input")
	}
	var request input
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || !decoderAtEOF(decoder) ||
		request.ExpectedBlobCount < 0 || request.ExpectedLayerCount < 0 ||
		(request.ExpectedTargetKind != "" && request.ExpectedTargetKind != securityprofile.ImageIdentityOCIManifest &&
			request.ExpectedTargetKind != securityprofile.ImageIdentityOCIIndex) {
		return errors.New("invalid input")
	}
	var requiredTargetKind string
	switch request.ArchiveFormat {
	case securityprofile.OCIArchiveContainerdExport:
		requiredTargetKind = securityprofile.ImageIdentityOCIManifest
	case securityprofile.OCIArchiveBuildKitExport:
		requiredTargetKind = securityprofile.ImageIdentityOCIIndex
	}
	if requiredTargetKind != "" &&
		(request.ExpectedTargetKind != requiredTargetKind ||
			!validDigest(request.ExpectedTargetDigest) || !validDigest(request.ExpectedSelectedManifestDigest) ||
			!validDigest(request.ExpectedConfigDigest) || len(request.ExpectedBlobDigests) == 0 ||
			request.ExpectedBlobCount == 0 || request.ExpectedLayerCount == 0 || request.ResultDirectory == "") {
		return errors.New(strings.ReplaceAll(string(request.ArchiveFormat), "-", " ") + " requires complete pins and a private result directory")
	}
	if !validResultDirectory(request.ResultDirectory) {
		return errors.New("invalid result directory")
	}
	if len(request.ExpectedBlobDigests) > 0 {
		if request.ExpectedBlobCount > 0 && request.ExpectedBlobCount != len(request.ExpectedBlobDigests) {
			return errors.New("invalid input")
		}
		seen := make(map[string]bool, len(request.ExpectedBlobDigests))
		for _, digest := range request.ExpectedBlobDigests {
			if !validDigest(digest) || seen[digest] {
				return errors.New("invalid input")
			}
			seen[digest] = true
		}
	}
	wrapper, err := securityprofile.ReadOCIArchiveWrapper(request.Archive, request.ArchiveSHA256,
		request.ArchiveSize, request.Platform, request.ArchiveFormat)
	if err != nil || ctx.Err() != nil {
		return errors.New("archive wrapper verification failed")
	}
	if request.ExpectedTargetKind != "" && request.ExpectedTargetKind != wrapper.TargetKind {
		return errors.New("target kind mismatch")
	}
	if request.ExpectedTargetDigest != "" && request.ExpectedTargetDigest != wrapper.Target.Digest {
		return errors.New("target digest mismatch")
	}
	if request.ExpectedSelectedManifestDigest != "" &&
		request.ExpectedSelectedManifestDigest != wrapper.SelectedManifestDigest {
		return errors.New("selected manifest mismatch")
	}
	if request.ExpectedBlobCount > 0 && request.ExpectedBlobCount != wrapper.BlobCount {
		return errors.New("blob count mismatch")
	}
	blobClosurePinned := false
	if len(request.ExpectedBlobDigests) > 0 {
		expected := append([]string(nil), request.ExpectedBlobDigests...)
		sort.Strings(expected)
		if !slices.Equal(expected, wrapper.BlobDigests) {
			return errors.New("blob digest set mismatch")
		}
		blobClosurePinned = true
	}
	selected := ""
	if wrapper.TargetKind == securityprofile.ImageIdentityOCIIndex {
		selected = wrapper.SelectedManifestDigest
	}
	documents, proof, err := securityprofile.ReadOCIArchiveDescriptorChain(request.Archive, "local",
		wrapper.TargetKind, wrapper.Target.Digest, wrapper.Target.Digest, request.Platform, selected)
	if err != nil || ctx.Err() != nil {
		return errors.New("descriptor chain failed")
	}
	if request.ExpectedConfigDigest != "" && request.ExpectedConfigDigest != proof.ConfigDigest {
		return errors.New("config digest mismatch")
	}
	var manifest struct {
		Layers []struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
			Size      int64  `json:"size"`
		} `json:"layers"`
	}
	if json.Unmarshal(documents.Manifest, &manifest) != nil || len(manifest.Layers) == 0 {
		return errors.New("manifest layer inventory failed")
	}
	if request.ExpectedLayerCount > 0 && request.ExpectedLayerCount != len(manifest.Layers) {
		return errors.New("layer count mismatch")
	}
	if securityprofile.VerifyOCIArchiveLayers(request.Archive, documents.Manifest, documents.Config) != nil || ctx.Err() != nil {
		return errors.New("layer verification failed")
	}
	layers := make([]layerResult, 0, len(manifest.Layers))
	for _, layer := range manifest.Layers {
		layers = append(layers, layerResult(layer))
	}
	classification := "oci-layout-archive-preflight-partial"
	if blobClosurePinned {
		classification = "oci-layout-archive-preflight-only"
	}
	response := result{
		Admission:              "held-not-a-permit",
		ObservedAt:             time.Now().UTC().Format(time.RFC3339Nano),
		ToolRevision:           toolRevision(),
		Classification:         classification,
		ArchiveDigest:          request.ArchiveSHA256,
		ArchiveSize:            request.ArchiveSize,
		LayoutVersion:          wrapper.LayoutVersion,
		WrapperDigest:          wrapper.WrapperDigest,
		TargetKind:             wrapper.TargetKind,
		TargetDigest:           wrapper.Target.Digest,
		TargetSize:             wrapper.Target.Size,
		TargetMediaType:        wrapper.Target.MediaType,
		SelectedManifestDigest: wrapper.SelectedManifestDigest,
		ConfigDigest:           proof.ConfigDigest,
		DescriptorProofDigest:  proof.ProofDigest,
		Platform:               request.Platform,
		ArchiveFormat:          request.ArchiveFormat,
		BlobCount:              wrapper.BlobCount,
		BlobDigests:            wrapper.BlobDigests,
		BlobClosurePinned:      blobClosurePinned,
		LayerCount:             len(manifest.Layers),
		Layers:                 layers,
		ArtifactDescriptors:    wrapper.ArtifactDescriptors,
		VerifiedLayers:         true,
		NonClaims: []string{
			"publisher_or_signature_authentication",
			"runtime_or_sys_admission",
			"slice6_scenario_acceptance",
		},
	}
	if request.ResultDirectory != "" {
		path, digest, size, err := writePreflightResult(request.ResultDirectory, response)
		if err != nil {
			return errors.New("private result write failed")
		}
		response.ResultPath, response.ResultDigest, response.ResultSize = path, digest, size
	}
	return json.NewEncoder(output).Encode(response)
}

func validResultDirectory(path string) bool {
	if path == "" {
		return true
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return false
	}
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || parent.Mode()&os.ModeSymlink != 0 || !parent.IsDir() || parent.Mode().Perm() != 0o700 {
		return false
	}
	_, err = os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

func writePreflightResult(directory string, response result) (path, digest string, size int64, err error) {
	if err := os.Mkdir(directory, 0o700); err != nil {
		return "", "", 0, err
	}
	created := true
	defer func() {
		if created {
			_ = os.Remove(filepath.Join(directory, "preflight-result.json"))
			_ = os.Remove(directory)
		}
	}()
	if syncDirectory(filepath.Dir(directory)) != nil {
		return "", "", 0, errors.New("directory sync failed")
	}
	document, err := json.Marshal(response)
	if err != nil {
		return "", "", 0, err
	}
	path = filepath.Join(directory, "preflight-result.json")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", 0, err
	}
	written, writeErr := file.Write(document)
	syncErr, closeErr := file.Sync(), file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || written != len(document) ||
		syncDirectory(directory) != nil {
		return "", "", 0, errors.New("result write failed")
	}
	reread, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(reread, document) {
		return "", "", 0, errors.New("result reread failed")
	}
	hash := sha256.Sum256(reread)
	created = false
	return path, "sha256:" + hex.EncodeToString(hash[:]), int64(len(reread)), nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func toolRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	revision, modified := "", false
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	if revision == "" {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			return info.Main.Version
		}
		return "unknown"
	}
	if modified {
		return revision + "-modified"
	}
	return revision
}

func validDigest(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	for _, character := range value[len("sha256:"):] {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}

func decoderAtEOF(decoder *json.Decoder) bool {
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
