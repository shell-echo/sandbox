// oci-base-extract is an operator-only material step. It verifies a pinned
// OCI-layout archive, extracts the selected manifest/config documents, checks
// caller-supplied base pins, and writes new 0600 files in a new 0700 directory.
// It does not authenticate a publisher, signature or C2 admission.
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
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const maxInputBytes = 64 << 10

type input struct {
	Archive                string `json:"archive"`
	ArchiveSHA256          string `json:"archive_sha256"`
	ArchiveSize            int64  `json:"archive_size"`
	Platform               string `json:"platform"`
	OutputDirectory        string `json:"output_directory"`
	ExpectedManifestDigest string `json:"expected_manifest_digest"`
	ExpectedConfigDigest   string `json:"expected_config_digest"`
}

type result struct {
	Admission      string `json:"admission"`
	Classification string `json:"classification"`
	ArchiveDigest  string `json:"archive_digest"`
	Platform       string `json:"platform"`
	ManifestDigest string `json:"manifest_digest"`
	ConfigDigest   string `json:"config_digest"`
	ManifestPath   string `json:"manifest_path"`
	ConfigPath     string `json:"config_path"`
	ManifestBytes  int    `json:"manifest_bytes"`
	ConfigBytes    int    `json:"config_bytes"`
	ControlBase    struct {
		BaseManifest string `json:"base_manifest"`
		BaseConfig   string `json:"base_config"`
	} `json:"control_base_fields"`
	NonClaims []string `json:"non_claims"`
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
		!validDigest(request.ExpectedManifestDigest) || !validDigest(request.ExpectedConfigDigest) ||
		request.OutputDirectory == "" || !filepath.IsAbs(request.OutputDirectory) ||
		filepath.Clean(request.OutputDirectory) != request.OutputDirectory ||
		request.OutputDirectory == string(filepath.Separator) {
		return errors.New("invalid input")
	}
	parent := filepath.Dir(request.OutputDirectory)
	parentInfo, err := os.Lstat(parent)
	if err != nil || parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() || parentInfo.Mode().Perm() != 0o700 {
		return errors.New("private output parent is unavailable")
	}
	if _, err := os.Lstat(request.OutputDirectory); !errors.Is(err, os.ErrNotExist) {
		return errors.New("output directory must be new")
	}
	wrapper, err := securityprofile.ReadOCIArchiveWrapper(request.Archive, request.ArchiveSHA256,
		request.ArchiveSize, request.Platform, securityprofile.OCIArchiveLayout)
	if err != nil || ctx.Err() != nil {
		return errors.New("archive wrapper verification failed")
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
	manifestDigest := digestBytes(documents.Manifest)
	if manifestDigest != request.ExpectedManifestDigest || proof.ConfigDigest != request.ExpectedConfigDigest {
		return errors.New("base pin mismatch")
	}
	if err := os.Mkdir(request.OutputDirectory, 0o700); err != nil {
		return errors.New("output directory creation failed")
	}
	if syncDirectory(parent) != nil {
		_ = os.Remove(request.OutputDirectory)
		return errors.New("output directory sync failed")
	}
	created := true
	defer func() {
		if created {
			_ = os.Remove(filepath.Join(request.OutputDirectory, "base_config.json"))
			_ = os.Remove(filepath.Join(request.OutputDirectory, "base_manifest.json"))
			_ = os.Remove(request.OutputDirectory)
		}
	}()
	dirInfo, err := os.Lstat(request.OutputDirectory)
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o700 {
		return errors.New("output directory is not private")
	}
	manifestPath := filepath.Join(request.OutputDirectory, "base_manifest.json")
	configPath := filepath.Join(request.OutputDirectory, "base_config.json")
	if writeNewPrivateFile(manifestPath, documents.Manifest) != nil ||
		writeNewPrivateFile(configPath, documents.Config) != nil ||
		syncDirectory(request.OutputDirectory) != nil {
		return errors.New("base document write failed")
	}
	created = false
	response := result{
		Admission:      "held-not-a-permit",
		Classification: "oci-base-extract-only",
		ArchiveDigest:  request.ArchiveSHA256,
		Platform:       request.Platform,
		ManifestDigest: manifestDigest,
		ConfigDigest:   proof.ConfigDigest,
		ManifestPath:   manifestPath,
		ConfigPath:     configPath,
		ManifestBytes:  len(documents.Manifest),
		ConfigBytes:    len(documents.Config),
		NonClaims: []string{
			"publisher_or_signature_authentication",
			"c2_control_candidate_admission",
			"runtime_or_sys_admission",
		},
	}
	response.ControlBase.BaseManifest = manifestPath
	response.ControlBase.BaseConfig = configPath
	return json.NewEncoder(output).Encode(response)
}

func writeNewPrivateFile(path string, document []byte) error {
	if len(document) == 0 || len(document) > 4<<20 {
		return errors.New("invalid document")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	written, writeErr := file.Write(document)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || written != len(document) {
		_ = os.Remove(path)
		return errors.New("write failed")
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func digestBytes(data []byte) string {
	hash := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(hash[:])
}

func validDigest(value string) bool {
	if len(value) != len("sha256:")+64 || len(value) < 7 || value[:7] != "sha256:" {
		return false
	}
	for _, character := range value[7:] {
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
