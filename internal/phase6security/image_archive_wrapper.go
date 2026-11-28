package phase6security

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxOCIArchiveWrapperBytes = 4 << 20
	maxOCILayoutBytes         = 4 << 10
)

// OCIArchiveWrapper is the archive-root index.json and the single image
// descriptor that becomes the Docker/containerd store target. It is not a
// publisher, signature or runtime admission; callers must pin the archive
// SHA-256 and size independently before using the returned identity.
// Target and SelectedManifestDigest are descriptor- and blob-bound, not
// config/layer-verified; admission still requires the existing descriptor-chain
// and layer verifiers on the selected manifest.
type OCIArchiveWrapper struct {
	LayoutVersion          string
	WrapperDigest          string
	Target                 ImageDescriptor
	TargetKind             string
	SelectedManifestDigest string
	DeclaredPlatform       string
	ArtifactDescriptors    int
	BlobCount              int
	BlobDigests            []string
}

// ReadOCIArchiveWrapper verifies a private OCI-layout archive against caller
// pins and returns the single image descriptor inside index.json. The wrapper
// itself is never returned as the store target. The descriptor must declare
// the pinned platform; when the target is an index, exactly one platform
// manifest must be selected from it. The same open file is hashed and parsed
// so a path replacement cannot mix two archives.
func ReadOCIArchiveWrapper(path, archiveDigest string, archiveSize int64, platform string) (out OCIArchiveWrapper, err error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		!digestPattern.MatchString(archiveDigest) || archiveSize < 1 || archiveSize > maxOCIArchiveBytes ||
		!imagePlatformPattern.MatchString(platform) {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
		info.Mode().Perm() != 0o600 || info.Size() != archiveSize {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	file, err := os.Open(path)
	if err != nil {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	defer func() {
		if file.Close() != nil {
			out = OCIArchiveWrapper{}
			err = ErrInvalidImageDescriptor
		}
	}()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() ||
		opened.Mode().Perm() != 0o600 || opened.Size() != archiveSize {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	digest, size, err := hashOCIArchiveReader(file, archiveSize)
	if err != nil || digest != archiveDigest || size != archiveSize {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	layout, wrapper, blobs, err := readOCIArchiveWrapperMembers(file)
	if err != nil || layout.Version != "1.0.0" || len(wrapper) == 0 || len(blobs) == 0 {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	var index struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []struct {
			MediaType    string `json:"mediaType"`
			Digest       string `json:"digest"`
			Size         int64  `json:"size"`
			ArtifactType string `json:"artifactType"`
			Platform     *struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
				Variant      string `json:"variant"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	if !decodeImageJSON(wrapper, &index) || index.SchemaVersion != 2 ||
		!oneOf(index.MediaType, "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json") ||
		len(index.Manifests) < 1 || len(index.Manifests) > 128 || rejectDuplicateMembers(wrapper) != nil {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	type candidate struct {
		descriptor ImageDescriptor
		platform   string
		kind       string
	}
	var candidates []candidate
	artifacts := 0
	for _, descriptor := range index.Manifests {
		if descriptor.ArtifactType != "" {
			artifacts++
			continue
		}
		kind := imageIdentityKind(descriptor.MediaType)
		if kind == "" || !digestPattern.MatchString(descriptor.Digest) || descriptor.Size < 1 ||
			descriptor.Size > maxOCIArchiveWrapperBytes {
			return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
		}
		if descriptor.Platform == nil {
			return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
		}
		platformValue := descriptor.Platform.OS + "/" + descriptor.Platform.Architecture
		if descriptor.Platform.Variant != "" {
			platformValue += "/" + descriptor.Platform.Variant
		}
		if !sameImagePlatform(descriptor.Platform.OS, descriptor.Platform.Architecture, descriptor.Platform.Variant, platform) {
			continue
		}
		candidates = append(candidates, candidate{
			descriptor: ImageDescriptor{MediaType: descriptor.MediaType, Digest: descriptor.Digest, Size: descriptor.Size},
			platform:   platformValue, kind: kind,
		})
	}
	if len(candidates) != 1 {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	target := candidates[0]
	if target.descriptor.Digest == hashImageBytes(wrapper) {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	targetPath := "blobs/sha256/" + strings.TrimPrefix(target.descriptor.Digest, "sha256:")
	if size, present := blobs[targetPath]; !present || size != target.descriptor.Size {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	targetDocument, err := readOCIArchiveWrapperTarget(file, targetPath, target.descriptor)
	if err != nil {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	selected := target.descriptor.Digest
	if target.kind == ImageIdentityOCIIndex {
		selected, err = selectOCIArchiveManifest(targetDocument, blobs, platform)
		if err != nil {
			return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
		}
	}
	return OCIArchiveWrapper{
		LayoutVersion:          layout.Version,
		WrapperDigest:          hashImageBytes(wrapper),
		Target:                 target.descriptor,
		TargetKind:             target.kind,
		SelectedManifestDigest: selected,
		DeclaredPlatform:       target.platform,
		ArtifactDescriptors:    artifacts,
		BlobCount:              len(blobs),
		BlobDigests:            sortedBlobDigests(blobs),
	}, nil
}

func sortedBlobDigests(blobs map[string]int64) []string {
	result := make([]string, 0, len(blobs))
	for name := range blobs {
		result = append(result, "sha256:"+strings.TrimPrefix(name, "blobs/sha256/"))
	}
	sort.Strings(result)
	return result
}

func imageIdentityKind(mediaType string) string {
	switch mediaType {
	case "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json":
		return ImageIdentityOCIManifest
	case "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json":
		return ImageIdentityOCIIndex
	default:
		return ""
	}
}

func selectedImageKind(mediaType string) string {
	switch mediaType {
	case "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json":
		return ImageIdentityOCIManifest
	default:
		return ""
	}
}

func selectOCIArchiveManifest(document []byte, blobs map[string]int64, platform string) (string, error) {
	var index struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []struct {
			MediaType    string `json:"mediaType"`
			Digest       string `json:"digest"`
			Size         int64  `json:"size"`
			ArtifactType string `json:"artifactType"`
			Platform     *struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
				Variant      string `json:"variant"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	if !decodeImageJSON(document, &index) || index.SchemaVersion != 2 ||
		!oneOf(index.MediaType, "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json") ||
		len(index.Manifests) < 1 || len(index.Manifests) > 128 || rejectDuplicateMembers(document) != nil {
		return "", ErrInvalidImageDescriptor
	}
	selected := ""
	for _, descriptor := range index.Manifests {
		if descriptor.ArtifactType != "" {
			continue
		}
		if selectedImageKind(descriptor.MediaType) != ImageIdentityOCIManifest ||
			!digestPattern.MatchString(descriptor.Digest) || descriptor.Size < 1 ||
			descriptor.Size > maxOCIArchiveWrapperBytes || descriptor.Platform == nil {
			return "", ErrInvalidImageDescriptor
		}
		if !sameImagePlatform(descriptor.Platform.OS, descriptor.Platform.Architecture, descriptor.Platform.Variant, platform) {
			continue
		}
		path := "blobs/sha256/" + strings.TrimPrefix(descriptor.Digest, "sha256:")
		if size, present := blobs[path]; !present || size != descriptor.Size || selected != "" {
			return "", ErrInvalidImageDescriptor
		}
		selected = descriptor.Digest
	}
	if selected == "" {
		return "", ErrInvalidImageDescriptor
	}
	return selected, nil
}

func hashOCIArchiveReader(reader io.Reader, limit int64) (string, int64, error) {
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(reader, limit+1))
	if err != nil || size != limit {
		return "", 0, ErrInvalidImageDescriptor
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), size, nil
}

func readOCIArchiveWrapperMembers(reader io.Reader) (layout struct {
	Version string `json:"imageLayoutVersion"`
}, wrapper []byte, blobs map[string]int64, err error) {
	tarReader := tar.NewReader(reader)
	seen := make(map[string]struct{})
	blobs = make(map[string]int64)
	layoutSeen, wrapperSeen := false, false
	for {
		header, nextErr := tarReader.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil || !validOCIArchiveMemberName(header.Name) {
			return layout, nil, nil, ErrInvalidImageDescriptor
		}
		if _, duplicate := seen[header.Name]; duplicate {
			return layout, nil, nil, ErrInvalidImageDescriptor
		}
		seen[header.Name] = struct{}{}
		switch header.Name {
		case "oci-layout":
			if layoutSeen || header.Typeflag != tar.TypeReg || header.Size < 1 || header.Size > maxOCILayoutBytes {
				return layout, nil, nil, ErrInvalidImageDescriptor
			}
			document, readErr := io.ReadAll(io.LimitReader(tarReader, header.Size+1))
			if readErr != nil || int64(len(document)) != header.Size || !decodeImageJSON(document, &layout) {
				return layout, nil, nil, ErrInvalidImageDescriptor
			}
			layoutSeen = true
		case "index.json":
			if wrapperSeen || header.Typeflag != tar.TypeReg || header.Size < 1 || header.Size > maxOCIArchiveWrapperBytes {
				return layout, nil, nil, ErrInvalidImageDescriptor
			}
			wrapper, err = io.ReadAll(io.LimitReader(tarReader, header.Size+1))
			if err != nil || int64(len(wrapper)) != header.Size {
				return layout, nil, nil, ErrInvalidImageDescriptor
			}
			wrapperSeen = true
		default:
			if !strings.HasPrefix(header.Name, "blobs/") {
				return layout, nil, nil, ErrInvalidImageDescriptor
			}
			if header.Typeflag == tar.TypeDir {
				if header.Name != "blobs/" && header.Name != "blobs/sha256/" {
					return layout, nil, nil, ErrInvalidImageDescriptor
				}
				continue
			}
			if !strings.HasPrefix(header.Name, "blobs/sha256/") ||
				!digestPattern.MatchString("sha256:"+strings.TrimPrefix(header.Name, "blobs/sha256/")) ||
				(header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA) || header.Size < 0 {
				return layout, nil, nil, ErrInvalidImageDescriptor
			}
			blobs[header.Name] = header.Size
		}
	}
	if !layoutSeen || !wrapperSeen || len(blobs) == 0 {
		return layout, nil, nil, ErrInvalidImageDescriptor
	}
	return layout, wrapper, blobs, nil
}

func validOCIArchiveMemberName(name string) bool {
	return name != "" && !filepath.IsAbs(name) && !strings.HasPrefix(name, "../") &&
		filepath.Clean(name) == strings.TrimSuffix(name, "/")
}

func readOCIArchiveWrapperTarget(reader io.Reader, name string, expected ImageDescriptor) ([]byte, error) {
	tarReader := tar.NewReader(reader)
	for {
		header, nextErr := tarReader.Next()
		if errors.Is(nextErr, io.EOF) {
			return nil, ErrInvalidImageDescriptor
		}
		if nextErr != nil {
			return nil, ErrInvalidImageDescriptor
		}
		if header.Name != name {
			continue
		}
		if (header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA) || header.Size != expected.Size {
			return nil, ErrInvalidImageDescriptor
		}
		var document bytes.Buffer
		hash := sha256.New()
		count, copyErr := io.CopyN(io.MultiWriter(hash, &document), tarReader, header.Size)
		if copyErr != nil || count != header.Size ||
			"sha256:"+hex.EncodeToString(hash.Sum(nil)) != expected.Digest {
			return nil, ErrInvalidImageDescriptor
		}
		return document.Bytes(), nil
	}
}
