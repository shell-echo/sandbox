package securityprofile

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"slices"
)

const (
	buildKitIndexType            = "application/vnd.oci.image.index.v1+json"
	buildKitManifestType         = "application/vnd.oci.image.manifest.v1+json"
	buildKitAttestationType      = "application/vnd.docker.attestation.manifest.v1+json"
	buildKitEmptyConfigType      = "application/vnd.oci.empty.v1+json"
	buildKitReferenceDigest      = "vnd.docker.reference.digest"
	buildKitReferenceType        = "vnd.docker.reference.type"
	buildKitAttestationReference = "attestation-manifest"
	buildKitInTotoType           = "application/vnd.in-toto+json"
)

// readBuildKitOCIExport inspects the one-index, one-image export with one
// linked attestation. The CLI also checks the selected config and layer bytes.
func readBuildKitOCIExport(file *os.File, wrapper []byte, blobs map[string]int64, platform string) (OCIArchiveWrapper, error) {
	outer := decodeBuildKitOCIIndex(wrapper)
	if len(outer) != 1 {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	target := outer[0]
	if target.MediaType != buildKitIndexType || target.Platform != nil || target.ArtifactType != "" ||
		target.Digest == hashImageBytes(wrapper) {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	inner, err := readBuildKitOCIDocument(file, target.ociArchiveDescriptor)
	if err != nil {
		return OCIArchiveWrapper{}, err
	}
	manifests := decodeBuildKitOCIIndex(inner)
	if len(manifests) != 2 {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}

	var image, attachment *ociWrapperDescriptor
	for i := range manifests {
		d := &manifests[i]
		p := d.Platform
		if d.MediaType != buildKitManifestType || d.ArtifactType != "" || p == nil {
			return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
		}
		switch {
		case sameImagePlatform(p.OS, p.Architecture, p.Variant, platform) && image == nil:
			image = d
		case p.OS == "unknown" && p.Architecture == "unknown" && p.Variant == "" && attachment == nil:
			attachment = d
		default:
			return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
		}
	}
	if image == nil || attachment == nil {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	var annotations map[string]string
	if !decodeImageJSON(attachment.Annotations, &annotations) ||
		annotations[buildKitReferenceDigest] != image.Digest || annotations[buildKitReferenceType] != buildKitAttestationReference {
		return OCIArchiveWrapper{}, ErrInvalidImageDescriptor
	}
	if err := verifyBuildKitOCIClosure(file, blobs, target.ociArchiveDescriptor, image.ociArchiveDescriptor, attachment.ociArchiveDescriptor); err != nil {
		return OCIArchiveWrapper{}, err
	}

	declared := image.Platform.OS + "/" + image.Platform.Architecture
	if image.Platform.Variant != "" {
		declared += "/" + image.Platform.Variant
	}
	return OCIArchiveWrapper{
		LayoutVersion: "1.0.0", WrapperDigest: hashImageBytes(wrapper),
		Target: ImageDescriptor(target.ociArchiveDescriptor), TargetKind: ImageIdentityOCIIndex,
		SelectedManifestDigest: image.Digest, DeclaredPlatform: declared,
		ArtifactDescriptors: 1, BlobCount: len(blobs), BlobDigests: sortedBlobDigests(blobs),
	}, nil
}

// The export uses image indexes whose only graph edges are manifests.
func decodeBuildKitOCIIndex(raw []byte) []ociWrapperDescriptor {
	var fields map[string]json.RawMessage
	var schema int
	var mediaType string
	var manifests []ociWrapperDescriptor
	if !decodeImageJSON(raw, &fields) || rejectDuplicateMembers(raw) != nil || len(fields) != 3 ||
		!decodeImageJSON(fields["schemaVersion"], &schema) || schema != 2 ||
		!decodeImageJSON(fields["mediaType"], &mediaType) || mediaType != buildKitIndexType ||
		!decodeImageJSON(fields["manifests"], &manifests) {
		return nil
	}
	return manifests
}

func verifyBuildKitOCIClosure(file *os.File, blobs map[string]int64, target, image, attachment ociArchiveDescriptor) error {
	type manifest struct {
		SchemaVersion int                   `json:"schemaVersion"`
		MediaType     string                `json:"mediaType"`
		ArtifactType  string                `json:"artifactType"`
		Subject       *ociArchiveDescriptor `json:"subject"`
		Config        struct {
			ociArchiveDescriptor
			Data []byte `json:"data"`
		} `json:"config"`
		Layers []ociArchiveDescriptor `json:"layers"`
	}
	var runtime, attested manifest
	for _, item := range []struct {
		descriptor ociArchiveDescriptor
		document   *manifest
	}{{image, &runtime}, {attachment, &attested}} {
		raw, err := readBuildKitOCIDocument(file, item.descriptor)
		if err != nil || !decodeImageJSON(raw, item.document) || rejectDuplicateMembers(raw) != nil ||
			item.document.SchemaVersion != 2 || item.document.MediaType != buildKitManifestType {
			return ErrInvalidImageDescriptor
		}
	}
	if runtime.ArtifactType != "" || runtime.Subject != nil || len(runtime.Layers) < 1 || len(runtime.Layers) > 512 ||
		attested.ArtifactType != buildKitAttestationType || attested.Subject == nil || *attested.Subject != image ||
		attested.Config.MediaType != buildKitEmptyConfigType || !bytes.Equal(attested.Config.Data, []byte("{}")) ||
		len(attested.Layers) != 1 || attested.Layers[0].MediaType != buildKitInTotoType {
		return ErrInvalidImageDescriptor
	}
	graph := slices.Concat([]ociArchiveDescriptor{target, image, attachment, runtime.Config.ociArchiveDescriptor,
		attested.Config.ociArchiveDescriptor}, runtime.Layers, attested.Layers)
	if len(graph) != len(blobs) {
		return ErrInvalidImageDescriptor
	}
	seen := make(map[string]bool, len(graph))
	for _, d := range graph {
		path := ociBlobPath(d.Digest)
		if !digestPattern.MatchString(d.Digest) || d.Size < 1 || blobs[path] != d.Size || seen[path] {
			return ErrInvalidImageDescriptor
		}
		seen[path] = true
	}
	config, err := readBuildKitOCIDocument(file, attested.Config.ociArchiveDescriptor)
	if err != nil || !bytes.Equal(config, attested.Config.Data) {
		return ErrInvalidImageDescriptor
	}
	return verifyOCIArchiveAttachmentBlobs(file, attested.Layers)
}

func readBuildKitOCIDocument(file *os.File, d ociArchiveDescriptor) ([]byte, error) {
	if !digestPattern.MatchString(d.Digest) || d.Size < 1 || d.Size > maxOCIArchiveWrapperBytes {
		return nil, ErrInvalidImageDescriptor
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, ErrInvalidImageDescriptor
	}
	return readOCIArchiveWrapperTarget(file, ociBlobPath(d.Digest), ImageDescriptor(d))
}
