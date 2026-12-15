package rolecandidate

import (
	"context"
	"os"
	"path/filepath"
	"slices"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// ControlArtifactInput pins the private originals for an ARM64 trust-v4
// Control build before the complete Profile can be derived.
type ControlArtifactInput struct {
	SourceRoot             string   `json:"source_root"`
	SourceRevision         string   `json:"source_revision"`
	SourceTreeDigest       string   `json:"source_tree_digest"`
	PublicKey              string   `json:"public_key"`
	PublicKeyDigest        string   `json:"public_key_digest"`
	Archive                string   `json:"archive"`
	ArchiveDigest          string   `json:"archive_digest"`
	ArchiveSize            int64    `json:"archive_size"`
	BaseManifest           string   `json:"base_manifest"`
	BaseConfig             string   `json:"base_config"`
	IndexDigest            string   `json:"index_digest"`
	SelectedManifestDigest string   `json:"selected_manifest_digest"`
	ConfigDigest           string   `json:"config_digest"`
	RoleDigest             string   `json:"role_digest"`
	LoaderDigest           string   `json:"loader_digest"`
	ProbeDigest            string   `json:"probe_digest"`
	BlobDigests            []string `json:"blob_digests"`
}

// ControlArtifactReview records held byte correspondence for one build.
type ControlArtifactReview struct {
	Admission             string                      `json:"admission"`
	Classification        string                      `json:"classification"`
	OperatorKeyOrigin     string                      `json:"operator_key_origin"`
	Source                SourceInputs                `json:"source"`
	PublicKeyDigest       string                      `json:"public_key_digest"`
	DescriptorProofDigest string                      `json:"descriptor_proof_digest"`
	RoleDigest            string                      `json:"role_digest"`
	LoaderDigest          string                      `json:"loader_digest"`
	ProbeDigest           string                      `json:"probe_digest"`
	InheritedBase         InheritedBaseCorrespondence `json:"inherited_base"`
}

func (in ControlArtifactInput) validate() bool {
	if len(in.SourceRevision) != 40 || !lowerHex(in.SourceRevision) ||
		!filepath.IsAbs(in.SourceRoot) || filepath.Clean(in.SourceRoot) != in.SourceRoot ||
		in.ArchiveSize < 1 || in.ArchiveSize > controlArchiveBytes ||
		len(in.BlobDigests) != 11 {
		return false
	}
	for _, path := range []string{in.PublicKey, in.Archive, in.BaseManifest, in.BaseConfig} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || !outsideSource(in.SourceRoot, path) {
			return false
		}
	}
	for _, digest := range []string{in.SourceTreeDigest, in.PublicKeyDigest, in.ArchiveDigest, in.IndexDigest,
		in.SelectedManifestDigest, in.ConfigDigest, in.RoleDigest, in.LoaderDigest, in.ProbeDigest} {
		if !validDigest(digest) {
			return false
		}
	}
	for i, digest := range in.BlobDigests {
		if !validDigest(digest) || i > 0 && in.BlobDigests[i-1] >= digest {
			return false
		}
	}
	return true
}

// ReviewControlArtifact verifies the pinned BuildKit export and rebuilds the
// three Control trust-v4 executables from original source and public-key
// bytes. Its output is private material evidence. Use the existing candidate
// verifier to check these identities against a complete Profile.
func ReviewControlArtifact(ctx context.Context, in ControlArtifactInput) (out ControlArtifactReview, err error) {
	const platform = "linux/arm64/v8"
	const deployment = "provider-docker-control"
	if ctx == nil || ctx.Err() != nil || !in.validate() {
		return out, ErrInvalidControlCandidate
	}
	root, rootErr := filepath.EvalSymlinks(in.SourceRoot)
	temp, tempErr := filepath.EvalSymlinks(os.TempDir())
	if rootErr != nil || root != in.SourceRoot || tempErr != nil || !outsideSource(root, temp) {
		return out, ErrInvalidControlCandidate
	}
	s := &controlCandidateSession{
		ctx: ctx, stage: "public-key-original",
		input: ControlCandidateInput{SourceRoot: in.SourceRoot, Archive: in.Archive, BaseManifest: in.BaseManifest, BaseConfig: in.BaseConfig},
		service: securityprofile.ControlServiceIdentityV1{
			Principal: securityprofile.Principal{Name: deployment, ImagePlatform: platform, ImageLocation: "local",
				ImageIdentityKind: securityprofile.ImageIdentityOCIIndex, ImageDigest: in.IndexDigest, ImageReference: in.IndexDigest,
				ImageSelectedManifestDigest: in.SelectedManifestDigest, ImageConfigDigest: in.ConfigDigest},
			Launch: securityprofile.ControlServiceLaunchV1{Target: securityprofile.ControlTrustTarget,
				SourceRevision: in.SourceRevision, SourceTreeDigest: in.SourceTreeDigest,
				ExecutableDigest: in.RoleDigest, LoaderDigest: in.LoaderDigest, ProbeDigest: in.ProbeDigest},
		},
	}
	defer func() {
		err = s.finish(err)
		if err != nil {
			out = ControlArtifactReview{}
		}
	}()
	public, err := s.open(in.PublicKey, 32)
	if err != nil || public.size() != 32 {
		return out, ErrInvalidControlCandidate
	}
	s.pin, err = public.copy(ctx, nil)
	if err != nil || s.pin != in.PublicKeyDigest {
		return out, ErrInvalidControlCandidate
	}
	s.rechecks = append(s.rechecks, controlCandidateOriginal{public, s.pin})
	s.recipe, s.ldflags = controlTrustBuildRecipe(s.pin)
	s.stage = "clean-source"
	s.source, err = s.collect()
	if err != nil || s.source.SourceRevision != in.SourceRevision || s.source.SourceTreeDigest != in.SourceTreeDigest {
		return out, ErrInvalidControlCandidate
	}
	if err := s.snapshotArchive(temp); err != nil {
		return out, err
	}
	docs, inherited, err := s.verifyArtifactArchive(in.ArchiveDigest, in.ArchiveSize, in.BlobDigests, 5)
	if err != nil {
		return out, err
	}
	proof, err := securityprofile.ReviewControlTrustArtifactConfig(s.service.Principal, s.source.SourceRevision, docs)
	if err != nil {
		return out, ErrInvalidControlCandidate
	}
	core, err := s.verifySourceBinaries(docs, proof)
	if err != nil {
		return out, err
	}
	if err := s.recheck(); err != nil {
		return out, err
	}
	return ControlArtifactReview{Admission: "held-not-a-permit", Classification: "control-artifact-byte-correspondence-only",
		OperatorKeyOrigin: "not-verified", Source: s.source, PublicKeyDigest: core.publicKeyDigest,
		DescriptorProofDigest: core.descriptorProofDigest, RoleDigest: core.roleDigest, LoaderDigest: core.loaderDigest,
		ProbeDigest: core.probeDigest, InheritedBase: inherited}, nil
}

func (s *controlCandidateSession) verifyArtifactArchive(digest string, size int64, blobs []string, layers int) (securityprofile.ImageDescriptorDocuments, InheritedBaseCorrespondence, error) {
	s.stage = "archive-closure"
	if s.archiveDigest != digest || s.archive.size() != size {
		return securityprofile.ImageDescriptorDocuments{}, InheritedBaseCorrespondence{}, ErrInvalidControlCandidate
	}
	p := s.service.Principal
	wrapper, err := securityprofile.ReadOCIArchiveWrapper(s.snapshotPath, digest, size, p.ImagePlatform, securityprofile.OCIArchiveBuildKitExport)
	if err != nil || wrapper.TargetKind != p.ImageIdentityKind || wrapper.Target.Digest != p.ImageDigest ||
		wrapper.SelectedManifestDigest != p.ImageSelectedManifestDigest || !slices.Equal(wrapper.BlobDigests, blobs) {
		return securityprofile.ImageDescriptorDocuments{}, InheritedBaseCorrespondence{}, ErrInvalidControlCandidate
	}
	inherited, err := s.verifyInheritedBase()
	if err != nil || inherited.BaseLayers != 2 || inherited.CandidateLayers != layers {
		return securityprofile.ImageDescriptorDocuments{}, InheritedBaseCorrespondence{}, ErrInvalidControlCandidate
	}
	s.stage = "artifact-image"
	docs, err := securityprofile.ReadOCIArchiveDocuments(s.snapshotPath, p.ImageIdentityKind,
		p.ImageDigest, p.ImageSelectedManifestDigest, p.ImageConfigDigest)
	if err != nil || s.ctx.Err() != nil {
		return securityprofile.ImageDescriptorDocuments{}, InheritedBaseCorrespondence{}, ErrInvalidControlCandidate
	}
	return docs, inherited, nil
}
