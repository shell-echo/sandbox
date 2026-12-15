package rolecandidate

import (
	"context"
	"os"
	"path/filepath"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// ScannerARM64BaseImageDigest is the selected ClamAV engine manifest.
const ScannerARM64BaseImageDigest = "sha256:defc76bc983c6ecaf569dafdfa6283736c7bf4bb2d7305ee0341ae37d3761901"
const scannerARM64DockerfileDigest = "sha256:0162d98ae435b2412ca74f7ed49ef406f9e3302ebacf3dc9e8a4dcf603b14c94"

func scannerBuildRecipe() roleBuildRecipe {
	return roleBuildRecipe{"./cmd/provider-artifact-scanner", "scanner"}
}

// ScannerArtifactInput pins the composite image and the original ClamAV base
// documents. Control supplies the shared source revision and tree.
type ScannerArtifactInput struct {
	Archive                string   `json:"archive"`
	ArchiveDigest          string   `json:"archive_digest"`
	ArchiveSize            int64    `json:"archive_size"`
	BaseManifest           string   `json:"base_manifest"`
	BaseConfig             string   `json:"base_config"`
	IndexDigest            string   `json:"index_digest"`
	SelectedManifestDigest string   `json:"selected_manifest_digest"`
	ConfigDigest           string   `json:"config_digest"`
	RoleDigest             string   `json:"role_digest"`
	BlobDigests            []string `json:"blob_digests"`
}

// ScannerArtifactReview records held correspondence for the Scanner image.
type ScannerArtifactReview struct {
	Admission             string                      `json:"admission"`
	Source                SourceInputs                `json:"source"`
	DescriptorProofDigest string                      `json:"descriptor_proof_digest"`
	RoleDigest            string                      `json:"role_digest"`
	InheritedBase         InheritedBaseCorrespondence `json:"inherited_base"`
}

func (in ScannerArtifactInput) validate(control ControlArtifactInput) bool {
	if in.ArchiveSize < 1 || in.ArchiveSize > controlArchiveBytes || len(in.BlobDigests) != 9 || in.Archive == control.Archive {
		return false
	}
	for _, path := range []string{in.Archive, in.BaseManifest, in.BaseConfig} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || !outsideSource(control.SourceRoot, path) {
			return false
		}
	}
	for _, digest := range []string{in.ArchiveDigest, in.IndexDigest, in.SelectedManifestDigest, in.ConfigDigest, in.RoleDigest} {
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

// ReviewScannerArtifact reopens the composite image and base, then rebuilds
// its single direct-entry executable from the common clean source.
func ReviewScannerArtifact(ctx context.Context, control ControlArtifactInput, in ScannerArtifactInput) (out ScannerArtifactReview, err error) {
	const platform = "linux/arm64/v8"
	const deployment = securityprofile.ScannerArtifactTarget
	if ctx == nil || ctx.Err() != nil || !control.validate() || !in.validate(control) {
		return out, ErrInvalidControlCandidate
	}
	root, rootErr := filepath.EvalSymlinks(control.SourceRoot)
	temp, tempErr := filepath.EvalSymlinks(os.TempDir())
	if rootErr != nil || root != control.SourceRoot || tempErr != nil || !outsideSource(root, temp) {
		return out, ErrInvalidControlCandidate
	}
	s := &controlCandidateSession{
		ctx: ctx, stage: "clean-source", recipe: scannerBuildRecipe(), ldflags: "-buildid=",
		input: ControlCandidateInput{SourceRoot: root, Archive: in.Archive, BaseManifest: in.BaseManifest, BaseConfig: in.BaseConfig},
		service: securityprofile.ControlServiceIdentityV1{
			Principal: securityprofile.Principal{Name: deployment, ImagePlatform: platform, ImageLocation: "local",
				ImageIdentityKind: securityprofile.ImageIdentityOCIIndex, ImageDigest: in.IndexDigest, ImageReference: in.IndexDigest,
				ImageSelectedManifestDigest: in.SelectedManifestDigest, ImageConfigDigest: in.ConfigDigest},
			Launch: securityprofile.ControlServiceLaunchV1{Target: deployment, SourceRevision: control.SourceRevision,
				SourceTreeDigest: control.SourceTreeDigest, ExecutableDigest: in.RoleDigest},
		},
	}
	defer func() {
		err = s.finish(err)
		if err != nil {
			out = ScannerArtifactReview{}
		}
	}()
	s.source, err = s.collect()
	if err != nil || s.source.SourceRevision != control.SourceRevision || s.source.SourceTreeDigest != control.SourceTreeDigest {
		return out, ErrInvalidControlCandidate
	}
	if err := s.snapshotArchive(temp); err != nil {
		return out, err
	}
	docs, inherited, err := s.verifyArtifactArchive(in.ArchiveDigest, in.ArchiveSize, in.BlobDigests, 3)
	if err != nil {
		return out, err
	}
	proof, err := securityprofile.ReviewScannerArtifactConfig(s.service.Principal, s.source.SourceRevision, docs)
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
	return ScannerArtifactReview{Admission: "held-not-a-permit", Source: s.source, DescriptorProofDigest: core.descriptorProofDigest,
		RoleDigest: core.roleDigest, InheritedBase: inherited}, nil
}
