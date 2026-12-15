package rolecandidate

import (
	"context"
	"os"
	"path/filepath"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// DedicatedTLSArtifactInput selects the shared archive for the two dedicated
// TLS agents. The Control material inputs supply the common source and base.
type DedicatedTLSArtifactInput struct {
	Archive                string   `json:"archive"`
	ArchiveDigest          string   `json:"archive_digest"`
	ArchiveSize            int64    `json:"archive_size"`
	IndexDigest            string   `json:"index_digest"`
	SelectedManifestDigest string   `json:"selected_manifest_digest"`
	ConfigDigest           string   `json:"config_digest"`
	RoleDigest             string   `json:"role_digest"`
	LoaderDigest           string   `json:"loader_digest"`
	BlobDigests            []string `json:"blob_digests"`
}

// DedicatedTLSArtifactReview records the original TLS image correspondence.
type DedicatedTLSArtifactReview struct {
	Admission             string                      `json:"admission"`
	Source                SourceInputs                `json:"source"`
	DescriptorProofDigest string                      `json:"descriptor_proof_digest"`
	RoleDigest            string                      `json:"role_digest"`
	LoaderDigest          string                      `json:"loader_digest"`
	InheritedBase         InheritedBaseCorrespondence `json:"inherited_base"`
}

// ReviewDedicatedTLSArtifact independently reopens the common source and
// base, verifies the exact archive, and rebuilds its role and loader.
func ReviewDedicatedTLSArtifact(ctx context.Context, control ControlArtifactInput, in DedicatedTLSArtifactInput) (out DedicatedTLSArtifactReview, err error) {
	const platform = "linux/arm64/v8"
	const deployment = "provider-docker-control-tls-agent"
	if ctx == nil || ctx.Err() != nil || !control.validate() ||
		!filepath.IsAbs(in.Archive) || filepath.Clean(in.Archive) != in.Archive ||
		!outsideSource(control.SourceRoot, in.Archive) || in.Archive == control.Archive ||
		in.ArchiveSize < 1 || in.ArchiveSize > controlArchiveBytes || len(in.BlobDigests) != 10 {
		return out, ErrInvalidControlCandidate
	}
	for _, digest := range []string{in.ArchiveDigest, in.IndexDigest, in.SelectedManifestDigest, in.ConfigDigest, in.RoleDigest, in.LoaderDigest} {
		if !validDigest(digest) {
			return out, ErrInvalidControlCandidate
		}
	}
	root, rootErr := filepath.EvalSymlinks(control.SourceRoot)
	temp, tempErr := filepath.EvalSymlinks(os.TempDir())
	if rootErr != nil || root != control.SourceRoot || tempErr != nil || !outsideSource(root, temp) {
		return out, ErrInvalidControlCandidate
	}
	recipe, err := recipeForTarget("workload-tls-agent")
	if err != nil {
		return out, ErrInvalidControlCandidate
	}
	s := &controlCandidateSession{
		ctx: ctx, stage: "clean-source", recipe: recipe, ldflags: "-buildid=",
		input: ControlCandidateInput{SourceRoot: root, Archive: in.Archive, BaseManifest: control.BaseManifest, BaseConfig: control.BaseConfig},
		service: securityprofile.ControlServiceIdentityV1{
			Principal: securityprofile.Principal{Name: deployment, ImagePlatform: platform, ImageLocation: "local",
				ImageIdentityKind: securityprofile.ImageIdentityOCIIndex, ImageDigest: in.IndexDigest, ImageReference: in.IndexDigest,
				ImageSelectedManifestDigest: in.SelectedManifestDigest, ImageConfigDigest: in.ConfigDigest},
			Launch: securityprofile.ControlServiceLaunchV1{Target: "workload-tls-agent",
				SourceRevision: control.SourceRevision, SourceTreeDigest: control.SourceTreeDigest,
				ExecutableDigest: in.RoleDigest, LoaderDigest: in.LoaderDigest},
		},
	}
	defer func() {
		err = s.finish(err)
		if err != nil {
			out = DedicatedTLSArtifactReview{}
		}
	}()
	s.source, err = s.collect()
	if err != nil || s.source.SourceRevision != control.SourceRevision || s.source.SourceTreeDigest != control.SourceTreeDigest {
		return out, ErrInvalidControlCandidate
	}
	if err := s.snapshotArchive(temp); err != nil {
		return out, err
	}
	docs, inherited, err := s.verifyArtifactArchive(in.ArchiveDigest, in.ArchiveSize, in.BlobDigests, 4)
	if err != nil {
		return out, err
	}
	proof, err := securityprofile.ReviewDedicatedTLSArtifactConfig(s.service.Principal, s.source.SourceRevision, docs)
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
	return DedicatedTLSArtifactReview{Admission: "held-not-a-permit", Source: s.source,
		DescriptorProofDigest: core.descriptorProofDigest, RoleDigest: core.roleDigest,
		LoaderDigest: core.loaderDigest, InheritedBase: inherited}, nil
}
