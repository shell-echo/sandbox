package rolecandidate

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// The private session shares custody and the source/binary algorithm with
// component tests. Only the exported entry composes the fixed-base check and
// publishes a complete held review. There is no runtime skip/override option.
type controlCandidateSession struct {
	ctx                                context.Context
	input                              ControlCandidateInput
	stage                              string
	opened                             []*candidateFile
	rechecks                           []controlCandidateOriginal
	work                               string
	workIdentity                       os.FileInfo
	profile, public, archive, snapshot *candidateFile
	profileBytes                       []byte
	profileDigest, pin, archiveDigest  string
	service                            securityprofile.ControlServiceIdentityV1
	recipe                             roleBuildRecipe
	ldflags                            string
	source                             SourceInputs
	snapshotPath, buildDir             string
}

type controlCandidateOriginal struct {
	file   *candidateFile
	digest string
}

// This internal result proves only the existing source/executable core, and
// deliberately has no admission or inherited-base field.
type controlCandidateCoreResult struct {
	publicKeyDigest, descriptorProofDigest string
	roleDigest, loaderDigest, probeDigest  string
}

func prepareControlCandidate(ctx context.Context, input ControlCandidateInput) (session *controlCandidateSession, err error) {
	session = &controlCandidateSession{ctx: ctx, input: input, stage: "input"}
	fail := ErrInvalidControlCandidate
	stage := "input"
	defer func(owned *controlCandidateSession) {
		owned.stage = stage
		if err != nil {
			err = owned.finish(err)
			session = nil
		}
	}(session)
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(input.SourceRoot) || filepath.Clean(input.SourceRoot) != input.SourceRoot {
		return nil, fail
	}
	root, rootErr := filepath.EvalSymlinks(input.SourceRoot)
	temporaryBase, temporaryErr := filepath.EvalSymlinks(os.TempDir())
	if rootErr != nil || root != input.SourceRoot || temporaryErr != nil || !outsideSource(input.SourceRoot, temporaryBase) {
		return nil, fail
	}
	for _, path := range []string{input.Profile, input.PublicKey, input.Archive} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || !outsideSource(input.SourceRoot, path) {
			return nil, fail
		}
	}
	stage = "profile-original"
	profile, err := session.open(input.Profile, 4<<20)
	if err != nil {
		return nil, fail
	}
	var document bytes.Buffer
	profileDigest, err := profile.copy(ctx, &document)
	if err != nil {
		return nil, fail
	}
	stage = "public-key-original"
	public, err := session.open(input.PublicKey, 32)
	if err != nil {
		return nil, fail
	}
	var key bytes.Buffer
	pin, err := public.copy(ctx, &key)
	if err != nil || key.Len() != 32 {
		return nil, fail
	}
	stage = "bootstrap-declaration"
	review, err := securityprofile.ReviewControlBootstrap(document.Bytes())
	if err != nil || review.Bootstrap.Target != securityprofile.ControlTrustTarget ||
		review.Bootstrap.KeyDigest != pin || review.ProfileBytesDigest != profileDigest {
		return nil, fail
	}
	var service *securityprofile.ControlServiceIdentityV1
	for i := range review.Services {
		if review.Services[i].Principal.Name == "provider-docker-control" && review.Services[i].Launch.Target == securityprofile.ControlTrustTarget {
			service = &review.Services[i]
		}
	}
	if service == nil || service.Principal.ImageIdentityKind != securityprofile.ImageIdentityOCIIndex {
		return nil, fail
	}
	recipe, ldflags := controlTrustBuildRecipe(pin)
	collect := func() (SourceInputs, error) {
		return collectSourceInputs(ctx, input.SourceRoot, service.Principal.Name, service.Principal.ImagePlatform,
			securityprofile.ControlTrustTarget, recipe, ldflags)
	}
	stage = "clean-source"
	source, err := collect()
	if err != nil || service.Launch.SourceRevision != source.SourceRevision || service.Launch.SourceTreeDigest != source.SourceTreeDigest {
		return nil, fail
	}
	stage = "archive-original"
	session.profile, session.public = profile, public
	session.profileBytes, session.profileDigest, session.pin = document.Bytes(), profileDigest, pin
	session.service, session.recipe = *service, recipe
	session.ldflags, session.source = ldflags, source
	session.rechecks = []controlCandidateOriginal{{profile, profileDigest}, {public, pin}}
	err = session.snapshotArchive(temporaryBase)
	stage = session.stage
	if err != nil {
		return nil, err
	}
	return session, nil
}

func controlTrustBuildRecipe(pin string) (roleBuildRecipe, string) {
	return roleBuildRecipe{"./cmd/provider-docker-control", "control-delivery"},
		"-buildid= -X github.com/shell-echo/sandbox-runtime/internal/controlbootstrap.publicKeyPin=" + pin
}

func (s *controlCandidateSession) snapshotArchive(temporaryBase string) error {
	fail := ErrInvalidControlCandidate
	s.stage = "archive-original"
	archive, err := s.open(s.input.Archive, controlArchiveBytes)
	if err != nil {
		return fail
	}
	s.stage = "workspace"
	work, err := os.MkdirTemp(temporaryBase, "sandbox-runtime-control-source-")
	if err != nil {
		return fail
	}
	s.work = work
	identity, statErr := os.Lstat(work)
	s.workIdentity = identity
	canonicalWork, err := filepath.EvalSymlinks(work)
	if err != nil || statErr != nil {
		return fail
	}
	work = canonicalWork
	s.work = work
	s.stage = "storage-space"
	if candidateStorageSpace(s.ctx, s.input.SourceRoot, work) != nil {
		return fail
	}
	s.stage = "snapshot-copy"
	snapshotDir := filepath.Join(work, "snapshot")
	buildDir := filepath.Join(work, "build")
	if os.Mkdir(snapshotDir, 0o700) != nil || os.Mkdir(buildDir, 0o700) != nil {
		return fail
	}
	snapshotPath := filepath.Join(snapshotDir, "image.oci.tar")
	destination, err := os.OpenFile(snapshotPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail
	}
	archiveDigest, copyErr := archive.copy(s.ctx, destination)
	syncErr := destination.Sync()
	closeErr := destination.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		return fail
	}
	snapshot, err := s.open(snapshotPath, controlArchiveBytes)
	if err != nil {
		return fail
	}
	if digest, e := snapshot.copy(s.ctx, nil); e != nil || digest != archiveDigest {
		return fail
	}
	s.archive, s.snapshot = archive, snapshot
	s.archiveDigest, s.snapshotPath, s.buildDir = archiveDigest, snapshotPath, buildDir
	s.rechecks = append(s.rechecks, controlCandidateOriginal{archive, archiveDigest}, controlCandidateOriginal{snapshot, archiveDigest})
	return nil
}

func (s *controlCandidateSession) open(path string, maximum int64) (*candidateFile, error) {
	file, err := openCandidateFile(path, maximum)
	if err == nil {
		s.opened = append(s.opened, file)
	}
	return file, err
}

func (s *controlCandidateSession) collect() (SourceInputs, error) {
	return collectSourceInputs(s.ctx, s.input.SourceRoot, s.service.Principal.Name, s.service.Principal.ImagePlatform,
		s.service.Launch.Target, s.recipe, s.ldflags)
}

func (s *controlCandidateSession) verifyInheritedBase() (InheritedBaseCorrespondence, error) {
	s.stage = "base-originals"
	manifest, err := s.open(s.input.BaseManifest, inheritedDocumentBytes)
	if err != nil {
		return InheritedBaseCorrespondence{}, err
	}
	manifestDigest, err := manifest.copy(s.ctx, nil)
	if err != nil || manifestDigest != s.source.BaseImageDigest {
		return InheritedBaseCorrespondence{}, ErrInvalidControlCandidate
	}
	config, err := s.open(s.input.BaseConfig, inheritedDocumentBytes)
	if err != nil {
		return InheritedBaseCorrespondence{}, err
	}
	configDigest, err := config.copy(s.ctx, nil)
	if err != nil {
		return InheritedBaseCorrespondence{}, err
	}
	s.rechecks = append(s.rechecks, controlCandidateOriginal{manifest, manifestDigest}, controlCandidateOriginal{config, configDigest})
	s.stage = "inherited-base"
	p := s.service.Principal
	// The inner snapshot is removed before any executable rebuild starts.
	// The two snapshot copies total <=128MiB. On successful acceptance,
	// the outer snapshot plus three retained binaries total <=448MiB.
	// Existing 512MiB free-space prechecks are not reservations or physical
	// compiler/cache/output quotas; output size is checked after each build.
	proof, err := ReviewInheritedBaseCorrespondence(s.ctx, InheritedBaseInput{
		BaseManifestPath: s.input.BaseManifest, BaseConfigPath: s.input.BaseConfig,
		BaseManifestDigest: s.source.BaseImageDigest, BaseConfigDigest: configDigest,
		CandidateArchivePath: s.snapshotPath, CandidateKind: p.ImageIdentityKind, CandidateDigest: p.ImageDigest,
		CandidateSelectedManifestDigest: p.ImageSelectedManifestDigest, CandidateConfigDigest: p.ImageConfigDigest,
		Platform: p.ImagePlatform,
	})
	if err != nil || !s.matchesInheritedBase(proof, configDigest) {
		return InheritedBaseCorrespondence{}, ErrInvalidControlCandidate
	}
	return proof, nil
}

func (s *controlCandidateSession) matchesInheritedBase(proof InheritedBaseCorrespondence, configDigest string) bool {
	p := s.service.Principal
	return proof.Admission == "held-not-a-permit" && proof.Classification == "inherited-base-byte-correspondence-only" &&
		proof.BaseManifestDigest == s.source.BaseImageDigest && proof.BaseConfigDigest == configDigest &&
		proof.CandidateKind == p.ImageIdentityKind && proof.CandidateDigest == p.ImageDigest &&
		proof.CandidateSelectedManifestDigest == p.ImageSelectedManifestDigest && proof.CandidateConfigDigest == p.ImageConfigDigest &&
		proof.Platform == p.ImagePlatform && proof.ArchiveDigest == s.archiveDigest && proof.ArchiveSize == s.archive.size() &&
		proof.BaseLayers > 0 && proof.CandidateLayers > proof.BaseLayers && validDigest(proof.CorrespondenceDigest)
}

func (s *controlCandidateSession) verifySourceCore() (controlCandidateCoreResult, error) {
	s.stage = "snapshot-OCI"
	p := s.service.Principal
	docs, err := securityprofile.ReadOCIArchiveDocuments(s.snapshotPath, p.ImageIdentityKind, p.ImageDigest, p.ImageSelectedManifestDigest, p.ImageConfigDigest)
	if err != nil || s.ctx.Err() != nil {
		return controlCandidateCoreResult{}, ErrInvalidControlCandidate
	}
	s.stage = "service-image"
	proof, err := securityprofile.ReviewControlServiceImage(s.profileBytes, p.Name, s.snapshotPath, docs)
	if err != nil || s.ctx.Err() != nil {
		return controlCandidateCoreResult{}, ErrInvalidControlCandidate
	}
	return s.verifySourceBinaries(docs, proof)
}

func (s *controlCandidateSession) verifySourceBinaries(docs securityprofile.ImageDescriptorDocuments, proof securityprofile.ImageDescriptorProof) (controlCandidateCoreResult, error) {
	type executable struct {
		name, pkg, flags, digest string
		read                     func(string, []byte, []byte) ([]byte, error)
	}
	executables := []executable{
		{"role", s.recipe.packagePath, s.ldflags, s.service.Launch.ExecutableDigest, securityprofile.ReadVerifiedOCIArchiveRoleExecutable},
	}
	if s.recipe == scannerBuildRecipe() {
		executables[0].read = securityprofile.ReadVerifiedOCIArchiveScannerExecutable
	} else {
		executables = append(executables, executable{"loader", "./cmd/fd-loader", "-buildid=", s.service.Launch.LoaderDigest, securityprofile.ReadVerifiedOCIArchiveFDLoader})
	}
	if s.service.Launch.Target == securityprofile.ControlTrustTarget {
		executables = append(executables, executable{"probe", "./tools/control-process-observe", "-buildid=", s.service.Launch.ProbeDigest, securityprofile.ReadVerifiedOCIArchiveControlProbe})
	}
	var digests [3]string
	goVersion := securityprofile.LocalRoleGoVersion(s.source.BuildTarget, s.source.Platform)
	for i, binary := range executables {
		s.stage = "source-binary-" + binary.name
		original, e := binary.read(s.snapshotPath, docs.Manifest, docs.Config)
		if e != nil || s.ctx.Err() != nil || hashBytes(original) != binary.digest {
			return controlCandidateCoreResult{}, ErrInvalidControlCandidate
		}
		rebuilt, e := rebuildExecutable(s.ctx, s.input.SourceRoot, filepath.Join(s.buildDir, binary.name),
			s.source.Platform, binary.pkg, binary.flags, goVersion)
		if e != nil || !bytes.Equal(original, rebuilt) {
			return controlCandidateCoreResult{}, ErrInvalidControlCandidate
		}
		digests[i] = hashBytes(rebuilt)
	}
	return controlCandidateCoreResult{publicKeyDigest: s.pin, descriptorProofDigest: proof.ProofDigest,
		roleDigest: digests[0], loaderDigest: digests[1], probeDigest: digests[2]}, nil
}

func (s *controlCandidateSession) recheck() error {
	s.stage = "source-reopen"
	again, err := s.collect()
	if err != nil || again != s.source {
		return ErrInvalidControlCandidate
	}
	s.stage = "originals-reopen"
	for _, item := range s.rechecks {
		if digest, err := item.file.copy(s.ctx, nil); err != nil || digest != item.digest {
			return ErrInvalidControlCandidate
		}
	}
	return s.ctx.Err()
}

// finish is the last action in both the production and component-test entry.
// Close and cleanup failures revoke evidence; cancellation is checked after
// every Close and owned-directory cleanup has finished.
func (s *controlCandidateSession) finish(err error) error {
	for _, file := range s.opened {
		if file.Close() != nil {
			err = ErrInvalidControlCandidate
		}
	}
	if s.work != "" {
		actual, statErr := os.Lstat(s.work)
		if statErr != nil || s.workIdentity == nil || !os.SameFile(s.workIdentity, actual) || !actual.IsDir() || actual.Mode().Perm() != 0o700 {
			err = ErrInvalidControlCandidate // Preserve an unknown replacement.
		} else if os.RemoveAll(s.work) != nil {
			err = ErrInvalidControlCandidate
		} else {
			s.work = ""
		}
	}
	if err != nil || s.ctx == nil || s.ctx.Err() != nil {
		return fmt.Errorf("%w: %s", ErrInvalidControlCandidate, s.stage)
	}
	return nil
}
