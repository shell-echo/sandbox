package phase6rolecandidate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const controlArchiveBytes int64 = 64 << 20
const controlWorkspaceBytes int64 = 512 << 20

var ErrInvalidControlCandidate = errors.New("invalid held Control source candidate")

// ControlCandidateInput contains public, non-release planning inputs only.
// A key file establishes byte correspondence, never its approval or origin.
type ControlCandidateInput struct {
	SourceRoot   string `json:"source_root"`
	Profile      string `json:"profile"`
	PublicKey    string `json:"public_key"`
	Archive      string `json:"archive"`
	BaseManifest string `json:"base_manifest"`
	BaseConfig   string `json:"base_config"`
}

// ControlSourceCandidateReview cannot be used as an ordinary Manifest/source
// proof, signature credential, Store permit or ImageSupply admission input.
type ControlSourceCandidateReview struct {
	Admission             string `json:"admission"`
	Classification        string `json:"classification"`
	OperatorKeyOrigin     string `json:"operator_key_origin"`
	ProfileBytesDigest    string `json:"profile_bytes_digest"`
	SourceRevision        string `json:"source_revision"`
	SourceTreeDigest      string `json:"source_tree_digest"`
	Platform              string `json:"platform"`
	BuildTarget           string `json:"build_target"`
	Package               string `json:"package"`
	PublicKeyDigest       string `json:"public_key_digest"`
	ToolchainDigest       string `json:"toolchain_digest"`
	DependencyLockDigest  string `json:"dependency_lock_digest"`
	DockerfileDigest      string `json:"dockerfile_digest"`
	BuildScriptDigest     string `json:"build_script_digest"`
	BuildParametersDigest string `json:"build_parameters_digest"`
	ArchiveDigest         string `json:"archive_digest"`
	ArchiveSize           int64  `json:"archive_size"`
	DescriptorProofDigest string `json:"descriptor_proof_digest"`
	RoleDigest            string `json:"role_digest"`
	LoaderDigest          string `json:"loader_digest"`
	ProbeDigest           string `json:"probe_digest"`
	BaseManifestDigest    string `json:"base_manifest_digest"`
	BaseConfigDigest      string `json:"base_config_digest"`
	InheritedBaseDigest   string `json:"inherited_base_digest"`
}

// ReviewControlSourceCandidate verifies the fixed inherited base and the three
// independently rebuilt executables against one owned candidate snapshot.
// It returns held byte correspondence only, never ImageSupply/Store admission.
// The operator must supply trusted tool/namespace custody and an external hard
// wall supervisor for filesystem syscalls that context cannot interrupt.
func ReviewControlSourceCandidate(ctx context.Context, input ControlCandidateInput) (out ControlSourceCandidateReview, err error) {
	if ctx == nil || ctx.Err() != nil {
		return out, ErrInvalidControlCandidate
	}
	for _, path := range []string{input.BaseManifest, input.BaseConfig} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || !outsideSource(input.SourceRoot, path) {
			return out, ErrInvalidControlCandidate
		}
	}
	session, err := prepareControlCandidate(ctx, input)
	if err != nil {
		return out, err
	}
	defer func() {
		err = session.finish(err)
		if err != nil {
			out = ControlSourceCandidateReview{}
		}
	}()
	inherited, err := session.verifyInheritedBase()
	if err != nil {
		return out, err
	}
	core, err := session.verifySourceCore()
	if err != nil {
		return out, err
	}
	if err := session.recheck(); err != nil {
		return out, err
	}
	source := session.source
	return ControlSourceCandidateReview{
		Admission: "held-not-a-permit", Classification: "offline-byte-correspondence-only", OperatorKeyOrigin: "not-verified",
		ProfileBytesDigest: session.profileDigest, SourceRevision: source.SourceRevision, SourceTreeDigest: source.SourceTreeDigest,
		Platform: source.Platform, BuildTarget: source.BuildTarget, Package: session.recipe.packagePath, PublicKeyDigest: core.publicKeyDigest,
		ToolchainDigest: source.ToolchainDigest, DependencyLockDigest: source.DependencyLockDigest,
		DockerfileDigest: source.DockerfileDigest, BuildScriptDigest: source.BuildScriptDigest, BuildParametersDigest: source.BuildParametersDigest,
		ArchiveDigest: session.archiveDigest, ArchiveSize: session.archive.size(), DescriptorProofDigest: core.descriptorProofDigest,
		RoleDigest: core.roleDigest, LoaderDigest: core.loaderDigest, ProbeDigest: core.probeDigest,
		BaseManifestDigest: inherited.BaseManifestDigest, BaseConfigDigest: inherited.BaseConfigDigest,
		InheritedBaseDigest: inherited.CorrespondenceDigest,
	}, nil
}

func candidateStorageSpace(ctx context.Context, sourceRoot, privateRoot string) error {
	command := exec.CommandContext(ctx, "go", "env", "-json", "GOCACHE", "GOMODCACHE", "GOTMPDIR")
	command.Env = offlineGoEnvironment()
	raw, err := command.Output()
	var paths map[string]string
	if err != nil || json.Unmarshal(raw, &paths) != nil || len(paths) != 3 {
		return ErrInvalidControlCandidate
	}
	paths["TMPDIR"], paths["workspace"] = os.TempDir(), privateRoot
	for key, path := range paths {
		if key == "GOTMPDIR" && path == "" {
			continue
		}
		var selectorErr error
		path, selectorErr = candidateDirectorySelector(path)
		if selectorErr != nil {
			return ErrInvalidControlCandidate
		}
		var missing []string
		for {
			if _, err := os.Stat(path); err == nil {
				break
			} else if !errors.Is(err, os.ErrNotExist) || filepath.Dir(path) == path {
				return ErrInvalidControlCandidate
			}
			missing = append(missing, filepath.Base(path))
			path = filepath.Dir(path)
		}
		realParent, err := filepath.EvalSymlinks(path)
		if err != nil {
			return ErrInvalidControlCandidate
		}
		realPath := realParent
		for i := len(missing) - 1; i >= 0; i-- {
			realPath = filepath.Join(realPath, missing[i])
		}
		if !outsideSource(sourceRoot, realPath) || key != "workspace" &&
			(realPath == privateRoot || strings.HasPrefix(realPath, privateRoot+string(filepath.Separator))) {
			return ErrInvalidControlCandidate
		}
		if ctx.Err() != nil || candidateSpace(realParent) != nil {
			return ErrInvalidControlCandidate
		}
	}
	return nil
}

// Directory selectors may carry the standard TMPDIR trailing separator.
// Never lexically clean interior dots/aliases before physical resolution.
func candidateDirectorySelector(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", ErrInvalidControlCandidate
	}
	trimmed := strings.TrimRight(path, string(filepath.Separator))
	if trimmed == "" {
		trimmed = string(filepath.Separator)
	}
	if filepath.Clean(trimmed) != trimmed {
		return "", ErrInvalidControlCandidate
	}
	return trimmed, nil
}

func candidateSpaceAvailable(blocks uint64, blockSize int64) bool {
	if blockSize <= 0 {
		return false
	}
	required := uint64(controlWorkspaceBytes) / uint64(blockSize)
	if uint64(controlWorkspaceBytes)%uint64(blockSize) != 0 {
		required++
	}
	return blocks >= required
}
