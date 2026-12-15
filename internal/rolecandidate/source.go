// Package phase6rolecandidate collects independently reproducible inputs for
// repository-local Phase 6 role images. It does not itself publish an image or
// qualify a running deployment.
package rolecandidate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/desktopcandidate"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const baseImageDigest = "sha256:d858bb5442632a31bd4bca6c5e601dbe6b536fd7942092ea6a08a0a95805693c"
const controlARM64BaseImageDigest = "sha256:e1d168d58c7026cc9fe04a6a224844a5251efebaba8fd310ec5bc71343e31257"

var ErrInvalidSourceInputs = errors.New("invalid Phase 6 local role source inputs")

// SourceInputs binds a reviewed deployment to the exact clean source tree and
// local builder inputs. BuildContextDigest is established later by comparing
// the independently rebuilt binary to the image's extracted executable.
type SourceInputs struct {
	Deployment            string `json:"deployment"`
	BuildTarget           string `json:"build_target"`
	Platform              string `json:"platform"`
	SourceRevision        string `json:"source_revision"`
	SourceTreeDigest      string `json:"source_tree_digest"`
	DockerfileDigest      string `json:"dockerfile_digest"`
	BuildScriptDigest     string `json:"build_script_digest"`
	ToolchainDigest       string `json:"toolchain_digest"`
	BaseImageDigest       string `json:"base_image_digest"`
	DependencyLockDigest  string `json:"dependency_lock_digest"`
	BuildParametersDigest string `json:"build_parameters_digest"`
}

// VerifySource re-derives every field from the exact clean checkout and active
// Go installation. A stored digest map is never accepted by shape alone.
func (s SourceInputs) VerifySource(ctx context.Context, sourceRoot string) error {
	observed, err := CollectSourceInputs(ctx, sourceRoot, s.Deployment, s.Platform)
	if err != nil || observed != s {
		return ErrInvalidSourceInputs
	}
	return nil
}

func CollectSourceInputs(ctx context.Context, sourceRoot, deployment, platform string) (SourceInputs, error) {
	target, err := securityprofile.Slice6DesiredImageTarget(deployment)
	if err != nil || target == securityprofile.Slice6BrowserPublishedImage ||
		target == securityprofile.Slice6DesktopCandidateImage {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	recipe, err := recipeForTarget(target)
	if err != nil {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	return collectSourceInputs(ctx, sourceRoot, deployment, platform, target, recipe, "-buildid=")
}

// CleanSourceIdentity verifies the checked-out tree against the exact commit.
func CleanSourceIdentity(ctx context.Context, sourceRoot string) (revision, tree string, err error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(sourceRoot) || filepath.Clean(sourceRoot) != sourceRoot ||
		sourceRoot == string(filepath.Separator) {
		return "", "", ErrInvalidSourceInputs
	}
	info, err := os.Lstat(sourceRoot)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", "", ErrInvalidSourceInputs
	}
	status, err := gitOutput(ctx, sourceRoot, "status", "--porcelain", "--untracked-files=all")
	if err != nil || status != "" {
		return "", "", ErrInvalidSourceInputs
	}
	revision, err = gitOutput(ctx, sourceRoot, "rev-parse", "HEAD")
	if err != nil || len(revision) != 40 || !lowerHex(revision) {
		return "", "", ErrInvalidSourceInputs
	}
	tree, err = desktopcandidate.SourceTreeDigest(sourceRoot)
	if err != nil {
		return "", "", ErrInvalidSourceInputs
	}
	committedTree, err := desktopcandidate.SourceTreeDigestAtRevision(sourceRoot, revision)
	if err != nil || committedTree != tree {
		return "", "", ErrInvalidSourceInputs
	}
	return revision, tree, nil
}

// Held artifact reviews can select dedicated recipes without expanding
// ordinary Manifest/VerifySource input.
func collectSourceInputs(ctx context.Context, sourceRoot, deployment, platform, target string,
	recipe roleBuildRecipe, ldflags string) (SourceInputs, error) {
	if platform != "linux/amd64" && platform != "linux/arm64/v8" {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	revision, tree, err := CleanSourceIdentity(ctx, sourceRoot)
	if err != nil {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	dockerfileName, baseDigest, baseStage := "Dockerfile", baseImageDigest, "role-base"
	goVersion := securityprofile.LocalRoleGoVersion(target, platform)
	if goVersion == "go1.27.5" {
		dockerfileName, baseDigest = "Dockerfile.tls-agent-arm64", controlARM64BaseImageDigest
	}
	dedicatedTLS := securityprofile.IsSlice6V2DedicatedTLSAgent(deployment)
	scanner := recipe == scannerBuildRecipe()
	if scanner {
		if deployment != securityprofile.ScannerArtifactTarget || target != deployment ||
			platform != "linux/arm64/v8" || ldflags != "-buildid=" {
			return SourceInputs{}, ErrInvalidSourceInputs
		}
		dockerfileName, baseDigest, baseStage = "Dockerfile.scanner-arm64", ScannerARM64BaseImageDigest, "scanner"
	}
	if dedicatedTLS {
		if target != "workload-tls-agent" || platform != "linux/arm64/v8" ||
			recipe != (roleBuildRecipe{"./cmd/workload-tls-agent", "fd-loader"}) || ldflags != "-buildid=" {
			return SourceInputs{}, ErrInvalidSourceInputs
		}
	}
	if target == securityprofile.ControlTrustTarget && platform == "linux/arm64/v8" {
		dockerfileName, baseDigest, baseStage = "Dockerfile.control-arm64", controlARM64BaseImageDigest, "control-delivery"
	}
	dockerfilePath := filepath.Join(sourceRoot, "profiles", "phase6", "local-role", dockerfileName)
	buildScriptPath := filepath.Join(sourceRoot, "profiles", "phase6", "local-role", "build.sh")
	dockerfile, err := privateSourceFile(dockerfilePath)
	if err != nil || !strings.HasPrefix(string(dockerfile), "FROM alpine@"+baseDigest+" AS "+baseStage+"\n") {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	dockerfileDigest := hashBytes(dockerfile)
	if scanner && dockerfileDigest != scannerARM64DockerfileDigest {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	scriptDigest := ""
	if !dedicatedTLS && !scanner {
		script, err := privateSourceFile(buildScriptPath)
		if err != nil || len(script) == 0 {
			return SourceInputs{}, ErrInvalidSourceInputs
		}
		scriptDigest = hashBytes(script)
	}
	goMod, err := privateSourceFile(filepath.Join(sourceRoot, "go.mod"))
	if err != nil {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	goSum, err := privateSourceFile(filepath.Join(sourceRoot, "go.sum"))
	if err != nil {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	toolchain, err := GoToolchainDigest(ctx, goVersion)
	if err != nil {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	parameters := struct {
		Target    string `json:"target"`
		Package   string `json:"package"`
		Probe     string `json:"probe,omitempty"`
		Stage     string `json:"stage"`
		Platform  string `json:"platform"`
		BuildMode string `json:"build_mode"`
		GoFlags   string `json:"go_flags"`
		Docker    string `json:"docker"`
	}{Target: target, Package: recipe.packagePath, Stage: recipe.stage, Platform: platform,
		BuildMode: "path_inputs=" + goPathInputs + "; GOROOT=unset " + fixedGoEnvironment + " GOOS=linux GOARCH=platform",
		GoFlags:   "-p=2 -mod=readonly -trimpath -buildvcs=false -ldflags=" + ldflags,
		Docker:    "--no-cache --network none --provenance=false --pull=false SOURCE_DATE_EPOCH=0"}
	if recipe.stage == "control-delivery" {
		parameters.Probe = "./tools/control-process-observe"
		parameters.Docker = "--no-cache --network none --provenance=mode=min --pull=false SOURCE_DATE_EPOCH=0"
	}
	if dedicatedTLS || scanner {
		parameters.Docker = "--no-cache --network none --provenance=mode=min --pull=false SOURCE_DATE_EPOCH=0 fixed local OCI base, registry source denied"
	}
	parameterBytes, err := json.Marshal(parameters)
	if err != nil {
		return SourceInputs{}, ErrInvalidSourceInputs
	}
	return SourceInputs{Deployment: deployment, BuildTarget: target, Platform: platform,
		SourceRevision: revision, SourceTreeDigest: tree,
		DockerfileDigest: dockerfileDigest, BuildScriptDigest: scriptDigest,
		ToolchainDigest: toolchain, BaseImageDigest: baseDigest,
		DependencyLockDigest:  hashFields("sandbox-runtime/phase6-role-dependency-lock/v1", goMod, goSum),
		BuildParametersDigest: hashFields("sandbox-runtime/phase6-role-build-parameters/v1", parameterBytes)}, nil
}

func gitOutput(ctx context.Context, root string, arguments ...string) (string, error) {
	command := exec.CommandContext(ctx, "git", arguments...)
	command.Dir = root
	document, err := command.Output()
	return strings.TrimSpace(string(document)), err
}

func privateSourceFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > 8<<20 {
		return nil, ErrInvalidSourceInputs
	}
	document, err := os.ReadFile(path)
	if err != nil || int64(len(document)) != info.Size() {
		return nil, ErrInvalidSourceInputs
	}
	return document, nil
}

// GoToolchainDigest verifies the selected exact Go version and binds its
// compiler, linker and standard-library sources to a build receipt.
func GoToolchainDigest(ctx context.Context, wantVersion string) (string, error) {
	if ctx == nil || ctx.Err() != nil {
		return "", ErrInvalidSourceInputs
	}
	command := exec.CommandContext(ctx, roleGoExecutable(wantVersion), "env", "GOVERSION", "GOROOT")
	command.Env = offlineGoEnvironment()
	document, err := command.Output()
	fields := strings.Split(strings.TrimSpace(string(document)), "\n")
	if err != nil || len(fields) != 2 || fields[0] != wantVersion || !filepath.IsAbs(fields[1]) {
		return "", ErrInvalidSourceInputs
	}
	root := fields[1]
	toolDir := filepath.Join(root, "pkg", "tool", runtime.GOOS+"_"+runtime.GOARCH)
	files := []string{filepath.Join(root, "bin", "go"), filepath.Join(toolDir, "compile"), filepath.Join(toolDir, "link")}
	parts := make([][]byte, 0, len(files)+1)
	parts = append(parts, []byte(fields[0]))
	for _, path := range files {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > 128<<20 {
			return "", ErrInvalidSourceInputs
		}
		file, err := os.Open(path)
		if err != nil {
			return "", ErrInvalidSourceInputs
		}
		hash := sha256.New()
		count, copyErr := io.Copy(hash, io.LimitReader(file, 128<<20+1))
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil || count != info.Size() {
			return "", ErrInvalidSourceInputs
		}
		parts = append(parts, []byte("sha256:"+hex.EncodeToString(hash.Sum(nil))))
	}
	stdlibDigest, err := digestToolchainSource(ctx, filepath.Join(root, "src"))
	if err != nil {
		return "", ErrInvalidSourceInputs
	}
	parts = append(parts, []byte(stdlibDigest))
	return hashFields("sandbox-runtime/phase6-role-toolchain/v1", parts...), nil
}

func digestToolchainSource(ctx context.Context, root string) (string, error) {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", ErrInvalidSourceInputs
	}
	var parts [][]byte
	var total int64
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || ctx.Err() != nil || entry == nil {
			return ErrInvalidSourceInputs
		}
		if path == root {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return ErrInvalidSourceInputs
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() || len(parts) >= 300000 {
			return ErrInvalidSourceInputs
		}
		info, err := entry.Info()
		if err != nil || info.Size() < 0 || info.Size() > 16<<20 || total+info.Size() > 1<<30 {
			return ErrInvalidSourceInputs
		}
		total += info.Size()
		contents, err := os.ReadFile(path)
		if err != nil || int64(len(contents)) != info.Size() {
			return ErrInvalidSourceInputs
		}
		relative, err := filepath.Rel(root, path)
		if err != nil || relative == "" || filepath.IsAbs(relative) || strings.HasPrefix(relative, "..") {
			return ErrInvalidSourceInputs
		}
		parts = append(parts, []byte(filepath.ToSlash(relative)),
			[]byte{byte(info.Mode().Perm() >> 8), byte(info.Mode().Perm())},
			[]byte(hashBytes(contents)))
		return nil
	})
	if err != nil || len(parts) == 0 {
		return "", ErrInvalidSourceInputs
	}
	return hashFields("sandbox-runtime/phase6-role-stdlib-source/v1", parts...), nil
}

func hashBytes(value []byte) string {
	hash := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(hash[:])
}

func hashFields(domain string, values ...[]byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte(domain + "\x00"))
	for _, value := range values {
		length := uint64(len(value))
		_, _ = hash.Write([]byte{byte(length >> 56), byte(length >> 48), byte(length >> 40), byte(length >> 32),
			byte(length >> 24), byte(length >> 16), byte(length >> 8), byte(length)})
		_, _ = hash.Write(value)
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func lowerHex(value string) bool {
	for _, character := range value {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}
