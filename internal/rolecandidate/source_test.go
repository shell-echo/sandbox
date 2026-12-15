package rolecandidate

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestCollectSourceInputsRequiresReviewedCleanBuild(t *testing.T) {
	// Candidate verification must use the managed toolchain, not user Go
	// configuration or a workspace selected by the invoking process.
	poisonGoConfiguration(t)
	t.Setenv("SANDBOX_RUNTIME_PHASE6_GO1275", "")
	root := t.TempDir()
	write := func(name, value string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("profiles/phase6/local-role/Dockerfile", "FROM alpine@"+baseImageDigest+" AS role-base\nUSER 65532:65532\n")
	const ordinaryARM64Dockerfile = "profiles/phase6/local-role/Dockerfile.tls-agent-arm64"
	ordinaryARM64Recipe := "FROM alpine@" + controlARM64BaseImageDigest + " AS role-base\nUSER 65532:65532\n"
	write(ordinaryARM64Dockerfile, ordinaryARM64Recipe)
	const controlDockerfile = "profiles/phase6/local-role/Dockerfile.control-arm64"
	controlRecipe := "FROM alpine@" + controlARM64BaseImageDigest + " AS control-delivery\nUSER 65532:65532\n"
	write(controlDockerfile, controlRecipe)
	write("profiles/phase6/local-role/build.sh", "#!/bin/sh\nexit 0\n")
	write("go.mod", "module example.test/phase6\n\ngo 1.26\n")
	write("go.sum", "example.test/dependency v1.0.0 h1:fixture\n")
	write("main.go", "package main\nfunc main() {}\n")
	git := func(args ...string) {
		t.Helper()
		command := exec.CommandContext(t.Context(), "git", args...)
		command.Dir = root
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git fixture: %v: %s", err, output)
		}
	}
	git("init", "-q")
	git("add", ".")
	commit := func(message string) {
		git("-c", "user.name=Phase6Test", "-c", "user.email=phase6@example.test", "commit", "-qam", message)
	}
	commit("fixture")
	inputs, err := CollectSourceInputs(t.Context(), root, "product-runtime", "linux/amd64")
	if err != nil || inputs.BuildTarget != "core" || inputs.Deployment != "product-runtime" ||
		inputs.Platform != "linux/amd64" || len(inputs.SourceRevision) != 40 ||
		!strings.HasPrefix(inputs.SourceTreeDigest, "sha256:") ||
		!strings.HasPrefix(inputs.ToolchainDigest, "sha256:") ||
		inputs.BaseImageDigest != baseImageDigest {
		t.Fatalf("reviewed source inputs = %#v, %v", inputs, err)
	}
	if err := inputs.VerifySource(t.Context(), root); err != nil {
		t.Fatalf("clean source receipt failed independent recheck: %v", err)
	}
	changed := inputs
	changed.BuildParametersDigest = inputs.DockerfileDigest
	if err := changed.VerifySource(t.Context(), root); err == nil {
		t.Fatal("self-reported build parameter digest admitted")
	}
	if _, err := CollectSourceInputs(t.Context(), root, "product-runtime", "linux/arm64/v8"); err == nil {
		t.Fatal("old Go toolchain admitted for ordinary ARM64 source")
	}
	t.Run("ordinary-arm64", func(t *testing.T) {
		originalPath := os.Getenv("PATH")
		go1275 := useFixtureToolchain(t, "go1.27.5")
		t.Setenv("PATH", originalPath)
		t.Setenv("SANDBOX_RUNTIME_PHASE6_GO1275", go1275)
		got, err := CollectSourceInputs(t.Context(), root, "product-runtime", "linux/arm64/v8")
		if err != nil || got.BaseImageDigest != controlARM64BaseImageDigest ||
			got.DockerfileDigest != hashBytes([]byte(ordinaryARM64Recipe)) ||
			got.BuildScriptDigest != inputs.BuildScriptDigest {
			t.Fatalf("ordinary ARM64 source recipe = %#v, %v", got, err)
		}
		if err := got.VerifySource(t.Context(), root); err != nil {
			t.Fatalf("ordinary ARM64 source receipt failed independent recheck: %v", err)
		}
		if err := inputs.VerifySource(t.Context(), root); err != nil {
			t.Fatalf("Go 1.27.5 route affected AMD64 recipe: %v", err)
		}
		command := exec.CommandContext(t.Context(), "sh", "-c", scriptSelection(t)+"\nrole_go env GOVERSION GOROOT",
			"role-selection", "linux/arm64/v8", "core")
		if output, err := command.CombinedOutput(); err != nil || !strings.HasPrefix(string(output), "go1.27.5\n") {
			t.Fatalf("build script ignored the explicit toolchain: %s, %v", output, err)
		}
		t.Setenv("SANDBOX_RUNTIME_PHASE6_GO1275", "./go")
		if err := got.VerifySource(t.Context(), root); err == nil {
			t.Fatal("relative Go 1.27.5 path admitted")
		}
	})
	for _, tc := range []struct{ deployment, platform string }{
		{"browser-sandbox-runtime", "linux/arm64/v8"},
		{"desktop-sandbox-runtime", "linux/arm64/v8"},
		{"unreviewed-runtime", "linux/arm64/v8"},
		{"product-runtime", "linux/386"},
	} {
		if _, err := CollectSourceInputs(t.Context(), root, tc.deployment, tc.platform); err == nil {
			t.Fatalf("unreviewed source target/platform admitted: %#v", tc)
		}
	}
	recipe := roleBuildRecipe{"./cmd/provider-docker-control", "control-delivery"}
	for _, version := range []string{"go1.26.8", "go1.26.10", "go1.26.12"} {
		t.Run(version+"-wrong-for-trust-arm64", func(t *testing.T) {
			useFixtureToolchain(t, version)
			if _, err := collectSourceInputs(t.Context(), root, "provider-docker-control", "linux/arm64/v8",
				securityprofile.ControlTrustTarget, recipe, "-buildid="); err == nil {
				t.Fatalf("wrong Control ARM64 toolchain admitted: %s", version)
			}
		})
	}
	for _, test := range []struct{ target, platform, digest string }{
		{securityprofile.ControlTrustTarget, "linux/arm64/v8", controlARM64BaseImageDigest},
		{securityprofile.ControlTrustTarget, "linux/amd64", baseImageDigest},
		{securityprofile.ControlSourceTarget, "linux/arm64/v8", baseImageDigest},
	} {
		t.Run(test.target+"/"+test.platform, func(t *testing.T) {
			if test.target == securityprofile.ControlTrustTarget && test.platform == "linux/arm64/v8" {
				useFixtureToolchain(t, "go1.27.5")
			}
			got, err := collectSourceInputs(t.Context(), root, "provider-docker-control", test.platform, test.target, recipe, "-buildid=")
			if err != nil || got.BaseImageDigest != test.digest {
				t.Fatalf("source base digest = %q, %v", got.BaseImageDigest, err)
			}
		})
	}
	write(controlDockerfile, strings.Replace(controlRecipe, controlARM64BaseImageDigest, baseImageDigest, 1))
	commit("wrong Control base")
	t.Run("legacy-base-for-trust-arm64", func(t *testing.T) {
		useFixtureToolchain(t, "go1.27.5")
		if _, err := collectSourceInputs(t.Context(), root, "provider-docker-control", "linux/arm64/v8",
			securityprofile.ControlTrustTarget, recipe, "-buildid="); err == nil {
			t.Fatal("legacy base admitted for ARM64 Control trust")
		}
	})
	write("untracked.txt", "dirty\n")
	if _, err := CollectSourceInputs(t.Context(), root, "product-runtime", "linux/arm64/v8"); err == nil {
		t.Fatal("dirty source tree admitted")
	}
	if _, err := CollectSourceInputs(context.Background(), "relative", "product-runtime", "linux/arm64/v8"); err == nil {
		t.Fatal("relative source root admitted")
	}
}

func useFixtureToolchain(t *testing.T, version string) string {
	t.Helper()
	root := t.TempDir()
	toolDir := filepath.Join(root, "pkg", "tool", runtime.GOOS+"_"+runtime.GOARCH)
	for _, dir := range []string{filepath.Join(root, "bin"), filepath.Join(root, "src"), toolDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	program := "#!/bin/sh\n[ \"$*\" = 'env GOVERSION GOROOT' ] || exit 2\nprintf '%s\\n' '" + version + "' \"$(dirname \"$0\")/..\"\n"
	for path, content := range map[string]string{
		filepath.Join(root, "bin", "go"):         program,
		filepath.Join(toolDir, "compile"):        "fixture compiler",
		filepath.Join(toolDir, "link"):           "fixture linker",
		filepath.Join(root, "src", "runtime.go"): "package runtime",
	} {
		if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", filepath.Join(root, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	return filepath.Join(root, "bin", "go")
}

func TestToolchainSourceDigestBindsFilesAndRejectsLinks(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "runtime", "runtime.go")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("package runtime\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := digestToolchainSource(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("package runtime // changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := digestToolchainSource(t.Context(), root)
	if err != nil || first == second {
		t.Fatalf("stdlib source mutation not bound: %s, %s, %v", first, second, err)
	}
	if err := os.Symlink(path, filepath.Join(root, "runtime", "alias.go")); err != nil {
		t.Fatal(err)
	}
	if _, err := digestToolchainSource(t.Context(), root); err == nil {
		t.Fatal("symlinked toolchain source admitted")
	}
}
