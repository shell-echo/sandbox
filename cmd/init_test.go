package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/config"
)

func TestRunInitGeneratesProfilesAndRefusesOverwriteWithoutForce(t *testing.T) {
	origApp, origServer, origDeployment, origProduct := config.Application, config.Server, config.Deployment, config.ProductProcess
	t.Cleanup(func() {
		config.Application, config.Server, config.Deployment, config.ProductProcess = origApp, origServer, origDeployment, origProduct
	})
	for _, profile := range []string{"dev", "compose", "compact-prod"} {
		t.Run(profile, func(t *testing.T) {
			dir := t.TempDir()
			var buf bytes.Buffer
			if err := runInit(profile, dir, false, &buf); err != nil {
				t.Fatalf("runInit(%q): %v", profile, err)
			}
			for _, f := range []string{"config.toml", ".env"} {
				info, err := os.Stat(filepath.Join(dir, f))
				if err != nil {
					t.Fatalf("expected %s: %v", f, err)
				}
				if info.Mode().Perm() != 0o600 {
					t.Fatalf("%s mode=%o want 0600", f, info.Mode().Perm())
				}
			}
			// Every generated starter config MUST pass strict config.Load & validation.
			if err := config.Load(filepath.Join(dir, "config.toml")); err != nil {
				t.Fatalf("config.Load(%q starter): %v", profile, err)
			}
			if profile == "compact-prod" {
				envRaw, err := os.ReadFile(filepath.Join(dir, ".env"))
				if err != nil {
					t.Fatalf("read .env: %v", err)
				}
				if !strings.Contains(string(envRaw), "SANDBOX_CONFIG_FILE="+filepath.ToSlash(filepath.Join(dir, "config.toml"))) {
					t.Fatalf("compact-prod .env missing SANDBOX_CONFIG_FILE pointing to generated config: %s", envRaw)
				}
				if config.ProductProcess.DeploymentLevel != config.ProductProductionLevel || config.ProductProcess.SchemaVersion != config.ProductProductionSchemaV2 {
					t.Fatalf("compact-prod product_process = %+v", config.ProductProcess)
				}
			}
			secInfo, err := os.Stat(filepath.Join(dir, "secrets"))
			if err != nil || !secInfo.IsDir() || secInfo.Mode().Perm() != 0o700 {
				t.Fatalf("secrets dir invalid: %v %v", secInfo, err)
			}
			if !strings.Contains(buf.String(), profile) {
				t.Fatalf("output missing profile name: %s", buf.String())
			}

			// Re-running without --force must fail closed.
			if err := runInit(profile, dir, false, &buf); err == nil {
				t.Fatal("expected overwrite refusal without --force")
			}
			// Re-running with --force succeeds.
			if err := runInit(profile, dir, true, &buf); err != nil {
				t.Fatalf("runInit --force failed: %v", err)
			}
		})
	}

	if err := runInit("unknown", t.TempDir(), false, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestRunInitCompactProdRelativeOutWritesAbsoluteComposePaths(t *testing.T) {
	origApp, origServer, origDeployment, origProduct := config.Application, config.Server, config.Deployment, config.ProductProcess
	t.Cleanup(func() {
		config.Application, config.Server, config.Deployment, config.ProductProcess = origApp, origServer, origDeployment, origProduct
	})

	work := t.TempDir()
	t.Chdir(work)
	var buf bytes.Buffer
	if err := runInit("compact-prod", "./prod-runtime", false, &buf); err != nil {
		t.Fatalf("runInit relative compact-prod: %v", err)
	}
	absRuntime, err := filepath.Abs("./prod-runtime")
	if err != nil {
		t.Fatal(err)
	}
	wantCfg := filepath.ToSlash(filepath.Join(absRuntime, "config.toml"))
	wantSec := filepath.ToSlash(filepath.Join(absRuntime, "secrets"))
	envRaw, err := os.ReadFile(filepath.Join(absRuntime, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(envRaw), "SANDBOX_CONFIG_FILE="+wantCfg+"\n") {
		t.Fatalf("expected absolute SANDBOX_CONFIG_FILE=%s in .env, got:\n%s", wantCfg, envRaw)
	}
	if !strings.Contains(string(envRaw), "SANDBOX_SECRETS_DIR="+wantSec+"\n") {
		t.Fatalf("expected absolute SANDBOX_SECRETS_DIR=%s in .env, got:\n%s", wantSec, envRaw)
	}
	if err := config.Load(filepath.Join(absRuntime, "config.toml")); err != nil {
		t.Fatalf("config.Load(relative compact-prod): %v", err)
	}

	// N-P3-01: Directory containing literal '$' and spaces MUST be dotenv-escaped so Compose
	// never interpolates $GATE_SAMPLE into an unrelated path.
	specialDir := filepath.Join(work, "work-$GATE_SAMPLE space")
	if err := os.MkdirAll(specialDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(specialDir)
	if err := runInit("compact-prod", "./prod-runtime", false, &buf); err != nil {
		t.Fatalf("runInit special compact-prod: %v", err)
	}
	specialAbs, err := filepath.Abs("./prod-runtime")
	if err != nil {
		t.Fatal(err)
	}
	specialEnv, err := os.ReadFile(filepath.Join(specialAbs, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	wantEscapedCfg := encodeComposeDotenvValue(filepath.ToSlash(filepath.Join(specialAbs, "config.toml")))
	if !strings.Contains(wantEscapedCfg, "$$GATE_SAMPLE") || !strings.Contains(string(specialEnv), "SANDBOX_CONFIG_FILE="+wantEscapedCfg+"\n") {
		t.Fatalf("expected escaped SANDBOX_CONFIG_FILE=%s in .env, got:\n%s", wantEscapedCfg, specialEnv)
	}
}
