package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

var (
	initProfile string
	initOutDir  string
	initForce   bool
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Generate starter config and secrets layout for quick onboarding",
	Long: `Generate a ready-to-use configuration profile:
  - dev          : Zero-dependency local development (/instances on 127.0.0.1:8080)
  - compose      : All-in-one Docker Compose starter (Coding + Browser + Desktop)
  - compact-prod : Consolidated 4-service production profile (2-4 GiB control plane)`,
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runInit(initProfile, initOutDir, initForce, cmd.OutOrStdout())
	},
}

func init() {
	initCmd.Flags().StringVar(&initProfile, "profile", "dev", "configuration profile: dev, compose, or compact-prod")
	initCmd.Flags().StringVar(&initOutDir, "out", ".", "target directory for generated files")
	initCmd.Flags().BoolVar(&initForce, "force", false, "overwrite existing config.toml or .env files")
	rootCmd.AddCommand(initCmd)
}

func runInit(profile, outDir string, force bool, out interface{ Write([]byte) (int, error) }) error {
	profile = strings.TrimSpace(strings.ToLower(profile))
	var configContent, envContent string
	switch profile {
	case "dev":
		configContent = devStarterConfig
		envContent = "# Local development environment\nSANDBOX_RUNTIME_APPLICATION_MODE=development\n"
	case "compose":
		configContent = composeStarterConfig
		envContent = composeStarterEnv
	case "compact-prod":
		configContent = compactProdStarterConfig
		envContent = compactProdStarterEnv
	default:
		return fmt.Errorf("unsupported profile %q (expected dev, compose, or compact-prod)", profile)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	secretsDir := filepath.Join(outDir, "secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return fmt.Errorf("create secrets directory: %w", err)
	}
	if err := os.Chmod(secretsDir, 0o700); err != nil {
		return fmt.Errorf("harden secrets directory mode: %w", err)
	}

	writeFile := func(name, content string, mode os.FileMode) error {
		dst := filepath.Join(outDir, name)
		if !force {
			if _, err := os.Stat(dst); err == nil {
				return fmt.Errorf("%s already exists (re-run with --force to overwrite)", dst)
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return os.WriteFile(dst, []byte(content), mode)
	}

	if err := writeFile("config.toml", configContent, 0o600); err != nil {
		return err
	}
	if err := writeFile(".env", envContent, 0o600); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(out, "Initialized sandbox-runtime profile %q in %s\n", profile, outDir)
	_, _ = fmt.Fprintf(out, "  - %s (mode 0600)\n", filepath.Join(outDir, "config.toml"))
	_, _ = fmt.Fprintf(out, "  - %s (mode 0600)\n", filepath.Join(outDir, ".env"))
	_, _ = fmt.Fprintf(out, "  - %s/ (mode 0700)\n", secretsDir)
	_, _ = fmt.Fprintf(out, "\nNext steps:\n")
	switch profile {
	case "dev":
		_, _ = fmt.Fprintf(out, "  1. sandbox-runtime doctor --config %s\n", filepath.Join(outDir, "config.toml"))
		_, _ = fmt.Fprintf(out, "  2. sandbox-runtime serve --config %s\n", filepath.Join(outDir, "config.toml"))
	case "compose":
		_, _ = fmt.Fprintf(out, "  1. docker compose -f deploy/docker-compose.yml up -d\n")
		_, _ = fmt.Fprintf(out, "  2. curl http://127.0.0.1:8080/health\n")
	case "compact-prod":
		_, _ = fmt.Fprintf(out, "  1. Populate credentials inside %s/ (mode 0600)\n", secretsDir)
		_, _ = fmt.Fprintf(out, "  2. sandbox-runtime doctor --config %s\n", filepath.Join(outDir, "config.toml"))
		_, _ = fmt.Fprintf(out, "  3. docker compose -f deploy/docker-compose.prod.yml up -d\n")
	}
	return nil
}

const devStarterConfig = `[application]
name = "sandbox-runtime"
mode = "development"

[server.api]
host = "127.0.0.1"
port = 8080

[deployment]
mode = "compact"

[deployment.warm_pool]
enabled = false
coding_min_ready = 0
coding_max_idle = 4
idle_max_age_seconds = 600

[logger]
level = "info"
`

const composeStarterConfig = `[application]
name = "sandbox-runtime"
mode = "development"

[server.api]
host = "0.0.0.0"
port = 8080

[deployment]
mode = "compact"

[deployment.warm_pool]
enabled = true
coding_min_ready = 2
coding_max_idle = 4
browser_min_ready = 1
browser_max_idle = 2
idle_max_age_seconds = 600

[logger]
level = "info"
`

const composeStarterEnv = `# Docker Compose local all-in-one defaults
SANDBOX_RUNTIME_PORT=8080
POSTGRES_DB=sandbox_runtime
POSTGRES_USER=sandbox
POSTGRES_PASSWORD=change-me-local-dev
MINIO_ROOT_USER=sandboxadmin
MINIO_ROOT_PASSWORD=change-me-local-dev
`

const compactProdStarterConfig = `[application]
name = "sandbox-runtime"
mode = "production"

[deployment]
mode = "compact"

[deployment.warm_pool]
enabled = true
coding_min_ready = 2
coding_max_idle = 8
browser_min_ready = 1
browser_max_idle = 4
desktop_min_ready = 0
desktop_max_idle = 2
idle_max_age_seconds = 600

[product_process]
enabled = true

[product_process.api]
host = "0.0.0.0"
port = 8443

[product_process.postgres]
dsn_file = "/run/sandbox-runtime/secrets/postgres.dsn"
startup_timeout_seconds = 10
operation_timeout_seconds = 5

[product_process.identity]
bindings_file = "/run/sandbox-runtime/secrets/identity-bindings.json"

[logger]
level = "info"
`

const compactProdStarterEnv = `# Compact production profile environment template
# Fill in required values before starting deploy/docker-compose.prod.yml
SANDBOX_RUNTIME_IMAGE=ghcr.io/shell-echo/sandbox-runtime@sha256:2021404844aee0a234c071bd0b9379b74b1aa1b1f239bedb00cd60650b5e8ab1
POSTGRES_DB=sandbox_runtime
POSTGRES_USER=sandbox_runtime
POSTGRES_PASSWORD=replace-with-strong-password
SANDBOX_RUNTIME_SECRETS_DIR=./secrets
`
