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
  - compact-prod : Compact production Product control-plane starter (Product + Postgres + Valkey; Provider/Gateway/Egress configured separately)`,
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
		envContent = "# Local development environment\nSANDBOX_APPLICATION_MODE=development\n"
	case "compose":
		configContent = composeStarterConfig
		envContent = composeStarterEnv
	case "compact-prod":
		configContent = compactProdStarterConfig
		absOut, err := filepath.Abs(outDir)
		if err != nil {
			return fmt.Errorf("resolve output directory: %w", err)
		}
		absOut = filepath.ToSlash(filepath.Clean(absOut))
		envContent = fmt.Sprintf(
			compactProdStarterEnvTemplate,
			encodeComposeDotenvValue(absOut+"/config.toml"),
			encodeComposeDotenvValue(absOut+"/secrets"),
		)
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

	_, _ = fmt.Fprintf(out, "Initialized sandbox profile %q in %s\n", profile, outDir)
	_, _ = fmt.Fprintf(out, "  - %s (mode 0600)\n", filepath.Join(outDir, "config.toml"))
	_, _ = fmt.Fprintf(out, "  - %s (mode 0600)\n", filepath.Join(outDir, ".env"))
	_, _ = fmt.Fprintf(out, "  - %s/ (mode 0700)\n", secretsDir)
	_, _ = fmt.Fprintf(out, "\nNext steps:\n")
	switch profile {
	case "dev":
		_, _ = fmt.Fprintf(out, "  1. sandbox doctor --config %s\n", filepath.Join(outDir, "config.toml"))
		_, _ = fmt.Fprintf(out, "  2. sandbox serve --config %s\n", filepath.Join(outDir, "config.toml"))
	case "compose":
		_, _ = fmt.Fprintf(out, "  1. docker compose -f deploy/docker-compose.yml up -d\n")
		_, _ = fmt.Fprintf(out, "  2. curl http://127.0.0.1:8080/health\n")
	case "compact-prod":
		_, _ = fmt.Fprintf(out, "  1. Mount/provide the role material agent socket inside %s/ (mode 0700) and update placeholders in config.toml\n", secretsDir)
		_, _ = fmt.Fprintf(out, "  2. sandbox doctor --config %s\n", filepath.Join(outDir, "config.toml"))
		_, _ = fmt.Fprintf(out, "  3. docker compose -f deploy/docker-compose.prod.yml --env-file %s up -d\n", filepath.Join(outDir, ".env"))
	}
	return nil
}

// encodeComposeDotenvValue encodes a literal value for Docker Compose .env files
// so paths containing '$', whitespace, quotes, backslashes, or '#' are preserved
// literally without Compose environment variable interpolation.
func encodeComposeDotenvValue(value string) string {
	if !strings.ContainsAny(value, " \t\r\n'\"\\#$") {
		return value
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '$':
			b.WriteString("$$")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

const devStarterConfig = `[application]
name = "sandbox"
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
name = "sandbox"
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
SANDBOX_PORT=8080
POSTGRES_DB=sandbox
POSTGRES_USER=sandbox
POSTGRES_PASSWORD=change-me-local-dev
MINIO_ROOT_USER=sandboxadmin
MINIO_ROOT_PASSWORD=change-me-local-dev
`

const compactProdStarterConfig = `[application]
name = "sandbox"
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
schema_version = "sandbox.product-process.v2"
enabled = true
deployment_level = "production"

[product_process.api]
host = "0.0.0.0"
port = 8443

[product_process.tls]
certificate_binding_id = "product-tls-certificate"
private_key_binding_id = "product-tls-private-key"
expected_server_name = "product.example.internal"

[product_process.postgres]
runtime_dsn_binding_id = "product-runtime-dsn"
runtime_role = "product_runtime"
startup_timeout_seconds = 10
operation_timeout_seconds = 5
max_connections = 12
min_connections = 2

[product_process.identity]
issuer = "https://identity.example.internal"
audience = "urn:shell-echo:sandbox:product-api:production"
key_ring_binding_id = "product-identity-key-ring"
clock_skew_seconds = 30
max_token_lifetime_seconds = 900

[product_process.materials.provider]
type = "unix-workload-material.v1"
alias = "role-material-agent"
socket_path = "/run/sandbox/secrets/material-agent.sock"
expected_uid = 1000
expected_gid = 1000
operation_timeout_seconds = 3
cache_seconds = 30

[[product_process.materials.bindings]]
id = "product-tls-certificate"
provider = "role-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/product-tls-certificate","version":"v1","key_id":"","purpose":"tls_certificate","tenant_id":"_system","role":"product"}'

[[product_process.materials.bindings]]
id = "product-tls-private-key"
provider = "role-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/product-tls-private-key","version":"v1","key_id":"","purpose":"tls_private_key","tenant_id":"_system","role":"product"}'

[[product_process.materials.bindings]]
id = "product-runtime-dsn"
provider = "role-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/product-runtime-dsn","version":"v1","key_id":"","purpose":"postgres_runtime_dsn","tenant_id":"_system","role":"product"}'

[[product_process.materials.bindings]]
id = "product-identity-key-ring"
provider = "role-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/product-identity-key-ring","version":"v1","key_id":"","purpose":"identity_key_ring","tenant_id":"_system","role":"product"}'

[logger]
level = "info"
`

const compactProdStarterEnvTemplate = `# Compact production profile environment template
# Fill in required values before starting deploy/docker-compose.prod.yml
SANDBOX_IMAGE=ghcr.io/shell-echo/sandbox@sha256:2021404844aee0a234c071bd0b9379b74b1aa1b1f239bedb00cd60650b5e8ab1
SANDBOX_CONFIG_FILE=%s
SANDBOX_SECRETS_DIR=%s
POSTGRES_DB=sandbox
POSTGRES_USER=sandbox
POSTGRES_PASSWORD=replace-with-strong-password
`
