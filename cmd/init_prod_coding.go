package cmd

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/secretref"
	productprovider "github.com/shell-echo/sandbox/product/adapter/provider"
)

const (
	onboardingPlaceholderImageDigest          = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	onboardingPlaceholderImageRef             = "ghcr.io/shell-echo/sandbox-coding-shell@" + onboardingPlaceholderImageDigest
	onboardingPlaceholderBaseDigest           = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	onboardingPlaceholderPolicyDigest         = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	onboardingPlaceholderSuiteDigest          = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	onboardingActiveContentScannerPlaceholder = "/usr/local/libexec/sandbox/replace-with-active-content-scanner"
	onboardingMalwareScannerPlaceholder       = "/usr/local/libexec/sandbox/replace-with-malware-scanner"

	prodCodingProviderOrigin          = "https://127.0.0.1:8444"
	prodCodingProviderServerName      = "provider.example.internal"
	prodCodingProductServerName       = "product.example.internal"
	prodCodingAdmissionIssuer         = "https://product.example.internal"
	prodCodingClientSubjectURI        = "spiffe://product.example.internal/provider-client"
	prodCodingProviderAudience        = "urn:shell-echo:sandbox:provider-instance:prod-coding-1"
	prodCodingAdmissionKeyID          = "product-admission-ed25519-v1"
	prodCodingResolutionID            = "prod-coding-1"
	prodCodingProductProfileID        = "coding-shell-v1"
	prodCodingArchitecture            = "amd64"
	prodCodingCPUMillis               = 1000
	prodCodingNanoCPUs                = 1_000_000_000
	prodCodingMemoryBytes             = 536870912
	prodCodingEphemeralBytes          = 1073741824
	prodCodingPIDsLimit               = 128
	prodCodingSocketProduct           = "/run/sandbox/secrets/product/material-agent.sock"
	prodCodingSocketProductMigration  = "/run/sandbox/secrets/product-migration/material-agent.sock"
	prodCodingSocketProvider          = "/run/sandbox/secrets/provider/material-agent.sock"
	prodCodingSocketProviderMigration = "/run/sandbox/secrets/provider-migration/material-agent.sock"
)

type initBindingSpec struct {
	id        string
	reference string
	version   string
	purpose   secretref.Purpose
	role      secretref.Role
}

func runInitProdCoding(outDir string, force bool, out interface{ Write([]byte) (int, error) }) error {
	target, err := resolveAndVerifyInitOutDir(outDir)
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	absOut := target.cleanOut

	providerDataRoot := filepath.Join(absOut, "runtime", "provider-data")
	providerStagingRoot := filepath.Join(absOut, "runtime", "provider-staging")

	productTOML, err := renderProdCodingProductTOML()
	if err != nil {
		return err
	}
	productMigrateTOML, err := renderProdCodingProductMigrateTOML()
	if err != nil {
		return err
	}
	providerTOML, err := renderProdCodingProviderTOML(providerDataRoot, providerStagingRoot)
	if err != nil {
		return err
	}
	providerMigrateTOML, err := renderProdCodingProviderMigrateTOML()
	if err != nil {
		return err
	}
	envContent := renderProdCodingEnv(absOut)

	dirs := []initDirSpec{
		{rel: "secrets", mode: 0o700},
		{rel: "secrets/product", mode: 0o700},
		{rel: "secrets/product-migration", mode: 0o700},
		{rel: "secrets/provider", mode: 0o700},
		{rel: "secrets/provider-migration", mode: 0o700},
		{rel: "runtime", mode: 0o700},
		{rel: "runtime/provider-data", mode: 0o700},
		{rel: "runtime/provider-staging", mode: 0o700},
	}
	files := []initFileSpec{
		{name: "product.toml", content: productTOML, mode: 0o600},
		{name: "product-migrate.toml", content: productMigrateTOML, mode: 0o600},
		{name: "provider.toml", content: providerTOML, mode: 0o600},
		{name: "provider-migrate.toml", content: providerMigrateTOML, mode: 0o600},
		{name: ".env", content: envContent, mode: 0o600},
	}
	actualModes, err := writeInitBundleTarget(target, dirs, files, force)
	if err != nil {
		return err
	}

	prodCfgQ := shellQuotePath(filepath.Join(outDir, "product.toml"))
	prodMigCfgQ := shellQuotePath(filepath.Join(outDir, "product-migrate.toml"))
	provCfgQ := shellQuotePath(filepath.Join(outDir, "provider.toml"))
	provMigCfgQ := shellQuotePath(filepath.Join(outDir, "provider-migrate.toml"))

	_, _ = fmt.Fprintf(out, "Initialized sandbox profile %q in %s\n", "prod-coding", outDir)
	for _, f := range files {
		_, _ = fmt.Fprintf(out, "  - %s (mode %04o)\n", filepath.Join(outDir, f.name), f.mode)
	}
	for _, d := range dirs {
		_, _ = fmt.Fprintf(out, "  - %s/ (mode %04o)\n", filepath.Join(outDir, d.rel), actualModes[d.rel])
	}
	_, _ = fmt.Fprintf(out, "\nNext steps (each role runs as a separate OS process):\n")
	_, _ = fmt.Fprintf(out, "  1. Replace placeholder digests in product.toml (image_digest/image_reference, base_revision_digest, policy_digest) & provider.toml (image, snapshot_restore_profiles.suite_digest) and set architecture='arm64' on Apple Silicon/ARM64 hosts\n")
	_, _ = fmt.Fprintf(out, "  2. Install real fail-closed artifact scanners and update active_content_command & malware_command in provider.toml\n")
	_, _ = fmt.Fprintf(out, "  3. Align provider_process.coding.lifecycle.user (default 1000:1000) with the provider serve process UID:GID (required for unprivileged os.Chown of sandbox mount dirs)\n")
	_, _ = fmt.Fprintf(out, "  4. Mount each host %s/<role>/ (mode 0700) to /run/sandbox/secrets/<role>/ and run each role's workload-material-agent\n", filepath.Join(outDir, "secrets"))
	_, _ = fmt.Fprintf(out, "  5. Validate all four role configs:\n")
	_, _ = fmt.Fprintf(out, "       sandbox doctor --config %s\n", prodMigCfgQ)
	_, _ = fmt.Fprintf(out, "       sandbox doctor --config %s\n", provMigCfgQ)
	_, _ = fmt.Fprintf(out, "       sandbox doctor --config %s\n", provCfgQ)
	_, _ = fmt.Fprintf(out, "       sandbox doctor --config %s\n", prodCfgQ)
	_, _ = fmt.Fprintf(out, "     (add --strict in deployment automation to require zero warnings before launch)\n")
	_, _ = fmt.Fprintf(out, "  6. Apply migrations first, then start Provider and Product:\n")
	_, _ = fmt.Fprintf(out, "       sandbox provider migrate --config %s\n", provMigCfgQ)
	_, _ = fmt.Fprintf(out, "       sandbox product migrate  --config %s\n", prodMigCfgQ)
	_, _ = fmt.Fprintf(out, "       sandbox provider serve   --config %s\n", provCfgQ)
	_, _ = fmt.Fprintf(out, "       sandbox product serve    --config %s\n", prodCfgQ)
	return nil
}

func encodeTOMLBasicString(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func renderInitBindingsTOML(section, providerAlias string, specs []initBindingSpec) (string, error) {
	var b strings.Builder
	for _, spec := range specs {
		binding := secretref.Binding{
			Schema:    secretref.BindingSchema,
			Kind:      secretref.KindSecret,
			Reference: secretref.Reference(spec.reference),
			Version:   spec.version,
			KeyID:     "",
			Purpose:   spec.purpose,
			TenantID:  secretref.SystemTenant,
			Role:      spec.role,
		}
		if err := binding.Validate(); err != nil {
			return "", fmt.Errorf("invalid onboarding material binding %q: %w", spec.id, err)
		}
		raw, err := json.Marshal(binding)
		if err != nil {
			return "", fmt.Errorf("marshal onboarding material binding %q: %w", spec.id, err)
		}
		if _, err := secretref.DecodeBinding(raw); err != nil {
			return "", fmt.Errorf("canonical check onboarding material binding %q: %w", spec.id, err)
		}
		fmt.Fprintf(&b, "[[%s.materials.bindings]]\n", section)
		fmt.Fprintf(&b, "id = %q\n", spec.id)
		fmt.Fprintf(&b, "provider = %q\n", providerAlias)
		fmt.Fprintf(&b, "document = '%s'\n\n", string(raw))
	}
	return b.String(), nil
}

func renderProdCodingProductTOML() (string, error) {
	bindings, err := renderInitBindingsTOML("product_process", "product-material-agent", []initBindingSpec{
		{id: "product-tls-certificate", reference: "secret://vault/kv/product/tls-certificate", version: "v1", purpose: secretref.PurposeTLSCertificate, role: secretref.RoleProduct},
		{id: "product-tls-private-key", reference: "secret://vault/kv/product/tls-private-key", version: "v1", purpose: secretref.PurposeTLSPrivateKey, role: secretref.RoleProduct},
		{id: "product-runtime-dsn", reference: "secret://vault/kv/product/runtime-dsn", version: "v1", purpose: secretref.PurposePostgresRuntimeDSN, role: secretref.RoleProduct},
		{id: "product-identity-key-ring", reference: "secret://vault/kv/product/identity-key-ring", version: "v1", purpose: secretref.PurposeIdentityKeyRing, role: secretref.RoleProduct},
		{id: "product-provider-ca", reference: "secret://vault/kv/product/provider-ca", version: "v1", purpose: secretref.PurposeCABundle, role: secretref.RoleProduct},
		{id: "product-provider-client-cert", reference: "secret://vault/kv/product/provider-client-cert", version: "v1", purpose: secretref.PurposeProviderClientCert, role: secretref.RoleProduct},
		{id: "product-provider-client-key", reference: "secret://vault/kv/product/provider-client-key", version: "v1", purpose: secretref.PurposeProviderClientKey, role: secretref.RoleProduct},
		{id: "product-provider-signing-key", reference: "secret://vault/kv/product/provider-signing-key", version: "v1", purpose: secretref.PurposeAdmissionSigning, role: secretref.RoleProduct},
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`# Production Coding Product Process (schema v2 + opt-in provider_execution)
# Run as an isolated OS process: sandbox product serve --config product.toml
# Requires matching Provider process (provider.toml) and completed migrations first.
[application]
name = "sandbox"
mode = "production"

[logger]
level = "info"

[product_process]
schema_version = %q
enabled = true
deployment_level = "production"

[product_process.api]
host = "127.0.0.1"
port = 8443

[product_process.tls]
certificate_binding_id = "product-tls-certificate"
private_key_binding_id = "product-tls-private-key"
expected_server_name = %q

[product_process.postgres]
runtime_dsn_binding_id = "product-runtime-dsn"
runtime_role = "product_runtime"
startup_timeout_seconds = 10
operation_timeout_seconds = 3
max_connections = 12
min_connections = 2

[product_process.identity]
issuer = "https://identity.example.internal"
audience = "urn:shell-echo:sandbox:product-api:production"
key_ring_binding_id = "product-identity-key-ring"
clock_skew_seconds = 30
max_token_lifetime_seconds = 900

[product_process.materials.provider]
type = %q
alias = "product-material-agent"
# Mount host secrets/product/ (mode 0700) to /run/sandbox/secrets/product/
# and align expected_uid/expected_gid with the product workload-material-agent process.
socket_path = %q
expected_uid = 1000
expected_gid = 1000
operation_timeout_seconds = 3
cache_seconds = 30

%s[product_process.provider_execution]
enabled = true
origin = %q
expected_server_name = %q
ca_bundle_binding_id = "product-provider-ca"
client_certificate_binding_id = "product-provider-client-cert"
client_private_key_binding_id = "product-provider-client-key"
signing_key_binding_id = "product-provider-signing-key"
provider_resolution_id = %q
expected_revision_id = %q
expected_tree = %q
issuer = %q
subject = %q
audience = %q
key_id = %q
# Lease budget invariant: worker_lease_seconds (45) >= 4*request_timeout (20) + 2*postgres.operation_timeout (6) + 5 = 31.
request_timeout_seconds = 5
poll_interval_millis = 250
worker_lease_seconds = 45
worker_retry_base_millis = 100
worker_max_attempts = 10
worker_batch_size = 1

[product_process.provider_execution.coding_profile]
product_profile_id = %q
runtime_profile_id = %q
# Replace placeholder digests below with your verified CodingShell image & policy digests before launch.
image_reference = %q
image_digest = %q
# Set to "arm64" on Apple Silicon / ARM64 hosts (must match provider.toml).
architecture = %q
cpu_millis = %d
memory_bytes = %d
ephemeral_bytes = %d
pids_limit = %d
base_revision_id = "base-coding-v1"
base_revision_digest = %q
policy_digest = %q
`,
		config.ProductProductionSchemaV2,
		prodCodingProductServerName,
		config.UnixWorkloadMaterialProviderV1,
		prodCodingSocketProduct,
		bindings,
		prodCodingProviderOrigin,
		prodCodingProviderServerName,
		prodCodingResolutionID,
		productprovider.LockedProviderRevision,
		productprovider.LockedProviderTree,
		prodCodingAdmissionIssuer,
		prodCodingClientSubjectURI,
		prodCodingProviderAudience,
		prodCodingAdmissionKeyID,
		prodCodingProductProfileID,
		config.ProviderCodingShellRuntimeProfileID,
		onboardingPlaceholderImageRef,
		onboardingPlaceholderImageDigest,
		prodCodingArchitecture,
		prodCodingCPUMillis,
		prodCodingMemoryBytes,
		prodCodingEphemeralBytes,
		prodCodingPIDsLimit,
		onboardingPlaceholderBaseDigest,
		onboardingPlaceholderPolicyDigest,
	), nil
}

func renderProdCodingProductMigrateTOML() (string, error) {
	bindings, err := renderInitBindingsTOML("product_migration", "product-migration-agent", []initBindingSpec{
		{id: "product-migration-dsn", reference: "secret://vault/kv/product-migration/dsn", version: "v1", purpose: secretref.PurposePostgresMigrationDSN, role: secretref.RoleProduct},
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`# One-shot Product PostgreSQL Migration Process (schema v1)
# Run BEFORE starting product serve: sandbox product migrate --config product-migrate.toml
# Uses a dedicated no-cache material agent with a single postgres_migration_dsn binding.
[application]
name = "sandbox"
mode = "production"

[logger]
level = "info"

[product_migration]
schema_version = %q
enabled = true

[product_migration.postgres]
dsn_binding_id = "product-migration-dsn"
role = "product_migrator"
startup_timeout_seconds = 10
max_connections = 1

[product_migration.materials.provider]
type = %q
alias = "product-migration-agent"
# Mount host secrets/product-migration/ (mode 0700) to /run/sandbox/secrets/product-migration/
socket_path = %q
expected_uid = 1000
expected_gid = 1000
operation_timeout_seconds = 3
cache_seconds = 0

%s`,
		config.ProductMigrationSchemaV1,
		config.UnixWorkloadMaterialProviderV1,
		prodCodingSocketProductMigration,
		bindings,
	), nil
}

func renderProdCodingProviderTOML(dataRoot, stagingRoot string) (string, error) {
	bindings, err := renderInitBindingsTOML("provider_process", "provider-material-agent", []initBindingSpec{
		{id: "provider-tls-cert", reference: "secret://vault/kv/provider/tls-cert", version: "v1", purpose: secretref.PurposeTLSCertificate, role: secretref.RoleProvider},
		{id: "provider-tls-key", reference: "secret://vault/kv/provider/tls-key", version: "v1", purpose: secretref.PurposeTLSPrivateKey, role: secretref.RoleProvider},
		{id: "provider-client-ca", reference: "secret://vault/kv/provider/client-ca", version: "v1", purpose: secretref.PurposeCABundle, role: secretref.RoleProvider},
		{id: "provider-admission-pub", reference: "secret://vault/kv/provider/admission-pub", version: "v1", purpose: secretref.PurposeAdmissionVerification, role: secretref.RoleProvider},
		{id: "provider-runtime-dsn", reference: "secret://vault/kv/provider/runtime-dsn", version: "v1", purpose: secretref.PurposePostgresRuntimeDSN, role: secretref.RoleProvider},
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`# Production Coding Provider Process (schema v2, coding_shell profile)
# Run as an isolated OS process: sandbox provider serve --config provider.toml
# Apply Provider migrations first via: sandbox provider migrate --config provider-migrate.toml
[application]
name = "sandbox"
mode = "production"

[logger]
level = "info"

[provider_process]
schema_version = %q
enabled = true
deployment_level = "production"
profile = %q

[provider_process.transport]
enabled = true
server_certificate_binding_id = "provider-tls-cert"
server_private_key_binding_id = "provider-tls-key"
client_ca_bundle_binding_id = "provider-client-ca"
expected_server_name = %q
allowed_client_uri_identities = [%q]

[provider_process.transport.address]
host = "127.0.0.1"
port = 8444

[provider_process.probe]
host = "127.0.0.1"
port = 8084

[provider_process.capability]
provider_revision_id = %q

[provider_process.capability.limits]
max_cpu_millis = 2000
max_memory_bytes = 1073741824
max_ephemeral_storage_bytes = 2147483648
max_lease_seconds = 7200
max_exec_seconds = 300

# Mandatory compatibility metadata (does not enable snapshot/restore execution).
[[provider_process.capability.snapshot_restore_profiles]]
profile_id = "sandbox-snapshot-workspace-v1"
level = "workspace"
suite_id = "sandbox-provider"
suite_version = "1.0.0"
suite_digest = %q

[provider_process.protected_admission]
issuer = %q
provider_instance_audience = %q

[[provider_process.protected_admission.trusted_verification_keys]]
id = %q
algorithm = "EdDSA"
public_key_binding_id = "provider-admission-pub"

[provider_process.postgres]
runtime_dsn_binding_id = "provider-runtime-dsn"
runtime_role = "provider_runtime"
migration_max_connections = 0
startup_timeout_seconds = 10
operation_timeout_seconds = 3
max_connections = 12
min_connections = 1

[provider_process.materials.provider]
type = %q
alias = "provider-material-agent"
# Mount host secrets/provider/ (mode 0700) to /run/sandbox/secrets/provider/
# and align expected_uid/expected_gid with the provider workload-material-agent process.
socket_path = %q
expected_uid = 1000
expected_gid = 1000
operation_timeout_seconds = 3
cache_seconds = 30

%s[provider_process.reconciliation]
interval_seconds = 1
timeout_seconds = 5

[provider_process.coding.lifecycle]
host = ""
# Replace placeholder digest below with your verified CodingShell image digest before launch.
image = %q
# Set to "arm64" on Apple Silicon / ARM64 hosts (must match product.toml).
architecture = %q
pull_policy = "never"
memory_bytes = %d
nano_cpus = %d
pids_limit = %d
tmpfs_bytes = 67108864
operation_timeout_seconds = 30
pull_timeout_seconds = 30
stop_timeout_seconds = 5
# Must match the unprivileged provider serve process UID:GID (unless CAP_CHOWN is granted)
# so Provider can chown per-sandbox mount directories without EPERM.
user = "1000:1000"
command = ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
data_root = %s
namespace = "prod-coding"
controller_id = "provider-coding-1"

[provider_process.coding.terminal]
runtime_profile_id = %q
capability_profile_id = %q
broker_path = %q
shell_path = "/bin/sh"
max_sessions_per_sandbox = 4
max_sessions_per_controller = 64
shutdown_cleanup_seconds = 10

[provider_process.coding.artifact]
staging_root = %s
# Fail-closed placeholders: startup rejects missing scanner executables until replaced
# with real content/malware scanners (exit 0=pass, exit 1=reject; NEVER use 'true').
active_content_command = [%q]
malware_command = [%q]
`,
		config.ProviderProductionSchemaV2,
		config.ProviderProcessCodingShellProfile,
		prodCodingProviderServerName,
		prodCodingClientSubjectURI,
		productprovider.LockedProviderRevision,
		onboardingPlaceholderSuiteDigest,
		prodCodingAdmissionIssuer,
		prodCodingProviderAudience,
		prodCodingAdmissionKeyID,
		config.UnixWorkloadMaterialProviderV1,
		prodCodingSocketProvider,
		bindings,
		onboardingPlaceholderImageRef,
		prodCodingArchitecture,
		prodCodingMemoryBytes,
		prodCodingNanoCPUs,
		prodCodingPIDsLimit,
		encodeTOMLBasicString(dataRoot),
		config.ProviderCodingShellRuntimeProfileID,
		config.ProviderCodingShellTerminalProfileID,
		config.ProviderCodingShellTerminalBrokerPath,
		encodeTOMLBasicString(stagingRoot),
		onboardingActiveContentScannerPlaceholder,
		onboardingMalwareScannerPlaceholder,
	), nil
}

func renderProdCodingProviderMigrateTOML() (string, error) {
	bindings, err := renderInitBindingsTOML("provider_migration", "provider-migration-agent", []initBindingSpec{
		{id: "provider-migration-dsn", reference: "secret://vault/kv/provider-migration/dsn", version: "v1", purpose: secretref.PurposePostgresMigrationDSN, role: secretref.RoleProvider},
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`# One-shot Provider PostgreSQL Migration Process (schema v1)
# Run BEFORE starting provider serve: sandbox provider migrate --config provider-migrate.toml
# Uses a dedicated no-cache material agent with a single postgres_migration_dsn binding.
[application]
name = "sandbox"
mode = "production"

[logger]
level = "info"

[provider_migration]
schema_version = %q
enabled = true

[provider_migration.postgres]
dsn_binding_id = "provider-migration-dsn"
role = "provider_migrator"
startup_timeout_seconds = 10
max_connections = 1

[provider_migration.materials.provider]
type = %q
alias = "provider-migration-agent"
# Mount host secrets/provider-migration/ (mode 0700) to /run/sandbox/secrets/provider-migration/
socket_path = %q
expected_uid = 1000
expected_gid = 1000
operation_timeout_seconds = 3
cache_seconds = 0

%s`,
		config.ProviderMigrationSchemaV1,
		config.UnixWorkloadMaterialProviderV1,
		prodCodingSocketProviderMigration,
		bindings,
	), nil
}

func renderProdCodingEnv(absOut string) string {
	slashOut := filepath.ToSlash(absOut)
	return fmt.Sprintf(`# Production Coding 4-role deployment path references (no raw credentials).
# All runtime/migration DSNs, TLS materials, and signing keys are delivered by each
# role's isolated workload-material-agent mounted at /run/sandbox/secrets/<role>/material-agent.sock.
#
# Host -> Container socket directory mapping:
#   ${SANDBOX_PRODUCT_SECRETS_DIR}            -> /run/sandbox/secrets/product
#   ${SANDBOX_PRODUCT_MIGRATION_SECRETS_DIR}  -> /run/sandbox/secrets/product-migration
#   ${SANDBOX_PROVIDER_SECRETS_DIR}           -> /run/sandbox/secrets/provider
#   ${SANDBOX_PROVIDER_MIGRATION_SECRETS_DIR} -> /run/sandbox/secrets/provider-migration
SANDBOX_PRODUCT_CONFIG=%s
SANDBOX_PRODUCT_MIGRATE_CONFIG=%s
SANDBOX_PROVIDER_CONFIG=%s
SANDBOX_PROVIDER_MIGRATE_CONFIG=%s
SANDBOX_PRODUCT_SECRETS_DIR=%s
SANDBOX_PRODUCT_MIGRATION_SECRETS_DIR=%s
SANDBOX_PROVIDER_SECRETS_DIR=%s
SANDBOX_PROVIDER_MIGRATION_SECRETS_DIR=%s
SANDBOX_PROVIDER_DATA_ROOT=%s
SANDBOX_PROVIDER_STAGING_ROOT=%s
`,
		encodeComposeDotenvValue(slashOut+"/product.toml"),
		encodeComposeDotenvValue(slashOut+"/product-migrate.toml"),
		encodeComposeDotenvValue(slashOut+"/provider.toml"),
		encodeComposeDotenvValue(slashOut+"/provider-migrate.toml"),
		encodeComposeDotenvValue(slashOut+"/secrets/product"),
		encodeComposeDotenvValue(slashOut+"/secrets/product-migration"),
		encodeComposeDotenvValue(slashOut+"/secrets/provider"),
		encodeComposeDotenvValue(slashOut+"/secrets/provider-migration"),
		encodeComposeDotenvValue(slashOut+"/runtime/provider-data"),
		encodeComposeDotenvValue(slashOut+"/runtime/provider-staging"),
	)
}
