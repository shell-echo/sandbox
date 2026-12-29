//go:build integration

package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gowebpki/jcs"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/secretref"
	productprovider "github.com/shell-echo/sandbox/product/adapter/provider"
	productapiv1 "github.com/shell-echo/sandbox/productapi/v1"
	providerpostgres "github.com/shell-echo/sandbox/provider/adapter/postgres"
	providerv1 "github.com/shell-echo/sandbox/providerapi/v1"
)

func TestProductProductionCodingExecutionEndToEnd(t *testing.T) { //nolint:maintidx
	if os.Getenv("SANDBOX_PRODUCT_EXECUTION_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_PRODUCT_EXECUTION_INTEGRATION=1 to run")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required (fail closed)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	t.Cleanup(cancel)

	// Detect native Docker daemon architecture (amd64 on CI Linux, arm64 on Apple Silicon) and socket host.
	dockerArch := detectDockerArchitecture(ctx, t)
	dockerHost := detectDockerHost(ctx, t)
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid = 65532
	}
	if gid == 0 {
		gid = 65532
	}
	userSpec := fmt.Sprintf("%d:%d", uid, gid)

	runID := fmt.Sprintf("b5-e2e-%d-%d", time.Now().UnixNano(), os.Getpid())
	namespace := "product-e2e-" + strconv.Itoa(os.Getpid())
	controllerID := "ctrl-" + strconv.FormatInt(time.Now().UnixNano(), 10)

	// Always clean up any sandbox containers tagged with this test's unique namespace+controller_id.
	t.Cleanup(func() {
		cleanupLabeledContainers(namespace, controllerID)
	})

	// 1. Build native-arch digest-pinned CodingShell image (alpine:3.23 + real compiled cmd/terminal-broker)
	//    via an ephemeral loopback scratch OCI registry container, then remove the registry so pull_policy=never is strict.
	imageRef, imageDigest, imageID := prepareLoopbackCodingShellImage(ctx, t, dockerArch, runID)

	// 2. Start PostgreSQL container with isolated Provider and Product databases + least-privilege roles.
	pgContainer := "sandbox-pg-" + runID
	removePG := func() { _ = exec.Command("docker", "rm", "-f", pgContainer).Run() }
	t.Cleanup(removePG)
	pgOut, err := exec.CommandContext(ctx, "docker", "run", "-d", "--name", pgContainer,
		"-e", "POSTGRES_PASSWORD=e2e-admin-secret", "-e", "POSTGRES_DB=postgres",
		"-p", "127.0.0.1::5432", "postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5").CombinedOutput()
	if err != nil {
		t.Fatalf("start PostgreSQL: %v: %s", err, pgOut)
	}
	pgPortOut, err := exec.CommandContext(ctx, "docker", "port", pgContainer, "5432/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	_, pgPort, err := net.SplitHostPort(strings.TrimSpace(string(pgPortOut)))
	if err != nil {
		t.Fatal(err)
	}
	adminBaseDSN := "postgres://postgres:e2e-admin-secret@127.0.0.1:" + pgPort + "/postgres?sslmode=disable"
	waitForPostgres(t, ctx, adminBaseDSN)
	rootAdminPool, err := pgxpool.New(ctx, adminBaseDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer rootAdminPool.Close()
	for idx, stmt := range []string{
		`CREATE DATABASE provider_db`,
		`CREATE DATABASE product_db`,
		`CREATE ROLE provider_migrator LOGIN PASSWORD 'provider-mig-secret'`,
		`CREATE ROLE provider_runtime LOGIN PASSWORD 'provider-run-secret'`,
		`CREATE ROLE product_migrator LOGIN PASSWORD 'product-mig-secret'`,
		`CREATE ROLE product_runtime LOGIN PASSWORD 'product-run-secret'`,
		`GRANT CREATE ON DATABASE provider_db TO provider_migrator`,
		`GRANT CREATE ON DATABASE product_db TO product_migrator`,
	} {
		if _, err := rootAdminPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("init postgres step %d: %v", idx+1, err)
		}
	}

	providerAdminPool, err := pgxpool.New(ctx, "postgres://postgres:e2e-admin-secret@127.0.0.1:"+pgPort+"/provider_db?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer providerAdminPool.Close()
	productAdminPool, err := pgxpool.New(ctx, "postgres://postgres:e2e-admin-secret@127.0.0.1:"+pgPort+"/product_db?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer productAdminPool.Close()

	providerMigDSN := "postgres://provider_migrator:provider-mig-secret@127.0.0.1:" + pgPort + "/provider_db?sslmode=disable"
	providerRunDSN := "postgres://provider_runtime:provider-run-secret@127.0.0.1:" + pgPort + "/provider_db?sslmode=disable"
	productMigDSN := "postgres://product_migrator:product-mig-secret@127.0.0.1:" + pgPort + "/product_db?sslmode=disable"
	productRunDSN := "postgres://product_runtime:product-run-secret@127.0.0.1:" + pgPort + "/product_db?sslmode=disable"

	// Apply Provider migrations and grant least-privilege provider_runtime access.
	provMigPool, err := pgxpool.New(ctx, providerMigDSN)
	if err != nil {
		t.Fatal(err)
	}
	if err := providerpostgres.ApplyMigrations(ctx, provMigPool); err != nil {
		provMigPool.Close()
		t.Fatalf("apply provider migrations: %v", err)
	}
	provMigPool.Close()
	if _, err := providerAdminPool.Exec(ctx, `GRANT USAGE ON SCHEMA sandbox_provider TO provider_runtime;
GRANT SELECT ON sandbox_provider.schema_migrations TO provider_runtime;
GRANT SELECT,UPDATE ON sandbox_provider.control_state TO provider_runtime;
REVOKE INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON sandbox_provider.schema_migrations FROM provider_runtime`); err != nil {
		t.Fatal(err)
	}

	// 3. Build real sandbox binary with -race (M12) and workload material agent fixture.
	workDir := t.TempDir()
	binaryPath := filepath.Join(workDir, "sandbox")
	fixturePath := filepath.Join(workDir, "workload-material-agent-static-fixture")
	if out, err := exec.CommandContext(ctx, "go", "build", "-race", "-o", binaryPath, "..").CombinedOutput(); err != nil {
		t.Fatalf("build sandbox binary: %v: %s", err, out)
	}
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", fixturePath, "./workload-material-agent-static-fixture").CombinedOutput(); err != nil {
		t.Fatalf("build material fixture: %v: %s", err, out)
	}

	// 4. Generate mTLS and Ed25519 admission keys shared across Provider & Product boundaries.
	const (
		providerServerName = "provider.example.test"
		productServerName  = "product.example.test"
		admissionIssuer    = "https://product.example.test"
		clientSubjectURI   = "spiffe://product.example.test/provider-client"
		providerAudience   = "urn:shell-echo:sandbox:provider-instance:production-1"
		admissionKeyID     = "product-ed25519-1"
	)
	mtlsBundle := generateE2EProviderMTLSBundle(t, providerServerName, clientSubjectURI)
	adPubKey, adPrivKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	adPubDER, err := x509.MarshalPKIXPublicKey(adPubKey)
	if err != nil {
		t.Fatal(err)
	}
	adPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: adPubDER})
	adPrivDER, err := x509.MarshalPKCS8PrivateKey(adPrivKey)
	if err != nil {
		t.Fatal(err)
	}
	adPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: adPrivDER})

	// 5. Configure and start independent `sandbox provider serve` (v2 coding_shell with its own RoleProvider material agent).
	provConfigPath := filepath.Join(workDir, "provider.toml")
	provLogPath := filepath.Join(workDir, "provider.log")
	provDataRoot := filepath.Join(workDir, "provider-runtime-data")
	provStagingRoot := filepath.Join(workDir, "provider-staging")
	provScannerPath := filepath.Join(workDir, "e2e-artifact-scanner.sh")
	if err := os.WriteFile(provScannerPath, []byte("#!/bin/sh\nif grep -q 'SANDBOX-E2E-REJECT-MARKER'; then exit 1; fi\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(provDataRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(provStagingRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	materialNow := time.Now().UTC().Truncate(time.Second)
	provMaterials := []secretref.SecretMaterial{
		makeE2ERoleMaterial(t, secretref.RoleProvider, "provider-runtime-dsn", secretref.PurposePostgresRuntimeDSN, []byte(providerRunDSN+"\n"), materialNow),
		makeE2ERoleMaterial(t, secretref.RoleProvider, "provider-tls-cert", secretref.PurposeTLSCertificate, mtlsBundle.serverCertPEM, materialNow),
		makeE2ERoleMaterial(t, secretref.RoleProvider, "provider-tls-key", secretref.PurposeTLSPrivateKey, mtlsBundle.serverKeyPEM, materialNow),
		makeE2ERoleMaterial(t, secretref.RoleProvider, "provider-client-ca", secretref.PurposeCABundle, mtlsBundle.caCertPEM, materialNow),
		makeE2ERoleMaterial(t, secretref.RoleProvider, "provider-admission-pub", secretref.PurposeAdmissionVerification, adPubPEM, materialNow),
	}
	provAgentDir := shortProductAgentDirectory(t)
	provAgentSocket := filepath.Join(provAgentDir, "prov.sock")
	provAgent := startStaticRoleMaterialAgent(t, ctx, fixturePath, provAgentSocket, secretref.RoleProvider, provMaterials, 0)
	t.Cleanup(func() { provAgent.stop(t) })

	providerPort, providerProbePort := reserveLoopbackPort(t), reserveLoopbackPort(t)
	providerTOML := fmt.Sprintf(`[application]
mode = "production"

[logger]
level = "error"

[provider_process]
schema_version = %q
enabled = true
deployment_level = "production"
profile = "coding_shell"

[provider_process.transport]
enabled = true
server_certificate_binding_id = "provider-tls-cert"
server_private_key_binding_id = "provider-tls-key"
client_ca_bundle_binding_id = "provider-client-ca"
expected_server_name = %q
allowed_client_uri_identities = [%q]

[provider_process.transport.address]
host = "127.0.0.1"
port = %d

[provider_process.probe]
host = "127.0.0.1"
port = %d

[provider_process.capability]
provider_revision_id = %q

[provider_process.capability.limits]
max_cpu_millis = 2000
max_memory_bytes = 1073741824
max_ephemeral_storage_bytes = 2147483648
max_lease_seconds = 7200
max_exec_seconds = 300

[[provider_process.capability.snapshot_restore_profiles]]
profile_id = "sandbox-snapshot-workspace-v1"
level = "workspace"
suite_id = "sandbox-provider"
suite_version = "1.0.0"
suite_digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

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
startup_timeout_seconds = 10
operation_timeout_seconds = 3
max_connections = 8
min_connections = 1

[provider_process.materials.provider]
type = %q
alias = "provider-material-agent"
socket_path = %q
expected_uid = %d
expected_gid = %d
operation_timeout_seconds = 2
cache_seconds = 1

%s
[provider_process.reconciliation]
interval_seconds = 1
timeout_seconds = 3

[provider_process.coding.lifecycle]
host = %q
image = %q
architecture = %q
pull_policy = "never"
memory_bytes = 536870912
nano_cpus = 1000000000
pids_limit = 128
tmpfs_bytes = 67108864
operation_timeout_seconds = 30
pull_timeout_seconds = 30
stop_timeout_seconds = 5
user = %q
command = ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
data_root = %q
namespace = %q
controller_id = %q

[provider_process.coding.terminal]
runtime_profile_id = "sandbox-coding-shell-v1"
capability_profile_id = "terminal-v1"
broker_path = "/usr/local/libexec/sandbox/terminal-broker"
shell_path = "/bin/sh"
max_sessions_per_sandbox = 4
max_sessions_per_controller = 64
shutdown_cleanup_seconds = 5

[provider_process.coding.artifact]
staging_root = %q
active_content_command = [%q]
malware_command = [%q]
`, config.ProviderProductionSchemaV2, providerServerName, clientSubjectURI, providerPort, providerProbePort,
		productprovider.LockedProviderRevision, admissionIssuer, providerAudience, admissionKeyID,
		config.UnixWorkloadMaterialProviderV1, provAgentSocket, os.Getuid(), os.Getgid(),
		formatE2EExtraBindingsTOML(t, "provider_process", "provider-material-agent", provMaterials),
		dockerHost, imageRef, dockerArch, userSpec, provDataRoot, namespace, controllerID,
		provStagingRoot, provScannerPath, provScannerPath)
	writePrivateIntegrationFile(t, provConfigPath, providerTOML)

	provLogFile, err := os.OpenFile(provLogPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	sensitivePatterns := []string{"PRIVATE KEY", "product-run-secret", "provider-run-secret", "product-mig-secret", "provider-mig-secret", "e2e-admin-secret", string(adPrivPEM)}
	provProc, provDone := startProviderIntegrationProcess(t, ctx, binaryPath, provConfigPath, provLogFile)
	stopProvider := func() {
		if provProc != nil && provProc.Process != nil {
			stopE2EProviderProcess(t, provProc, provDone, provLogPath, sensitivePatterns)
			provProc = nil
		}
	}
	t.Cleanup(func() {
		if provProc != nil && provProc.Process != nil {
			_ = provProc.Process.Signal(syscall.SIGCONT)
			_ = provProc.Process.Kill()
			select {
			case <-provDone:
			default:
			}
		}
		_ = provLogFile.Close()
	})

	providerProbeURL := "http://127.0.0.1:" + strconv.Itoa(providerProbePort)
	providerOrigin := "https://127.0.0.1:" + strconv.Itoa(providerPort)
	waitForE2EProviderStatus(t, provDone, http.DefaultClient, providerProbeURL+"/readyz", http.StatusNoContent, provLogPath, sensitivePatterns)

	// 6. Run real `sandbox product migrate` (one-shot migration agent) and grant least-privilege product_runtime DML.
	productRootPool, tokenPrivateKey, prodCertPEM, prodKeyPEM, prodKeyRing := productionIdentityMaterial(t)
	baseMaterials := productIntegrationMaterials(t, productMigDSN+"\n", productRunDSN+"\n", prodCertPEM, prodKeyPEM, prodKeyRing)
	migrationMaterials := selectProductIntegrationMaterials(t, baseMaterials, secretref.PurposePostgresMigrationDSN)
	baseRuntimeMaterials := selectProductIntegrationMaterials(t, baseMaterials,
		secretref.PurposeTLSCertificate, secretref.PurposeTLSPrivateKey,
		secretref.PurposePostgresRuntimeDSN, secretref.PurposeIdentityKeyRing)
	extraRuntimeMaterials := []secretref.SecretMaterial{
		makeE2EStaticMaterial(t, "product-provider-ca", secretref.PurposeCABundle, mtlsBundle.caCertPEM, materialNow),
		makeE2EStaticMaterial(t, "product-provider-client-cert", secretref.PurposeProviderClientCert, mtlsBundle.clientCertPEM, materialNow),
		makeE2EStaticMaterial(t, "product-provider-client-key", secretref.PurposeProviderClientKey, mtlsBundle.clientKeyPEM, materialNow),
		makeE2EStaticMaterial(t, "product-provider-signing-key", secretref.PurposeAdmissionSigning, adPrivPEM, materialNow),
	}
	runtimeMaterials := append(append([]secretref.SecretMaterial(nil), baseRuntimeMaterials...), extraRuntimeMaterials...)

	migAgentDir := shortProductAgentDirectory(t)
	runAgentDir := shortProductAgentDirectory(t)
	migSocket := filepath.Join(migAgentDir, "mig.sock")
	runSocket := filepath.Join(runAgentDir, "run.sock")
	migConfigPath := filepath.Join(workDir, "product-migrate.toml")
	migLogPath := filepath.Join(workDir, "product-migrate.log")
	migTOML := fmt.Sprintf(`[application]
mode = "production"

[logger]
level = "error"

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
socket_path = %q
expected_uid = %d
expected_gid = %d
operation_timeout_seconds = 2
cache_seconds = 0

%s`, config.ProductMigrationSchemaV1, config.ProductUnixMaterialProviderV1, migSocket, os.Getuid(), os.Getgid(),
		productIntegrationBindingsTOML(t, "product_migration", "product-migration-agent", migrationMaterials))
	writePrivateIntegrationFile(t, migConfigPath, migTOML)
	migAgent := startStaticProductMaterialAgent(t, ctx, fixturePath, migSocket, migrationMaterials, 1)
	runE2EProductMigrationProcess(t, ctx, binaryPath, migConfigPath, migLogPath, migAgent, sensitivePatterns)
	migAgent.waitOneShot(t)

	if _, err := productAdminPool.Exec(ctx, `GRANT USAGE ON SCHEMA sandbox_product TO product_runtime;
GRANT SELECT ON sandbox_product.schema_migrations TO product_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA sandbox_product TO product_runtime;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON sandbox_product.schema_migrations FROM product_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE product_migrator IN SCHEMA sandbox_product GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO product_runtime`); err != nil {
		t.Fatal(err)
	}

	// 7. Configure and start independent `sandbox product serve` (v2 production + provider_execution.enabled=true).
	productPort := reserveLoopbackPort(t)
	productConfigPath := filepath.Join(workDir, "product.toml")
	productLogPath := filepath.Join(workDir, "product.log")
	baseDigest := "sha256:" + strings.Repeat("b", 64)
	policyDigest := "sha256:" + strings.Repeat("c", 64)
	productTOML := fmt.Sprintf(`[application]
mode = "production"

[logger]
level = "error"

[product_process]
schema_version = %q
enabled = true
deployment_level = "production"

[product_process.api]
host = "127.0.0.1"
port = %d

[product_process.tls]
certificate_binding_id = "product-tls-certificate"
private_key_binding_id = "product-tls-private-key"
expected_server_name = %q

[product_process.postgres]
runtime_dsn_binding_id = "product-runtime-dsn"
runtime_role = "product_runtime"
startup_timeout_seconds = 10
operation_timeout_seconds = 3
max_connections = 8
min_connections = 1

[product_process.identity]
issuer = "https://identity.product.example.test"
audience = "https://api.product.example.test"
key_ring_binding_id = "product-identity-key-ring"
clock_skew_seconds = 30
max_token_lifetime_seconds = 900

[product_process.materials.provider]
type = %q
alias = "product-material-agent"
socket_path = %q
expected_uid = %d
expected_gid = %d
operation_timeout_seconds = 2
cache_seconds = 1

%s
[product_process.provider_execution]
enabled = true
origin = %q
expected_server_name = %q
ca_bundle_binding_id = "product-provider-ca"
client_certificate_binding_id = "product-provider-client-cert"
client_private_key_binding_id = "product-provider-client-key"
signing_key_binding_id = "product-provider-signing-key"
provider_resolution_id = "prod-coding-1"
expected_revision_id = %q
expected_tree = %q
issuer = %q
subject = %q
audience = %q
key_id = %q
request_timeout_seconds = 5
worker_lease_seconds = 35
worker_batch_size = 1
poll_interval_millis = 100
worker_retry_base_millis = 100
worker_max_attempts = 10

[product_process.provider_execution.coding_profile]
product_profile_id = "coding-shell-v1"
runtime_profile_id = "sandbox-coding-shell-v1"
image_reference = %q
image_digest = %q
architecture = %q
cpu_millis = 1000
memory_bytes = 536870912
ephemeral_bytes = 1073741824
pids_limit = 128
base_revision_id = "base-coding-v1"
base_revision_digest = %q
policy_digest = %q
`, config.ProductProductionSchemaV2, productPort, productServerName,
		config.ProductUnixMaterialProviderV1, runSocket, os.Getuid(), os.Getgid(),
		productIntegrationBindingsTOML(t, "product_process", "product-material-agent", baseRuntimeMaterials)+
			formatE2EExtraBindingsTOML(t, "product_process", "product-material-agent", extraRuntimeMaterials),
		providerOrigin, providerServerName, productprovider.LockedProviderRevision, productprovider.LockedProviderTree,
		admissionIssuer, clientSubjectURI, providerAudience, admissionKeyID,
		imageRef, imageDigest, dockerArch, baseDigest, policyDigest)
	writePrivateIntegrationFile(t, productConfigPath, productTOML)

	runAgent := startStaticProductMaterialAgent(t, ctx, fixturePath, runSocket, runtimeMaterials, 0)
	t.Cleanup(func() { runAgent.stop(t) })

	prodLogFile, err := os.OpenFile(productLogPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	prodProc, prodDone := startProductIntegrationProcess(t, ctx, binaryPath, productConfigPath, prodLogFile)
	stopProduct := func() {
		if prodProc != nil && prodProc.Process != nil {
			if err := prodProc.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatalf("SIGTERM product: %v", err)
			}
			select {
			case err := <-prodDone:
				if err != nil {
					t.Fatalf("product exit: %v; log=%s", err, redactedIntegrationLog(productLogPath, sensitivePatterns))
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("product did not stop; log=%s", redactedIntegrationLog(productLogPath, sensitivePatterns))
			}
			prodProc = nil
		}
	}
	t.Cleanup(func() {
		if prodProc != nil && prodProc.Process != nil {
			_ = prodProc.Process.Kill()
			select {
			case <-prodDone:
			default:
			}
		}
		_ = prodLogFile.Close()
	})

	productClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
				RootCAs:    productRootPool,
				ServerName: productServerName,
			},
		},
	}
	productBaseURL := "https://127.0.0.1:" + strconv.Itoa(productPort)
	waitForHTTPStatusWithClient(t, prodDone, productClient, productBaseURL+"/livez", "", http.StatusOK)
	waitForHTTPStatusWithClient(t, prodDone, productClient, productBaseURL+"/readyz", "", http.StatusOK)

	bearer := signProductionToken(t, tokenPrivateKey, time.Now())

	// D4: Verify GET /api/v1/capabilities reports product.workspace == ready.
	assertProductWorkspaceCapability(t, productClient, productBaseURL, bearer, "ready")

	// D5: Create Workspace #1 (exec-only Product request) -> converge to active/ready within 60s.
	createPayload := func(name string) string {
		return fmt.Sprintf(`{"display_name":%q,"lifetime_seconds":3600,"primary_slot":{"slot_key":"primary-code","kind":"code","profile_id":"coding-shell-v1","required_capabilities":[{"capability_id":"sandbox.exec","version":"1.0.0","profile_id":"exec-v1"}],"desired_state":"ready"}}`, name)
	}
	status, body := productRequestWithClient(t, productClient, http.MethodPost, productBaseURL+"/api/v1/workspaces", bearer, "e2e-create-1", createPayload("e2e-ws-1"))
	if status != http.StatusAccepted {
		t.Fatalf("CreateWorkspace #1 status=%d body=%s prodLog=%s provLog=%s", status, body, redactedIntegrationLog(productLogPath, sensitivePatterns), redactedIntegrationLog(provLogPath, sensitivePatterns))
	}
	var op1 productapiv1.ProductOperation
	if err := json.Unmarshal(body, &op1); err != nil {
		t.Fatal(err)
	}
	ws1 := waitForWorkspaceState(t, productClient, productBaseURL, bearer, op1.WorkspaceID, "active", 60*time.Second, productLogPath, provLogPath, sensitivePatterns)
	if len(ws1.Slots) != 1 || ws1.Slots[0].ObservedState != "ready" {
		t.Fatalf("ws1 slot not ready: %+v", ws1)
	}
	waitForOperationState(t, productClient, productBaseURL, bearer, op1.OperationID, "succeeded", "complete", 15*time.Second)

	// Verify real Docker container hardening attributes via docker inspect!
	containers := listLabeledContainers(ctx, t, namespace, controllerID)
	if len(containers) != 1 {
		t.Fatalf("expected 1 running container after ws1, got %v", containers)
	}
	verifyDockerContainerHardening(ctx, t, containers[0], imageID, 1000000000, 536870912, 128, userSpec)

	// D6: Deterministic Provider exec inside the real container created by Product!
	var sandboxID, workOrderID, runtimeProfileID string
	if err := productAdminPool.QueryRow(ctx, `SELECT sandbox_id, create_operation_id, runtime_profile_id
FROM sandbox_product.provider_bindings
WHERE workspace_id=$1 AND slot_key='primary-code' AND current`, ws1.WorkspaceID).Scan(&sandboxID, &workOrderID, &runtimeProfileID); err != nil {
		t.Fatalf("query provider_bindings for ws1: %v", err)
	}
	if runtimeProfileID != "sandbox-coding-shell-v1" || workOrderID != op1.OperationID {
		t.Fatalf("unexpected provider_binding runtimeProfile=%q workOrder=%q (want %q)", runtimeProfileID, workOrderID, op1.OperationID)
	}
	providerHTTPClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				RootCAs:      mtlsBundle.caPool,
				ServerName:   providerServerName,
				Certificates: []tls.Certificate{mtlsBundle.clientCert},
			},
		},
	}
	runDeterministicProviderExec(ctx, t, providerHTTPClient, providerOrigin, adPrivKey, admissionIssuer, clientSubjectURI, providerAudience, admissionKeyID,
		policyDigest, ws1.TenantID, workOrderID, sandboxID, provDataRoot, userSpec)

	// D7: 10-way concurrent idempotent create + 409 conflict!
	const idemConcKey = "e2e-concurrent-idem-2"
	concPayload := createPayload("e2e-ws-2")
	var wg sync.WaitGroup
	opIDs := make([]string, 10)
	wsIDs := make([]string, 10)
	errs := make([]error, 10)
	startCh := make(chan struct{})
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, productBaseURL+"/api/v1/workspaces", strings.NewReader(concPayload))
			if err != nil {
				errs[idx] = err
				return
			}
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", idemConcKey)
			resp, err := productClient.Do(req)
			if err != nil {
				errs[idx] = err
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusAccepted {
				errs[idx] = fmt.Errorf("status=%d body=%s", resp.StatusCode, b)
				return
			}
			var op productapiv1.ProductOperation
			if err := json.Unmarshal(b, &op); err != nil {
				errs[idx] = err
				return
			}
			opIDs[idx], wsIDs[idx] = op.OperationID, op.WorkspaceID
		}(i)
	}
	close(startCh)
	wg.Wait()
	for i := 0; i < 10; i++ {
		if errs[i] != nil {
			t.Fatalf("concurrent create[%d] failed: %v", i, errs[i])
		}
		if opIDs[i] != opIDs[0] || wsIDs[i] != wsIDs[0] {
			t.Fatalf("concurrent idempotency diverged: idx=%d op=%s/%s ws=%s/%s", i, opIDs[i], opIDs[0], wsIDs[i], wsIDs[0])
		}
	}
	// Conflict with same Idempotency-Key & different body -> 409 PRODUCT_IDEMPOTENCY_CONFLICT.
	status, body = productRequestWithClient(t, productClient, http.MethodPost, productBaseURL+"/api/v1/workspaces", bearer, idemConcKey, createPayload("e2e-ws-2-different"))
	if status != http.StatusConflict || !bytes.Contains(body, []byte(`"PRODUCT_IDEMPOTENCY_CONFLICT"`)) {
		t.Fatalf("expected 409 PRODUCT_IDEMPOTENCY_CONFLICT, got %d body=%s", status, body)
	}
	ws2 := waitForWorkspaceState(t, productClient, productBaseURL, bearer, wsIDs[0], "active", 60*time.Second, productLogPath, provLogPath, sensitivePatterns)
	if c := listLabeledContainers(ctx, t, namespace, controllerID); len(c) != 2 {
		t.Fatalf("expected exactly 2 containers after 10-way concurrent idempotent create, got %d (%v)", len(c), c)
	}

	// D8: Provider outage -> capabilities flip unavailable -> idempotent Create replay STILL returns 202!
	stopProvider()
	assertProductWorkspaceCapability(t, productClient, productBaseURL, bearer, "unavailable")
	status, body = productRequestWithClient(t, productClient, http.MethodPost, productBaseURL+"/api/v1/workspaces", bearer, "e2e-create-1", createPayload("e2e-ws-1"))
	if status != http.StatusAccepted {
		t.Fatalf("idempotent replay during Provider outage failed: status=%d body=%s", status, body)
	}
	var replayOp productapiv1.ProductOperation
	if err := json.Unmarshal(body, &replayOp); err != nil || replayOp.OperationID != op1.OperationID {
		t.Fatalf("replay op mismatch: %+v vs %+v", replayOp, op1)
	}

	// Restart Provider -> capabilities recover to ready.
	_ = provLogFile.Close()
	provLogFile, err = os.OpenFile(provLogPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	provProc, provDone = startProviderIntegrationProcess(t, ctx, binaryPath, provConfigPath, provLogFile)
	waitForE2EProviderStatus(t, provDone, http.DefaultClient, providerProbeURL+"/readyz", http.StatusNoContent, provLogPath, sensitivePatterns)
	assertProductWorkspaceCapability(t, productClient, productBaseURL, bearer, "ready")

	// B16: Real mid-flight prepared-attempt Product restart recovery!
	// Submit ws3 (202 Accepted), wait until PreparePrimaryCreateAttempt persists prepared_dispatch & attempt
	// in PostgreSQL (polling every 2ms), immediately SIGSTOP Provider and gracefully stop Product, strictly
	// assert in Postgres that ws3 is STILL mid-flight (provisioning + prepared_dispatch + non-terminal attempt),
	// then restart Product & SIGCONT Provider and verify exact single-attempt convergence with ZERO duplicate containers!
	status, body = productRequestWithClient(t, productClient, http.MethodPost, productBaseURL+"/api/v1/workspaces", bearer, "e2e-create-3", createPayload("e2e-ws-3"))
	if status != http.StatusAccepted {
		t.Fatalf("CreateWorkspace #3 before mid-flight restart failed: status=%d body=%s", status, body)
	}
	var op3 productapiv1.ProductOperation
	if err := json.Unmarshal(body, &op3); err != nil {
		t.Fatal(err)
	}
	prepObserved := false
	for dl := time.Now().Add(10 * time.Second); time.Now().Before(dl); {
		var count int
		if qErr := productAdminPool.QueryRow(ctx, `SELECT count(*) FROM sandbox_product.product_operation_attempts WHERE operation_id=$1`, op3.OperationID).Scan(&count); qErr == nil && count > 0 {
			prepObserved = true
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !prepObserved {
		t.Fatalf("B16: prepared attempt for %s was not persisted before restart", op3.OperationID)
	}
	if err := provProc.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatalf("SIGSTOP provider for B16 mid-flight restart: %v", err)
	}
	stopProduct()
	var ws3MidState, midAttemptState, midOpRec string
	var midHasPrepared bool
	if err := productAdminPool.QueryRow(ctx, `SELECT w.observed_state, a.state, op.reconciliation_status, (o.payload ? 'prepared_dispatch')
FROM sandbox_product.workspaces w
JOIN sandbox_product.product_operations op ON op.workspace_id = w.workspace_id AND op.operation_id = $1
JOIN sandbox_product.product_operation_attempts a ON a.operation_id = op.operation_id
JOIN sandbox_product.outbox o ON o.operation_id = op.operation_id AND o.outbox_id = a.attempt_id
WHERE w.workspace_id = $2`, op3.OperationID, op3.WorkspaceID).Scan(&ws3MidState, &midAttemptState, &midOpRec, &midHasPrepared); err != nil {
		_ = provProc.Process.Signal(syscall.SIGCONT)
		t.Fatalf("B16 query mid-flight prepared state: %v", err)
	}
	nonTerminalAttempt := midAttemptState == "prepared" || midAttemptState == "dispatched" ||
		midAttemptState == "accepted" || midAttemptState == "running" || midAttemptState == "outcome_unknown"
	nonTerminalOpRec := midOpRec == "pending" || midOpRec == "reconciling"
	if !midHasPrepared || (ws3MidState != "requested" && ws3MidState != "provisioning") || !nonTerminalAttempt || !nonTerminalOpRec {
		_ = provProc.Process.Signal(syscall.SIGCONT)
		t.Fatalf("B16: expected non-terminal mid-flight prepared state before restart, got hasPrepared=%v wsState=%q attState=%q opRec=%q",
			midHasPrepared, ws3MidState, midAttemptState, midOpRec)
	}
	_ = prodLogFile.Close()
	prodLogFile, err = os.OpenFile(productLogPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		_ = provProc.Process.Signal(syscall.SIGCONT)
		t.Fatal(err)
	}
	prodProc, prodDone = startProductIntegrationProcess(t, ctx, binaryPath, productConfigPath, prodLogFile)
	if err := provProc.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatalf("SIGCONT provider after Product restart: %v", err)
	}
	waitForHTTPStatusWithClient(t, prodDone, productClient, productBaseURL+"/readyz", "", http.StatusOK)

	ws3 := waitForWorkspaceState(t, productClient, productBaseURL, bearer, op3.WorkspaceID, "active", 90*time.Second, productLogPath, provLogPath, sensitivePatterns)
	waitForOperationState(t, productClient, productBaseURL, bearer, op3.OperationID, "succeeded", "complete", 15*time.Second)
	var finalAttemptCount int
	if err := productAdminPool.QueryRow(ctx, `SELECT count(*) FROM sandbox_product.product_operation_attempts WHERE operation_id=$1`, op3.OperationID).Scan(&finalAttemptCount); err != nil {
		t.Fatal(err)
	}
	if finalAttemptCount != 1 {
		t.Fatalf("B16: expected exactly 1 recovered attempt for %s, got %d", op3.OperationID, finalAttemptCount)
	}
	if c := listLabeledContainers(ctx, t, namespace, controllerID); len(c) != 3 {
		t.Fatalf("expected exactly 3 containers after B16 mid-flight restart (midState=%q attState=%q), got %d (%v)", ws3MidState, midAttemptState, len(c), c)
	}

	// D9 & D10: Terminate all 3 workspaces -> verify all reach terminated & ZERO Docker containers remain!
	for idx, ws := range []productapiv1.Workspace{ws1, ws2, ws3} {
		termBody := fmt.Sprintf(`{"expected_version":%d,"desired_state":"terminated","reason":"e2e_cleanup"}`, ws.Version)
		status, body = productRequestWithClient(t, productClient, http.MethodPost,
			productBaseURL+"/api/v1/workspaces/"+ws.WorkspaceID+"/desired-state",
			bearer, fmt.Sprintf("e2e-term-%d", idx+1), termBody)
		if status != http.StatusAccepted {
			t.Fatalf("Terminate ws %s failed: status=%d body=%s", ws.WorkspaceID, status, body)
		}
		var termOp productapiv1.ProductOperation
		if err := json.Unmarshal(body, &termOp); err != nil {
			t.Fatal(err)
		}
		waitForWorkspaceState(t, productClient, productBaseURL, bearer, ws.WorkspaceID, "terminated", 60*time.Second, productLogPath, provLogPath, sensitivePatterns)
		waitForOperationState(t, productClient, productBaseURL, bearer, termOp.OperationID, "succeeded", "complete", 15*time.Second)
	}

	remaining := listLabeledContainers(ctx, t, namespace, controllerID)
	if len(remaining) != 0 {
		t.Fatalf("expected ZERO containers after terminating all workspaces, got %v", remaining)
	}

	// Graceful shutdown & log nondisclosure checks (M10: check ReadFile errors and never print raw secrets).
	stopProduct()
	stopProvider()
	namedSecrets := []struct {
		label  string
		needle string
	}{
		{"pem-private-key-header", "PRIVATE KEY"},
		{"product-runtime-password", "product-run-secret"},
		{"provider-runtime-password", "provider-run-secret"},
		{"product-migration-password", "product-mig-secret"},
		{"provider-migration-password", "provider-mig-secret"},
		{"postgres-admin-password", "e2e-admin-secret"},
		{"admission-signing-key-pem", string(adPrivPEM)},
	}
	for _, logFile := range []string{productLogPath, provLogPath} {
		raw, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("M10: failed to read process log %s for nondisclosure check: %v", filepath.Base(logFile), err)
		}
		for _, s := range namedSecrets {
			if bytes.Contains(raw, []byte(s.needle)) {
				t.Fatalf("log %s leaked sensitive material (%s)", filepath.Base(logFile), s.label)
			}
		}
	}
}

func stopE2EProviderProcess(t *testing.T, process *exec.Cmd, done <-chan error, logPath string, patterns []string) {
	t.Helper()
	if err := process.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM provider: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("provider exit: %v; log=%s", err, redactedIntegrationLog(logPath, patterns))
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("provider did not stop; log=%s", redactedIntegrationLog(logPath, patterns))
	}
}

func waitForE2EProviderStatus(t *testing.T, done <-chan error, client *http.Client, targetURL string, expected int, logPath string, patterns []string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("provider exited before %s returned %d: %v; log=%s", targetURL, expected, err, redactedIntegrationLog(logPath, patterns))
		default:
		}
		resp, err := client.Get(targetURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == expected {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("provider %s did not return %d; log=%s", targetURL, expected, redactedIntegrationLog(logPath, patterns))
}

func runE2EProductMigrationProcess(t *testing.T, ctx context.Context, binaryPath, configPath, logPath string, agent *runningStaticProductAgent, patterns []string) {
	t.Helper()
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	process := exec.CommandContext(ctx, binaryPath, "product", "migrate", "-c", configPath)
	process.Stdout = logFile
	process.Stderr = logFile
	if err := process.Start(); err != nil {
		_ = logFile.Close()
		t.Fatal(err)
	}
	if agent == nil || agent.command == nil || agent.command.Process == nil || process.Process.Pid == agent.command.Process.Pid {
		_ = process.Process.Kill()
		_ = logFile.Close()
		t.Fatal("Product migration and migration agent are not distinct OS processes")
	}
	done := make(chan error, 1)
	go func() { done <- process.Wait() }()
	select {
	case err := <-done:
		_ = logFile.Close()
		if err != nil {
			t.Fatalf("Product migration process exit: %v; log=%s", err, redactedIntegrationLog(logPath, patterns))
		}
	case <-time.After(20 * time.Second):
		_ = process.Process.Kill()
		_ = logFile.Close()
		t.Fatalf("Product migration process did not stop; log=%s", redactedIntegrationLog(logPath, patterns))
	}
	t.Log("migration agent and migration job used distinct OS processes; distinct_os_uid_established=false")
}

func redactedIntegrationLog(path string, patterns []string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("<unreadable log %s: %v>", filepath.Base(path), err)
	}
	text := string(raw)
	ordered := append([]string(nil), patterns...)
	sort.Slice(ordered, func(i, j int) bool { return len(ordered[i]) > len(ordered[j]) })
	for _, p := range ordered {
		if p != "" {
			text = strings.ReplaceAll(text, p, "[REDACTED]")
		}
	}
	if len(text) > 4096 {
		text = text[len(text)-4096:]
	}
	return text
}

func detectDockerHost(ctx context.Context, t *testing.T) string {
	t.Helper()
	if env := strings.TrimSpace(os.Getenv("DOCKER_HOST")); env != "" {
		return env
	}
	out, err := exec.CommandContext(ctx, "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").CombinedOutput()
	if err == nil {
		if h := strings.TrimSpace(string(out)); h != "" {
			return h
		}
	}
	return "unix:///var/run/docker.sock"
}

func detectDockerArchitecture(ctx context.Context, t *testing.T) string {
	t.Helper()
	out, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.Architecture}}").CombinedOutput()
	if err != nil {
		t.Fatalf("docker daemon unavailable (fail closed): %v: %s", err, out)
	}
	raw := strings.TrimSpace(string(out))
	switch raw {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	default:
		t.Fatalf("unsupported Docker engine architecture %q", raw)
		return ""
	}
}

func prepareLoopbackCodingShellImage(ctx context.Context, t *testing.T, arch, runID string) (imageRef, imageDigest, imageID string) {
	t.Helper()
	buildDir := t.TempDir()

	// Cross-compile real Linux cmd/terminal-broker for the container's native architecture.
	brokerPath := filepath.Join(buildDir, "terminal-broker")
	brokerCmd := exec.CommandContext(ctx, "go", "build", "-o", brokerPath, "./terminal-broker")
	brokerCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if out, err := brokerCmd.CombinedOutput(); err != nil {
		t.Fatalf("build Linux terminal-broker: %v: %s", err, out)
	}

	// Build tiny pure-Go static OCI Distribution v2 registry into a scratch container on --network=host.
	regSrcDir := filepath.Join(buildDir, "ocireg")
	if err := os.MkdirAll(regSrcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(regSrcDir, "main.go"), []byte(minimalOCIRegistrySource), 0o600); err != nil {
		t.Fatal(err)
	}
	regBin := filepath.Join(regSrcDir, "ocireg")
	regBuild := exec.CommandContext(ctx, "go", "build", "-o", regBin, filepath.Join(regSrcDir, "main.go"))
	regBuild.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if out, err := regBuild.CombinedOutput(); err != nil {
		t.Fatalf("build scratch OCI registry: %v: %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(regSrcDir, "Dockerfile"), []byte("FROM scratch\nCOPY ocireg /ocireg\nENTRYPOINT [\"/ocireg\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	regImageTag := "sandbox-e2e-ocireg:" + runID
	if out, err := exec.CommandContext(ctx, "docker", "build", "-q", "-t", regImageTag, regSrcDir).CombinedOutput(); err != nil {
		t.Fatalf("build scratch OCI registry image: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", regImageTag).Run() })

	regPort := reserveLoopbackPort(t)
	regContainer := "sandbox-ocireg-" + runID
	removeReg := func() { _ = exec.Command("docker", "rm", "-f", regContainer).Run() }
	t.Cleanup(removeReg)
	if out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--name", regContainer, "--network=host",
		regImageTag, "-addr", fmt.Sprintf("127.0.0.1:%d", regPort)).CombinedOutput(); err != nil {
		t.Fatalf("start scratch loopback OCI registry: %v: %s", err, out)
	}
	time.Sleep(300 * time.Millisecond)

	// Build CodingShell test image containing /bin/sh + real compiled Linux terminal-broker.
	imgDir := filepath.Join(buildDir, "codingimg")
	if err := os.MkdirAll(imgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	brokerBytes, err := os.ReadFile(brokerPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgDir, "terminal-broker"), brokerBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	dockerfile := "FROM alpine:3.23\nRUN mkdir -p /usr/local/libexec/sandbox\nCOPY terminal-broker /usr/local/libexec/sandbox/terminal-broker\nRUN chmod 0755 /usr/local/libexec/sandbox/terminal-broker\n"
	if err := os.WriteFile(filepath.Join(imgDir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	localRepo := fmt.Sprintf("127.0.0.1:%d/sandbox-coding-shell", regPort)
	localTag := localRepo + ":e2e"
	if out, err := exec.CommandContext(ctx, "docker", "build", "-q", "-t", localTag, imgDir).CombinedOutput(); err != nil {
		t.Fatalf("build CodingShell test image: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", localTag).Run() })

	pushOut, err := exec.CommandContext(ctx, "docker", "push", localTag).CombinedOutput()
	if err != nil {
		t.Fatalf("push CodingShell image to loopback OCI registry: %v: %s", err, pushOut)
	}
	// Extract exact manifest digest from docker image inspect RepoDigests.
	digOut, err := exec.CommandContext(ctx, "docker", "image", "inspect", localTag, "--format", "{{json .RepoDigests}}").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect pushed CodingShell RepoDigests: %v: %s", err, digOut)
	}
	var digests []string
	if err := json.Unmarshal(bytes.TrimSpace(digOut), &digests); err != nil || len(digests) == 0 {
		t.Fatalf("no RepoDigests after push: %s (pushOut=%s)", digOut, pushOut)
	}
	for _, rd := range digests {
		if strings.HasPrefix(rd, localRepo+"@sha256:") {
			imageRef = rd
			imageDigest = strings.TrimPrefix(rd, localRepo+"@")
			break
		}
	}
	if imageRef == "" {
		t.Fatalf("could not find RepoDigest for %s in %v", localRepo, digests)
	}
	// Pull by exact digest so Docker caches the digest-pinned reference locally, then tear down the registry!
	if out, err := exec.CommandContext(ctx, "docker", "pull", imageRef).CombinedOutput(); err != nil {
		t.Fatalf("pull digest-pinned CodingShell image %s: %v: %s", imageRef, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", imageRef).Run() })
	removeReg()

	idOut, err := exec.CommandContext(ctx, "docker", "image", "inspect", imageRef, "--format", "{{.Id}} {{.Architecture}}").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect cached digest-pinned CodingShell image: %v: %s", err, idOut)
	}
	parts := strings.Fields(strings.TrimSpace(string(idOut)))
	if len(parts) != 2 || parts[1] != arch {
		t.Fatalf("unexpected cached image inspect %q (want arch %q)", string(idOut), arch)
	}
	return imageRef, imageDigest, parts[0]
}

const minimalOCIRegistrySource = `package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:5000", "listen address")
	flag.Parse()

	var mu sync.Mutex
	uploads := map[string][]byte{}
	blobs := map[string][]byte{}
	manifests := map[string]struct {
		ct   string
		body []byte
	}{}
	nextID := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		path := strings.TrimPrefix(r.URL.Path, "/v2/")
		if path == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if idx := strings.Index(path, "/blobs/uploads/"); idx >= 0 {
			rest := path[idx+len("/blobs/uploads/"):]
			if r.Method == http.MethodPost && rest == "" {
				mu.Lock()
				nextID++
				id := strconv.Itoa(nextID)
				uploads[id] = nil
				mu.Unlock()
				w.Header().Set("Location", "/v2/"+path[:idx]+"/blobs/uploads/"+id)
				w.Header().Set("Docker-Upload-UUID", id)
				w.Header().Set("Range", "0-0")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			buf := append(uploads[rest], body...)
			uploads[rest] = buf
			if r.Method == http.MethodPut {
				dgst := r.URL.Query().Get("digest")
				if dgst == "" {
					sum := sha256.Sum256(buf)
					dgst = "sha256:" + hex.EncodeToString(sum[:])
				}
				blobs[dgst] = append([]byte(nil), buf...)
				delete(uploads, rest)
				mu.Unlock()
				w.Header().Set("Docker-Content-Digest", dgst)
				w.WriteHeader(http.StatusCreated)
				return
			}
			end := len(buf) - 1
			if end < 0 {
				end = 0
			}
			mu.Unlock()
			w.Header().Set("Location", "/v2/"+path[:idx]+"/blobs/uploads/"+rest)
			w.Header().Set("Docker-Upload-UUID", rest)
			w.Header().Set("Range", "0-"+strconv.Itoa(end))
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if idx := strings.Index(path, "/blobs/"); idx >= 0 {
			dgst := path[idx+len("/blobs/"):]
			mu.Lock()
			data, ok := blobs[dgst]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Docker-Content-Digest", dgst)
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(data)
			}
			return
		}
		if idx := strings.Index(path, "/manifests/"); idx >= 0 {
			ref := path[idx+len("/manifests/"):]
			if r.Method == http.MethodPut {
				body, _ := io.ReadAll(r.Body)
				sum := sha256.Sum256(body)
				dgst := "sha256:" + hex.EncodeToString(sum[:])
				ct := r.Header.Get("Content-Type")
				if ct == "" {
					ct = "application/vnd.docker.distribution.manifest.v2+json"
				}
				mu.Lock()
				manifests[ref] = struct{ ct string; body []byte }{ct, body}
				manifests[dgst] = struct{ ct string; body []byte }{ct, body}
				mu.Unlock()
				w.Header().Set("Docker-Content-Digest", dgst)
				w.WriteHeader(http.StatusCreated)
				return
			}
			mu.Lock()
			m, ok := manifests[ref]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			sum := sha256.Sum256(m.body)
			w.Header().Set("Content-Type", m.ct)
			w.Header().Set("Docker-Content-Digest", "sha256:"+hex.EncodeToString(sum[:]))
			w.Header().Set("Content-Length", strconv.Itoa(len(m.body)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(m.body)
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	_ = http.ListenAndServe(*addr, mux)
}
`

type e2eMTLSBundle struct {
	caCertPEM     []byte
	serverCertPEM []byte
	serverKeyPEM  []byte
	clientCertPEM []byte
	clientKeyPEM  []byte
	caPool        *x509.CertPool
	clientCert    tls.Certificate
}

func generateE2EProviderMTLSBundle(t *testing.T, serverName, clientURI string) e2eMTLSBundle {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "e2e-provider-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER})

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parsedURI, err := url.Parse(clientURI)
	if err != nil {
		t.Fatal(err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "product-client"},
		URIs:         []*url.URL{parsedURI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliKeyDER, err := x509.MarshalPKCS8PrivateKey(cliKey)
	if err != nil {
		t.Fatal(err)
	}
	cliCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	cliKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: cliKeyDER})
	cliPair, err := tls.X509KeyPair(cliCertPEM, cliKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return e2eMTLSBundle{
		caCertPEM: caCertPEM, serverCertPEM: srvCertPEM, serverKeyPEM: srvKeyPEM,
		clientCertPEM: cliCertPEM, clientKeyPEM: cliKeyPEM, caPool: caPool, clientCert: cliPair,
	}
}

func makeE2EStaticMaterial(t *testing.T, id string, purpose secretref.Purpose, value []byte, now time.Time) secretref.SecretMaterial {
	return makeE2ERoleMaterial(t, secretref.RoleProduct, id, purpose, value, now)
}

func makeE2ERoleMaterial(t *testing.T, role secretref.Role, id string, purpose secretref.Purpose, value []byte, now time.Time) secretref.SecretMaterial {
	t.Helper()
	binding := secretref.Binding{
		Schema:    secretref.BindingSchema,
		Kind:      secretref.KindSecret,
		Reference: secretref.Reference("secret://vault/kv/" + id),
		Version:   "v1",
		Purpose:   purpose,
		TenantID:  secretref.SystemTenant,
		Role:      role,
	}
	if err := binding.Validate(); err != nil {
		t.Fatalf("invalid static material binding %s: %v", id, err)
	}
	sum := sha256.Sum256(value)
	return secretref.SecretMaterial{
		Binding:  binding,
		Bytes:    append([]byte(nil), value...),
		Digest:   "sha256:" + hex.EncodeToString(sum[:]),
		Revision: "revision-1",
		Window: secretref.RotationWindow{
			NotBefore: now.Add(-time.Minute),
			NotAfter:  now.Add(time.Hour),
			State:     secretref.KeyActive,
		},
	}
}

type e2eMaterialAgent struct {
	process *exec.Cmd
	done    chan error
}

func (a *e2eMaterialAgent) stop(t *testing.T) {
	t.Helper()
	if a == nil || a.process == nil || a.process.Process == nil {
		return
	}
	_ = a.process.Process.Signal(syscall.SIGTERM)
	select {
	case <-a.done:
	case <-time.After(5 * time.Second):
		_ = a.process.Process.Kill()
		<-a.done
	}
}

func startStaticRoleMaterialAgent(t *testing.T, ctx context.Context, fixturePath, socketPath string, role secretref.Role, materials []secretref.SecretMaterial, maxResolutions int) *e2eMaterialAgent {
	t.Helper()
	type docMat struct {
		Binding   secretref.Binding  `json:"binding"`
		Revision  string             `json:"revision"`
		Digest    string             `json:"digest"`
		State     secretref.KeyState `json:"state"`
		NotBefore string             `json:"not_before"`
		NotAfter  string             `json:"not_after"`
		Material  []byte             `json:"material"`
	}
	docs := make([]docMat, 0, len(materials))
	for _, m := range materials {
		docs = append(docs, docMat{
			Binding:   m.Binding,
			Revision:  m.Revision,
			Digest:    m.Digest,
			State:     m.Window.State,
			NotBefore: m.Window.NotBefore.UTC().Format(time.RFC3339Nano),
			NotAfter:  m.Window.NotAfter.UTC().Format(time.RFC3339Nano),
			Material:  m.Bytes,
		})
	}
	type inputDoc struct {
		Protocol          string         `json:"protocol"`
		SocketPath        string         `json:"socket_path"`
		ExpectedClientUID uint32         `json:"expected_client_uid"`
		ExpectedClientGID uint32         `json:"expected_client_gid"`
		Role              secretref.Role `json:"role"`
		MaxConnections    int            `json:"max_connections"`
		MaxResolutions    int            `json:"max_resolutions"`
		Materials         []docMat       `json:"materials"`
	}
	payload, err := json.Marshal(inputDoc{
		Protocol:          "sandbox.workload-material-static-fixture.v1",
		SocketPath:        socketPath,
		ExpectedClientUID: uint32(os.Getuid()),
		ExpectedClientGID: uint32(os.Getgid()),
		Role:              role,
		MaxConnections:    32,
		MaxResolutions:    maxResolutions,
		Materials:         docs,
	})
	if err != nil {
		t.Fatal(err)
	}
	proc := exec.CommandContext(ctx, fixturePath)
	proc.Stdin = bytes.NewReader(payload)
	var stderr bytes.Buffer
	proc.Stderr = &stderr
	if err := proc.Start(); err != nil {
		t.Fatalf("start role material agent (%s): %v", role, err)
	}
	done := make(chan error, 1)
	go func() { done <- proc.Wait() }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socketPath); err == nil {
			return &e2eMaterialAgent{process: proc, done: done}
		}
		select {
		case err := <-done:
			t.Fatalf("role material agent (%s) exited early: %v stderr=%s", role, err, stderr.String())
		default:
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("role material agent (%s) did not create socket %s: stderr=%s", role, socketPath, stderr.String())
	return nil
}

func formatE2EExtraBindingsTOML(t *testing.T, section, provider string, materials []secretref.SecretMaterial) string {
	t.Helper()
	var sb strings.Builder
	for _, m := range materials {
		id := strings.TrimPrefix(m.Binding.Reference.String(), "secret://vault/kv/")
		doc, err := json.Marshal(m.Binding)
		if err != nil {
			t.Fatal(err)
		}
		sb.WriteString("[[")
		sb.WriteString(section)
		sb.WriteString(".materials.bindings]]\nid = ")
		sb.WriteString(strconv.Quote(id))
		sb.WriteString("\nprovider = ")
		sb.WriteString(strconv.Quote(provider))
		sb.WriteString("\ndocument = ")
		sb.WriteString(strconv.Quote(string(doc)))
		sb.WriteString("\n\n")
	}
	return sb.String()
}

func assertProductWorkspaceCapability(t *testing.T, client *http.Client, baseURL, bearer, wantReadiness string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var lastBody []byte
	var lastStatus int
	for time.Now().Before(deadline) {
		lastStatus, lastBody = productRequestWithClient(t, client, http.MethodGet, baseURL+"/api/v1/capabilities", bearer, "", "")
		if lastStatus == http.StatusOK {
			var doc productapiv1.CapabilityDocument
			if err := json.Unmarshal(lastBody, &doc); err == nil {
				for _, c := range doc.Capabilities {
					if c.CapabilityID == "product.workspace" && c.Readiness == wantReadiness {
						return
					}
				}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("capabilities did not reach readiness=%q: status=%d body=%s", wantReadiness, lastStatus, lastBody)
}

func waitForWorkspaceState(t *testing.T, client *http.Client, baseURL, bearer, workspaceID, wantState string, timeout time.Duration, prodLog, provLog string, sensitivePatterns []string) productapiv1.Workspace {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last productapiv1.Workspace
	for time.Now().Before(deadline) {
		status, body := productRequestWithClient(t, client, http.MethodGet, baseURL+"/api/v1/workspaces/"+workspaceID, bearer, "", "")
		if status == http.StatusOK {
			if err := json.Unmarshal(body, &last); err == nil && last.ObservedState == wantState {
				return last
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("workspace %s did not reach observed_state=%q (last=%+v)\nprodLog=%s\nprovLog=%s",
		workspaceID, wantState, last, redactedIntegrationLog(prodLog, sensitivePatterns),
		redactedIntegrationLog(provLog, sensitivePatterns))
	return productapiv1.Workspace{}
}

func waitForOperationState(t *testing.T, client *http.Client, baseURL, bearer, opID, wantState, wantReconcile string, timeout time.Duration) productapiv1.ProductOperation {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last productapiv1.ProductOperation
	for time.Now().Before(deadline) {
		status, body := productRequestWithClient(t, client, http.MethodGet, baseURL+"/api/v1/operations/"+opID, bearer, "", "")
		if status == http.StatusOK {
			if err := json.Unmarshal(body, &last); err == nil && last.State == wantState && last.ReconciliationState == wantReconcile {
				return last
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("operation %s did not reach state=%q rec=%q (last=%+v)", opID, wantState, wantReconcile, last)
	return productapiv1.ProductOperation{}
}

func listLabeledContainers(ctx context.Context, t *testing.T, namespace, controllerID string) []string {
	t.Helper()
	out, err := exec.CommandContext(ctx, "docker", "ps", "-a", "-q",
		"--filter", "label=io.github.shell-echo.sandbox.namespace="+namespace,
		"--filter", "label=io.github.shell-echo.sandbox.controller-id="+controllerID).CombinedOutput()
	if err != nil {
		t.Fatalf("docker ps labeled containers: %v: %s", err, out)
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return nil
	}
	return strings.Fields(trimmed)
}

func cleanupLabeledContainers(namespace, controllerID string) {
	out, err := exec.Command("docker", "ps", "-a", "-q",
		"--filter", "label=io.github.shell-echo.sandbox.namespace="+namespace,
		"--filter", "label=io.github.shell-echo.sandbox.controller-id="+controllerID).Output()
	if err != nil {
		return
	}
	for _, cid := range strings.Fields(strings.TrimSpace(string(out))) {
		_ = exec.Command("docker", "rm", "-f", cid).Run()
	}
}

func verifyDockerContainerHardening(ctx context.Context, t *testing.T, cid, wantImageID string, wantNanoCPUs, wantMemory, wantPids int64, wantUser string) {
	t.Helper()
	out, err := exec.CommandContext(ctx, "docker", "inspect", cid).CombinedOutput()
	if err != nil {
		t.Fatalf("docker inspect %s: %v: %s", cid, err, out)
	}
	var inspected []struct {
		Image string `json:"Image"`
		State struct {
			Running bool `json:"Running"`
		} `json:"State"`
		Config struct {
			User string `json:"User"`
		} `json:"Config"`
		HostConfig struct {
			NanoCpus       int64    `json:"NanoCpus"`
			Memory         int64    `json:"Memory"`
			PidsLimit      int64    `json:"PidsLimit"`
			ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
			CapDrop        []string `json:"CapDrop"`
		} `json:"HostConfig"`
	}
	if err := json.Unmarshal(out, &inspected); err != nil || len(inspected) != 1 {
		t.Fatalf("parse docker inspect (%d bytes): err=%v", len(out), err)
	}
	c := inspected[0]
	hasCapDropAll := false
	for _, capName := range c.HostConfig.CapDrop {
		if capName == "ALL" {
			hasCapDropAll = true
			break
		}
	}
	if !c.State.Running || c.Image != wantImageID || c.HostConfig.NanoCpus != wantNanoCPUs ||
		c.HostConfig.Memory != wantMemory || c.HostConfig.PidsLimit != wantPids ||
		!c.HostConfig.ReadonlyRootfs || !hasCapDropAll || c.Config.User != wantUser {
		t.Fatalf("container hardening mismatch: got=%+v want(image=%s cpu=%d mem=%d pids=%d user=%s)",
			c, wantImageID, wantNanoCPUs, wantMemory, wantPids, wantUser)
	}
}

func runDeterministicProviderExec(
	ctx context.Context,
	t *testing.T,
	httpClient *http.Client,
	providerOrigin string,
	privKey ed25519.PrivateKey,
	issuer, subject, audience, keyID string,
	policyDigest, tenantID, workOrderID, sandboxID, providerDataRoot, wantUser string,
) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	deadline := now.Add(2 * time.Minute)
	execOpID := "op-e2e-exec-1"
	execAttID := "att-e2e-exec-1"
	fencing := int64(1)

	execReq := providerv1.ExecRequest{
		MutationEnvelope: providerv1.MutationEnvelope{
			OperationID:    execOpID,
			AttemptID:      execAttID,
			FencingToken:   fencing,
			IdempotencyKey: "idem-e2e-exec-1",
			DeadlineAt:     deadline.Format(time.RFC3339),
		},
		ExpectedGeneration:     1,
		Command:                []string{"/bin/sh", "-c", `printf 'BATCH5-E2E-OK:%s\n' "$(id -u):$(id -g)" > /workspace/proof.txt && test ! -w / && cat /workspace/proof.txt`},
		WorkingDirectory:       "/workspace",
		ResultRetentionSeconds: 300,
	}
	rawNoDigest, _ := json.Marshal(execReq)
	var m map[string]any
	_ = json.Unmarshal(rawNoDigest, &m)
	delete(m, "request_digest")
	rawNoDigest, _ = json.Marshal(m)
	canon, err := jcs.Transform(rawNoDigest)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	reqDigest := "sha256:" + hex.EncodeToString(sum[:])
	execReq.RequestDigest = providerv1.SHA256Digest(reqDigest)
	execBody, _ := json.Marshal(execReq)

	execPath := "/v1/sandboxes/" + url.PathEscape(sandboxID) + "/exec"
	bearer, adCtx := signE2EAdmission(t, privKey, issuer, subject, audience, keyID, policyDigest, tenantID, workOrderID,
		"exec", sandboxID, execOpID, execAttID, fencing, now, deadline,
		"urn:shell-echo:sandbox:request:exec:v1", "rfc8785-request-excluding-request-digest-v1", reqDigest, http.MethodPost, execPath)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, providerOrigin+execPath, bytes.NewReader(execBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("X-Sandbox-Admission-Context", adCtx)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("POST exec failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST exec status=%d body=%s", resp.StatusCode, body)
	}

	// Poll GET /v1/operations/{execOpID} until succeeded.
	opPath := "/v1/operations/" + url.PathEscape(execOpID)
	opDesc, _ := json.Marshal(map[string]any{
		"operation": "read_operation", "sandbox_id": sandboxID, "operation_id": execOpID, "attempt_id": execAttID, "fencing_token": fencing,
	})
	opCanon, _ := jcs.Transform(opDesc)
	opSum := sha256.Sum256(opCanon)
	opDigest := "sha256:" + hex.EncodeToString(opSum[:])
	pollDeadline := time.Now().Add(30 * time.Second)
	var opDone bool
	for time.Now().Before(pollDeadline) {
		pNow := time.Now().UTC().Truncate(time.Second)
		bTok, aCtx := signE2EAdmission(t, privKey, issuer, subject, audience, keyID, policyDigest, tenantID, workOrderID,
			"read_operation", sandboxID, execOpID, execAttID, fencing, pNow, pNow.Add(time.Minute),
			"urn:shell-echo:sandbox:descriptor:operation:v1", "rfc8785-full-document-v1", opDigest, http.MethodGet, opPath)
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, providerOrigin+opPath, nil)
		r.Header.Set("Authorization", "Bearer "+bTok)
		r.Header.Set("X-Sandbox-Admission-Context", aCtx)
		rs, err := httpClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := io.ReadAll(rs.Body)
		_ = rs.Body.Close()
		if rs.StatusCode == http.StatusOK {
			var op providerv1.Operation
			if json.Unmarshal(rb, &op) == nil && op.Status == providerv1.OperationSucceeded {
				opDone = true
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !opDone {
		t.Fatal("Provider exec operation did not succeed in time")
	}

	// Read GET /v1/operations/{execOpID}/exec-result and verify exit_code == 0 + workspace proof file!
	resPath := "/v1/operations/" + url.PathEscape(execOpID) + "/exec-result"
	resDesc, _ := json.Marshal(map[string]any{
		"operation": "read_result", "sandbox_id": sandboxID, "operation_id": execOpID, "attempt_id": execAttID, "fencing_token": fencing,
	})
	resCanon, _ := jcs.Transform(resDesc)
	resSum := sha256.Sum256(resCanon)
	resDigest := "sha256:" + hex.EncodeToString(resSum[:])
	rNow := time.Now().UTC().Truncate(time.Second)
	bTok, aCtx := signE2EAdmission(t, privKey, issuer, subject, audience, keyID, policyDigest, tenantID, workOrderID,
		"read_result", sandboxID, execOpID, execAttID, fencing, rNow, rNow.Add(time.Minute),
		"urn:shell-echo:sandbox:descriptor:exec-result:v1", "rfc8785-full-document-v1", resDigest, http.MethodGet, resPath)
	r, _ := http.NewRequestWithContext(ctx, http.MethodGet, providerOrigin+resPath, nil)
	r.Header.Set("Authorization", "Bearer "+bTok)
	r.Header.Set("X-Sandbox-Admission-Context", aCtx)
	rs, err := httpClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(rs.Body)
	_ = rs.Body.Close()
	if rs.StatusCode != http.StatusOK {
		t.Fatalf("GET exec result status=%d body=%s", rs.StatusCode, rb)
	}
	var execRes providerv1.ExecResult
	if err := json.Unmarshal(rb, &execRes); err != nil {
		t.Fatal(err)
	}
	if execRes.Status != providerv1.ExecCompleted || execRes.ExitCode == nil || *execRes.ExitCode != 0 {
		t.Fatalf("unexpected Provider exec result: %+v", execRes)
	}

	// Verify deterministic workspace artifact written inside the container!
	sbHash := sha256.Sum256([]byte(sandboxID))
	proofPath := filepath.Join(providerDataRoot, hex.EncodeToString(sbHash[:]), "workspace", "proof.txt")
	proofRaw, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatalf("read deterministic exec workspace proof (%s): %v", proofPath, err)
	}
	wantProof := "BATCH5-E2E-OK:" + wantUser + "\n"
	if string(proofRaw) != wantProof {
		t.Fatalf("workspace proof = %q, want %q", string(proofRaw), wantProof)
	}
}

func signE2EAdmission(
	t *testing.T,
	privKey ed25519.PrivateKey,
	issuer, subject, audience, keyID string,
	policyDigest, tenantID, workOrderID, operation, sandboxID, opID, attID string,
	fencing int64,
	now, deadline time.Time,
	reqContractID, reqDigestProfile, reqDigest, method, path string,
) (string, string) {
	t.Helper()
	decidedAt := now.UTC().Truncate(time.Second)
	expTime := deadline.UTC()
	if decidedAt.Add(time.Minute).Before(expTime) {
		expTime = decidedAt.Add(time.Minute)
	}
	expTime = expTime.Truncate(time.Second)
	adCtxDoc := map[string]any{
		"context_contract_id":        "urn:shell-echo:sandbox:admission-context:v1",
		"context_digest_profile":     "rfc8785-full-document-excluding-context-digest-v1",
		"controller_subject":         subject,
		"provider_revision_id":       productprovider.LockedProviderRevision,
		"provider_instance_audience": audience,
		"tenant_id":                  tenantID,
		"work_order_id":              workOrderID,
		"policy_digest":              policyDigest,
		"policy_decided_at":          decidedAt.Format(time.RFC3339),
		"operation":                  operation,
		"sandbox_id":                 sandboxID,
		"operation_id":               opID,
		"attempt_id":                 attID,
		"fencing_token":              fencing,
		"deadline_at":                deadline.UTC().Format(time.RFC3339),
		"request_contract_id":        reqContractID,
		"request_digest_profile":     reqDigestProfile,
		"request_digest":             reqDigest,
		"http_target":                map[string]any{"method": method, "path": path, "normalized_query": []string{}},
	}
	rawCtx, _ := json.Marshal(adCtxDoc)
	canonCtx, _ := jcs.Transform(rawCtx)
	ctxSum := sha256.Sum256(canonCtx)
	ctxDigest := "sha256:" + hex.EncodeToString(ctxSum[:])
	adCtxDoc["context_digest"] = ctxDigest
	finalCtxJSON, _ := json.Marshal(adCtxDoc)

	jtiBytes := make([]byte, 18)
	_, _ = rand.Read(jtiBytes)
	claims := map[string]any{
		"jti":                              base64.RawURLEncoding.EncodeToString(jtiBytes),
		"iss":                              issuer,
		"sub":                              subject,
		"aud":                              audience,
		"iat":                              decidedAt.Unix(),
		"nbf":                              decidedAt.Unix(),
		"exp":                              expTime.Unix(),
		"operation":                        operation,
		"provider_revision_id":             productprovider.LockedProviderRevision,
		"sandbox_id":                       sandboxID,
		"operation_id":                     opID,
		"attempt_id":                       attID,
		"fencing_token":                    fencing,
		"tenant_id":                        tenantID,
		"work_order_id":                    workOrderID,
		"policy_digest":                    policyDigest,
		"policy_decided_at":                decidedAt.Format(time.RFC3339),
		"request_contract_id":              reqContractID,
		"request_digest_profile":           reqDigestProfile,
		"request_digest":                   reqDigest,
		"deadline_at":                      deadline.UTC().Format(time.RFC3339),
		"admission_context_contract_id":    "urn:shell-echo:sandbox:admission-context:v1",
		"admission_context_digest_profile": "rfc8785-full-document-excluding-context-digest-v1",
		"admission_context_digest":         ctxDigest,
	}
	headerJSON, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": keyID, "typ": "agent-sandbox-operation-admission+jwt"})
	claimsJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := ed25519.Sign(privKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), base64.RawURLEncoding.EncodeToString(finalCtxJSON)
}
