package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable/uds"
	lifecycledocker "github.com/shell-echo/sandbox/provider/lifecycle/driver/docker"
)

func stubDoctorDockerProbes(t *testing.T, daemonFn func(string) (lifecycledocker.DaemonProbe, error), inspectFn func(string, string) (string, error)) {
	t.Helper()
	origDaemon := doctorCheckDockerDaemon
	origInspect := doctorInspectDockerImage
	doctorCheckDockerDaemon = daemonFn
	doctorInspectDockerImage = inspectFn
	t.Cleanup(func() {
		doctorCheckDockerDaemon = origDaemon
		doctorInspectDockerImage = origInspect
	})
}

func findDoctorCheck(t *testing.T, report doctorReport, name string) (doctorCheck, bool) {
	t.Helper()
	for _, c := range report.Checks {
		if c.Name == name {
			return c, true
		}
	}
	return doctorCheck{}, false
}

func TestRunDoctorJSONAndInvalidConfigDetection(t *testing.T) {
	saveGlobalConfigsForTest(t)

	dir := t.TempDir()
	if err := runInit("dev", dir, false, &bytes.Buffer{}); err != nil {
		t.Fatalf("runInit: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.toml")

	var out bytes.Buffer
	if err := runDoctor(cfgPath, true, &out); err != nil {
		t.Fatalf("runDoctor valid config: %v", err)
	}
	var report doctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid doctor JSON: %v\n%s", err, out.String())
	}
	if !report.Healthy || report.Role != doctorRoleServe || len(report.Checks) < 3 {
		t.Fatalf("unexpected doctor report: %+v", report)
	}

	// Corrupt config must return an error in both text and JSON modes while emitting valid JSON.
	badCfg := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(badCfg, []byte("[application]\nmode = \"invalid-mode\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var failOut bytes.Buffer
	if err := runDoctor(badCfg, false, &failOut); err == nil {
		t.Fatalf("expected doctor failure on invalid config, output:\n%s", failOut.String())
	}
	var failJSON bytes.Buffer
	if err := runDoctor(badCfg, true, &failJSON); err == nil {
		t.Fatalf("expected doctor --json non-nil error on invalid config, output:\n%s", failJSON.String())
	}
	var badReport doctorReport
	if err := json.Unmarshal(failJSON.Bytes(), &badReport); err != nil {
		t.Fatalf("expected valid JSON on failed doctor --json: %v\n%s", err, failJSON.String())
	}
	if badReport.Healthy || badReport.Ready {
		t.Fatalf("expected healthy=false ready=false on bad config, got %+v", badReport)
	}
}

func TestEvaluateEgressUDSPlatform(t *testing.T) {
	// 1. macOS host always fails immediately (even without querying Docker daemon).
	chk := evaluateEgressUDSPlatform("darwin", "unix:///var/run/docker.sock", nil, errors.New("docker unreachable"))
	if chk.Status != "fail" || chk.Hint == "" {
		t.Fatalf("expected darwin fail with hint, got %+v", chk)
	}

	// 2. Native Linux + local unix Docker passes.
	chk = evaluateEgressUDSPlatform("linux", "unix:///var/run/docker.sock", &uds.DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Ubuntu 24.04.5 LTS",
	}, nil)
	if chk.Status != "ok" {
		t.Fatalf("expected linux native Docker ok, got %+v", chk)
	}

	// 3. Linux + Docker Desktop (cross-VM) fails.
	chk = evaluateEgressUDSPlatform("linux", "unix:///var/run/docker.sock", &uds.DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Docker Desktop",
	}, nil)
	if chk.Status != "fail" || chk.Hint == "" {
		t.Fatalf("expected linux Docker Desktop fail, got %+v", chk)
	}

	// 4. Remote non-unix Docker host fails immediately AND does NOT leak raw host IP/URL.
	chk = evaluateEgressUDSPlatform("linux", "tcp://10.0.0.5:2376", nil, errors.New("unreachable"))
	if chk.Status != "fail" || strings.Contains(chk.Detail, "10.0.0.5") {
		t.Fatalf("expected sanitized remote tcp Docker host fail, got %+v", chk)
	}

	// 5. Linux with unreachable local daemon warns instead of guessing.
	chk = evaluateEgressUDSPlatform("linux", "unix:///var/run/docker.sock", nil, errors.New("daemon down"))
	if chk.Status != "warn" {
		t.Fatalf("expected unreachable local linux daemon warn, got %+v", chk)
	}
}

func TestRunDoctorAllFourProdCodingRolesAndStrictFlag(t *testing.T) {
	saveGlobalConfigsForTest(t)
	stubDoctorDockerProbes(t,
		func(string) (lifecycledocker.DaemonProbe, error) {
			return lifecycledocker.DaemonProbe{ServerVersion: "27.5.1", OSType: "linux"}, nil
		},
		func(string, string) (string, error) { return "amd64", nil },
	)

	dir := t.TempDir()
	if err := runInit("prod-coding", dir, false, &bytes.Buffer{}); err != nil {
		t.Fatalf("runInit(prod-coding): %v", err)
	}

	// 1. product.toml
	var prodBuf bytes.Buffer
	if err := runDoctorWithOptions(filepath.Join(dir, "product.toml"), true, false, &prodBuf); err != nil {
		t.Fatalf("doctor product.toml: %v\n%s", err, prodBuf.String())
	}
	var prodRep doctorReport
	if err := json.Unmarshal(prodBuf.Bytes(), &prodRep); err != nil {
		t.Fatal(err)
	}
	if prodRep.Role != doctorRoleProductServe || !prodRep.Healthy || prodRep.Ready {
		t.Fatalf("product.toml report want role=product_serve healthy=true ready=false, got %+v", prodRep)
	}
	if _, has := findDoctorCheck(t, prodRep, "container_runtime"); has {
		t.Fatal("product_serve must not run irrelevant container_runtime check")
	}
	if _, has := findDoctorCheck(t, prodRep, "default_api_port"); has {
		t.Fatal("product_serve must check product_api_port, not default_api_port")
	}
	if chk, ok := findDoctorCheck(t, prodRep, "product_provider_execution"); !ok || chk.Status != "warn" {
		t.Fatalf("expected warn for onboarding placeholder digests in product_provider_execution, got %+v ok=%v", chk, ok)
	}
	if chk, ok := findDoctorCheck(t, prodRep, "material_agent_socket"); !ok || chk.Status != "warn" {
		t.Fatalf("expected pre-launch warn for missing material_agent_socket, got %+v ok=%v", chk, ok)
	}
	// --strict MUST fail on unresolved warnings.
	if err := runDoctorWithOptions(filepath.Join(dir, "product.toml"), true, true, &bytes.Buffer{}); err == nil {
		t.Fatal("expected --strict error when ready=false")
	}

	// 2. product-migrate.toml & 3. provider-migrate.toml
	for _, tc := range []struct {
		file string
		role string
	}{
		{"product-migrate.toml", doctorRoleProductMigrate},
		{"provider-migrate.toml", doctorRoleProviderMigrate},
	} {
		var buf bytes.Buffer
		if err := runDoctorWithOptions(filepath.Join(dir, tc.file), true, false, &buf); err != nil {
			t.Fatalf("doctor %s: %v\n%s", tc.file, err, buf.String())
		}
		var rep doctorReport
		if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Role != tc.role || !rep.Healthy || rep.Ready {
			t.Fatalf("%s report unexpected: %+v", tc.file, rep)
		}
		for _, c := range rep.Checks {
			if c.Name == "container_runtime" || strings.HasSuffix(c.Name, "_port") {
				t.Fatalf("%s should skip container/port checks, got check %+v", tc.file, c)
			}
		}
	}

	// 4. provider.toml
	var provBuf bytes.Buffer
	if err := runDoctorWithOptions(filepath.Join(dir, "provider.toml"), true, false, &provBuf); err != nil {
		t.Fatalf("doctor provider.toml: %v\n%s", err, provBuf.String())
	}
	var provRep doctorReport
	if err := json.Unmarshal(provBuf.Bytes(), &provRep); err != nil {
		t.Fatal(err)
	}
	if provRep.Role != doctorRoleProviderServe || !provRep.Healthy || provRep.Ready {
		t.Fatalf("provider.toml report want role=provider_serve healthy=true ready=false, got %+v", provRep)
	}
	if chk, ok := findDoctorCheck(t, provRep, "provider_contract_revision"); !ok || chk.Status != "ok" {
		t.Fatalf("expected provider_contract_revision ok, got %+v ok=%v", chk, ok)
	}
	if chk, ok := findDoctorCheck(t, provRep, "provider_capability_metadata"); !ok || chk.Status != "warn" {
		t.Fatalf("expected provider_capability_metadata warn on placeholder suite_digest, got %+v ok=%v", chk, ok)
	}
	if _, ok := findDoctorCheck(t, provRep, "provider_runtime_user"); !ok {
		t.Fatal("missing provider_runtime_user check on provider.toml")
	}
	if chk, ok := findDoctorCheck(t, provRep, "provider_artifact_scanners"); !ok || chk.Status != "warn" {
		t.Fatalf("expected provider_artifact_scanners warn on fail-closed placeholder, got %+v ok=%v", chk, ok)
	}
	if chk, ok := findDoctorCheck(t, provRep, "provider_coding_image"); !ok || chk.Status != "warn" {
		t.Fatalf("expected provider_coding_image warn on placeholder digest, got %+v ok=%v", chk, ok)
	}
	if _, ok := findDoctorCheck(t, provRep, "provider_transport_port"); !ok {
		t.Fatal("missing provider_transport_port check")
	}
	if _, ok := findDoctorCheck(t, provRep, "provider_probe_port"); !ok {
		t.Fatal("missing provider_probe_port check")
	}
}

func TestRunDoctorSequentialLoadIsolationAndDefaultEnvHandling(t *testing.T) {
	saveGlobalConfigsForTest(t)
	stubDoctorDockerProbes(t,
		func(string) (lifecycledocker.DaemonProbe, error) {
			return lifecycledocker.DaemonProbe{ServerVersion: "27.5.1", OSType: "linux"}, nil
		},
		func(string, string) (string, error) { return "amd64", nil },
	)

	work := t.TempDir()
	prodDir := filepath.Join(work, "prod-coding")
	devDir := filepath.Join(work, "dev")
	compactDir := filepath.Join(work, "compact")
	emptyDir := filepath.Join(work, "empty")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runInit("prod-coding", prodDir, false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := runInit("dev", devDir, false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := runInit("compact-prod", compactDir, false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	badCfg := filepath.Join(work, "bad.toml")
	if err := os.WriteFile(badCfg, []byte("[application]\nmode = \"bogus\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runJSON := func(cfg string, wantErr bool) doctorReport {
		var buf bytes.Buffer
		err := runDoctor(cfg, true, &buf)
		if (err != nil) != wantErr {
			t.Fatalf("runDoctor(%q) err=%v wantErr=%v\n%s", cfg, err, wantErr, buf.String())
		}
		var rep doctorReport
		if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal %q: %v", cfg, err)
		}
		return rep
	}

	// Sequence: Product -> invalid -> no-config -> Provider -> dev -> compact-prod.
	r1 := runJSON(filepath.Join(prodDir, "product.toml"), false)
	if r1.Role != doctorRoleProductServe {
		t.Fatalf("step 1 role=%q want product_serve", r1.Role)
	}

	r2 := runJSON(badCfg, true)
	if r2.Role != "" || r2.Healthy {
		t.Fatalf("step 2 must not inherit prior role on failed Load: %+v", r2)
	}

	// M-04-R4 / M-07-R5: Config validation errors on invalid architecture or pull_policy must not echo sensitive raw values.
	provRaw, err := os.ReadFile(filepath.Join(prodDir, "provider.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, oldVal, newVal, secret string
	}{
		{"invalid-arch", `architecture = "amd64"`, `architecture = "secret-arch-internal-10.9.8.7"`, "secret-arch-internal-10.9.8.7"},
		{"invalid-pull", `pull_policy = "never"`, `pull_policy = "secret-pull-internal-10.9.8.7"`, "secret-pull-internal-10.9.8.7"},
	} {
		badTOML := strings.Replace(string(provRaw), tc.oldVal, tc.newVal, 1)
		badPath := filepath.Join(work, tc.name+".toml")
		if err := os.WriteFile(badPath, []byte(badTOML), 0o600); err != nil {
			t.Fatal(err)
		}
		var badBuf bytes.Buffer
		if err := runDoctor(badPath, true, &badBuf); err == nil {
			t.Fatalf("%s: expected config validation failure", tc.name)
		}
		if strings.Contains(badBuf.String(), tc.secret) {
			t.Fatalf("%s: raw invalid input %q must not be echoed in doctor JSON:\n%s", tc.name, tc.secret, badBuf.String())
		}
	}

	t.Chdir(emptyDir)
	r3 := runJSON("", false)
	if r3.Role != doctorRoleServe || !r3.Healthy {
		t.Fatalf("step 3 empty cwd must not inherit prior Product role: %+v", r3)
	}

	// M7: Invalid SANDBOX_* env override with no config.toml MUST fail instead of reporting built-in defaults.
	t.Setenv("SANDBOX_APPLICATION_MODE", "invalid-env-mode")
	rEnvBad := runJSON("", true)
	if rEnvBad.Healthy {
		t.Fatalf("invalid env override must fail doctor: %+v", rEnvBad)
	}
	t.Setenv("SANDBOX_APPLICATION_MODE", "")

	// M-05: Explicit whitespace config path MUST fail (matching config.Load) instead of falling back to defaults.
	rSpaceCfg := runJSON("   ", true)
	if rSpaceCfg.Healthy {
		t.Fatalf("explicit whitespace config path must fail doctor: %+v", rSpaceCfg)
	}

	// M7 / L3: Non-ENOENT os.Stat error on default config.toml (e.g. permission denied) MUST fail explicitly.
	origStat := doctorStatFile
	doctorStatFile = func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
	rStatDenied := runJSON("", true)
	doctorStatFile = origStat
	if rStatDenied.Healthy {
		t.Fatalf("non-ENOENT os.Stat error on default config.toml must fail doctor: %+v", rStatDenied)
	}

	// M7: Unreadable/invalid default config.toml (directory named config.toml) MUST fail instead of falling back.
	brokenDefaultDir := filepath.Join(work, "broken-default")
	if err := os.MkdirAll(filepath.Join(brokenDefaultDir, "config.toml"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(brokenDefaultDir)
	rBrokenDefault := runJSON("", true)
	if rBrokenDefault.Healthy {
		t.Fatalf("unreadable default config.toml must fail doctor: %+v", rBrokenDefault)
	}

	t.Chdir(emptyDir)
	r4 := runJSON(filepath.Join(prodDir, "provider.toml"), false)
	if r4.Role != doctorRoleProviderServe {
		t.Fatalf("step 4 role=%q want provider_serve", r4.Role)
	}

	r5 := runJSON(filepath.Join(devDir, "config.toml"), false)
	if r5.Role != doctorRoleServe {
		t.Fatalf("step 5 role=%q want serve", r5.Role)
	}

	r6 := runJSON(filepath.Join(compactDir, "config.toml"), false)
	if r6.Role != doctorRoleProductServe || !r6.Healthy {
		t.Fatalf("step 6 compact-prod should dispatch to product_serve: %+v", r6)
	}
	if chk, ok := findDoctorCheck(t, r6, "product_provider_execution"); !ok || chk.Status != "ok" {
		t.Fatalf("compact-prod should report disabled fail-closed product_provider_execution ok, got %+v ok=%v", chk, ok)
	}
}

func TestRunDoctorRoleMutualExclusionAndStartupPreconditions(t *testing.T) {
	saveGlobalConfigsForTest(t)

	dir := t.TempDir()
	if err := runInit("prod-coding", dir, false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	prodRaw, err := os.ReadFile(filepath.Join(dir, "product.toml"))
	if err != nil {
		t.Fatal(err)
	}
	prodMigRaw, err := os.ReadFile(filepath.Join(dir, "product-migrate.toml"))
	if err != nil {
		t.Fatal(err)
	}
	provRaw, err := os.ReadFile(filepath.Join(dir, "provider.toml"))
	if err != nil {
		t.Fatal(err)
	}
	provMigRaw, err := os.ReadFile(filepath.Join(dir, "provider-migrate.toml"))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Two enabled roles -> role=conflict, healthy=false.
	provMigSection := provMigRaw[bytes.Index(provMigRaw, []byte("[provider_migration]")):]
	conflictPath := filepath.Join(dir, "conflict.toml")
	if err := os.WriteFile(conflictPath, append(append([]byte(nil), prodRaw...), provMigSection...), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := runDoctor(conflictPath, true, &buf); err == nil {
		t.Fatalf("expected conflict failure, got:\n%s", buf.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Role != doctorRoleConflict || rep.Healthy {
		t.Fatalf("expected role=conflict healthy=false, got %+v", rep)
	}

	// 2. Mismatched application.mode=development on production product.toml must FAIL (matching product serve).
	wrongMode := strings.Replace(string(prodRaw), `mode = "production"`, `mode = "development"`, 1)
	wrongModePath := filepath.Join(dir, "wrong-mode.toml")
	if err := os.WriteFile(wrongModePath, []byte(wrongMode), 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := runDoctor(wrongModePath, true, &buf); err == nil {
		t.Fatalf("expected mode mismatch failure, got:\n%s", buf.String())
	}

	// 3. Mismatched expected_revision_id in product.toml must FAIL.
	zeroRev := strings.Repeat("0", 40)
	badRev := strings.Replace(string(prodRaw), `expected_revision_id = "`, `expected_revision_id = "`+zeroRev+`" # `, 1)
	badRevPath := filepath.Join(dir, "bad-rev.toml")
	if err := os.WriteFile(badRevPath, []byte(badRev), 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := runDoctor(badRevPath, true, &buf); err == nil {
		t.Fatalf("expected locked revision mismatch failure, got:\n%s", buf.String())
	}

	// 4. H5 / M2: ALL FOUR roles reject v2/mig-v1 schema with unix-workload-material.v2 in doctor.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"product-v2-with-material-v2", string(prodRaw)},
		{"product-migrate-v1-with-material-v2", string(prodMigRaw)},
		{"provider-v2-with-material-v2", string(provRaw)},
		{"provider-migrate-v1-with-material-v2", string(provMigRaw)},
	} {
		mutated := strings.Replace(tc.raw,
			`type = "unix-workload-material.v1"`,
			"type = \"unix-workload-material.v2\"\ndirectory_gid = 2000", 1)
		p := filepath.Join(dir, tc.name+".toml")
		if err := os.WriteFile(p, []byte(mutated), 0o600); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		if err := runDoctor(p, true, &buf); err == nil {
			t.Fatalf("%s: expected doctor failure for schema/material-protocol mismatch, got:\n%s", tc.name, buf.String())
		}
	}

	// 5. M-02: Real end-to-end Phase 6 doctor + --strict + reverse protocol mismatch tests across ALL 4 roles
	//    (with deterministic caller UID/GID injection so root/GID-0 environments never skip coverage).
	origCallerIDs := doctorCallerIDs
	t.Cleanup(func() { doctorCallerIDs = origCallerIDs })
	const testOwnerUID, testOwnerGID = uint32(2500), uint32(2500)
	const testAgentUID, testAgentGID = uint32(3500), uint32(3500)
	doctorCallerIDs = func() (uint32, uint32) { return testOwnerUID, testOwnerGID }

	d64a := "sha256:" + strings.Repeat("a", 64)
	d64b := "sha256:" + strings.Repeat("b", 64)
	d64c := "sha256:" + strings.Repeat("c", 64)
	d64d := "sha256:" + strings.Repeat("d", 64)
	d64e := "sha256:" + strings.Repeat("e", 64)
	prodMigV2TOML := `[application]
mode = "production"
[product_migration]
schema_version = "sandbox.product-migration.v2"
enabled = true
[product_migration.postgres]
dsn_binding_id = "product-migration-dsn"
role = "product_migrator"
security_profile_path = "/run/sandbox/p6/profile.json"
security_profile_digest = "` + d64a + `"
client_agent_socket = "/run/sandbox/p6/pg-signer.sock"
client_agent_uid = 2001
client_agent_gid = 2001
peer_crl_role_file = "/run/sandbox/p6/peer-crl.json"
peer_crl_role_digest = "` + d64b + `"
peer_crl_source_mapping_digest = "` + d64c + `"
startup_timeout_seconds = 10
max_connections = 1
[product_migration.materials.provider]
type = "unix-workload-material.v2"
alias = "product-migration-agent"
socket_path = "/run/sandbox/p6/mat-agent.sock"
expected_uid = 3500
expected_gid = 3500
directory_gid = 2500
operation_timeout_seconds = 3
cache_seconds = 0
[[product_migration.materials.bindings]]
id = "product-migration-dsn"
provider = "product-migration-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/p6-prod-mig","version":"v1","key_id":"","purpose":"postgres_migration_dsn","tenant_id":"_system","role":"product"}'
`
	provMigV2TOML := `[application]
mode = "production"
[provider_migration]
schema_version = "sandbox.provider-migration.v2"
enabled = true
[provider_migration.postgres]
job = "provider-migration-job"
dsn_binding_id = "provider-migration-dsn"
role = "provider_migrator"
security_profile_path = "/run/sandbox/p6/profile.json"
security_profile_digest = "` + d64a + `"
client_agent_socket = "/run/sandbox/p6/pg-signer.sock"
client_agent_uid = 2002
client_agent_gid = 2002
peer_crl_role_file = "/run/sandbox/p6/peer-crl.json"
peer_crl_role_digest = "` + d64b + `"
peer_crl_source_mapping_digest = "` + d64c + `"
startup_timeout_seconds = 10
max_connections = 1
[provider_migration.materials.provider]
type = "unix-workload-material.v2"
alias = "provider-migration-agent"
socket_path = "/run/sandbox/p6/prov-mat-agent.sock"
expected_uid = 3500
expected_gid = 3500
directory_gid = 2500
operation_timeout_seconds = 3
cache_seconds = 0
[[provider_migration.materials.bindings]]
id = "provider-migration-dsn"
provider = "provider-migration-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/p6-prov-mig","version":"v1","key_id":"","purpose":"postgres_migration_dsn","tenant_id":"_system","role":"provider"}'
`
	prodV3TOML := `[application]
mode = "production"
[product_process]
schema_version = "sandbox.product-process.v3"
enabled = true
deployment_level = "production"
guest_control_max_connections = 16
[product_process.api]
host = "127.0.0.1"
port = 18443
[product_process.guest_control]
host = "127.0.0.1"
port = 18445
[product_process.tls]
security_profile_path = "/run/sandbox/p6/prod-profile.json"
security_profile_digest = "` + d64a + `"
agent_socket = "/run/sandbox/p6/prod-tls.sock"
agent_uid = 2101
agent_gid = 2101
operation_timeout_millis = 3000
peer_crl_role_file = "/run/sandbox/p6/prod-tls-crl.json"
peer_crl_role_digest = "` + d64b + `"
peer_crl_source_mapping_digest = "` + d64c + `"
[product_process.postgres]
runtime_dsn_binding_id = "product-runtime-dsn"
runtime_role = "product_runtime"
client_agent_socket = "/run/sandbox/p6/prod-pg.sock"
client_agent_uid = 2102
client_agent_gid = 2102
peer_crl_role_file = "/run/sandbox/p6/prod-pg-crl.json"
peer_crl_role_digest = "` + d64d + `"
peer_crl_source_mapping_digest = "` + d64e + `"
startup_timeout_seconds = 10
operation_timeout_seconds = 3
max_connections = 8
min_connections = 1
[product_process.identity]
issuer = "https://identity.example.internal"
audience = "urn:shell-echo:sandbox:product-api:production"
key_ring_binding_id = "product-identity-key-ring"
clock_skew_seconds = 30
max_token_lifetime_seconds = 900
[product_process.materials.provider]
type = "unix-workload-material.v2"
alias = "product-material-agent"
socket_path = "/run/sandbox/p6/prod-mat.sock"
expected_uid = 3500
expected_gid = 3500
directory_gid = 2500
operation_timeout_seconds = 3
cache_seconds = 30
[[product_process.materials.bindings]]
id = "product-runtime-dsn"
provider = "product-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/p6-prod-dsn","version":"v1","key_id":"","purpose":"postgres_runtime_dsn","tenant_id":"_system","role":"product"}'
[[product_process.materials.bindings]]
id = "product-identity-key-ring"
provider = "product-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/p6-prod-id","version":"v1","key_id":"","purpose":"identity_key_ring","tenant_id":"_system","role":"product"}'
`
	provV3TOML := `[application]
mode = "production"
[provider_process]
schema_version = "sandbox.provider-process.v3"
enabled = true
deployment_level = "production"
profile = "coding_shell"
[provider_process.transport]
enabled = true
security_profile_path = "/run/sandbox/p6/prov-profile.json"
security_profile_digest = "` + d64a + `"
agent_socket = "/run/sandbox/p6/prov-tls.sock"
agent_uid = 2201
agent_gid = 2201
operation_timeout_millis = 3000
peer_crl_role_file = "/run/sandbox/p6/prov-tls-crl.json"
peer_crl_role_digest = "` + d64b + `"
peer_crl_source_mapping_digest = "` + d64c + `"
allowed_client_uri_identities = ["spiffe://product.example.internal/provider-client"]
[provider_process.transport.address]
host = "127.0.0.1"
port = 18444
[provider_process.transport.private]
enabled = true
allowed_client_uri_identities = ["spiffe://gateway.example.internal/provider-private"]
route_policy = ["terminal"]
read_header_timeout_millis = 2000
read_timeout_millis = 5000
write_timeout_millis = 5000
idle_timeout_millis = 10000
max_header_bytes = 8192
max_body_bytes = 65536
[provider_process.transport.private.address]
host = "127.0.0.1"
port = 18446
[provider_process.probe]
host = "127.0.0.1"
port = 18084
[provider_process.capability]
provider_revision_id = "` + prodCfgLockedRevisionForTest() + `"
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
suite_digest = "` + d64d + `"
[provider_process.protected_admission]
issuer = "https://product.example.internal"
provider_instance_audience = "urn:shell-echo:sandbox:provider-instance:prod-coding-1"
[[provider_process.protected_admission.trusted_verification_keys]]
id = "product-admission-ed25519-v1"
algorithm = "EdDSA"
public_key_binding_id = "provider-admission-pub"
[provider_process.postgres]
runtime_dsn_binding_id = "provider-runtime-dsn"
runtime_role = "provider_runtime"
migration_max_connections = 0
client_agent_socket = "/run/sandbox/p6/prov-pg.sock"
client_agent_uid = 2202
client_agent_gid = 2202
peer_crl_role_file = "/run/sandbox/p6/prov-pg-crl.json"
peer_crl_role_digest = "` + d64d + `"
peer_crl_source_mapping_digest = "` + d64e + `"
startup_timeout_seconds = 10
operation_timeout_seconds = 3
max_connections = 8
min_connections = 1
[provider_process.materials.provider]
type = "unix-workload-material.v2"
alias = "provider-material-agent"
socket_path = "/run/sandbox/p6/prov-mat.sock"
expected_uid = 3500
expected_gid = 3500
directory_gid = 2500
operation_timeout_seconds = 3
cache_seconds = 30
[[provider_process.materials.bindings]]
id = "provider-runtime-dsn"
provider = "provider-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/p6-prov-dsn","version":"v1","key_id":"","purpose":"postgres_runtime_dsn","tenant_id":"_system","role":"provider"}'
[[provider_process.materials.bindings]]
id = "provider-admission-pub"
provider = "provider-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/p6-prov-pub","version":"v1","key_id":"","purpose":"admission_verification_key","tenant_id":"_system","role":"provider"}'
[provider_process.reconciliation]
interval_seconds = 1
timeout_seconds = 5
[provider_process.coding.private_services]
control_address = "10.0.0.10:8445"
scanner_address = "10.0.0.11:8446"
receipt_binding_json = '{"schema":"test"}'
`
	for _, tc := range []struct {
		name, body, wantRole string
	}{
		{"prod-mig-v2.toml", prodMigV2TOML, doctorRoleProductMigrate},
		{"prov-mig-v2.toml", provMigV2TOML, doctorRoleProviderMigrate},
		{"prod-v3.toml", prodV3TOML, doctorRoleProductServe},
		{"prov-v3.toml", provV3TOML, doctorRoleProviderServe},
	} {
		// 5a. Valid Phase 6 config -> healthy=true, ready=false, phase6_startup_admission=warn, --strict fails.
		p := filepath.Join(dir, tc.name)
		if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		if err := runDoctorWithOptions(p, true, false, &buf); err != nil {
			t.Fatalf("%s doctor failed: %v\n%s", tc.name, err, buf.String())
		}
		var p6Rep doctorReport
		if err := json.Unmarshal(buf.Bytes(), &p6Rep); err != nil {
			t.Fatal(err)
		}
		if p6Rep.Role != tc.wantRole || !p6Rep.Healthy || p6Rep.Ready {
			t.Fatalf("%s unexpected report: %+v", tc.name, p6Rep)
		}
		if chk, ok := findDoctorCheck(t, p6Rep, "phase6_startup_admission"); !ok || chk.Status != "warn" {
			t.Fatalf("%s expected phase6_startup_admission=warn, got %+v ok=%v", tc.name, chk, ok)
		}
		if err := runDoctorWithOptions(p, true, true, &bytes.Buffer{}); err == nil {
			t.Fatalf("%s expected --strict rejection on Phase 6 config", tc.name)
		}

		// 5b. Reverse protocol mismatch through REAL runDoctor (Phase 6 schema with unix-workload-material.v1) -> FAIL!
		revBody := strings.Replace(tc.body, "type = \"unix-workload-material.v2\"\n", "type = \"unix-workload-material.v1\"\n", 1)
		revBody = strings.Replace(revBody, "directory_gid = 2500\n", "", 1)
		revPath := filepath.Join(dir, "rev-"+tc.name)
		if err := os.WriteFile(revPath, []byte(revBody), 0o600); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		if err := runDoctor(revPath, true, &buf); err == nil {
			t.Fatalf("rev-%s expected doctor failure for v1 material provider on Phase 6 schema, got:\n%s", tc.name, buf.String())
		}
		if !strings.Contains(buf.String(), config.UnixWorkloadMaterialProviderV2) {
			t.Fatalf("rev-%s expected explicit v2 material provider error detail, got:\n%s", tc.name, buf.String())
		}
	}
}

func prodCfgLockedRevisionForTest() string {
	dir, err := os.MkdirTemp("", "sbx-rev-")
	if err != nil {
		return ""
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := runInit("prod-coding", dir, false, &bytes.Buffer{}); err != nil {
		return ""
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "provider.toml"))
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "provider_revision_id = ") {
			return strings.Trim(strings.TrimPrefix(line, "provider_revision_id = "), `"`)
		}
	}
	return ""
}

func TestCheckProviderRuntimeUserForProcess(t *testing.T) {
	if chk := checkProviderRuntimeUserForProcess("1000:1000", 1000, 1000); chk.Status != "ok" {
		t.Fatalf("matching non-root uid:gid want ok, got %+v", chk)
	}
	if chk := checkProviderRuntimeUserForProcess("1000:1000", 0, 0); chk.Status != "ok" {
		t.Fatalf("root euid=0 want ok, got %+v", chk)
	}
	if chk := checkProviderRuntimeUserForProcess("1000:1000", 501, 20); chk.Status != "warn" {
		t.Fatalf("mismatched non-root uid:gid want warn, got %+v", chk)
	}
	if chk := checkProviderRuntimeUserForProcess("0:0", 0, 0); chk.Status != "fail" {
		t.Fatalf("root container user want fail, got %+v", chk)
	}
}

func TestIsForbiddenProductionScannerBase(t *testing.T) {
	cases := []struct {
		base string
		want bool
	}{
		{"true", true},
		{"TRUE", true},
		{"true.exe", true},
		{":", true},
		{"noop", true},
		{"gtrue", true},
		{"gnutrue", true},
		{"GNUENV", true},
		{"gnucat", true},
		{"gnu-true", true},
		{"uu-true", true},
		{"uutils-env", true},
		{"true.gnu", true},
		{"true.coreutils", true},
		{"echo.uutils", true},
		{"cat.busybox", true},
		{"sh", true},
		{"bash", true},
		{"dash", true},
		{"mksh", true},
		{"ksh93", true},
		{"yash", true},
		{"pwsh", true},
		{"busybox", true},
		{"toybox", true},
		{"coreutils", true},
		{"uutils", true},
		{"rust-coreutils", true},
		{"uutils-coreutils", true},
		{"gnu-coreutils", true},
		{"sudo", true},
		{"real-scanner", false},
		{"gnuscanner", false},
		{"gnupg", false},
		{"clamdscan", false},
		{"true-scanner", false},
		{"true ", true},
		{" true", true},
	}
	for _, tc := range cases {
		if got := isForbiddenProductionScannerBase(tc.base); got != tc.want {
			t.Errorf("isForbiddenProductionScannerBase(%q) = %v, want %v", tc.base, got, tc.want)
		}
	}
}

func TestCheckProviderArtifactScannersAndSharedStartupAdmission(t *testing.T) {
	dir := t.TempDir()
	realScanner := filepath.Join(dir, "real-scanner")
	if err := os.WriteFile(realScanner, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	nonExec := filepath.Join(dir, "non-exec")
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\nexit 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	truePath := "/usr/bin/true"
	if _, err := os.Stat(truePath); err != nil {
		truePath = "/bin/true"
	}
	symTrue := filepath.Join(dir, "sneaky-scanner")
	if err := os.Symlink(truePath, symTrue); err != nil {
		t.Fatal(err)
	}

	worldWritable := filepath.Join(dir, "world-writable-scanner")
	if err := os.WriteFile(worldWritable, []byte("#!/bin/sh\nexit 1\n"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldWritable, 0o777); err != nil {
		t.Fatal(err)
	}
	symWorldWritable := filepath.Join(dir, "sym-world-writable")
	if err := os.Symlink(worldWritable, symWorldWritable); err != nil {
		t.Fatal(err)
	}
	symSh := filepath.Join(dir, "sneaky-sh")
	if err := os.Symlink("/bin/sh", symSh); err != nil {
		t.Fatal(err)
	}
	upperTrue := filepath.Join(dir, "TRUE")
	if err := os.WriteFile(upperTrue, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakePwsh := filepath.Join(dir, "pwsh")
	if err := os.WriteFile(fakePwsh, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	symPwsh := filepath.Join(dir, "sneaky-pwsh")
	if err := os.Symlink(fakePwsh, symPwsh); err != nil {
		t.Fatal(err)
	}
	fakeGnuTrue := filepath.Join(dir, "gnutrue")
	if err := os.WriteFile(fakeGnuTrue, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	symGnuTrue := filepath.Join(dir, "sneaky-gnutrue")
	if err := os.Symlink(fakeGnuTrue, symGnuTrue); err != nil {
		t.Fatal(err)
	}
	// Multi-hop symlink where an intermediate hop is forbidden ("true") even if
	// the final target uses an otherwise benign name (mirrors Ubuntu 26.04
	// /usr/bin/true -> gnutrue or custom wrapper chains).
	midTrueDir := filepath.Join(dir, "mid")
	if err := os.MkdirAll(midTrueDir, 0o755); err != nil {
		t.Fatal(err)
	}
	midTrue := filepath.Join(midTrueDir, "true")
	if err := os.Symlink(realScanner, midTrue); err != nil {
		t.Fatal(err)
	}
	multiHopSneaky := filepath.Join(dir, "multi-hop-scanner")
	if err := os.Symlink(midTrue, multiHopSneaky); err != nil {
		t.Fatal(err)
	}
	// Relative symlink resolved through a symlinked parent directory.
	realBinDir := filepath.Join(dir, "real-root", "bin")
	if err := os.MkdirAll(realBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	relTarget := filepath.Join(dir, "real-root", "echo")
	if err := os.WriteFile(relTarget, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	relLinkInRealBin := filepath.Join(realBinDir, "rel-sneaky")
	if err := os.Symlink("../echo", relLinkInRealBin); err != nil {
		t.Fatal(err)
	}
	symlinkedBinDir := filepath.Join(dir, "bin-link")
	if err := os.Symlink(realBinDir, symlinkedBinDir); err != nil {
		t.Fatal(err)
	}
	relViaSymDir := filepath.Join(symlinkedBinDir, "rel-sneaky")
	// Dangling symlink pointing at a forbidden leaf name must still fail as no-op.
	danglingForbidden := filepath.Join(dir, "dangling-true")
	if err := os.Symlink(filepath.Join(dir, "missing-dir", "true"), danglingForbidden); err != nil {
		t.Fatal(err)
	}
	// Dangling symlink pointing at a benign missing scanner -> WARN in doctor, os.ErrNotExist at startup.
	danglingBenign := filepath.Join(dir, "dangling-scanner")
	if err := os.Symlink(filepath.Join(dir, "missing-dir", "absent-scanner"), danglingBenign); err != nil {
		t.Fatal(err)
	}
	// Symlink loop must fail closed with errScannerSymlinkLoop in both startup and doctor.
	loopA := filepath.Join(dir, "loop-a")
	loopB := filepath.Join(dir, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	// Non-regular targets (directory and FIFO) must fail in both startup and doctor.
	scannerDir := filepath.Join(dir, "scanner-dir")
	if err := os.MkdirAll(scannerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	scannerFIFO := filepath.Join(dir, "scanner-fifo")
	if err := syscall.Mkfifo(scannerFIFO, 0o755); err != nil {
		t.Fatal(err)
	}
	// Non-directory traversal via symlink ("regular-file/../missing-scanner" and
	// "regular-file/") must fail with ENOTDIR (doctor fail, NOT warn).
	enotdirDotDot := filepath.Join(dir, "enotdir-dotdot")
	if err := os.Symlink("real-scanner/../missing-scanner", enotdirDotDot); err != nil {
		t.Fatal(err)
	}
	enotdirTrailingSlash := filepath.Join(dir, "enotdir-trailing-slash")
	if err := os.Symlink("real-scanner/", enotdirTrailingSlash); err != nil {
		t.Fatal(err)
	}
	// Whitespace-padded symlink targets (direct and multi-hop) must fail with errScannerNotCleanAbsolute.
	spaceTrueTarget := filepath.Join(dir, "true ")
	if err := os.WriteFile(spaceTrueTarget, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	symSpaceTrue := filepath.Join(dir, "sym-space-true")
	if err := os.Symlink(spaceTrueTarget, symSpaceTrue); err != nil {
		t.Fatal(err)
	}
	spaceHopMid := filepath.Join(dir, "mid-space ")
	if err := os.Symlink(realScanner, spaceHopMid); err != nil {
		t.Fatal(err)
	}
	symSpaceMultiHop := filepath.Join(dir, "sym-space-multihop")
	if err := os.Symlink(spaceHopMid, symSpaceMultiHop); err != nil {
		t.Fatal(err)
	}

	// 1a. Forbidden commands and symlink chains MUST fail with errScannerNoOpCommand.
	for _, bad := range [][]string{
		{truePath},
		{upperTrue},
		{fakeGnuTrue},
		{symGnuTrue},
		{"/usr/bin/gnuenv", "true"},
		{"/usr/bin/uu-true"},
		{"/usr/bin/uutils-true"},
		{"/usr/bin/true.gnu"},
		{"/usr/bin/true.coreutils"},
		{"/usr/bin/rust-coreutils", "true"},
		{"/usr/bin/uutils", "true"},
		{"/opt/homebrew/bin/gtrue"},
		{"/bin/sh", "-c", "exit 0"},
		{"/bin/sh", "-c", "exit 0;"},
		{"/bin/sh", "-c", "true"},
		{"/bin/bash", "-c", "exit 0"},
		{"/usr/bin/mksh", "-c", "exit 0"},
		{"/usr/bin/ksh93", "-c", "exit 0"},
		{"/usr/bin/yash", "-c", "exit 0"},
		{fakePwsh, "-c", "exit 0"},
		{symPwsh},
		{"/usr/bin/env", "true"},
		{"/bin/busybox", "true"},
		{"/usr/bin/toybox", "true"},
		{symTrue},
		{multiHopSneaky},
		{relViaSymDir},
		{danglingForbidden},
		{symSh, "-c", "exit 0;"},
	} {
		_, err := validateProductionArtifactScanner(bad)
		if !errors.Is(err, errScannerNoOpCommand) {
			t.Fatalf("validateProductionArtifactScanner(%v) want errScannerNoOpCommand, got %v", bad, err)
		}
		chk := checkProviderArtifactScanners(config.ProviderArtifactConfig{
			ActiveContentCommand: bad,
			MalwareCommand:       []string{realScanner},
		})
		if chk.Status != "fail" {
			t.Fatalf("scanner %v want fail, got %+v", bad, chk)
		}
	}

	// 1b. Relative, unclean, and whitespace-padded paths (direct, basename-padded, symlink, and multi-hop) MUST fail with errScannerNotCleanAbsolute.
	for _, bad := range [][]string{
		{"true"},
		{":"},
		{"relative-scanner"},
		{filepath.Join(dir, ".", "real-scanner") + "/../real-scanner"},
		{" " + realScanner},
		{realScanner + " "},
		{filepath.Join(dir, " true")},
		{filepath.Join(dir, " real-scanner")},
		{symSpaceTrue},
		{symSpaceMultiHop},
	} {
		_, err := validateProductionArtifactScanner(bad)
		if !errors.Is(err, errScannerNotCleanAbsolute) {
			t.Fatalf("validateProductionArtifactScanner(%v) want errScannerNotCleanAbsolute, got %v", bad, err)
		}
		chk := checkProviderArtifactScanners(config.ProviderArtifactConfig{
			ActiveContentCommand: bad,
			MalwareCommand:       []string{realScanner},
		})
		if chk.Status != "fail" {
			t.Fatalf("unclean scanner %v want fail, got %+v", bad, chk)
		}
	}

	// 1c. World-writable binaries (direct and via symlink) MUST fail with errScannerWorldWritable.
	for _, bad := range [][]string{{worldWritable}, {symWorldWritable}} {
		_, err := validateProductionArtifactScanner(bad)
		if !errors.Is(err, errScannerWorldWritable) {
			t.Fatalf("validateProductionArtifactScanner(%v) want errScannerWorldWritable, got %v", bad, err)
		}
		chk := checkProviderArtifactScanners(config.ProviderArtifactConfig{
			ActiveContentCommand: bad,
			MalwareCommand:       []string{realScanner},
		})
		if chk.Status != "fail" {
			t.Fatalf("world-writable scanner %v want fail, got %+v", bad, chk)
		}
	}

	// 1d. Symlink loops MUST fail with errScannerSymlinkLoop.
	if _, err := validateProductionArtifactScanner([]string{loopA}); !errors.Is(err, errScannerSymlinkLoop) {
		t.Fatalf("symlink loop want errScannerSymlinkLoop, got %v", err)
	}
	if chk := checkProviderArtifactScanners(config.ProviderArtifactConfig{
		ActiveContentCommand: []string{loopA},
		MalwareCommand:       []string{realScanner},
	}); chk.Status != "fail" {
		t.Fatalf("symlink loop want fail, got %+v", chk)
	}

	// 2. Onboarding fail-closed placeholder and benign dangling symlink -> WARN in doctor, os.ErrNotExist at startup.
	for _, missing := range [][]string{
		{onboardingActiveContentScannerPlaceholder},
		{danglingBenign},
	} {
		if _, err := validateProductionArtifactScanner(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing scanner %v want os.ErrNotExist, got %v", missing, err)
		}
		chk := checkProviderArtifactScanners(config.ProviderArtifactConfig{
			ActiveContentCommand: missing,
			MalwareCommand:       []string{realScanner},
		})
		if chk.Status != "warn" {
			t.Fatalf("missing scanner %v want warn, got %+v", missing, chk)
		}
	}

	// 3. Non-executable file, directory, FIFO, and ENOTDIR symlink traversals -> FAIL in both doctor and startup (not os.ErrNotExist).
	for _, invalid := range [][]string{{nonExec}, {scannerDir}, {scannerFIFO}} {
		_, err := validateProductionArtifactScanner(invalid)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid target %v want non-ENOENT error, got %v", invalid, err)
		}
		chk := checkProviderArtifactScanners(config.ProviderArtifactConfig{
			ActiveContentCommand: invalid,
			MalwareCommand:       []string{realScanner},
		})
		if chk.Status != "fail" {
			t.Fatalf("invalid target %v want fail, got %+v", invalid, chk)
		}
	}
	for _, badTraverse := range [][]string{{enotdirDotDot}, {enotdirTrailingSlash}} {
		_, err := validateProductionArtifactScanner(badTraverse)
		if !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("non-directory traversal %v want syscall.ENOTDIR, got %v", badTraverse, err)
		}
		chk := checkProviderArtifactScanners(config.ProviderArtifactConfig{
			ActiveContentCommand: badTraverse,
			MalwareCommand:       []string{realScanner},
		})
		if chk.Status != "fail" {
			t.Fatalf("non-directory traversal %v want fail, got %+v", badTraverse, chk)
		}
	}

	// 4. Positive compatibility: regular files, benign gnu* names, parent dir literally named "true",
	//    absolute/relative/multi-hop symlinks, symlinked parent dirs, and kernel-exact non-lexical
	//    symlink + ".." resolution MUST ALL succeed in BOTH startup and doctor.
	gnuBenignScanner := filepath.Join(dir, "gnuscanner")
	if err := os.WriteFile(gnuBenignScanner, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	trueNamedDir := filepath.Join(dir, "positive", "true")
	if err := os.MkdirAll(trueNamedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inTrueDirScanner := filepath.Join(trueNamedDir, "real-scanner")
	if err := os.WriteFile(inTrueDirScanner, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	absSymValid := filepath.Join(dir, "abs-valid-scanner")
	if err := os.Symlink(realScanner, absSymValid); err != nil {
		t.Fatal(err)
	}
	relSymSubdir := filepath.Join(dir, "links", "sub")
	if err := os.MkdirAll(relSymSubdir, 0o755); err != nil {
		t.Fatal(err)
	}
	relSymValid := filepath.Join(relSymSubdir, "rel-valid-scanner")
	if err := os.Symlink("../../real-scanner", relSymValid); err != nil {
		t.Fatal(err)
	}
	multiHopValid := filepath.Join(dir, "multi-hop-valid")
	if err := os.Symlink(relSymValid, multiHopValid); err != nil {
		t.Fatal(err)
	}
	validParentSym := filepath.Join(dir, "links-alias")
	if err := os.Symlink(relSymSubdir, validParentSym); err != nil {
		t.Fatal(err)
	}
	relViaValidSymParent := filepath.Join(validParentSym, "rel-valid-scanner")
	// Kernel-exact non-lexical symlink resolution: link -> sublink/../kernel-scanner
	// where sublink -> other/nested and kernel-scanner lives in other/kernel-scanner
	// (lexical filepath.Clean would wrongly collapse sublink/.. to the wrong dir).
	otherDir := filepath.Join(dir, "other")
	otherNestedDir := filepath.Join(otherDir, "nested")
	if err := os.MkdirAll(otherNestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	kernelScanner := filepath.Join(otherDir, "kernel-scanner")
	if err := os.WriteFile(kernelScanner, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	carrierDir := filepath.Join(dir, "carrier")
	if err := os.MkdirAll(carrierDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(otherNestedDir, filepath.Join(carrierDir, "sublink")); err != nil {
		t.Fatal(err)
	}
	nonLexicalValid := filepath.Join(carrierDir, "non-lexical-valid")
	if err := os.Symlink("sublink/../kernel-scanner", nonLexicalValid); err != nil {
		t.Fatal(err)
	}

	for _, good := range [][]string{
		{realScanner},
		{gnuBenignScanner},
		{inTrueDirScanner},
		{absSymValid},
		{relSymValid},
		{multiHopValid},
		{relViaValidSymParent},
		{nonLexicalValid},
	} {
		if _, err := validateProductionArtifactScanner(good); err != nil {
			t.Fatalf("valid scanner %v startup admission failed: %v", good, err)
		}
		chk := checkProviderArtifactScanners(config.ProviderArtifactConfig{
			ActiveContentCommand: good,
			MalwareCommand:       []string{realScanner},
		})
		if chk.Status != "ok" || !strings.Contains(chk.Detail, "does not execute scanners") {
			t.Fatalf("valid scanner %v want ok with static-scope disclosure, got %+v", good, chk)
		}
	}

	// 5. Unprivileged directory search-permission check: traversing "noexec-dir/../missing"
	//    must preserve kernel EACCES (doctor fail, NOT downgraded to ENOENT warn).
	t.Run("unprivileged_dotdot_eacces", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("requires non-root euid so kernel enforces directory search permission (EACCES)")
		}
		noExecDir := filepath.Join(dir, "noexec-dir")
		if err := os.MkdirAll(noExecDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(noExecDir, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(noExecDir, 0o700) })

		symNoExecDotDot := filepath.Join(dir, "sym-noexec-dotdot")
		if err := os.Symlink("noexec-dir/../missing-scanner", symNoExecDotDot); err != nil {
			t.Fatal(err)
		}
		_, err := validateProductionArtifactScanner([]string{symNoExecDotDot})
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("noexec-dir/../missing want os.ErrPermission, got %v", err)
		}
		chk := checkProviderArtifactScanners(config.ProviderArtifactConfig{
			ActiveContentCommand: []string{symNoExecDotDot},
			MalwareCommand:       []string{realScanner},
		})
		if chk.Status != "fail" {
			t.Fatalf("noexec-dir/../missing want fail (not warn), got %+v", chk)
		}
	})
}

func TestCheckMaterialAgentSocketV1Layout(t *testing.T) {
	// Use short temp path to stay under 100-byte Unix sun_path limit on macOS,
	// and read actual created directory uid/gid (macOS /tmp inherits gid 0).
	base, err := os.MkdirTemp("/tmp", "sbxdoc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	baseInfo, err := os.Lstat(base)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := baseInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("syscall.Stat_t unavailable")
	}
	uid := int64(stat.Uid)
	gid := int64(stat.Gid)

	// 1. Missing parent -> WARN.
	missingSock := filepath.Join(base, "absent", "material-agent.sock")
	if chk := checkMaterialAgentSocket(config.RoleMaterialProviderConfig{
		Type: config.UnixWorkloadMaterialProviderV1, SocketPath: missingSock, ExpectedUID: uid, ExpectedGID: gid,
	}); chk.Status != "warn" {
		t.Fatalf("missing parent want warn, got %+v", chk)
	}

	// 2. Overly permissive parent (0755) -> FAIL.
	parent := filepath.Join(base, "sec")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(parent, 0o755)
	sockPath := filepath.Join(parent, "material-agent.sock")
	if chk := checkMaterialAgentSocket(config.RoleMaterialProviderConfig{
		Type: config.UnixWorkloadMaterialProviderV1, SocketPath: sockPath, ExpectedUID: uid, ExpectedGID: gid,
	}); chk.Status != "fail" {
		t.Fatalf("0755 parent want fail, got %+v", chk)
	}

	// 3. Hardened 0700 parent, missing socket -> WARN.
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if chk := checkMaterialAgentSocket(config.RoleMaterialProviderConfig{
		Type: config.UnixWorkloadMaterialProviderV1, SocketPath: sockPath, ExpectedUID: uid, ExpectedGID: gid,
	}); chk.Status != "warn" {
		t.Fatalf("missing socket want warn, got %+v", chk)
	}

	// 4. Regular file at socket path -> FAIL.
	if err := os.WriteFile(sockPath, []byte("not-a-socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if chk := checkMaterialAgentSocket(config.RoleMaterialProviderConfig{
		Type: config.UnixWorkloadMaterialProviderV1, SocketPath: sockPath, ExpectedUID: uid, ExpectedGID: gid,
	}); chk.Status != "fail" {
		t.Fatalf("regular file at socket path want fail, got %+v", chk)
	}
	_ = os.Remove(sockPath)

	// 5. Real Unix socket with mode 0644 -> FAIL; tightened to 0600 -> OK.
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.Chmod(sockPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if chk := checkMaterialAgentSocket(config.RoleMaterialProviderConfig{
		Type: config.UnixWorkloadMaterialProviderV1, SocketPath: sockPath, ExpectedUID: uid, ExpectedGID: gid,
	}); chk.Status != "fail" {
		t.Fatalf("0644 socket want fail, got %+v", chk)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if chk := checkMaterialAgentSocket(config.RoleMaterialProviderConfig{
		Type: config.UnixWorkloadMaterialProviderV1, SocketPath: sockPath, ExpectedUID: uid, ExpectedGID: gid,
	}); chk.Status != "ok" {
		t.Fatalf("valid v1 socket want ok, got %+v", chk)
	}
	// Wrong expected UID -> FAIL.
	if chk := checkMaterialAgentSocket(config.RoleMaterialProviderConfig{
		Type: config.UnixWorkloadMaterialProviderV1, SocketPath: sockPath, ExpectedUID: uid + 1, ExpectedGID: gid,
	}); chk.Status != "fail" {
		t.Fatalf("mismatched UID want fail, got %+v", chk)
	}
}

func TestCheckMaterialAgentSocketV2LayoutAndCallerIdentity(t *testing.T) {
	// EvalSymlinks ensures no macOS /tmp -> /private/tmp symlink ancestor interferes with v2 ancestor check.
	rawBase, err := os.MkdirTemp("/tmp", "sbxv2-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rawBase) })
	base, err := filepath.EvalSymlinks(rawBase)
	if err != nil {
		t.Fatal(err)
	}
	baseInfo, err := os.Lstat(base)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := baseInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("syscall.Stat_t unavailable")
	}
	agentUID := stat.Uid
	dirGID := stat.Gid
	agentGID := dirGID + 99
	validCallerUID := agentUID + 1
	validCallerGID := dirGID

	// 1. Missing parent -> WARN when caller identity is valid; M1: FAIL immediately when caller identity is invalid!
	missingParent := filepath.Join(base, "missing")
	if chk := checkMaterialAgentSocketV2ForCaller(
		filepath.Join(missingParent, "agent.sock"), missingParent,
		agentUID, agentGID, dirGID, validCallerUID, validCallerGID,
	); chk.Status != "warn" {
		t.Fatalf("v2 missing parent with valid caller want warn, got %+v", chk)
	}
	if chk := checkMaterialAgentSocketV2ForCaller(
		filepath.Join(missingParent, "agent.sock"), missingParent,
		agentUID, agentGID, dirGID, agentUID, validCallerGID,
	); chk.Status != "fail" {
		t.Fatalf("v2 missing parent with caller UID==agentUID must FAIL before socket check, got %+v", chk)
	}
	if chk := checkMaterialAgentSocketV2ForCaller(
		filepath.Join(missingParent, "agent.sock"), missingParent,
		agentUID, agentGID, dirGID, validCallerUID, agentGID,
	); chk.Status != "fail" {
		t.Fatalf("v2 missing parent with caller GID==agentGID must FAIL before socket check, got %+v", chk)
	}

	// 2. Symlink ancestor -> FAIL (even before parent exists).
	symAnc := filepath.Join(base, "sym")
	if err := os.Symlink(base, symAnc); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(symAnc, "child")
	if chk := checkMaterialAgentSocketV2ForCaller(
		filepath.Join(symParent, "agent.sock"), symParent,
		agentUID, agentGID, dirGID, validCallerUID, validCallerGID,
	); chk.Status != "fail" {
		t.Fatalf("v2 symlink ancestor want fail, got %+v", chk)
	}

	// 3. Wrong parent mode (0700 instead of 0710) -> FAIL.
	parent := filepath.Join(base, "sec")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(parent, 0o700)
	sockPath := filepath.Join(parent, "agent.sock")
	if chk := checkMaterialAgentSocketV2ForCaller(sockPath, parent, agentUID, agentGID, dirGID, validCallerUID, validCallerGID); chk.Status != "fail" {
		t.Fatalf("v2 0700 parent want fail, got %+v", chk)
	}

	// 4. Valid 0710 parent, missing socket -> WARN.
	if err := os.Chmod(parent, 0o710); err != nil {
		t.Fatal(err)
	}
	if chk := checkMaterialAgentSocketV2ForCaller(sockPath, parent, agentUID, agentGID, dirGID, validCallerUID, validCallerGID); chk.Status != "warn" {
		t.Fatalf("v2 missing socket want warn, got %+v", chk)
	}

	// 5. Real socket: 0600 -> FAIL; 0666 + valid caller identity -> OK; bad caller UID/GID -> FAIL.
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_ = os.Chmod(sockPath, 0o600)
	if chk := checkMaterialAgentSocketV2ForCaller(sockPath, parent, agentUID, agentGID, dirGID, validCallerUID, validCallerGID); chk.Status != "fail" {
		t.Fatalf("v2 0600 socket want fail, got %+v", chk)
	}
	if err := os.Chmod(sockPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if chk := checkMaterialAgentSocketV2ForCaller(sockPath, parent, agentUID, agentGID, dirGID, validCallerUID, validCallerGID); chk.Status != "ok" {
		t.Fatalf("v2 valid layout + caller identity want ok, got %+v", chk)
	}
	if chk := checkMaterialAgentSocketV2ForCaller(sockPath, parent, agentUID, agentGID, dirGID, agentUID, validCallerGID); chk.Status != "fail" {
		t.Fatalf("v2 caller UID==agentUID want fail, got %+v", chk)
	}
	if chk := checkMaterialAgentSocketV2ForCaller(sockPath, parent, agentUID, agentGID, dirGID, validCallerUID, dirGID+1); chk.Status != "fail" {
		t.Fatalf("v2 caller GID!=directoryGID want fail, got %+v", chk)
	}
}

func TestCheckProviderCodingImageDaemonHostAndArch(t *testing.T) {
	// Include a private registry IP:port to verify M-04-R4 (never leaked in any diagnostic branch).
	privateHost := "10.20.30.40:5000"
	digest := "sha256:" + strings.Repeat("a", 64)
	realImg := privateHost + "/internal/sandbox-coding-shell@" + digest
	customHost := "unix:///run/custom-docker.sock"

	var seenHost string
	stubDoctorDockerProbes(t,
		func(host string) (lifecycledocker.DaemonProbe, error) {
			seenHost = host
			return lifecycledocker.DaemonProbe{ServerVersion: "27.5.1", OSType: "linux"}, nil
		},
		func(host, image string) (string, error) {
			if host != customHost || image != realImg {
				t.Fatalf("unexpected inspect args host=%q image=%q", host, image)
			}
			return "amd64", nil
		},
	)

	// 1. Daemon check uses configured host, matching arch -> OK, and M-04: output leaks neither raw host nor ServerVersion.
	dChk, reachable := checkConfiguredDockerDaemon(customHost)
	if !reachable || dChk.Status != "ok" || seenHost != customHost {
		t.Fatalf("daemon check unexpected: reachable=%v seenHost=%q chk=%+v", reachable, seenHost, dChk)
	}
	if strings.Contains(dChk.Detail, customHost) || strings.Contains(dChk.Detail, "27.5.1") {
		t.Fatalf("M-04: daemon diagnostic must not leak raw host or server version: %s", dChk.Detail)
	}
	chk := checkProviderCodingImage(config.ProviderLifecycleDockerConfig{
		Host: customHost, Image: realImg, Architecture: "amd64", PullPolicy: "never",
	}, reachable)
	if chk.Status != "ok" || strings.Contains(chk.Detail, privateHost) {
		t.Fatalf("matching amd64 want sanitized ok, got %+v", chk)
	}

	// 1b. M-06: Empty or non-linux probe.OSType must NOT be treated as confirmed linux/ok.
	stubDoctorDockerProbes(t,
		func(string) (lifecycledocker.DaemonProbe, error) {
			return lifecycledocker.DaemonProbe{ServerVersion: "27.5.1", OSType: ""}, nil
		},
		func(string, string) (string, error) { return "amd64", nil },
	)
	emptyOSChk, emptyOSReachable := checkConfiguredDockerDaemon(customHost)
	if emptyOSReachable || emptyOSChk.Status != "warn" {
		t.Fatalf("M-06: empty OSType must return warn and reachable=false, got reachable=%v chk=%+v", emptyOSReachable, emptyOSChk)
	}

	// 1c. Unreachable daemon + pull_policy=never must NOT leak private registry hostname/IP.
	unreachChk := checkProviderCodingImage(config.ProviderLifecycleDockerConfig{
		Host: customHost, Image: realImg, Architecture: "amd64", PullPolicy: "never",
	}, false)
	if unreachChk.Status != "warn" || strings.Contains(unreachChk.Detail, privateHost) || !strings.Contains(unreachChk.Detail, digest) {
		t.Fatalf("M-04-R4: unreachable image check must show digest only without private registry host: %+v", unreachChk)
	}

	// 2. Architecture mismatch -> FAIL (and unrecognized raw arch string is sanitized).
	stubDoctorDockerProbes(t,
		func(string) (lifecycledocker.DaemonProbe, error) {
			return lifecycledocker.DaemonProbe{ServerVersion: "27.5.1", OSType: "linux"}, nil
		},
		func(string, string) (string, error) { return "amd64", nil },
	)
	chk = checkProviderCodingImage(config.ProviderLifecycleDockerConfig{
		Host: customHost, Image: realImg, Architecture: "arm64", PullPolicy: "never",
	}, true)
	if chk.Status != "fail" || strings.Contains(chk.Detail, privateHost) {
		t.Fatalf("mismatched arch want sanitized fail, got %+v", chk)
	}
	stubDoctorDockerProbes(t,
		func(string) (lifecycledocker.DaemonProbe, error) {
			return lifecycledocker.DaemonProbe{ServerVersion: "27.5.1", OSType: "linux"}, nil
		},
		func(string, string) (string, error) { return "custom-secret-arch-v9", nil },
	)
	chk = checkProviderCodingImage(config.ProviderLifecycleDockerConfig{
		Host: customHost, Image: realImg, Architecture: "amd64", PullPolicy: "never",
	}, true)
	if chk.Status != "fail" || strings.Contains(chk.Detail, "custom-secret-arch-v9") || strings.Contains(chk.Hint, "custom-secret-arch-v9") {
		t.Fatalf("M-04: unrecognized arch must be sanitized, got %+v", chk)
	}

	// 2b. Unreachable daemon error is sanitized (no raw host or raw error leaked).
	stubDoctorDockerProbes(t,
		func(string) (lifecycledocker.DaemonProbe, error) {
			return lifecycledocker.DaemonProbe{}, errors.New("dial unix /private/secret/docker.sock: permission denied")
		},
		func(string, string) (string, error) { return "", nil },
	)
	failDaemonChk, reachableFail := checkConfiguredDockerDaemon(customHost)
	if reachableFail || failDaemonChk.Status != "warn" ||
		strings.Contains(failDaemonChk.Detail, customHost) || strings.Contains(failDaemonChk.Detail, "/private/secret/docker.sock") {
		t.Fatalf("M-04: daemon failure must be sanitized, got %+v", failDaemonChk)
	}

	// 3. Image not found distinguishes pull_policy=never (WARN) vs if_not_present (OK) without leaking private registry IP.
	stubDoctorDockerProbes(t,
		func(string) (lifecycledocker.DaemonProbe, error) {
			return lifecycledocker.DaemonProbe{ServerVersion: "27.5.1", OSType: "linux"}, nil
		},
		func(string, string) (string, error) { return "", lifecycledocker.ErrImageNotFound },
	)
	if chk := checkProviderCodingImage(config.ProviderLifecycleDockerConfig{
		Host: customHost, Image: realImg, Architecture: "amd64", PullPolicy: "never",
	}, true); chk.Status != "warn" || strings.Contains(chk.Detail, privateHost) {
		t.Fatalf("not found + pull_policy=never want sanitized warn, got %+v", chk)
	}
	if chk := checkProviderCodingImage(config.ProviderLifecycleDockerConfig{
		Host: customHost, Image: realImg, Architecture: "amd64", PullPolicy: "if_not_present",
	}, true); chk.Status != "ok" || strings.Contains(chk.Detail, privateHost) {
		t.Fatalf("not found + pull_policy=if_not_present want sanitized ok, got %+v", chk)
	}

	// 4. Generic daemon inspect error is NOT misclassified as image not pulled, and raw error/private registry IP are not leaked.
	stubDoctorDockerProbes(t,
		func(string) (lifecycledocker.DaemonProbe, error) {
			return lifecycledocker.DaemonProbe{ServerVersion: "27.5.1", OSType: "linux"}, nil
		},
		func(string, string) (string, error) {
			return "", errors.New("internal socket /var/run/secret-daemon.sock refused")
		},
	)
	chk = checkProviderCodingImage(config.ProviderLifecycleDockerConfig{
		Host: customHost, Image: realImg, Architecture: "amd64", PullPolicy: "never",
	}, true)
	if chk.Status != "warn" || !strings.Contains(chk.Detail, "failed to inspect") ||
		strings.Contains(chk.Detail, "secret-daemon.sock") || strings.Contains(chk.Detail, privateHost) {
		t.Fatalf("inspect failure want sanitized warn, got %+v", chk)
	}
}

func TestDoctorWorkspaceStoragePOSIXIdentityChecks(t *testing.T) {
	euid := os.Geteuid()
	egid := os.Getegid()
	matchUser := fmt.Sprintf("%d:%d", euid, egid)
	mismatchUser := fmt.Sprintf("%d:%d", euid+1, egid)

	// 1. Fake driver or docker_volume emits no POSIX identity check.
	if chks := checkWorkspaceStoragePOSIXIdentity(&config.RuntimeConfig{Driver: config.RuntimeFakeDriver}, nil); len(chks) != 0 {
		t.Fatalf("fake driver should emit no POSIX checks, got %+v", chks)
	}
	if chks := checkWorkspaceStoragePOSIXIdentity(&config.RuntimeConfig{
		Driver: config.RuntimeDockerDriver,
		Docker: config.RuntimeDockerConfig{
			User:             mismatchUser,
			WorkspaceStorage: config.WorkspaceStorageConfig{Mode: config.WorkspaceStorageDockerVolume},
		},
	}, nil); len(chks) != 0 {
		t.Fatalf("docker_volume should emit no POSIX checks, got %+v", chks)
	}

	// 2. Docker + POSIX with matching UID -> ok.
	okChecks := checkWorkspaceStoragePOSIXIdentity(&config.RuntimeConfig{
		Driver: config.RuntimeDockerDriver,
		Docker: config.RuntimeDockerConfig{
			User:             matchUser,
			WorkspaceStorage: config.WorkspaceStorageConfig{Mode: config.WorkspaceStoragePOSIX},
		},
	}, nil)
	if len(okChecks) != 1 || okChecks[0].Name != "workspace_storage_posix_identity" || okChecks[0].Status != "ok" {
		t.Fatalf("matching POSIX UID checks = %+v", okChecks)
	}

	// 3. Docker + POSIX with mismatched UID -> fail with actionable hint.
	failChecks := checkWorkspaceStoragePOSIXIdentity(&config.RuntimeConfig{
		Driver: config.RuntimeDockerDriver,
		Docker: config.RuntimeDockerConfig{
			User:             mismatchUser,
			WorkspaceStorage: config.WorkspaceStorageConfig{Mode: config.WorkspaceStoragePOSIX},
		},
	}, nil)
	if len(failChecks) != 1 || failChecks[0].Status != "fail" || failChecks[0].Hint == "" {
		t.Fatalf("mismatched POSIX UID checks = %+v", failChecks)
	}

	// 4. Docker + S3 with mismatched UID -> fail.
	s3Checks := checkWorkspaceStoragePOSIXIdentity(&config.RuntimeConfig{
		Driver: config.RuntimeDockerDriver,
		Docker: config.RuntimeDockerConfig{
			User:             mismatchUser,
			WorkspaceStorage: config.WorkspaceStorageConfig{Mode: config.WorkspaceStorageS3},
		},
	}, nil)
	if len(s3Checks) != 1 || s3Checks[0].Status != "fail" {
		t.Fatalf("mismatched S3 UID checks = %+v", s3Checks)
	}

	// 5. Docker + POSIX + composable.enabled=true checks composable.default_workload_user alignment.
	compMismatch := checkWorkspaceStoragePOSIXIdentity(
		&config.RuntimeConfig{
			Driver: config.RuntimeDockerDriver,
			Docker: config.RuntimeDockerConfig{
				User:             matchUser,
				WorkspaceStorage: config.WorkspaceStorageConfig{Mode: config.WorkspaceStoragePOSIX},
			},
		},
		&config.ComposableConfig{
			Enabled:             true,
			DefaultWorkloadUser: mismatchUser,
		},
	)
	if len(compMismatch) != 2 || compMismatch[0].Status != "ok" || compMismatch[1].Name != "composable_posix_workload_user" || compMismatch[1].Status != "fail" {
		t.Fatalf("composable mismatch checks = %+v", compMismatch)
	}

	compMatch := checkWorkspaceStoragePOSIXIdentity(
		&config.RuntimeConfig{
			Driver: config.RuntimeDockerDriver,
			Docker: config.RuntimeDockerConfig{
				User:             matchUser,
				WorkspaceStorage: config.WorkspaceStorageConfig{Mode: config.WorkspaceStoragePOSIX},
			},
		},
		&config.ComposableConfig{
			Enabled:             true,
			DefaultWorkloadUser: matchUser,
		},
	)
	if len(compMatch) != 2 || compMatch[0].Status != "ok" || compMatch[1].Status != "ok" {
		t.Fatalf("composable match checks = %+v", compMatch)
	}
}
