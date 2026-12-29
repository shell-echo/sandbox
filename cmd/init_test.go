package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"errors"
	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/secretref"
	productprovider "github.com/shell-echo/sandbox/product/adapter/provider"
	artifactstaging "github.com/shell-echo/sandbox/provider/artifact/staging"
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

func saveGlobalConfigsForTest(t *testing.T) {
	t.Helper()
	origApp := config.Application
	origServer := config.Server
	origDeployment := config.Deployment
	origRuntime := config.Runtime
	origRepo := config.Repository
	origComposable := config.Composable
	origFleet := config.Fleet
	origProduct := config.ProductProcess
	origProductMig := config.ProductMigration
	origProvider := config.ProviderProcess
	origProviderMig := config.ProviderMigration
	t.Cleanup(func() {
		config.Application = origApp
		config.Server = origServer
		config.Deployment = origDeployment
		config.Runtime = origRuntime
		config.Repository = origRepo
		config.Composable = origComposable
		config.Fleet = origFleet
		config.ProductProcess = origProduct
		config.ProductMigration = origProductMig
		config.ProviderProcess = origProvider
		config.ProviderMigration = origProviderMig
	})
}

func TestRunInitProdCodingValidatesAllFourRolesAndCrossConfigConsistency(t *testing.T) {
	saveGlobalConfigsForTest(t)

	work := t.TempDir()
	// Include space and '$' to verify both TOML string escaping and Compose dotenv escaping.
	outDir := filepath.Join(work, "prod-$GATE space")
	var buf bytes.Buffer
	if err := runInit("prod-coding", outDir, false, &buf); err != nil {
		t.Fatalf("runInit(prod-coding): %v", err)
	}

	// L2 / L-02: Output with spaces and '$' must shell-quote copyable next-step paths cleanly.
	if !strings.Contains(buf.String(), "'"+filepath.Join(outDir, "product.toml")+"'") {
		t.Fatalf("expected shell-quoted product.toml path in next steps:\n%s", buf.String())
	}

	// Verify directory permissions.
	for _, spec := range []struct {
		rel  string
		mode os.FileMode
	}{
		{"secrets", 0o700},
		{"secrets/product", 0o700},
		{"secrets/product-migration", 0o700},
		{"secrets/provider", 0o700},
		{"secrets/provider-migration", 0o700},
		{"runtime", 0o700},
		{"runtime/provider-data", 0o700},
		{"runtime/provider-staging", 0o700},
	} {
		info, err := os.Lstat(filepath.Join(outDir, spec.rel))
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("dir %s invalid: err=%v info=%v", spec.rel, err, info)
		}
		if info.Mode().Perm() != spec.mode {
			t.Fatalf("dir %s mode=%04o want %04o", spec.rel, info.Mode().Perm(), spec.mode)
		}
	}

	// Verify file permissions.
	for _, name := range []string{"product.toml", "product-migrate.toml", "provider.toml", "provider-migrate.toml", ".env"} {
		info, err := os.Lstat(filepath.Join(outDir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("file %s invalid: err=%v info=%v", name, err, info)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("file %s mode=%04o want 0600", name, info.Mode().Perm())
		}
	}

	// Verify .env has no dummy password and independently verify ALL 10 keys round-trip
	// Compose dotenv decoding (without calling encodeComposeDotenvValue to build expected output).
	envRaw, err := os.ReadFile(filepath.Join(outDir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	envText := string(envRaw)
	if strings.Contains(envText, "POSTGRES_PASSWORD") || strings.Contains(envText, "replace-with-strong-password") {
		t.Fatalf(".env must not contain unused password placeholders:\n%s", envText)
	}
	parsedEnv := parseComposeDotenvForTest(t, envText)
	slashOut := filepath.ToSlash(outDir)
	wantEnv := map[string]string{
		"SANDBOX_PRODUCT_CONFIG":                 slashOut + "/product.toml",
		"SANDBOX_PRODUCT_MIGRATE_CONFIG":         slashOut + "/product-migrate.toml",
		"SANDBOX_PROVIDER_CONFIG":                slashOut + "/provider.toml",
		"SANDBOX_PROVIDER_MIGRATE_CONFIG":        slashOut + "/provider-migrate.toml",
		"SANDBOX_PRODUCT_SECRETS_DIR":            slashOut + "/secrets/product",
		"SANDBOX_PRODUCT_MIGRATION_SECRETS_DIR":  slashOut + "/secrets/product-migration",
		"SANDBOX_PROVIDER_SECRETS_DIR":           slashOut + "/secrets/provider",
		"SANDBOX_PROVIDER_MIGRATION_SECRETS_DIR": slashOut + "/secrets/provider-migration",
		"SANDBOX_PROVIDER_DATA_ROOT":             slashOut + "/runtime/provider-data",
		"SANDBOX_PROVIDER_STAGING_ROOT":          slashOut + "/runtime/provider-staging",
	}
	if len(parsedEnv) != len(wantEnv) {
		t.Fatalf(".env key count=%d want %d (got=%v)", len(parsedEnv), len(wantEnv), parsedEnv)
	}
	for k, want := range wantEnv {
		if got := parsedEnv[k]; got != want {
			t.Fatalf(".env[%s] decoded=%q want %q\nraw:\n%s", k, got, want, envText)
		}
	}
	if !strings.Contains(envText, "$$GATE") {
		t.Fatalf("expected literal '$$' Compose escaping in .env:\n%s", envText)
	}

	// Load and validate all 4 role configs independently.
	if err := config.Load(filepath.Join(outDir, "product.toml")); err != nil {
		t.Fatalf("load product.toml: %v", err)
	}
	if !config.ProductProcess.Enabled || config.ProductMigration.Enabled || config.ProviderProcess.Enabled || config.ProviderMigration.Enabled {
		t.Fatalf("product.toml must enable only product_process")
	}
	prodCfg := *config.ProductProcess

	if err := config.Load(filepath.Join(outDir, "product-migrate.toml")); err != nil {
		t.Fatalf("load product-migrate.toml: %v", err)
	}
	if config.ProductProcess.Enabled || !config.ProductMigration.Enabled || config.ProviderProcess.Enabled || config.ProviderMigration.Enabled {
		t.Fatalf("product-migrate.toml must enable only product_migration")
	}
	prodMigCfg := *config.ProductMigration

	if err := config.Load(filepath.Join(outDir, "provider.toml")); err != nil {
		t.Fatalf("load provider.toml: %v", err)
	}
	if config.ProductProcess.Enabled || config.ProductMigration.Enabled || !config.ProviderProcess.Enabled || config.ProviderMigration.Enabled {
		t.Fatalf("provider.toml must enable only provider_process")
	}
	provCfg := *config.ProviderProcess

	if err := config.Load(filepath.Join(outDir, "provider-migrate.toml")); err != nil {
		t.Fatalf("load provider-migrate.toml: %v", err)
	}
	if config.ProductProcess.Enabled || config.ProductMigration.Enabled || config.ProviderProcess.Enabled || !config.ProviderMigration.Enabled {
		t.Fatalf("provider-migrate.toml must enable only provider_migration")
	}
	provMigCfg := *config.ProviderMigration

	// Cross-config consistency assertions between Product and Provider.
	execCfg := prodCfg.ProviderExecution
	if !execCfg.Enabled {
		t.Fatal("product.toml must enable provider_execution")
	}
	if execCfg.Origin != "https://"+provCfg.Transport.Address.Addr() {
		t.Fatalf("origin mismatch: product=%q provider=https://%s", execCfg.Origin, provCfg.Transport.Address.Addr())
	}
	if execCfg.ExpectedServerName != provCfg.Transport.ExpectedServerName {
		t.Fatalf("server_name mismatch: product=%q provider=%q", execCfg.ExpectedServerName, provCfg.Transport.ExpectedServerName)
	}
	if !slices.Equal(provCfg.Transport.AllowedClientURIIdentities, []string{execCfg.Subject}) {
		t.Fatalf("client URI identity mismatch: provider=%v product=%q", provCfg.Transport.AllowedClientURIIdentities, execCfg.Subject)
	}
	if execCfg.Issuer != provCfg.ProtectedAdmission.Issuer {
		t.Fatalf("issuer mismatch: product=%q provider=%q", execCfg.Issuer, provCfg.ProtectedAdmission.Issuer)
	}
	if execCfg.Audience != provCfg.ProtectedAdmission.ProviderInstanceAudience {
		t.Fatalf("audience mismatch: product=%q provider=%q", execCfg.Audience, provCfg.ProtectedAdmission.ProviderInstanceAudience)
	}
	if len(provCfg.ProtectedAdmission.TrustedVerificationKeys) != 1 ||
		provCfg.ProtectedAdmission.TrustedVerificationKeys[0].ID != execCfg.KeyID ||
		provCfg.ProtectedAdmission.TrustedVerificationKeys[0].Algorithm != "EdDSA" {
		t.Fatalf("trusted verification key mismatch: %+v vs key_id=%q", provCfg.ProtectedAdmission.TrustedVerificationKeys, execCfg.KeyID)
	}
	if execCfg.ExpectedRevisionID != productprovider.LockedProviderRevision ||
		provCfg.Capability.ProviderRevisionID != productprovider.LockedProviderRevision ||
		execCfg.ExpectedTree != productprovider.LockedProviderTree {
		t.Fatalf("locked revision/tree mismatch: prod=(%s,%s) prov=%s", execCfg.ExpectedRevisionID, execCfg.ExpectedTree, provCfg.Capability.ProviderRevisionID)
	}
	if execCfg.CodingProfile.ImageReference != provCfg.Coding.Lifecycle.Image ||
		!strings.HasSuffix(provCfg.Coding.Lifecycle.Image, "@"+execCfg.CodingProfile.ImageDigest) {
		t.Fatalf("image mismatch: product=%q/%q provider=%q", execCfg.CodingProfile.ImageReference, execCfg.CodingProfile.ImageDigest, provCfg.Coding.Lifecycle.Image)
	}
	if execCfg.CodingProfile.Architecture != provCfg.Coding.Lifecycle.Architecture {
		t.Fatalf("architecture mismatch: product=%q provider=%q", execCfg.CodingProfile.Architecture, provCfg.Coding.Lifecycle.Architecture)
	}
	if execCfg.CodingProfile.CPUMillis*1_000_000 != provCfg.Coding.Lifecycle.NanoCPUs ||
		execCfg.CodingProfile.MemoryBytes != provCfg.Coding.Lifecycle.MemoryBytes ||
		execCfg.CodingProfile.PIDsLimit != provCfg.Coding.Lifecycle.PidsLimit {
		t.Fatalf("resource sizing mismatch: product=%+v provider=(cpu=%d,mem=%d,pids=%d)",
			execCfg.CodingProfile, provCfg.Coding.Lifecycle.NanoCPUs, provCfg.Coding.Lifecycle.MemoryBytes, provCfg.Coding.Lifecycle.PidsLimit)
	}
	if execCfg.CodingProfile.CPUMillis > provCfg.Capability.Limits.MaxCPUMillis ||
		execCfg.CodingProfile.MemoryBytes > provCfg.Capability.Limits.MaxMemoryBytes ||
		execCfg.CodingProfile.EphemeralBytes > provCfg.Capability.Limits.MaxEphemeralStorageBytes {
		t.Fatalf("product coding_profile exceeds provider capability limits")
	}
	if provCfg.Coding.Lifecycle.DataRoot != filepath.Join(outDir, "runtime", "provider-data") ||
		provCfg.Coding.Artifact.StagingRoot != filepath.Join(outDir, "runtime", "provider-staging") {
		t.Fatalf("provider runtime paths mismatch: data=%q staging=%q", provCfg.Coding.Lifecycle.DataRoot, provCfg.Coding.Artifact.StagingRoot)
	}

	// Verify scanner placeholders fail closed in artifact staging checker (never unconditional-pass `true`).
	if _, err := artifactstaging.NewCommandChecker(provCfg.Coding.Artifact.ActiveContentCommand); err == nil {
		t.Fatalf("expected fail-closed active_content_command placeholder to reject startup: %v", provCfg.Coding.Artifact.ActiveContentCommand)
	}
	if _, err := artifactstaging.NewCommandChecker(provCfg.Coding.Artifact.MalwareCommand); err == nil {
		t.Fatalf("expected fail-closed malware_command placeholder to reject startup: %v", provCfg.Coding.Artifact.MalwareCommand)
	}

	// Verify all 4 roles have isolated sockets and non-overlapping material reference URIs.
	sockets := map[string]struct{}{}
	for _, s := range []string{
		prodCfg.Materials.Provider.SocketPath,
		prodMigCfg.Materials.Provider.SocketPath,
		provCfg.Materials.Provider.SocketPath,
		provMigCfg.Materials.Provider.SocketPath,
	} {
		if _, dup := sockets[s]; dup {
			t.Fatalf("duplicate material agent socket path across roles: %q", s)
		}
		sockets[s] = struct{}{}
	}
	refs := map[string]string{}
	checkRefs := func(roleName string, role secretref.Role, m config.RoleMaterialsConfig) {
		decoded, err := m.DecodeBindings(role)
		if err != nil {
			t.Fatalf("decode %s bindings: %v", roleName, err)
		}
		for id, b := range decoded {
			ref := b.Reference.String()
			if prev, dup := refs[ref]; dup {
				t.Fatalf("material reference %q shared between %s and %s/%s", ref, prev, roleName, id)
			}
			refs[ref] = roleName + "/" + id
		}
	}
	checkRefs("product", secretref.RoleProduct, prodCfg.Materials)
	checkRefs("product-migrate", secretref.RoleProduct, prodMigCfg.Materials)
	checkRefs("provider", secretref.RoleProvider, provCfg.Materials)
	checkRefs("provider-migrate", secretref.RoleProvider, provMigCfg.Materials)
}

func TestRunInitOverwriteSafetyPermissionsAndSymlinkRefusal(t *testing.T) {
	// 1. Pre-check refuses partial overwrite if even one file already exists without --force.
	dir := t.TempDir()
	existing := filepath.Join(dir, "provider.toml")
	if err := os.WriteFile(existing, []byte("keep-me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runInit("prod-coding", dir, false, &bytes.Buffer{}); err == nil {
		t.Fatal("expected overwrite refusal when provider.toml already exists")
	}
	// None of the sibling files should have been created.
	for _, name := range []string{"product.toml", "product-migrate.toml", "provider-migrate.toml", ".env"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("expected %s not to be created on pre-check failure (err=%v)", name, err)
		}
	}

	// 2. --force tightens overly permissive existing files (0644 -> 0600) and directories (0755 -> 0700).
	looseSec := filepath.Join(dir, "secrets", "product")
	if err := os.MkdirAll(looseSec, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseSec, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runInit("prod-coding", dir, true, &bytes.Buffer{}); err != nil {
		t.Fatalf("runInit --force failed: %v", err)
	}
	info, err := os.Lstat(existing)
	if err != nil {
		t.Fatalf("stat provider.toml after --force: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected provider.toml tightened to 0600 after --force, got mode=%04o", info.Mode().Perm())
	}
	dirInfo, err := os.Lstat(looseSec)
	if err != nil {
		t.Fatalf("stat secrets/product after --force: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected secrets/product tightened to 0700 after --force, got mode=%04o", dirInfo.Mode().Perm())
	}

	// 3. Symlink file target is rejected even with --force.
	symDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symDir, "product.toml")); err != nil {
		t.Fatal(err)
	}
	if err := runInit("prod-coding", symDir, true, &bytes.Buffer{}); err == nil {
		t.Fatal("expected symlink target file rejection even with --force")
	}
	gotOutside, err := os.ReadFile(outside)
	if err != nil || string(gotOutside) != "untouched" {
		t.Fatalf("symlink target was modified: %q err=%v", gotOutside, err)
	}

	// 4. Symlink directory target is rejected even with --force.
	symDir2 := t.TempDir()
	outsideDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(symDir2, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(symDir2, "secrets", "provider")); err != nil {
		t.Fatal(err)
	}
	if err := runInit("prod-coding", symDir2, true, &bytes.Buffer{}); err == nil {
		t.Fatal("expected symlink target directory rejection even with --force")
	}

	// 5. Ancestor symlink traversal in --out path is rejected even with --force.
	ancestorBase := t.TempDir()
	realOutside := t.TempDir()
	symAncestor := filepath.Join(ancestorBase, "link-parent")
	if err := os.Symlink(realOutside, symAncestor); err != nil {
		t.Fatal(err)
	}
	if err := runInit("prod-coding", filepath.Join(symAncestor, "nested", "out"), true, &bytes.Buffer{}); err == nil {
		t.Fatal("expected ancestor symlink traversal rejection even with --force")
	}
	if entries, err := os.ReadDir(realOutside); err != nil || len(entries) != 0 {
		t.Fatalf("symlink ancestor target must remain untouched: err=%v entries=%v", err, entries)
	}

	// 6. Control characters (C0, DEL, C1 U+0080..U+009F) and invalid UTF-8 in --out are rejected before any mutation.
	for _, badPath := range []string{
		filepath.Join(t.TempDir(), "bad\x0bdir"),
		filepath.Join(t.TempDir(), "bad\x7fdir"),
		filepath.Join(t.TempDir(), "bad\u0085dir"),
		filepath.Join(t.TempDir(), "bad\u009fdir"),
		filepath.Join(t.TempDir(), "bad\xffutf8"),
	} {
		if err := runInit("prod-coding", badPath, false, &bytes.Buffer{}); err == nil {
			t.Fatalf("expected invalid control/UTF-8 path %q to be rejected", badPath)
		}
	}
	// Verify encodeTOMLBasicString escapes all TOML control characters cleanly.
	if got := encodeTOMLBasicString("a\x0bb\x7fc\t\"\\"); got != `"a\u000bb\u007fc\t\"\\"` {
		t.Fatalf("encodeTOMLBasicString unexpected: %s", got)
	}

	// 7. H2: Creating a new directory directly under macOS /tmp root alias (or Linux /tmp) must succeed cleanly.
	suffix, err := randomInitSuffix()
	if err != nil {
		t.Fatal(err)
	}
	aliasOut := filepath.Join("/tmp", "sbx-init-alias-"+suffix)
	t.Cleanup(func() { _ = os.RemoveAll(aliasOut) })
	if err := runInit("prod-coding", aliasOut, false, &bytes.Buffer{}); err != nil {
		t.Fatalf("runInit under /tmp root alias (%s) failed: %v", aliasOut, err)
	}
}

func TestWriteInitBundleForceRollbackOnNthRenameFailure(t *testing.T) {
	dir := t.TempDir()
	files := []initFileSpec{
		{name: "f1.toml", content: "new-1", mode: 0o600},
		{name: "f2.toml", content: "new-2", mode: 0o600},
		{name: "f3.toml", content: "new-3", mode: 0o600},
		{name: "f4.toml", content: "new-4", mode: 0o600},
	}
	// Seed existing files (f1..f3 exist with prior content; f4 is newly added in this batch).
	for _, seed := range []struct {
		name, body string
	}{
		{"f1.toml", "orig-1"},
		{"f2.toml", "orig-2"},
		{"f3.toml", "orig-3"},
	} {
		if err := os.WriteFile(filepath.Join(dir, seed.name), []byte(seed.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Seed a loose pre-existing secrets dir so we verify its mode is also restored on rollback.
	secDir := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(secDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dirs := []initDirSpec{
		{rel: "secrets", mode: 0o700},
		{rel: "newsub", mode: 0o700},
	}

	// Fail on the 3rd placement rename.
	origRename := initRootRename
	t.Cleanup(func() { initRootRename = origRename })
	placementCalls := 0
	initRootRename = func(r *os.Root, oldname, newname string) error {
		if strings.HasPrefix(oldname, ".sandbox-init-") && !strings.HasPrefix(oldname, ".sandbox-init-bak-") {
			placementCalls++
			if placementCalls == 3 {
				return errors.New("injected mid-batch rename failure")
			}
		}
		return origRename(r, oldname, newname)
	}

	if _, err := writeInitBundle(dir, dirs, files, true); err == nil {
		t.Fatal("expected injected rename failure")
	}

	// All 3 prior files MUST be restored intact, f4 must not exist, newsub must be removed,
	// secrets mode restored, and zero .sandbox-init-* temp/backup artifacts left behind.
	for _, seed := range []struct {
		name, body string
	}{
		{"f1.toml", "orig-1"},
		{"f2.toml", "orig-2"},
		{"f3.toml", "orig-3"},
	} {
		got, err := os.ReadFile(filepath.Join(dir, seed.name))
		if err != nil || string(got) != seed.body {
			t.Fatalf("file %s not rolled back: got=%q err=%v want %q", seed.name, got, err, seed.body)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "f4.toml")); !os.IsNotExist(err) {
		t.Fatalf("f4.toml should not exist after rollback (err=%v)", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "newsub")); !os.IsNotExist(err) {
		t.Fatalf("newly created directory newsub should be removed on rollback (err=%v)", err)
	}
	if info, err := os.Lstat(secDir); err != nil {
		t.Fatalf("stat pre-existing secrets dir after rollback: %v", err)
	} else if info.Mode().Perm() != 0o755 {
		t.Fatalf("pre-existing secrets dir mode should be restored to 0755 on rollback, got %04o", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sandbox-init-") {
			t.Fatalf("leftover temporary/backup file after rollback: %s", e.Name())
		}
	}
}

func TestWriteInitBundlePartialDirCreationBackupAndRestoreFailureRollback(t *testing.T) {
	// 1. H1 / H-02: Multi-level output directory creation inside FD-pinned anchorRoot failing on 2nd segment
	//    MUST roll back 1st created directory via anchorRoot.
	base := t.TempDir()
	nestedOut := filepath.Join(base, "lvl1", "lvl2")
	origRootMkdir := initRootMkdir
	t.Cleanup(func() { initRootMkdir = origRootMkdir })
	mkdirCalls := 0
	initRootMkdir = func(r *os.Root, name string, perm os.FileMode) error {
		mkdirCalls++
		if mkdirCalls == 2 {
			return errors.New("injected lvl2 mkdir failure")
		}
		return origRootMkdir(r, name, perm)
	}
	if _, err := writeInitBundle(nestedOut, []initDirSpec{{rel: "secrets", mode: 0o700}}, []initFileSpec{{name: "a.toml", content: "x", mode: 0o600}}, false); err == nil {
		t.Fatal("expected injected mkdir failure")
	}
	if _, err := os.Lstat(filepath.Join(base, "lvl1")); !os.IsNotExist(err) {
		t.Fatalf("expected lvl1 to be rolled back on lvl2 failure, err=%v", err)
	}
	initRootMkdir = origRootMkdir

	// 1b. H-02 / L-06-R5: If newly created outDir fails OpenRoot (scoped specifically to "anc1/anc2" AFTER anc1/anc2
	//     were created via anchorRoot), assert the hook triggered and all created ancestor segments roll back via anchorRoot.
	baseOpen := t.TempDir()
	nestedOpenOut := filepath.Join(baseOpen, "anc1", "anc2")
	origRootOpen := initRootOpen
	t.Cleanup(func() { initRootOpen = origRootOpen })
	openTriggered := false
	initRootOpen = func(r *os.Root, name string) (*os.Root, error) {
		if name == "anc1/anc2" {
			openTriggered = true
			if _, statErr := os.Lstat(filepath.Join(baseOpen, "anc1", "anc2")); statErr != nil {
				t.Fatalf("expected anc1/anc2 to exist before injected OpenRoot failure: %v", statErr)
			}
			return nil, errors.New("injected open root failure on newly created outDir")
		}
		return origRootOpen(r, name)
	}
	if _, err := writeInitBundle(nestedOpenOut, []initDirSpec{{rel: "secrets", mode: 0o700}}, []initFileSpec{{name: "a.toml", content: "x", mode: 0o600}}, false); err == nil {
		t.Fatal("expected injected OpenRoot failure")
	}
	if !openTriggered {
		t.Fatal("L-06-R5: injected OpenRoot hook for anc1/anc2 was never triggered")
	}
	if _, err := os.Lstat(filepath.Join(baseOpen, "anc1")); !os.IsNotExist(err) {
		t.Fatalf("expected anc1 to be rolled back via anchorRoot on OpenRoot failure, err=%v", err)
	}
	initRootOpen = origRootOpen

	// 1c. H-02-R4: Ancestor directory swapped between Lstat and OpenRoot during single-pass walk MUST be rejected via os.SameFile.
	swapBase := t.TempDir()
	victimDir := filepath.Join(swapBase, "victim")
	decoyDir := filepath.Join(swapBase, "decoy")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(decoyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	initRootOpen = func(r *os.Root, name string) (*os.Root, error) {
		if name == "victim" {
			// Simulate concurrent swap: open decoy instead of victim after victim was Lstat'd.
			return origRootOpen(r, "decoy")
		}
		return origRootOpen(r, name)
	}
	if _, err := resolveAndVerifyInitOutDir(filepath.Join(victimDir, "nested")); err == nil || !strings.Contains(err.Error(), "changed unexpectedly") {
		t.Fatalf("H-02-R4: expected ancestor identity swap rejection, got: %v", err)
	}
	initRootOpen = origRootOpen

	// 2. H1: Subdirectory partial creation failure inside outRoot MUST roll back first created parent subdir.
	subBase := t.TempDir()
	rootMkdirCalls := 0
	initRootMkdir = func(r *os.Root, name string, mode os.FileMode) error {
		rootMkdirCalls++
		if rootMkdirCalls == 2 {
			return errors.New("injected leaf subdir mkdir failure")
		}
		return origRootMkdir(r, name, mode)
	}
	if _, err := writeInitBundle(subBase, []initDirSpec{{rel: "secrets/product", mode: 0o700}}, []initFileSpec{{name: "a.toml", content: "x", mode: 0o600}}, false); err == nil {
		t.Fatal("expected injected root subdir mkdir failure")
	}
	if _, err := os.Lstat(filepath.Join(subBase, "secrets")); !os.IsNotExist(err) {
		t.Fatalf("expected secrets parent subdir to be rolled back when leaf subdir creation fails, err=%v", err)
	}
	initRootMkdir = origRootMkdir

	// 3. H1: Backup phase failure on 2nd file MUST restore 1st backup cleanly.
	bakDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(bakDir, "a.toml"), []byte("orig-a"), 0o600)
	_ = os.WriteFile(filepath.Join(bakDir, "b.toml"), []byte("orig-b"), 0o600)
	origRename := initRootRename
	t.Cleanup(func() { initRootRename = origRename })
	bakCalls := 0
	initRootRename = func(r *os.Root, oldname, newname string) error {
		if strings.HasPrefix(newname, ".sandbox-init-bak-") {
			bakCalls++
			if bakCalls == 2 {
				return errors.New("injected backup rename failure")
			}
		}
		return origRename(r, oldname, newname)
	}
	if _, err := writeInitBundle(bakDir, nil, []initFileSpec{
		{name: "a.toml", content: "new-a", mode: 0o600},
		{name: "b.toml", content: "new-b", mode: 0o600},
	}, true); err == nil {
		t.Fatal("expected backup rename failure")
	}
	if got, err := os.ReadFile(filepath.Join(bakDir, "a.toml")); err != nil || string(got) != "orig-a" {
		t.Fatalf("a.toml not restored after backup failure: got=%q err=%v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(bakDir, "b.toml")); err != nil || string(got) != "orig-b" {
		t.Fatalf("b.toml should remain intact: got=%q err=%v", got, err)
	}

	// 4. H1: Rollback restore failure MUST surface error AND preserve the unrecovered backup file path.
	restoreFailDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(restoreFailDir, "a.toml"), []byte("precious-a"), 0o600)
	_ = os.WriteFile(filepath.Join(restoreFailDir, "b.toml"), []byte("precious-b"), 0o600)
	initRootRename = func(r *os.Root, oldname, newname string) error {
		if strings.HasPrefix(oldname, ".sandbox-init-") && !strings.HasPrefix(oldname, ".sandbox-init-bak-") && newname == "b.toml" {
			return errors.New("injected placement failure on b.toml")
		}
		if strings.HasPrefix(oldname, ".sandbox-init-bak-") && newname == "a.toml" {
			return errors.New("injected restore failure on a.toml")
		}
		return origRename(r, oldname, newname)
	}
	_, err := writeInitBundle(restoreFailDir, nil, []initFileSpec{
		{name: "a.toml", content: "new-a", mode: 0o600},
		{name: "b.toml", content: "new-b", mode: 0o600},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "original preserved at") || !strings.Contains(err.Error(), ".sandbox-init-bak-") {
		t.Fatalf("expected surfaced restore failure preserving backup path, got: %v", err)
	}
	entries, err := os.ReadDir(restoreFailDir)
	if err != nil {
		t.Fatal(err)
	}
	foundPreserved := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sandbox-init-bak-") {
			raw, _ := os.ReadFile(filepath.Join(restoreFailDir, e.Name()))
			if string(raw) == "precious-a" {
				foundPreserved = true
			}
		}
	}
	if !foundPreserved {
		t.Fatal("expected unrecovered backup containing precious-a to be preserved on disk")
	}
	initRootRename = origRename

	// 5. M-01: Secondary cleanup failure (initRootRemove fails after primary placement error) MUST be joined
	//    into the returned error with the exact leftover file path.
	cleanupFailDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(cleanupFailDir, "a.toml"), []byte("orig-a"), 0o600)
	_ = os.WriteFile(filepath.Join(cleanupFailDir, "b.toml"), []byte("orig-b"), 0o600)
	origRootRemove := initRootRemove
	t.Cleanup(func() { initRootRemove = origRootRemove })
	initRootRename = func(r *os.Root, oldname, newname string) error {
		if strings.HasPrefix(oldname, ".sandbox-init-") && !strings.HasPrefix(oldname, ".sandbox-init-bak-") && newname == "b.toml" {
			return errors.New("injected placement error on b.toml")
		}
		return origRename(r, oldname, newname)
	}
	initRootRemove = func(r *os.Root, name string) error {
		if name == "a.toml" {
			return errors.New("injected cleanup remove error")
		}
		return origRootRemove(r, name)
	}
	_, err = writeInitBundle(cleanupFailDir, nil, []initFileSpec{
		{name: "a.toml", content: "new-a", mode: 0o600},
		{name: "b.toml", content: "new-b", mode: 0o600},
	}, true)
	initRootRename = origRename
	initRootRemove = origRootRemove
	if err == nil || !strings.Contains(err.Error(), "injected placement error") ||
		!strings.Contains(err.Error(), "injected cleanup remove error") ||
		!strings.Contains(err.Error(), filepath.Join(cleanupFailDir, "a.toml")) {
		t.Fatalf("L-05-R5: expected joined primary + secondary cleanup error with leftover path, got: %v", err)
	}

	// L-04 / L-04-R5: Pre-existing directory with special permission bit (sticky):
	//   (a) on rollback, full original mode (01755) is restored;
	//   (b) on success, normal perm bits tighten (0755 -> 0700) while preserving sticky bit (01700).
	stickyBase := t.TempDir()
	stickySec := filepath.Join(stickyBase, "secrets")
	if err := os.MkdirAll(stickySec, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stickySec, 0o755|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	origStickyInfo, err := os.Lstat(stickySec)
	if err != nil {
		t.Fatal(err)
	}
	if origStickyInfo.Mode()&os.ModeSticky != 0 {
		// (a) Rollback path preserves full original mode (01755).
		initRootRename = func(r *os.Root, oldname, newname string) error {
			if strings.HasPrefix(oldname, ".sandbox-init-") && !strings.HasPrefix(oldname, ".sandbox-init-bak-") {
				return errors.New("injected placement failure for sticky rollback")
			}
			return origRename(r, oldname, newname)
		}
		_, stickyRollbackErr := writeInitBundle(stickyBase, []initDirSpec{{rel: "secrets", mode: 0o700}}, []initFileSpec{{name: "a.toml", content: "x", mode: 0o600}}, true)
		initRootRename = origRename
		if stickyRollbackErr == nil {
			t.Fatal("L-04-R5: expected injected placement failure for sticky rollback test")
		}
		restoredInfo, sErr := os.Lstat(stickySec)
		if sErr != nil {
			t.Fatalf("stat sticky dir after rollback: %v", sErr)
		}
		if restoredInfo.Mode()&initDirPermMask != origStickyInfo.Mode()&initDirPermMask {
			t.Fatalf("L-04: sticky bit/mode not restored on rollback: got %v want %v", restoredInfo.Mode()&initDirPermMask, origStickyInfo.Mode()&initDirPermMask)
		}

		// (b) Success path tightens rwx to 0700 while preserving sticky bit (01700).
		if _, err := writeInitBundle(stickyBase, []initDirSpec{{rel: "secrets", mode: 0o700}}, []initFileSpec{{name: "a.toml", content: "x", mode: 0o600}}, true); err != nil {
			t.Fatalf("L-04-R5: sticky success tightening failed: %v", err)
		}
		tightInfo, tErr := os.Lstat(stickySec)
		if tErr != nil {
			t.Fatalf("stat sticky dir after success: %v", tErr)
		}
		wantTight := os.FileMode(0o700) | os.ModeSticky
		if tightInfo.Mode()&initDirPermMask != wantTight {
			t.Fatalf("L-04-R5: expected tightened mode preserving sticky bit (%v), got %v", wantTight, tightInfo.Mode()&initDirPermMask)
		}
	}
}

func TestInitLocalFileHelpersAggregateCleanupErrors(t *testing.T) {
	// L-03: Directly exercise error aggregation in all 4 local helpers:
	// finishInitFile, writeRootFileExclusive, createRootTempFile, reserveRootBackupName.
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	origFinish := initFinishFile
	origClose := initCloseFile
	origRemove := initRootRemove
	t.Cleanup(func() {
		initFinishFile = origFinish
		initCloseFile = origClose
		initRootRemove = origRemove
	})

	// 1. finishInitFile: chmod fails on closed fd AND injected close error is joined.
	closedFile, err := os.CreateTemp(dir, "closed-*")
	if err != nil {
		t.Fatal(err)
	}
	closedPath := closedFile.Name()
	_ = closedFile.Close()
	initCloseFile = func(*os.File) error { return errors.New("injected secondary close failure") }
	err = finishInitFile(closedFile, closedPath, []byte("data"), 0o600)
	if err == nil || !strings.Contains(err.Error(), "chmod ") || !strings.Contains(err.Error(), "injected secondary close failure") {
		t.Fatalf("finishInitFile must join primary + close error, got: %v", err)
	}
	initCloseFile = origClose

	// 2. writeRootFileExclusive: finishInitFile fails AND initRootRemove fails -> both joined with exact path.
	initFinishFile = func(f *os.File, path string, _ []byte, _ os.FileMode) error {
		_ = f.Close()
		return errors.New("injected exclusive write failure")
	}
	initRootRemove = func(*os.Root, string) error { return errors.New("injected exclusive remove failure") }
	err = writeRootFileExclusive(root, dir, "excl.toml", []byte("x"), 0o600)
	if err == nil || !strings.Contains(err.Error(), "injected exclusive write failure") ||
		!strings.Contains(err.Error(), "injected exclusive remove failure") ||
		!strings.Contains(err.Error(), filepath.Join(dir, "excl.toml")) {
		t.Fatalf("writeRootFileExclusive must join write + remove errors with path, got: %v", err)
	}

	// 3. createRootTempFile: finishInitFile fails AND initRootRemove fails -> both joined with path.
	initFinishFile = func(f *os.File, path string, _ []byte, _ os.FileMode) error {
		_ = f.Close()
		return errors.New("injected temp write failure")
	}
	initRootRemove = func(*os.Root, string) error { return errors.New("injected temp remove failure") }
	_, err = createRootTempFile(root, dir, ".sandbox-init-", []byte("x"), 0o600)
	if err == nil || !strings.Contains(err.Error(), "injected temp write failure") ||
		!strings.Contains(err.Error(), "injected temp remove failure") ||
		!strings.Contains(err.Error(), filepath.Join(dir, ".sandbox-init-")) {
		t.Fatalf("createRootTempFile must join write + remove errors with path, got: %v", err)
	}
	initFinishFile = origFinish

	// 4. reserveRootBackupName: close fails AND initRootRemove fails -> both joined with path.
	initCloseFile = func(f *os.File) error {
		_ = f.Close()
		return errors.New("injected backup close failure")
	}
	initRootRemove = func(*os.Root, string) error { return errors.New("injected backup remove failure") }
	_, err = reserveRootBackupName(root, dir)
	if err == nil || !strings.Contains(err.Error(), "injected backup close failure") ||
		!strings.Contains(err.Error(), "injected backup remove failure") ||
		!strings.Contains(err.Error(), filepath.Join(dir, ".sandbox-init-bak-")) {
		t.Fatalf("reserveRootBackupName must join close + remove errors with path, got: %v", err)
	}
}

func TestWriteInitBundleNeverWidensExistingDirModeAndReportsActualMode(t *testing.T) {
	dir := t.TempDir()
	strictDir := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(strictDir, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(strictDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(strictDir, 0o700) })

	var out bytes.Buffer
	if err := runInit("dev", dir, false, &out); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(strictDir)
	if err != nil {
		t.Fatalf("stat strict dir: %v", err)
	}
	if info.Mode().Perm() != 0o500 {
		t.Fatalf("expected strict 0500 directory not to be widened to 0700, got %04o", info.Mode().Perm())
	}
	// L2: Output MUST report actual preserved mode 0500 instead of hardcoded 0700.
	if !strings.Contains(out.String(), "(mode 0500)") {
		t.Fatalf("expected init output to report actual dir mode 0500, got:\n%s", out.String())
	}
}

func parseComposeDotenvForTest(t *testing.T, raw string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			t.Fatalf("malformed .env line: %q", line)
		}
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			inner := v[1 : len(v)-1]
			var b strings.Builder
			for i := 0; i < len(inner); i++ {
				if inner[i] == '\\' && i+1 < len(inner) {
					i++
					b.WriteByte(inner[i])
					continue
				}
				if inner[i] == '$' && i+1 < len(inner) && inner[i+1] == '$' {
					b.WriteByte('$')
					i++
					continue
				}
				b.WriteByte(inner[i])
			}
			v = b.String()
		}
		out[k] = v
	}
	return out
}
