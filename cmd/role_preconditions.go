package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/shell-echo/sandbox/config"
	artifactstaging "github.com/shell-echo/sandbox/provider/artifact/staging"
)

var (
	errScannerNoOpCommand      = errors.New("forbidden shell/wrapper/no-op scanner command in production")
	errScannerNotCleanAbsolute = errors.New("production artifact scanner executable must be a clean absolute path")
	errScannerWorldWritable    = errors.New("production artifact scanner executable must not be world-writable")
)

func validateProductServeStartup(
	app *config.ApplicationConfig,
	productConfig *config.ProductProcessConfig,
	providerConfig *config.ProviderProcessConfig,
	productMigration *config.ProductMigrationConfig,
	providerMigration *config.ProviderMigrationConfig,
	fleet *config.FleetConfig,
) error {
	if productConfig == nil || !productConfig.Enabled {
		return errors.New("product_process.enabled must be true for product serve")
	}
	if providerConfig != nil && providerConfig.Enabled {
		return errors.New("Product and Provider process authorities cannot share one command")
	}
	if productMigration != nil && productMigration.Enabled {
		return errors.New("Product runtime and migration authorities cannot share one command")
	}
	if providerMigration != nil && providerMigration.Enabled {
		return errors.New("Product runtime and Provider migration authorities cannot share one command")
	}
	if fleet != nil && fleet.Enabled {
		return errors.New("fleet.enabled is not supported on product serve")
	}
	if app == nil {
		return errors.New("application configuration is required")
	}
	if err := productConfig.Validate(); err != nil {
		return err
	}
	switch productConfig.DeploymentLevel {
	case config.ProductDevelopmentLevel:
		if app.Mode != config.ApplicationDevelopmentMode {
			return errors.New("development Product composition requires application.mode=development")
		}
	case config.ProductProductionLevel:
		if app.Mode != config.ApplicationProductionMode {
			return errors.New("production Product composition requires application.mode=production")
		}
		if err := validateRoleMaterialProtocolForSchema(productConfig.SchemaVersion, productConfig.Materials.Provider.Type, config.ProductProductionSchemaV2, config.ProductProductionSchemaV3); err != nil {
			return err
		}
	default:
		return errors.New("unsupported Product deployment level")
	}
	return nil
}

func validateProductMigrateStartup(
	app *config.ApplicationConfig,
	migrationConfig *config.ProductMigrationConfig,
	productConfig *config.ProductProcessConfig,
	providerConfig *config.ProviderProcessConfig,
	providerMigration *config.ProviderMigrationConfig,
	fleet *config.FleetConfig,
) error {
	if migrationConfig == nil || !migrationConfig.Enabled {
		return errors.New("product_migration.enabled must be true for product migrate")
	}
	if productConfig != nil && productConfig.Enabled {
		return errors.New("Product migration and runtime authorities cannot share one command")
	}
	if providerConfig != nil && providerConfig.Enabled {
		return errors.New("Product migration and Provider authorities cannot share one command")
	}
	if providerMigration != nil && providerMigration.Enabled {
		return errors.New("Product and Provider migration authorities cannot share one command")
	}
	if fleet != nil && fleet.Enabled {
		return errors.New("fleet.enabled is not supported on product migrate")
	}
	if app == nil || app.Mode != config.ApplicationProductionMode {
		return errors.New("Product migration requires application.mode=production")
	}
	if err := migrationConfig.Validate(); err != nil {
		return err
	}
	return validateRoleMaterialProtocolForSchema(migrationConfig.SchemaVersion, migrationConfig.Materials.Provider.Type, config.ProductMigrationSchemaV1, config.ProductMigrationSchemaV2)
}

func validateProviderServeStartup(
	app *config.ApplicationConfig,
	providerConfig *config.ProviderProcessConfig,
	productConfig *config.ProductProcessConfig,
	productMigration *config.ProductMigrationConfig,
	providerMigration *config.ProviderMigrationConfig,
	fleet *config.FleetConfig,
	srv *config.ServerConfig,
) error {
	if providerConfig == nil || !providerConfig.Enabled {
		return errors.New("provider_process.enabled must be true for provider serve")
	}
	if app == nil || app.Mode != config.ApplicationProductionMode {
		return errors.New("provider serve requires application.mode=production")
	}
	if productConfig != nil && productConfig.Enabled {
		return errors.New("Product and Provider process authorities cannot share one command")
	}
	if productMigration != nil && productMigration.Enabled {
		return errors.New("Provider runtime and Product migration authorities cannot share one command")
	}
	if providerMigration != nil && providerMigration.Enabled {
		return errors.New("Provider runtime and migration authorities cannot share one command")
	}
	if fleet != nil && fleet.Enabled {
		return errors.New("fleet.enabled is not supported on provider serve")
	}
	if !providerServeSchemaAllowed(providerConfig) {
		return errors.New("provider serve requires an explicit supported production schema")
	}
	if srv != nil && srv.Provider.Transport.Enabled {
		return errors.New("server.provider belongs to root serve and must be disabled for provider serve")
	}
	if err := providerConfig.Validate(); err != nil {
		return err
	}
	return validateRoleMaterialProtocolForSchema(providerConfig.SchemaVersion, providerConfig.Materials.Provider.Type, config.ProviderProductionSchemaV2, config.ProviderProductionSchemaV3)
}

func validateProviderMigrateStartup(
	app *config.ApplicationConfig,
	migrationConfig *config.ProviderMigrationConfig,
	providerConfig *config.ProviderProcessConfig,
	productConfig *config.ProductProcessConfig,
	productMigration *config.ProductMigrationConfig,
	fleet *config.FleetConfig,
) error {
	if migrationConfig == nil || !migrationConfig.Enabled {
		return errors.New("provider_migration.enabled must be true for provider migrate")
	}
	if providerConfig != nil && providerConfig.Enabled {
		return errors.New("Provider migration and runtime authorities cannot share one command")
	}
	if productConfig != nil && productConfig.Enabled {
		return errors.New("Provider migration and Product authorities cannot share one command")
	}
	if productMigration != nil && productMigration.Enabled {
		return errors.New("Provider and Product migration authorities cannot share one command")
	}
	if fleet != nil && fleet.Enabled {
		return errors.New("fleet.enabled is not supported on provider migrate")
	}
	if app == nil || app.Mode != config.ApplicationProductionMode {
		return errors.New("Provider migration requires application.mode=production")
	}
	if err := migrationConfig.Validate(); err != nil {
		return err
	}
	return validateRoleMaterialProtocolForSchema(migrationConfig.SchemaVersion, migrationConfig.Materials.Provider.Type, config.ProviderMigrationSchemaV1, config.ProviderMigrationSchemaV2)
}

// validateRoleMaterialProtocolForSchema enforces the exact protocol boundary
// implemented by rolematerials.New (v1 only) vs Slice 6 / Phase 6 constructors
// (v2 only) so offline doctor and live startup admit the exact same configs.
func validateRoleMaterialProtocolForSchema(schemaVersion, providerType, v1Schema, v2Schema string) error {
	switch schemaVersion {
	case v1Schema:
		if providerType != config.UnixWorkloadMaterialProviderV1 {
			return fmt.Errorf("schema %q requires materials.provider.type=%q (got %q)", schemaVersion, config.UnixWorkloadMaterialProviderV1, providerType)
		}
	case v2Schema:
		if providerType != config.UnixWorkloadMaterialProviderV2 {
			return fmt.Errorf("schema %q requires materials.provider.type=%q (got %q)", schemaVersion, config.UnixWorkloadMaterialProviderV2, providerType)
		}
	}
	return nil
}

// validateProductionArtifactScanner enforces the shared static executable
// admission boundary used by both `sandbox provider serve` and `sandbox doctor`:
//   - argv[0] must be a clean absolute executable path (no PATH ambiguity);
//   - common no-op commands, shell interpreters, and generic wrappers are
//     rejected case-insensitively both directly and after symlink resolution;
//   - the resolved executable must not be world-writable and must pass
//     artifactstaging.NewCommandChecker (current-user runnable regular file).
//
// Static admission cannot prove arbitrary scanner behavior; operators must
// independently verify scanner detection semantics (exit 0=pass, 1=reject)
// and pin trusted binaries (or use Phase 6 v3 private scanner isolation).
func validateProductionArtifactScanner(argv []string) (*artifactstaging.CommandChecker, error) {
	if len(argv) == 0 {
		return nil, errors.New("scanner command must not be empty")
	}
	exe := argv[0]
	if !filepath.IsAbs(exe) || filepath.Clean(exe) != exe {
		return nil, fmt.Errorf("%w: %q", errScannerNotCleanAbsolute, exe)
	}
	if isForbiddenProductionScannerBase(filepath.Base(strings.TrimSpace(exe))) {
		return nil, fmt.Errorf("%w: %q", errScannerNoOpCommand, exe)
	}
	if evalPath, err := filepath.EvalSymlinks(exe); err == nil {
		if isForbiddenProductionScannerBase(filepath.Base(evalPath)) {
			return nil, fmt.Errorf("%w: %q resolves to %q", errScannerNoOpCommand, exe, evalPath)
		}
	}
	checker, err := artifactstaging.NewCommandChecker(argv)
	if err != nil {
		return nil, err
	}
	info, statErr := os.Stat(exe)
	if statErr != nil {
		return nil, statErr
	}
	if info.Mode().Perm()&0o002 != 0 {
		return nil, fmt.Errorf("%w: %q has mode %04o", errScannerWorldWritable, exe, info.Mode().Perm())
	}
	return checker, nil
}

func isForbiddenProductionScannerBase(base string) bool {
	lower := strings.ToLower(strings.TrimSpace(base))
	lower = strings.TrimSuffix(lower, ".exe")
	switch lower {
	case "true", ":", "echo", "printf", "cat", "tee", "yes", "head", "tail", "wc", "noop",
		"sh", "bash", "rbash", "dash", "ash", "zsh", "ksh", "ksh93", "mksh", "pdksh", "oksh", "lksh",
		"csh", "tcsh", "fish", "yash", "pwsh", "powershell", "osh", "nu", "elvish", "xonsh", "rc", "es",
		"env", "busybox", "toybox", "coreutils", "nohup", "timeout", "nice", "stdbuf", "setsid",
		"xargs", "sudo", "su", "doas", "runuser":
		return true
	default:
		return false
	}
}
