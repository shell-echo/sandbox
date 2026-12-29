package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/shell-echo/sandbox/config"
	artifactstaging "github.com/shell-echo/sandbox/provider/artifact/staging"
)

var (
	errScannerNoOpCommand      = errors.New("forbidden shell/wrapper/no-op scanner command in production")
	errScannerNotCleanAbsolute = errors.New("production artifact scanner executable must be a clean absolute path")
	errScannerWorldWritable    = errors.New("production artifact scanner executable must not be world-writable")
	errScannerSymlinkLoop      = errors.New("production artifact scanner executable exceeds symlink hop limit")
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
//   - argv[0] must be a clean absolute executable path with no leading/trailing
//     whitespace (no PATH ambiguity);
//   - symlink resolution follows component-by-component POSIX path semantics
//     with a fixed traversal limit (maxScannerSymlinkHops = 40, aligned with
//     Linux MAXSYMLINKS), rejecting common no-op commands, shell interpreters,
//     and generic wrappers (including distribution-prefixed/suffixed coreutils
//     variants such as Ubuntu 26.04 `gnutrue` / `gnuenv` or `uu-true` /
//     `true.gnu`) directly, at every executable symlink hop, and on the final
//     canonical executable;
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
	if strings.TrimSpace(exe) != exe || !filepath.IsAbs(exe) || filepath.Clean(exe) != exe {
		return nil, fmt.Errorf("%w: %q", errScannerNotCleanAbsolute, exe)
	}
	resolvedPath, resolvedInfo, err := resolveProductionScannerExecutable(exe)
	if err != nil {
		return nil, err
	}
	checker, err := artifactstaging.NewCommandChecker(argv)
	if err != nil {
		return nil, err
	}
	if resolvedInfo.Mode().Perm()&0o002 != 0 {
		return nil, fmt.Errorf("%w: %q (resolved %q) has mode %04o", errScannerWorldWritable, exe, resolvedPath, resolvedInfo.Mode().Perm())
	}
	return checker, nil
}

// maxScannerSymlinkHops enforces a fixed 40-hop symlink traversal bound
// aligned with Linux MAXSYMLINKS.
const maxScannerSymlinkHops = 40

func resolveProductionScannerExecutable(exe string) (string, os.FileInfo, error) {
	base := filepath.Base(exe)
	if strings.TrimSpace(base) != base {
		return "", nil, fmt.Errorf("%w: %q has whitespace-padded executable name", errScannerNotCleanAbsolute, exe)
	}
	if isForbiddenProductionScannerBase(base) {
		return "", nil, fmt.Errorf("%w: %q", errScannerNoOpCommand, exe)
	}

	queue := splitPathComponents(exe)
	resolved := make([]string, 0, len(queue))
	hops := 0

	for len(queue) > 0 {
		comp := queue[0]
		queue = queue[1:]

		if comp == "." {
			continue
		}
		if comp == ".." {
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}

		isLeaf := len(queue) == 0
		candidate := joinResolvedAbsPath(resolved, comp)
		if isLeaf {
			if strings.TrimSpace(comp) != comp {
				return "", nil, fmt.Errorf("%w: %q resolves via whitespace-padded name %q", errScannerNotCleanAbsolute, exe, candidate)
			}
			if isForbiddenProductionScannerBase(comp) {
				return "", nil, fmt.Errorf("%w: %q resolves via %q", errScannerNoOpCommand, exe, candidate)
			}
		}

		fi, err := os.Lstat(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if leaf := finalPathLeaf(comp, queue); leaf != "" {
					if strings.TrimSpace(leaf) != leaf {
						return "", nil, fmt.Errorf("%w: %q resolves toward whitespace-padded name %q", errScannerNotCleanAbsolute, exe, leaf)
					}
					if isForbiddenProductionScannerBase(leaf) {
						return "", nil, fmt.Errorf("%w: %q resolves toward %q", errScannerNoOpCommand, exe, leaf)
					}
				}
				// Preserve OS kernel traversal errors (e.g. EACCES when traversing
				// "noexec-dir/../missing") instead of downgrading them to ENOENT.
				if _, statErr := os.Stat(exe); statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
					return "", nil, fmt.Errorf("stat scanner executable %q: %w", exe, statErr)
				}
			}
			return "", nil, fmt.Errorf("resolve scanner executable %q at %q: %w", exe, candidate, err)
		}

		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxScannerSymlinkHops {
				return "", nil, fmt.Errorf("%w: %q exceeds %d symlink hops", errScannerSymlinkLoop, exe, maxScannerSymlinkHops)
			}
			target, err := os.Readlink(candidate)
			if err != nil {
				return "", nil, fmt.Errorf("read scanner symlink %q: %w", candidate, err)
			}
			if target == "" {
				return "", nil, fmt.Errorf("scanner symlink %q has empty target", candidate)
			}
			targetParts := splitPathComponents(target)
			if strings.HasSuffix(target, string(os.PathSeparator)) && len(queue) == 0 {
				targetParts = append(targetParts, ".")
			}
			if filepath.IsAbs(target) {
				resolved = resolved[:0]
			}
			next := make([]string, 0, len(targetParts)+len(queue))
			next = append(next, targetParts...)
			next = append(next, queue...)
			queue = next
			continue
		}

		if !isLeaf && !fi.IsDir() {
			return "", nil, fmt.Errorf("resolve scanner executable %q at %q: %w", exe, candidate, syscall.ENOTDIR)
		}

		resolved = append(resolved, comp)
		if isLeaf {
			return candidate, fi, nil
		}
	}

	finalPath := joinResolvedAbsPath(resolved, "")
	finalBase := filepath.Base(finalPath)
	if strings.TrimSpace(finalBase) != finalBase {
		return "", nil, fmt.Errorf("%w: %q resolves to whitespace-padded name %q", errScannerNotCleanAbsolute, exe, finalPath)
	}
	if isForbiddenProductionScannerBase(finalBase) {
		return "", nil, fmt.Errorf("%w: %q resolves to %q", errScannerNoOpCommand, exe, finalPath)
	}
	fi, err := os.Lstat(finalPath)
	if err != nil {
		return "", nil, fmt.Errorf("resolve scanner executable %q at %q: %w", exe, finalPath, err)
	}
	return finalPath, fi, nil
}

func splitPathComponents(p string) []string {
	raw := strings.Split(p, string(os.PathSeparator))
	out := make([]string, 0, len(raw))
	for _, part := range raw {
		if part == "" {
			continue
		}
		out = append(out, part)
	}
	return out
}

func joinResolvedAbsPath(resolved []string, comp string) string {
	n := len(resolved)
	if comp != "" {
		n++
	}
	if n == 0 {
		return string(os.PathSeparator)
	}
	parts := make([]string, 0, n+1)
	parts = append(parts, "")
	parts = append(parts, resolved...)
	if comp != "" {
		parts = append(parts, comp)
	}
	return strings.Join(parts, string(os.PathSeparator))
}

func finalPathLeaf(current string, remaining []string) string {
	for i := len(remaining) - 1; i >= 0; i-- {
		switch remaining[i] {
		case "", ".":
			continue
		case "..":
			return ""
		default:
			return remaining[i]
		}
	}
	if current == "" || current == "." || current == ".." {
		return ""
	}
	return current
}

func isForbiddenProductionScannerBase(base string) bool {
	lower := strings.ToLower(strings.TrimSpace(base))
	lower = strings.TrimSuffix(lower, ".exe")
	if isForbiddenShellOrWrapperBase(lower) || isForbiddenCoreutilBase(lower) {
		return true
	}
	for _, prefix := range []string{"gnu", "gnu-", "uu-", "uutils-"} {
		if trimmed, ok := strings.CutPrefix(lower, prefix); ok && isForbiddenCoreutilBase(trimmed) {
			return true
		}
	}
	for _, suffix := range []string{".gnu", ".coreutils", ".uutils", ".busybox"} {
		if trimmed, ok := strings.CutSuffix(lower, suffix); ok && isForbiddenCoreutilBase(trimmed) {
			return true
		}
	}
	return false
}

func isForbiddenCoreutilBase(lower string) bool {
	switch lower {
	case "true", "echo", "printf", "cat", "tee", "yes", "head", "tail", "wc",
		"env", "nohup", "timeout", "nice", "stdbuf":
		return true
	default:
		return false
	}
}

func isForbiddenShellOrWrapperBase(lower string) bool {
	switch lower {
	case ":", "noop", "gtrue",
		"sh", "bash", "rbash", "dash", "ash", "zsh", "ksh", "ksh93", "mksh", "pdksh", "oksh", "lksh",
		"csh", "tcsh", "fish", "yash", "pwsh", "powershell", "osh", "nu", "elvish", "xonsh", "rc", "es",
		"busybox", "toybox", "coreutils", "uutils", "rust-coreutils", "uutils-coreutils", "gnu-coreutils",
		"setsid", "xargs", "sudo", "su", "doas", "runuser":
		return true
	default:
		return false
	}
}
