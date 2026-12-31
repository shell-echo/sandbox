// Package config loads application configuration and commits it into typed,
// package-level config values.
//
// Configuration comes from three sources, in increasing precedence: the
// built-in defaults, an optional TOML file, and environment variables. The file
// is optional — if no path is given and the default file is absent, the
// defaults (plus any environment overrides) are used. Environment variables use
// the SANDBOX_ prefix with "_" replacing ".", e.g. SANDBOX_LOGGER_LEVEL sets
// logger.level and SANDBOX_LOGGER_FILE_MAX_SIZE sets logger.file.max_size.
//
// Each config section registers a loader via register (from its init). Load
// reads the sources once, runs every loader to parse and validate its section,
// and only then applies the results, so a validation failure in any section
// aborts the whole load.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

// envPrefix is prepended to every environment variable, e.g. SANDBOX_LOGGER_LEVEL.
const envPrefix = "SANDBOX"

// commit applies a validated config section to its package global. It runs only
// after every loader has validated and may return an error. Commits run in
// registration order, so a failing commit leaves earlier ones already applied.
type commit func() error

// loader parses and validates one config section, returning its commit.
type loader func(v *viper.Viper) (commit, error)

// rawLoader parses and validates one config section with access to the exact
// raw TOML document bytes (nil when no config file was loaded) so strict
// schema, key-casing, and type checks cannot be weakened by Viper normalization.
type rawLoader func(v *viper.Viper, rawTOML []byte) (commit, error)

// Default locations for the config file and its template.
const (
	DefaultPath         = "config.toml"
	DefaultTemplatePath = "config.tpl.toml"
	maxConfigFileBytes  = 4 << 20
)

// loaders holds every registered section loader, populated by package inits.
var loaders []rawLoader

var loadedConfigPath struct {
	sync.RWMutex
	path string
}

// LoadedConfigPath returns the resolved config file path read by the most
// recent Load call (empty when running purely from defaults/env without a file).
func LoadedConfigPath() string {
	loadedConfigPath.RLock()
	defer loadedConfigPath.RUnlock()
	return loadedConfigPath.path
}

func setLoadedConfigPath(path string) {
	loadedConfigPath.Lock()
	loadedConfigPath.path = path
	loadedConfigPath.Unlock()
}

var phase6CoreStartup struct {
	sync.RWMutex
	deployment string
	digest     string
}

// Phase6CoreStartupDigest is populated only by successful, exact-byte Phase 6
// core FD startup loading. An ordinary config file or environment cannot opt
// into private local-candidate Guest receipt emission.
func Phase6CoreStartupDigest(deployment string) (string, bool) {
	phase6CoreStartup.RLock()
	defer phase6CoreStartup.RUnlock()
	return phase6CoreStartup.digest, phase6CoreStartup.deployment == deployment && phase6CoreStartup.digest != ""
}

func clearPhase6CoreStartup() {
	phase6CoreStartup.Lock()
	phase6CoreStartup.deployment = ""
	phase6CoreStartup.digest = ""
	phase6CoreStartup.Unlock()
}

// register adds a section loader; it is called from each section's init.
func register(l loader) {
	loaders = append(loaders, func(v *viper.Viper, _ []byte) (commit, error) {
		return l(v)
	})
}

// registerWithRaw adds a section loader that receives the raw TOML bytes.
func registerWithRaw(l rawLoader) {
	loaders = append(loaders, l)
}

// newViper returns a viper whose environment mapping uses the SANDBOX_ prefix
// with "." replaced by "_". Environment values reach the config through the
// explicit per-key BindEnv calls in bindEnvDefaults (AutomaticEnv is not used
// because Unmarshal does not consult it).
func newViper() *viper.Viper {
	v := viper.New()
	v.SetEnvPrefix(envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	return v
}

// Load reads configuration and commits it into the package globals. The file at
// path is optional: when path is empty it falls back to DefaultPath, and a
// missing default file is not an error (defaults plus environment overrides are
// used). An explicitly requested file that is missing, or any malformed file,
// is fatal. Environment variables always override file and default values.
func Load(path string) error {
	clearPhase6CoreStartup()
	setLoadedConfigPath("")
	v := newViper()

	explicit := path != ""
	if !explicit {
		path = DefaultPath
	}
	var rawTOML []byte
	var resolvedPath string
	data, err := os.ReadFile(path)
	if err != nil {
		// A missing default file is fine; an explicitly requested file that is
		// missing, or any read error, is fatal.
		if explicit || !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("read config: %w", err)
		}
	} else {
		if len(data) > maxConfigFileBytes {
			return fmt.Errorf("read config: file exceeds %d bytes", maxConfigFileBytes)
		}
		rawTOML = data
		resolvedPath = filepath.Clean(path)
		v.SetConfigType("toml")
		if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
			return fmt.Errorf("read config: %w", err)
		}
	}

	if err := loadViperWithRaw(v, rawTOML); err != nil {
		return err
	}
	setLoadedConfigPath(resolvedPath)
	return nil
}

var phase6CoreSections = map[string]string{
	"product-runtime":                "product_process",
	"gateway-runtime":                "gateway_process",
	"provider-runtime":               "provider_process",
	"provider-browser-runtime":       "provider_process",
	"provider-desktop-runtime":       "provider_process",
	"guest-runtime":                  "guest_process",
	"browser-runtime-role":           "browser_process",
	"desktop-runtime-role":           "desktop_process",
	"product-migration-job":          "product_migration",
	"provider-migration-job":         "provider_migration",
	"provider-browser-migration-job": "provider_migration",
	"provider-desktop-migration-job": "provider_migration",
}

// LoadPhase6CoreBytes parses only the already admitted, exact startup TOML
// bytes. It never reopens a path, inherits environment overrides or falls
// back to the ordinary default config file. The outer command is responsible
// for proving the Profile, file ownership and running deployment first.
func LoadPhase6CoreBytes(document []byte, deployment string) error {
	clearPhase6CoreStartup()
	section, known := phase6CoreSections[deployment]
	if !known || len(document) == 0 || len(document) > 64<<10 {
		return errors.New("Phase 6 core startup configuration is unavailable")
	}
	for _, variable := range os.Environ() {
		if strings.HasPrefix(variable, envPrefix+"_") {
			return errors.New("Phase 6 core startup environment overrides are forbidden")
		}
	}
	v := newViper()
	v.SetConfigType("toml")
	if err := v.ReadConfig(bytes.NewReader(document)); err != nil {
		return fmt.Errorf("read Phase 6 core startup config: %w", err)
	}
	sections := v.AllSettings()
	if _, ok := sections["application"]; !ok {
		return errors.New("Phase 6 core application section is missing")
	}
	if _, ok := sections[section]; !ok {
		return errors.New("Phase 6 core role section is missing")
	}
	for name, value := range sections {
		if name != "application" && name != "logger" && name != "phase6_dependencies" && name != section {
			return errors.New("Phase 6 core config contains another role or unknown section")
		}
		if _, ok := value.(map[string]any); !ok {
			return errors.New("Phase 6 core config section is malformed")
		}
	}
	version := map[string]string{
		"product_process":    ProductProductionSchemaV3,
		"provider_process":   ProviderProductionSchemaV3,
		"gateway_process":    DataPlaneProductionSchemaV3,
		"guest_process":      DataPlaneProductionSchemaV3,
		"browser_process":    DataPlaneProductionSchemaV3,
		"desktop_process":    DataPlaneProductionSchemaV3,
		"product_migration":  ProductMigrationSchemaV2,
		"provider_migration": ProviderMigrationSchemaV2,
	}[section]
	if v.GetString("application.mode") != string(ApplicationProductionMode) ||
		v.GetString(section+".schema_version") != version || !v.GetBool(section+".enabled") {
		return errors.New("Phase 6 core role schema or application mode is invalid")
	}
	if err := loadViperWithRaw(v, document); err != nil {
		return err
	}
	sum := sha256.Sum256(document)
	phase6CoreStartup.Lock()
	phase6CoreStartup.deployment = deployment
	phase6CoreStartup.digest = "sha256:" + hex.EncodeToString(sum[:])
	phase6CoreStartup.Unlock()
	return nil
}

func loadViper(v *viper.Viper) error {
	return loadViperWithRaw(v, nil)
}

func loadViperWithRaw(v *viper.Viper, rawTOML []byte) error {
	// Parse and validate every section first; only if all succeed do we apply
	// the commits.
	commits := make([]commit, 0, len(loaders))
	for _, l := range loaders {
		commit, err := l(v, rawTOML)
		if err != nil {
			return err
		}
		if commit != nil {
			commits = append(commits, commit)
		}
	}
	// Cross-section fail-closed production check BEFORE committing any globals:
	// production mode rejects Local Composable, Web Gateway, any enabled
	// declarative [capabilities.*] entries, and any Local Solo [fleet] config.
	if strings.EqualFold(strings.TrimSpace(v.GetString("application.mode")), string(ApplicationProductionMode)) {
		if v.GetBool("composable.enabled") || v.GetBool("composable.gateway.enabled") ||
			v.GetBool("composable.quota.enabled") || v.GetBool("composable.metering.enabled") ||
			strings.TrimSpace(v.GetString("composable.blocks_dir")) != "" ||
			strings.TrimSpace(v.GetString("composable.plugins_dir")) != "" ||
			len(v.GetStringSlice("composable.enabled_plugins")) > 0 {
			return errors.New("production mode rejects Local Composable / Web IDE / plugin configuration until production release gates pass")
		}
		isEnterpriseFleet := v.GetBool("fleet.enabled") && strings.EqualFold(strings.TrimSpace(v.GetString("fleet.mode")), string(FleetModeEnterprise))
		if !isEnterpriseFleet && (v.GetBool("fleet.enabled") || hasRawFleetTOMLSection(rawTOML) || hasFleetEnvOverrides()) {
			return errors.New("production mode rejects Local Solo Fleet Console configuration; deploy an independent Enterprise read-only Fleet source once qualified")
		}
		// H-12: Production Kubernetes runtime MUST verify RuntimeClass handlers
		// against the cluster (applies unconditionally to both TOML and env-var config).
		if strings.EqualFold(strings.TrimSpace(v.GetString("runtime.driver")), string(RuntimeKubernetesDriver)) &&
			!v.GetBool("runtime.kubernetes.verify_runtime_classes") {
			return errors.New("production mode requires runtime.kubernetes.verify_runtime_classes=true")
		}
		// ADR 0047: Apple Container is strictly single-host macOS development isolation.
		if strings.EqualFold(strings.TrimSpace(v.GetString("runtime.driver")), string(RuntimeAppleContainerDriver)) {
			return errors.New("production mode rejects development-only runtime.driver=\"apple_container\" (ADR 0047)")
		}
		if len(rawTOML) > 0 {
			caps, err := ParseCapabilitiesTOML(rawTOML)
			if err != nil {
				return err
			}
			for id, capCfg := range caps {
				if capCfg.Enabled != nil && *capCfg.Enabled {
					return fmt.Errorf("production mode rejects enabled local capability %q until production release gates pass", id)
				}
			}
		}
	}
	if v.GetBool("fleet.enabled") {
		fleetCreds := strings.TrimSpace(v.GetString("fleet.auth.credentials_file"))
		localCreds := strings.TrimSpace(v.GetString("server.api_auth.credentials_file"))
		if fleetCreds != "" && localCreds != "" && strings.EqualFold(filepath.Clean(fleetCreds), filepath.Clean(localCreds)) {
			return errors.New("fleet.auth.credentials_file must be distinct from server.api_auth.credentials_file")
		}
		// M-03: Enforce full runtime.kubernetes validation whenever Enterprise
		// Fleet enables kubernetes_enabled, even if runtime.driver != "kubernetes".
		if strings.EqualFold(strings.TrimSpace(v.GetString("fleet.mode")), string(FleetModeEnterprise)) &&
			v.GetBool("fleet.enterprise_source.kubernetes_enabled") {
			var k8sWrap struct {
				Runtime struct {
					Kubernetes RuntimeKubernetesConfig `mapstructure:"kubernetes"`
				} `mapstructure:"runtime"`
			}
			if err := v.Unmarshal(&k8sWrap); err != nil {
				return fmt.Errorf("parse config %q: %w", "runtime.kubernetes", err)
			}
			if err := k8sWrap.Runtime.Kubernetes.validate(true); err != nil {
				return err
			}
		}
	}

	if v.GetBool("composable_ha.enabled") {
		if !strings.EqualFold(strings.TrimSpace(v.GetString("runtime.driver")), string(RuntimeKubernetesDriver)) {
			return errors.New("composable_ha.enabled requires runtime.driver=\"kubernetes\"")
		}
		if !v.GetBool("runtime.kubernetes.verify_runtime_classes") {
			return errors.New("composable_ha.enabled requires runtime.kubernetes.verify_runtime_classes=true")
		}
	}

	for _, commit := range commits {
		if err := commit(); err != nil {
			return err
		}
	}

	return nil
}

// bindEnvDefaults registers, for every leaf key under section (derived from the
// default struct), both the default value and an environment-variable binding
// on v. This is required because viper's Unmarshal does not read environment
// variables on its own: SetDefault makes the key known so it has a value
// without a file, and BindEnv ties it to the SANDBOX_-prefixed variable so it
// can override the default and file values.
func bindEnvDefaults(v *viper.Viper, section string, defaults any) error {
	var nested map[string]any
	if err := mapstructure.Decode(defaults, &nested); err != nil {
		return err
	}

	flat := make(map[string]any)
	flattenKeys(section, nested, flat)

	for key, val := range flat {
		v.SetDefault(key, val)
		if err := v.BindEnv(key); err != nil {
			return err
		}
	}
	return nil
}

// flattenKeys flattens a nested map into dotted keys, e.g.
// {"file":{"max_size":100}} under prefix "logger" becomes
// {"logger.file.max_size":100}.
func flattenKeys(prefix string, m map[string]any, out map[string]any) {
	for k, val := range m {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		if sub, ok := val.(map[string]any); ok {
			flattenKeys(key, sub, out)
		} else {
			out[key] = val
		}
	}
}
