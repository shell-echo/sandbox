package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
	"github.com/spf13/viper"
)

// Deployment is the committed deployment & warm pool configuration.
var Deployment = defaultDeploymentConfig()

// DeploymentWarmPoolExplicit records which legacy [deployment.warm_pool] keys
// were explicitly specified in TOML or environment so the Capability Compiler
// can detect conflicts against [capabilities.*] deterministically.
var DeploymentWarmPoolExplicit = map[string]bool{}

func defaultDeploymentConfig() *DeploymentConfig {
	return &DeploymentConfig{
		Mode: DeploymentModeCompact,
		WarmPool: WarmPoolConfig{
			Enabled:           false,
			CodingMinReady:    0,
			CodingMaxIdle:     4,
			BrowserMinReady:   0,
			BrowserMaxIdle:    2,
			DesktopMinReady:   0,
			DesktopMaxIdle:    2,
			IdleMaxAgeSeconds: 600,
		},
	}
}

func init() {
	registerWithRaw(func(v *viper.Viper, rawTOML []byte) (commit, error) {
		if err := bindEnvDefaults(v, "deployment", defaultDeploymentConfig()); err != nil {
			return nil, fmt.Errorf("bind config %q: %w", "deployment", err)
		}
		explicit := make(map[string]bool)
		if len(rawTOML) > 0 {
			if err := validateStrictDeploymentTOML(rawTOML, explicit); err != nil {
				return nil, err
			}
		}
		// P1-02: Also track explicit environment overrides for legacy warm_pool keys.
		for _, k := range []string{
			"enabled",
			"coding_min_ready", "coding_max_idle",
			"browser_min_ready", "browser_max_idle",
			"desktop_min_ready", "desktop_max_idle",
			"idle_max_age_seconds",
		} {
			if _, ok := os.LookupEnv("SANDBOX_DEPLOYMENT_WARM_POOL_" + strings.ToUpper(k)); ok {
				explicit[k] = true
			}
		}
		var wrap struct {
			Deployment DeploymentConfig `mapstructure:"deployment"`
		}
		if err := v.Unmarshal(&wrap); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", "deployment", err)
		}
		cfg := wrap.Deployment
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return func() error {
			Deployment = &cfg
			DeploymentWarmPoolExplicit = explicit
			return nil
		}, nil
	})
}

func validateStrictDeploymentTOML(rawTOML []byte, explicit map[string]bool) error {
	var top map[string]any
	if err := toml.Unmarshal(rawTOML, &top); err != nil {
		return fmt.Errorf("parse config %q: %w", "deployment", err)
	}
	rawSection, present := top["deployment"]
	if !present {
		return nil
	}
	sectionMap, ok := rawSection.(map[string]any)
	if !ok {
		return errors.New(`parse config "deployment": section must be a TOML table`)
	}
	if err := validateExactTOMLKeys("deployment", sectionMap, map[string]struct{}{
		"mode":      {},
		"warm_pool": {},
	}); err != nil {
		return err
	}
	if rawWP, ok := sectionMap["warm_pool"]; ok {
		wpMap, ok := rawWP.(map[string]any)
		if !ok {
			return errors.New(`parse config "deployment.warm_pool": must be a TOML table`)
		}
		if err := validateExactTOMLKeys("deployment.warm_pool", wpMap, map[string]struct{}{
			"enabled":              {},
			"coding_min_ready":     {},
			"coding_max_idle":      {},
			"browser_min_ready":    {},
			"browser_max_idle":     {},
			"desktop_min_ready":    {},
			"desktop_max_idle":     {},
			"idle_max_age_seconds": {},
		}); err != nil {
			return err
		}
		for k := range wpMap {
			explicit[k] = true
		}
	}
	encoded, err := toml.Marshal(sectionMap)
	if err != nil {
		return fmt.Errorf("parse config %q: %w", "deployment", err)
	}
	var strict DeploymentConfig
	dec := toml.NewDecoder(bytes.NewReader(encoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&strict); err != nil {
		return fmt.Errorf("parse config %q: %w", "deployment", err)
	}
	return nil
}

const (
	// DeploymentModeCompact targets a compact control-plane deployment profile
	// (2-4 GiB control-plane footprint; deploy/docker-compose.prod.yml starts
	// Product, PostgreSQL, and Valkey while Provider, Gateway, and Egress run as
	// separately composed roles) while preserving non-root, read-only rootfs,
	// seccomp, revocation, and PG witness boundaries.
	DeploymentModeCompact = "compact"
	// DeploymentModeStrict separates every control-plane role and per-role TLS
	// sidecar into dedicated containers for maximum isolation granularity.
	DeploymentModeStrict = "strict"
)

// DeploymentConfig controls topology density and container warm pooling.
type DeploymentConfig struct {
	Mode     string         `mapstructure:"mode" toml:"mode"`
	WarmPool WarmPoolConfig `mapstructure:"warm_pool" toml:"warm_pool"`
}

// WarmPoolConfig controls pre-warmed, tenant-free, network-isolated standby
// containers per sandbox profile.
type WarmPoolConfig struct {
	Enabled           bool `mapstructure:"enabled" toml:"enabled"`
	CodingMinReady    int  `mapstructure:"coding_min_ready" toml:"coding_min_ready"`
	CodingMaxIdle     int  `mapstructure:"coding_max_idle" toml:"coding_max_idle"`
	BrowserMinReady   int  `mapstructure:"browser_min_ready" toml:"browser_min_ready"`
	BrowserMaxIdle    int  `mapstructure:"browser_max_idle" toml:"browser_max_idle"`
	DesktopMinReady   int  `mapstructure:"desktop_min_ready" toml:"desktop_min_ready"`
	DesktopMaxIdle    int  `mapstructure:"desktop_max_idle" toml:"desktop_max_idle"`
	IdleMaxAgeSeconds int  `mapstructure:"idle_max_age_seconds" toml:"idle_max_age_seconds"`
}

// Validate checks deployment mode and warm pool bounds fail-closed.
func (c DeploymentConfig) Validate() error {
	mode := strings.TrimSpace(c.Mode)
	if mode != "" && mode != DeploymentModeCompact && mode != DeploymentModeStrict {
		return fmt.Errorf("deployment.mode must be %q or %q, got %q", DeploymentModeCompact, DeploymentModeStrict, mode)
	}
	return c.WarmPool.Validate()
}

// Validate checks warm pool limits and prevents unbounded idle memory growth.
func (w WarmPoolConfig) Validate() error {
	if !w.Enabled {
		return nil
	}
	check := func(name string, minReady, maxIdle, hardCap int) error {
		if minReady < 0 || maxIdle < 0 {
			return fmt.Errorf("deployment.warm_pool.%s counts must be non-negative", name)
		}
		if maxIdle < minReady {
			return fmt.Errorf("deployment.warm_pool.%s max_idle (%d) must be >= min_ready (%d)", name, maxIdle, minReady)
		}
		if maxIdle > hardCap {
			return fmt.Errorf("deployment.warm_pool.%s max_idle (%d) exceeds safety cap (%d)", name, maxIdle, hardCap)
		}
		return nil
	}
	if err := check("coding", w.CodingMinReady, w.CodingMaxIdle, 64); err != nil {
		return err
	}
	if err := check("browser", w.BrowserMinReady, w.BrowserMaxIdle, 32); err != nil {
		return err
	}
	if err := check("desktop", w.DesktopMinReady, w.DesktopMaxIdle, 32); err != nil {
		return err
	}
	if w.CodingMaxIdle == 0 && w.BrowserMaxIdle == 0 && w.DesktopMaxIdle == 0 {
		return errors.New("deployment.warm_pool.enabled requires at least one profile with max_idle > 0")
	}
	if w.IdleMaxAgeSeconds < 30 || w.IdleMaxAgeSeconds > 3600 {
		return errors.New("deployment.warm_pool.idle_max_age_seconds must be between 30 and 3600")
	}
	return nil
}
