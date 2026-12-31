package config

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
)

const (
	defaultComposableHAAPIHost              = "127.0.0.1"
	defaultComposableHAAPIPort              = 8445
	defaultComposableHAPGMaxConns           = 16
	defaultComposableHAPGMinConns           = 1
	defaultComposableHAPGStartupTimeoutSecs = 15
	defaultComposableHAPGOpTimeoutSecs      = 5
	defaultComposableHADefaultNetPolicy     = "airgapped"
	defaultComposableHARuntimeBinary        = "/usr/local/bin/sandbox-pod-runtime"
	defaultComposableHAValkeyChannel        = "sandbox:composable:revocations"
)

// ComposableHAConfig configures the dedicated production multi-replica HA
// Composable control plane (`sandbox composable serve`, ADR 0066 Pillar E).
// It is strictly decoded (unknown fields fail closed) and kept separate from
// Local `sandbox serve` so Local's production fail-closed guard stays intact.
type ComposableHAConfig struct {
	Enabled                 bool                          `toml:"enabled" mapstructure:"enabled"`
	ReplicaID               string                        `toml:"replica_id" mapstructure:"replica_id"`
	API                     ComposableHAAPIConfig         `toml:"api" mapstructure:"api"`
	Postgres                ComposableHAPostgresConfig    `toml:"postgres" mapstructure:"postgres"`
	SupervisorTLS           ComposableHASupervisorTLSConf `toml:"supervisor_tls" mapstructure:"supervisor_tls"`
	Valkey                  ComposableHAValkeyConfig      `toml:"valkey" mapstructure:"valkey"`
	DefaultNetworkPolicyRef string                        `toml:"default_network_policy_ref" mapstructure:"default_network_policy_ref"`
	RuntimeBinaryPath       string                        `toml:"runtime_binary_path" mapstructure:"runtime_binary_path"`
	BrowserSeccompProfile   string                        `toml:"browser_seccomp_profile" mapstructure:"browser_seccomp_profile"`
	BlocksDir               string                        `toml:"blocks_dir" mapstructure:"blocks_dir"`
	PluginsDir              string                        `toml:"plugins_dir" mapstructure:"plugins_dir"`
	EnabledPlugins          []string                      `toml:"enabled_plugins" mapstructure:"enabled_plugins"`
}

// ComposableHAAPIConfig configures the HTTP(S) control-plane listener for
// `sandbox composable serve`. Non-loopback bindings require TLS cert + key.
type ComposableHAAPIConfig struct {
	Host                string `toml:"host" mapstructure:"host"`
	Port                int    `toml:"port" mapstructure:"port"`
	TLSCertFile         string `toml:"tls_cert_file" mapstructure:"tls_cert_file"`
	TLSKeyFile          string `toml:"tls_key_file" mapstructure:"tls_key_file"`
	AuthCredentialsFile string `toml:"auth_credentials_file" mapstructure:"auth_credentials_file"`
}

// ComposableHAPostgresConfig configures the PostgreSQL single coordination
// authority backing HA Composable state and distributed leases.
type ComposableHAPostgresConfig struct {
	DSNFile                 string `toml:"dsn_file" mapstructure:"dsn_file"`
	MaxConnections          int    `toml:"max_connections" mapstructure:"max_connections"`
	MinConnections          int    `toml:"min_connections" mapstructure:"min_connections"`
	StartupTimeoutSeconds   int    `toml:"startup_timeout_seconds" mapstructure:"startup_timeout_seconds"`
	OperationTimeoutSeconds int    `toml:"operation_timeout_seconds" mapstructure:"operation_timeout_seconds"`
}

// ComposableHASupervisorTLSConf configures mandatory mTLS between HA
// control-plane replicas and in-Pod sandbox-pod-runtime supervisors.
type ComposableHASupervisorTLSConf struct {
	CAFile            string `toml:"ca_file" mapstructure:"ca_file"`
	ClientCertFile    string `toml:"client_cert_file" mapstructure:"client_cert_file"`
	ClientKeyFile     string `toml:"client_key_file" mapstructure:"client_key_file"`
	ServerName        string `toml:"server_name" mapstructure:"server_name"`
	SecretName        string `toml:"secret_name" mapstructure:"secret_name"`
	RequireClientAuth *bool  `toml:"require_client_auth" mapstructure:"require_client_auth"`
}

// EffectiveRequireClientAuth reports whether Pod supervisors require client
// certificate verification (defaults to true when unset).
func (c ComposableHASupervisorTLSConf) EffectiveRequireClientAuth() bool {
	if c.RequireClientAuth == nil {
		return true
	}
	return *c.RequireClientAuth
}

// ComposableHAValkeyConfig configures optional soft-state Valkey/Redis Pub/Sub
// revocation fan-out. Correctness never depends on Valkey.
type ComposableHAValkeyConfig struct {
	Enabled        bool   `toml:"enabled" mapstructure:"enabled"`
	Address        string `toml:"address" mapstructure:"address"`
	Username       string `toml:"username" mapstructure:"username"`
	PasswordFile   string `toml:"password_file" mapstructure:"password_file"`
	DB             int    `toml:"db" mapstructure:"db"`
	Channel        string `toml:"channel" mapstructure:"channel"`
	TLSRequired    *bool  `toml:"tls_required" mapstructure:"tls_required"`
	CAFile         string `toml:"ca_file" mapstructure:"ca_file"`
	ClientCertFile string `toml:"client_cert_file" mapstructure:"client_cert_file"`
	ClientKeyFile  string `toml:"client_key_file" mapstructure:"client_key_file"`
}

// EffectiveTLSRequired reports whether TLS is required for Valkey connections
// (defaults to true when unset).
func (c ComposableHAValkeyConfig) EffectiveTLSRequired() bool {
	if c.TLSRequired == nil {
		return true
	}
	return *c.TLSRequired
}

func defaultComposableHAConfig() *ComposableHAConfig {
	return &ComposableHAConfig{
		Enabled: false,
		API: ComposableHAAPIConfig{
			Host: defaultComposableHAAPIHost,
			Port: defaultComposableHAAPIPort,
		},
		Postgres: ComposableHAPostgresConfig{
			MaxConnections:          defaultComposableHAPGMaxConns,
			MinConnections:          defaultComposableHAPGMinConns,
			StartupTimeoutSeconds:   defaultComposableHAPGStartupTimeoutSecs,
			OperationTimeoutSeconds: defaultComposableHAPGOpTimeoutSecs,
		},
		Valkey: ComposableHAValkeyConfig{
			Channel: defaultComposableHAValkeyChannel,
		},
		DefaultNetworkPolicyRef: defaultComposableHADefaultNetPolicy,
		RuntimeBinaryPath:       defaultComposableHARuntimeBinary,
	}
}

func isComposableHALoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Validate checks all fail-closed invariants of [composable_ha].
func (c *ComposableHAConfig) Validate() error {
	if c == nil {
		return nil
	}
	for _, item := range []struct {
		field string
		path  string
	}{
		{"composable_ha.api.tls_cert_file", c.API.TLSCertFile},
		{"composable_ha.api.tls_key_file", c.API.TLSKeyFile},
		{"composable_ha.api.auth_credentials_file", c.API.AuthCredentialsFile},
		{"composable_ha.postgres.dsn_file", c.Postgres.DSNFile},
		{"composable_ha.supervisor_tls.ca_file", c.SupervisorTLS.CAFile},
		{"composable_ha.supervisor_tls.client_cert_file", c.SupervisorTLS.ClientCertFile},
		{"composable_ha.supervisor_tls.client_key_file", c.SupervisorTLS.ClientKeyFile},
		{"composable_ha.valkey.password_file", c.Valkey.PasswordFile},
		{"composable_ha.valkey.ca_file", c.Valkey.CAFile},
		{"composable_ha.valkey.client_cert_file", c.Valkey.ClientCertFile},
		{"composable_ha.valkey.client_key_file", c.Valkey.ClientKeyFile},
		{"composable_ha.blocks_dir", c.BlocksDir},
		{"composable_ha.plugins_dir", c.PluginsDir},
	} {
		if err := validateCleanOptionalAbsPath(item.field, item.path); err != nil {
			return err
		}
	}
	if err := validateCleanOptionalRelSeccompPath("composable_ha.browser_seccomp_profile", c.BrowserSeccompProfile); err != nil {
		return err
	}
	if !c.Enabled {
		return nil
	}

	if !validK8sLabelValuePattern.MatchString(c.ReplicaID) {
		return errors.New("composable_ha.replica_id is required and must be a valid label value (1-63 alphanumeric/._- chars)")
	}

	host := strings.TrimSpace(c.API.Host)
	if host == "" || host != c.API.Host || strings.ContainsAny(host, " \t\r\n/") {
		return errors.New("composable_ha.api.host is required")
	}
	if c.API.Port < 1 || c.API.Port > 65535 {
		return errors.New("composable_ha.api.port must be between 1 and 65535")
	}
	if c.API.AuthCredentialsFile == "" {
		return errors.New("composable_ha.api.auth_credentials_file is required")
	}
	hasCert := c.API.TLSCertFile != ""
	hasKey := c.API.TLSKeyFile != ""
	if hasCert != hasKey {
		return errors.New("composable_ha.api.tls_cert_file and tls_key_file must both be set or both empty")
	}
	if !isComposableHALoopbackHost(host) && (!hasCert || !hasKey) {
		return errors.New("composable_ha.api TLS cert and key are required when binding a non-loopback host")
	}

	if c.Postgres.DSNFile == "" {
		return errors.New("composable_ha.postgres.dsn_file is required")
	}
	if c.Postgres.MaxConnections < 1 || c.Postgres.MaxConnections > 256 {
		return errors.New("composable_ha.postgres.max_connections must be between 1 and 256")
	}
	if c.Postgres.MinConnections < 0 || c.Postgres.MinConnections > c.Postgres.MaxConnections {
		return errors.New("composable_ha.postgres.min_connections must be between 0 and max_connections")
	}
	if c.Postgres.StartupTimeoutSeconds < 1 || c.Postgres.StartupTimeoutSeconds > 120 {
		return errors.New("composable_ha.postgres.startup_timeout_seconds must be between 1 and 120")
	}
	if c.Postgres.OperationTimeoutSeconds < 1 || c.Postgres.OperationTimeoutSeconds > 60 {
		return errors.New("composable_ha.postgres.operation_timeout_seconds must be between 1 and 60")
	}

	// Production HA supervisor communication mandates mTLS client cert, key, CA, and K8s TLS secret.
	if c.SupervisorTLS.CAFile == "" {
		return errors.New("composable_ha.supervisor_tls.ca_file is required")
	}
	if c.SupervisorTLS.ClientCertFile == "" {
		return errors.New("composable_ha.supervisor_tls.client_cert_file is required")
	}
	if c.SupervisorTLS.ClientKeyFile == "" {
		return errors.New("composable_ha.supervisor_tls.client_key_file is required")
	}
	if !validK8sDNSLabelPattern.MatchString(c.SupervisorTLS.SecretName) {
		return errors.New("composable_ha.supervisor_tls.secret_name must be a valid RFC 1123 Kubernetes secret name")
	}
	if sn := strings.TrimSpace(c.SupervisorTLS.ServerName); sn != "" && (sn != c.SupervisorTLS.ServerName || strings.ContainsAny(sn, " \t\r\n/")) {
		return errors.New("composable_ha.supervisor_tls.server_name contains invalid characters")
	}

	if c.Valkey.Enabled {
		addr := strings.TrimSpace(c.Valkey.Address)
		if addr == "" || addr != c.Valkey.Address {
			return errors.New("composable_ha.valkey.address is required when valkey.enabled=true")
		}
		vHost, _, err := net.SplitHostPort(addr)
		if err != nil || strings.TrimSpace(vHost) == "" {
			return errors.New("composable_ha.valkey.address must be host:port")
		}
		if !c.Valkey.EffectiveTLSRequired() && !isComposableHALoopbackHost(vHost) {
			return errors.New("composable_ha.valkey.tls_required=false is allowed only for loopback addresses")
		}
		if (c.Valkey.ClientCertFile != "") != (c.Valkey.ClientKeyFile != "") {
			return errors.New("composable_ha.valkey client_cert_file and client_key_file must both be set or both empty")
		}
		if c.Valkey.DB < 0 || c.Valkey.DB > 15 {
			return errors.New("composable_ha.valkey.db must be between 0 and 15")
		}
		if ch := strings.TrimSpace(c.Valkey.Channel); ch == "" || strings.ContainsAny(ch, " \t\r\n\x00") {
			return errors.New("composable_ha.valkey.channel must be a non-empty channel name without whitespace")
		}
	}

	if strings.TrimSpace(c.DefaultNetworkPolicyRef) != "" && !IsValidCapabilityID(c.DefaultNetworkPolicyRef) {
		return fmt.Errorf("composable_ha.default_network_policy_ref %q is invalid", c.DefaultNetworkPolicyRef)
	}
	if bin := strings.TrimSpace(c.RuntimeBinaryPath); bin == "" || !strings.HasPrefix(bin, "/") || strings.Contains(bin, "..") || strings.ContainsAny(bin, " \t\r\n\x00") {
		return errors.New("composable_ha.runtime_binary_path must be a clean absolute container path")
	}

	// Enforce distinct secret/key file roles so no key or credential file aliases another.
	secretRoles := []struct {
		role string
		path string
	}{
		{"api.auth_credentials_file", c.API.AuthCredentialsFile},
		{"api.tls_key_file", c.API.TLSKeyFile},
		{"postgres.dsn_file", c.Postgres.DSNFile},
		{"supervisor_tls.client_key_file", c.SupervisorTLS.ClientKeyFile},
		{"valkey.password_file", c.Valkey.PasswordFile},
		{"valkey.client_key_file", c.Valkey.ClientKeyFile},
	}
	for i := 0; i < len(secretRoles); i++ {
		if secretRoles[i].path == "" {
			continue
		}
		pi := filepath.Clean(secretRoles[i].path)
		for j := i + 1; j < len(secretRoles); j++ {
			if secretRoles[j].path == "" {
				continue
			}
			if pi == filepath.Clean(secretRoles[j].path) {
				return fmt.Errorf("composable_ha.%s and composable_ha.%s must be distinct files", secretRoles[i].role, secretRoles[j].role)
			}
		}
	}
	return nil
}

func (c *ComposableHAConfig) load(v *viper.Viper) error {
	if err := bindEnvDefaults(v, "composable_ha", defaultComposableHAConfig()); err != nil {
		return fmt.Errorf("bind config %q: %w", "composable_ha", err)
	}
	var wrap struct {
		ComposableHA ComposableHAConfig `mapstructure:"composable_ha"`
	}
	if err := v.Unmarshal(&wrap); err != nil {
		return fmt.Errorf("parse config %q: %w", "composable_ha", err)
	}
	if sub := v.Sub("composable_ha"); sub != nil {
		var strictCheck ComposableHAConfig
		if err := sub.UnmarshalExact(&strictCheck); err != nil {
			return fmt.Errorf("parse config %q: %w", "composable_ha", err)
		}
	}
	*c = wrap.ComposableHA
	return c.Validate()
}

// ComposableHA is the committed HA Composable configuration.
var ComposableHA = defaultComposableHAConfig()

func init() {
	register(func(v *viper.Viper) (commit, error) {
		c := &ComposableHAConfig{}
		if err := c.load(v); err != nil {
			return nil, err
		}
		return func() error { ComposableHA = c; return nil }, nil
	})
}
