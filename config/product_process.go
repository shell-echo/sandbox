package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/shell-echo/sandbox/internal/secretref"
	"github.com/shell-echo/sandbox/option"
	"github.com/spf13/viper"
)

const (
	defaultProductProcessAPIHost   = "127.0.0.1"
	defaultProductProcessAPIPort   = 8082
	ProductLegacyDevelopmentSchema = "sandbox.product-process.legacy-development.v1"
	ProductProductionSchemaV2      = "sandbox.product-process.v2"
	ProductProductionSchemaV3      = "sandbox.product-process.v3"
	ProductUnixMaterialProviderV1  = UnixWorkloadMaterialProviderV1
)

// ProductDeploymentLevel is the assurance level requested for the Product
// process. Phase 6 Slice 1 intentionally composes only the development level.
type ProductDeploymentLevel string

const (
	ProductDevelopmentLevel ProductDeploymentLevel = "development"
	ProductStandaloneLevel  ProductDeploymentLevel = "standalone"
	ProductProductionLevel  ProductDeploymentLevel = "production"
)

// ProductProcessConfig configures the independent Product process. It does not
// configure the Provider, Gateway, Guest process, Browser, Desktop, or local
// /instances listeners. Its Guest-control listener is Product-owned.
type ProductProcessConfig struct {
	SchemaVersion              string                         `mapstructure:"schema_version"`
	Enabled                    bool                           `mapstructure:"enabled"`
	DeploymentLevel            ProductDeploymentLevel         `mapstructure:"deployment_level"`
	API                        option.HTTP                    `mapstructure:"api"`
	GuestControl               option.HTTP                    `mapstructure:"guest_control"`
	GuestControlMaxConnections int                            `mapstructure:"guest_control_max_connections"`
	TLS                        ProductTLSConfig               `mapstructure:"tls"`
	Postgres                   ProductPostgresConfig          `mapstructure:"postgres"`
	Identity                   ProductIdentityConfig          `mapstructure:"identity"`
	Materials                  ProductMaterialsConfig         `mapstructure:"materials"`
	ObjectStorage              ProductObjectStorageConfig     `mapstructure:"object_storage"`
	Capabilities               ProductCapabilitiesConfig      `mapstructure:"capabilities"`
	Web                        ProductWebConfig               `mapstructure:"web"`
	ProviderExecution          ProductProviderExecutionConfig `mapstructure:"provider_execution"`
	PrivateGuestReceipt        bool                           `mapstructure:"private_guest_receipt"`
}

// ProductTLSConfig selects either explicit historical v2 material bindings or
// the v3 profile-bound remote signer and private Guest peer CRL. Development
// leaves it empty.
type ProductTLSConfig struct {
	CertificateBindingID       string `mapstructure:"certificate_binding_id"`
	PrivateKeyBindingID        string `mapstructure:"private_key_binding_id"`
	ExpectedServerName         string `mapstructure:"expected_server_name"`
	SecurityProfilePath        string `mapstructure:"security_profile_path"`
	SecurityProfileDigest      string `mapstructure:"security_profile_digest"`
	AgentSocket                string `mapstructure:"agent_socket"`
	AgentUID                   uint32 `mapstructure:"agent_uid"`
	AgentGID                   uint32 `mapstructure:"agent_gid"`
	OperationTimeoutMillis     int    `mapstructure:"operation_timeout_millis"`
	PeerCRLRoleFile            string `mapstructure:"peer_crl_role_file"`
	PeerCRLRoleDigest          string `mapstructure:"peer_crl_role_digest"`
	PeerCRLSourceMappingDigest string `mapstructure:"peer_crl_source_mapping_digest"`
}

// ProductPostgresConfig contains non-secret connection policy plus either the
// development DSN file or the production runtime-registry binding ID.
type ProductPostgresConfig struct {
	DSNFile                    string `mapstructure:"dsn_file"`
	RuntimeDSNBindingID        string `mapstructure:"runtime_dsn_binding_id"`
	RuntimeRole                string `mapstructure:"runtime_role"`
	ClientAgentSocket          string `mapstructure:"client_agent_socket"`
	ClientAgentUID             uint32 `mapstructure:"client_agent_uid"`
	ClientAgentGID             uint32 `mapstructure:"client_agent_gid"`
	PeerCRLRoleFile            string `mapstructure:"peer_crl_role_file"`
	PeerCRLRoleDigest          string `mapstructure:"peer_crl_role_digest"`
	PeerCRLSourceMappingDigest string `mapstructure:"peer_crl_source_mapping_digest"`
	StartupTimeoutSeconds      int    `mapstructure:"startup_timeout_seconds"`
	OperationTimeoutSeconds    int    `mapstructure:"operation_timeout_seconds"`
	MaxConnections             int32  `mapstructure:"max_connections"`
	MinConnections             int32  `mapstructure:"min_connections"`
}

// ProductIdentityConfig selects either the development-only frozen bearer
// binding file or the production signed-token verification policy.
type ProductIdentityConfig struct {
	BindingsFile            string `mapstructure:"bindings_file"`
	Issuer                  string `mapstructure:"issuer"`
	Audience                string `mapstructure:"audience"`
	KeyRingBindingID        string `mapstructure:"key_ring_binding_id"`
	ClockSkewSeconds        int    `mapstructure:"clock_skew_seconds"`
	MaxTokenLifetimeSeconds int    `mapstructure:"max_token_lifetime_seconds"`
}

type ProductMaterialsConfig = RoleMaterialsConfig
type ProductMaterialProviderConfig = RoleMaterialProviderConfig
type ProductMaterialBindingConfig = RoleMaterialBindingConfig

func defaultProductProcessConfig() *ProductProcessConfig {
	return &ProductProcessConfig{
		SchemaVersion:   ProductLegacyDevelopmentSchema,
		DeploymentLevel: ProductDevelopmentLevel,
		API:             option.HTTP{Host: defaultProductProcessAPIHost, Port: defaultProductProcessAPIPort},
		Postgres: ProductPostgresConfig{
			StartupTimeoutSeconds:   10,
			OperationTimeoutSeconds: 3,
			MaxConnections:          8,
			MinConnections:          1,
		},
		Identity: ProductIdentityConfig{
			ClockSkewSeconds:        30,
			MaxTokenLifetimeSeconds: 900,
		},
	}
}

// Validate rejects partial or broader-than-implemented Product composition.
// Disabled defaults remain inert so existing Provider/local commands are not
// forced to supply Product secrets.
func (c *ProductProcessConfig) Validate() error {
	if c == nil {
		return errors.New("product_process configuration is required")
	}
	if c.PrivateGuestReceipt && (!c.Enabled || c.SchemaVersion != ProductProductionSchemaV3 || c.DeploymentLevel != ProductProductionLevel) {
		return errors.New("Product private Guest receipt requires the explicit v3 production role")
	}
	if !c.Enabled {
		if !c.ProviderExecution.isZero() {
			return errors.New("product_process.provider_execution requires product_process.enabled=true")
		}
		return nil
	}
	if err := c.API.Validate(); err != nil {
		return fmt.Errorf("product_process.api: %w", err)
	}
	if net.ParseIP(c.API.Host) == nil {
		return errors.New("product_process.api.host must be an explicit IP address")
	}
	if c.Postgres.StartupTimeoutSeconds < 1 || c.Postgres.StartupTimeoutSeconds > 60 {
		return errors.New("product_process.postgres.startup_timeout_seconds must be between 1 and 60")
	}
	if c.Postgres.OperationTimeoutSeconds < 1 || c.Postgres.OperationTimeoutSeconds > 30 {
		return errors.New("product_process.postgres.operation_timeout_seconds must be between 1 and 30")
	}
	if c.Postgres.MaxConnections < 1 || c.Postgres.MaxConnections > 64 {
		return errors.New("product_process.postgres.max_connections must be between 1 and 64")
	}
	if c.Postgres.MinConnections < 0 || c.Postgres.MinConnections > c.Postgres.MaxConnections {
		return errors.New("product_process.postgres.min_connections must be between 0 and max_connections")
	}
	switch c.DeploymentLevel {
	case ProductDevelopmentLevel:
		return c.validateDevelopment()
	case ProductProductionLevel:
		return c.validateProduction()
	case ProductStandaloneLevel:
		return errors.New("product_process.deployment_level standalone is not a Phase 6 production assurance level")
	default:
		return fmt.Errorf("product_process.deployment_level %q is invalid", c.DeploymentLevel)
	}
}

func (c *ProductProcessConfig) validateDevelopment() error {
	if c.SchemaVersion != ProductLegacyDevelopmentSchema {
		return errors.New("development Product configuration must use the explicit legacy-development schema")
	}
	if !exactLoopbackIP(c.API.Host) {
		return errors.New("product_process.api.host must be an explicit loopback IP in development")
	}
	if err := validateAbsoluteSecretPath("product_process.postgres.dsn_file", c.Postgres.DSNFile); err != nil {
		return err
	}
	if err := validateAbsoluteSecretPath("product_process.identity.bindings_file", c.Identity.BindingsFile); err != nil {
		return err
	}
	if filepath.Clean(c.Postgres.DSNFile) == filepath.Clean(c.Identity.BindingsFile) {
		return errors.New("Product PostgreSQL and identity secrets must use different files")
	}
	if c.GuestControl != (option.HTTP{}) || c.GuestControlMaxConnections != 0 || c.TLS != (ProductTLSConfig{}) || c.Postgres.RuntimeRole != "" ||
		c.Postgres.ClientAgentSocket != "" || c.Postgres.ClientAgentUID != 0 || c.Postgres.ClientAgentGID != 0 || c.Identity.Issuer != "" ||
		c.Postgres.PeerCRLRoleFile != "" || c.Postgres.PeerCRLRoleDigest != "" || c.Postgres.PeerCRLSourceMappingDigest != "" ||
		c.Identity.Audience != "" || c.Postgres.RuntimeDSNBindingID != "" || c.Identity.KeyRingBindingID != "" || !c.Materials.IsZero() ||
		!c.ProviderExecution.isZero() {
		return errors.New("production Product authority is not accepted in development mode")
	}
	return nil
}

var postgresRolePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

func (c *ProductProcessConfig) validateProduction() error {
	if c.SchemaVersion != ProductProductionSchemaV2 && c.SchemaVersion != ProductProductionSchemaV3 {
		return errors.New("production Product configuration must use an explicit supported schema")
	}
	if c.Postgres.DSNFile != "" || c.Identity.BindingsFile != "" {
		return errors.New("development Product identity or database authority is forbidden in production")
	}
	bindings, err := c.Materials.DecodeBindings(secretref.RoleProduct)
	if err != nil {
		return err
	}
	type materialSelection struct {
		name, id string
		purpose  secretref.Purpose
	}
	selections := []materialSelection{
		{"runtime DSN", c.Postgres.RuntimeDSNBindingID, secretref.PurposePostgresRuntimeDSN},
		{"identity key ring", c.Identity.KeyRingBindingID, secretref.PurposeIdentityKeyRing},
	}
	if c.SchemaVersion == ProductProductionSchemaV2 {
		if c.Postgres.ClientAgentSocket != "" || c.Postgres.ClientAgentUID != 0 || c.Postgres.ClientAgentGID != 0 ||
			c.Postgres.PeerCRLRoleFile != "" || c.Postgres.PeerCRLRoleDigest != "" || c.Postgres.PeerCRLSourceMappingDigest != "" {
			return errors.New("Product v2 cannot select a PostgreSQL client signer")
		}
		if c.TLS.SecurityProfilePath != "" || c.TLS.SecurityProfileDigest != "" || c.TLS.AgentSocket != "" ||
			c.TLS.AgentUID != 0 || c.TLS.AgentGID != 0 || c.TLS.OperationTimeoutMillis != 0 ||
			c.TLS.PeerCRLRoleFile != "" || c.TLS.PeerCRLRoleDigest != "" || c.TLS.PeerCRLSourceMappingDigest != "" ||
			c.GuestControl != (option.HTTP{}) || c.GuestControlMaxConnections != 0 {
			return errors.New("Product v2 TLS cannot select a live signer")
		}
		selections = append(selections,
			materialSelection{"TLS certificate", c.TLS.CertificateBindingID, secretref.PurposeTLSCertificate},
			materialSelection{"TLS private key", c.TLS.PrivateKeyBindingID, secretref.PurposeTLSPrivateKey})
		if err := c.ProviderExecution.validate(c.Postgres.OperationTimeoutSeconds); err != nil {
			return err
		}
		if c.ProviderExecution.Enabled {
			selections = append(selections,
				materialSelection{"Provider CA bundle", c.ProviderExecution.CABundleBindingID, secretref.PurposeCABundle},
				materialSelection{"Provider client certificate", c.ProviderExecution.ClientCertBindingID, secretref.PurposeProviderClientCert},
				materialSelection{"Provider client private key", c.ProviderExecution.ClientKeyBindingID, secretref.PurposeProviderClientKey},
				materialSelection{"Provider admission signing key", c.ProviderExecution.SigningKeyBindingID, secretref.PurposeAdmissionSigning})
		}
	} else {
		if !c.ProviderExecution.isZero() {
			return errors.New("product_process.provider_execution is only supported on Product production schema v2")
		}
		if validateAbsoluteSecretPath("Product PostgreSQL client agent socket", c.Postgres.ClientAgentSocket) != nil ||
			validateAbsoluteSecretPath("Product PostgreSQL peer CRL role", c.Postgres.PeerCRLRoleFile) != nil ||
			!providerSHA256Pattern.MatchString(c.Postgres.PeerCRLRoleDigest) ||
			!providerSHA256Pattern.MatchString(c.Postgres.PeerCRLSourceMappingDigest) ||
			c.Postgres.PeerCRLRoleFile == c.Postgres.ClientAgentSocket ||
			c.Postgres.PeerCRLRoleFile == c.TLS.PeerCRLRoleFile ||
			c.Postgres.PeerCRLRoleFile == c.TLS.SecurityProfilePath ||
			c.Postgres.PeerCRLRoleFile == c.Materials.Provider.SocketPath ||
			c.Postgres.ClientAgentSocket == c.TLS.AgentSocket || c.Postgres.ClientAgentSocket == c.TLS.SecurityProfilePath ||
			c.Postgres.ClientAgentSocket == c.TLS.PeerCRLRoleFile || c.Postgres.ClientAgentSocket == c.Materials.Provider.SocketPath ||
			c.Postgres.ClientAgentUID == 0 || c.Postgres.ClientAgentGID == 0 ||
			c.Postgres.ClientAgentUID == c.TLS.AgentUID || c.Postgres.ClientAgentGID == c.TLS.AgentGID {
			return errors.New("Product v3 requires a distinct purpose-bound PostgreSQL client signer")
		}
		if c.TLS.CertificateBindingID != "" || c.TLS.PrivateKeyBindingID != "" || c.TLS.ExpectedServerName != "" ||
			validateAbsoluteSecretPath("Product security profile", c.TLS.SecurityProfilePath) != nil ||
			validateAbsoluteSecretPath("Product TLS agent socket", c.TLS.AgentSocket) != nil ||
			validateAbsoluteSecretPath("Product peer CRL role", c.TLS.PeerCRLRoleFile) != nil ||
			c.TLS.SecurityProfilePath == c.TLS.AgentSocket || c.TLS.SecurityProfilePath == c.TLS.PeerCRLRoleFile ||
			c.TLS.AgentSocket == c.TLS.PeerCRLRoleFile ||
			c.TLS.AgentSocket == c.Materials.Provider.SocketPath ||
			c.TLS.PeerCRLRoleFile == c.Materials.Provider.SocketPath ||
			c.TLS.SecurityProfilePath == c.Materials.Provider.SocketPath ||
			!providerSHA256Pattern.MatchString(c.TLS.SecurityProfileDigest) || c.TLS.AgentUID == 0 || c.TLS.AgentGID == 0 ||
			!providerSHA256Pattern.MatchString(c.TLS.PeerCRLRoleDigest) ||
			!providerSHA256Pattern.MatchString(c.TLS.PeerCRLSourceMappingDigest) ||
			c.TLS.OperationTimeoutMillis < 1000 || c.TLS.OperationTimeoutMillis > 30_000 {
			return errors.New("Product v3 TLS must use only a pinned live signer")
		}
		if err := c.GuestControl.Validate(); err != nil || net.ParseIP(c.GuestControl.Host) == nil ||
			c.GuestControl.Port == c.API.Port || c.GuestControlMaxConnections < 1 || c.GuestControlMaxConnections > 4096 {
			return errors.New("Product v3 requires a separate numeric private Guest-control listener")
		}
	}
	if len(bindings) != len(selections) {
		return errors.New("production Product material bindings must contain exactly the selected authorities")
	}
	selected := make(map[string]struct{}, len(selections))
	for _, selection := range selections {
		binding, ok := bindings[selection.id]
		if !ok || binding.Purpose != selection.purpose || binding.TenantID != secretref.SystemTenant || binding.Role != secretref.RoleProduct {
			return fmt.Errorf("production Product %s binding is invalid", selection.name)
		}
		if _, duplicate := selected[selection.id]; duplicate {
			return errors.New("production Product material binding selections must be distinct")
		}
		selected[selection.id] = struct{}{}
	}
	if c.SchemaVersion == ProductProductionSchemaV2 {
		if bindings[c.TLS.CertificateBindingID].Version != bindings[c.TLS.PrivateKeyBindingID].Version {
			return errors.New("production Product TLS bindings must select one version")
		}
		if c.ProviderExecution.Enabled &&
			bindings[c.ProviderExecution.ClientCertBindingID].Version != bindings[c.ProviderExecution.ClientKeyBindingID].Version {
			return errors.New("production Product Provider mTLS bindings must select one version")
		}
		if !validProductServerName(c.TLS.ExpectedServerName) {
			return errors.New("production Product TLS expected_server_name is invalid")
		}
	}
	if !postgresRolePattern.MatchString(c.Postgres.RuntimeRole) {
		return errors.New("production Product runtime database role must be an explicit identifier")
	}
	if c.Materials.Provider.CacheSeconds < 1 || c.Materials.Provider.CacheSeconds > 60 {
		return errors.New("production Product runtime material cache_seconds must be between 1 and 60")
	}
	if !validProductIdentityIssuer(c.Identity.Issuer) || !validProductIdentityURI(c.Identity.Audience) {
		return errors.New("production Product identity issuer and audience must be canonical absolute URIs")
	}
	if c.Identity.ClockSkewSeconds < 0 || c.Identity.ClockSkewSeconds > 120 {
		return errors.New("product_process.identity.clock_skew_seconds must be between 0 and 120")
	}
	if c.Identity.MaxTokenLifetimeSeconds < 60 || c.Identity.MaxTokenLifetimeSeconds > 3600 {
		return errors.New("product_process.identity.max_token_lifetime_seconds must be between 60 and 3600")
	}
	return c.validateStorageAndCapabilities()
}

func validProductServerName(value string) bool {
	if value == "" || len(value) > 253 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n\t /\\") {
		return false
	}
	parsed := net.ParseIP(value)
	if parsed != nil {
		return parsed.String() == value
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func validProductIdentityIssuer(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == "" && parsed.String() == value &&
		strings.TrimSpace(value) == value && len(value) <= 2048
}

func validProductIdentityURI(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.IsAbs() && (parsed.Host != "" || parsed.Opaque != "") && parsed.Fragment == "" && parsed.String() == value &&
		strings.TrimSpace(value) == value && len(value) <= 2048
}

func exactLoopbackIP(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateAbsoluteSecretPath(name, value string) error {
	if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") || !filepath.IsAbs(value) {
		return fmt.Errorf("%s must be a clean absolute path", name)
	}
	if filepath.Clean(value) != value {
		return fmt.Errorf("%s must be a clean absolute path", name)
	}
	return nil
}

// ProductProcess is the committed independent Product process configuration.
var ProductProcess = defaultProductProcessConfig()

func init() {
	register(func(v *viper.Viper) (commit, error) {
		if err := bindEnvDefaults(v, "product_process", defaultProductProcessConfig()); err != nil {
			return nil, fmt.Errorf("bind config %q: %w", "product_process", err)
		}
		section := v.Sub("product_process")
		if section == nil {
			return nil, errors.New("parse config \"product_process\": section unavailable")
		}
		candidate := &ProductProcessConfig{}
		if err := section.UnmarshalExact(candidate); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", "product_process", err)
		}
		if err := candidate.Validate(); err != nil {
			return nil, err
		}
		return func() error { ProductProcess = candidate; return nil }, nil
	})
}
