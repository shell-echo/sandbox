package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
	"github.com/spf13/viper"
)

const (
	defaultFleetHost                  = "127.0.0.1"
	defaultFleetPort                  = 8088
	defaultFleetSessionTTLSeconds     = 1800 // 30 minutes
	defaultFleetIdleTTLSeconds        = 900  // 15 minutes
	defaultFleetMaxSessions           = 64
	defaultFleetSyncIntervalSeconds   = 5
	defaultFleetMinSyncIntervalMs     = 1000
	defaultFleetStaleAfterSeconds     = 15
	defaultFleetMaxWorkspaces         = 512
	defaultFleetMaxQuarantined        = 256
	defaultFleetMaxEventQueue         = 256
	defaultFleetMaxConcurrentRequests = 32
	defaultFleetAuditMaxEntries       = 512
	defaultFleetLiveTicketTTLSeconds  = 60
	defaultFleetLiveLeaseTTLSeconds   = 30
	defaultFleetMetricsHost           = "127.0.0.1"
	defaultFleetMetricsPort           = 9088
	defaultFleetOIDCClockSkewSeconds  = 30
	maxFleetOIDCClockSkewSeconds      = 120
	defaultFleetBreakGlassMaxTTLSec   = 900
	maxFleetBreakGlassMaxTTLSec       = 3600

	minFleetSessionTTLSeconds   = 60
	maxFleetSessionTTLSeconds   = 14400 // 4 hours
	minFleetIdleTTLSeconds      = 60
	maxFleetSessions            = 1024
	minFleetSyncIntervalSeconds = 1
	maxFleetSyncIntervalSeconds = 300
	minFleetMinSyncIntervalMs   = 100
	maxFleetMinSyncIntervalMs   = 60000
	minFleetStaleAfterSeconds   = 3
	maxFleetStaleAfterSeconds   = 600
	maxFleetWorkspaces          = 4096
	maxFleetQuarantined         = 2048
	minFleetEventQueue          = 16
	maxFleetEventQueue          = 4096
	maxFleetConcurrentRequests  = 256
	maxFleetAllowedOrigins      = 8
	minFleetAuditMaxEntries     = 16
	maxFleetAuditMaxEntries     = 4096
	minFleetLiveTicketTTL       = 10
	maxFleetLiveTicketTTL       = 60
	minFleetLiveLeaseTTL        = 5
	maxFleetLiveLeaseTTL        = 120
	maxFleetK8sClusters         = 32
	maxFleetFederationPeers     = 32
)

// FleetMode selects the deployment boundary of the optional Fleet Console.
// Solo mode is strictly development-only (loopback cleartext HTTP + local
// composable source). Enterprise mode requires TLS, independent read-only
// Enterprise sources, immutable audit persistence, and cryptographic Break-Glass
// (ADR 0064).
type FleetMode string

const (
	FleetModeDefault    FleetMode = ""
	FleetModeSolo       FleetMode = "solo"
	FleetModeEnterprise FleetMode = "enterprise"
)

// FleetAuthMode selects the authentication mechanism for the optional Fleet
// Console listener. It is intentionally independent from server.api_auth.
type FleetAuthMode string

const (
	FleetAuthNone       FleetAuthMode = ""
	FleetAuthBearerFile FleetAuthMode = "bearer_file"
	FleetAuthOIDCJWT    FleetAuthMode = "oidc_jwt"
	FleetAuthMTLS       FleetAuthMode = "mtls"
)

// FleetAuthConfig configures dedicated Fleet administrator credentials.
type FleetAuthConfig struct {
	Mode              FleetAuthMode `toml:"mode" mapstructure:"mode"`
	CredentialsFile   string        `toml:"credentials_file" mapstructure:"credentials_file"`
	OIDCIssuer        string        `toml:"oidc_issuer" mapstructure:"oidc_issuer"`
	OIDCAudience      string        `toml:"oidc_audience" mapstructure:"oidc_audience"`
	OIDCJWKSFile      string        `toml:"oidc_jwks_file" mapstructure:"oidc_jwks_file"`
	OIDCClockSkewSecs int           `toml:"oidc_clock_skew_seconds" mapstructure:"oidc_clock_skew_seconds"`
}

// FleetTLSConfig configures mandatory TLS (and optional mTLS) for Enterprise
// production Fleet Console listeners (ADR 0064).
type FleetTLSConfig struct {
	Enabled      bool   `toml:"enabled" mapstructure:"enabled"`
	CertFile     string `toml:"cert_file" mapstructure:"cert_file"`
	KeyFile      string `toml:"key_file" mapstructure:"key_file"`
	ClientCAFile string `toml:"client_ca_file" mapstructure:"client_ca_file"`
}

// FleetBreakGlassMode selects cryptographic Break-Glass verification for
// sensitive Enterprise Fleet capabilities (ADR 0064).
type FleetBreakGlassMode string

const (
	FleetBreakGlassNone        FleetBreakGlassMode = ""
	FleetBreakGlassDualEd25519 FleetBreakGlassMode = "ed25519_dual_approval"
)

// FleetBreakGlassConfig configures cryptographic dual-approval Break-Glass
// ticket verification and single-use replay persistence (ADR 0064).
type FleetBreakGlassConfig struct {
	Mode             FleetBreakGlassMode `toml:"mode" mapstructure:"mode"`
	KeyringFile      string              `toml:"keyring_file" mapstructure:"keyring_file"`
	ConsumedFile     string              `toml:"consumed_file" mapstructure:"consumed_file"`
	MaxTicketTTLSecs int                 `toml:"max_ticket_ttl_seconds" mapstructure:"max_ticket_ttl_seconds"`
}

// FleetMetricsConfig configures the dedicated low-cardinality Prometheus
// /metrics endpoint for Fleet Console observability (ADR 0064).
type FleetMetricsConfig struct {
	Enabled      bool     `toml:"enabled" mapstructure:"enabled"`
	Host         string   `toml:"host" mapstructure:"host"`
	Port         int      `toml:"port" mapstructure:"port"`
	AllowedHosts []string `toml:"allowed_hosts" mapstructure:"allowed_hosts"`
}

// FleetKubernetesClusterConfig configures one named Kubernetes cluster source
// inside a multi-cluster Enterprise Fleet Console deployment (ADR 0065).
type FleetKubernetesClusterConfig struct {
	ID                   string `toml:"id" mapstructure:"id"`
	ClusterAlias         string `toml:"cluster_alias" mapstructure:"cluster_alias"`
	InCluster            bool   `toml:"in_cluster" mapstructure:"in_cluster"`
	APIBaseURL           string `toml:"api_base_url" mapstructure:"api_base_url"`
	BearerTokenFile      string `toml:"bearer_token_file" mapstructure:"bearer_token_file"`
	CACertFile           string `toml:"ca_cert_file" mapstructure:"ca_cert_file"`
	Namespace            string `toml:"namespace" mapstructure:"namespace"`
	ControllerID         string `toml:"controller_id" mapstructure:"controller_id"`
	HardenedRuntimeClass string `toml:"hardened_runtime_class" mapstructure:"hardened_runtime_class"`
	MicroVMRuntimeClass  string `toml:"microvm_runtime_class" mapstructure:"microvm_runtime_class"`
}

// FleetFederationPeerConfig configures one hardened HTTPS/mTLS remote cluster
// or node peer participating in Fleet Federation (ADR 0065).
type FleetFederationPeerConfig struct {
	ID                 string `toml:"id" mapstructure:"id"`
	ClusterAlias       string `toml:"cluster_alias" mapstructure:"cluster_alias"`
	Endpoint           string `toml:"endpoint" mapstructure:"endpoint"`
	CAFile             string `toml:"ca_file" mapstructure:"ca_file"`
	ClientCertFile     string `toml:"client_cert_file" mapstructure:"client_cert_file"`
	ClientKeyFile      string `toml:"client_key_file" mapstructure:"client_key_file"`
	BearerTokenFile    string `toml:"bearer_token_file" mapstructure:"bearer_token_file"`
	EnableOps          bool   `toml:"enable_ops" mapstructure:"enable_ops"`
	EnableFramePreview bool   `toml:"enable_frame_preview" mapstructure:"enable_frame_preview"`
	EnableLive         bool   `toml:"enable_live" mapstructure:"enable_live"`
	EnablePlayback     bool   `toml:"enable_playback" mapstructure:"enable_playback"`
}

// FleetSessionStoreMode selects the Fleet browser session persistence backend.
type FleetSessionStoreMode string

const (
	FleetSessionStoreDefault FleetSessionStoreMode = ""
	FleetSessionStoreMemory  FleetSessionStoreMode = "memory"
	FleetSessionStoreRedis   FleetSessionStoreMode = "redis"
)

// FleetSessionStoreConfig configures single-replica memory or multi-replica
// Redis/Valkey HA browser session persistence (ADR 0065).
type FleetSessionStoreConfig struct {
	Mode                FleetSessionStoreMode `toml:"mode" mapstructure:"mode"`
	RedisAddress        string                `toml:"redis_address" mapstructure:"redis_address"`
	RedisUsername       string                `toml:"redis_username" mapstructure:"redis_username"`
	RedisPasswordFile   string                `toml:"redis_password_file" mapstructure:"redis_password_file"`
	RedisDB             int                   `toml:"redis_db" mapstructure:"redis_db"`
	RedisKeyPrefix      string                `toml:"redis_key_prefix" mapstructure:"redis_key_prefix"`
	RedisTLSRequired    bool                  `toml:"redis_tls_required" mapstructure:"redis_tls_required"`
	RedisCAFile         string                `toml:"redis_ca_file" mapstructure:"redis_ca_file"`
	RedisClientCertFile string                `toml:"redis_client_cert_file" mapstructure:"redis_client_cert_file"`
	RedisClientKeyFile  string                `toml:"redis_client_key_file" mapstructure:"redis_client_key_file"`
}

func (s FleetSessionStoreConfig) hasRedisFields() bool {
	return strings.TrimSpace(s.RedisAddress) != "" ||
		strings.TrimSpace(s.RedisUsername) != "" ||
		strings.TrimSpace(s.RedisPasswordFile) != "" ||
		s.RedisDB != 0 ||
		strings.TrimSpace(s.RedisKeyPrefix) != "" ||
		strings.TrimSpace(s.RedisCAFile) != "" ||
		strings.TrimSpace(s.RedisClientCertFile) != "" ||
		strings.TrimSpace(s.RedisClientKeyFile) != ""
}

func (s FleetSessionStoreConfig) hasNonDefaultConfig() bool {
	return (s.Mode != FleetSessionStoreDefault && s.Mode != FleetSessionStoreMemory) || s.hasRedisFields() || !s.RedisTLSRequired
}

// FleetEnterpriseSourceConfig selects independent read-only Enterprise
// inventory sources (never Local Composable Manager, ADR 0064 / ADR 0065).
type FleetEnterpriseSourceConfig struct {
	KubernetesEnabled  bool                           `toml:"kubernetes_enabled" mapstructure:"kubernetes_enabled"`
	KubernetesClusters []FleetKubernetesClusterConfig `toml:"kubernetes_clusters" mapstructure:"kubernetes_clusters"`
	Peers              []FleetFederationPeerConfig    `toml:"peers" mapstructure:"peers"`
}

// FleetOpsCapabilityConfig enables generation-fenced emergency infrastructure
// operations (revoke access, detach slot, destroy workspace) and audit trails.
type FleetOpsCapabilityConfig struct {
	Enabled bool `toml:"enabled" mapstructure:"enabled"`
}

// FleetFramePreviewCapabilityConfig enables strictly on-demand single-slot
// keyframe previews (zero background thumbnail walls).
type FleetFramePreviewCapabilityConfig struct {
	Enabled                 bool `toml:"enabled" mapstructure:"enabled"`
	RequireBreakGlassTicket bool `toml:"require_breakglass_ticket" mapstructure:"require_breakglass_ticket"`
}

// FleetLiveCapabilityConfig enables strictly on-demand live observation
// (terminal / RFB / WebRTC) and optional fenced human takeover.
type FleetLiveCapabilityConfig struct {
	Enabled                 bool `toml:"enabled" mapstructure:"enabled"`
	AllowTakeover           bool `toml:"allow_takeover" mapstructure:"allow_takeover"`
	RequireBreakGlassTicket bool `toml:"require_breakglass_ticket" mapstructure:"require_breakglass_ticket"`
	MaxTicketTTLSeconds     int  `toml:"max_ticket_ttl_seconds" mapstructure:"max_ticket_ttl_seconds"`
	ControlLeaseTTLSeconds  int  `toml:"control_lease_ttl_seconds" mapstructure:"control_lease_ttl_seconds"`
}

// FleetPlaybackCapabilityConfig enables strictly on-demand sanitized recording
// listing, optional operator start/finalize control, and Seekable WebM Range playback.
type FleetPlaybackCapabilityConfig struct {
	Enabled                 bool `toml:"enabled" mapstructure:"enabled"`
	AllowControl            bool `toml:"allow_control" mapstructure:"allow_control"`
	RequireBreakGlassTicket bool `toml:"require_breakglass_ticket" mapstructure:"require_breakglass_ticket"`
}

// FleetCapabilitiesConfig groups independently opt-in Fleet Console capabilities
// (ADR 0060). Every capability defaults to disabled.
type FleetCapabilitiesConfig struct {
	Ops          FleetOpsCapabilityConfig          `toml:"ops" mapstructure:"ops"`
	FramePreview FleetFramePreviewCapabilityConfig `toml:"frame_preview" mapstructure:"frame_preview"`
	Live         FleetLiveCapabilityConfig         `toml:"live" mapstructure:"live"`
	Playback     FleetPlaybackCapabilityConfig     `toml:"playback" mapstructure:"playback"`
}

// FleetConfig configures the strictly optional, default-off Sandbox Fleet
// Console operational observation module (ADR 0059 / ADR 0060 / ADR 0064).
type FleetConfig struct {
	Enabled               bool                        `toml:"enabled" mapstructure:"enabled"`
	Mode                  FleetMode                   `toml:"mode" mapstructure:"mode"`
	Host                  string                      `toml:"host" mapstructure:"host"`
	Port                  int                         `toml:"port" mapstructure:"port"`
	AllowedOrigins        []string                    `toml:"allowed_origins" mapstructure:"allowed_origins"`
	TLS                   FleetTLSConfig              `toml:"tls" mapstructure:"tls"`
	Auth                  FleetAuthConfig             `toml:"auth" mapstructure:"auth"`
	BreakGlass            FleetBreakGlassConfig       `toml:"breakglass" mapstructure:"breakglass"`
	Metrics               FleetMetricsConfig          `toml:"metrics" mapstructure:"metrics"`
	EnterpriseSource      FleetEnterpriseSourceConfig `toml:"enterprise_source" mapstructure:"enterprise_source"`
	SessionStore          FleetSessionStoreConfig     `toml:"session_store" mapstructure:"session_store"`
	Capabilities          FleetCapabilitiesConfig     `toml:"capabilities" mapstructure:"capabilities"`
	HAReplicaMode         bool                        `toml:"ha_replica_mode" mapstructure:"ha_replica_mode"`
	ReplicaID             string                      `toml:"replica_id" mapstructure:"replica_id"`
	RedactionKeyFile      string                      `toml:"redaction_key_file" mapstructure:"redaction_key_file"`
	DelegationIssuer      string                      `toml:"delegation_issuer" mapstructure:"delegation_issuer"`
	DelegationKeyFile     string                      `toml:"delegation_key_file" mapstructure:"delegation_key_file"`
	PolicyRevision        uint64                      `toml:"policy_revision" mapstructure:"policy_revision"`
	AuditMaxEntries       int                         `toml:"audit_max_entries" mapstructure:"audit_max_entries"`
	AuditLogFile          string                      `toml:"audit_log_file" mapstructure:"audit_log_file"`
	SessionTTLSeconds     int                         `toml:"session_ttl_seconds" mapstructure:"session_ttl_seconds"`
	IdleTTLSeconds        int                         `toml:"idle_ttl_seconds" mapstructure:"idle_ttl_seconds"`
	MaxSessions           int                         `toml:"max_sessions" mapstructure:"max_sessions"`
	SyncIntervalSeconds   int                         `toml:"sync_interval_seconds" mapstructure:"sync_interval_seconds"`
	MinSyncIntervalMs     int                         `toml:"min_sync_interval_ms" mapstructure:"min_sync_interval_ms"`
	StaleAfterSeconds     int                         `toml:"stale_after_seconds" mapstructure:"stale_after_seconds"`
	MaxWorkspaces         int                         `toml:"max_workspaces" mapstructure:"max_workspaces"`
	MaxQuarantined        int                         `toml:"max_quarantined" mapstructure:"max_quarantined"`
	MaxEventQueue         int                         `toml:"max_event_queue" mapstructure:"max_event_queue"`
	MaxConcurrentRequests int                         `toml:"max_concurrent_requests" mapstructure:"max_concurrent_requests"`
}

// Fleet holds the validated optional Fleet Console configuration.
var Fleet *FleetConfig

func defaultFleetConfig() FleetConfig {
	return FleetConfig{
		Enabled:        false,
		Mode:           FleetModeDefault,
		Host:           defaultFleetHost,
		Port:           defaultFleetPort,
		AllowedOrigins: []string{},
		TLS:            FleetTLSConfig{},
		Auth: FleetAuthConfig{
			OIDCClockSkewSecs: defaultFleetOIDCClockSkewSeconds,
		},
		BreakGlass: FleetBreakGlassConfig{
			MaxTicketTTLSecs: defaultFleetBreakGlassMaxTTLSec,
		},
		Metrics: FleetMetricsConfig{
			Enabled:      false,
			Host:         defaultFleetMetricsHost,
			Port:         defaultFleetMetricsPort,
			AllowedHosts: []string{},
		},
		EnterpriseSource: FleetEnterpriseSourceConfig{},
		SessionStore: FleetSessionStoreConfig{
			RedisTLSRequired: true,
		},
		Capabilities: FleetCapabilitiesConfig{
			Live: FleetLiveCapabilityConfig{
				MaxTicketTTLSeconds:    defaultFleetLiveTicketTTLSeconds,
				ControlLeaseTTLSeconds: defaultFleetLiveLeaseTTLSeconds,
			},
		},
		AuditMaxEntries:       defaultFleetAuditMaxEntries,
		AuditLogFile:          "",
		SessionTTLSeconds:     defaultFleetSessionTTLSeconds,
		IdleTTLSeconds:        defaultFleetIdleTTLSeconds,
		MaxSessions:           defaultFleetMaxSessions,
		SyncIntervalSeconds:   defaultFleetSyncIntervalSeconds,
		MinSyncIntervalMs:     defaultFleetMinSyncIntervalMs,
		StaleAfterSeconds:     defaultFleetStaleAfterSeconds,
		MaxWorkspaces:         defaultFleetMaxWorkspaces,
		MaxQuarantined:        defaultFleetMaxQuarantined,
		MaxEventQueue:         defaultFleetMaxEventQueue,
		MaxConcurrentRequests: defaultFleetMaxConcurrentRequests,
	}
}

// EffectiveMode returns the normalized Fleet deployment mode ("solo" or "enterprise").
func (c FleetConfig) EffectiveMode() FleetMode {
	if c.Mode == FleetModeEnterprise {
		return FleetModeEnterprise
	}
	return FleetModeSolo
}

// AnySensitiveCapabilityEnabled reports whether any content-bearing capability
// (frame_preview, live, or playback) is enabled.
func (c FleetConfig) AnySensitiveCapabilityEnabled() bool {
	return c.Capabilities.FramePreview.Enabled ||
		c.Capabilities.Live.Enabled ||
		c.Capabilities.Playback.Enabled
}

// AnyOptionalCapabilityEnabled reports whether at least one Phase 2 optional
// capability toggle is enabled.
func (c FleetConfig) AnyOptionalCapabilityEnabled() bool {
	return c.Capabilities.Ops.Enabled ||
		c.Capabilities.FramePreview.Enabled ||
		c.Capabilities.Live.Enabled ||
		c.Capabilities.Playback.Enabled
}

// EffectiveAllowedOrigins returns the canonical allowed origins list.
func (c FleetConfig) EffectiveAllowedOrigins() []string {
	if len(c.AllowedOrigins) > 0 {
		out := make([]string, len(c.AllowedOrigins))
		copy(out, c.AllowedOrigins)
		return out
	}
	scheme := "http"
	if c.TLS.Enabled || c.EffectiveMode() == FleetModeEnterprise {
		scheme = "https"
	}
	host := strings.TrimSpace(c.Host)
	if host == "" {
		host = defaultFleetHost
	} else if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	port := c.Port
	if port <= 0 {
		port = defaultFleetPort
	}
	if scheme == "https" && port == 443 {
		return []string{"https://" + host}
	}
	return []string{scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))}
}

// IsNonDefault reports whether any Fleet field deviates from the inert default.
func (c FleetConfig) IsNonDefault() bool {
	def := defaultFleetConfig()
	return c.Enabled != def.Enabled ||
		c.Mode != def.Mode ||
		c.Host != def.Host ||
		c.Port != def.Port ||
		len(c.AllowedOrigins) != 0 ||
		c.TLS != def.TLS ||
		c.Auth != def.Auth ||
		c.BreakGlass != def.BreakGlass ||
		c.Metrics.Enabled != def.Metrics.Enabled ||
		c.Metrics.Host != def.Metrics.Host ||
		c.Metrics.Port != def.Metrics.Port ||
		len(c.Metrics.AllowedHosts) != 0 ||
		c.EnterpriseSource.KubernetesEnabled != def.EnterpriseSource.KubernetesEnabled ||
		len(c.EnterpriseSource.KubernetesClusters) != 0 ||
		len(c.EnterpriseSource.Peers) != 0 ||
		c.SessionStore.hasNonDefaultConfig() ||
		c.HAReplicaMode != def.HAReplicaMode ||
		c.ReplicaID != "" ||
		c.RedactionKeyFile != "" ||
		c.DelegationIssuer != "" ||
		c.DelegationKeyFile != "" ||
		c.PolicyRevision != 0 ||
		c.Capabilities != def.Capabilities ||
		c.AuditMaxEntries != def.AuditMaxEntries ||
		strings.TrimSpace(c.AuditLogFile) != "" ||
		c.SessionTTLSeconds != def.SessionTTLSeconds ||
		c.IdleTTLSeconds != def.IdleTTLSeconds ||
		c.MaxSessions != def.MaxSessions ||
		c.SyncIntervalSeconds != def.SyncIntervalSeconds ||
		c.MinSyncIntervalMs != def.MinSyncIntervalMs ||
		c.StaleAfterSeconds != def.StaleAfterSeconds ||
		c.MaxWorkspaces != def.MaxWorkspaces ||
		c.MaxQuarantined != def.MaxQuarantined ||
		c.MaxEventQueue != def.MaxEventQueue ||
		c.MaxConcurrentRequests != def.MaxConcurrentRequests
}

// Validate checks FleetConfig invariants fail-closed. When Enabled is false,
// no auth configuration is required so Sandbox Core runs with zero friction.
func (c *FleetConfig) Validate() error {
	if c == nil {
		return nil
	}
	switch c.Mode {
	case FleetModeDefault, FleetModeSolo, FleetModeEnterprise:
	default:
		return fmt.Errorf("fleet.mode %q invalid (allowed: \"solo\", \"enterprise\")", c.Mode)
	}
	if !c.Enabled {
		mode := FleetAuthMode(strings.TrimSpace(string(c.Auth.Mode)))
		if mode != FleetAuthNone && mode != FleetAuthBearerFile && mode != FleetAuthOIDCJWT && mode != FleetAuthMTLS {
			return fmt.Errorf("fleet.auth.mode %q invalid (allowed: %q, %q, %q)", c.Auth.Mode, FleetAuthBearerFile, FleetAuthOIDCJWT, FleetAuthMTLS)
		}
		if mode == FleetAuthNone && strings.TrimSpace(c.Auth.CredentialsFile) != "" {
			return errors.New("fleet.auth.credentials_file requires fleet.auth.mode to be configured")
		}
		if c.AnyOptionalCapabilityEnabled() || c.Capabilities.Live.AllowTakeover || c.Capabilities.Playback.AllowControl {
			return errors.New("fleet.capabilities.* cannot be enabled while fleet.enabled=false")
		}
		if c.Metrics.Enabled {
			return errors.New("fleet.metrics.enabled cannot be true while fleet.enabled=false")
		}
		if c.HAReplicaMode || c.ReplicaID != "" || c.RedactionKeyFile != "" || c.DelegationIssuer != "" ||
			c.DelegationKeyFile != "" || c.PolicyRevision != 0 || c.EnterpriseSource.KubernetesEnabled ||
			len(c.EnterpriseSource.KubernetesClusters) > 0 || len(c.EnterpriseSource.Peers) > 0 ||
			c.SessionStore.hasNonDefaultConfig() {
			return errors.New("fleet enterprise/federation/ha fields cannot be configured while fleet.enabled=false")
		}
		return nil
	}

	if c.EffectiveMode() == FleetModeEnterprise {
		if err := c.validateEnterpriseTransportAndAuth(); err != nil {
			return err
		}
	} else {
		if c.TLS.Enabled {
			return errors.New("fleet.tls.enabled requires fleet.mode=\"enterprise\"")
		}
		if c.EnterpriseSource.KubernetesEnabled || len(c.EnterpriseSource.KubernetesClusters) > 0 || len(c.EnterpriseSource.Peers) > 0 {
			return errors.New("fleet.enterprise_source.* requires fleet.mode=\"enterprise\"")
		}
		if c.HAReplicaMode || c.ReplicaID != "" || c.RedactionKeyFile != "" ||
			c.DelegationIssuer != "" || c.DelegationKeyFile != "" || c.PolicyRevision != 0 ||
			c.SessionStore.hasNonDefaultConfig() {
			return errors.New("fleet federation/HA settings require fleet.mode=\"enterprise\"")
		}
		if err := c.validateSoloTransportAndAuth(); err != nil {
			return err
		}
	}

	if err := c.validateCommonBounds(); err != nil {
		return err
	}
	if c.EffectiveMode() == FleetModeEnterprise {
		if err := c.validateEnterpriseGovernance(); err != nil {
			return err
		}
		if err := c.validateEnterpriseFederationAndHA(); err != nil {
			return err
		}
	}
	if c.Metrics.Enabled {
		if err := c.validateMetricsConfig(); err != nil {
			return err
		}
	}
	return nil
}

func (c *FleetConfig) validateSoloTransportAndAuth() error {
	ip := net.ParseIP(c.Host)
	if ip == nil || !ip.IsLoopback() || c.Host != ip.String() {
		return fmt.Errorf("fleet.host %q must be a canonical literal loopback IP (127.0.0.1 or ::1) in Solo HTTP mode", c.Host)
	}
	if c.Port < 1 || c.Port > 65535 || c.Port == 80 {
		return fmt.Errorf("fleet.port %d must be between 1 and 65535 and cannot be default HTTP port 80 in Solo mode", c.Port)
	}
	if len(c.AllowedOrigins) > maxFleetAllowedOrigins {
		return fmt.Errorf("fleet.allowed_origins exceeds maximum %d entries", maxFleetAllowedOrigins)
	}
	seenOrigins := make(map[string]struct{}, len(c.AllowedOrigins))
	for i, raw := range c.AllowedOrigins {
		if err := validateSoloLoopbackOrigin(raw, c.Port); err != nil {
			return fmt.Errorf("fleet.allowed_origins[%d]: %w", i, err)
		}
		if _, dup := seenOrigins[raw]; dup {
			return fmt.Errorf("fleet.allowed_origins[%d]: duplicate origin %q", i, raw)
		}
		seenOrigins[raw] = struct{}{}
	}
	if c.Auth.Mode != FleetAuthBearerFile {
		return errors.New("fleet.enabled requires fleet.auth.mode=\"bearer_file\" with a valid credentials_file")
	}
	return validateCleanNonRootAbsPath("fleet.auth.credentials_file", c.Auth.CredentialsFile)
}

func (c *FleetConfig) validateEnterpriseTransportAndAuth() error {
	if !c.TLS.Enabled {
		return errors.New("fleet.mode=\"enterprise\" requires fleet.tls.enabled=true with cert_file and key_file")
	}
	if err := validateCleanNonRootAbsPath("fleet.tls.cert_file", c.TLS.CertFile); err != nil {
		return err
	}
	if err := validateCleanNonRootAbsPath("fleet.tls.key_file", c.TLS.KeyFile); err != nil {
		return err
	}
	if c.TLS.ClientCAFile != "" {
		if err := validateCleanNonRootAbsPath("fleet.tls.client_ca_file", c.TLS.ClientCAFile); err != nil {
			return err
		}
	}

	host := strings.TrimSpace(c.Host)
	if host == "" || host != c.Host {
		return errors.New("fleet.host is required in Enterprise mode")
	}
	if ip := net.ParseIP(host); ip != nil {
		if host != ip.String() {
			return fmt.Errorf("fleet.host %q must be canonical IP %q", host, ip.String())
		}
	} else {
		return fmt.Errorf("fleet.host %q must be a canonical literal bind IP in Enterprise mode", host)
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("fleet.port %d must be between 1 and 65535", c.Port)
	}
	if len(c.AllowedOrigins) == 0 {
		return errors.New("fleet.mode=\"enterprise\" requires explicit https:// fleet.allowed_origins")
	}
	if len(c.AllowedOrigins) > maxFleetAllowedOrigins {
		return fmt.Errorf("fleet.allowed_origins exceeds maximum %d entries", maxFleetAllowedOrigins)
	}
	seenOrigins := make(map[string]struct{}, len(c.AllowedOrigins))
	for i, raw := range c.AllowedOrigins {
		if err := validateEnterpriseHTTPSOrigin(raw, c.Port); err != nil {
			return fmt.Errorf("fleet.allowed_origins[%d]: %w", i, err)
		}
		if _, dup := seenOrigins[raw]; dup {
			return fmt.Errorf("fleet.allowed_origins[%d]: duplicate origin %q", i, raw)
		}
		seenOrigins[raw] = struct{}{}
	}

	switch c.Auth.Mode {
	case FleetAuthBearerFile:
		return validateCleanNonRootAbsPath("fleet.auth.credentials_file", c.Auth.CredentialsFile)
	case FleetAuthMTLS:
		if c.TLS.ClientCAFile == "" {
			return errors.New("fleet.auth.mode=\"mtls\" requires fleet.tls.client_ca_file")
		}
		return validateCleanNonRootAbsPath("fleet.auth.credentials_file", c.Auth.CredentialsFile)
	case FleetAuthOIDCJWT:
		iss := strings.TrimSpace(c.Auth.OIDCIssuer)
		u, err := url.Parse(iss)
		if iss == "" || iss != c.Auth.OIDCIssuer || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("fleet.auth.oidc_issuer must be a clean https:// URL")
		}
		aud := strings.TrimSpace(c.Auth.OIDCAudience)
		if aud == "" || aud != c.Auth.OIDCAudience || len(aud) > 256 {
			return errors.New("fleet.auth.oidc_audience is required (1..256 chars)")
		}
		if err := validateCleanNonRootAbsPath("fleet.auth.oidc_jwks_file", c.Auth.OIDCJWKSFile); err != nil {
			return err
		}
		skew := c.Auth.OIDCClockSkewSecs
		if skew < 0 || skew > maxFleetOIDCClockSkewSeconds {
			return fmt.Errorf("fleet.auth.oidc_clock_skew_seconds must be between 0 and %d", maxFleetOIDCClockSkewSeconds)
		}
		return nil
	default:
		return errors.New("fleet.mode=\"enterprise\" requires fleet.auth.mode in (\"oidc_jwt\", \"mtls\", \"bearer_file\")")
	}
}

func (c *FleetConfig) validateEnterpriseGovernance() error {
	if c.AnyOptionalCapabilityEnabled() {
		if err := validateCleanNonRootAbsPath("fleet.audit_log_file", c.AuditLogFile); err != nil {
			return errors.New("fleet.mode=\"enterprise\" requires durable fleet.audit_log_file when any optional capability is enabled")
		}
	}
	if c.AnySensitiveCapabilityEnabled() {
		if c.Capabilities.FramePreview.Enabled && !c.Capabilities.FramePreview.RequireBreakGlassTicket {
			return errors.New("fleet.mode=\"enterprise\" requires fleet.capabilities.frame_preview.require_breakglass_ticket=true")
		}
		if c.Capabilities.Live.Enabled && !c.Capabilities.Live.RequireBreakGlassTicket {
			return errors.New("fleet.mode=\"enterprise\" requires fleet.capabilities.live.require_breakglass_ticket=true")
		}
		if c.Capabilities.Playback.Enabled && !c.Capabilities.Playback.RequireBreakGlassTicket {
			return errors.New("fleet.mode=\"enterprise\" requires fleet.capabilities.playback.require_breakglass_ticket=true")
		}
		if c.HAReplicaMode {
			// ADR 0065 C1.1 / H09: Node-local consumed_file cannot prevent cross-replica
			// replay; HA mode requires an injected DistributedBreakGlassVerifier instead.
			if c.BreakGlass.Mode == FleetBreakGlassDualEd25519 {
				return errors.New("fleet.ha_replica_mode=true forbids node-local fleet.breakglass.mode=\"ed25519_dual_approval\"; inject a DistributedBreakGlassVerifier")
			}
		} else if c.BreakGlass.Mode != FleetBreakGlassDualEd25519 {
			return errors.New("fleet.mode=\"enterprise\" with sensitive capabilities requires fleet.breakglass.mode=\"ed25519_dual_approval\"")
		}
	}
	if c.BreakGlass.Mode != FleetBreakGlassNone {
		if c.BreakGlass.Mode != FleetBreakGlassDualEd25519 {
			return fmt.Errorf("fleet.breakglass.mode %q invalid (allowed: %q)", c.BreakGlass.Mode, FleetBreakGlassDualEd25519)
		}
		if err := validateCleanNonRootAbsPath("fleet.breakglass.keyring_file", c.BreakGlass.KeyringFile); err != nil {
			return err
		}
		if err := validateCleanNonRootAbsPath("fleet.breakglass.consumed_file", c.BreakGlass.ConsumedFile); err != nil {
			return err
		}
		ttl := c.BreakGlass.MaxTicketTTLSecs
		if ttl == 0 {
			ttl = defaultFleetBreakGlassMaxTTLSec
		}
		if ttl < 30 || ttl > maxFleetBreakGlassMaxTTLSec {
			return fmt.Errorf("fleet.breakglass.max_ticket_ttl_seconds must be between 30 and %d", maxFleetBreakGlassMaxTTLSec)
		}
	}
	return nil
}

func (c *FleetConfig) validateEnterpriseFederationAndHA() error {
	if c.EnterpriseSource.KubernetesEnabled && len(c.EnterpriseSource.KubernetesClusters) > 0 {
		return errors.New("fleet.enterprise_source.kubernetes_enabled and kubernetes_clusters are mutually exclusive")
	}
	if len(c.EnterpriseSource.KubernetesClusters) > maxFleetK8sClusters {
		return fmt.Errorf("fleet.enterprise_source.kubernetes_clusters exceeds maximum %d entries", maxFleetK8sClusters)
	}
	if len(c.EnterpriseSource.Peers) > maxFleetFederationPeers {
		return fmt.Errorf("fleet.enterprise_source.peers exceeds maximum %d entries", maxFleetFederationPeers)
	}

	seenIDs := make(map[string]struct{})
	for i, kc := range c.EnterpriseSource.KubernetesClusters {
		if !isFleetSlug(kc.ID) {
			return fmt.Errorf("fleet.enterprise_source.kubernetes_clusters[%d].id %q must match ^[a-z0-9][a-z0-9-]{0,31}$", i, kc.ID)
		}
		if _, dup := seenIDs[kc.ID]; dup {
			return fmt.Errorf("fleet.enterprise_source.kubernetes_clusters[%d].id %q is duplicated", i, kc.ID)
		}
		seenIDs[kc.ID] = struct{}{}
		if kc.ClusterAlias != "" && !isFleetSlug(kc.ClusterAlias) {
			return fmt.Errorf("fleet.enterprise_source.kubernetes_clusters[%d].cluster_alias %q is invalid", i, kc.ClusterAlias)
		}
		if !kc.InCluster {
			if err := validateFederationPeerEndpoint(kc.APIBaseURL); err != nil {
				return fmt.Errorf("fleet.enterprise_source.kubernetes_clusters[%d].api_base_url: %w", i, err)
			}
			if err := validateCleanNonRootAbsPath(fmt.Sprintf("fleet.enterprise_source.kubernetes_clusters[%d].ca_cert_file", i), kc.CACertFile); err != nil {
				return err
			}
			if err := validateCleanNonRootAbsPath(fmt.Sprintf("fleet.enterprise_source.kubernetes_clusters[%d].bearer_token_file", i), kc.BearerTokenFile); err != nil {
				return err
			}
		} else {
			if kc.APIBaseURL != "" {
				return fmt.Errorf("fleet.enterprise_source.kubernetes_clusters[%d]: api_base_url must be empty when in_cluster=true", i)
			}
		}
		if strings.TrimSpace(kc.Namespace) == "" || strings.TrimSpace(kc.ControllerID) == "" {
			return fmt.Errorf("fleet.enterprise_source.kubernetes_clusters[%d] requires namespace and controller_id", i)
		}
	}

	anyPeerCap := false
	for i, p := range c.EnterpriseSource.Peers {
		if !isFleetSlug(p.ID) {
			return fmt.Errorf("fleet.enterprise_source.peers[%d].id %q must match ^[a-z0-9][a-z0-9-]{0,31}$", i, p.ID)
		}
		if _, dup := seenIDs[p.ID]; dup {
			return fmt.Errorf("fleet.enterprise_source.peers[%d].id %q collides with another cluster or peer id", i, p.ID)
		}
		seenIDs[p.ID] = struct{}{}
		if p.ClusterAlias != "" && !isFleetSlug(p.ClusterAlias) {
			return fmt.Errorf("fleet.enterprise_source.peers[%d].cluster_alias %q is invalid", i, p.ClusterAlias)
		}
		if err := validateFederationPeerEndpoint(p.Endpoint); err != nil {
			return fmt.Errorf("fleet.enterprise_source.peers[%d].endpoint: %w", i, err)
		}
		if err := validateCleanNonRootAbsPath(fmt.Sprintf("fleet.enterprise_source.peers[%d].ca_file", i), p.CAFile); err != nil {
			return err
		}
		// M25: Enterprise production federation peers require mTLS client cert+key
		// (bearer_token_file is optional defense-in-depth).
		if err := validateCleanNonRootAbsPath(fmt.Sprintf("fleet.enterprise_source.peers[%d].client_cert_file", i), p.ClientCertFile); err != nil {
			return err
		}
		if err := validateCleanNonRootAbsPath(fmt.Sprintf("fleet.enterprise_source.peers[%d].client_key_file", i), p.ClientKeyFile); err != nil {
			return err
		}
		if p.BearerTokenFile != "" {
			if err := validateCleanNonRootAbsPath(fmt.Sprintf("fleet.enterprise_source.peers[%d].bearer_token_file", i), p.BearerTokenFile); err != nil {
				return err
			}
		}
		if p.EnableOps || p.EnableFramePreview || p.EnableLive || p.EnablePlayback {
			anyPeerCap = true
		}
	}

	if anyPeerCap || c.DelegationIssuer != "" || c.DelegationKeyFile != "" {
		iss := strings.TrimSpace(c.DelegationIssuer)
		if iss == "" || iss != c.DelegationIssuer || len(iss) > 128 {
			return errors.New("fleet.delegation_issuer is required (1..128 chars) when federated remote capabilities are enabled")
		}
		if err := validateCleanNonRootAbsPath("fleet.delegation_key_file", c.DelegationKeyFile); err != nil {
			return err
		}
	}

	if c.RedactionKeyFile != "" {
		if err := validateCleanNonRootAbsPath("fleet.redaction_key_file", c.RedactionKeyFile); err != nil {
			return err
		}
	}
	if c.ReplicaID != "" && !isFleetSlug(c.ReplicaID) {
		return fmt.Errorf("fleet.replica_id %q must match ^[a-z0-9][a-z0-9-]{0,31}$", c.ReplicaID)
	}

	switch c.SessionStore.Mode {
	case FleetSessionStoreDefault, FleetSessionStoreMemory:
		if c.SessionStore.hasRedisFields() {
			return errors.New("fleet.session_store.redis_* fields require fleet.session_store.mode=\"redis\"")
		}
	case FleetSessionStoreRedis:
		if strings.TrimSpace(c.SessionStore.RedisAddress) == "" {
			return errors.New("fleet.session_store.redis_address is required when mode=\"redis\"")
		}
		if !c.SessionStore.RedisTLSRequired {
			return errors.New("fleet.session_store.redis_tls_required must be true in Enterprise mode")
		}
		if c.SessionStore.RedisDB < 0 || c.SessionStore.RedisDB > 15 {
			return errors.New("fleet.session_store.redis_db must be between 0 and 15")
		}
		if c.SessionStore.RedisKeyPrefix != "" && !isFleetSlug(c.SessionStore.RedisKeyPrefix) {
			return fmt.Errorf("fleet.session_store.redis_key_prefix %q is invalid", c.SessionStore.RedisKeyPrefix)
		}
		if c.SessionStore.RedisPasswordFile != "" {
			if err := validateCleanNonRootAbsPath("fleet.session_store.redis_password_file", c.SessionStore.RedisPasswordFile); err != nil {
				return err
			}
		}
		if c.SessionStore.RedisCAFile != "" {
			if err := validateCleanNonRootAbsPath("fleet.session_store.redis_ca_file", c.SessionStore.RedisCAFile); err != nil {
				return err
			}
		}
		if (c.SessionStore.RedisClientCertFile == "") != (c.SessionStore.RedisClientKeyFile == "") {
			return errors.New("fleet.session_store.redis_client_cert_file and redis_client_key_file must be set together")
		}
		if c.SessionStore.RedisClientCertFile != "" {
			if err := validateCleanNonRootAbsPath("fleet.session_store.redis_client_cert_file", c.SessionStore.RedisClientCertFile); err != nil {
				return err
			}
			if err := validateCleanNonRootAbsPath("fleet.session_store.redis_client_key_file", c.SessionStore.RedisClientKeyFile); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("fleet.session_store.mode %q invalid (allowed: \"memory\", \"redis\")", c.SessionStore.Mode)
	}

	if c.HAReplicaMode {
		if c.SessionStore.Mode != FleetSessionStoreRedis {
			return errors.New("fleet.ha_replica_mode=true requires fleet.session_store.mode=\"redis\"")
		}
		if c.RedactionKeyFile == "" {
			return errors.New("fleet.ha_replica_mode=true requires shared fleet.redaction_key_file")
		}
		if c.ReplicaID == "" {
			return errors.New("fleet.ha_replica_mode=true requires explicit fleet.replica_id")
		}
		if c.PolicyRevision == 0 {
			return errors.New("fleet.ha_replica_mode=true requires fleet.policy_revision >= 1 for cross-replica revocation coordination")
		}
	}
	return nil
}

func isFleetSlug(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLow := c >= 'a' && c <= 'z'
		isDig := c >= '0' && c <= '9'
		if i == 0 && !isLow && !isDig {
			return false
		}
		if !isLow && !isDig && c != '-' {
			return false
		}
	}
	return true
}

func validateFederationPeerEndpoint(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw {
		return errors.New("endpoint is required without surrounding whitespace")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("endpoint must be a clean https:// URL without userinfo, query, or fragment")
	}
	if strings.Contains(u.Path, "..") {
		return errors.New("endpoint path must not contain path traversal")
	}
	return nil
}

func (c *FleetConfig) validateMetricsConfig() error {
	// M-07: Only Enterprise Fleet assembly spawns the dedicated MetricsServer;
	// fail closed in Solo mode rather than silently ignoring fleet.metrics.enabled.
	if c.EffectiveMode() != FleetModeEnterprise {
		return errors.New("fleet.metrics.enabled requires fleet.mode=\"enterprise\"")
	}
	ip := net.ParseIP(c.Metrics.Host)
	if ip == nil || c.Metrics.Host != ip.String() {
		return fmt.Errorf("fleet.metrics.host %q must be a canonical literal IP", c.Metrics.Host)
	}
	if c.Metrics.Port < 1 || c.Metrics.Port > 65535 {
		return fmt.Errorf("fleet.metrics.port %d must be between 1 and 65535", c.Metrics.Port)
	}
	if c.Metrics.Port == c.Port {
		return errors.New("fleet.metrics.port must differ from fleet.port")
	}
	if len(c.Metrics.AllowedHosts) > maxFleetAllowedOrigins {
		return fmt.Errorf("fleet.metrics.allowed_hosts exceeds maximum %d entries", maxFleetAllowedOrigins)
	}
	// M-09: Require explicit Prometheus scrape Host allowlist when binding wildcard
	// addresses (0.0.0.0 / ::) so real pod-IP or Service-DNS scrapes are not 403-rejected.
	if ip.IsUnspecified() && len(c.Metrics.AllowedHosts) == 0 {
		return errors.New("fleet.metrics.allowed_hosts is required when fleet.metrics.host is wildcard (0.0.0.0 or ::)")
	}
	for i, raw := range c.Metrics.AllowedHosts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed != raw || strings.ContainsAny(trimmed, " \t\r\n/*") || strings.HasSuffix(trimmed, ".") {
			return fmt.Errorf("fleet.metrics.allowed_hosts[%d] %q is invalid", i, raw)
		}
	}
	return nil
}

func (c *FleetConfig) validateCommonBounds() error {
	if c.SessionTTLSeconds < minFleetSessionTTLSeconds || c.SessionTTLSeconds > maxFleetSessionTTLSeconds {
		return fmt.Errorf("fleet.session_ttl_seconds %d must be between %d and %d", c.SessionTTLSeconds, minFleetSessionTTLSeconds, maxFleetSessionTTLSeconds)
	}
	if c.IdleTTLSeconds < minFleetIdleTTLSeconds || c.IdleTTLSeconds > c.SessionTTLSeconds {
		return fmt.Errorf("fleet.idle_ttl_seconds %d must be between %d and fleet.session_ttl_seconds (%d)", c.IdleTTLSeconds, minFleetIdleTTLSeconds, c.SessionTTLSeconds)
	}
	if c.MaxSessions < 1 || c.MaxSessions > maxFleetSessions {
		return fmt.Errorf("fleet.max_sessions %d must be between 1 and %d", c.MaxSessions, maxFleetSessions)
	}
	if c.SyncIntervalSeconds < minFleetSyncIntervalSeconds || c.SyncIntervalSeconds > maxFleetSyncIntervalSeconds {
		return fmt.Errorf("fleet.sync_interval_seconds %d must be between %d and %d", c.SyncIntervalSeconds, minFleetSyncIntervalSeconds, maxFleetSyncIntervalSeconds)
	}
	if c.MinSyncIntervalMs < minFleetMinSyncIntervalMs || c.MinSyncIntervalMs > maxFleetMinSyncIntervalMs {
		return fmt.Errorf("fleet.min_sync_interval_ms %d must be between %d and %d", c.MinSyncIntervalMs, minFleetMinSyncIntervalMs, maxFleetMinSyncIntervalMs)
	}
	if c.MinSyncIntervalMs > c.SyncIntervalSeconds*1000 {
		return fmt.Errorf("fleet.min_sync_interval_ms (%d) must be <= fleet.sync_interval_seconds*1000 (%d)", c.MinSyncIntervalMs, c.SyncIntervalSeconds*1000)
	}
	if c.StaleAfterSeconds < minFleetStaleAfterSeconds || c.StaleAfterSeconds > maxFleetStaleAfterSeconds {
		return fmt.Errorf("fleet.stale_after_seconds %d must be between %d and %d", c.StaleAfterSeconds, minFleetStaleAfterSeconds, maxFleetStaleAfterSeconds)
	}
	if c.StaleAfterSeconds < c.SyncIntervalSeconds {
		return fmt.Errorf("fleet.stale_after_seconds (%d) must be >= fleet.sync_interval_seconds (%d)", c.StaleAfterSeconds, c.SyncIntervalSeconds)
	}
	if c.MaxWorkspaces < 1 || c.MaxWorkspaces > maxFleetWorkspaces {
		return fmt.Errorf("fleet.max_workspaces %d must be between %d and %d", c.MaxWorkspaces, 1, maxFleetWorkspaces)
	}
	if c.MaxQuarantined < 1 || c.MaxQuarantined > maxFleetQuarantined {
		return fmt.Errorf("fleet.max_quarantined %d must be between %d and %d", c.MaxQuarantined, 1, maxFleetQuarantined)
	}
	if c.MaxEventQueue < minFleetEventQueue || c.MaxEventQueue > maxFleetEventQueue {
		return fmt.Errorf("fleet.max_event_queue %d must be between %d and %d", c.MaxEventQueue, minFleetEventQueue, maxFleetEventQueue)
	}
	if c.MaxConcurrentRequests < 1 || c.MaxConcurrentRequests > maxFleetConcurrentRequests {
		return fmt.Errorf("fleet.max_concurrent_requests %d must be between %d and %d", c.MaxConcurrentRequests, 1, maxFleetConcurrentRequests)
	}
	if c.AuditMaxEntries != 0 && (c.AuditMaxEntries < minFleetAuditMaxEntries || c.AuditMaxEntries > maxFleetAuditMaxEntries) {
		return fmt.Errorf("fleet.audit_max_entries %d must be between %d and %d", c.AuditMaxEntries, minFleetAuditMaxEntries, maxFleetAuditMaxEntries)
	}
	if c.AuditLogFile != "" {
		if err := validateCleanNonRootAbsPath("fleet.audit_log_file", c.AuditLogFile); err != nil {
			return err
		}
	}
	if c.Capabilities.Live.AllowTakeover && !c.Capabilities.Live.Enabled {
		return errors.New("fleet.capabilities.live.allow_takeover requires fleet.capabilities.live.enabled=true")
	}
	if c.Capabilities.Live.Enabled {
		ticketTTL := c.Capabilities.Live.MaxTicketTTLSeconds
		if ticketTTL == 0 {
			ticketTTL = defaultFleetLiveTicketTTLSeconds
		}
		if ticketTTL < minFleetLiveTicketTTL || ticketTTL > maxFleetLiveTicketTTL {
			return fmt.Errorf("fleet.capabilities.live.max_ticket_ttl_seconds %d must be between %d and %d", ticketTTL, minFleetLiveTicketTTL, maxFleetLiveTicketTTL)
		}
		leaseTTL := c.Capabilities.Live.ControlLeaseTTLSeconds
		if leaseTTL == 0 {
			leaseTTL = defaultFleetLiveLeaseTTLSeconds
		}
		if leaseTTL < minFleetLiveLeaseTTL || leaseTTL > maxFleetLiveLeaseTTL {
			return fmt.Errorf("fleet.capabilities.live.control_lease_ttl_seconds %d must be between %d and %d", leaseTTL, minFleetLiveLeaseTTL, maxFleetLiveLeaseTTL)
		}
	}
	if c.Capabilities.Playback.AllowControl && !c.Capabilities.Playback.Enabled {
		return errors.New("fleet.capabilities.playback.allow_control requires fleet.capabilities.playback.enabled=true")
	}
	return nil
}

func validateCleanNonRootAbsPath(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw || !filepath.IsAbs(trimmed) || filepath.Clean(trimmed) != trimmed || trimmed == "/" {
		return fmt.Errorf("%s must be a clean non-root absolute path without surrounding whitespace", field)
	}
	return nil
}

func validateEnterpriseHTTPSOrigin(raw string, expectedPort int) error {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.Contains(raw, "*") {
		return errors.New("origin must be an exact non-wildcard https:// origin")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid origin URL: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("Enterprise Fleet mode permits only https:// origins")
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(raw, "/") {
		return errors.New("origin must not contain userinfo, path, trailing slash, query, or fragment")
	}
	hostname := u.Hostname()
	if hostname == "" || strings.HasSuffix(hostname, ".") || strings.ContainsAny(hostname, " \t\r\n") {
		return errors.New("origin hostname is invalid")
	}
	portStr := u.Port()
	if portStr == "" {
		if expectedPort != 443 {
			return fmt.Errorf("origin omits port but fleet.port is %d (not 443)", expectedPort)
		}
		if ip := net.ParseIP(hostname); ip != nil {
			if raw != "https://"+ip.String() && raw != "https://["+ip.String()+"]" {
				return errors.New("origin IP is not in canonical form")
			}
		} else if raw != "https://"+strings.ToLower(hostname) {
			return errors.New("origin hostname must be lowercase canonical form")
		}
		return nil
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("origin port %q is invalid", portStr)
	}
	if portNum == 443 {
		return errors.New("default HTTPS port 443 must not be written explicitly in canonical origin")
	}
	if expectedPort != 443 && portNum != expectedPort {
		return fmt.Errorf("origin port %d must match fleet.port (%d)", portNum, expectedPort)
	}
	if ip := net.ParseIP(hostname); ip != nil {
		canonical := "https://" + net.JoinHostPort(ip.String(), strconv.Itoa(portNum))
		if raw != canonical {
			return fmt.Errorf("origin %q must use canonical form %q", raw, canonical)
		}
		return nil
	}
	canonical := "https://" + net.JoinHostPort(strings.ToLower(hostname), strconv.Itoa(portNum))
	if raw != canonical {
		return fmt.Errorf("origin %q must use canonical form %q", raw, canonical)
	}
	return nil
}

func validateSoloLoopbackOrigin(raw string, expectedPort int) error {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.Contains(raw, "*") {
		return errors.New("origin must be an exact non-wildcard loopback origin")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid origin URL: %w", err)
	}
	if u.Scheme != "http" {
		return errors.New("Solo cleartext Fleet mode permits only http:// literal loopback origins")
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(raw, "/") {
		return errors.New("origin must not contain userinfo, path, trailing slash, query, or fragment")
	}
	h, p, err := net.SplitHostPort(u.Host)
	if err != nil {
		return errors.New("origin must include explicit host and port")
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("Solo cleartext Fleet origin host must be a literal loopback IP (127.0.0.1 or ::1)")
	}
	portNum, err := strconv.Atoi(p)
	if err != nil || portNum != expectedPort {
		return fmt.Errorf("origin port %q must match fleet.port (%d)", p, expectedPort)
	}
	canonical := "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(expectedPort))
	if raw != canonical {
		return fmt.Errorf("origin %q must use canonical form %q", raw, canonical)
	}
	return nil
}

var allowedFleetKeys = map[string]struct{}{
	"enabled":                 {},
	"mode":                    {},
	"host":                    {},
	"port":                    {},
	"allowed_origins":         {},
	"tls":                     {},
	"auth":                    {},
	"breakglass":              {},
	"metrics":                 {},
	"enterprise_source":       {},
	"session_store":           {},
	"capabilities":            {},
	"ha_replica_mode":         {},
	"replica_id":              {},
	"redaction_key_file":      {},
	"delegation_issuer":       {},
	"delegation_key_file":     {},
	"policy_revision":         {},
	"audit_max_entries":       {},
	"audit_log_file":          {},
	"session_ttl_seconds":     {},
	"idle_ttl_seconds":        {},
	"max_sessions":            {},
	"sync_interval_seconds":   {},
	"min_sync_interval_ms":    {},
	"stale_after_seconds":     {},
	"max_workspaces":          {},
	"max_quarantined":         {},
	"max_event_queue":         {},
	"max_concurrent_requests": {},
}

var allowedFleetAuthKeys = map[string]struct{}{
	"mode":                    {},
	"credentials_file":        {},
	"oidc_issuer":             {},
	"oidc_audience":           {},
	"oidc_jwks_file":          {},
	"oidc_clock_skew_seconds": {},
}

var allowedFleetTLSKeys = map[string]struct{}{
	"enabled":        {},
	"cert_file":      {},
	"key_file":       {},
	"client_ca_file": {},
}

var allowedFleetBreakGlassKeys = map[string]struct{}{
	"mode":                   {},
	"keyring_file":           {},
	"consumed_file":          {},
	"max_ticket_ttl_seconds": {},
}

var allowedFleetMetricsKeys = map[string]struct{}{
	"enabled":       {},
	"host":          {},
	"port":          {},
	"allowed_hosts": {},
}

var allowedFleetEnterpriseSourceKeys = map[string]struct{}{
	"kubernetes_enabled":  {},
	"kubernetes_clusters": {},
	"peers":               {},
}

var allowedFleetK8sClusterKeys = map[string]struct{}{
	"id":                     {},
	"cluster_alias":          {},
	"in_cluster":             {},
	"api_base_url":           {},
	"bearer_token_file":      {},
	"ca_cert_file":           {},
	"namespace":              {},
	"controller_id":          {},
	"hardened_runtime_class": {},
	"microvm_runtime_class":  {},
}

var allowedFleetPeerKeys = map[string]struct{}{
	"id":                   {},
	"cluster_alias":        {},
	"endpoint":             {},
	"ca_file":              {},
	"client_cert_file":     {},
	"client_key_file":      {},
	"bearer_token_file":    {},
	"enable_ops":           {},
	"enable_frame_preview": {},
	"enable_live":          {},
	"enable_playback":      {},
}

var allowedFleetSessionStoreKeys = map[string]struct{}{
	"mode":                   {},
	"redis_address":          {},
	"redis_username":         {},
	"redis_password_file":    {},
	"redis_db":               {},
	"redis_key_prefix":       {},
	"redis_tls_required":     {},
	"redis_ca_file":          {},
	"redis_client_cert_file": {},
	"redis_client_key_file":  {},
}

var allowedFleetCapabilitiesKeys = map[string]struct{}{
	"ops":           {},
	"frame_preview": {},
	"live":          {},
	"playback":      {},
}

var allowedFleetOpsCapKeys = map[string]struct{}{
	"enabled": {},
}

var allowedFleetFrameCapKeys = map[string]struct{}{
	"enabled":                   {},
	"require_breakglass_ticket": {},
}

var allowedFleetLiveCapKeys = map[string]struct{}{
	"enabled":                   {},
	"allow_takeover":            {},
	"require_breakglass_ticket": {},
	"max_ticket_ttl_seconds":    {},
	"control_lease_ttl_seconds": {},
}

var allowedFleetPlaybackCapKeys = map[string]struct{}{
	"enabled":                   {},
	"allow_control":             {},
	"require_breakglass_ticket": {},
}

func validateStrictFleetTOML(rawTOML []byte) error {
	var top map[string]any
	if err := toml.Unmarshal(rawTOML, &top); err != nil {
		return fmt.Errorf("parse config %q: %w", "fleet", err)
	}
	var rawSection any
	found := false
	for k, v := range top {
		if strings.HasPrefix(strings.ToLower(k), "fleet.") {
			return fmt.Errorf(`parse config "fleet": dotted top-level key %q is forbidden; use [fleet] table`, k)
		}
		if !strings.EqualFold(k, "fleet") {
			continue
		}
		if k != "fleet" {
			return fmt.Errorf(`parse config "fleet": non-canonical section key %q (must be lowercase "fleet")`, k)
		}
		if found {
			return errors.New(`parse config "fleet": duplicate fleet section`)
		}
		rawSection = v
		found = true
	}
	if !found {
		return nil
	}
	sectionMap, ok := rawSection.(map[string]any)
	if !ok {
		return errors.New(`parse config "fleet": must be a TOML table`)
	}
	if err := validateExactTOMLKeys("fleet", sectionMap, allowedFleetKeys); err != nil {
		return err
	}
	for k, rawSub := range sectionMap {
		switch {
		case strings.EqualFold(k, "tls"):
			if k != "tls" {
				return fmt.Errorf(`parse config "fleet.tls": non-canonical key %q`, k)
			}
			subMap, ok := rawSub.(map[string]any)
			if !ok {
				return errors.New(`parse config "fleet.tls": must be a TOML table`)
			}
			if err := validateExactTOMLKeys("fleet.tls", subMap, allowedFleetTLSKeys); err != nil {
				return err
			}
		case strings.EqualFold(k, "auth"):
			if k != "auth" {
				return fmt.Errorf(`parse config "fleet.auth": non-canonical key %q`, k)
			}
			authMap, ok := rawSub.(map[string]any)
			if !ok {
				return errors.New(`parse config "fleet.auth": must be a TOML table`)
			}
			if err := validateExactTOMLKeys("fleet.auth", authMap, allowedFleetAuthKeys); err != nil {
				return err
			}
		case strings.EqualFold(k, "breakglass"):
			if k != "breakglass" {
				return fmt.Errorf(`parse config "fleet.breakglass": non-canonical key %q`, k)
			}
			subMap, ok := rawSub.(map[string]any)
			if !ok {
				return errors.New(`parse config "fleet.breakglass": must be a TOML table`)
			}
			if err := validateExactTOMLKeys("fleet.breakglass", subMap, allowedFleetBreakGlassKeys); err != nil {
				return err
			}
		case strings.EqualFold(k, "metrics"):
			if k != "metrics" {
				return fmt.Errorf(`parse config "fleet.metrics": non-canonical key %q`, k)
			}
			subMap, ok := rawSub.(map[string]any)
			if !ok {
				return errors.New(`parse config "fleet.metrics": must be a TOML table`)
			}
			if err := validateExactTOMLKeys("fleet.metrics", subMap, allowedFleetMetricsKeys); err != nil {
				return err
			}
		case strings.EqualFold(k, "enterprise_source"):
			if k != "enterprise_source" {
				return fmt.Errorf(`parse config "fleet.enterprise_source": non-canonical key %q`, k)
			}
			subMap, ok := rawSub.(map[string]any)
			if !ok {
				return errors.New(`parse config "fleet.enterprise_source": must be a TOML table`)
			}
			if err := validateExactTOMLKeys("fleet.enterprise_source", subMap, allowedFleetEnterpriseSourceKeys); err != nil {
				return err
			}
			if rawClusters, ok := subMap["kubernetes_clusters"]; ok {
				list, ok := rawClusters.([]any)
				if !ok {
					return errors.New(`parse config "fleet.enterprise_source.kubernetes_clusters": must be an array of tables`)
				}
				for i, item := range list {
					m, ok := item.(map[string]any)
					if !ok {
						return fmt.Errorf(`parse config "fleet.enterprise_source.kubernetes_clusters[%d]": must be a table`, i)
					}
					if err := validateExactTOMLKeys(fmt.Sprintf("fleet.enterprise_source.kubernetes_clusters[%d]", i), m, allowedFleetK8sClusterKeys); err != nil {
						return err
					}
				}
			}
			if rawPeers, ok := subMap["peers"]; ok {
				list, ok := rawPeers.([]any)
				if !ok {
					return errors.New(`parse config "fleet.enterprise_source.peers": must be an array of tables`)
				}
				for i, item := range list {
					m, ok := item.(map[string]any)
					if !ok {
						return fmt.Errorf(`parse config "fleet.enterprise_source.peers[%d]": must be a table`, i)
					}
					if err := validateExactTOMLKeys(fmt.Sprintf("fleet.enterprise_source.peers[%d]", i), m, allowedFleetPeerKeys); err != nil {
						return err
					}
				}
			}
		case strings.EqualFold(k, "session_store"):
			if k != "session_store" {
				return fmt.Errorf(`parse config "fleet.session_store": non-canonical key %q`, k)
			}
			subMap, ok := rawSub.(map[string]any)
			if !ok {
				return errors.New(`parse config "fleet.session_store": must be a TOML table`)
			}
			if err := validateExactTOMLKeys("fleet.session_store", subMap, allowedFleetSessionStoreKeys); err != nil {
				return err
			}
		case strings.EqualFold(k, "capabilities"):
			if k != "capabilities" {
				return fmt.Errorf(`parse config "fleet.capabilities": non-canonical key %q`, k)
			}
			capsMap, ok := rawSub.(map[string]any)
			if !ok {
				return errors.New(`parse config "fleet.capabilities": must be a TOML table`)
			}
			if err := validateExactTOMLKeys("fleet.capabilities", capsMap, allowedFleetCapabilitiesKeys); err != nil {
				return err
			}
			subAllowed := map[string]map[string]struct{}{
				"ops":           allowedFleetOpsCapKeys,
				"frame_preview": allowedFleetFrameCapKeys,
				"live":          allowedFleetLiveCapKeys,
				"playback":      allowedFleetPlaybackCapKeys,
			}
			for subK, subV := range capsMap {
				subMap, ok := subV.(map[string]any)
				if !ok {
					return fmt.Errorf(`parse config "fleet.capabilities.%s": must be a TOML table`, subK)
				}
				if err := validateExactTOMLKeys("fleet.capabilities."+subK, subMap, subAllowed[subK]); err != nil {
					return err
				}
			}
		}
	}
	encoded, err := toml.Marshal(sectionMap)
	if err != nil {
		return fmt.Errorf("parse config %q: %w", "fleet", err)
	}
	var strict FleetConfig
	dec := toml.NewDecoder(bytes.NewReader(encoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&strict); err != nil {
		return fmt.Errorf("parse config %q: %w", "fleet", err)
	}
	return nil
}

func hasRawFleetTOMLSection(rawTOML []byte) bool {
	if len(rawTOML) == 0 {
		return false
	}
	var top map[string]any
	if err := toml.Unmarshal(rawTOML, &top); err != nil {
		return false
	}
	for k := range top {
		if strings.EqualFold(k, "fleet") || strings.HasPrefix(strings.ToLower(k), "fleet.") {
			return true
		}
	}
	return false
}

func hasFleetEnvOverrides() bool {
	const prefix = envPrefix + "_FLEET_"
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, prefix) {
			return true
		}
	}
	return false
}

func init() {
	registerWithRaw(func(v *viper.Viper, rawTOML []byte) (commit, error) {
		if err := bindEnvDefaults(v, "fleet", defaultFleetConfig()); err != nil {
			return nil, fmt.Errorf("bind config %q: %w", "fleet", err)
		}
		if len(rawTOML) > 0 {
			if err := validateStrictFleetTOML(rawTOML); err != nil {
				return nil, err
			}
		}
		var wrap struct {
			Fleet FleetConfig `mapstructure:"fleet"`
		}
		if err := v.Unmarshal(&wrap); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", "fleet", err)
		}
		cfg := wrap.Fleet
		if strings.EqualFold(strings.TrimSpace(v.GetString("application.mode")), string(ApplicationProductionMode)) {
			// Production mode STILL rejects Local Solo Fleet configuration fail-closed.
			// Only explicitly enabled fleet.mode="enterprise" (requiring TLS,
			// Enterprise auth, and independent Enterprise read-only sources) is unlocked (ADR 0064).
			if cfg.Mode != FleetModeEnterprise || !cfg.Enabled {
				if cfg.Enabled || cfg.IsNonDefault() || hasRawFleetTOMLSection(rawTOML) || hasFleetEnvOverrides() {
					return nil, errors.New("production mode rejects Local Solo Fleet Console configuration; deploy an independent Enterprise read-only Fleet source once qualified")
				}
			}
		}
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return func() error {
			Fleet = &cfg
			return nil
		}, nil
	})
}
