package config

import (
	"strings"
	"testing"
)

func baseEnterpriseFleetConfig() FleetConfig {
	cfg := defaultFleetConfig()
	cfg.Enabled = true
	cfg.Mode = FleetModeEnterprise
	cfg.Host = "127.0.0.1"
	cfg.Port = 8443
	cfg.AllowedOrigins = []string{"https://fleet.example.com:8443"}
	cfg.TLS = FleetTLSConfig{
		Enabled:  true,
		CertFile: "/etc/sandbox/fleet/tls.crt",
		KeyFile:  "/etc/sandbox/fleet/tls.key",
	}
	cfg.Auth = FleetAuthConfig{
		Mode:            FleetAuthBearerFile,
		CredentialsFile: "/etc/sandbox/fleet/admins.json",
	}
	return cfg
}

func TestFleetFederationAndHAValidation(t *testing.T) {
	t.Run("solo rejects federation and ha", func(t *testing.T) {
		cfg := defaultFleetConfig()
		cfg.Enabled = true
		cfg.Mode = FleetModeSolo
		cfg.Auth = FleetAuthConfig{
			Mode:            FleetAuthBearerFile,
			CredentialsFile: "/etc/sandbox/fleet/admins.json",
		}
		cfg.HAReplicaMode = true
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected Solo mode to reject ha_replica_mode")
		}
	})

	t.Run("mutual exclusivity kubernetes_enabled and kubernetes_clusters", func(t *testing.T) {
		cfg := baseEnterpriseFleetConfig()
		cfg.EnterpriseSource.KubernetesEnabled = true
		cfg.EnterpriseSource.KubernetesClusters = []FleetKubernetesClusterConfig{{
			ID:           "prod-a",
			InCluster:    true,
			Namespace:    "sandbox",
			ControllerID: "ctrl-a",
		}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("expected mutual exclusivity error, got %v", err)
		}
	})

	t.Run("duplicate cluster and peer id rejected", func(t *testing.T) {
		cfg := baseEnterpriseFleetConfig()
		cfg.EnterpriseSource.KubernetesClusters = []FleetKubernetesClusterConfig{{
			ID:           "us-east",
			InCluster:    true,
			Namespace:    "sandbox",
			ControllerID: "ctrl-a",
		}}
		cfg.EnterpriseSource.Peers = []FleetFederationPeerConfig{{
			ID:              "us-east",
			Endpoint:        "https://peer.example.com:9443",
			CAFile:          "/etc/sandbox/fleet/peer-ca.crt",
			ClientCertFile:  "/etc/sandbox/fleet/hub-peer.crt",
			ClientKeyFile:   "/etc/sandbox/fleet/hub-peer.key",
			BearerTokenFile: "/etc/sandbox/fleet/peer.tok",
		}}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected collision between cluster and peer id to fail")
		}
	})

	t.Run("peer capabilities require delegation issuer and key", func(t *testing.T) {
		cfg := baseEnterpriseFleetConfig()
		cfg.EnterpriseSource.Peers = []FleetFederationPeerConfig{{
			ID:              "edge-1",
			Endpoint:        "https://edge1.example.com:9443",
			CAFile:          "/etc/sandbox/fleet/peer-ca.crt",
			ClientCertFile:  "/etc/sandbox/fleet/hub-peer.crt",
			ClientKeyFile:   "/etc/sandbox/fleet/hub-peer.key",
			BearerTokenFile: "/etc/sandbox/fleet/peer.tok",
			EnableOps:       true,
		}}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected missing delegation_issuer/delegation_key_file error")
		}
		cfg.DelegationIssuer = "fleet-hub-main"
		cfg.DelegationKeyFile = "/etc/sandbox/fleet/delegation.key"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid peer config with delegation key, got %v", err)
		}
	})

	t.Run("peer rejects cleartext http endpoint", func(t *testing.T) {
		cfg := baseEnterpriseFleetConfig()
		cfg.EnterpriseSource.Peers = []FleetFederationPeerConfig{{
			ID:              "edge-1",
			Endpoint:        "http://edge1.example.com:9443",
			CAFile:          "/etc/sandbox/fleet/peer-ca.crt",
			ClientCertFile:  "/etc/sandbox/fleet/hub-peer.crt",
			ClientKeyFile:   "/etc/sandbox/fleet/hub-peer.key",
			BearerTokenFile: "/etc/sandbox/fleet/peer.tok",
		}}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected http:// peer endpoint rejection")
		}
	})

	t.Run("ha replica mode requires redis tls, shared redaction key, and replica_id", func(t *testing.T) {
		cfg := baseEnterpriseFleetConfig()
		cfg.HAReplicaMode = true
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected ha_replica_mode without redis to fail")
		}
		cfg.SessionStore = FleetSessionStoreConfig{
			Mode:             FleetSessionStoreRedis,
			RedisAddress:     "redis.internal:6379",
			RedisTLSRequired: false,
		}
		cfg.RedactionKeyFile = "/etc/sandbox/fleet/redaction.key"
		cfg.ReplicaID = "hub-1"
		cfg.PolicyRevision = 1
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected redis_tls_required=false in Enterprise mode to fail")
		}
		cfg.SessionStore.RedisTLSRequired = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid HA config, got %v", err)
		}
		cfg.PolicyRevision = 0
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected ha_replica_mode with policy_revision=0 to fail (H05)")
		}
	})

	t.Run("M26 disabled and solo modes reject non-default redis_tls_required=false", func(t *testing.T) {
		disabled := defaultFleetConfig()
		disabled.SessionStore.RedisTLSRequired = false
		if err := disabled.Validate(); err == nil {
			t.Fatalf("expected fleet.enabled=false with redis_tls_required=false to fail")
		}
		solo := defaultFleetConfig()
		solo.Enabled = true
		solo.Mode = FleetModeSolo
		solo.Host = "127.0.0.1"
		solo.Port = 8088
		solo.Auth = FleetAuthConfig{Mode: FleetAuthBearerFile, CredentialsFile: "/etc/sandbox/fleet/solo.json"}
		solo.SessionStore.RedisTLSRequired = false
		if err := solo.Validate(); err == nil {
			t.Fatalf("expected solo mode with redis_tls_required=false to fail")
		}
	})

	t.Run("strict TOML validates federation and session_store tables", func(t *testing.T) {
		validTOML := []byte(`
[fleet]
enabled = true
mode = "enterprise"
host = "127.0.0.1"
port = 8443
allowed_origins = ["https://fleet.example.com:8443"]
ha_replica_mode = true
replica_id = "hub-1"
redaction_key_file = "/etc/sandbox/fleet/redaction.key"
delegation_issuer = "hub-main"
delegation_key_file = "/etc/sandbox/fleet/delegation.key"
policy_revision = 3

[fleet.tls]
enabled = true
cert_file = "/etc/sandbox/fleet/tls.crt"
key_file = "/etc/sandbox/fleet/tls.key"

[fleet.auth]
mode = "bearer_file"
credentials_file = "/etc/sandbox/fleet/admins.json"

[fleet.session_store]
mode = "redis"
redis_address = "redis.internal:6379"
redis_tls_required = true
redis_ca_file = "/etc/sandbox/fleet/redis-ca.crt"

[[fleet.enterprise_source.kubernetes_clusters]]
id = "us-east"
cluster_alias = "us-east"
api_base_url = "https://k8s-us-east.internal:6443"
ca_cert_file = "/etc/sandbox/fleet/k8s-us-ca.crt"
bearer_token_file = "/etc/sandbox/fleet/k8s-us.tok"
namespace = "sandbox"
controller_id = "ctrl-us"

[[fleet.enterprise_source.peers]]
id = "edge-eu"
cluster_alias = "eu-west"
endpoint = "https://edge-eu.internal:9443"
ca_file = "/etc/sandbox/fleet/peer-ca.crt"
client_cert_file = "/etc/sandbox/fleet/hub-peer.crt"
client_key_file = "/etc/sandbox/fleet/hub-peer.key"
bearer_token_file = "/etc/sandbox/fleet/peer-eu.tok"
enable_ops = true
`)
		if err := validateStrictFleetTOML(validTOML); err != nil {
			t.Fatalf("expected valid federation TOML, got %v", err)
		}

		badTOML := []byte(`
[fleet]
enabled = true
[[fleet.enterprise_source.peers]]
id = "edge-eu"
unknown_field = true
`)
		if err := validateStrictFleetTOML(badTOML); err == nil {
			t.Fatalf("expected unknown field in peers table to fail")
		}
	})
}
