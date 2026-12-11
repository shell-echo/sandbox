package main

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

func TestEgressBrokerDecodeConfigAcceptsV4Protocol(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := configDocument{
		Protocol:                   configProtocolV4,
		SecurityProfilePath:        "/run/phase6/config/profile.json",
		PeerCRLRoleFile:            "/run/phase6/config/peer-crl-role.json",
		PeerCRLRoleDigest:          digest,
		PeerCRLSourceMappingDigest: digest,
		PolicyID:                   "egress-test",
		ListenAddress:              "10.0.0.2:8443",
		TLSAgentSocket:             "/run/tls/agent.sock",
		TLSAgentExpectedUID:        10001,
		TLSAgentExpectedGID:        10001,
		DNSAddress:                 "10.0.0.3:853",
		DNSServerName:              "dns.internal",
		MaxConnections:             16,
		ReplayCapacity:             64,
		OperationTimeoutSeconds:    10,
		PolicyStateKeyID:           "op-key-1",
		PolicyStatePublicKey:       make([]byte, ed25519.PublicKeySize),
		PolicyCurrentPollMillis:    250,
		PolicyAuthoritySocket:      "/run/policy/current.sock",
		PolicyAuthorityUID:         10002,
		PolicyAuthorityGID:         10002,
		PolicyBrokerGID:            10003,
		PolicyAuthorityTimeoutMS:   1000,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeConfig(raw)
	if err != nil {
		t.Fatalf("decodeConfig(%s) failed: %v", configProtocolV4, err)
	}
	if decoded.Protocol != configProtocolV4 {
		t.Fatalf("Protocol=%q want %q", decoded.Protocol, configProtocolV4)
	}
}
