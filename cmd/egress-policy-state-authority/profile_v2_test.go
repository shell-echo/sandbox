package main

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func TestEgressAuthorityDecodeConfigAcceptsV2Protocol(t *testing.T) {
	pub := make([]byte, ed25519.PublicKeySize)
	cfg := configDocument{
		Protocol:                 configProtocolV2,
		Mode:                     "serve",
		SecurityProfilePath:      "/run/phase6/config/profile.json",
		PolicyID:                 "egress-test",
		LedgerPath:               "/var/lib/egress/ledger.json",
		SocketPath:               "/run/egress/current.sock",
		OperatorKeyID:            "op-key-1",
		OperatorPublicKey:        pub,
		ExpectedBrokerUID:        10001,
		ExpectedBrokerGID:        10001,
		MaxConnections:           16,
		StateRefreshMillis:       250,
		PolicyStateMaxAgeSeconds: 15,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeConfig(raw)
	if err != nil {
		t.Fatalf("decodeConfig(%s) failed: %v", configProtocolV2, err)
	}
	if decoded.Protocol != configProtocolV2 {
		t.Fatalf("Protocol=%q want %q", decoded.Protocol, configProtocolV2)
	}
}
