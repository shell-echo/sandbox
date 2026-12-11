package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/executorprotocol"
)

func TestDesktopExecutorParseAuthorityAcceptsV3ForProfileV2(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	raw, err := json.Marshal(authority{
		Version:                    3,
		Role:                       executorprotocol.RoleDesktop,
		ListenAddress:              "10.0.0.2:9444",
		BrokerSocketPath:           "/run/desktop/broker.sock",
		ExecutorIdentity:           "desktop-executor-1",
		SecurityProfilePath:        "/run/phase6/config/profile.json",
		SecurityProfileDigest:      digest,
		PeerCRLRoleFile:            "/run/phase6/config/peer-crl-role.json",
		PeerCRLRoleDigest:          digest,
		PeerCRLSourceMappingDigest: digest,
		TLSAgentSocket:             "/run/tls/agent.sock",
		TLSAgentUID:                10003,
		TLSAgentGID:                10003,
		MaxSessions:                8,
		OperationTimeoutMillis:     5000,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseAuthority(raw)
	if err != nil {
		t.Fatalf("parseAuthority(v3) failed: %v", err)
	}
	if parsed.Version != 3 {
		t.Fatalf("Version=%d want 3", parsed.Version)
	}
}
