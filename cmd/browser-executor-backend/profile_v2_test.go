package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/executorprotocol"
)

func TestBrowserExecutorParseAuthorityAcceptsV4ForProfileV2(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	raw, err := json.Marshal(authority{
		Version:                    4,
		Role:                       executorprotocol.RoleBrowser,
		ListenAddress:              "10.0.0.2:9443",
		MuxSocketPath:              "/run/browser-mux/browser-mux-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.sock",
		MuxDirectoryMode:           0o710,
		MuxSocketMode:              0o666,
		MuxOwnerUID:                10001,
		MuxDirectoryGID:            10002,
		SecurityProfilePath:        "/run/phase6/config/profile.json",
		SecurityProfileDigest:      digest,
		PeerCRLRoleFile:            "/run/phase6/config/peer-crl-role.json",
		PeerCRLRoleDigest:          digest,
		PeerCRLSourceMappingDigest: digest,
		TLSAgentSocket:             "/run/tls/agent.sock",
		TLSAgentUID:                10003,
		TLSAgentGID:                10003,
		MaxSessions:                16,
		OperationTimeoutMillis:     5000,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseAuthority(raw)
	if err != nil {
		t.Fatalf("parseAuthority(v4) failed: %v", err)
	}
	if parsed.Version != 4 {
		t.Fatalf("Version=%d want 4", parsed.Version)
	}
}
