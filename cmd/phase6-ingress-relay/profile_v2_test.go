package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIngressRelayParseAuthorityAcceptsV2ForProfileV2(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	raw, err := json.Marshal(authority{
		Version:               2,
		SecurityProfilePath:   "/run/phase6/config/profile.json",
		SecurityProfileDigest: digest,
		RelayPrincipalDigest:  digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseAuthority(raw)
	if err != nil {
		t.Fatalf("parseAuthority(v2) failed: %v", err)
	}
	if parsed.Version != 2 {
		t.Fatalf("Version=%d want 2", parsed.Version)
	}
}
