package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBrowserActionIngressV2RejectsNonV2ProfileWithoutFallback(t *testing.T) {
	dir := t.TempDir()
	badProfile := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(badProfile, []byte(`{"protocol":"v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("d", 64)
	a := authority{
		Protocol:              authorityProtocolV2,
		SecurityProfilePath:   badProfile,
		SecurityProfileDigest: digest,
	}
	if err := serveV2(context.Background(), a, filepath.Join(dir, "startup-authority.json")); err == nil {
		t.Fatalf("expected serveV2(%s) to fail closed on non-V2 profile", authorityProtocolV2)
	}
}
