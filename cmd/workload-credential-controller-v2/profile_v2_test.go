package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestCredentialControllerV3RejectsNonV2ProfileWithoutFallback(t *testing.T) {
	dir := t.TempDir()
	badProfile := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(badProfile, []byte(`{"protocol":"v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, ledgerPath, err := securityprofile.Slice6ControllerLedgerMount("workload-credential-controller")
	if err != nil {
		t.Fatal(err)
	}
	cfg := configDocument{
		Protocol:              configProtocolV3,
		SecurityProfilePath:   badProfile,
		SecurityProfileDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		LedgerPath:            ledgerPath,
	}
	if _, err := loadCredentialProfile(cfg); err == nil {
		t.Fatalf("expected loadCredentialProfile(%s) to fail closed on invalid ProfileV2", configProtocolV3)
	}
}
