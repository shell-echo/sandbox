package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMaterialAgentV3RejectsNonV2ProfileWithoutFallback(t *testing.T) {
	dir := t.TempDir()
	badProfile := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(badProfile, []byte(`{"protocol":"v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := configDocument{
		Protocol:          configProtocolV3,
		CredentialAgentID: "product-material-agent",
	}
	v2 := configDocumentV2{
		configDocument:        cfg,
		SecurityProfilePath:   badProfile,
		SecurityProfileDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
	}
	if _, err := loadMaterialProfileForIssuer(cfg, v2); err == nil {
		t.Fatalf("expected loadMaterialProfileForIssuer(%s) to fail closed on invalid ProfileV2", configProtocolV3)
	}
	if _, err := loadMaterialProfileForVaultMTLS(cfg, v2); err == nil {
		t.Fatalf("expected loadMaterialProfileForVaultMTLS(%s) to fail closed on invalid ProfileV2", configProtocolV3)
	}
}
