package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBreakGlassV3RejectsInvalidProfileWithoutV1Fallback(t *testing.T) {
	dir := t.TempDir()
	badProfile := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(badProfile, []byte(`{"protocol":"v1-not-v2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(configDocumentV2{
		Protocol:              configProtocolV3,
		SecurityProfilePath:   badProfile,
		SecurityProfileDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		LedgerPath:            "/var/lib/break-glass-controller/ledger.json",
		AuditPath:             "/var/lib/break-glass-controller/audit.jsonl",
		MaxTTLSeconds:         300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepareV2(doc); err == nil {
		t.Fatalf("expected prepareV2 to fail closed on invalid ProfileV2 document for %s", configProtocolV3)
	}
}
