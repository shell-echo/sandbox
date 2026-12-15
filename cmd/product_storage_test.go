package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/config"
)

func TestBuildProductProductionObjectStorageAndSecretFileChecks(t *testing.T) {
	// Disabled object storage returns (nil, nil).
	store, err := buildProductProductionObjectStorage(config.ProductObjectStorageConfig{})
	if err != nil || store != nil {
		t.Fatalf("disabled object storage = (%v, %v), want (nil, nil)", store, err)
	}

	dir := t.TempDir()
	credsPath := filepath.Join(dir, "s3-creds.json")
	if err := os.WriteFile(credsPath, []byte(`{"access_key_id":"AKIA_PROD","secret_key":"SECRET_SHOULD_NOT_LEAK"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.ProductObjectStorageConfig{
		Enabled:               true,
		Endpoint:              "https://s3.ap-southeast-1.amazonaws.com",
		Bucket:                "sandbox-prod-blobs",
		Region:                "ap-southeast-1",
		KeyPrefix:             "phase6/v1",
		CredentialsFile:       credsPath,
		RequestTimeoutSeconds: 10,
		MaxObjectBytes:        4 << 20,
	}
	store, err = buildProductProductionObjectStorage(cfg)
	if err != nil || store == nil {
		t.Fatalf("valid object storage = (%v, %v)", store, err)
	}

	// Unknown JSON field in credentials file must fail closed without leaking secret.
	badCredsPath := filepath.Join(dir, "bad-creds.json")
	if err := os.WriteFile(badCredsPath, []byte(`{"access_key_id":"AKIA","secret_key":"SECRET_SHOULD_NOT_LEAK","extra":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.CredentialsFile = badCredsPath
	if _, err := buildProductProductionObjectStorage(cfg); err == nil {
		t.Fatal("expected error for unknown JSON field in credentials file")
	} else if strings.Contains(err.Error(), "SECRET_SHOULD_NOT_LEAK") {
		t.Fatalf("error leaked secret: %v", err)
	}

	// World-readable credentials file must be rejected by secretfile.
	worldPath := filepath.Join(dir, "world-creds.json")
	if err := os.WriteFile(worldPath, []byte(`{"access_key_id":"AKIA","secret_key":"SECRET"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.CredentialsFile = worldPath
	if _, err := buildProductProductionObjectStorage(cfg); err == nil {
		t.Fatal("expected error for 0644 credentials file")
	}
}

func TestValidateProductProductionCapabilitiesFailsClosedWhenUncomposed(t *testing.T) {
	// Default (no explicitly requested capabilities) passes cleanly.
	if err := validateProductProductionCapabilities(&config.ProductProcessConfig{}, nil); err != nil {
		t.Fatalf("default capabilities failed: %v", err)
	}

	// Any explicitly requested production capability must fail startup closed.
	for name, caps := range map[string]config.ProductCapabilitiesConfig{
		"files":       {Files: true},
		"transfers":   {Transfers: true},
		"development": {Development: true},
		"recording":   {Recording: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.ProductProcessConfig{Capabilities: caps}
			if err := validateProductProductionCapabilities(cfg, nil); err == nil {
				t.Fatalf("expected fail-closed startup error for requested capability %q", name)
			}
		})
	}
}
