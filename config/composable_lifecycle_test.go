package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComposableHibernationAndErasureConfigValidation(t *testing.T) {
	dir := t.TempDir()
	loadCfg := func(tomlBody string) error {
		snapshotGlobals(t)
		chdirTemp(t)
		p := filepath.Join(dir, "config.toml")
		if err := os.WriteFile(p, []byte(tomlBody), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		return Load(p)
	}

	// Default-off when omitted.
	if err := loadCfg(""); err != nil {
		t.Fatalf("empty config failed: %v", err)
	}
	if Composable.Hibernation.Enabled || Composable.Erasure.Enabled {
		t.Fatalf("expected hibernation/erasure default-off, got hib=%v erase=%v",
			Composable.Hibernation.Enabled, Composable.Erasure.Enabled)
	}

	hibFile := filepath.Join(dir, "hibernation.json")
	erasureFile := filepath.Join(dir, "erasure.json")
	receiptsFile := filepath.Join(dir, "erasure-receipts.jsonl")

	// Valid enabled config.
	if err := loadCfg(`
[composable]
enabled = true

[composable.hibernation]
enabled = true
state_file = "` + hibFile + `"
lock_ttl_seconds = 90

[composable.erasure]
enabled = true
state_file = "` + erasureFile + `"
receipts_file = "` + receiptsFile + `"
max_retained_erased = 256
`); err != nil {
		t.Fatalf("valid lifecycle config failed: %v", err)
	}
	if !Composable.Hibernation.Enabled || Composable.Hibernation.LockTTLSeconds != 90 ||
		!Composable.Erasure.Enabled || Composable.Erasure.MaxRetainedErased != 256 {
		t.Fatalf("unexpected parsed lifecycle config: hib=%+v erasure=%+v",
			Composable.Hibernation, Composable.Erasure)
	}

	// Reject enabling hibernation/erasure while composable.enabled=false.
	if err := loadCfg(`
[composable.hibernation]
enabled = true
`); err == nil || !strings.Contains(err.Error(), "composable.enabled=true") {
		t.Fatalf("expected composable.enabled error for hibernation, got %v", err)
	}
	if err := loadCfg(`
[composable.erasure]
enabled = true
`); err == nil || !strings.Contains(err.Error(), "composable.enabled=true") {
		t.Fatalf("expected composable.enabled error for erasure, got %v", err)
	}

	// Reject relative state_file even while disabled.
	if err := loadCfg(`
[composable.hibernation]
enabled = false
state_file = "relative-hib.json"
`); err == nil {
		t.Fatal("expected relative hibernation.state_file to fail closed")
	}

	// Reject aliasing state_file == receipts_file.
	if err := loadCfg(`
[composable]
enabled = true

[composable.erasure]
enabled = true
state_file = "` + erasureFile + `"
receipts_file = "` + erasureFile + `"
`); err == nil {
		t.Fatal("expected equal erasure state_file and receipts_file to fail closed")
	}

	// Reject unknown keys in [composable.hibernation] and [composable.erasure].
	if err := loadCfg(`
[composable]
enabled = true

[composable.hibernation]
enabled = true
bogus_key = true
`); err == nil {
		t.Fatal("expected unknown key in composable.hibernation to fail closed")
	}
	if err := loadCfg(`
[composable]
enabled = true

[composable.erasure]
enabled = true
bogus_key = true
`); err == nil {
		t.Fatal("expected unknown key in composable.erasure to fail closed")
	}

	// Reject production mode with hibernation/erasure enabled.
	if err := loadCfg(`
[application]
mode = "production"

[composable.hibernation]
enabled = true
`); err == nil || !strings.Contains(err.Error(), "production") {
		t.Fatalf("expected production rejection for hibernation, got %v", err)
	}
	if err := loadCfg(`
[application]
mode = "production"

[composable.erasure]
enabled = true
`); err == nil || !strings.Contains(err.Error(), "production") {
		t.Fatalf("expected production rejection for erasure, got %v", err)
	}
}
