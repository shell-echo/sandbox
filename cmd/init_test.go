package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunInitGeneratesProfilesAndRefusesOverwriteWithoutForce(t *testing.T) {
	for _, profile := range []string{"dev", "compose", "compact-prod"} {
		t.Run(profile, func(t *testing.T) {
			dir := t.TempDir()
			var buf bytes.Buffer
			if err := runInit(profile, dir, false, &buf); err != nil {
				t.Fatalf("runInit(%q): %v", profile, err)
			}
			for _, f := range []string{"config.toml", ".env"} {
				info, err := os.Stat(filepath.Join(dir, f))
				if err != nil {
					t.Fatalf("expected %s: %v", f, err)
				}
				if info.Mode().Perm() != 0o600 {
					t.Fatalf("%s mode=%o want 0600", f, info.Mode().Perm())
				}
			}
			secInfo, err := os.Stat(filepath.Join(dir, "secrets"))
			if err != nil || !secInfo.IsDir() || secInfo.Mode().Perm() != 0o700 {
				t.Fatalf("secrets dir invalid: %v %v", secInfo, err)
			}
			if !strings.Contains(buf.String(), profile) {
				t.Fatalf("output missing profile name: %s", buf.String())
			}

			// Re-running without --force must fail closed.
			if err := runInit(profile, dir, false, &buf); err == nil {
				t.Fatal("expected overwrite refusal without --force")
			}
			// Re-running with --force succeeds.
			if err := runInit(profile, dir, true, &buf); err != nil {
				t.Fatalf("runInit --force failed: %v", err)
			}
		})
	}

	if err := runInit("unknown", t.TempDir(), false, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for unknown profile")
	}
}
