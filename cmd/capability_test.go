package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCapabilityValidateBuiltinsAndFlutterExample(t *testing.T) {
	// Validate every built-in profile capability.yaml via the CLI validator.
	for _, id := range []string{"coding", "coding-dev", "coding-data", "browser", "desktop", "full", "vscode", "jupyter"} {
		t.Run("builtin-"+id, func(t *testing.T) {
			var out bytes.Buffer
			target := filepath.Join("..", "profiles", id, "capability.yaml")
			if err := runCapabilityValidate(context.Background(), target, false, "1000:1000", &out); err != nil {
				t.Fatalf("validate %s failed: %v", target, err)
			}
			if !strings.Contains(out.String(), "OK") || !strings.Contains(out.String(), id) {
				t.Fatalf("unexpected output: %q", out.String())
			}
		})
	}

	// Validate the community Flutter example plugin directory.
	t.Run("example-flutter", func(t *testing.T) {
		var out bytes.Buffer
		target := filepath.Join("..", "examples", "plugins", "flutter")
		if err := runCapabilityValidate(context.Background(), target, false, "1000:1000", &out); err != nil {
			t.Fatalf("validate flutter example failed: %v", err)
		}
		if !strings.Contains(out.String(), "flutter") {
			t.Fatalf("unexpected output: %q", out.String())
		}
	})
}

func TestCapabilityInitAndValidateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	for _, adapter := range []string{"exec", "web-http"} {
		id := "demo-" + adapter
		var initOut bytes.Buffer
		if err := runCapabilityInit(id, adapter, dir, "", &initOut); err != nil {
			t.Fatalf("runCapabilityInit(%s) failed: %v", adapter, err)
		}
		var valOut bytes.Buffer
		if err := runCapabilityValidate(context.Background(), filepath.Join(dir, id), false, "1000:1000", &valOut); err != nil {
			t.Fatalf("validate scaffolded %s failed: %v", id, err)
		}
	}

	// Re-initializing existing plugin directory must fail closed.
	var dupOut bytes.Buffer
	if err := runCapabilityInit("demo-exec", "exec", dir, "", &dupOut); err == nil {
		t.Fatal("expected error when scaffolding into an existing directory")
	}

	// Listing built-ins + scaffolded plugins_dir as JSON includes all 8 built-ins + 2 plugins.
	var listOut bytes.Buffer
	if err := runCapabilityList(context.Background(), dir, true, &listOut); err != nil {
		t.Fatalf("runCapabilityList failed: %v", err)
	}
	var entries []capabilityListEntry
	if err := json.Unmarshal(listOut.Bytes(), &entries); err != nil {
		t.Fatalf("unmarshal capability list JSON: %v", err)
	}
	if len(entries) != 10 {
		t.Fatalf("expected 10 entries (8 builtins + 2 plugins), got %d", len(entries))
	}

	// P2-3: Init must reject built-in ID shadowing and clean up partial dirs on invalid image.
	if err := runCapabilityInit("coding", "exec", dir, "", &dupOut); err == nil {
		t.Fatal("expected error when initializing reserved built-in ID 'coding'")
	}
	if err := runCapabilityInit("bad-img", "exec", dir, "INVALID IMAGE REF", &dupOut); err == nil {
		t.Fatal("expected error for invalid --image ref")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "bad-img")); !os.IsNotExist(statErr) {
		t.Fatalf("expected failed init directory to be cleaned up, statErr=%v", statErr)
	}
}
