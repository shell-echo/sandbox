//go:build phase6slice6gate

package productphase6gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestSlice6V2ConfigRendererRendersAll82PrivateConfigsFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to test 82-principal config renderer against real frozen ProfileV2")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	runID := "fedcba9876543210fedcba9876543210"
	workRoot := t.TempDir()
	layout, err := buildSlice6V2MountLayout(profile, runID, workRoot)
	if err != nil {
		t.Fatalf("buildSlice6V2MountLayout: %v", err)
	}

	renderer, err := newSlice6V2ConfigRenderer(profile, plan, layout, runID, slice6V2ExternalEndpoints{
		PostgresAddr: "postgres:5432",
		ValkeyAddr:   "valkey:6379",
		VaultAddr:    "https://vault:8200",
		OIDCAddr:     "https://oidc:8443",
		RegistryAddr: "https://registry:5000",
	})
	if err != nil {
		t.Fatalf("newSlice6V2ConfigRenderer: %v", err)
	}
	if err := renderer.RenderAll(); err != nil {
		t.Fatalf("RenderAll: %v", err)
	}

	seenDigests := make(map[string]string, len(profile.Principals))
	socketReadyCount := 0
	for _, p := range profile.Principals {
		att, ok, err := renderer.ConfigFor(p.Name)
		if err != nil || !ok {
			t.Fatalf("ConfigFor(%s): ok=%v err=%v", p.Name, ok, err)
		}
		info, err := os.Stat(att.HostConfigPath)
		if err != nil {
			t.Fatalf("stat %s: %v", att.HostConfigPath, err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("config %s mode=%#o want 0600", p.Name, mode)
		}
		raw, err := os.ReadFile(att.HostConfigPath)
		if err != nil {
			t.Fatalf("read %s: %v", att.HostConfigPath, err)
		}
		if got := sha256HexPrefixed(raw); got != att.ConfigDigest {
			t.Fatalf("config %s digest mismatch: got %s want %s", p.Name, got, att.ConfigDigest)
		}
		if prev, dup := seenDigests[att.ConfigDigest]; dup {
			t.Fatalf("duplicate config digest between %s and %s", prev, p.Name)
		}
		seenDigests[att.ConfigDigest] = p.Name

		if att.ReadySocketHostPath != "" {
			socketReadyCount++
			cleanVolRoot := filepath.Join(workRoot, "volumes") + string(filepath.Separator)
			if !strings.HasPrefix(filepath.Clean(att.ReadySocketHostPath), cleanVolRoot) {
				t.Fatalf("principal %s ReadySocketHostPath %q escapes volumes root %q", p.Name, att.ReadySocketHostPath, cleanVolRoot)
			}
		}
	}
	if len(seenDigests) != 82 {
		t.Fatalf("rendered %d distinct configs, want 82", len(seenDigests))
	}
	if socketReadyCount < 40 {
		t.Fatalf("expected >= 40 socket-backed agents/controllers with ReadySocketHostPath, got %d", socketReadyCount)
	}
	t.Logf("rendered 82/82 unique 0600 configs (%d with pairwise ReadySocketHostPath)", socketReadyCount)
}
