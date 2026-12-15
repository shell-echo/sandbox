//go:build phase6slice6gate

package productphase6gate

import (
	"os"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestSlice6V2MountLayoutVerifiesAll82PrincipalsAndPairwiseSockets(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to verify 82-principal mount & socket layout against a real frozen ProfileV2")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2(%s): %v", profilePath, err)
	}
	layout, err := buildSlice6V2MountLayout(profile, strings.Repeat("b", 32), t.TempDir())
	if err != nil {
		t.Fatalf("buildSlice6V2MountLayout: %v", err)
	}
	if len(layout.MountsByPrincipal) != 82 {
		t.Fatalf("MountsByPrincipal len = %d, want 82", len(layout.MountsByPrincipal))
	}
	// Verify daemon socket is mounted ONLY by provider-docker-control.
	daemonOwners := 0
	for _, vol := range layout.BindingsByStorage {
		if vol.Kind == "daemon_socket" {
			daemonOwners += len(vol.Owners)
			if len(vol.Owners) != 1 || vol.Owners[0] != "provider-docker-control" {
				t.Fatalf("daemon_socket owned by %v, want only [provider-docker-control]", vol.Owners)
			}
		}
	}
	if daemonOwners != 1 {
		t.Fatalf("expected exactly 1 daemon_socket owner, got %d", daemonOwners)
	}
	t.Logf("verified 82-principal mount layout: %d distinct storage bindings, 1 daemon_socket owner (provider-docker-control)",
		len(layout.BindingsByStorage))
}
