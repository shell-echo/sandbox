//go:build phase6slice6gate

package productphase6gate

import (
	"os"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestSlice6V2RoleCatalogCoversAll82PrincipalsFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to verify all 82 principals against a real frozen ProfileV2")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2(%s): %v", profilePath, err)
	}
	specs, err := resolveSlice6V2RoleCatalog(profile)
	if err != nil {
		t.Fatalf("resolveSlice6V2RoleCatalog: %v", err)
	}
	if len(specs) != 82 {
		t.Fatalf("expected 82 role specs, got %d", len(specs))
	}
	counts := map[string]int{}
	socketOnly := 0
	fdLoaderCount := 0
	for _, s := range specs {
		if s.DeploymentName == "" || s.BuildTarget == "" || s.ExecutionClass == "" || s.BinaryPath == "" {
			t.Fatalf("incomplete role spec: %+v", s)
		}
		counts[s.ExecutionClass]++
		if s.SocketOnly {
			socketOnly++
		}
		if s.UsesFDLoader {
			fdLoaderCount++
			if s.BinaryPath != slice6V2FDLoaderBinaryPath {
				t.Fatalf("fd_loader principal %s binary=%q want %q", s.DeploymentName, s.BinaryPath, slice6V2FDLoaderBinaryPath)
			}
		}
	}
	for _, requiredClass := range []string{
		"composite_control",
		"composite_scanner",
		"composite_tls_agent",
		"browser_published",
		"desktop_candidate",
		"fd_loader",
		"direct",
	} {
		if counts[requiredClass] == 0 {
			t.Fatalf("missing required execution class %q in catalog: %v", requiredClass, counts)
		}
	}
	if counts["composite_control"] != 1 || counts["composite_scanner"] != 1 || counts["composite_tls_agent"] != 2 {
		t.Fatalf("unexpected composite class counts: %v", counts)
	}
	if fdLoaderCount != 58 {
		t.Fatalf("expected 58 principals using %s (verified against live ARM64 OCI probes), got %d", slice6V2FDLoaderBinaryPath, fdLoaderCount)
	}
	t.Logf("82/82 principals mapped cleanly: classes=%v fd_loader_total=%d socket_only=%d", counts, fdLoaderCount, socketOnly)
}
