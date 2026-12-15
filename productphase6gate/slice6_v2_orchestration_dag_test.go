//go:build phase6slice6gate

package productphase6gate

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestSlice6V2StartupPlanAnd82ProductionLaunchSpecsFromRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to verify 82-principal topological startup DAG against a real frozen ProfileV2")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2(%s): %v", profilePath, err)
	}
	plan, err := buildSlice6V2StartupPlan(profile)
	if err != nil {
		t.Fatalf("buildSlice6V2StartupPlan: %v", err)
	}
	if len(plan.Waves) != 6 {
		t.Fatalf("waves = %d, want 6", len(plan.Waves))
	}
	total := 0
	for _, w := range plan.Waves {
		if len(w.Principals) == 0 {
			t.Fatalf("wave %d (%s) is empty", w.Wave, w.Name)
		}
		total += len(w.Principals)
		t.Logf("wave %d (%s): %d principals", w.Wave, w.Name, len(w.Principals))
	}
	if total != 82 {
		t.Fatalf("total scheduled principals = %d, want 82", total)
	}

	runID := strings.Repeat("a", 32)
	for _, p := range profile.Principals {
		launch, err := buildSlice6V2ProductionLaunchSpec(plan, p, runID, func(n string) string { return "p6-" + n })
		if err != nil {
			t.Fatalf("buildSlice6V2ProductionLaunchSpec(%s): %v", p.Name, err)
		}
		if launch.BinaryPath == "" || strings.Contains(launch.BinaryPath, "/bin/sh") {
			t.Fatalf("principal %s used non-production binary %q", p.Name, launch.BinaryPath)
		}
		if !slices.Contains(launch.DockerFlags, "--read-only") || !slices.Contains(launch.DockerFlags, "ALL") {
			t.Fatalf("principal %s missing least-privilege flags: %v", p.Name, launch.DockerFlags)
		}
		if len(p.Networks) == 0 && !slices.Contains(launch.DockerFlags, "none") {
			t.Fatalf("socket-only principal %s must use --network none: %v", p.Name, launch.DockerFlags)
		}
	}
}
