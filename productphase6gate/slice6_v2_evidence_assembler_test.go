//go:build phase6slice6gate

package productphase6gate

import (
	"os"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestSlice6V2FormalCleanup12ClassesAndFailClosed(t *testing.T) {
	runID := strings.Repeat("f", 32)
	coarseClean := map[string]int{
		"containers":       0,
		"networks":         0,
		"volumes":          0,
		"sockets":          0,
		"credential_files": 0,
		"ephemeral_keys":   0,
	}
	formal12 := expandDockerCleanupCountsToFormal12(coarseClean)
	ev, raw, err := buildSlice6V2FormalCleanupReceipts(runID, formal12)
	if err != nil {
		t.Fatalf("buildSlice6V2FormalCleanupReceipts: %v", err)
	}
	if len(ev) != 12 || len(raw) != 12 {
		t.Fatalf("got (%d ev, %d raw), want (12, 12)", len(ev), len(raw))
	}

	// Leaked resource must fail closed.
	formal12["sockets"] = 1
	if _, _, err := buildSlice6V2FormalCleanupReceipts(runID, formal12); err == nil {
		t.Fatal("admitted non-zero remaining sockets")
	}

	// Missing class must fail closed.
	delete(formal12, "volumes")
	if _, _, err := buildSlice6V2FormalCleanupReceipts(runID, formal12); err == nil {
		t.Fatal("admitted missing cleanup class")
	}
}

func TestSlice6V2FormalRestartSubjectsPresentInRealProfile(t *testing.T) {
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Skip("set " + slice6V2ProfilePathEnv + " to verify formal restart subjects against real frozen ProfileV2")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	present := make(map[string]bool, len(profile.Principals))
	for _, p := range profile.Principals {
		present[p.Name] = true
	}
	for _, subj := range slice6V2FormalRestartSubjects {
		if !present[subj] {
			t.Fatalf("authoritative restart subject %q missing from ProfileV2", subj)
		}
	}
}
