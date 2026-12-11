//go:build phase6slice6gate

package productphase6gate

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBuildSlice6V2CleanupRawReceiptsAndFailClosed(t *testing.T) {
	runID := strings.Repeat("c", 32)
	clean := map[string]int{
		"containers":       0,
		"networks":         0,
		"volumes":          0,
		"sockets":          0,
		"credential_files": 0,
		"ephemeral_keys":   0,
	}
	receipts, err := buildSlice6V2CleanupRawReceipts(runID, clean)
	if err != nil {
		t.Fatalf("buildSlice6V2CleanupRawReceipts: %v", err)
	}
	if len(receipts) != len(slice6V2RequiredCleanupClasses) {
		t.Fatalf("got %d cleanup receipts, want %d", len(receipts), len(slice6V2RequiredCleanupClasses))
	}
	// Leaked resource must fail closed.
	leaked := map[string]int{
		"containers":       1,
		"networks":         0,
		"volumes":          0,
		"sockets":          0,
		"credential_files": 0,
		"ephemeral_keys":   0,
	}
	if _, err := buildSlice6V2CleanupRawReceipts(runID, leaked); err == nil {
		t.Fatal("buildSlice6V2CleanupRawReceipts admitted leaked container")
	}
	// Missing class must fail closed.
	delete(clean, "sockets")
	if _, err := buildSlice6V2CleanupRawReceipts(runID, clean); err == nil {
		t.Fatal("buildSlice6V2CleanupRawReceipts admitted missing cleanup class")
	}
}

func TestBuildSlice6V2ScenarioRawReceiptsAndCaptureSummary(t *testing.T) {
	runID := strings.Repeat("d", 32)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var probes []slice6V2ProbeRecord
	for _, route := range slice6ScenarioRoutes {
		for _, assertion := range route.assertions {
			probes = append(probes, slice6V2ProbeRecord{
				Scenario:       route.name,
				Assertion:      assertion,
				Result:         "observed",
				DurationMillis: 12,
				ObservedAt:     now,
			})
		}
	}
	scenReceipts, err := buildSlice6V2ScenarioRawReceipts(runID, slice6ScenarioRoutes, probes)
	if err != nil {
		t.Fatalf("buildSlice6V2ScenarioRawReceipts: %v", err)
	}
	if len(scenReceipts) != 16 {
		t.Fatalf("got %d scenario receipts, want 16", len(scenReceipts))
	}
	// Dropping one probe must fail closed (47 != 48).
	if _, err := buildSlice6V2ScenarioRawReceipts(runID, slice6ScenarioRoutes, probes[:47]); err == nil {
		t.Fatal("buildSlice6V2ScenarioRawReceipts admitted 47 assertions")
	}

	cleanReceipts, err := buildSlice6V2CleanupRawReceipts(runID, map[string]int{
		"containers": 0, "networks": 0, "volumes": 0,
		"sockets": 0, "credential_files": 0, "ephemeral_keys": 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle := &slice6V2LiveCaptureBundle{
		RunID:               runID,
		ProfileDigest:       "sha256:" + strings.Repeat("e", 64),
		ObservedAt:          now,
		ContainerInspects:   map[string][]byte{"provider-runtime": []byte("[]")},
		NetworkInspects:     map[string][]byte{"provider-coding-control": []byte("[]")},
		ExternalInspects:    map[string][]byte{"vault": []byte("[]")},
		HistoricalRestarts:  map[string]slice6V2HistoricalProcessCapture{"provider-runtime": {DeploymentName: "provider-runtime"}},
		CleanupRawReceipts:  cleanReceipts,
		ScenarioRawReceipts: scenReceipts,
	}
	summaryPath, err := writeSlice6V2LiveCaptureSummary(t.TempDir(), bundle)
	if err != nil {
		t.Fatalf("writeSlice6V2LiveCaptureSummary: %v", err)
	}
	info, err := os.Stat(summaryPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("summary file stat=%v mode=%v, want 0600", err, info.Mode().Perm())
	}
	raw, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal summary JSON: %v", err)
	}
	if parsed["run_id"] != runID || int(parsed["scenario_count"].(float64)) != 16 || int(parsed["cleanup_count"].(float64)) != 6 {
		t.Fatalf("unexpected summary content: %s", string(raw))
	}
}
