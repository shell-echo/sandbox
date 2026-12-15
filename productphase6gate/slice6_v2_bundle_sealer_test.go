//go:build phase6slice6gate

package productphase6gate

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

func TestSlice6V2CleanupAndScenarioReceiptEncodersFailClosed(t *testing.T) {
	runID := strings.Repeat("a", 32)
	cleanRaw, err := encodeSlice6V2CleanupReceipt(runID, "container", nil)
	if err != nil {
		t.Fatalf("encode clean receipt: %v", err)
	}
	var parsed slice6V2CleanupReceiptPayload
	if err := json.Unmarshal(cleanRaw, &parsed); err != nil {
		t.Fatalf("unmarshal clean receipt: %v", err)
	}
	if parsed.RunID != runID || parsed.ResourceClass != "container" || parsed.Remaining != 0 || parsed.ResourceIDs == nil || len(parsed.ResourceIDs) != 0 {
		t.Fatalf("unexpected clean receipt: %+v", parsed)
	}
	// Non-zero remaining resources must fail closed immediately.
	if _, err := encodeSlice6V2CleanupReceipt(runID, "container", []string{"leaked-1"}); err == nil {
		t.Fatal("encodeSlice6V2CleanupReceipt admitted leaked resources")
	}
	// Empty scenario measurements must fail closed immediately.
	if _, err := encodeSlice6V2ScenarioReceipt(slice6V2ScenarioRawPayload{
		RunID: runID, Name: "least_privilege_active_probes",
	}); err == nil {
		t.Fatal("encodeSlice6V2ScenarioReceipt admitted empty measurements")
	}
	// Valid scenario receipt normalizes protocol, version, and sorted participants.
	scenRaw, err := encodeSlice6V2ScenarioReceipt(slice6V2ScenarioRawPayload{
		RunID:        runID,
		Name:         "least_privilege_active_probes",
		Participants: []string{"z-role", "a-role"},
		Measurements: []slice6V2ScenarioMeasurement{{Assertion: "complete_container_inventory", Result: "observed", Count: 82}},
	})
	if err != nil {
		t.Fatalf("encode valid scenario receipt: %v", err)
	}
	var parsedScen slice6V2ScenarioRawPayload
	if err := json.Unmarshal(scenRaw, &parsedScen); err != nil {
		t.Fatalf("unmarshal scenario receipt: %v", err)
	}
	if parsedScen.Protocol != slice6V2ScenarioRawProtocol || parsedScen.Version != 2 ||
		len(parsedScen.Participants) != 2 || parsedScen.Participants[0] != "a-role" {
		t.Fatalf("unexpected scenario receipt: %+v", parsedScen)
	}
}

func TestSealSlice6V2EvidenceBundleRejectsMissingAndExtraReceipts(t *testing.T) {
	ev := securityprofile.Slice6EvidenceV2{
		ID:      securityprofile.Slice6EvidenceID,
		Version: securityprofile.Slice6EvidenceVersionV2,
		RunID:   strings.Repeat("b", 32),
		Cleanup: []securityprofile.Slice6ResourceEvidence{
			{Name: "container", InspectorDigest: securityprofile.Slice6ReceiptDigest([]byte("clean"))},
		},
	}
	// Missing key rejected.
	if err := checkSlice6V2ReceiptCompleteness(ev, map[string][]byte{}); err == nil {
		t.Fatal("expected error for missing required receipt")
	}
	// Digest mismatch rejected.
	if err := checkSlice6V2ReceiptCompleteness(ev, map[string][]byte{
		"cleanup/container/inventory": []byte("wrong"),
	}); err == nil {
		t.Fatal("expected error for digest mismatch")
	}
	// Extra unexpected key rejected.
	if err := checkSlice6V2ReceiptCompleteness(ev, map[string][]byte{
		"cleanup/container/inventory": []byte("clean"),
		"cleanup/extra/inventory":     []byte("extra"),
	}); err == nil {
		t.Fatal("expected error for extra unexpected receipt")
	}
	// Exact match passes completeness check.
	if err := checkSlice6V2ReceiptCompleteness(ev, map[string][]byte{
		"cleanup/container/inventory": []byte("clean"),
	}); err != nil {
		t.Fatalf("exact match rejected: %v", err)
	}
	// Nil evidence fails closed in sealSlice6V2EvidenceBundle.
	if _, err := sealSlice6V2EvidenceBundle(t.TempDir(), nil, nil, time.Now().UTC()); err == nil {
		t.Fatal("sealSlice6V2EvidenceBundle admitted nil evidence")
	}
}
