//go:build phase6slice6gate

package productphase6gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const slice6V2ScenarioRawProtocol = "sandbox-runtime.phase6-slice6-scenario-raw.v2"

type slice6V2CleanupReceiptPayload struct {
	RunID         string   `json:"run_id"`
	ResourceClass string   `json:"resource_class"`
	Remaining     int      `json:"remaining"`
	ResourceIDs   []string `json:"resource_ids"`
}

type slice6V2ScenarioRawPayload struct {
	Protocol     string                        `json:"protocol"`
	Version      int                           `json:"version"`
	RunID        string                        `json:"run_id"`
	Name         string                        `json:"name"`
	Participants []string                      `json:"participants"`
	Measurements []slice6V2ScenarioMeasurement `json:"measurements"`
}

type slice6V2ScenarioMeasurement struct {
	Assertion           string                   `json:"assertion"`
	ProbeKind           string                   `json:"probe_kind"`
	Source              string                   `json:"source"`
	Target              string                   `json:"target"`
	SourceInstance      string                   `json:"source_instance"`
	TargetInstance      string                   `json:"target_instance"`
	SourceReceiptKey    string                   `json:"source_receipt_key"`
	SourceReceiptDigest string                   `json:"source_receipt_digest"`
	TargetReceiptKey    string                   `json:"target_receipt_key"`
	TargetReceiptDigest string                   `json:"target_receipt_digest"`
	StartedAt           string                   `json:"started_at"`
	FinishedAt          string                   `json:"finished_at"`
	Result              string                   `json:"result"`
	DurationMillis      int64                    `json:"duration_millis"`
	Count               int64                    `json:"count"`
	IdentityBefore      string                   `json:"identity_before"`
	IdentityAfter       string                   `json:"identity_after"`
	UID                 uint32                   `json:"uid"`
	GID                 uint32                   `json:"gid"`
	HealthyControl      *slice6V2ScenarioControl `json:"healthy_control,omitempty"`
	Restarts            []slice6V2RestartPair    `json:"restarts,omitempty"`
}

type slice6V2RestartPair struct {
	Deployment string             `json:"deployment"`
	Before     slice6V2ProcessRef `json:"before"`
	After      slice6V2ProcessRef `json:"after"`
}

type slice6V2ProcessRef struct {
	Sequence      int    `json:"sequence"`
	ContainerID   string `json:"container_id"`
	CommandKey    string `json:"command_key"`
	CommandDigest string `json:"command_digest"`
	InspectKey    string `json:"inspect_key"`
	InspectDigest string `json:"inspect_digest"`
	ConfigDigest  string `json:"config_digest"`
	StartedAt     string `json:"started_at"`
	FinishedAt    string `json:"finished_at"`
}

type slice6V2ScenarioControl struct {
	ObservedAt     string `json:"observed_at"`
	Result         string `json:"result"`
	ProbeKind      string `json:"probe_kind"`
	SourceInstance string `json:"source_instance"`
	TargetInstance string `json:"target_instance"`
	SourceReceipt  string `json:"source_receipt"`
	TargetReceipt  string `json:"target_receipt"`
}

func encodeSlice6V2CleanupReceipt(runID, resourceClass string, remainingIDs []string) ([]byte, error) {
	if runID == "" || resourceClass == "" {
		return nil, errors.New("cleanup receipt requires non-empty runID and resourceClass")
	}
	if len(remainingIDs) != 0 {
		return nil, fmt.Errorf("cleanup class %s still has %d leaked resources", resourceClass, len(remainingIDs))
	}
	return json.Marshal(slice6V2CleanupReceiptPayload{
		RunID:         runID,
		ResourceClass: resourceClass,
		Remaining:     0,
		ResourceIDs:   []string{},
	})
}

func encodeSlice6V2ScenarioReceipt(payload slice6V2ScenarioRawPayload) ([]byte, error) {
	if payload.RunID == "" || payload.Name == "" || len(payload.Measurements) == 0 {
		return nil, errors.New("scenario receipt requires run_id, name, and measurements")
	}
	payload.Protocol = slice6V2ScenarioRawProtocol
	payload.Version = 2
	if payload.Participants == nil {
		payload.Participants = []string{}
	}
	sort.Strings(payload.Participants)
	return json.Marshal(payload)
}

func checkSlice6V2ReceiptCompleteness(evidence securityprofile.Slice6EvidenceV2, rawReceipts map[string][]byte) error {
	expected := securityprofile.ExpectedSlice6RunReceiptsV2(evidence)
	if len(expected) == 0 {
		return errors.New("expected v2 receipt map is empty")
	}
	for key, wantDigest := range expected {
		raw, ok := rawReceipts[key]
		if !ok || len(raw) == 0 {
			return fmt.Errorf("missing required v2 receipt %q", key)
		}
		if got := securityprofile.Slice6ReceiptDigest(raw); got != wantDigest {
			return fmt.Errorf("v2 receipt %q digest mismatch: got %s, want %s", key, got, wantDigest)
		}
	}
	for key := range rawReceipts {
		if _, ok := expected[key]; !ok {
			return fmt.Errorf("unexpected extra v2 receipt %q", key)
		}
	}
	return nil
}

// sealSlice6V2EvidenceBundle validates receipt completeness, records all raw
// receipts and envelopes through Slice6ReceiptRecorderV2, finalizes the
// manifest, and independently re-verifies the sealed bundle via
// VerifySlice6EvidenceBundleV2.
func sealSlice6V2EvidenceBundle(
	bundleRoot string,
	evidence *securityprofile.Slice6EvidenceV2,
	rawReceipts map[string][]byte,
	observedAt time.Time,
) (securityprofile.Slice6EvidenceV2, error) {
	if evidence == nil {
		return securityprofile.Slice6EvidenceV2{}, errors.New("nil Slice6EvidenceV2")
	}
	if err := checkSlice6V2ReceiptCompleteness(*evidence, rawReceipts); err != nil {
		return securityprofile.Slice6EvidenceV2{}, err
	}
	recorder, err := securityprofile.NewSlice6ReceiptRecorderV2(bundleRoot, *evidence)
	if err != nil {
		return securityprofile.Slice6EvidenceV2{}, fmt.Errorf("NewSlice6ReceiptRecorderV2: %w", err)
	}
	keys := make([]string, 0, len(rawReceipts))
	for key := range rawReceipts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, err := recorder.Record(*evidence, key, rawReceipts[key], observedAt.UTC()); err != nil {
			return securityprofile.Slice6EvidenceV2{}, fmt.Errorf("Record(%s): %w", key, err)
		}
	}
	if err := recorder.Finalize(evidence); err != nil {
		extIDs := make(map[string]string, len(evidence.External))
		for _, s := range evidence.External {
			extIDs[s.Name] = s.ContainerID
		}
		profErr := evidence.Profile.Validate()
		obsErr := securityprofile.ValidateObservationsV2(evidence.Profile, evidence.Observations, extIDs)
		expCount := len(securityprofile.ExpectedSlice6RunReceiptsV2(*evidence))
		var badExits []string
		for _, pr := range evidence.Processes {
			if pr.Final && pr.ExitCode != 0 {
				badExits = append(badExits, fmt.Sprintf("%s=%d", pr.DeploymentName, pr.ExitCode))
			}
		}
		return securityprofile.Slice6EvidenceV2{}, fmt.Errorf("Finalize: %w (profErr=%v obsErr=%v raw=%d exp=%d badExits=%v)",
			err, profErr, obsErr, len(rawReceipts), expCount, badExits)
	}
	manifestPath := filepath.Join(bundleRoot, "manifest.json")
	verified, err := securityprofile.VerifySlice6EvidenceBundleV2(manifestPath, bundleRoot)
	if err != nil {
		return securityprofile.Slice6EvidenceV2{}, fmt.Errorf("VerifySlice6EvidenceBundleV2: %w", err)
	}
	return verified, nil
}
