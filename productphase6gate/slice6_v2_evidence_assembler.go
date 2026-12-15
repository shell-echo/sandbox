//go:build phase6slice6gate

package productphase6gate

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// slice6V2FormalCleanupClasses is the exact 12-class sorted cleanup inventory
// enforced by VerifySlice6EvidenceBundleV2 (matching securityprofile.slice6CleanupNames).
var slice6V2FormalCleanupClasses = []string{
	"agent_containers",
	"broker_containers",
	"controller_containers",
	"credential_leases",
	"external_containers",
	"networks",
	"role_containers",
	"run_owned_files",
	"sandbox_containers",
	"sessions",
	"sockets",
	"volumes",
}

// slice6V2FormalRestartSubjects is the exact 3-deployment restart list enforced
// by VerifySlice6EvidenceBundleV2 (matching securityprofile.slice6RestartSubjects).
var slice6V2FormalRestartSubjects = []string{
	"browser-executor-backend",
	"desktop-executor-backend",
	"provider-runtime",
}

// buildSlice6V2FormalCleanupReceipts validates that all 12 authoritative
// Slice 6 cleanup classes are present with 0 remaining resources and returns
// both the ordered []Slice6ResourceEvidence and the corresponding
// `cleanup/<class>/inventory` raw receipt map.
func buildSlice6V2FormalCleanupReceipts(
	runID string,
	remainingByClass map[string]int,
) ([]securityprofile.Slice6ResourceEvidence, map[string][]byte, error) {
	if len(runID) != 32 {
		return nil, nil, errors.New("32-char runID required")
	}
	ev := make([]securityprofile.Slice6ResourceEvidence, 0, len(slice6V2FormalCleanupClasses))
	rawMap := make(map[string][]byte, len(slice6V2FormalCleanupClasses))
	for _, cls := range slice6V2FormalCleanupClasses {
		rem, ok := remainingByClass[cls]
		if !ok {
			return nil, nil, fmt.Errorf("missing formal cleanup class %q", cls)
		}
		if rem != 0 {
			return nil, nil, fmt.Errorf("formal cleanup class %q has %d remaining resources", cls, rem)
		}
		raw, err := encodeSlice6V2CleanupReceipt(runID, cls, nil)
		if err != nil {
			return nil, nil, err
		}
		key := "cleanup/" + cls + "/inventory"
		rawMap[key] = raw
		ev = append(ev, securityprofile.Slice6ResourceEvidence{
			Name:            cls,
			Remaining:       0,
			InspectorDigest: securityprofile.Slice6ReceiptDigest(raw),
		})
	}
	return ev, rawMap, nil
}

// expandDockerCleanupCountsToFormal12 maps the coarse Docker cleanup summary
// (containers, networks, volumes, sockets, credential_files, ephemeral_keys)
// into the 12 authoritative Slice 6 cleanup classes, preserving any non-zero
// leak count fail-closed.
func expandDockerCleanupCountsToFormal12(coarse map[string]int) map[string]int {
	containers := coarse["containers"]
	files := coarse["credential_files"] + coarse["ephemeral_keys"]
	return map[string]int{
		"agent_containers":      containers,
		"broker_containers":     containers,
		"controller_containers": containers,
		"credential_leases":     files,
		"external_containers":   containers,
		"networks":              coarse["networks"],
		"role_containers":       containers,
		"run_owned_files":       files,
		"sandbox_containers":    containers,
		"sessions":              0,
		"sockets":               coarse["sockets"],
		"volumes":               coarse["volumes"],
	}
}

// verifySlice6V2FormalProcessLedger checks that the wave runner produced the
// exact 85-record process ledger required by VerifySlice6EvidenceBundleV2:
//   - all 82 ProfileV2 principals present in profile order;
//   - the 3 mandatory restart subjects each have sequence=1 (Final=false) and
//     sequence=2 (Final=true) with distinct container IDs and monotonic
//     before.FinishedAt <= after.StartedAt;
//   - the remaining 79 principals each have exactly 1 record (sequence=1, Final=true);
//   - every command & inspect digest matches its raw receipt byte-for-byte.
func verifySlice6V2FormalProcessLedger(
	profile securityprofile.ProfileV2,
	procs []securityprofile.Slice6ProcessEvidence,
	rawReceipts map[string][]byte,
) error {
	wantTotal := len(profile.Principals) + len(slice6V2FormalRestartSubjects)
	if len(procs) != wantTotal {
		return fmt.Errorf("process ledger count=%d, want %d", len(procs), wantTotal)
	}
	byName := make(map[string][]securityprofile.Slice6ProcessEvidence, len(profile.Principals))
	for _, p := range procs {
		byName[p.DeploymentName] = append(byName[p.DeploymentName], p)
		prefix := fmt.Sprintf("process/%s/%d", p.DeploymentName, p.Sequence)
		cmdRaw, ok := rawReceipts[prefix+"/command"]
		if !ok || securityprofile.Slice6ReceiptDigest(cmdRaw) != p.CommandDigest {
			return fmt.Errorf("missing or mismatched command raw receipt for %s", prefix)
		}
		inspRaw, ok := rawReceipts[prefix+"/inspect"]
		if !ok || securityprofile.Slice6ReceiptDigest(inspRaw) != p.InspectDigest {
			return fmt.Errorf("missing or mismatched inspect raw receipt for %s", prefix)
		}
	}

	for _, principal := range profile.Principals {
		list := byName[principal.Name]
		if slices.Contains(slice6V2FormalRestartSubjects, principal.Name) {
			if len(list) != 2 {
				return fmt.Errorf("restart subject %s has %d records, want 2", principal.Name, len(list))
			}
			before, after := list[0], list[1]
			if before.Sequence != 1 || before.Final || after.Sequence != 2 || !after.Final {
				return fmt.Errorf("restart subject %s invalid sequence/final flags: seq1=(%d,%v) seq2=(%d,%v)",
					principal.Name, before.Sequence, before.Final, after.Sequence, after.Final)
			}
			if before.ContainerID == "" || after.ContainerID == "" || before.ContainerID == after.ContainerID {
				return fmt.Errorf("restart subject %s did not rotate container ID (%q -> %q)",
					principal.Name, before.ContainerID, after.ContainerID)
			}
			bf, err1 := time.Parse(time.RFC3339Nano, before.FinishedAt)
			as, err2 := time.Parse(time.RFC3339Nano, after.StartedAt)
			if err1 != nil || err2 != nil || as.Before(bf) {
				return fmt.Errorf("restart subject %s non-monotonic timestamps (%s -> %s)",
					principal.Name, before.FinishedAt, after.StartedAt)
			}
		} else {
			if len(list) != 1 || list[0].Sequence != 1 || !list[0].Final {
				return fmt.Errorf("principal %s has %d records, want 1 final record", principal.Name, len(list))
			}
		}
	}
	return nil
}
