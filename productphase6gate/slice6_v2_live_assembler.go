//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

const slice6V2SealBundleDirEnv = "SANDBOX_RUNTIME_PHASE6_SLICE6_SEAL_BUNDLE_DIR"

var slice6V2RequiredCleanupClasses = []string{
	"containers",
	"networks",
	"volumes",
	"sockets",
	"credential_files",
	"ephemeral_keys",
}

// slice6V2HistoricalProcessCapture holds the pre-restart container inspect JSON
// captured immediately after SIGTERM stop and before container removal.
type slice6V2HistoricalProcessCapture struct {
	DeploymentName string
	ContainerID    string
	InspectRaw     []byte
	StartedAt      string
	FinishedAt     string
}

// slice6V2LiveCaptureBundle holds raw non-secret live observations collected
// during a single-run 82-principal Slice 6 V2 topology execution.
type slice6V2LiveCaptureBundle struct {
	RunID               string
	ProfileDigest       string
	ObservedAt          string
	ContainerInspects   map[string][]byte
	NetworkInspects     map[string][]byte
	ExternalInspects    map[string][]byte
	HistoricalRestarts  map[string]slice6V2HistoricalProcessCapture
	CleanupRawReceipts  map[string][]byte
	ScenarioRawReceipts map[string][]byte
	RoleCatalog         []slice6V2RoleExecutionSpec
}

// captureLiveSlice6V2Inspects collects live Docker inspect JSON for all 82
// principals, 125 networks, and 5 external services in one run.
func captureLiveSlice6V2Inspects(ctx context.Context, env *slice6V2TopologyEnv) (*slice6V2LiveCaptureBundle, error) {
	if env == nil {
		return nil, errors.New("nil topology env")
	}
	catalog, err := resolveSlice6V2RoleCatalog(env.profile)
	if err != nil {
		return nil, err
	}
	bundle := &slice6V2LiveCaptureBundle{
		RunID:               env.runID,
		ProfileDigest:       env.profile.ProfileDigest,
		ObservedAt:          time.Now().UTC().Format(time.RFC3339Nano),
		ContainerInspects:   make(map[string][]byte, len(env.profile.Principals)),
		NetworkInspects:     make(map[string][]byte, len(env.profile.Networks)),
		ExternalInspects:    make(map[string][]byte, len(env.profile.External)),
		HistoricalRestarts:  make(map[string]slice6V2HistoricalProcessCapture, 3),
		CleanupRawReceipts:  make(map[string][]byte, len(slice6V2RequiredCleanupClasses)),
		ScenarioRawReceipts: make(map[string][]byte, 16),
		RoleCatalog:         catalog,
	}
	for _, p := range env.profile.Principals {
		cid := env.containerIDs[p.Name]
		if cid == "" {
			return nil, fmt.Errorf("missing live container ID for principal %s", p.Name)
		}
		raw, err := env.docker(ctx, "inspect", cid)
		if err != nil {
			return nil, fmt.Errorf("docker inspect principal %s (%s): %w", p.Name, cid, err)
		}
		bundle.ContainerInspects[p.Name] = raw
	}
	for _, n := range env.profile.Networks {
		nid := env.networkIDs[n.Name]
		if nid == "" {
			return nil, fmt.Errorf("missing live network ID for %s", n.Name)
		}
		raw, err := env.docker(ctx, "network", "inspect", nid)
		if err != nil {
			return nil, fmt.Errorf("docker network inspect %s (%s): %w", n.Name, nid, err)
		}
		bundle.NetworkInspects[n.Name] = raw
	}
	for _, ext := range env.profile.External {
		eid := env.externalIDs[ext.Name]
		if eid == "" {
			return nil, fmt.Errorf("missing live external container ID for %s", ext.Name)
		}
		raw, err := env.docker(ctx, "inspect", eid)
		if err != nil {
			return nil, fmt.Errorf("docker inspect external %s (%s): %w", ext.Name, eid, err)
		}
		bundle.ExternalInspects[ext.Name] = raw
	}
	return bundle, nil
}

// buildSlice6V2CleanupRawReceipts converts cleanup counts into canonical
// cleanup/<class>/inventory receipts, failing closed if any class is missing
// or has non-zero remaining resources.
func buildSlice6V2CleanupRawReceipts(runID string, remaining map[string]int) (map[string][]byte, error) {
	if runID == "" {
		return nil, errors.New("empty runID")
	}
	receipts := make(map[string][]byte, len(slice6V2RequiredCleanupClasses))
	for _, class := range slice6V2RequiredCleanupClasses {
		count, ok := remaining[class]
		if !ok {
			return nil, fmt.Errorf("missing cleanup class %q in cleanup result", class)
		}
		var leaked []string
		if count > 0 {
			leaked = make([]string, count)
			for i := range leaked {
				leaked[i] = fmt.Sprintf("%s-leaked-%d", class, i+1)
			}
		}
		raw, err := encodeSlice6V2CleanupReceipt(runID, class, leaked)
		if err != nil {
			return nil, err
		}
		receipts["cleanup/"+class+"/inventory"] = raw
	}
	return receipts, nil
}

// buildSlice6V2ScenarioRawReceipts groups live probe records into canonical
// scenario/<name>/observation receipts and verifies that all 16 frozen
// scenarios and all 48 assertions are present with zero gaps.
func buildSlice6V2ScenarioRawReceipts(
	runID string,
	routes []slice6ScenarioRoute,
	probes []slice6V2ProbeRecord,
) (map[string][]byte, error) {
	if runID == "" {
		return nil, errors.New("empty runID")
	}
	byScenario := make(map[string][]slice6V2ProbeRecord, len(routes))
	for _, p := range probes {
		byScenario[p.Scenario] = append(byScenario[p.Scenario], p)
	}
	if len(routes) != 16 {
		return nil, fmt.Errorf("expected 16 frozen scenario routes, got %d", len(routes))
	}
	out := make(map[string][]byte, len(routes))
	totalAssertions := 0
	for _, route := range routes {
		recs := byScenario[route.name]
		if len(recs) == 0 {
			return nil, fmt.Errorf("missing live probes for scenario %q", route.name)
		}
		seenAssertions := make(map[string]bool, len(recs))
		measurements := make([]slice6V2ScenarioMeasurement, 0, len(recs))
		for _, r := range recs {
			if r.Assertion == "" || r.Result == "" {
				return nil, fmt.Errorf("incomplete probe record in scenario %q: %+v", route.name, r)
			}
			seenAssertions[r.Assertion] = true
			measurements = append(measurements, slice6V2ScenarioMeasurement{
				Assertion:      r.Assertion,
				Result:         r.Result,
				DurationMillis: r.DurationMillis,
				FinishedAt:     r.ObservedAt,
			})
			totalAssertions++
		}
		for _, want := range route.assertions {
			if !seenAssertions[want] {
				return nil, fmt.Errorf("scenario %q missing required assertion %q", route.name, want)
			}
		}
		partSet := make(map[string]struct{}, len(route.edges)*2)
		for _, edge := range route.edges {
			if edge.from != "" {
				partSet[edge.from] = struct{}{}
			}
			if edge.to != "" {
				partSet[edge.to] = struct{}{}
			}
		}
		participants := make([]string, 0, len(partSet))
		for p := range partSet {
			participants = append(participants, p)
		}
		sort.Strings(participants)
		raw, err := encodeSlice6V2ScenarioReceipt(slice6V2ScenarioRawPayload{
			RunID:        runID,
			Name:         route.name,
			Participants: participants,
			Measurements: measurements,
		})
		if err != nil {
			return nil, fmt.Errorf("encode scenario %q: %w", route.name, err)
		}
		out["scenario/"+route.name+"/observation"] = raw
	}
	if totalAssertions != 48 {
		return nil, fmt.Errorf("expected 48 total assertions across 16 scenarios, got %d", totalAssertions)
	}
	return out, nil
}

// writeSlice6V2LiveCaptureSummary writes a bounded, non-secret digest manifest
// of all captured live inspects, scenario receipts, and cleanup receipts to
// destDir (mode 0700 / files 0600) for downstream formal bundle sealing.
func writeSlice6V2LiveCaptureSummary(destDir string, bundle *slice6V2LiveCaptureBundle) (string, error) {
	if bundle == nil || destDir == "" || !filepath.IsAbs(destDir) {
		return "", errors.New("valid absolute destDir and non-nil bundle required")
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", err
	}
	type captureSummary struct {
		RunID              string            `json:"run_id"`
		ProfileDigest      string            `json:"profile_digest"`
		ObservedAt         string            `json:"observed_at"`
		RoleCount          int               `json:"role_count"`
		ContainerCount     int               `json:"container_count"`
		NetworkCount       int               `json:"network_count"`
		ExternalCount      int               `json:"external_count"`
		ScenarioCount      int               `json:"scenario_count"`
		CleanupCount       int               `json:"cleanup_count"`
		ScenarioDigests    map[string]string `json:"scenario_digests"`
		CleanupDigests     map[string]string `json:"cleanup_digests"`
		HistoricalRestarts []string          `json:"historical_restarts"`
	}
	scenDigests := make(map[string]string, len(bundle.ScenarioRawReceipts))
	for k, v := range bundle.ScenarioRawReceipts {
		scenDigests[k] = securityprofile.Slice6ReceiptDigest(v)
	}
	cleanDigests := make(map[string]string, len(bundle.CleanupRawReceipts))
	for k, v := range bundle.CleanupRawReceipts {
		cleanDigests[k] = securityprofile.Slice6ReceiptDigest(v)
	}
	restarts := make([]string, 0, len(bundle.HistoricalRestarts))
	for name := range bundle.HistoricalRestarts {
		restarts = append(restarts, name)
	}
	sort.Strings(restarts)
	summary := captureSummary{
		RunID:              bundle.RunID,
		ProfileDigest:      bundle.ProfileDigest,
		ObservedAt:         bundle.ObservedAt,
		RoleCount:          len(bundle.RoleCatalog),
		ContainerCount:     len(bundle.ContainerInspects),
		NetworkCount:       len(bundle.NetworkInspects),
		ExternalCount:      len(bundle.ExternalInspects),
		ScenarioCount:      len(bundle.ScenarioRawReceipts),
		CleanupCount:       len(bundle.CleanupRawReceipts),
		ScenarioDigests:    scenDigests,
		CleanupDigests:     cleanDigests,
		HistoricalRestarts: restarts,
	}
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return "", err
	}
	outPath := filepath.Join(destDir, "live-capture-summary-"+strings.ToLower(bundle.RunID)+".json")
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return "", err
	}
	return outPath, nil
}
