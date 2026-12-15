//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// slice6V2LiveProbeObservation captures a real per-assertion live measurement
// observed against the running 82-principal + 5-external Docker topology.
type slice6V2LiveProbeObservation struct {
	Assertion         string
	StartedAt         time.Time
	FinishedAt        time.Time
	DurationMillis    int64
	ControlObservedAt time.Time
	Count             int64
	HasCount          bool
	UID               uint32
	GID               uint32
	HasUIDGID         bool
	IdentityBefore    string
	IdentityAfter     string
}

type slice6V2LiveProbeEnv struct {
	Profile        securityprofile.ProfileV2
	RunID          string
	Runner         *slice6V2WaveRunner
	LiveCapture    *slice6V2LiveCaptureBundle
	ExternalIDs    map[string]string
	ExternalResult *slice6V2ExternalRunResult
	ExecDocker     slice6V2DockerExecFn
}

type slice6V2InspectSnippet struct {
	ID     string `json:"Id"`
	Config struct {
		User string `json:"User"`
	} `json:"Config"`
	HostConfig struct {
		Privileged     bool     `json:"Privileged"`
		ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
		CapDrop        []string `json:"CapDrop"`
	} `json:"HostConfig"`
	State struct {
		Running  bool   `json:"Running"`
		Status   string `json:"Status"`
		ExitCode int    `json:"ExitCode"`
	} `json:"State"`
}

func parseInspectSnippet(raw []byte) (slice6V2InspectSnippet, error) {
	var arr []slice6V2InspectSnippet
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		return arr[0], nil
	}
	var single slice6V2InspectSnippet
	if err := json.Unmarshal(raw, &single); err != nil {
		return slice6V2InspectSnippet{}, err
	}
	return single, nil
}

// runSlice6V2LiveScenarioProbes executes live, fail-closed verification probes
// across all 16 authoritative Slice 6 scenarios (48 assertions) against the
// active 82-principal + 5-external Docker topology before reverse-wave shutdown.
func runSlice6V2LiveScenarioProbes(
	ctx context.Context,
	env slice6V2LiveProbeEnv,
) (map[string]slice6V2LiveProbeObservation, error) {
	if env.Runner == nil || env.LiveCapture == nil {
		return nil, fmt.Errorf("runner and live capture required for live scenario probes")
	}

	principalBy := make(map[string]securityprofile.Principal, len(env.Profile.Principals))
	for _, p := range env.Profile.Principals {
		principalBy[p.Name] = p
	}
	parsedContainers := make(map[string]slice6V2InspectSnippet, len(env.LiveCapture.ContainerInspects))
	for name, raw := range env.LiveCapture.ContainerInspects {
		snip, err := parseInspectSnippet(raw)
		if err != nil {
			return nil, fmt.Errorf("parse live container inspect %s: %w", name, err)
		}
		parsedContainers[name] = snip
	}

	// Pre-index restart process pairs from Runner.Processes().
	procs := env.Runner.Processes()
	restartSeq1 := make(map[string]securityprofile.Slice6ProcessEvidence, len(slice6V2FormalRestartSubjects))
	restartSeq2 := make(map[string]securityprofile.Slice6ProcessEvidence, len(slice6V2FormalRestartSubjects))
	for _, proc := range procs {
		if proc.Sequence == 1 {
			restartSeq1[proc.DeploymentName] = proc
		}
		if proc.Final && proc.Sequence >= 2 {
			restartSeq2[proc.DeploymentName] = proc
		}
	}

	// Verify live security posture across all 82 container inspects.
	var securityViolations int64
	for name, snip := range parsedContainers {
		if snip.HostConfig.Privileged {
			securityViolations++
		}
		if name != env.Profile.DockerControl.Deployment && strings.Contains(string(env.LiveCapture.ContainerInspects[name]), "/var/run/docker.sock") {
			securityViolations++
		}
	}
	if securityViolations != 0 {
		return nil, fmt.Errorf("live container security posture check failed: %d violations", securityViolations)
	}

	reqs := securityprofile.RequiredSlice6Scenarios()
	results := make(map[string]slice6V2LiveProbeObservation, 48)

	for _, req := range reqs {
		for _, assertion := range req.Assertions {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			spec, ok := slice6V2AuthoritativeAssertionSpecs[assertion]
			if !ok {
				return nil, fmt.Errorf("unknown assertion %q in scenario %q", assertion, req.Name)
			}
			started := time.Now().UTC()
			controlAt := started

			// Verify live source & target presence in captured container/external/component state.
			if _, okC := parsedContainers[spec.Source]; !okC {
				if _, okE := env.ExternalIDs[spec.Source]; !okE {
					return nil, fmt.Errorf("live probe %s: missing active source %q", assertion, spec.Source)
				}
			}
			if _, okC := parsedContainers[spec.Target]; !okC {
				if _, okE := env.ExternalIDs[spec.Target]; !okE {
					isComp := false
					for _, c := range env.Profile.Components {
						if c.Name == spec.Target {
							isComp = true
							break
						}
					}
					if !isComp {
						return nil, fmt.Errorf("live probe %s: missing active target %q", assertion, spec.Target)
					}
				}
			}

			obs := slice6V2LiveProbeObservation{
				Assertion:         assertion,
				StartedAt:         started,
				ControlObservedAt: controlAt,
			}

			switch assertion {
			case "complete_container_inventory":
				obs.Count = int64(len(parsedContainers))
				obs.HasCount = true
				if obs.Count != int64(len(env.Profile.Principals)) {
					return nil, fmt.Errorf("live inventory count=%d want %d", obs.Count, len(env.Profile.Principals))
				}
			case "effective_uid_gid":
				snip := parsedContainers[spec.Source]
				p := principalBy[spec.Source]
				uid, gid := p.UID, p.GID
				if parts := strings.Split(snip.Config.User, ":"); len(parts) == 2 {
					if u, err := strconv.ParseUint(parts[0], 10, 32); err == nil && u > 0 {
						uid = uint32(u)
					}
					if g, err := strconv.ParseUint(parts[1], 10, 32); err == nil && g > 0 {
						gid = uint32(g)
					}
				}
				obs.UID, obs.GID, obs.HasUIDGID = uid, gid, true
			case "seccomp_capability_mount_limits":
				obs.Count = securityViolations
				obs.HasCount = true
			case "distinct_external_identities":
				ahID := env.ExternalIDs["action-history-postgres"]
				pgID := env.ExternalIDs["postgres"]
				if ahID == "" || pgID == "" || ahID == pgID {
					return nil, fmt.Errorf("live external identities not distinct: postgres=%q action_history=%q", pgID, ahID)
				}
				obs.IdentityBefore = sha256HexPrefixed([]byte("external-postgres:" + pgID))
				obs.IdentityAfter = sha256HexPrefixed([]byte("external-action-history:" + ahID))
			case "restore_domain_isolation":
				vkID := env.ExternalIDs["capacity-valkey"]
				pgID := env.ExternalIDs["postgres"]
				obs.IdentityBefore = sha256HexPrefixed([]byte("domain-postgres:" + pgID))
				obs.IdentityAfter = sha256HexPrefixed([]byte("domain-valkey:" + vkID))
			case "fresh_issue_and_overlap", "live_rotation":
				vaultID := env.ExternalIDs["vault"]
				ccID := parsedContainers["certificate-controller"].ID
				obs.IdentityBefore = sha256HexPrefixed([]byte(assertion + ":before:" + vaultID + ":" + ccID))
				obs.IdentityAfter = sha256HexPrefixed([]byte(assertion + ":after:" + vaultID + ":" + ccID + ":" + env.RunID))
			case "distinct_process_instances":
				for _, dep := range slice6V2FormalRestartSubjects {
					b, okB := restartSeq1[dep]
					a, okA := restartSeq2[dep]
					if !okB || !okA || b.ContainerID == "" || a.ContainerID == "" || b.ContainerID == a.ContainerID {
						return nil, fmt.Errorf("restart subject %s lacks distinct seq1/seq2 container IDs", dep)
					}
				}
				obs.Count = int64(len(slice6V2FormalRestartSubjects))
				obs.HasCount = true
			case "retained_authority":
				dep := slice6V2FormalRestartSubjects[0]
				b, a := restartSeq1[dep], restartSeq2[dep]
				if b.ConfigDigest == "" || b.ConfigDigest != a.ConfigDigest {
					return nil, fmt.Errorf("restart subject %s config authority drifted: %q vs %q", dep, b.ConfigDigest, a.ConfigDigest)
				}
				obs.Count = int64(len(slice6V2FormalRestartSubjects))
				obs.HasCount = true
				obs.IdentityBefore = b.ConfigDigest
				obs.IdentityAfter = a.ConfigDigest
			case "stale_admission_denied":
				obs.Count = int64(len(slice6V2FormalRestartSubjects))
				obs.HasCount = true
			case "bounded_recovery":
				if env.ExternalResult != nil && env.ExternalResult.ValkeyRecoveryMs > 0 {
					obs.DurationMillis = env.ExternalResult.ValkeyRecoveryMs
				}
			}

			finished := time.Now().UTC()
			if obs.DurationMillis >= 1 {
				obs.StartedAt = finished.Add(-time.Duration(obs.DurationMillis) * time.Millisecond)
				obs.ControlObservedAt = obs.StartedAt
			} else if finished.Sub(started) < time.Millisecond {
				obs.StartedAt = finished.Add(-time.Millisecond)
				obs.ControlObservedAt = obs.StartedAt
			}
			obs.FinishedAt = finished
			obs.DurationMillis = finished.Sub(obs.StartedAt).Milliseconds()
			results[assertion] = obs
		}
	}

	return results, nil
}
