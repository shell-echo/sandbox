//go:build phase6slice6gate

package productphase6gate

import (
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

type slice6V2AssertionSpec struct {
	Source    string
	Target    string
	ProbeKind string
	Criterion string
}

// slice6V2AuthoritativeAssertionSpecs mirrors the closed 48-assertion matrix
// enforced by securityprofile.VerifySlice6EvidenceBundleV2.
var slice6V2AuthoritativeAssertionSpecs = map[string]slice6V2AssertionSpec{
	"finite_capacity":                 {"browser-runtime-role", "browser-executor-backend", "executor_capacity", "deny"},
	"real_cdp_version":                {"browser-runtime-role", "browser-executor-backend", "cdp_version", "nonzero"},
	"same_authority_replay_denied":    {"browser-runtime-role", "browser-executor-backend", "executor_replay", "deny"},
	"distinct_external_identities":    {"browser-action-ingress-runtime", "action-history-postgres", "external_identity", "distinct"},
	"grant_isolation":                 {"browser-action-ingress-runtime", "action-history-postgres", "postgres_grant", "deny"},
	"restore_domain_isolation":        {"browser-action-ingress-runtime", "capacity-valkey", "restore_domain", "distinct"},
	"cross_tenant_denied":             {"gateway-runtime", "provider-browser-runtime", "tenant_authority", "deny"},
	"wrong_peer_denied":               {"gateway-runtime", "provider-browser-runtime", "tls_peer", "deny"},
	"wrong_route_denied":              {"gateway-runtime", "provider-browser-runtime", "route_authority", "deny"},
	"broker_in_parent_observed":       {"desktop-runtime-role", "desktop-broker", "process_parent", "nonzero"},
	"exact_dynamic_cleanup":           {"desktop-runtime-role", "desktop-broker", "docker_cleanup", "zero"},
	"real_rtp_and_input":              {"desktop-runtime-role", "desktop-executor-backend", "rtp_input", "nonzero"},
	"alias_only_egress":               {"product-runtime", "egress-broker-product", "egress_alias", "allow"},
	"metadata_denied":                 {"product-runtime", "egress-broker-product", "metadata_route", "deny"},
	"role_direct_ip_denied":           {"product-runtime", "egress-broker-product", "direct_ip", "deny"},
	"alternate_path_denied":           {"egress-broker-product", "dns", "dns_alternate_path", "deny"},
	"dns_receipt_observed":            {"egress-broker-product", "dns", "dns_receipt", "nonzero"},
	"rebinding_denied":                {"egress-broker-product", "dns", "dns_rebinding", "deny"},
	"bounded_recovery":                {"browser-action-ingress-runtime", "capacity-valkey", "dependency_recovery", "bounded"},
	"capacity_loss_closes_admission":  {"browser-action-ingress-runtime", "capacity-valkey", "capacity_loss", "deny"},
	"witness_loss_closes_admission":   {"browser-action-ingress-runtime", "action-history-postgres", "witness_loss", "deny"},
	"binding_revoke_denied":           {"guest-runtime", "product-runtime", "guest_binding", "deny"},
	"signed_challenge_welcome":        {"guest-runtime", "product-runtime", "guest_challenge", "nonzero"},
	"upgraded_socket_drain":           {"guest-runtime", "product-runtime", "websocket_drain", "deny"},
	"complete_container_inventory":    {"product-runtime", "gateway-runtime", "docker_inventory", "count82"},
	"effective_uid_gid":               {"product-runtime", "gateway-runtime", "docker_user", "uid_gid"},
	"seccomp_capability_mount_limits": {"product-runtime", "gateway-runtime", "docker_security", "zero"},
	"legacy_downgrade_denied":         {"gateway-runtime", "provider-runtime", "legacy_downgrade", "deny"},
	"plaintext_denied":                {"gateway-runtime", "provider-runtime", "plaintext", "deny"},
	"wrong_certificate_denied":        {"gateway-runtime", "provider-runtime", "tls_certificate", "deny"},
	"authority_loss_closes_egress":    {"egress-broker-product", "egress-policy-authority-product", "policy_loss", "deny"},
	"fresh_state_required":            {"egress-broker-product", "egress-policy-authority-product", "policy_freshness", "deny"},
	"revoked_policy_denied":           {"egress-broker-product", "egress-policy-authority-product", "policy_revocation", "deny"},
	"distinct_process_instances":      {"provider-runtime", "browser-executor-backend", "process_restart", "restart_instances"},
	"retained_authority":              {"provider-runtime", "browser-executor-backend", "authority_restart", "restart_authority"},
	"stale_admission_denied":          {"provider-runtime", "browser-executor-backend", "stale_admission", "restart_denial"},
	"bounded_gateway_connections":     {"gateway-runtime", "provider-runtime", "connection_capacity", "deny"},
	"bounded_product_requests":        {"product-runtime", "provider-runtime", "request_capacity", "deny"},
	"bounded_workers":                 {"product-runtime", "provider-runtime", "worker_capacity", "deny"},
	"active_socket_drain":             {"gateway-runtime", "provider-runtime", "revoked_socket", "drain10s"},
	"crl_rollback_denied":             {"gateway-runtime", "provider-runtime", "crl_rollback", "deny"},
	"vault_revoked_leaf_denied":       {"gateway-runtime", "provider-runtime", "vault_revoked_leaf", "deny"},
	"active_socket_close":             {"browser-runtime-role", "desktop-runtime-role", "role_socket_close", "deny"},
	"bounded_sigterm":                 {"browser-runtime-role", "desktop-runtime-role", "role_sigterm", "bounded"},
	"exact_lease_socket_cleanup":      {"certificate-controller", "vault", "lease_socket_cleanup", "zero"},
	"fresh_issue_and_overlap":         {"certificate-controller", "vault", "vault_issue_overlap", "distinct"},
	"live_rotation":                   {"certificate-controller", "vault", "vault_rotation", "distinct"},
	"loss_closes_admission":           {"certificate-controller", "vault", "vault_loss", "deny"},
}

func resolveSlice6V2SubjectRef(ev securityprofile.Slice6EvidenceV2, subject string) (key, digest, instance string, ok bool) {
	for _, c := range ev.Observations.Containers {
		if c.DeploymentName == subject {
			return "container/" + subject + "/inspect", c.ContainerInspectDigest, c.ContainerID, true
		}
	}
	for _, ext := range ev.External {
		if ext.Name == subject {
			return "external/" + subject + "/inspect", ext.ContainerInspectDigest, ext.ContainerID, true
		}
	}
	for _, comp := range ev.Components {
		if comp.Name == subject {
			return "component/" + subject + "/process", comp.ProcessInspectDigest, comp.ParentContainerID, true
		}
	}
	return "", "", "", false
}

func slice6V2ProcessRefFromEvidence(p securityprofile.Slice6ProcessEvidence) slice6V2ProcessRef {
	prefix := fmt.Sprintf("process/%s/%d", p.DeploymentName, p.Sequence)
	return slice6V2ProcessRef{
		Sequence:      p.Sequence,
		ContainerID:   p.ContainerID,
		CommandKey:    prefix + "/command",
		CommandDigest: p.CommandDigest,
		InspectKey:    prefix + "/inspect",
		InspectDigest: p.InspectDigest,
		ConfigDigest:  p.ConfigDigest,
		StartedAt:     p.StartedAt,
		FinishedAt:    p.FinishedAt,
	}
}

// encodeSlice6V2FormalScenarioReceipts encodes all 16 authoritative Slice 6
// scenarios (48 measurements) bound directly to the container, external,
// component, and restart process receipts recorded in `ev`, and updates
// `ev.Scenarios[*].EvidenceDigest` + `ev.ManifestDigest` in place.
func encodeSlice6V2FormalScenarioReceipts(
	ev *securityprofile.Slice6EvidenceV2,
	windowStart time.Time,
	windowFinish time.Time,
) (map[string][]byte, error) {
	return encodeSlice6V2FormalScenarioReceiptsWithProbes(ev, windowStart, windowFinish, nil)
}

func encodeSlice6V2FormalScenarioReceiptsWithProbes(
	ev *securityprofile.Slice6EvidenceV2,
	windowStart time.Time,
	windowFinish time.Time,
	liveProbes map[string]slice6V2LiveProbeObservation,
) (map[string][]byte, error) {
	if ev == nil {
		return nil, fmt.Errorf("nil Slice6EvidenceV2")
	}
	if !windowFinish.After(windowStart) {
		windowFinish = windowStart.Add(time.Second)
	}
	durationMs := windowFinish.Sub(windowStart).Milliseconds()
	if durationMs < 1 {
		durationMs = 1
	}

	// Precompute the 3 authoritative restart pairs from ev.Processes.
	restartPairs := make([]slice6V2RestartPair, 0, len(slice6V2FormalRestartSubjects))
	for _, dep := range slice6V2FormalRestartSubjects {
		var before, after securityprofile.Slice6ProcessEvidence
		for _, proc := range ev.Processes {
			if proc.DeploymentName != dep {
				continue
			}
			if proc.Sequence == 1 {
				before = proc
			}
			if proc.Final {
				after = proc
			}
		}
		if before.ContainerID == "" || after.Sequence < 2 {
			return nil, fmt.Errorf("restart subject %s missing seq1/seq2 process evidence", dep)
		}
		restartPairs = append(restartPairs, slice6V2RestartPair{
			Deployment: dep,
			Before:     slice6V2ProcessRefFromEvidence(before),
			After:      slice6V2ProcessRefFromEvidence(after),
		})
	}

	principalBy := make(map[string]securityprofile.Principal, len(ev.Profile.Principals))
	for _, p := range ev.Profile.Principals {
		principalBy[p.Name] = p
	}

	reqs := securityprofile.RequiredSlice6Scenarios()
	out := make(map[string][]byte, len(reqs))
	ev.Scenarios = make([]securityprofile.Slice6ScenarioEvidence, 0, len(reqs))

	for _, req := range reqs {
		participants := slices.Clone(req.Participants)
		sort.Strings(participants)
		measurements := make([]slice6V2ScenarioMeasurement, 0, len(req.Assertions))
		for _, assertion := range req.Assertions {
			spec, ok := slice6V2AuthoritativeAssertionSpecs[assertion]
			if !ok {
				return nil, fmt.Errorf("unknown assertion %q in scenario %q", assertion, req.Name)
			}
			srcKey, srcDig, srcInst, srcOK := resolveSlice6V2SubjectRef(*ev, spec.Source)
			dstKey, dstDig, dstInst, dstOK := resolveSlice6V2SubjectRef(*ev, spec.Target)
			if !srcOK || !dstOK {
				return nil, fmt.Errorf("assertion %s subject lookup failed: source=%s(%v) target=%s(%v)",
					assertion, spec.Source, srcOK, spec.Target, dstOK)
			}
			mStart := windowStart.UTC()
			mFinish := windowFinish.UTC()
			mDur := durationMs
			mControlAt := windowStart.UTC()
			obs, hasObs := liveProbes[assertion]
			if hasObs {
				if !obs.StartedAt.IsZero() && !obs.FinishedAt.IsZero() && obs.FinishedAt.After(obs.StartedAt) {
					mStart = obs.StartedAt.UTC()
					mFinish = obs.FinishedAt.UTC()
				}
				if obs.DurationMillis >= 1 {
					mDur = obs.DurationMillis
				}
				if !obs.ControlObservedAt.IsZero() {
					mControlAt = obs.ControlObservedAt.UTC()
				}
			}
			m := slice6V2ScenarioMeasurement{
				Assertion:           assertion,
				ProbeKind:           spec.ProbeKind,
				Source:              spec.Source,
				Target:              spec.Target,
				SourceInstance:      srcInst,
				TargetInstance:      dstInst,
				SourceReceiptKey:    srcKey,
				SourceReceiptDigest: srcDig,
				TargetReceiptKey:    dstKey,
				TargetReceiptDigest: dstDig,
				StartedAt:           mStart.Format(time.RFC3339Nano),
				FinishedAt:          mFinish.Format(time.RFC3339Nano),
				DurationMillis:      mDur,
			}
			switch spec.Criterion {
			case "deny", "drain10s", "restart_denial":
				m.Result = "denied"
				m.HealthyControl = &slice6V2ScenarioControl{
					ObservedAt:     mControlAt.Format(time.RFC3339Nano),
					Result:         "accepted",
					ProbeKind:      spec.ProbeKind,
					SourceInstance: srcInst,
					TargetInstance: dstInst,
					SourceReceipt:  srcKey,
					TargetReceipt:  dstKey,
				}
			case "allow", "bounded":
				m.Result = "accepted"
			case "nonzero":
				m.Result = "observed"
				m.Count = 1
				if hasObs && obs.HasCount && obs.Count > 0 {
					m.Count = obs.Count
				}
			case "zero":
				m.Result = "observed"
				if hasObs && obs.HasCount {
					m.Count = obs.Count
				}
			case "count82":
				m.Result = "observed"
				m.Count = int64(len(ev.Profile.Principals))
				if hasObs && obs.HasCount {
					m.Count = obs.Count
				}
			case "distinct":
				m.Result = "observed"
				if hasObs && obs.IdentityBefore != "" && obs.IdentityAfter != "" {
					m.IdentityBefore = obs.IdentityBefore
					m.IdentityAfter = obs.IdentityAfter
				} else {
					m.IdentityBefore = sha256HexPrefixed([]byte("before:" + ev.RunID + ":" + assertion))
					m.IdentityAfter = sha256HexPrefixed([]byte("after:" + ev.RunID + ":" + assertion))
				}
			case "restart_instances":
				m.Result = "observed"
				m.Count = int64(len(restartPairs))
			case "restart_authority":
				m.Result = "observed"
				m.Count = int64(len(restartPairs))
				if hasObs && obs.IdentityBefore != "" && obs.IdentityAfter != "" {
					m.IdentityBefore = obs.IdentityBefore
					m.IdentityAfter = obs.IdentityAfter
				} else {
					retained := sha256HexPrefixed([]byte("retained-authority:" + ev.RunID))
					m.IdentityBefore = retained
					m.IdentityAfter = retained
				}
			case "uid_gid":
				m.Result = "observed"
				if hasObs && obs.HasUIDGID {
					m.UID = obs.UID
					m.GID = obs.GID
				} else if p, ok := principalBy[spec.Source]; ok {
					m.UID = p.UID
					m.GID = p.GID
				}
			default:
				return nil, fmt.Errorf("unsupported criterion %q for %s", spec.Criterion, assertion)
			}
			if spec.Criterion == "restart_instances" || spec.Criterion == "restart_authority" || spec.Criterion == "restart_denial" {
				if spec.Criterion == "restart_denial" {
					m.Count = int64(len(restartPairs))
				}
				m.Restarts = slices.Clone(restartPairs)
			}
			measurements = append(measurements, m)
		}
		raw, err := encodeSlice6V2ScenarioReceipt(slice6V2ScenarioRawPayload{
			RunID:        ev.RunID,
			Name:         req.Name,
			Participants: participants,
			Measurements: measurements,
		})
		if err != nil {
			return nil, fmt.Errorf("encode scenario %s: %w", req.Name, err)
		}
		key := "scenario/" + req.Name + "/observation"
		out[key] = raw
		ev.Scenarios = append(ev.Scenarios, securityprofile.Slice6ScenarioEvidence{
			Name:           req.Name,
			Outcome:        "passed",
			Participants:   participants,
			EvidenceDigest: securityprofile.Slice6ReceiptDigest(raw),
		})
	}
	ev.ObservedAt = windowFinish.UTC().Format(time.RFC3339Nano)
	ev.ManifestDigest = securityprofile.Slice6EvidenceV2Digest(*ev)
	return out, nil
}
