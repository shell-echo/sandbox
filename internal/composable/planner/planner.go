// Package planner implements pure, I/O-free capability activation planning
// (Reuse -> CompositeReuse -> Bundle -> Process -> Prepared -> Cold) for
// composable Workspaces (ADR 0066).
package planner

import (
	"errors"
	"fmt"
	"slices"
)

// ActivationKind classifies how a capability request should be satisfied.
type ActivationKind string

const (
	ActivateReuse          ActivationKind = "reuse"
	ActivateCompositeReuse ActivationKind = "composite_reuse"
	ActivateBundle         ActivationKind = "bundle"
	ActivateProcess        ActivationKind = "process"
	ActivatePrepared       ActivationKind = "prepared"
	ActivateCold           ActivationKind = "cold"
)

// TrustDomain classifies the isolation boundary for capability co-location.
type TrustDomain string

const (
	TrustDomainDevRW    TrustDomain = "dev_rw"
	TrustDomainIsolated TrustDomain = "isolated"
	TrustDomainViewOnly TrustDomain = "view_only"
)

var (
	ErrAccessModeConflict = errors.New("slot already attached in conflicting access mode")
	ErrAmbiguousProvider  = errors.New("ambiguous composite capability provider")
)

// ReadySlotCandidate describes one currently attached Ready slot on a Workspace.
type ReadySlotCandidate struct {
	CapabilityID      string
	AccessMode        string // "view" | "control"
	CompositeProvides []string
	Enabled           bool
}

// PreparedSlotCandidate describes one pre-warmed workspace-bound SlotPrepared
// candidate eligible for low-latency promotion.
type PreparedSlotCandidate struct {
	CapabilityID string
	AccessMode   string
	SpecDigest   string
}

// ActivationInput captures all facts needed to select a deterministic activation
// path without performing I/O.
type ActivationInput struct {
	RequestedCapability string
	RequestedAccessMode string // empty skips access-mode matching on direct/composite reuse and inherits target default on cold attach
	TargetSpecDigest    string
	ReadySlots          []ReadySlotCandidate
	PreparedSlots       []PreparedSlotCandidate
	BundleCapable       bool
	ProcessHostSlot     string // optional ready same-trust-domain host slot
}

// ActivationPlan is the deterministic activation choice returned by PlanActivation.
type ActivationPlan struct {
	Kind       ActivationKind
	ProvidedBy string
	Reused     bool
}

// PlanActivation selects the lowest-cost safe activation strategy while
// enforcing access-mode compatibility and composite disambiguation.
func PlanActivation(in ActivationInput) (ActivationPlan, error) {
	// 1. Direct Ready slot reuse (strict access_mode match when explicitly requested).
	for _, s := range in.ReadySlots {
		if s.CapabilityID != in.RequestedCapability {
			continue
		}
		if in.RequestedAccessMode != "" && s.AccessMode != in.RequestedAccessMode {
			return ActivationPlan{}, fmt.Errorf(
				"%w: slot %q is already attached in access_mode=%s (detach before switching to %s)",
				ErrAccessModeConflict, in.RequestedCapability, s.AccessMode, in.RequestedAccessMode,
			)
		}
		return ActivationPlan{
			Kind:       ActivateReuse,
			ProvidedBy: s.CapabilityID,
			Reused:     true,
		}, nil
	}

	// 2. Enabled composite slot reuse (e.g. "full" providing coding/browser/desktop).
	// Sort deterministically and fail closed if multiple active composites match.
	var matches []string
	for _, s := range in.ReadySlots {
		if !s.Enabled || !slices.Contains(s.CompositeProvides, in.RequestedCapability) {
			continue
		}
		if in.RequestedAccessMode != "" && s.AccessMode != in.RequestedAccessMode {
			continue
		}
		matches = append(matches, s.CapabilityID)
	}
	slices.Sort(matches)
	if len(matches) > 1 {
		return ActivationPlan{}, fmt.Errorf("%w: capability %q provided by multiple active composites %v", ErrAmbiguousProvider, in.RequestedCapability, matches)
	}
	if len(matches) == 1 {
		return ActivationPlan{
			Kind:       ActivateCompositeReuse,
			ProvidedBy: matches[0],
			Reused:     true,
		}, nil
	}

	// 3. Lightweight read-only extension bundle (Phase 3+).
	if in.BundleCapable {
		return ActivationPlan{
			Kind:       ActivateBundle,
			ProvidedBy: in.RequestedCapability,
		}, nil
	}

	// 4. Same-trust-domain managed process activation (Phase 4+).
	if in.ProcessHostSlot != "" {
		return ActivationPlan{
			Kind:       ActivateProcess,
			ProvidedBy: in.ProcessHostSlot,
		}, nil
	}

	// 5. Workspace-bound SlotPrepared promotion (Phase 4+).
	for _, p := range in.PreparedSlots {
		if p.CapabilityID != in.RequestedCapability {
			continue
		}
		if in.TargetSpecDigest != "" && p.SpecDigest != in.TargetSpecDigest {
			continue
		}
		if in.RequestedAccessMode != "" && p.AccessMode != in.RequestedAccessMode {
			continue
		}
		return ActivationPlan{
			Kind:       ActivatePrepared,
			ProvidedBy: p.CapabilityID,
		}, nil
	}

	// 6. On-demand cold slot attach.
	return ActivationPlan{
		Kind:       ActivateCold,
		ProvidedBy: in.RequestedCapability,
	}, nil
}

// ClassifyTrustDomain maps a capability adapter and access mode to its default
// isolation trust domain (ADR 0066 Invariant #1).
func ClassifyTrustDomain(adapter, accessMode string) TrustDomain {
	if accessMode == "view" {
		return TrustDomainViewOnly
	}
	switch adapter {
	case "exec", "web-vscode", "web-jupyter":
		return TrustDomainDevRW
	default:
		return TrustDomainIsolated
	}
}
