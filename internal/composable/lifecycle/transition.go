// Package lifecycle implements pure, I/O-free state transition rules,
// generation-fenced identity assertions, and startup recovery decisions for
// composable Workspaces and Capability Slots (ADR 0066).
package lifecycle

import (
	"errors"
	"fmt"
)

// Workspace state constants mirrored as pure string identifiers so this package
// remains free of storage, transport, and runtime dependencies.
const (
	WorkspaceCreating       = "creating"
	WorkspaceReady          = "ready"
	WorkspaceRestoring      = "restoring"
	WorkspaceRestoreFailed  = "restore_failed"
	WorkspaceDestroying     = "destroying"
	WorkspaceDestroyed      = "destroyed"
	WorkspaceFailed         = "failed"
	WorkspaceOutcomeUnknown = "outcome_unknown"
)

// Slot state constants mirrored as pure string identifiers.
const (
	SlotPending        = "pending"
	SlotCreating       = "creating"
	SlotPrepared       = "prepared"
	SlotReady          = "ready"
	SlotDraining       = "draining"
	SlotRemoving       = "removing"
	SlotRemoved        = "removed"
	SlotFailed         = "failed"
	SlotOutcomeUnknown = "outcome_unknown"
)

// ResourceKind constants used during runtime identity recovery verification.
const (
	ResourceKindComposableSlot = "composable-slot"
	ResourceKindWarmIdle       = "warm-idle"
)

var ErrInvalidTransition = errors.New("invalid lifecycle state transition")

// SlotFence captures the exact 5-tuple (+ tenant) generation fence governing
// every mutating slot transition, teardown, and deletion (P0-2, P0-3, C1).
type SlotFence struct {
	TenantID            string
	WorkspaceID         string
	WorkspaceGeneration uint64
	CapabilityID        string
	SlotID              string
	SlotGeneration      uint64
}

// Matches reports whether candidate workspace/slot identity satisfies the fence.
func (f SlotFence) Matches(tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64) bool {
	if f.TenantID != "" && tenantID != f.TenantID {
		return false
	}
	if workspaceID != f.WorkspaceID || wsGen != f.WorkspaceGeneration {
		return false
	}
	if capID != f.CapabilityID || slotID != f.SlotID || slotGen != f.SlotGeneration {
		return false
	}
	return true
}

// Valid reports whether all required fence identifiers are populated.
func (f SlotFence) Valid() bool {
	return f.WorkspaceID != "" && f.WorkspaceGeneration > 0 &&
		f.CapabilityID != "" && f.SlotID != "" && f.SlotGeneration > 0
}

// CanTransitionWorkspace validates an authoritative workspace state transition.
func CanTransitionWorkspace(from, to string) error {
	if from == to {
		return nil
	}
	switch from {
	case WorkspaceCreating:
		switch to {
		case WorkspaceReady, WorkspaceDestroying, WorkspaceFailed, WorkspaceOutcomeUnknown:
			return nil
		}
	case WorkspaceReady:
		switch to {
		case WorkspaceRestoring, WorkspaceDestroying, WorkspaceOutcomeUnknown:
			return nil
		}
	case WorkspaceRestoring:
		switch to {
		case WorkspaceReady, WorkspaceRestoreFailed, WorkspaceDestroying, WorkspaceOutcomeUnknown:
			return nil
		}
	case WorkspaceRestoreFailed:
		switch to {
		case WorkspaceRestoring, WorkspaceDestroying, WorkspaceOutcomeUnknown:
			return nil
		}
	case WorkspaceDestroying:
		switch to {
		case WorkspaceDestroyed, WorkspaceOutcomeUnknown:
			return nil
		}
	case WorkspaceFailed, WorkspaceOutcomeUnknown:
		switch to {
		case WorkspaceDestroying, WorkspaceDestroyed:
			return nil
		}
	}
	return fmt.Errorf("%w: workspace %q -> %q", ErrInvalidTransition, from, to)
}

// CanTransitionSlot validates an authoritative capability slot state transition.
func CanTransitionSlot(from, to string) error {
	if from == to {
		return nil
	}
	switch from {
	case SlotPending:
		switch to {
		case SlotCreating, SlotRemoving, SlotFailed, SlotOutcomeUnknown:
			return nil
		}
	case SlotCreating:
		switch to {
		case SlotPrepared, SlotReady, SlotRemoving, SlotFailed, SlotOutcomeUnknown:
			return nil
		}
	case SlotPrepared:
		switch to {
		case SlotReady, SlotDraining, SlotRemoving, SlotFailed, SlotOutcomeUnknown:
			return nil
		}
	case SlotReady:
		switch to {
		case SlotDraining, SlotRemoving, SlotOutcomeUnknown:
			return nil
		}
	case SlotDraining:
		switch to {
		case SlotRemoving, SlotOutcomeUnknown:
			return nil
		}
	case SlotRemoving:
		switch to {
		case SlotRemoved, SlotOutcomeUnknown:
			return nil
		}
	case SlotFailed, SlotOutcomeUnknown:
		switch to {
		case SlotRemoving, SlotRemoved, SlotOutcomeUnknown:
			return nil
		}
	}
	return fmt.Errorf("%w: slot %q -> %q", ErrInvalidTransition, from, to)
}

// IsDetachableSlotState reports whether a slot in state may begin explicit
// DetachSlot teardown.
func IsDetachableSlotState(state string) bool {
	switch state {
	case SlotReady, SlotFailed, SlotOutcomeUnknown:
		return true
	default:
		return false
	}
}

// IsRecoveryTeardownSlotState reports whether a persisted non-ready slot must
// be torn down during startup Recover().
func IsRecoveryTeardownSlotState(state string) bool {
	switch state {
	case SlotPending, SlotCreating, SlotPrepared, SlotDraining, SlotRemoving, SlotOutcomeUnknown, SlotFailed:
		return true
	default:
		return false
	}
}

// RecoveryAction indicates the deterministic action for a persisted SlotReady
// record observed during startup recovery.
type RecoveryAction string

const (
	RecoveryKeep               RecoveryAction = "keep"
	RecoveryTeardown           RecoveryAction = "teardown"
	RecoveryMarkOutcomeUnknown RecoveryAction = "mark_outcome_unknown"
)

// RecoveryDecision pairs the action with a stable machine-readable reason code
// and error code for persistence when teardown fails.
type RecoveryDecision struct {
	Action             RecoveryAction
	Reason             string
	CleanupFailedCode  string
	OutcomeUnknownCode string
}

// ReadySlotRecoveryInput collects all persisted, compiled, and observed facts
// required to evaluate whether a SlotReady container may safely survive restart.
type ReadySlotRecoveryInput struct {
	CapabilityEnabled    bool
	PersistedSpecDigest  string
	CompiledSpecDigest   string
	TransportMismatch    bool
	CompiledMountMode    string // "rw" | "ro" | "none"
	CompiledRequiresUDS  bool
	PersistedKind        string // "composable-slot" | "warm-idle"
	PersistedAccessMode  string // "view" | "control"
	PersistedCapID       string
	PersistedSlotGen     uint64
	PersistedSessionID   string
	ExpectedWorkspaceKey string

	HasReconciler        bool
	InspectFailed        bool
	ObservedPresent      bool
	ObservedRunning      bool
	ObservedSlotGen      uint64
	ObservedCapID        string
	ObservedSpecDigest   string
	ObservedWorkspaceKey string
	ObservedSessionID    string

	HasMountVerifier          bool
	MountVerifyChecked        bool
	MountVerifyFatal          bool // true when verifier returned ErrNotFound / ErrOwnershipMismatch
	MountVerifyErr            bool // true when verifier returned an infrastructure/storage error
	ObservedMountRW           bool
	SkipWorkspaceSessionCheck bool // true for K8s in-Pod emptyDir runtimes without Docker host WorkspaceSession
}

// EvaluateReadySlotRecovery deterministically decides whether a persisted
// SlotReady container remains valid across controller restart (P0-A, P0-02,
// P0-8, P1-C).
func EvaluateReadySlotRecovery(in ReadySlotRecoveryInput) RecoveryDecision {
	if !in.CapabilityEnabled {
		return RecoveryDecision{
			Action:            RecoveryTeardown,
			Reason:            "disabled_capability",
			CleanupFailedCode: "disabled_cleanup_failed",
		}
	}
	if in.PersistedSpecDigest != in.CompiledSpecDigest {
		return RecoveryDecision{
			Action:            RecoveryTeardown,
			Reason:            "spec_digest_drift",
			CleanupFailedCode: "spec_drift_cleanup_failed",
		}
	}
	if in.TransportMismatch {
		return RecoveryDecision{
			Action:            RecoveryTeardown,
			Reason:            "transport_drift",
			CleanupFailedCode: "transport_drift_cleanup_failed",
		}
	}
	if !in.HasReconciler {
		return RecoveryDecision{Action: RecoveryKeep, Reason: "no_reconciler"}
	}
	if in.InspectFailed {
		return RecoveryDecision{
			Action:             RecoveryMarkOutcomeUnknown,
			Reason:             "inspect_failed",
			OutcomeUnknownCode: "inspect_failed",
		}
	}

	identityValid := in.ObservedPresent && in.ObservedRunning
	if identityValid {
		switch in.PersistedKind {
		case ResourceKindComposableSlot:
			if in.ObservedSlotGen == 0 || in.ObservedSlotGen != in.PersistedSlotGen ||
				in.ObservedCapID == "" || in.ObservedCapID != in.PersistedCapID ||
				in.ObservedSpecDigest == "" || in.ObservedSpecDigest != in.CompiledSpecDigest ||
				in.ObservedWorkspaceKey == "" || in.ObservedWorkspaceKey != in.ExpectedWorkspaceKey {
				identityValid = false
			}
		case ResourceKindWarmIdle:
			if in.CompiledMountMode != "none" || in.CompiledRequiresUDS ||
				in.ObservedCapID == "" || in.ObservedCapID != in.PersistedCapID ||
				in.ObservedSpecDigest == "" || in.ObservedSpecDigest != in.CompiledSpecDigest {
				identityValid = false
			}
		default:
			identityValid = false
		}
	}

	if identityValid && in.CompiledMountMode != "none" && !in.SkipWorkspaceSessionCheck {
		if in.PersistedSessionID == "" || in.ObservedSessionID != in.PersistedSessionID {
			identityValid = false
		} else if !in.HasMountVerifier {
			return RecoveryDecision{
				Action:             RecoveryMarkOutcomeUnknown,
				Reason:             "mount_verifier_unavailable",
				OutcomeUnknownCode: "mount_verifier_unavailable",
			}
		} else if in.MountVerifyChecked {
			if in.MountVerifyFatal {
				identityValid = false
			} else if in.MountVerifyErr {
				return RecoveryDecision{
					Action:             RecoveryMarkOutcomeUnknown,
					Reason:             "mount_verify_error",
					OutcomeUnknownCode: "mount_verify_error",
				}
			} else if in.PersistedAccessMode == "view" && in.ObservedMountRW {
				identityValid = false
			}
		}
	}

	if !identityValid {
		return RecoveryDecision{
			Action:            RecoveryTeardown,
			Reason:            "runtime_identity_invalid",
			CleanupFailedCode: "runtime_identity_cleanup_failed",
		}
	}
	return RecoveryDecision{Action: RecoveryKeep, Reason: "verified"}
}
