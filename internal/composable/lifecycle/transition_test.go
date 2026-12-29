package lifecycle

import (
	"errors"
	"testing"
)

func TestSlotFenceMatches(t *testing.T) {
	f := SlotFence{
		TenantID:            "tenant-a",
		WorkspaceID:         "ws-1",
		WorkspaceGeneration: 3,
		CapabilityID:        "vscode",
		SlotID:              "slot-abc",
		SlotGeneration:      2,
	}
	if !f.Valid() {
		t.Fatal("expected valid fence")
	}
	if !f.Matches("tenant-a", "ws-1", 3, "vscode", "slot-abc", 2) {
		t.Fatal("expected exact match")
	}
	if f.Matches("tenant-b", "ws-1", 3, "vscode", "slot-abc", 2) {
		t.Fatal("mismatched tenant must not match")
	}
	if f.Matches("tenant-a", "ws-1", 4, "vscode", "slot-abc", 2) {
		t.Fatal("mismatched wsGen must not match")
	}
	if f.Matches("tenant-a", "ws-1", 3, "vscode", "slot-abc", 3) {
		t.Fatal("mismatched slotGen must not match")
	}
	if f.Matches("tenant-a", "ws-1", 3, "jupyter", "slot-abc", 2) {
		t.Fatal("mismatched capability must not match")
	}
}

func TestWorkspaceAndSlotTransitionMatrices(t *testing.T) {
	validWS := [][2]string{
		{WorkspaceCreating, WorkspaceReady},
		{WorkspaceCreating, WorkspaceDestroying},
		{WorkspaceReady, WorkspaceRestoring},
		{WorkspaceRestoring, WorkspaceRestoreFailed},
		{WorkspaceRestoreFailed, WorkspaceRestoring},
		{WorkspaceReady, WorkspaceDestroying},
		{WorkspaceDestroying, WorkspaceDestroyed},
		{WorkspaceDestroying, WorkspaceOutcomeUnknown},
		{WorkspaceOutcomeUnknown, WorkspaceDestroying},
	}
	for _, tc := range validWS {
		if err := CanTransitionWorkspace(tc[0], tc[1]); err != nil {
			t.Fatalf("expected valid workspace transition %s->%s, got %v", tc[0], tc[1], err)
		}
	}
	invalidWS := [][2]string{
		{WorkspaceDestroyed, WorkspaceReady},
		{WorkspaceCreating, WorkspaceRestoring},
		{WorkspaceRestoreFailed, WorkspaceReady},
	}
	for _, tc := range invalidWS {
		if err := CanTransitionWorkspace(tc[0], tc[1]); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("expected ErrInvalidTransition for workspace %s->%s, got %v", tc[0], tc[1], err)
		}
	}

	validSlot := [][2]string{
		{SlotPending, SlotCreating},
		{SlotCreating, SlotPrepared},
		{SlotPrepared, SlotReady},
		{SlotCreating, SlotReady},
		{SlotReady, SlotDraining},
		{SlotReady, SlotRemoving},
		{SlotRemoving, SlotRemoved},
		{SlotRemoving, SlotOutcomeUnknown},
		{SlotOutcomeUnknown, SlotRemoving},
	}
	for _, tc := range validSlot {
		if err := CanTransitionSlot(tc[0], tc[1]); err != nil {
			t.Fatalf("expected valid slot transition %s->%s, got %v", tc[0], tc[1], err)
		}
	}
	invalidSlot := [][2]string{
		{SlotRemoved, SlotReady},
		{SlotReady, SlotCreating},
		{SlotFailed, SlotReady},
	}
	for _, tc := range invalidSlot {
		if err := CanTransitionSlot(tc[0], tc[1]); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("expected ErrInvalidTransition for slot %s->%s, got %v", tc[0], tc[1], err)
		}
	}
}

func TestEvaluateReadySlotRecovery(t *testing.T) {
	base := ReadySlotRecoveryInput{
		CapabilityEnabled:    true,
		PersistedSpecDigest:  "sha256:v1",
		CompiledSpecDigest:   "sha256:v1",
		CompiledMountMode:    "rw",
		PersistedKind:        ResourceKindComposableSlot,
		PersistedAccessMode:  "control",
		PersistedCapID:       "coding",
		PersistedSlotGen:     2,
		PersistedSessionID:   "sess-1",
		ExpectedWorkspaceKey: "hash-ws-1",
		HasReconciler:        true,
		ObservedPresent:      true,
		ObservedRunning:      true,
		ObservedSlotGen:      2,
		ObservedCapID:        "coding",
		ObservedSpecDigest:   "sha256:v1",
		ObservedWorkspaceKey: "hash-ws-1",
		ObservedSessionID:    "sess-1",
		HasMountVerifier:     true,
		MountVerifyChecked:   true,
		ObservedMountRW:      true,
	}

	if got := EvaluateReadySlotRecovery(base); got.Action != RecoveryKeep {
		t.Fatalf("valid ready slot = %+v, want keep", got)
	}

	disabled := base
	disabled.CapabilityEnabled = false
	if got := EvaluateReadySlotRecovery(disabled); got.Action != RecoveryTeardown || got.CleanupFailedCode != "disabled_cleanup_failed" {
		t.Fatalf("disabled slot = %+v", got)
	}

	drift := base
	drift.CompiledSpecDigest = "sha256:v2"
	if got := EvaluateReadySlotRecovery(drift); got.Action != RecoveryTeardown || got.CleanupFailedCode != "spec_drift_cleanup_failed" {
		t.Fatalf("drift slot = %+v", got)
	}

	inspectErr := base
	inspectErr.InspectFailed = true
	if got := EvaluateReadySlotRecovery(inspectErr); got.Action != RecoveryMarkOutcomeUnknown || got.OutcomeUnknownCode != "inspect_failed" {
		t.Fatalf("inspect error = %+v", got)
	}

	viewWritable := base
	viewWritable.PersistedAccessMode = "view"
	viewWritable.ObservedMountRW = true
	if got := EvaluateReadySlotRecovery(viewWritable); got.Action != RecoveryTeardown {
		t.Fatalf("writable view slot must fail closed to teardown, got %+v", got)
	}

	noVerifier := base
	noVerifier.HasMountVerifier = false
	if got := EvaluateReadySlotRecovery(noVerifier); got.Action != RecoveryMarkOutcomeUnknown || got.OutcomeUnknownCode != "mount_verifier_unavailable" {
		t.Fatalf("missing mount verifier = %+v", got)
	}

	warmValid := ReadySlotRecoveryInput{
		CapabilityEnabled:   true,
		PersistedSpecDigest: "sha256:warm",
		CompiledSpecDigest:  "sha256:warm",
		CompiledMountMode:   "none",
		CompiledRequiresUDS: false,
		PersistedKind:       ResourceKindWarmIdle,
		PersistedCapID:      "stateless",
		HasReconciler:       true,
		ObservedPresent:     true,
		ObservedRunning:     true,
		ObservedCapID:       "stateless",
		ObservedSpecDigest:  "sha256:warm",
	}
	if got := EvaluateReadySlotRecovery(warmValid); got.Action != RecoveryKeep {
		t.Fatalf("valid warm slot = %+v, want keep", got)
	}
	warmMounted := warmValid
	warmMounted.CompiledMountMode = "rw"
	if got := EvaluateReadySlotRecovery(warmMounted); got.Action != RecoveryTeardown {
		t.Fatalf("warm slot with mounted spec must teardown, got %+v", got)
	}
}
