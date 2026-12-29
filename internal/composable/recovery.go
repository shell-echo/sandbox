package composable

import (
	"context"
	"errors"
	"fmt"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable/lifecycle"
)

// QuarantinedSlots returns durably persisted live runtime slots discovered
// during Recover() that had no matching persisted ownership record.
func (m *Manager) QuarantinedSlots() []RuntimeSlotInfo {
	records := m.store.ListQuarantined()
	out := make([]RuntimeSlotInfo, 0, len(records))
	for _, r := range records {
		out = append(out, RuntimeSlotInfo{
			SlotID:           r.SlotID,
			ResourceKind:     r.ResourceKind,
			Present:          true,
			Running:          r.Running,
			WorkspaceKeyHash: r.WorkspaceKeyHash,
			SessionID:        r.SessionID,
			SlotGeneration:   r.SlotGeneration,
			CapabilityID:     r.CapabilityID,
			SpecDigest:       r.SpecDigest,
		})
	}
	return out
}

// ActiveEgressGatewayLeaseIDs returns the set of egress gateway lease IDs
// currently referenced by persisted slots across all tenants. Used by startup
// orphan-gateway sweeping after Recover completes.
func (m *Manager) ActiveEgressGatewayLeaseIDs() map[string]struct{} {
	leases := make(map[string]struct{})
	if m == nil || m.store == nil {
		return leases
	}
	for _, ws := range m.store.ListWorkspaces() {
		for _, slot := range ws.Slots {
			if slot.State == SlotRemoved || slot.EgressGateway == nil || slot.EgressGateway.LeaseID == "" {
				continue
			}
			leases[slot.EgressGateway.LeaseID] = struct{}{}
		}
	}
	return leases
}

// Recover performs bidirectional startup reconciliation across Composable Store,
// Workspace Session Registry, and live runtime containers (composable-slot AND
// warm-idle). All persistence errors are aggregated and block recovered=true
// (P0-4, P0-7, P0-8, P1-06, P1-15).
func (m *Manager) Recover(ctx context.Context) error {
	if ctx == nil {
		return errors.New("recovery context is required")
	}
	m.recoverMu.Lock()
	defer m.recoverMu.Unlock()

	// P1-C: Reset recovered=false at entry so a failed re-recovery never leaves
	// stale recovered=true state.
	m.mu.Lock()
	m.recovered = false
	m.mu.Unlock()

	var recErrs []error

	trackedSlotIDs := make(map[string]struct{})
	trackedSessionIDs := make(map[string]struct{})
	var workspaces []*PersistedWorkspace
	if reader, ok := m.store.(ErrorAwareStateReader); ok {
		listed, err := reader.ListWorkspacesContext(ctx)
		if err != nil {
			return fmt.Errorf("list persisted workspaces for recovery: %w", err)
		}
		workspaces = listed
	} else {
		workspaces = m.store.ListWorkspaces()
	}

	for _, ws := range workspaces {
		if ws.SessionID != "" {
			trackedSessionIDs[ws.SessionID] = struct{}{}
		}
		for _, slot := range ws.Slots {
			if slot != nil && slot.SlotID != "" && slot.State != SlotRemoved {
				trackedSlotIDs[slot.SlotID] = struct{}{}
			}
		}

		switch ws.State {
		case WorkspaceCreating, WorkspaceDestroying, WorkspaceOutcomeUnknown:
			releaseLease, skip, haErr := m.tryClaimWorkspaceForRecovery(ctx, ws)
			if haErr != nil {
				recErrs = append(recErrs, haErr)
				continue
			}
			if skip {
				continue
			}
			allCleaned := true
			for _, slot := range ws.Slots {
				if slot.State == SlotRemoved {
					continue
				}
				label := fmt.Sprintf("recover workspace %s slot %s", ws.ID, slot.SlotID)
				if err := m.teardownRecoveredSlot(ctx, ws, slot, label, "recover_cleanup_failed"); err != nil {
					allCleaned = false
					recErrs = append(recErrs, err)
				}
			}
			if allCleaned {
				if m.sessionHook != nil && ws.SessionID != "" {
					if err := m.sessionHook.CloseSession(ctx, ws.SessionID); err != nil {
						recErrs = append(recErrs, fmt.Errorf("recover workspace %s close session: %w", ws.ID, err))
						releaseLease()
						continue
					}
				}
				wsKey := WorkspaceStoreKey(ws.TenantID, ws.ID)
				if err := m.store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
					if cur, ok := wss[wsKey]; ok && cur.Generation == ws.Generation {
						delete(wss, wsKey)
					}
					return nil
				}); err != nil {
					recErrs = append(recErrs, fmt.Errorf("recover workspace %s delete record: %w", ws.ID, err))
				}
			}
			releaseLease()

		case WorkspaceRestoring:
			// A process restart while in WorkspaceRestoring means the prior
			// in-flight RestoreSession died before completing; quarantine the
			// workspace as WorkspaceRestoreFailed so normal slot/exec paths
			// stay fail-closed and workspace data is NOT auto-deleted on
			// restart, while retry restore, Destroy, and Erasure work.
			releaseLease, skip, haErr := m.tryClaimWorkspaceForRecovery(ctx, ws)
			if haErr != nil {
				recErrs = append(recErrs, haErr)
				continue
			}
			if skip {
				continue
			}
			wsKey := WorkspaceStoreKey(ws.TenantID, ws.ID)
			if err := m.store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
				if cur, ok := wss[wsKey]; ok && cur.Generation == ws.Generation && cur.State == WorkspaceRestoring {
					cur.State = WorkspaceRestoreFailed
					cur.UpdatedAt = m.clock()
				}
				return nil
			}); err != nil {
				recErrs = append(recErrs, fmt.Errorf("recover workspace %s quarantine interrupted restore: %w", ws.ID, err))
			}
			releaseLease()

		case WorkspaceRestoreFailed:
			// Preserve quarantined failed-restore workspaces across restarts so
			// operators/callers can either retry RestoreSnapshot or explicitly
			// Destroy/Erase them.

		case WorkspaceReady:
			hasNonReady := false
			for _, slot := range ws.Slots {
				if slot != nil && lifecycle.IsRecoveryTeardownSlotState(string(slot.State)) {
					hasNonReady = true
					break
				}
			}
			var releaseLease func()
			skipNonReady := false
			if hasNonReady {
				var haErr error
				releaseLease, skipNonReady, haErr = m.tryClaimWorkspaceForRecovery(ctx, ws)
				if haErr != nil {
					recErrs = append(recErrs, haErr)
					skipNonReady = true
				}
			}
			for _, slot := range ws.Slots {
				if slot == nil {
					continue
				}
				if lifecycle.IsRecoveryTeardownSlotState(string(slot.State)) {
					if skipNonReady {
						continue
					}
					label := fmt.Sprintf("recover slot %s", slot.SlotID)
					if err := m.teardownRecoveredSlot(ctx, ws, slot, label, "recover_cleanup_failed"); err != nil {
						recErrs = append(recErrs, err)
					}
					continue
				}
				if slot.State == SlotReady {
					if err := m.recoverReadySlot(ctx, ws, slot); err != nil {
						recErrs = append(recErrs, err)
					}
				}
			}
			if releaseLease != nil {
				releaseLease()
			}
		}
	}

	// Discover untracked live composable/warm containers and persist quarantined
	// evidence (P0-7, P1-15) without auto-adopting or auto-deleting.
	var liveSlots []RuntimeSlotInfo
	var quarantinedRecords []QuarantinedSlotRecord
	runtimeInventoryComplete := false
	if m.reconciler != nil {
		live, err := m.reconciler.ListLiveSlots(ctx)
		if err != nil {
			recErrs = append(recErrs, fmt.Errorf("list live composable slots: %w", err))
		} else {
			runtimeInventoryComplete = true
			liveSlots = live
			now := m.clock()
			for _, item := range live {
				if _, known := trackedSlotIDs[item.SlotID]; !known {
					quarantinedRecords = append(quarantinedRecords, QuarantinedSlotRecord{
						SlotID:           item.SlotID,
						ResourceKind:     item.ResourceKind,
						Running:          item.Running,
						WorkspaceKeyHash: item.WorkspaceKeyHash,
						SessionID:        item.SessionID,
						SlotGeneration:   item.SlotGeneration,
						CapabilityID:     item.CapabilityID,
						SpecDigest:       item.SpecDigest,
						ObservedAt:       now,
					})
				}
			}
			if err := m.store.SetQuarantined(ctx, quarantinedRecords); err != nil {
				recErrs = append(recErrs, fmt.Errorf("persist quarantined slots: %w", err))
			}
		}
	}

	// P0-4 / P0-B: Bidirectional crash recovery against Workspace Session Registry.
	// Release an orphaned session ONLY when runtimeInventoryComplete is true AND
	// both active member count and observed live containers are zero.
	if sessRec, ok := m.sessionHook.(WorkspaceSessionReconciler); ok && m.sessionHook != nil {
		liveBySession := make(map[string]int)
		for _, item := range liveSlots {
			if item.SessionID != "" {
				liveBySession[item.SessionID]++
			}
		}
		for _, sess := range sessRec.ListActiveSessions() {
			if _, tracked := trackedSessionIDs[sess.SessionID]; tracked {
				continue
			}
			if !runtimeInventoryComplete {
				recErrs = append(recErrs, fmt.Errorf("orphaned workspace session %q cannot be released while runtime container inventory is incomplete; ownership preserved", sess.SessionID))
				continue
			}
			if sess.ActiveMemberCount > 0 || liveBySession[sess.SessionID] > 0 {
				recErrs = append(recErrs, fmt.Errorf("orphaned workspace session %q still has %d active members and %d live containers; ownership preserved",
					sess.SessionID, sess.ActiveMemberCount, liveBySession[sess.SessionID]))
				continue
			}
			if err := m.sessionHook.CloseSession(ctx, sess.SessionID); err != nil {
				recErrs = append(recErrs, fmt.Errorf("release orphaned empty workspace session %q: %w", sess.SessionID, err))
			}
		}
	}

	if qErr := m.reconcileQuotaOnRecovery(ctx); qErr != nil {
		recErrs = append(recErrs, fmt.Errorf("reconcile persisted quota ledger: %w", qErr))
	}

	// Clear store recovery flag BEFORE acquiring m.mu so we preserve strict
	// Store.mu -> Manager.mu lock ordering across the package (H-02).
	if len(recErrs) == 0 {
		m.store.ClearNeedsRecovery()
		m.mu.Lock()
		m.recovered = true
		m.mu.Unlock()
	}
	return errors.Join(recErrs...)
}

func (m *Manager) recoverReadySlot(ctx context.Context, ws *PersistedWorkspace, slot *PersistedSlot) error {
	compiledSpec, enabledErr := m.Registry().GetEnabled(slot.CapabilityID)
	transportMismatch := false
	if enabledErr == nil && compiledSpec.RequiresUDS && m.webTransport != "" {
		persistedTransport := ""
		if slot.RuntimeRef != nil && slot.RuntimeRef.TransportKind != "" {
			persistedTransport = slot.RuntimeRef.TransportKind
		} else if slot.SocketRelDir != "" {
			persistedTransport = "linux_uds"
		}
		switch m.webTransport {
		case "docker_exec_mux":
			transportMismatch = persistedTransport != "docker_exec_mux"
		case "linux_uds":
			transportMismatch = persistedTransport == "docker_exec_mux" || slot.SocketRelDir == ""
		}
	}
	in := lifecycle.ReadySlotRecoveryInput{
		CapabilityEnabled:         enabledErr == nil,
		PersistedSpecDigest:       slot.SpecDigest,
		CompiledSpecDigest:        compiledSpec.SpecDigest,
		TransportMismatch:         transportMismatch,
		CompiledMountMode:         string(compiledSpec.WorkspaceMountMode),
		CompiledRequiresUDS:       compiledSpec.RequiresUDS,
		PersistedKind:             slot.EffectiveResourceKind(),
		PersistedAccessMode:       string(slot.EffectiveAccessMode()),
		PersistedCapID:            slot.CapabilityID,
		PersistedSlotGen:          slot.SlotGeneration,
		PersistedSessionID:        ws.SessionID,
		SkipWorkspaceSessionCheck: slot.RuntimeRef != nil && slot.RuntimeRef.Driver == "kubernetes",
		ExpectedWorkspaceKey:      workspaceKeyHash(ws.TenantID, ws.ID),
		HasReconciler:             m.reconciler != nil,
	}

	var inspectErr, verifyErr error
	if in.CapabilityEnabled && in.PersistedSpecDigest == in.CompiledSpecDigest && m.reconciler != nil {
		info, err := m.inspectLiveSlot(ctx, slot.SlotID, slot.EffectiveResourceKind())
		if err != nil {
			in.InspectFailed = true
			inspectErr = err
		} else {
			in.ObservedPresent = info.Present
			in.ObservedRunning = info.Running
			in.ObservedSlotGen = info.SlotGeneration
			in.ObservedCapID = info.CapabilityID
			in.ObservedSpecDigest = info.SpecDigest
			in.ObservedWorkspaceKey = info.WorkspaceKeyHash
			in.ObservedSessionID = info.SessionID
			in.ObservedMountRW = info.WorkspaceEvidence.ReadWrite

			if compiledSpec.WorkspaceMountMode != MountNone && info.Present && info.Running && ws.SessionID != "" && info.SessionID == ws.SessionID {
				verifier, hasVerifier := m.allocator.(MountedSlotVerifier)
				in.HasMountVerifier = hasVerifier
				if hasVerifier {
					in.MountVerifyChecked = true
					if vErr := verifier.VerifyMountedSlot(ctx, ws.SessionID, slot.SlotID, info.WorkspaceEvidence); vErr != nil {
						if errors.Is(vErr, instance.ErrNotFound) || errors.Is(vErr, instance.ErrOwnershipMismatch) {
							in.MountVerifyFatal = true
						} else {
							in.MountVerifyErr = true
							verifyErr = vErr
						}
					}
				}
			}
		}
	}

	decision := lifecycle.EvaluateReadySlotRecovery(in)
	switch decision.Action {
	case lifecycle.RecoveryKeep:
		return nil
	case lifecycle.RecoveryMarkOutcomeUnknown:
		var baseErr error
		switch decision.Reason {
		case "inspect_failed":
			baseErr = fmt.Errorf("inspect ready slot %s: %w", slot.SlotID, inspectErr)
		case "mount_verifier_unavailable":
			baseErr = fmt.Errorf("mounted slot %s cannot verify mount evidence: allocator missing MountedSlotVerifier", slot.SlotID)
		case "mount_verify_error":
			baseErr = fmt.Errorf("verify mounted slot %s: %w", slot.SlotID, verifyErr)
		default:
			baseErr = fmt.Errorf("recover ready slot %s: %s", slot.SlotID, decision.Reason)
		}
		if mErr := m.markSlotOutcomeUnknown(ctx, ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration, decision.OutcomeUnknownCode); mErr != nil {
			return errors.Join(baseErr, mErr)
		}
		return baseErr
	case lifecycle.RecoveryTeardown:
		label := fmt.Sprintf("recover %s slot %s", decision.Reason, slot.SlotID)
		return m.teardownRecoveredSlot(ctx, ws, slot, label, decision.CleanupFailedCode)
	default:
		return nil
	}
}

func (m *Manager) tryClaimWorkspaceForRecovery(ctx context.Context, ws *PersistedWorkspace) (release func(), skip bool, err error) {
	if m.haCoord == nil || ws == nil {
		return func() {}, false, nil
	}
	lease, lErr := m.haCoord.AcquireWorkspaceLease(ctx, ws.TenantID, ws.ID, 0)
	if lErr != nil {
		if errors.Is(lErr, ErrWorkspaceBusy) {
			return func() {}, true, nil
		}
		return func() {}, false, fmt.Errorf("recover workspace %s acquire HA lease: %w", ws.ID, lErr)
	}
	releaseFn := func() {
		_ = m.haCoord.ReleaseWorkspaceLease(context.Background(), lease)
	}
	activeOps, cErr := m.haCoord.CountActiveWorkspaceOps(ctx, ws.TenantID, ws.ID, ws.Generation)
	if cErr != nil {
		releaseFn()
		return func() {}, false, fmt.Errorf("recover workspace %s check HA active ops: %w", ws.ID, cErr)
	}
	if activeOps > 0 {
		releaseFn()
		return func() {}, true, nil
	}
	return releaseFn, false, nil
}

func (m *Manager) inspectLiveSlot(ctx context.Context, slotID, resourceKind string) (RuntimeSlotInfo, error) {
	if typed, ok := m.reconciler.(TypedRuntimeReconciler); ok {
		return typed.InspectLiveSlotByKind(ctx, slotID, resourceKind)
	}
	return m.reconciler.InspectLiveSlot(ctx, slotID)
}
