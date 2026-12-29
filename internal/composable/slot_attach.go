package composable

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/shell-echo/sandbox/internal/composable/lifecycle"
	"github.com/shell-echo/sandbox/internal/composable/uds"
)

// AttachSlot hot-attaches an enabled capability to a Ready Workspace.
func (m *Manager) AttachSlot(ctx context.Context, workspaceID string, capName Capability) (Slot, error) {
	return m.AttachSlotForTenant(ctx, "", workspaceID, 0, capName)
}

// AttachSlotForTenant enforces tenant ownership and optional expected Workspace
// generation atomically inside the Store transaction (P0-2).
func (m *Manager) AttachSlotForTenant(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capName Capability) (Slot, error) {
	return m.AttachSlotWithAccessMode(ctx, tenantID, workspaceID, expectedWSGen, capName, "")
}

// AttachSlotWithAccessMode attaches capName using the requested accessMode
// ("view" or "control", or empty to inherit the capability's default_access_mode).
// When accessMode is "view", the container mounts /mnt/user-data read-only and
// receives SANDBOX_ACCESS_MODE=view automatically.
func (m *Manager) AttachSlotWithAccessMode(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capName Capability, requestedMode AccessMode) (Slot, error) {
	if err := m.checkRecovered(); err != nil {
		return Slot{}, err
	}
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return Slot{}, err
	}
	defer releaseOp()
	reg := m.Registry()
	capSpec, err := reg.GetEnabled(string(capName))
	if err != nil {
		return Slot{}, err
	}

	resolvedMode := requestedMode
	if resolvedMode == "" {
		resolvedMode = capSpec.DefaultAccessMode
		if !resolvedMode.IsValid() {
			resolvedMode = AccessModeControl
		}
	}
	if !resolvedMode.IsValid() {
		return Slot{}, fmt.Errorf("%w: invalid access_mode %q (must be view or control)", ErrInvalidWorkspace, resolvedMode)
	}
	if !capSpec.SupportsAccessMode(resolvedMode) {
		return Slot{}, fmt.Errorf("%w: capability %q does not support access_mode %q", ErrInvalidWorkspace, capSpec.ID, resolvedMode)
	}

	ws, exists, err := m.store.GetWorkspaceExactIfHealthy(tenantID, workspaceID)
	if err != nil {
		return Slot{}, err
	}
	if !exists || ws.TenantID != tenantID {
		return Slot{}, ErrWorkspaceMissing
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return Slot{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceReady {
		return Slot{}, fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if existing, ok := ws.Slots[capSpec.ID]; ok && existing.State == SlotReady {
		if existing.EffectiveAccessMode() != resolvedMode {
			return Slot{}, fmt.Errorf("%w: slot %q is already attached in access_mode=%s (detach before switching to %s)", ErrWorkspaceBusy, capSpec.ID, existing.EffectiveAccessMode(), resolvedMode)
		}
		return slotFromPersisted(existing), nil
	}

	targetTenant := ws.TenantID
	targetGen := ws.Generation
	// Single-flight coalescing keyed by (tenantID, workspaceID, wsGen, capID) (P0-2).
	key := attachKey{tenantID: targetTenant, workspaceID: workspaceID, wsGen: targetGen, capID: capSpec.ID}
	m.mu.Lock()
	if flight, busy := m.inflight[key]; busy {
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return Slot{}, ctx.Err()
		case <-flight.done:
			if flight.err == nil && flight.slot.AccessMode != resolvedMode {
				return Slot{}, fmt.Errorf("%w: slot %q attached concurrently in access_mode=%s", ErrWorkspaceBusy, capSpec.ID, flight.slot.AccessMode)
			}
			return flight.slot, flight.err
		}
	}
	flight := &inflightAttach{done: make(chan struct{})}
	m.inflight[key] = flight
	m.mu.Unlock()

	var (
		slot      Slot
		attachErr error
	)
	defer func() {
		if r := recover(); r != nil {
			m.mu.Lock()
			flight.err = fmt.Errorf("panic during slot attach: %v", r)
			close(flight.done)
			delete(m.inflight, key)
			m.mu.Unlock()
			panic(r)
		}
		m.mu.Lock()
		flight.slot = slot
		flight.err = attachErr
		close(flight.done)
		delete(m.inflight, key)
		m.mu.Unlock()
	}()

	// Register in-flight barrier BEFORE lazy OpenSession so concurrent DestroyWorkspace
	// cancels and awaits both session opening and slot allocation.
	allocCtx, unregisterAlloc := m.registerInFlightAlloc(targetTenant, workspaceID, targetGen, ctx)
	defer unregisterAlloc()

	if capSpec.WorkspaceMountMode != MountNone {
		if _, _, sessErr := m.ensureWorkspaceSession(allocCtx, targetTenant, workspaceID, targetGen, false); sessErr != nil {
			attachErr = sessErr
		}
	}
	if attachErr == nil {
		slot, attachErr = m.allocateSlotForWorkspace(allocCtx, targetTenant, workspaceID, targetGen, capSpec, resolvedMode, false)
	}

	return slot, attachErr
}

func (m *Manager) allocateSlotForWorkspace(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capSpec CapabilitySpec, accessMode AccessMode, allowCreatingWS bool) (Slot, error) {
	if !accessMode.IsValid() {
		accessMode = capSpec.DefaultAccessMode
		if !accessMode.IsValid() {
			accessMode = AccessModeControl
		}
	}
	slotID, err := randomSlotID()
	if err != nil {
		return Slot{}, fmt.Errorf("generate slot id: %w", err)
	}

	policy := m.Registry().Policy()
	var (
		slotGen          uint64
		ownerSubject     string
		wsTenantID       string
		sessionID        string
		sharedVolume     string
		networkID        string
		networkPolicyRef string
		socketRelDir     string
		existingSlot     *PersistedSlot
	)

	// Register in-flight allocation barrier BEFORE releasing transaction so Destroy
	// cannot race ahead and close the WorkspaceSession while Allocate is active (P0-3).
	allocCtx, unregisterAlloc := m.registerInFlightAlloc(tenantID, workspaceID, expectedWSGen, ctx)
	defer unregisterAlloc()

	var (
		haOp       HAOperation
		hasHAOp    bool
		haOpStatus = "aborted"
	)
	if m.haCoord != nil {
		started, opErr := m.haCoord.StartSingleFlightOp(allocCtx, HAOperation{
			OperationID:         "attach:" + slotID,
			TenantID:            tenantID,
			WorkspaceID:         workspaceID,
			WorkspaceGeneration: expectedWSGen,
			CapabilityID:        capSpec.ID,
		}, 0)
		if opErr != nil {
			if errors.Is(opErr, ErrWorkspaceBusy) {
				return Slot{}, fmt.Errorf("%w: capability %q already has an in-flight operation", ErrWorkspaceBusy, capSpec.ID)
			}
			return Slot{}, fmt.Errorf("register HA single-flight attach %s: %w", capSpec.ID, opErr)
		}
		haOp = started
		hasHAOp = true
		defer func() {
			if hasHAOp {
				_ = m.haCoord.CompleteSingleFlightOp(context.Background(), haOp, haOpStatus)
			}
		}()
	}

	// Step 1: Atomically verify tenant + generation + state + ceilings and persist
	// SlotCreating (including deterministic SocketRelDir for UDS crash cleanup, P1-16).
	err = m.store.TransactFullIfHealthy(allocCtx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64, quarantined map[string]QuarantinedSlotRecord) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.TenantID != tenantID {
			return ErrWorkspaceMissing
		}
		if ws.Generation != expectedWSGen {
			return ErrStaleGeneration
		}
		if ws.State != WorkspaceReady && !(allowCreatingWS && ws.State == WorkspaceCreating) {
			return fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
		}
		if cur, exists := ws.Slots[capSpec.ID]; exists {
			if cur.State == SlotReady {
				if cur.EffectiveAccessMode() != accessMode {
					return fmt.Errorf("%w: slot %q is already attached in access_mode=%s (detach before switching to %s)", ErrWorkspaceBusy, capSpec.ID, cur.EffectiveAccessMode(), accessMode)
				}
				existingSlot = cloneSlot(cur)
				return nil
			}
			return fmt.Errorf("%w: slot %q is currently %s", ErrWorkspaceBusy, capSpec.ID, cur.State)
		}

		wsSlots, wsMem := workspaceUsage(ws)
		if wsSlots+1 > policy.MaxWorkspaceSlots {
			return fmt.Errorf("%w: workspace slot ceiling %d reached", ErrCapacityExceeded, policy.MaxWorkspaceSlots)
		}
		if wsMem+capSpec.MemoryBytes > policy.MaxWorkspaceMemoryBytes {
			return fmt.Errorf("%w: workspace memory ceiling %d exceeded", ErrCapacityExceeded, policy.MaxWorkspaceMemoryBytes)
		}
		totalSlots, totalMem := aggregateUsage(wss, len(quarantined))
		if totalSlots+1 > policy.MaxTotalSlots {
			return fmt.Errorf("%w: total slot ceiling %d reached", ErrCapacityExceeded, policy.MaxTotalSlots)
		}
		if totalMem+capSpec.MemoryBytes > policy.MaxTotalMemoryBytes {
			return fmt.Errorf("%w: total memory ceiling %d exceeded", ErrCapacityExceeded, policy.MaxTotalMemoryBytes)
		}

		ws.NextSlotGen++
		slotGen = ws.NextSlotGen
		useHostUDS := capSpec.RequiresUDS
		if planner, ok := m.allocator.(HostUDSDirPlanner); ok {
			useHostUDS = useHostUDS && planner.UsesHostUDSDir()
		}
		if useHostUDS {
			rel, relErr := uds.SlotRelDir(slotID, slotGen)
			if relErr != nil {
				return relErr
			}
			socketRelDir = rel
		}
		ownerSubject = ws.OwnerSubject
		wsTenantID = ws.TenantID
		sessionID = ws.SessionID
		sharedVolume = ws.SharedVolume
		networkID = ws.NetworkID
		networkPolicyRef = ws.NetworkPolicyRef
		now := m.clock()
		ws.Slots[capSpec.ID] = &PersistedSlot{
			SlotID:              slotID,
			ResourceKind:        ResourceKindComposableSlot,
			CapabilityID:        capSpec.ID,
			WorkspaceID:         workspaceID,
			WorkspaceGeneration: expectedWSGen,
			SlotGeneration:      slotGen,
			SessionID:           sessionID,
			SpecDigest:          capSpec.SpecDigest,
			AccessMode:          accessMode,
			State:               SlotCreating,
			NanoCPUs:            capSpec.NanoCPUs,
			MemoryBytes:         capSpec.MemoryBytes,
			SocketRelDir:        socketRelDir,
			QuotaReservationID:  slotQuotaReservationID(wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotGen),
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		ws.UpdatedAt = now
		return nil
	})
	if err != nil {
		return Slot{}, err
	}
	if existingSlot != nil {
		return slotFromPersisted(existingSlot), nil
	}

	// Reserve slot-tier four-tier quota BEFORE invoking runtime allocator (ADR 0061).
	if qErr := m.reserveSlotQuota(allocCtx, wsTenantID, ownerSubject, workspaceID, expectedWSGen, capSpec, slotGen); qErr != nil {
		_ = m.deleteSlotRecord(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotID, slotGen)
		return Slot{}, qErr
	}

	// Step 2: Invoke runtime allocator outside store lock (bound to allocCtx so
	// concurrent Destroy cancels and awaits this goroutine before closing Session).
	res, allocErr := m.allocator.Allocate(allocCtx, AllocationRequest{
		WorkspaceID:         workspaceID,
		WorkspaceGeneration: expectedWSGen,
		WorkspaceKeyHash:    workspaceKeyHash(wsTenantID, workspaceID),
		OwnerSubject:        ownerSubject,
		TenantID:            wsTenantID,
		SessionID:           sessionID,
		SlotID:              slotID,
		SlotGeneration:      slotGen,
		SharedVolume:        sharedVolume,
		NetworkID:           networkID,
		NetworkPolicyRef:    networkPolicyRef,
		SocketRelDir:        socketRelDir,
		AccessMode:          accessMode,
		Spec:                capSpec.Clone(),
	})
	if allocErr != nil {
		abortSlotID := res.SlotID
		if abortSlotID == "" {
			abortSlotID = slotID
		}
		abortKind := res.ResourceKind
		if abortKind == "" {
			abortKind = ResourceKindComposableSlot
		}
		abortRelDir := res.SocketRelDir
		if abortRelDir == "" {
			abortRelDir = socketRelDir
		}
		compCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), compensationTimeout)
		destroyErr := m.allocator.DestroySlot(compCtx, abortSlotID, DestroySlotRequest{
			WorkspaceID:        workspaceID,
			SessionID:          sessionID,
			CapabilityID:       capSpec.ID,
			ResourceKind:       abortKind,
			SlotGen:            slotGen,
			SocketRelDir:       abortRelDir,
			EgressSocketRelDir: res.EgressSocketRelDir,
			EgressGateway:      cloneSlotGateway(res.EgressGateway),
			RuntimeRef:         res.RuntimeRef.Clone(),
		})
		cancel()
		if destroyErr != nil {
			// P0-3 / P0-5 / M2: 5-tuple fenced outcome_unknown prevents premature session release
			// AND adopts the surviving slot into Committed quota even if reservation TTL expired!
			adoptErr := m.adoptCommittedSlotQuota(context.Background(), wsTenantID, ownerSubject, workspaceID, expectedWSGen, capSpec, slotGen)
			markErr := m.markSlotOutcomeUnknownWithRuntime(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotID, slotGen, abortSlotID, abortKind, abortRelDir, res.EgressSocketRelDir, res.EgressGateway, res.RuntimeRef, "allocate_abort_destroy_failed")
			return Slot{}, errors.Join(fmt.Errorf("hot-attach %s slot: %w", capSpec.ID, allocErr), destroyErr, adoptErr, markErr)
		}
		_ = m.deleteSlotRecord(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotID, slotGen)
		_ = m.releaseSlotQuota(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotGen, false)
		return Slot{}, fmt.Errorf("hot-attach %s slot: %w", capSpec.ID, allocErr)
	}

	actualSlotID := res.SlotID
	if actualSlotID == "" {
		actualSlotID = slotID
	}
	actualKind := res.ResourceKind
	if actualKind == "" {
		if res.WarmHit || strings.HasPrefix(actualSlotID, "warm-") {
			actualKind = ResourceKindWarmIdle
		} else {
			actualKind = ResourceKindComposableSlot
		}
	}
	actualRelDir := res.SocketRelDir
	if actualRelDir == "" {
		actualRelDir = socketRelDir
	}

	// Step 3: Commit slot quota BEFORE publishing SlotReady so expired TTL or
	// persistence errors fail closed and trigger runtime compensation (H1).
	var committed *PersistedSlot
	wsKey := WorkspaceStoreKey(wsTenantID, workspaceID)
	commitErr := m.commitSlotQuota(context.WithoutCancel(ctx), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotGen)
	if commitErr == nil {
		commitErr = m.store.TransactIfHealthy(context.WithoutCancel(ctx), func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
			ws, ok := wss[wsKey]
			if !ok || ws.Generation != expectedWSGen || (tenantID != "" && ws.TenantID != tenantID) {
				return ErrStaleGeneration
			}
			if ws.State != WorkspaceReady && !(allowCreatingWS && ws.State == WorkspaceCreating) {
				return ErrStaleGeneration
			}
			cur, exists := ws.Slots[capSpec.ID]
			if !exists || cur.SlotID != slotID || cur.SlotGeneration != slotGen || cur.State != SlotCreating {
				return ErrStaleGeneration
			}
			nowReady := m.clock()
			cur.SlotID = actualSlotID
			cur.ResourceKind = actualKind
			cur.WarmHit = res.WarmHit
			cur.SocketRelDir = actualRelDir
			cur.EgressSocketRelDir = res.EgressSocketRelDir
			cur.EgressGateway = cloneSlotGateway(res.EgressGateway)
			cur.RuntimeRef = res.RuntimeRef.Clone()
			cur.State = SlotReady
			cur.ReadyAt = nowReady
			cur.UpdatedAt = nowReady
			ws.UpdatedAt = nowReady
			committed = cloneSlot(cur)
			return nil
		})
	}
	if commitErr != nil {
		compCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), compensationTimeout)
		destroyErr := m.allocator.DestroySlot(compCtx, actualSlotID, DestroySlotRequest{
			WorkspaceID:        workspaceID,
			SessionID:          sessionID,
			CapabilityID:       capSpec.ID,
			ResourceKind:       actualKind,
			SlotGen:            slotGen,
			SocketRelDir:       actualRelDir,
			EgressSocketRelDir: res.EgressSocketRelDir,
			EgressGateway:      cloneSlotGateway(res.EgressGateway),
			RuntimeRef:         res.RuntimeRef.Clone(),
		})
		cancel()

		persistedSlotID := slotID
		var (
			curWS *PersistedWorkspace
			ok    bool
		)
		if reader, hasReader := m.store.(ErrorAwareStateReader); hasReader {
			curWS, ok, _ = reader.GetWorkspaceExactContext(context.Background(), wsTenantID, workspaceID)
		} else {
			curWS, ok = m.store.GetWorkspaceExact(wsTenantID, workspaceID)
		}
		if ok && curWS.Generation == expectedWSGen {
			if curSlot, exists := curWS.Slots[capSpec.ID]; exists && curSlot.SlotGeneration == slotGen &&
				(curSlot.SlotID == slotID || curSlot.SlotID == actualSlotID) {
				persistedSlotID = curSlot.SlotID
			}
		}

		var persistErr error
		if destroyErr != nil {
			adoptErr := m.adoptCommittedSlotQuota(context.Background(), wsTenantID, ownerSubject, workspaceID, expectedWSGen, capSpec, slotGen)
			markErr := m.markSlotOutcomeUnknownWithRuntime(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, persistedSlotID, slotGen, actualSlotID, actualKind, actualRelDir, res.EgressSocketRelDir, res.EgressGateway, res.RuntimeRef, "stale_commit_destroy_failed")
			persistErr = errors.Join(adoptErr, markErr)
		} else {
			persistErr = m.deleteSlotRecord(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, persistedSlotID, slotGen)
			_ = m.releaseSlotQuota(context.Background(), wsTenantID, workspaceID, expectedWSGen, capSpec.ID, slotGen, false)
		}
		return Slot{}, errors.Join(commitErr, destroyErr, persistErr)
	}
	haOpStatus = "completed"
	m.observeSlotActivated(capSpec.ID)
	return slotFromPersisted(committed), nil
}

// DetachSlot removes and destroys a single capability slot from a Workspace.
func (m *Manager) DetachSlot(ctx context.Context, workspaceID string, capName Capability) error {
	return m.DetachSlotForTenant(ctx, "", workspaceID, 0, capName)
}

// DetachSlotForTenant atomically checks tenant ownership and workspace
// generation inside the Store transaction before transitioning SlotRemoving (P0-2).
func (m *Manager) DetachSlotForTenant(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capName Capability) error {
	return m.DetachSlotExactForTenant(ctx, tenantID, workspaceID, expectedWSGen, capName, "", 0)
}

// DetachSlotExactForTenant atomically verifies tenant ownership, workspace
// generation, capability name, and optional exact (slotID, slotGeneration)
// inside the Store transaction before transitioning SlotRemoving (C1).
func (m *Manager) DetachSlotExactForTenant(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64, capName Capability, expectedSlotID string, expectedSlotGen uint64) error {
	if err := m.checkRecovered(); err != nil {
		return err
	}
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return err
	}
	defer releaseOp()
	capID := string(capName)
	var (
		target       *PersistedSlot
		wsTenantID   string
		wsOwner      string
		wsGen        uint64
		sessID       string
		wasReadySlot bool
	)
	err = m.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, ws, ok := lookupWorkspaceExactLocked(wss, tenantID, workspaceID)
		if !ok || ws.TenantID != tenantID {
			return ErrWorkspaceMissing
		}
		if expectedWSGen != 0 && ws.Generation != expectedWSGen {
			return ErrStaleGeneration
		}
		if ws.State != WorkspaceReady {
			return fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
		}
		slot, exists := ws.Slots[capID]
		if !exists {
			return ErrSlotMissing
		}
		if expectedSlotID != "" && slot.SlotID != expectedSlotID {
			return ErrStaleGeneration
		}
		if expectedSlotGen != 0 && slot.SlotGeneration != expectedSlotGen {
			return ErrStaleGeneration
		}
		if !lifecycle.IsDetachableSlotState(string(slot.State)) {
			return fmt.Errorf("%w: slot %q is currently %s", ErrWorkspaceBusy, capID, slot.State)
		}
		// H05: Reject detaching a host slot (e.g. Kubernetes coding Pod) while
		// dependent in-Pod or view slots still reference it via HostSlotID.
		for otherCap, other := range ws.Slots {
			if other == nil || otherCap == capID || other.State == SlotRemoved {
				continue
			}
			if other.RuntimeRef != nil && other.RuntimeRef.HostSlotID != "" && other.RuntimeRef.HostSlotID == slot.SlotID {
				return fmt.Errorf("%w: slot %q is hosting active dependent slot %q (detach dependent slot first)", ErrWorkspaceBusy, capID, otherCap)
			}
		}
		wasReadySlot = !slot.ReadyAt.IsZero()
		wsTenantID = ws.TenantID
		wsOwner = ws.OwnerSubject
		wsGen = ws.Generation
		sessID = ws.SessionID
		now := m.clock().UTC()
		slot.State = SlotRemoving
		if slot.TeardownStartedAt.IsZero() {
			slot.TeardownStartedAt = now
		}
		slot.UpdatedAt = now
		ws.UpdatedAt = now
		target = cloneSlot(slot)
		return nil
	})
	if err != nil {
		return err
	}

	if m.haCoord != nil {
		opID := fmt.Sprintf("detach:%s:%d", target.SlotID, target.SlotGeneration)
		if haOp, opErr := m.haCoord.StartSingleFlightOp(ctx, HAOperation{
			OperationID:         opID,
			TenantID:            wsTenantID,
			WorkspaceID:         workspaceID,
			WorkspaceGeneration: wsGen,
			CapabilityID:        "detach:" + capID,
		}, 0); opErr == nil {
			defer func() {
				_ = m.haCoord.CompleteSingleFlightOp(context.Background(), haOp, "completed")
			}()
		}
	}

	storeCtx := context.WithoutCancel(ctx)
	return m.teardownSlot(ctx, storeCtx, slotTeardownContext{
		TenantID:     wsTenantID,
		OwnerSubject: wsOwner,
		WorkspaceID:  workspaceID,
		WorkspaceGen: wsGen,
		SessionID:    sessID,
	}, target, slotTeardownOptions{
		RevokeLive:     true,
		EmitUsage:      true,
		ReleaseQuota:   true,
		QuotaCommitted: wasReadySlot,
		DestroyErrCode: "detach_destroy_failed",
		UsageErrCode:   "usage_meter_failed",
		ErrPrefix:      fmt.Sprintf("detach %s slot", capID),
		TeardownAt:     m.clock().UTC(),
	})
}
