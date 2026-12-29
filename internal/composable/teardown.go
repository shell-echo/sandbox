package composable

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/shell-echo/sandbox/internal/composable/lifecycle"
)

// slotTeardownContext captures workspace ownership context for one slot
// teardown execution through the unified SlotTeardownPipeline (ADR 0066).
type slotTeardownContext struct {
	TenantID     string
	OwnerSubject string
	WorkspaceID  string
	WorkspaceGen uint64
	SessionID    string
}

// slotTeardownOptions parameterizes the single authoritative teardown pipeline
// across manual detach, idle reaping, workspace destroy, create rollback, and
// startup recovery without duplicating error handling or fencing logic.
type slotTeardownOptions struct {
	RevokeLive     bool
	EmitUsage      bool
	ReleaseQuota   bool
	IgnoreQuotaErr bool
	QuotaCommitted bool
	DestroyErrCode string
	UsageErrCode   string
	ErrPrefix      string
	TeardownAt     time.Time
}

func makeSlotFence(tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64) lifecycle.SlotFence {
	return lifecycle.SlotFence{
		TenantID:            tenantID,
		WorkspaceID:         workspaceID,
		WorkspaceGeneration: wsGen,
		CapabilityID:        capID,
		SlotID:              slotID,
		SlotGeneration:      slotGen,
	}
}

// teardownSlot is the single authoritative SlotTeardownPipeline:
//  1. Revoke active Gateway/Live streams, frame buffers, and Python contexts (when RevokeLive).
//  2. Destroy the underlying runtime container/UDS/egress resources via allocator.DestroySlot;
//     on failure, mark SlotOutcomeUnknown under the exact 5-tuple fence.
//  3. Finalize usage metering BEFORE deleting the slot record (H2), then release
//     the four-tier quota hold ONLY if the slot record was actually deleted (L3).
func (m *Manager) teardownSlot(
	destroyCtx context.Context,
	storeCtx context.Context,
	ws slotTeardownContext,
	target *PersistedSlot,
	opts slotTeardownOptions,
) error {
	if opts.RevokeLive {
		if m.onSlotRevoke != nil {
			m.onSlotRevoke(ws.WorkspaceID, target.SlotID, target.SlotGeneration)
		}
		m.clearFrameStateForSlot(target.SlotID)
		m.closeCodeContextsForSlot(target.SlotID)
	}

	if err := m.allocator.DestroySlot(destroyCtx, target.SlotID, DestroySlotRequest{
		WorkspaceID:        ws.WorkspaceID,
		SessionID:          ws.SessionID,
		CapabilityID:       target.CapabilityID,
		ResourceKind:       target.EffectiveResourceKind(),
		SlotGen:            target.SlotGeneration,
		SocketRelDir:       target.SocketRelDir,
		EgressSocketRelDir: target.EgressSocketRelDir,
		EgressGateway:      cloneSlotGateway(target.EgressGateway),
		RuntimeRef:         target.RuntimeRef.Clone(),
	}); err != nil {
		mErr := m.markSlotOutcomeUnknown(storeCtx, ws.TenantID, ws.WorkspaceID, ws.WorkspaceGen, target.CapabilityID, target.SlotID, target.SlotGeneration, opts.DestroyErrCode)
		if mErr != nil {
			return errors.Join(fmt.Errorf("%s: %w", opts.ErrPrefix, err), mErr)
		}
		return fmt.Errorf("%s: %w", opts.ErrPrefix, err)
	}

	return m.finalizeDestroyedSlotWithOptions(storeCtx, ws, target, opts)
}

func (m *Manager) finalizeDestroyedSlotWithOptions(
	storeCtx context.Context,
	ws slotTeardownContext,
	target *PersistedSlot,
	opts slotTeardownOptions,
) error {
	capName := Capability(target.CapabilityID)
	if opts.RevokeLive {
		m.clearSlotActivity(ws.TenantID, ws.WorkspaceID, capName)
	}

	if opts.EmitUsage {
		usageCode := opts.UsageErrCode
		if usageCode == "" {
			usageCode = "usage_meter_failed"
		}
		endAt := target.EffectiveTeardownAt(opts.TeardownAt)
		if uErr := m.emitSlotUsage(ws.TenantID, ws.OwnerSubject, ws.WorkspaceID, ws.WorkspaceGen, target, endAt); uErr != nil {
			mErr := m.markSlotOutcomeUnknown(storeCtx, ws.TenantID, ws.WorkspaceID, ws.WorkspaceGen, target.CapabilityID, target.SlotID, target.SlotGeneration, usageCode)
			if mErr != nil {
				return errors.Join(fmt.Errorf("record usage for %s: %w", opts.ErrPrefix, uErr), mErr)
			}
			return fmt.Errorf("record usage for %s: %w", opts.ErrPrefix, uErr)
		}
	}

	deleted, err := m.deleteSlotRecordTracked(storeCtx, ws.TenantID, ws.WorkspaceID, ws.WorkspaceGen, target.CapabilityID, target.SlotID, target.SlotGeneration)
	if err != nil {
		return err
	}
	if deleted && opts.ReleaseQuota {
		if rErr := m.releaseSlotQuotaByID(storeCtx, ws.TenantID, ws.WorkspaceID, ws.WorkspaceGen, target.CapabilityID, target.SlotGeneration, target.QuotaReservationID, opts.QuotaCommitted); rErr != nil && !opts.IgnoreQuotaErr {
			return fmt.Errorf("release quota for %s: %w", opts.ErrPrefix, rErr)
		}
	}
	return nil
}

// teardownRecoveredSlot stamps an immutable TeardownStartedAt cutoff under the
// exact 5-tuple fence and executes recovery teardown through the unified pipeline.
func (m *Manager) teardownRecoveredSlot(ctx context.Context, ws *PersistedWorkspace, slot *PersistedSlot, label, destroyErrCode string) error {
	proceed, stampErr := m.stampRecoveredSlotTeardownStart(ctx, ws, slot)
	if stampErr != nil {
		return fmt.Errorf("%s stamp teardown: %w", label, stampErr)
	}
	if !proceed {
		return nil
	}
	storeCtx := context.WithoutCancel(ctx)
	return m.teardownSlot(ctx, storeCtx, slotTeardownContext{
		TenantID:     ws.TenantID,
		OwnerSubject: ws.OwnerSubject,
		WorkspaceID:  ws.ID,
		WorkspaceGen: ws.Generation,
		SessionID:    ws.SessionID,
	}, slot, slotTeardownOptions{
		RevokeLive:     false,
		EmitUsage:      !slot.ReadyAt.IsZero(),
		ReleaseQuota:   false,
		DestroyErrCode: destroyErrCode,
		UsageErrCode:   "recover_usage_meter_failed",
		ErrPrefix:      label + " cleanup",
		TeardownAt:     m.clock().UTC(),
	})
}

// finalizeRecoveredSlotRemoval records idempotent final active-window usage
// BEFORE deleting the persisted slot record so restarts across config changes,
// spec drift, runtime identity mismatches, or interrupted teardowns never lose
// metering evidence (H-01, H-R03, M-01).
func (m *Manager) finalizeRecoveredSlotRemoval(ctx context.Context, ws *PersistedWorkspace, slot *PersistedSlot, errPrefix string) error {
	storeCtx := context.WithoutCancel(ctx)
	return m.finalizeDestroyedSlotWithOptions(storeCtx, slotTeardownContext{
		TenantID:     ws.TenantID,
		OwnerSubject: ws.OwnerSubject,
		WorkspaceID:  ws.ID,
		WorkspaceGen: ws.Generation,
		SessionID:    ws.SessionID,
	}, slot, slotTeardownOptions{
		RevokeLive:   false,
		EmitUsage:    !slot.ReadyAt.IsZero(),
		ReleaseQuota: false,
		UsageErrCode: "recover_usage_meter_failed",
		ErrPrefix:    errPrefix,
		TeardownAt:   m.clock().UTC(),
	})
}

// stampRecoveredSlotTeardownStart durably validates the exact 5-tuple
// generation fence and persists an immutable TeardownStartedAt timestamp BEFORE
// recovery invokes DestroySlot. Returns matched=false when the persisted slot
// was concurrently superseded or removed, preventing stale-snapshot destruction
// and billing. For legacy pre-upgrade non-ready records lacking TeardownStartedAt,
// preserves their historical UpdatedAt cutoff rather than billing downtime
// (H-R02-A, H-R02-B, M-01).
func (m *Manager) stampRecoveredSlotTeardownStart(ctx context.Context, ws *PersistedWorkspace, slot *PersistedSlot) (bool, error) {
	now := m.clock().UTC()
	fence := makeSlotFence(ws.TenantID, ws.ID, ws.Generation, slot.CapabilityID, slot.SlotID, slot.SlotGeneration)
	var (
		matched     bool
		persistedAt time.Time
		persistedSt SlotLifecycleState
	)
	if err := m.store.Transact(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		_, curWS, ok := lookupWorkspaceExactLocked(wss, ws.TenantID, ws.ID)
		if !ok || curWS.Generation != ws.Generation {
			return nil
		}
		cur, exists := curWS.Slots[slot.CapabilityID]
		if !exists || !fence.Matches(curWS.TenantID, curWS.ID, curWS.Generation, cur.CapabilityID, cur.SlotID, cur.SlotGeneration) {
			return nil
		}
		matched = true
		changed := false
		if cur.TeardownStartedAt.IsZero() {
			if cur.State != SlotReady && !cur.UpdatedAt.IsZero() && (cur.ReadyAt.IsZero() || !cur.UpdatedAt.Before(cur.ReadyAt)) {
				cur.TeardownStartedAt = cur.UpdatedAt.UTC()
			} else {
				cur.TeardownStartedAt = now
			}
			changed = true
		}
		if cur.State != SlotRemoving && cur.State != SlotRemoved {
			cur.State = SlotRemoving
			changed = true
		}
		persistedAt = cur.TeardownStartedAt
		persistedSt = cur.State
		if changed {
			cur.UpdatedAt = now
			curWS.UpdatedAt = now
		}
		return nil
	}); err != nil {
		return false, err
	}
	if !matched {
		return false, nil
	}
	if !persistedAt.IsZero() {
		slot.TeardownStartedAt = persistedAt
	}
	slot.State = persistedSt
	return true, nil
}

func (m *Manager) markSlotOutcomeUnknown(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64, errCode string) error {
	return m.markSlotOutcomeUnknownWithRuntime(ctx, tenantID, workspaceID, wsGen, capID, slotID, slotGen, "", "", "", "", nil, nil, errCode)
}

// markSlotOutcomeUnknownWithRuntime atomically marks a slot outcome_unknown
// under the exact 5-tuple fence and optionally replaces placeholder runtime
// identity with the actual allocated container/Pod ID, kind, UDS dirs, and
// opaque RuntimeRef (P0-D, ADR 0066 H-1).
func (m *Manager) markSlotOutcomeUnknownWithRuntime(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, origSlotID string, slotGen uint64, actualSlotID, actualKind, actualRelDir, actualEgressRelDir string, actualGateway *SlotGatewayAttachment, actualRuntimeRef *RuntimeRef, errCode string) error {
	fence := makeSlotFence(tenantID, workspaceID, wsGen, capID, origSlotID, slotGen)
	return m.store.MarkSlotStateFenced(ctx, fence, SlotStateUpdate{
		State:              SlotOutcomeUnknown,
		LastErrorCode:      errCode,
		ActualSlotID:       actualSlotID,
		ActualResourceKind: actualKind,
		ActualSocketRelDir: actualRelDir,
		ActualEgressRelDir: actualEgressRelDir,
		ActualGateway:      actualGateway,
		ActualRuntimeRef:   actualRuntimeRef.Clone(),
		Now:                m.clock(),
	})
}

func (m *Manager) markSlotFailed(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64, errCode string) error {
	fence := makeSlotFence(tenantID, workspaceID, wsGen, capID, slotID, slotGen)
	return m.store.MarkSlotStateFenced(ctx, fence, SlotStateUpdate{
		State:         SlotFailed,
		LastErrorCode: errCode,
		Now:           m.clock(),
	})
}

func (m *Manager) deleteSlotRecord(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64) error {
	_, err := m.deleteSlotRecordTracked(ctx, tenantID, workspaceID, wsGen, capID, slotID, slotGen)
	return err
}

// deleteSlotRecordTracked removes the exact 5-tuple slot record and reports
// whether it actually existed so concurrent teardown paths never double-decrement
// lifecycle metrics (L3).
func (m *Manager) deleteSlotRecordTracked(ctx context.Context, tenantID, workspaceID string, wsGen uint64, capID, slotID string, slotGen uint64) (bool, error) {
	fence := makeSlotFence(tenantID, workspaceID, wsGen, capID, slotID, slotGen)
	return m.store.DeleteSlotFenced(ctx, fence, m.clock())
}
