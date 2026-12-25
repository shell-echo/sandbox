package solocontrol

import (
	"context"
	"errors"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/fleet"
)

// RevokeWorkspaceAccess revokes all active Web Gateway, Live, and Recording
// streams attached to a workspace after verifying expectedWSGen.
func (c *Controller) RevokeWorkspaceAccess(ctx context.Context, wsRef string, expectedWSGen uint64) error {
	ws, ok, err := c.resolveWorkspace(ctx, wsRef)
	if err != nil {
		return err
	}
	if !ok {
		return fleet.ErrNotFound
	}
	if expectedWSGen == 0 || ws.Generation != expectedWSGen {
		return fleet.ErrGenerationConflict
	}
	for _, sl := range ws.Slots {
		c.revokeSlotStreams(ws.ID, sl.SlotID, sl.SlotGeneration)
	}
	c.notifyMutated()
	return nil
}

// RevokeSlotAccess revokes active Web Gateway, Live, and Recording streams
// attached to one slot after verifying both workspace and slot generations.
func (c *Controller) RevokeSlotAccess(ctx context.Context, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) error {
	ws, sl, ok, err := c.resolveSlot(ctx, wsRef, slotRef)
	if err != nil {
		return err
	}
	if !ok {
		return fleet.ErrNotFound
	}
	if expectedWSGen == 0 || ws.Generation != expectedWSGen || expectedSlotGen == 0 || sl.SlotGeneration != expectedSlotGen {
		return fleet.ErrGenerationConflict
	}
	c.revokeSlotStreams(ws.ID, sl.SlotID, sl.SlotGeneration)
	c.notifyMutated()
	return nil
}

// DetachSlot atomically detaches one capability slot with exact workspace AND
// (slotID, slotGeneration) fencing inside Manager's store transaction (C1).
// Stream revocation occurs inside Manager's onSlotRevoke hook ONLY AFTER the
// exact generation check succeeds so a stale detach can never disrupt a new slot.
func (c *Controller) DetachSlot(ctx context.Context, wsRef, slotRef string, expectedWSGen, expectedSlotGen uint64) error {
	ws, sl, ok, err := c.resolveSlot(ctx, wsRef, slotRef)
	if err != nil {
		return err
	}
	if !ok {
		return fleet.ErrNotFound
	}
	if expectedWSGen == 0 || ws.Generation != expectedWSGen || expectedSlotGen == 0 || sl.SlotGeneration != expectedSlotGen {
		return fleet.ErrGenerationConflict
	}
	err = c.manager.DetachSlotExactForTenant(
		ctx,
		ws.TenantID,
		ws.ID,
		expectedWSGen,
		composable.Capability(sl.CapabilityID),
		sl.SlotID,
		expectedSlotGen,
	)
	if err != nil {
		return mapComposableError(err)
	}
	c.pruneLiveSessionsForSlot(sl.SlotID, expectedSlotGen)
	c.notifyMutated()
	return nil
}

// DestroyWorkspace destroys a workspace with strict workspace generation
// fencing inside Manager's transaction; streams are revoked only after
// Manager verifies generation and transitions to WorkspaceDestroying.
func (c *Controller) DestroyWorkspace(ctx context.Context, wsRef string, expectedWSGen uint64) error {
	ws, ok, err := c.resolveWorkspace(ctx, wsRef)
	if err != nil {
		return err
	}
	if !ok {
		return fleet.ErrNotFound
	}
	if expectedWSGen == 0 || ws.Generation != expectedWSGen {
		return fleet.ErrGenerationConflict
	}
	err = c.manager.DestroyWorkspaceForTenant(ctx, ws.TenantID, ws.ID, expectedWSGen)
	if err != nil {
		return mapComposableError(err)
	}
	for _, sl := range ws.Slots {
		c.pruneLiveSessionsForSlot(sl.SlotID, sl.SlotGeneration)
	}
	c.notifyMutated()
	return nil
}

func mapComposableError(err error) error {
	switch {
	case errors.Is(err, composable.ErrWorkspaceMissing), errors.Is(err, composable.ErrSlotMissing):
		return fleet.ErrNotFound
	case errors.Is(err, composable.ErrStaleGeneration), errors.Is(err, composable.ErrWorkspaceBusy):
		return fleet.ErrGenerationConflict
	case errors.Is(err, composable.ErrInvalidWorkspace):
		return fleet.ErrInvalidFilter
	case errors.Is(err, composable.ErrUnauthorized):
		return fleet.ErrForbiddenAction
	case errors.Is(err, composable.ErrFrameCaptureUnsupported),
		errors.Is(err, composable.ErrSlotNotObservable),
		errors.Is(err, composable.ErrFrameSurfaceUnavailable):
		return fleet.ErrUnsupportedSlot
	case errors.Is(err, composable.ErrFrameRateLimited), errors.Is(err, composable.ErrCapacityExceeded):
		return fleet.ErrRateLimited
	default:
		return err
	}
}
