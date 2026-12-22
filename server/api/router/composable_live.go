package router

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/shell-echo/sandbox/internal"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/live"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

// ComposableLiveAuthority is the minimal interface the Local Composable router
// uses to issue/revoke live RFB/PTY/WebRTC connections, dynamically switch RFB
// view/control mode, and manage exclusive short-TTL ControlLeases without
// exposing container internals or raw ports.
type ComposableLiveAuthority interface {
	SupportsTerminal() bool
	SupportsRFB() bool
	SupportsWebRTC() (desktop bool, browser bool)
	IssueConnection(req live.IssueConnectionRequest) (live.IssuedConnection, error)
	UpdateConnectionMode(ctx context.Context, req live.UpdateConnectionModeRequest) (live.ConnectionModeStatus, error)
	RevokeConnection(connectionID, tenantID string, onlyView bool) error
	AcquireControlLease(req live.AcquireControlLeaseRequest) (live.ControlLease, error)
	RenewControlLease(leaseID, tenantID, subject string, ttlSeconds int) (live.ControlLease, error)
	ReleaseControlLease(leaseID, tenantID, subject string) error
}

type updateLiveConnectionModeRequestDTO struct {
	AccessMode             string `json:"access_mode"`
	ControlLeaseID         string `json:"control_lease_id,omitempty"`
	ControlLeaseTTLSeconds int    `json:"control_lease_ttl_seconds,omitempty"`
	Takeover               bool   `json:"takeover,omitempty"`
	ReleaseLease           bool   `json:"release_lease,omitempty"`
}

type issueLiveConnectionRequestDTO struct {
	ExpectedGeneration     *uint64 `json:"expected_generation,omitempty"`
	ExpectedSlotGeneration *uint64 `json:"expected_slot_generation,omitempty"`
	AccessMode             string  `json:"access_mode"`
	ProtocolProfile        string  `json:"protocol_profile"`
	ExpiresInSeconds       int     `json:"expires_in_seconds,omitempty"`
	ControlLeaseID         string  `json:"control_lease_id,omitempty"`
	ControlLeaseTTLSeconds int     `json:"control_lease_ttl_seconds,omitempty"`
	Takeover               bool    `json:"takeover,omitempty"`
}

type acquireControlLeaseRequestDTO struct {
	ExpectedGeneration     *uint64 `json:"expected_generation,omitempty"`
	ExpectedSlotGeneration *uint64 `json:"expected_slot_generation,omitempty"`
	TTLSeconds             int     `json:"ttl_seconds,omitempty"`
	Force                  bool    `json:"force,omitempty"`
}

type renewControlLeaseRequestDTO struct {
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}

func (h composableHandler) issueLiveConnection(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.live == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "live_unavailable",
			"message": "local live connection authority is not enabled",
		})
		return
	}
	var req issueLiveConnectionRequestDTO
	if err := decodeStrictComposableJSON(c, &req, false); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, req.ExpectedGeneration)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	if req.ExpectedSlotGeneration != nil && *req.ExpectedSlotGeneration == 0 {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("expected_slot_generation must be a positive integer")))
		return
	}

	protocol := strings.TrimSpace(req.ProtocolProfile)
	switch protocol {
	case live.ProtocolRFB, live.ProtocolTerminal, live.ProtocolBrowserLive, live.ProtocolDesktop:
	default:
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(fmt.Errorf("unsupported protocol_profile %q", req.ProtocolProfile)))
		return
	}

	canGrantControl := principal.HasScope(middleware.ScopeComposableGrt)
	requestedMode := composable.AccessMode(strings.TrimSpace(req.AccessMode))
	if requestedMode == "" {
		requestedMode = composable.AccessModeView
	}
	if !requestedMode.IsValid() {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(fmt.Errorf("invalid access_mode %q (must be view or control)", req.AccessMode)))
		return
	}
	if requestedMode == composable.AccessModeControl && !canGrantControl {
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
			"code":    "forbidden",
			"message": "caller lacks composable:grant scope required for access_mode=control",
		})
		return
	}

	ws, err := h.manager.SnapshotForTenant(principal.TenantID, c.Param("id"))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	if expectedGen != 0 && ws.Generation != expectedGen {
		c.Resp(mapComposableError(composable.ErrStaleGeneration))
		return
	}
	if ws.State != composable.WorkspaceReady {
		c.Resp(mapComposableError(composable.ErrWorkspaceBusy))
		return
	}

	slotCap := composable.Capability(c.Param("slot"))
	if err := slotCap.Validate(); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	slot, exists := ws.Slots[slotCap]
	if !exists || slot.State != composable.SlotReady {
		c.Resp(mapComposableError(composable.ErrSlotMissing))
		return
	}
	if req.ExpectedSlotGeneration != nil && slot.SlotGeneration != *req.ExpectedSlotGeneration {
		c.Resp(mapComposableError(composable.ErrStaleGeneration))
		return
	}

	spec, err := h.manager.Registry().GetEnabled(string(slotCap))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	if !spec.SupportsAccessMode(requestedMode) {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(fmt.Errorf("capability %q does not support access_mode %q", spec.ID, requestedMode)))
		return
	}
	slotMode := slot.AccessMode
	if !slotMode.IsValid() {
		slotMode = composable.AccessModeControl
	}
	if slotMode == composable.AccessModeView && requestedMode == composable.AccessModeControl {
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
			"code":    "forbidden",
			"message": "cannot issue control connection for a read-only view slot",
		})
		return
	}

	if !h.isLiveProtocolSupportedForSpec(spec, protocol) {
		c.AbortWithStatusJSON(http.StatusUnprocessableEntity, map[string]any{
			"code":    "protocol_unsupported",
			"message": fmt.Sprintf("protocol_profile %q is not supported for capability %q on this host", protocol, spec.ID),
		})
		return
	}

	issued, err := h.live.IssueConnection(live.IssueConnectionRequest{
		TenantID:               principal.TenantID,
		Subject:                principal.Subject,
		WorkspaceID:            ws.ID,
		WorkspaceGeneration:    ws.Generation,
		Capability:             slotCap,
		SlotID:                 slot.SlotID,
		ResourceKind:           slot.ResourceKind,
		SlotGeneration:         slot.SlotGeneration,
		WorkingDir:             spec.WorkingDirectory,
		AdapterKind:            spec.Adapter,
		ProtocolProfile:        protocol,
		AccessMode:             requestedMode,
		AllowControl:           canGrantControl,
		ExpiresInSeconds:       req.ExpiresInSeconds,
		ControlLeaseID:         strings.TrimSpace(req.ControlLeaseID),
		ControlLeaseTTLSeconds: req.ControlLeaseTTLSeconds,
		Takeover:               req.Takeover,
	})
	if err != nil {
		writeLiveAuthorityError(c, err)
		return
	}
	h.manager.TouchSlotActivity(ws.TenantID, ws.ID, slotCap)
	c.Header("Cache-Control", "no-store, private")
	c.Resp(issued)
}

func (h composableHandler) isLiveProtocolSupportedForSpec(spec composable.CapabilitySpec, protocol string) bool {
	if h.live == nil || !spec.Enabled {
		return false
	}
	switch protocol {
	case live.ProtocolRFB:
		return composable.SupportsLiveRFB(spec, composable.LiveFeatureFlags{RFB: h.live.SupportsRFB()})
	case live.ProtocolTerminal:
		return h.live.SupportsTerminal() && composable.SupportsLiveTerminal(spec)
	case live.ProtocolDesktop:
		desk, _ := h.live.SupportsWebRTC()
		specDesk, _ := composable.SupportsLiveWebRTC(spec, composable.LiveFeatureFlags{WebRTCDesktop: desk})
		return specDesk
	case live.ProtocolBrowserLive:
		_, brow := h.live.SupportsWebRTC()
		_, specBrow := composable.SupportsLiveWebRTC(spec, composable.LiveFeatureFlags{WebRTCBrowser: brow})
		return specBrow
	default:
		return false
	}
}

func (h composableHandler) updateLiveConnectionMode(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.live == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "live_unavailable",
			"message": "local live connection authority is not enabled",
		})
		return
	}
	var req updateLiveConnectionModeRequestDTO
	if err := decodeStrictComposableJSON(c, &req, false); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	requestedMode := composable.AccessMode(strings.TrimSpace(req.AccessMode))
	if !requestedMode.IsValid() {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(fmt.Errorf("invalid access_mode %q (must be view or control)", req.AccessMode)))
		return
	}
	canGrantControl := principal.HasScope(middleware.ScopeComposableGrt)
	if requestedMode == composable.AccessModeControl && !canGrantControl {
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
			"code":    "forbidden",
			"message": "caller lacks composable:grant scope required for access_mode=control",
		})
		return
	}
	connID := strings.TrimSpace(c.Param("connection_id"))
	status, err := h.live.UpdateConnectionMode(c.Request.Context(), live.UpdateConnectionModeRequest{
		ConnectionID:           connID,
		TenantID:               principal.TenantID,
		Subject:                principal.Subject,
		AccessMode:             requestedMode,
		AllowControl:           canGrantControl,
		ControlLeaseID:         strings.TrimSpace(req.ControlLeaseID),
		ControlLeaseTTLSeconds: req.ControlLeaseTTLSeconds,
		Takeover:               req.Takeover,
		ReleaseLease:           req.ReleaseLease,
	})
	if err != nil {
		writeLiveAuthorityError(c, err)
		return
	}
	h.manager.TouchSlotActivity(principal.TenantID, status.WorkspaceID, status.Capability)
	c.Header("Cache-Control", "no-store, private")
	c.Resp(status)
}

func (h composableHandler) revokeLiveConnection(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.live == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "live_unavailable",
			"message": "local live connection authority is not enabled",
		})
		return
	}
	connID := strings.TrimSpace(c.Param("connection_id"))
	onlyView := !principal.HasScope(middleware.ScopeComposableGrt)
	if err := h.live.RevokeConnection(connID, principal.TenantID, onlyView); err != nil {
		writeLiveAuthorityError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store, private")
	c.Resp(map[string]any{"connection_id": connID, "revoked": true})
}

func (h composableHandler) acquireControlLease(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.live == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "live_unavailable",
			"message": "local live connection authority is not enabled",
		})
		return
	}
	var req acquireControlLeaseRequestDTO
	if err := decodeStrictComposableJSON(c, &req, true); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, req.ExpectedGeneration)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	if req.ExpectedSlotGeneration != nil && *req.ExpectedSlotGeneration == 0 {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("expected_slot_generation must be a positive integer")))
		return
	}

	ws, err := h.manager.SnapshotForTenant(principal.TenantID, c.Param("id"))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	if expectedGen != 0 && ws.Generation != expectedGen {
		c.Resp(mapComposableError(composable.ErrStaleGeneration))
		return
	}
	if ws.State != composable.WorkspaceReady {
		c.Resp(mapComposableError(composable.ErrWorkspaceBusy))
		return
	}
	slotCap := composable.Capability(c.Param("slot"))
	if err := slotCap.Validate(); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	slot, exists := ws.Slots[slotCap]
	if !exists || slot.State != composable.SlotReady {
		c.Resp(mapComposableError(composable.ErrSlotMissing))
		return
	}
	if req.ExpectedSlotGeneration != nil && slot.SlotGeneration != *req.ExpectedSlotGeneration {
		c.Resp(mapComposableError(composable.ErrStaleGeneration))
		return
	}
	spec, err := h.manager.Registry().GetEnabled(string(slotCap))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	slotMode := slot.AccessMode
	if !slotMode.IsValid() {
		slotMode = composable.AccessModeControl
	}
	if !spec.SupportsAccessMode(composable.AccessModeControl) || slotMode == composable.AccessModeView {
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
			"code":    "forbidden",
			"message": "slot does not permit interactive control",
		})
		return
	}

	lease, err := h.live.AcquireControlLease(live.AcquireControlLeaseRequest{
		TenantID:            principal.TenantID,
		Subject:             principal.Subject,
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		Capability:          slotCap,
		SlotID:              slot.SlotID,
		SlotGeneration:      slot.SlotGeneration,
		TTLSeconds:          req.TTLSeconds,
		Force:               req.Force,
	})
	if err != nil {
		writeLiveAuthorityError(c, err)
		return
	}
	h.manager.TouchSlotActivity(ws.TenantID, ws.ID, slotCap)
	c.Header("Cache-Control", "no-store, private")
	c.Resp(lease)
}

func (h composableHandler) renewControlLease(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.live == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "live_unavailable",
			"message": "local live connection authority is not enabled",
		})
		return
	}
	var req renewControlLeaseRequestDTO
	if err := decodeStrictComposableJSON(c, &req, true); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	leaseID := strings.TrimSpace(c.Param("lease_id"))
	lease, err := h.live.RenewControlLease(leaseID, principal.TenantID, principal.Subject, req.TTLSeconds)
	if err != nil {
		writeLiveAuthorityError(c, err)
		return
	}
	h.manager.TouchSlotActivity(principal.TenantID, lease.WorkspaceID, lease.Capability)
	c.Header("Cache-Control", "no-store, private")
	c.Resp(lease)
}

func (h composableHandler) releaseControlLease(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.live == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "live_unavailable",
			"message": "local live connection authority is not enabled",
		})
		return
	}
	leaseID := strings.TrimSpace(c.Param("lease_id"))
	if err := h.live.ReleaseControlLease(leaseID, principal.TenantID, principal.Subject); err != nil {
		writeLiveAuthorityError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store, private")
	c.Resp(map[string]any{"control_lease_id": leaseID, "released": true})
}

func writeLiveAuthorityError(c *gonic.Context, err error) {
	switch {
	case errors.Is(err, live.ErrInvalidRequest):
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
	case errors.Is(err, live.ErrUnsupportedProtocol):
		c.AbortWithStatusJSON(http.StatusUnprocessableEntity, map[string]any{
			"code":    "protocol_unsupported",
			"message": err.Error(),
		})
	case errors.Is(err, live.ErrForbidden):
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
			"code":    "forbidden",
			"message": err.Error(),
		})
	case errors.Is(err, live.ErrNotFound):
		c.Resp(internal.ErrInstanceNotFound.Wrap(err))
	case errors.Is(err, live.ErrControlConflict), errors.Is(err, live.ErrControlStale), errors.Is(err, live.ErrSlotUnavailable):
		c.Resp(internal.ErrInstanceWorkspaceBusy.Wrap(err))
	case errors.Is(err, live.ErrCapacityExceeded):
		c.Resp(internal.ErrInstanceLimitExceeded.Wrap(err))
	default:
		c.Resp(internal.ErrSystem.Wrap(err))
	}
}
