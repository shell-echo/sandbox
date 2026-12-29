package composable

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// PreviewBaseDomain is the synthetic, non-RFC-6761 domain used for
	// cross-slot local previews (never *.localhost, which Chromium hardcodes
	// to 127.0.0.1 per RFC 6761).
	PreviewBaseDomain = "preview.sandbox.internal"

	PreviewProtocolHTTP = "http"
	PreviewProtocolWS   = "ws"

	defaultPreviewGrantTTL = 10 * time.Minute
	maxPreviewGrantTTL     = 60 * time.Minute
)

var (
	ErrPreviewDisabled      = errors.New("cross-slot preview broker is not enabled")
	ErrPreviewDenied        = errors.New("preview grant denied")
	ErrPreviewPortForbidden = errors.New("preview target port is reserved or out of bounds")
	ErrPreviewNotFound      = errors.New("preview grant not found or expired")
	ErrPreviewQuotaExceeded = errors.New("preview grant byte or connection quota exceeded")
)

// IsReservedPreviewPort enforces the hardcoded denylist of internal sandbox
// control/media/proxy ports (ADR 0066).
func IsReservedPreviewPort(port int) bool {
	if port < 1024 || port > 65535 {
		return true
	}
	if port >= 5900 && port <= 5999 {
		return true
	}
	switch port {
	case 8443, 8444, 9222, 9223, 18080:
		return true
	}
	return false
}

// PreviewGrant binds one explicit, revocable cross-slot preview lease to the
// exact source and target slot generations, workspace generation, port,
// protocol, policy revision, and synthetic non-localhost preview hostname.
type PreviewGrant struct {
	GrantID             string    `json:"grant_id"`
	TenantID            string    `json:"tenant_id"`
	WorkspaceID         string    `json:"workspace_id"`
	WorkspaceGeneration uint64    `json:"workspace_generation"`
	SourceSlotID        string    `json:"source_slot_id"`
	SourceSlotGen       uint64    `json:"source_slot_generation"`
	TargetSlotID        string    `json:"target_slot_id"`
	TargetSlotGen       uint64    `json:"target_slot_generation"`
	TargetPort          int       `json:"target_port"`
	Protocol            string    `json:"protocol"` // "http" or "ws"
	AllowWebSocket      bool      `json:"allow_websocket"`
	PolicyRevision      uint64    `json:"policy_revision"`
	PreviewHost         string    `json:"preview_host"`
	CreatedAt           time.Time `json:"created_at"`
	ExpiresAt           time.Time `json:"expires_at"`
}

// IssuePreviewGrantRequest requests a cross-slot PreviewGrant inside a Ready
// Workspace (for example, letting a browser slot preview a coding dev server).
type IssuePreviewGrantRequest struct {
	SourceCapability Capability
	TargetCapability Capability
	TargetPort       int
	Protocol         string        // "http" (default) or "ws"
	AllowWebSocket   bool          // explicit opt-in for WebSocket/HMR upgrades
	CallerAccessMode AccessMode    // MUST be AccessModeControl (view callers are rejected)
	PolicyRevision   uint64        // monotonic policy revision for instant policy revocation
	TTL              time.Duration // optional, bounded to [10s..60m]
}

func generatePreviewIdentifiers(port int) (grantID, previewHost string, err error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("generate preview grant token: %w", err)
	}
	hexFull := hex.EncodeToString(raw[:])
	grantID = "prv-" + hexFull[:16]
	lease8 := hexFull[16:24]
	previewHost = fmt.Sprintf("p%d-%s.%s", port, lease8, PreviewBaseDomain)
	return grantID, previewHost, nil
}

// ValidatePreviewHost ensures a synthetic preview hostname matches
// p<port>-<8hex>.preview.sandbox.internal and rejects *.localhost / IP literals.
func ValidatePreviewHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	suffix := "." + PreviewBaseDomain
	if !strings.HasSuffix(h, suffix) {
		return false
	}
	label := strings.TrimSuffix(h, suffix)
	if !strings.HasPrefix(label, "p") || strings.Contains(label, ".") {
		return false
	}
	portStr, lease, ok := strings.Cut(label[1:], "-")
	if !ok || len(lease) != 8 || len(portStr) == 0 || len(portStr) > 5 {
		return false
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return false
		}
	}
	for i := 0; i < len(lease); i++ {
		c := lease[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// WithPreviewBroker attaches a cross-slot PreviewBroker to the Manager and
// automatically hooks BOTH dual-end slot revocation and active-connection
// idle-reaper protection into Manager.
func WithPreviewBroker(broker *PreviewBroker) ManagerOption {
	return func(m *Manager) {
		if broker == nil {
			return
		}
		m.previewBroker = broker
		WithSlotActivityProbe(broker.HasActiveSlot)(m)
		WithOnSlotRevoke(func(_ string, slotID string, slotGen uint64) {
			broker.RevokeSlot(slotID, slotGen)
		})(m)
	}
}

// IssuePreviewGrantForTenant validates tenant ownership, control-only privilege,
// live source & target Ready slots, reserved-port denylist, and mints a
// revocable cross-slot PreviewGrant registered in the Manager's PreviewBroker.
func (m *Manager) IssuePreviewGrantForTenant(ctx context.Context, tenantID, workspaceID string, req IssuePreviewGrantRequest) (PreviewGrant, error) {
	if err := m.checkRecovered(); err != nil {
		return PreviewGrant{}, err
	}
	if m.previewBroker == nil {
		return PreviewGrant{}, ErrPreviewDisabled
	}
	if req.CallerAccessMode != AccessModeControl {
		return PreviewGrant{}, fmt.Errorf("%w: preview grants require control access mode", ErrPreviewDenied)
	}
	if IsReservedPreviewPort(req.TargetPort) {
		return PreviewGrant{}, fmt.Errorf("%w: port %d", ErrPreviewPortForbidden, req.TargetPort)
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "" {
		proto = PreviewProtocolHTTP
	}
	if proto != PreviewProtocolHTTP && proto != PreviewProtocolWS {
		return PreviewGrant{}, fmt.Errorf("%w: unsupported protocol %q (only http or ws allowed)", ErrPreviewDenied, req.Protocol)
	}
	allowWS := req.AllowWebSocket || proto == PreviewProtocolWS

	resolvedTenant, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return PreviewGrant{}, err
	}
	defer releaseOp()

	ws, err := m.SnapshotForTenant(resolvedTenant, workspaceID)
	if err != nil {
		return PreviewGrant{}, err
	}
	if ws.State != WorkspaceReady {
		return PreviewGrant{}, fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}

	srcSlot, ok := ws.Slots[req.SourceCapability]
	if !ok || srcSlot.State != SlotReady {
		return PreviewGrant{}, fmt.Errorf("%w: source capability %q is not ready", ErrPreviewDenied, req.SourceCapability)
	}
	dstSlot, ok := ws.Slots[req.TargetCapability]
	if !ok || dstSlot.State != SlotReady {
		return PreviewGrant{}, fmt.Errorf("%w: target capability %q is not ready", ErrPreviewDenied, req.TargetCapability)
	}
	if srcSlot.SlotID == dstSlot.SlotID {
		return PreviewGrant{}, fmt.Errorf("%w: source and target slots must differ", ErrPreviewDenied)
	}
	// Reject view-only target slots and view-only viewer source slots (while
	// allowing hardened browser CDP slots whose workspace mount is ro).
	if dstSlot.AccessMode == AccessModeView {
		return PreviewGrant{}, fmt.Errorf("%w: view-only target slots cannot serve cross-slot preview grants", ErrPreviewDenied)
	}
	if srcSpec, ok := m.Registry().Get(string(req.SourceCapability)); ok && srcSlot.AccessMode == AccessModeView && srcSpec.Adapter != AdapterCDP {
		return PreviewGrant{}, fmt.Errorf("%w: view-only viewer slot %q cannot request cross-slot preview grants", ErrPreviewDenied, req.SourceCapability)
	}

	if err := ctx.Err(); err != nil {
		return PreviewGrant{}, err
	}

	return m.previewBroker.IssueGrant(PreviewGrant{
		TenantID:            ws.TenantID,
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		SourceSlotID:        srcSlot.SlotID,
		SourceSlotGen:       srcSlot.SlotGeneration,
		TargetSlotID:        dstSlot.SlotID,
		TargetSlotGen:       dstSlot.SlotGeneration,
		TargetPort:          req.TargetPort,
		Protocol:            proto,
		AllowWebSocket:      allowWS,
		PolicyRevision:      req.PolicyRevision,
	}, req.TTL)
}

// RevokePreviewGrantForTenant revokes grantID after verifying tenant ownership.
func (m *Manager) RevokePreviewGrantForTenant(tenantID, grantID string) error {
	if m.previewBroker == nil {
		return ErrPreviewDisabled
	}
	return m.previewBroker.RevokeGrantForTenant(tenantID, grantID)
}
