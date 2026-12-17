package router

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/gateway"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/storage/workspace"
)

// ComposableGrantAuthority is the minimal interface the Local Composable router
// uses to issue and revoke short-lived browser grants without exposing Gateway
// internals or UDS paths.
type ComposableGrantAuthority interface {
	IssueGrant(req gateway.IssueGrantRequest) (gateway.IssuedGrant, error)
	RevokeGrant(grantID, tenantID string) error
}

// ComposableDeps wires the Local Composable API routes.
type ComposableDeps struct {
	Manager *composable.Manager
	Grants  ComposableGrantAuthority // optional: nil when Web Gateway is disabled
}

// --- Public Local DTOs (never expose Docker IDs, host paths, physical volumes,
// socket paths, network IDs, or credentials) ---

type capabilitySummaryDTO struct {
	ID                 string   `json:"id"`
	Adapter            string   `json:"adapter"`
	Description        string   `json:"description,omitempty"`
	WorkspaceMountMode string   `json:"workspace_mount_mode"`
	WebAccessible      bool     `json:"web_accessible"`
	CompositeProvides  []string `json:"composite_provides,omitempty"`
}

type createComposableWorkspaceRequest struct {
	ID           string   `json:"id"`
	Capabilities []string `json:"capabilities"`
}

type attachComposableSlotRequest struct {
	Capability         string  `json:"capability"`
	ExpectedGeneration *uint64 `json:"expected_generation,omitempty"`
}

type composableSlotDTO struct {
	Capability    string    `json:"capability"`
	SlotID        string    `json:"slot_id"`
	State         string    `json:"state"`
	WebAccessible bool      `json:"web_accessible"`
	CreatedAt     time.Time `json:"created_at"`
}

type composableWorkspaceDTO struct {
	ID         string              `json:"id"`
	Generation uint64              `json:"generation"`
	State      string              `json:"state"`
	Slots      []composableSlotDTO `json:"slots"`
	CreatedAt  time.Time           `json:"created_at"`
	UpdatedAt  time.Time           `json:"updated_at"`
}

type issueGrantResponseDTO struct {
	GrantID    string    `json:"grant_id"`
	GrantToken string    `json:"grant_token"`
	Origin     string    `json:"origin"`
	RedeemURL  string    `json:"redeem_url"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type composableHandler struct {
	manager *composable.Manager
	grants  ComposableGrantAuthority
}

func (h composableHandler) listCapabilities(c *gonic.Context) {
	if _, ok := middleware.PrincipalFromContext(c); !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	enabled := h.manager.Registry().ListEnabled()
	out := make([]capabilitySummaryDTO, 0, len(enabled))
	for _, spec := range enabled {
		out = append(out, capabilitySummaryDTO{
			ID:                 spec.ID,
			Adapter:            string(spec.Adapter),
			Description:        spec.Description,
			WorkspaceMountMode: string(spec.WorkspaceMountMode),
			WebAccessible:      spec.Adapter.IsWeb() && h.grants != nil,
			CompositeProvides:  append([]string(nil), spec.CompositeProvides...),
		})
	}
	c.Resp(out)
}

func (h composableHandler) createWorkspace(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	var req createComposableWorkspaceRequest
	if err := decodeJSON(c, &req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	caps := make([]composable.Capability, 0, len(req.Capabilities))
	for _, capID := range req.Capabilities {
		caps = append(caps, composable.Capability(capID))
	}
	// OwnerSubject and TenantID are derived strictly from the authenticated Principal.
	ws, err := h.manager.CreateWorkspace(c.Request.Context(), composable.WorkspaceSpec{
		ID:           req.ID,
		OwnerSubject: principal.Subject,
		TenantID:     principal.TenantID,
		Capabilities: caps,
	})
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Header("ETag", fmt.Sprintf("\"%d\"", ws.Generation))
	c.Resp(h.toWorkspaceDTO(ws))
}

func (h composableHandler) listWorkspaces(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	list, err := h.manager.ListWorkspaces(principal.TenantID)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	out := make([]composableWorkspaceDTO, 0, len(list))
	for _, ws := range list {
		out = append(out, h.toWorkspaceDTO(ws))
	}
	c.Resp(out)
}

func (h composableHandler) inspectWorkspace(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	ws, err := h.manager.SnapshotForTenant(principal.TenantID, c.Param("id"))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Header("ETag", fmt.Sprintf("\"%d\"", ws.Generation))
	c.Resp(h.toWorkspaceDTO(ws))
}

func (h composableHandler) attachSlot(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	// Decode body strictly BEFORE entering Manager (rejecting duplicate JSON keys,
	// unknown fields, and explicit null expected_generation, P0-2, P1-04).
	req, err := decodeAttachSlotRequest(c)
	if err != nil {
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
	slot, err := h.manager.AttachSlotForTenant(c.Request.Context(), principal.TenantID, c.Param("id"), expectedGen, composable.Capability(req.Capability))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(h.toSlotDTO(slot))
}

func (h composableHandler) detachSlot(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, nil)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	wsID := c.Param("id")
	slotCap := c.Param("slot")
	if err := h.manager.DetachSlotForTenant(c.Request.Context(), principal.TenantID, wsID, expectedGen, composable.Capability(slotCap)); err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(map[string]string{"workspace_id": wsID, "capability": slotCap})
}

func (h composableHandler) issueGrant(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.grants == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{"code": "gateway_unavailable", "message": "web gateway is not enabled"})
		return
	}
	ws, err := h.manager.SnapshotForTenant(principal.TenantID, c.Param("id"))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	slotCap := composable.Capability(c.Param("slot"))
	spec, err := h.manager.Registry().GetEnabled(string(slotCap))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	if !spec.Adapter.IsWeb() {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("capability does not expose a web gateway surface")))
		return
	}
	slot, exists := ws.Slots[slotCap]
	if !exists || slot.State != composable.SlotReady {
		c.Resp(mapComposableError(composable.ErrSlotMissing))
		return
	}
	issued, err := h.grants.IssueGrant(gateway.IssueGrantRequest{
		Subject:        principal.Subject,
		TenantID:       principal.TenantID,
		WorkspaceID:    ws.ID,
		SessionID:      ws.SessionID,
		SlotID:         slot.SlotID,
		SlotGeneration: slot.SlotGeneration,
		CapabilityID:   spec.ID,
		AdapterKind:    spec.Adapter,
		AllowedScope:   middleware.ScopeComposableGrt,
	})
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(issueGrantResponseDTO{
		GrantID:    issued.GrantID,
		GrantToken: issued.Token,
		Origin:     issued.Origin,
		RedeemURL:  issued.RedeemURL,
		ExpiresAt:  issued.ExpiresAt,
	})
}

func (h composableHandler) revokeGrant(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.grants == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{"code": "gateway_unavailable", "message": "web gateway is not enabled"})
		return
	}
	grantID := c.Param("id")
	if err := h.grants.RevokeGrant(grantID, principal.TenantID); err != nil {
		if errors.Is(err, gateway.ErrGrantNotFound) {
			c.Resp(internal.ErrInstanceNotFound.Wrap(err))
			return
		}
		c.Resp(internal.ErrSystem.Wrap(err))
		return
	}
	c.Resp(map[string]string{"grant_id": grantID, "revoked": "true"})
}

func (h composableHandler) destroyWorkspace(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	expectedGen, genErr := parseExpectedGeneration(c, nil)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}
	wsID := c.Param("id")
	if err := h.manager.DestroyWorkspaceForTenant(c.Request.Context(), principal.TenantID, wsID, expectedGen); err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(map[string]string{"id": wsID})
}

// parseExpectedGeneration strictly validates ALL provided workspace generation
// preconditions across If-Match headers, expected_generation query parameters,
// and JSON body pointer field (P1-A, P1-04):
//   - Distinguishes omitted body field (nil) from explicit 0 (rejected).
//   - Checks every provided source independently and rejects conflicts.
//   - Requires balanced quotes when If-Match uses ETag quoting syntax.
func parseExpectedGeneration(c *gonic.Context, bodyGen *uint64) (uint64, error) {
	var (
		hasExpected bool
		expected    uint64
	)
	record := func(val uint64) error {
		if val == 0 {
			return errors.New("expected_generation / If-Match must be a positive integer")
		}
		if hasExpected && expected != val {
			return errors.New("conflicting expected_generation / If-Match values")
		}
		hasExpected = true
		expected = val
		return nil
	}

	if bodyGen != nil {
		if err := record(*bodyGen); err != nil {
			return 0, err
		}
	}

	for _, rawHdr := range c.Request.Header.Values("If-Match") {
		for _, part := range strings.Split(rawHdr, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				return 0, errors.New("empty If-Match header value")
			}
			val, err := parseGenerationToken(token, true)
			if err != nil {
				return 0, err
			}
			if err := record(val); err != nil {
				return 0, err
			}
		}
	}

	if c.Request.URL.RawQuery != "" {
		// P1-04: Strictly parse RawQuery with url.ParseQuery rather than URL.Query()
		// so malformed percent-encoding (%ZZ) or semicolons (;) fail closed instead
		// of silently dropping expected_generation!
		parsedQuery, qErr := url.ParseQuery(c.Request.URL.RawQuery)
		if qErr != nil {
			return 0, errors.New("malformed query string")
		}
		for _, rawQ := range parsedQuery["expected_generation"] {
			token := strings.TrimSpace(rawQ)
			val, err := parseGenerationToken(token, false)
			if err != nil {
				return 0, err
			}
			if err := record(val); err != nil {
				return 0, err
			}
		}
	}

	return expected, nil
}

// decodeAttachSlotRequest strictly parses the attach slot JSON object, rejecting
// duplicate keys, unknown fields, explicit null expected_generation, and trailing
// tokens (P1-04).
func decodeAttachSlotRequest(c *gonic.Context) (attachComposableSlotRequest, error) {
	var out attachComposableSlotRequest
	if c.Request.Body == nil {
		return out, errors.New("request body is required")
	}
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return out, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return out, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return out, errors.New("request body must be a JSON object")
	}

	seen := make(map[string]struct{}, 2)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return out, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return out, errors.New("expected JSON object key")
		}
		if _, dup := seen[key]; dup {
			return out, fmt.Errorf("duplicate JSON field %q", key)
		}
		seen[key] = struct{}{}

		switch key {
		case "capability":
			var capVal string
			if err := dec.Decode(&capVal); err != nil {
				return out, errors.New("capability must be a string")
			}
			out.Capability = capVal
		case "expected_generation":
			var rawVal json.RawMessage
			if err := dec.Decode(&rawVal); err != nil {
				return out, errors.New("invalid expected_generation value")
			}
			trimmed := strings.TrimSpace(string(rawVal))
			if trimmed == "" || trimmed == "null" {
				return out, errors.New("expected_generation must be a positive integer, not null")
			}
			gen, err := strconv.ParseUint(trimmed, 10, 64)
			if err != nil {
				return out, errors.New("expected_generation must be an unsigned integer")
			}
			out.ExpectedGeneration = &gen
		default:
			return out, fmt.Errorf("unknown JSON field %q", key)
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return out, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return out, errors.New("malformed JSON object")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return out, errors.New("unexpected trailing JSON content")
	}
	return out, nil
}

func parseGenerationToken(token string, allowBalancedQuotes bool) (uint64, error) {
	if token == "" {
		return 0, errors.New("expected_generation / If-Match must be a positive integer")
	}
	if strings.Contains(token, `"`) {
		if !allowBalancedQuotes || len(token) < 3 || token[0] != '"' || token[len(token)-1] != '"' {
			return 0, errors.New("malformed quoted If-Match header")
		}
		token = token[1 : len(token)-1]
		if strings.Contains(token, `"`) {
			return 0, errors.New("malformed quoted If-Match header")
		}
	}
	parsed, err := strconv.ParseUint(token, 10, 64)
	if err != nil || parsed == 0 {
		return 0, errors.New("expected_generation / If-Match must be a positive integer")
	}
	return parsed, nil
}

func (h composableHandler) toWorkspaceDTO(ws composable.WorkspaceState) composableWorkspaceDTO {
	slots := make([]composableSlotDTO, 0, len(ws.Slots))
	for _, s := range ws.Slots {
		slots = append(slots, h.toSlotDTO(s))
	}
	slices.SortFunc(slots, func(a, b composableSlotDTO) int { return strings.Compare(a.Capability, b.Capability) })
	return composableWorkspaceDTO{
		ID:         ws.ID,
		Generation: ws.Generation,
		State:      string(ws.State),
		Slots:      slots,
		CreatedAt:  ws.CreatedAt,
		UpdatedAt:  ws.UpdatedAt,
	}
}

func (h composableHandler) toSlotDTO(s composable.Slot) composableSlotDTO {
	webAccessible := false
	if spec, ok := h.manager.Registry().Get(string(s.Capability)); ok {
		webAccessible = spec.Enabled && spec.Adapter.IsWeb() && h.grants != nil
	}
	return composableSlotDTO{
		Capability:    string(s.Capability),
		SlotID:        s.SlotID,
		State:         string(s.State),
		WebAccessible: webAccessible,
		CreatedAt:     s.CreatedAt,
	}
}

func mapComposableError(err error) error {
	switch {
	case errors.Is(err, composable.ErrInvalidWorkspace),
		errors.Is(err, composable.ErrUnknownCapability),
		errors.Is(err, composable.ErrCapabilityDisabled),
		errors.Is(err, workspace.ErrMultiSlotUnsupported):
		return internal.ErrInstanceInvalidSpec.Wrap(err)
	case errors.Is(err, composable.ErrWorkspaceMissing),
		errors.Is(err, composable.ErrSlotMissing),
		errors.Is(err, gateway.ErrGrantNotFound):
		return internal.ErrInstanceNotFound.Wrap(err)
	case errors.Is(err, composable.ErrWorkspaceExists):
		return internal.ErrInstanceAlreadyExists.Wrap(err)
	case errors.Is(err, composable.ErrWorkspaceBusy),
		errors.Is(err, composable.ErrStaleGeneration),
		errors.Is(err, instance.ErrWorkspaceBusy):
		return internal.ErrInstanceWorkspaceBusy.Wrap(err)
	case errors.Is(err, instance.ErrWorkspaceProtected):
		return internal.ErrInstanceWorkspaceProtected.Wrap(err)
	case errors.Is(err, composable.ErrCapacityExceeded):
		return internal.ErrInstanceLimitExceeded.Wrap(err)
	default:
		return internal.ErrSystem.Wrap(err)
	}
}
