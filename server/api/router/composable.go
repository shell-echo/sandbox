package router

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shell-echo/sandbox/blocks"
	"github.com/shell-echo/sandbox/capabilities"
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

// ScopedComposableGrantRevoker is optionally implemented by ComposableGrantAuthority
// backends to restrict view-only principals from revoking control-mode grants.
type ScopedComposableGrantRevoker interface {
	RevokeGrantScoped(grantID, tenantID string, onlyView bool) error
}

// ComposableUsageMeter exposes cursor-based export and compaction of durable
// infrastructure metering records to callers holding composable:metering (M3).
type ComposableUsageMeter interface {
	ReadAfter(afterSeq uint64, limit int) (records []ComposableUsageMeterRecord, nextSeq uint64, hasMore bool)
	AcknowledgeUpTo(ackSeq uint64) error
	Stats() ComposableUsageMeterStats
}

// ComposableUsageMeterRecord is the wire DTO for one sequenced usage fact.
type ComposableUsageMeterRecord struct {
	Seq                 uint64    `json:"seq"`
	RecordedAt          time.Time `json:"recorded_at"`
	EventID             string    `json:"event_id"`
	IdempotencyKey      string    `json:"idempotency_key"`
	TenantID            string    `json:"tenant_id"`
	PrincipalID         string    `json:"principal_id"`
	WorkspaceID         string    `json:"workspace_id"`
	WorkspaceGeneration uint64    `json:"workspace_generation"`
	WindowStart         time.Time `json:"window_start"`
	WindowEnd           time.Time `json:"window_end"`
	CPUCoreSeconds      float64   `json:"cpu_core_seconds"`
	MemoryGiBSeconds    float64   `json:"memory_gib_seconds"`
	GUISlotSeconds      float64   `json:"gui_slot_seconds"`
	StorageBytes        int64     `json:"storage_bytes"`
	EgressBytes         int64     `json:"egress_bytes"`
}

// ComposableUsageMeterStats summarizes metering queue health.
type ComposableUsageMeterStats struct {
	PendingEvents      int    `json:"pending_events"`
	LastSeq            uint64 `json:"last_seq"`
	AckedSeq           uint64 `json:"acked_seq"`
	RetainedDedupeKeys int    `json:"retained_dedupe_keys"`
	StoreHealthy       bool   `json:"store_healthy"`
}

// ComposableDeps wires the Local Composable API routes.
type ComposableDeps struct {
	Manager            *composable.Manager
	Grants             ComposableGrantAuthority        // optional: nil when Web Gateway is disabled
	Live               ComposableLiveAuthority         // optional: nil when Local Live Authority is disabled
	Recordings         ComposableRecordingService      // optional: nil when slot recording is disabled
	Metering           ComposableUsageMeter            // optional: nil when composable.metering is disabled
	Hibernation        ComposableHibernationService    // optional: nil when composable.hibernation is disabled
	Erasure            ComposableErasureService        // optional: nil when composable.erasure is disabled
	ReloadCapabilities func(ctx context.Context) error // optional: reloads plugins_dir into Manager atomically
}

// --- Public Local DTOs (never expose Docker IDs, host paths, physical volumes,
// socket paths, network IDs, or credentials) ---

type capabilitySummaryDTO struct {
	ID                   string                         `json:"id"`
	Version              string                         `json:"version,omitempty"`
	Category             string                         `json:"category,omitempty"`
	Tags                 []string                       `json:"tags,omitempty"`
	Source               string                         `json:"source,omitempty"`
	Adapter              string                         `json:"adapter"`
	Description          string                         `json:"description,omitempty"`
	WorkspaceMountMode   string                         `json:"workspace_mount_mode"`
	SupportedAccessModes []string                       `json:"supported_access_modes,omitempty"`
	DefaultAccessMode    string                         `json:"default_access_mode,omitempty"`
	WebAccessible        bool                           `json:"web_accessible"`
	CompositeProvides    []string                       `json:"composite_provides,omitempty"`
	ObservationFeatures  composable.ObservationFeatures `json:"observation_features"`
}

type createComposableWorkspaceRequest struct {
	ID               string   `json:"id"`
	Capabilities     []string `json:"capabilities"`
	NetworkPolicyRef string   `json:"network_policy_ref,omitempty"`
}

type attachComposableSlotRequest struct {
	Capability         string  `json:"capability"`
	AccessMode         string  `json:"access_mode,omitempty"`
	ExpectedGeneration *uint64 `json:"expected_generation,omitempty"`
}

type issueGrantRequestDTO struct {
	AccessMode string `json:"access_mode,omitempty"`
	AutoAttach bool   `json:"auto_attach,omitempty"`
}

type ensureCapabilityRequestDTO struct {
	AccessMode         string  `json:"access_mode,omitempty"`
	ExpectedGeneration *uint64 `json:"expected_generation,omitempty"`
}

type ensureCapabilityResponseDTO struct {
	WorkspaceID         string            `json:"workspace_id"`
	WorkspaceGeneration uint64            `json:"workspace_generation"`
	RequestedCapability string            `json:"requested_capability"`
	ProvidedBy          string            `json:"provided_by"`
	Reused              bool              `json:"reused"`
	Slot                composableSlotDTO `json:"slot"`
}

type workspaceExecRequestDTO struct {
	Capability         string            `json:"capability,omitempty"`
	Command            string            `json:"command"`
	Cwd                string            `json:"cwd,omitempty"`
	Env                map[string]string `json:"env,omitempty"`
	TimeoutSeconds     int               `json:"timeout_seconds,omitempty"`
	ExpectedGeneration *uint64           `json:"expected_generation,omitempty"`
}

type createWorkspaceCodeContextRequestDTO struct {
	Capability         string            `json:"capability,omitempty"`
	Language           string            `json:"language,omitempty"`
	Cwd                string            `json:"cwd,omitempty"`
	Env                map[string]string `json:"env,omitempty"`
	ExpectedGeneration *uint64           `json:"expected_generation,omitempty"`
}

type workspaceExecResponseDTO struct {
	WorkspaceID         string              `json:"workspace_id"`
	WorkspaceGeneration uint64              `json:"workspace_generation"`
	Capability          string              `json:"capability"`
	ProvidedBy          string              `json:"provided_by"`
	SlotID              string              `json:"slot_id"`
	AutoAttached        bool                `json:"auto_attached"`
	Result              instance.ExecResult `json:"result"`
}

type composableSlotDTO struct {
	Capability     string    `json:"capability"`
	SlotID         string    `json:"slot_id"`
	SlotGeneration uint64    `json:"slot_generation,omitempty"`
	AccessMode     string    `json:"access_mode,omitempty"`
	State          string    `json:"state"`
	WebAccessible  bool      `json:"web_accessible"`
	CreatedAt      time.Time `json:"created_at"`
}

type composableWorkspaceDTO struct {
	ID               string              `json:"id"`
	Generation       uint64              `json:"generation"`
	State            string              `json:"state"`
	NetworkPolicyRef string              `json:"network_policy_ref,omitempty"`
	Slots            []composableSlotDTO `json:"slots"`
	CreatedAt        time.Time           `json:"created_at"`
	UpdatedAt        time.Time           `json:"updated_at"`
}

type issueGrantResponseDTO struct {
	GrantID    string    `json:"grant_id"`
	GrantToken string    `json:"grant_token"`
	Origin     string    `json:"origin"`
	RedeemURL  string    `json:"redeem_url"`
	AccessMode string    `json:"access_mode"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type createComposableSnapshotRequest struct {
	Name               string  `json:"name,omitempty"`
	Description        string  `json:"description,omitempty"`
	ExpectedGeneration *uint64 `json:"expected_generation,omitempty"`
}

type restoreComposableSnapshotRequest struct {
	ExpectedGeneration *uint64 `json:"expected_generation,omitempty"`
}

type composableSnapshotDTO struct {
	SnapshotID          string    `json:"snapshot_id"`
	WorkspaceID         string    `json:"workspace_id"`
	WorkspaceGeneration uint64    `json:"workspace_generation"`
	Name                string    `json:"name,omitempty"`
	Description         string    `json:"description,omitempty"`
	SHA256              string    `json:"sha256"`
	ArchiveBytes        int64     `json:"archive_bytes"`
	ExpandedBytes       int64     `json:"expanded_bytes"`
	EntryCount          int       `json:"entry_count"`
	CreatedAt           time.Time `json:"created_at"`
}

type composableHandler struct {
	manager            *composable.Manager
	grants             ComposableGrantAuthority
	live               ComposableLiveAuthority
	recordings         ComposableRecordingService
	metering           ComposableUsageMeter
	hibernation        ComposableHibernationService
	erasure            ComposableErasureService
	reloadCapabilities func(ctx context.Context) error
}

func (h composableHandler) capabilitySummaries() []capabilitySummaryDTO {
	enabled := h.manager.Registry().ListEnabled()
	out := make([]capabilitySummaryDTO, 0, len(enabled))
	for _, spec := range enabled {
		modes := make([]string, 0, len(spec.SupportedAccessModes))
		for _, m := range spec.SupportedAccessModes {
			modes = append(modes, string(m))
		}
		out = append(out, capabilitySummaryDTO{
			ID:                   spec.ID,
			Version:              spec.Version,
			Category:             string(spec.Category),
			Tags:                 append([]string(nil), spec.Tags...),
			Source:               string(spec.Source),
			Adapter:              string(spec.Adapter),
			Description:          spec.Description,
			WorkspaceMountMode:   string(spec.WorkspaceMountMode),
			SupportedAccessModes: modes,
			DefaultAccessMode:    string(spec.DefaultAccessMode),
			WebAccessible:        spec.Adapter.IsWeb() && h.grants != nil,
			CompositeProvides:    append([]string(nil), spec.CompositeProvides...),
			ObservationFeatures:  h.manager.ObservationFeaturesForSpec(spec),
		})
	}
	return out
}

func (h composableHandler) listCapabilities(c *gonic.Context) {
	if _, ok := middleware.PrincipalFromContext(c); !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	c.Resp(h.capabilitySummaries())
}

func (h composableHandler) listNetworkPolicies(c *gonic.Context) {
	if _, ok := middleware.PrincipalFromContext(c); !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	c.Resp(h.manager.ListNetworkPolicies())
}

func (h composableHandler) workspaceEgressEvents(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	limit := 64
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 64 {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("limit must be between 1 and 64")))
			return
		}
		limit = v
	}
	events, err := h.manager.ListWorkspaceEgressEventsForTenant(principal.TenantID, c.Param("id"), limit)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(events)
}

func (h composableHandler) reloadCapabilitiesHandler(c *gonic.Context) {
	if _, ok := middleware.PrincipalFromContext(c); !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.reloadCapabilities == nil {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(errors.New("capability hot reload is not configured")))
		return
	}
	if err := h.reloadCapabilities(c.Request.Context()); err != nil {
		// Never leak host filesystem paths or raw OS errors to HTTP callers.
		slog.Warn("composable capability reload rejected; keeping previous registry", "error", err)
		if errors.Is(err, composable.ErrInvalidRegistry) ||
			errors.Is(err, composable.ErrPolicyCeilingExceeds) ||
			errors.Is(err, composable.ErrUnknownCapability) ||
			errors.Is(err, capabilities.ErrInvalidCatalog) ||
			errors.Is(err, capabilities.ErrInvalidManifest) ||
			errors.Is(err, blocks.ErrInvalidRegistry) ||
			errors.Is(err, blocks.ErrInvalidManifest) {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("capability reload rejected by validation or runtime policy; previous registry preserved")))
			return
		}
		c.Resp(internal.ErrSystem.Wrap(errors.New("capability reload failed; previous registry preserved")))
		return
	}
	c.Resp(map[string]any{
		"reloaded":     true,
		"capabilities": h.capabilitySummaries(),
	})
}

func (h composableHandler) readMeteringEvents(c *gonic.Context) {
	p, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if !p.HasScope(middleware.ScopeComposableMetering) {
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{"code": "forbidden", "message": "caller lacks composable:metering scope"})
		return
	}
	if h.metering == nil {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(errors.New("composable metering is not enabled")))
		return
	}
	var afterSeq uint64
	if raw := strings.TrimSpace(c.Query("after_seq")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("after_seq must be an unsigned integer")))
			return
		}
		afterSeq = v
	}
	limit := 200
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 1000 {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("limit must be between 1 and 1000")))
			return
		}
		limit = v
	}
	recs, nextSeq, hasMore := h.metering.ReadAfter(afterSeq, limit)
	c.Resp(map[string]any{
		"records":  recs,
		"next_seq": nextSeq,
		"has_more": hasMore,
		"stats":    h.metering.Stats(),
	})
}

func (h composableHandler) ackMeteringEvents(c *gonic.Context) {
	p, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if !p.HasScope(middleware.ScopeComposableMetering) {
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{"code": "forbidden", "message": "caller lacks composable:metering scope"})
		return
	}
	if h.metering == nil {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(errors.New("composable metering is not enabled")))
		return
	}
	var body struct {
		AckSeq uint64 `json:"ack_seq"`
	}
	dec := json.NewDecoder(io.LimitReader(c.Request.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("invalid metering ack body")))
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("unexpected trailing JSON data")))
		return
	}
	if body.AckSeq == 0 {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("ack_seq must be positive")))
		return
	}
	if err := h.metering.AcknowledgeUpTo(body.AckSeq); err != nil {
		c.Resp(internal.ErrSystem.Wrap(errors.New("failed to acknowledge metering events")))
		return
	}
	c.Resp(map[string]any{
		"acknowledged": true,
		"stats":        h.metering.Stats(),
	})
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
	// NetworkPolicyRef may only reference an operator-preconfigured policy in config.toml.
	ws, err := h.manager.CreateWorkspace(c.Request.Context(), composable.WorkspaceSpec{
		ID:               req.ID,
		OwnerSubject:     principal.Subject,
		TenantID:         principal.TenantID,
		Capabilities:     caps,
		NetworkPolicyRef: strings.TrimSpace(req.NetworkPolicyRef),
	})
	if err != nil {
		if errors.Is(err, composable.ErrNetworkPolicyUnsupported) {
			c.AbortWithStatusJSON(http.StatusUnprocessableEntity, map[string]any{
				"code":    "network_policy_unsupported",
				"message": err.Error(),
			})
			return
		}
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
	slot, err := h.manager.AttachSlotWithAccessMode(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(req.Capability),
		composable.AccessMode(req.AccessMode),
	)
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

func (h composableHandler) captureSlotFrame(c *gonic.Context) {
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
	opts, parseErr := parseFrameCaptureQuery(c, expectedGen)
	if parseErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(parseErr))
		return
	}

	frame, err := h.manager.CaptureSlotFrameForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		composable.Capability(c.Param("slot")),
		opts,
	)
	if err != nil {
		var rlErr *composable.FrameRateLimitError
		switch {
		case errors.As(err, &rlErr):
			retrySec := int((rlErr.RetryAfter + time.Second - 1) / time.Second)
			if retrySec < 1 {
				retrySec = 1
			}
			c.Header("Retry-After", strconv.Itoa(retrySec))
			c.Header("Cache-Control", "no-store, private")
			c.AbortWithStatusJSON(http.StatusTooManyRequests, map[string]any{
				"code":    "frame_rate_limited",
				"message": "frame capture rate or concurrency limit exceeded",
			})
			return
		case errors.Is(err, composable.ErrSlotNotObservable):
			c.AbortWithStatusJSON(http.StatusUnprocessableEntity, map[string]any{
				"code":    "slot_not_observable",
				"message": "slot capability does not expose a graphical display surface",
			})
			return
		case errors.Is(err, composable.ErrFrameTooLarge):
			c.AbortWithStatusJSON(http.StatusUnprocessableEntity, map[string]any{
				"code":    "frame_too_large",
				"message": "captured frame exceeds maximum permitted byte size; reduce max_width or use format=webp",
			})
			return
		case errors.Is(err, composable.ErrFrameTargetNotFound):
			c.AbortWithStatusJSON(http.StatusNotFound, map[string]any{
				"code":    "frame_target_not_found",
				"message": "requested browser page target was not found",
			})
			return
		case errors.Is(err, composable.ErrFrameSurfaceUnavailable):
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
				"code":    "frame_surface_unavailable",
				"message": "slot graphical display or browser page is not active",
			})
			return
		case errors.Is(err, composable.ErrFrameCaptureUnsupported):
			c.Resp(internal.ErrInstanceUnsupported.Wrap(err))
			return
		default:
			c.Resp(mapComposableError(err))
			return
		}
	}

	c.Header("Cache-Control", "no-store, private")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("ETag", frame.ETag)
	c.Header("X-Sandbox-Generation", strconv.FormatUint(frame.WorkspaceGeneration, 10))
	c.Header("X-Sandbox-Slot-Generation", strconv.FormatUint(frame.SlotGeneration, 10))
	c.Header("X-Sandbox-Frame-Seq", strconv.FormatUint(frame.FrameSeq, 10))
	c.Header("X-Sandbox-Captured-At", frame.CapturedAt.UTC().Format(time.RFC3339))
	if frame.Surface != "" {
		c.Header("X-Sandbox-Frame-Surface", frame.Surface)
	}
	if frame.Width > 0 {
		c.Header("X-Sandbox-Frame-Width", strconv.Itoa(frame.Width))
	}
	if frame.Height > 0 {
		c.Header("X-Sandbox-Frame-Height", strconv.Itoa(frame.Height))
	}
	if frame.TargetID != "" {
		c.Header("X-Sandbox-Target-ID", frame.TargetID)
	}
	if frame.NotModified {
		c.Status(http.StatusNotModified)
		return
	}
	c.Data(http.StatusOK, frame.ContentType, frame.Data)
}

func parseFrameCaptureQuery(c *gonic.Context, expectedWSGen uint64) (composable.CaptureFrameOptions, error) {
	opts := composable.CaptureFrameOptions{
		ExpectedWorkspaceGeneration: expectedWSGen,
		IfNoneMatch:                 c.Request.Header.Get("If-None-Match"),
	}
	if c.Request.URL.RawQuery != "" {
		q, err := url.ParseQuery(c.Request.URL.RawQuery)
		if err != nil {
			return opts, errors.New("malformed query string")
		}
		for key, vals := range q {
			switch key {
			case "expected_generation":
				// Already strictly parsed and checked by parseExpectedGeneration.
			case "expected_slot_generation":
				var expected uint64
				for _, raw := range vals {
					parsed, pErr := parseGenerationToken(strings.TrimSpace(raw), false)
					if pErr != nil {
						return opts, errors.New("expected_slot_generation must be a positive integer")
					}
					if expected != 0 && expected != parsed {
						return opts, errors.New("conflicting expected_slot_generation values")
					}
					expected = parsed
				}
				opts.ExpectedSlotGeneration = expected
			case "max_width":
				var width int
				for _, raw := range vals {
					parsed, pErr := strconv.Atoi(strings.TrimSpace(raw))
					if pErr != nil || parsed < composable.MinFrameMaxWidth || parsed > composable.HardFrameMaxWidth {
						return opts, fmt.Errorf("max_width must be an integer between %d and %d", composable.MinFrameMaxWidth, composable.HardFrameMaxWidth)
					}
					if width != 0 && width != parsed {
						return opts, errors.New("conflicting max_width values")
					}
					width = parsed
				}
				opts.MaxWidth = width
			case "format":
				var format string
				for _, raw := range vals {
					v := strings.ToLower(strings.TrimSpace(raw))
					if v != composable.FrameFormatPNG && v != composable.FrameFormatWebP {
						return opts, fmt.Errorf("unsupported format %q (must be png or webp)", raw)
					}
					if format != "" && format != v {
						return opts, errors.New("conflicting format values")
					}
					format = v
				}
				opts.Format = format
			case "surface":
				var surface string
				for _, raw := range vals {
					v := strings.ToLower(strings.TrimSpace(raw))
					if v != composable.FrameSurfaceAuto && v != composable.FrameSurfaceDesktopDisplay && v != composable.FrameSurfaceBrowserPage {
						return opts, fmt.Errorf("unsupported surface %q (must be auto, desktop_display, or browser_page)", raw)
					}
					if surface != "" && surface != v {
						return opts, errors.New("conflicting surface values")
					}
					surface = v
				}
				opts.Surface = surface
			case "target_id":
				var targetID string
				for _, raw := range vals {
					v := strings.TrimSpace(raw)
					if v == "" {
						return opts, errors.New("target_id must be non-empty when specified")
					}
					if targetID != "" && targetID != v {
						return opts, errors.New("conflicting target_id values")
					}
					targetID = v
				}
				opts.TargetID = targetID
			default:
				return opts, fmt.Errorf("unknown query parameter %q", key)
			}
		}
	}
	if opts.Format == "" {
		accept := strings.ToLower(c.Request.Header.Get("Accept"))
		if strings.Contains(accept, "image/webp") && !strings.Contains(accept, "image/png") {
			opts.Format = composable.FrameFormatWebP
		} else {
			opts.Format = composable.FrameFormatPNG
		}
	}
	return opts, nil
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
	expectedGen, genErr := parseExpectedGeneration(c, nil)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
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
	grantReq, reqErr := decodeOptionalIssueGrantRequest(c)
	if reqErr != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(reqErr, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(reqErr))
		return
	}

	canGrantControl := principal.HasScope(middleware.ScopeComposableGrt)
	slot, exists := ws.Slots[slotCap]
	slotReady := exists && slot.State == composable.SlotReady

	requestedMode := composable.AccessMode(strings.TrimSpace(grantReq.AccessMode))
	if requestedMode == "" {
		if !canGrantControl {
			requestedMode = composable.AccessModeView
		} else if slotReady && slot.AccessMode.IsValid() {
			requestedMode = slot.AccessMode
		} else {
			requestedMode = spec.DefaultAccessMode
		}
	}
	if !requestedMode.IsValid() {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(fmt.Errorf("invalid access_mode %q (must be view or control)", requestedMode)))
		return
	}
	if requestedMode == composable.AccessModeControl && !canGrantControl {
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
			"code":    "forbidden",
			"message": "caller lacks composable:grant scope required for access_mode=control",
		})
		return
	}
	if !spec.SupportsAccessMode(requestedMode) {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(fmt.Errorf("capability %q does not support access_mode %q", spec.ID, requestedMode)))
		return
	}

	if !slotReady {
		autoAttach := grantReq.AutoAttach || c.Query("auto_attach") == "true"
		if !autoAttach {
			c.Resp(mapComposableError(composable.ErrSlotMissing))
			return
		}
		if !principal.HasScope(middleware.ScopeComposableRW) {
			c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
				"code":    "forbidden",
				"message": "caller lacks composable:rw scope required for auto_attach",
			})
			return
		}
		attached, attachErr := h.manager.AttachSlotWithAccessMode(
			c.Request.Context(),
			principal.TenantID,
			ws.ID,
			ws.Generation,
			slotCap,
			requestedMode,
		)
		if attachErr != nil {
			c.Resp(mapComposableError(attachErr))
			return
		}
		// Refresh workspace snapshot so lazily opened SessionID is up to date.
		refreshed, snapErr := h.manager.SnapshotForTenant(principal.TenantID, ws.ID)
		if snapErr != nil {
			c.Resp(mapComposableError(snapErr))
			return
		}
		ws = refreshed
		slot = attached
	}

	slotMode := slot.AccessMode
	if !slotMode.IsValid() {
		slotMode = composable.AccessModeControl
	}
	if slotMode == composable.AccessModeView && requestedMode == composable.AccessModeControl {
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
			"code":    "forbidden",
			"message": "cannot issue control grant for a read-only view slot",
		})
		return
	}
	if requestedMode == composable.AccessModeView && spec.ViewPolicy.RequireReadOnlyMount && slotMode != composable.AccessModeView {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(fmt.Errorf("capability %q requires attaching slot with access_mode=view before issuing a read-only view grant", spec.ID)))
		return
	}

	grantedScope := middleware.ScopeComposableGrt
	if requestedMode == composable.AccessModeView && !canGrantControl {
		grantedScope = middleware.ScopeComposableGrtView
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
		AccessMode:     requestedMode,
		ViewPolicy:     spec.ViewPolicy.Clone(),
		AllowedScope:   grantedScope,
	})
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	h.manager.TouchSlotActivity(ws.TenantID, ws.ID, slotCap)
	c.Resp(issueGrantResponseDTO{
		GrantID:    issued.GrantID,
		GrantToken: issued.Token,
		Origin:     issued.Origin,
		RedeemURL:  issued.RedeemURL,
		AccessMode: string(issued.AccessMode),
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
	onlyView := !principal.HasScope(middleware.ScopeComposableGrt)
	var err error
	if scoped, ok := h.grants.(ScopedComposableGrantRevoker); ok {
		err = scoped.RevokeGrantScoped(grantID, principal.TenantID, onlyView)
	} else if onlyView {
		c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
			"code":    "forbidden",
			"message": "caller lacks composable:grant scope",
		})
		return
	} else {
		err = h.grants.RevokeGrant(grantID, principal.TenantID)
	}
	if err != nil {
		if errors.Is(err, gateway.ErrForbiddenOrigin) {
			c.AbortWithStatusJSON(http.StatusForbidden, map[string]any{
				"code":    "forbidden",
				"message": "view-only caller cannot revoke a control grant",
			})
			return
		}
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
		case "access_mode":
			var rawVal json.RawMessage
			if err := dec.Decode(&rawVal); err != nil {
				return out, errors.New("access_mode must be a string")
			}
			trimmed := strings.TrimSpace(string(rawVal))
			if trimmed == "" || trimmed == "null" {
				return out, errors.New("access_mode must be \"view\" or \"control\", not null")
			}
			var modeVal string
			if err := json.Unmarshal(rawVal, &modeVal); err != nil {
				return out, errors.New("access_mode must be a string")
			}
			modeVal = strings.TrimSpace(modeVal)
			if modeVal == "" {
				return out, errors.New("access_mode must be \"view\" or \"control\"")
			}
			out.AccessMode = modeVal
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

// decodeOptionalIssueGrantRequest parses an optional JSON body on Grant
// issuance (empty body remains valid for backwards compatibility; non-empty
// bodies strictly reject duplicate keys, unknown fields, and null access_mode).
func decodeOptionalIssueGrantRequest(c *gonic.Context) (issueGrantRequestDTO, error) {
	var out issueGrantRequestDTO
	if c.Request.Body == nil {
		return out, nil
	}
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return out, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return out, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return out, errors.New("request body must be a JSON object")
	}
	seen := make(map[string]struct{}, 1)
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
		case "access_mode":
			var rawVal json.RawMessage
			if err := dec.Decode(&rawVal); err != nil {
				return out, errors.New("access_mode must be a string")
			}
			trimmed := strings.TrimSpace(string(rawVal))
			if trimmed == "" || trimmed == "null" {
				return out, errors.New("access_mode must be \"view\" or \"control\", not null")
			}
			var modeVal string
			if err := json.Unmarshal(rawVal, &modeVal); err != nil {
				return out, errors.New("access_mode must be a string")
			}
			modeVal = strings.TrimSpace(modeVal)
			if modeVal == "" {
				return out, errors.New("access_mode must be \"view\" or \"control\"")
			}
			out.AccessMode = modeVal
		case "auto_attach":
			var rawVal json.RawMessage
			if err := dec.Decode(&rawVal); err != nil {
				return out, errors.New("auto_attach must be a boolean")
			}
			trimmed := strings.TrimSpace(string(rawVal))
			if trimmed == "" || trimmed == "null" {
				return out, errors.New("auto_attach must be a boolean, not null")
			}
			var bVal bool
			if err := json.Unmarshal(rawVal, &bVal); err != nil {
				return out, errors.New("auto_attach must be a boolean")
			}
			out.AutoAttach = bVal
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
		ID:               ws.ID,
		Generation:       ws.Generation,
		State:            string(ws.State),
		NetworkPolicyRef: ws.NetworkPolicyRef,
		Slots:            slots,
		CreatedAt:        ws.CreatedAt,
		UpdatedAt:        ws.UpdatedAt,
	}
}

func (h composableHandler) toSlotDTO(s composable.Slot) composableSlotDTO {
	webAccessible := false
	if spec, ok := h.manager.Registry().Get(string(s.Capability)); ok {
		webAccessible = spec.Enabled && spec.Adapter.IsWeb() && h.grants != nil
	}
	return composableSlotDTO{
		Capability:     string(s.Capability),
		SlotID:         s.SlotID,
		SlotGeneration: s.SlotGeneration,
		AccessMode:     string(s.AccessMode),
		State:          string(s.State),
		WebAccessible:  webAccessible,
		CreatedAt:      s.CreatedAt,
	}
}

func decodeOptionalJSON(c *gonic.Context, dst any) error {
	if c.Request == nil || c.Request.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("request body must contain a single JSON object")
		}
		return err
	}
	return nil
}

func (h composableHandler) createSnapshot(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	var req createComposableSnapshotRequest
	if err := decodeOptionalJSON(c, &req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	expectedGen, err := parseExpectedGeneration(c, req.ExpectedGeneration)
	if err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	snap, err := h.manager.CreateSnapshotForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		req.Name,
		req.Description,
	)
	if err != nil {
		if errors.Is(err, composable.ErrSnapshotUnsupported) {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
				"code":    "snapshots_unavailable",
				"message": "workspace snapshots are not supported by the active storage backend",
			})
			return
		}
		c.Resp(mapComposableError(err))
		return
	}
	if snap.WorkspaceGeneration > 0 {
		c.Header("ETag", fmt.Sprintf("\"%d\"", snap.WorkspaceGeneration))
	}
	c.Resp(toSnapshotDTO(snap))
}

func (h composableHandler) workspaceChanges(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	wsID := strings.TrimSpace(c.Param("id"))
	baselineID := strings.TrimSpace(c.Query("baseline_snapshot_id"))
	changes, err := h.manager.WorkspaceChangesForTenant(c.Request.Context(), principal.TenantID, wsID, baselineID)
	if err != nil {
		if errors.Is(err, composable.ErrSnapshotUnsupported) {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
				"code":    "snapshots_unavailable",
				"message": "workspace changes inspection is not supported by the active storage backend",
			})
			return
		}
		c.Resp(mapComposableError(err))
		return
	}
	c.Header("ETag", fmt.Sprintf(`"%d"`, changes.WorkspaceGeneration))
	c.Resp(changes)
}

func (h composableHandler) listWorkspaceSnapshots(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	list, err := h.manager.ListSnapshotsForTenant(principal.TenantID, c.Param("id"))
	if err != nil {
		if errors.Is(err, composable.ErrSnapshotUnsupported) {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
				"code":    "snapshots_unavailable",
				"message": "workspace snapshots are not supported by the active storage backend",
			})
			return
		}
		c.Resp(mapComposableError(err))
		return
	}
	out := make([]composableSnapshotDTO, 0, len(list))
	for _, item := range list {
		out = append(out, toSnapshotDTO(item))
	}
	c.Resp(out)
}

func (h composableHandler) listTenantSnapshots(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	list, err := h.manager.ListSnapshotsForTenant(principal.TenantID, "")
	if err != nil {
		if errors.Is(err, composable.ErrSnapshotUnsupported) {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
				"code":    "snapshots_unavailable",
				"message": "workspace snapshots are not supported by the active storage backend",
			})
			return
		}
		c.Resp(mapComposableError(err))
		return
	}
	out := make([]composableSnapshotDTO, 0, len(list))
	for _, item := range list {
		out = append(out, toSnapshotDTO(item))
	}
	c.Resp(out)
}

func (h composableHandler) restoreSnapshot(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	var req restoreComposableSnapshotRequest
	if err := decodeOptionalJSON(c, &req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	expectedGen, err := parseExpectedGeneration(c, req.ExpectedGeneration)
	if err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	snap, err := h.manager.RestoreSnapshotForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		c.Param("snapshot_id"),
	)
	if err != nil {
		if errors.Is(err, composable.ErrSnapshotUnsupported) {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
				"code":    "snapshots_unavailable",
				"message": "workspace snapshots are not supported by the active storage backend",
			})
			return
		}
		c.Resp(mapComposableError(err))
		return
	}
	if snap.WorkspaceGeneration > 0 {
		c.Header("ETag", fmt.Sprintf("\"%d\"", snap.WorkspaceGeneration))
	}
	c.Resp(toSnapshotDTO(snap))
}

func (h composableHandler) deleteSnapshot(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	snapID := c.Param("snapshot_id")
	if err := h.manager.DeleteSnapshotForTenant(c.Request.Context(), principal.TenantID, snapID); err != nil {
		if errors.Is(err, composable.ErrSnapshotUnsupported) {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
				"code":    "snapshots_unavailable",
				"message": "workspace snapshots are not supported by the active storage backend",
			})
			return
		}
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(map[string]any{"snapshot_id": snapID, "deleted": true})
}

func toSnapshotDTO(s composable.WorkspaceSnapshot) composableSnapshotDTO {
	return composableSnapshotDTO{
		SnapshotID:          s.SnapshotID,
		WorkspaceID:         s.WorkspaceID,
		WorkspaceGeneration: s.WorkspaceGeneration,
		Name:                s.Name,
		Description:         s.Description,
		SHA256:              s.SHA256,
		ArchiveBytes:        s.ArchiveBytes,
		ExpandedBytes:       s.ExpandedBytes,
		EntryCount:          s.EntryCount,
		CreatedAt:           s.CreatedAt,
	}
}

func (h composableHandler) ensureCapability(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	var req ensureCapabilityRequestDTO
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
	res, err := h.manager.EnsureCapabilityForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(c.Param("capability")),
		composable.AccessMode(strings.TrimSpace(req.AccessMode)),
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Header("ETag", fmt.Sprintf("\"%d\"", res.WorkspaceGeneration))
	c.Resp(ensureCapabilityResponseDTO{
		WorkspaceID:         res.WorkspaceID,
		WorkspaceGeneration: res.WorkspaceGeneration,
		RequestedCapability: string(res.RequestedCapability),
		ProvidedBy:          string(res.ProvidedBy),
		Reused:              res.Reused,
		Slot:                h.toSlotDTO(res.Slot),
	})
}

func (h composableHandler) execInWorkspace(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	var req workspaceExecRequestDTO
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
	res, err := h.manager.ExecInWorkspaceForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(strings.TrimSpace(req.Capability)),
		instance.ExecRequest{
			Command:        req.Command,
			Cwd:            req.Cwd,
			Env:            req.Env,
			TimeoutSeconds: req.TimeoutSeconds,
		},
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Header("ETag", fmt.Sprintf("\"%d\"", res.WorkspaceGeneration))
	c.Resp(workspaceExecResponseDTO{
		WorkspaceID:         res.WorkspaceID,
		WorkspaceGeneration: res.WorkspaceGeneration,
		Capability:          string(res.Capability),
		ProvidedBy:          string(res.ProvidedBy),
		SlotID:              res.SlotID,
		AutoAttached:        res.AutoAttached,
		Result:              res.Result,
	})
}

func (h composableHandler) createWorkspaceCodeContext(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	var req createWorkspaceCodeContextRequestDTO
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
	info, err := h.manager.CreateWorkspaceCodeContextForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		expectedGen,
		composable.Capability(strings.TrimSpace(req.Capability)),
		instance.CodeContextSpec{
			Language: req.Language,
			Cwd:      req.Cwd,
			Env:      req.Env,
		},
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Header("ETag", fmt.Sprintf("\"%d\"", info.WorkspaceGeneration))
	c.Resp(info)
}

func (h composableHandler) listWorkspaceCodeContexts(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	list, err := h.manager.ListWorkspaceCodeContextsForTenant(principal.TenantID, c.Param("id"))
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(list)
}

func (h composableHandler) executeWorkspaceCode(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	var req instance.CodeExecuteRequest
	if err := decodeJSON(c, &req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	res, err := h.manager.ExecuteWorkspaceCodeForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		c.Param("context_id"),
		req,
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(res)
}

func (h composableHandler) resetWorkspaceCodeContext(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	info, err := h.manager.ResetWorkspaceCodeContextForTenant(
		c.Request.Context(),
		principal.TenantID,
		c.Param("id"),
		c.Param("context_id"),
	)
	if err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(info)
}

func (h composableHandler) deleteWorkspaceCodeContext(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	ctxID := c.Param("context_id")
	if err := h.manager.DeleteWorkspaceCodeContextForTenant(principal.TenantID, c.Param("id"), ctxID); err != nil {
		c.Resp(mapComposableError(err))
		return
	}
	c.Resp(map[string]any{"context_id": ctxID, "deleted": true})
}

const maxStrictComposableJSONFields = 64

// canonicalFoldKey maps s to its canonical unicode.SimpleFold representative so
// canonicalFoldKey(a) == canonicalFoldKey(b) iff strings.EqualFold(a, b),
// enabling O(1) map duplicate detection that matches Go's encoding/json matcher.
func canonicalFoldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < utf8.RuneSelf {
			if 'a' <= r && r <= 'z' {
				r -= 'a' - 'A'
			}
			b.WriteByte(byte(r))
			continue
		}
		minR := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < minR {
				minR = f
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}

// decodeStrictComposableJSON decodes a single JSON object rejecting unknown
// fields, duplicate top-level keys, excessive top-level keys, and explicit
// null/blank access_mode or null expected_generation.
func decodeStrictComposableJSON(c *gonic.Context, dst any, optional bool) error {
	if c.Request.Body == nil {
		if optional {
			return nil
		}
		return errors.New("request body is required")
	}
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if optional {
			return nil
		}
		return errors.New("request body is required")
	}
	// First pass: verify single JSON object, no duplicate top-level keys, and
	// no explicit null expected_generation.
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("request body must be a JSON object")
	}
	seen := make(map[string]struct{}, 8)
	for dec.More() {
		if len(seen) >= maxStrictComposableJSONFields {
			return fmt.Errorf("too many JSON fields (max %d)", maxStrictComposableJSONFields)
		}
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("expected JSON object key")
		}
		// Use O(1) canonical unicode.SimpleFold key matching so duplicate
		// aliases and strict field checks stay O(n) and match encoding/json.
		foldKey := canonicalFoldKey(key)
		if _, dup := seen[foldKey]; dup {
			return fmt.Errorf("duplicate JSON field %q", key)
		}
		seen[foldKey] = struct{}{}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return err
		}
		if (foldKey == "EXPECTED_GENERATION" || foldKey == "EXPECTED_WORKSPACE_GENERATION" || foldKey == "EXPECTED_SLOT_GENERATION") && bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
			return fmt.Errorf("%s must be a positive integer, not null", key)
		}
		if foldKey == "ACCESS_MODE" {
			trimmedVal := bytes.TrimSpace(val)
			if len(trimmedVal) == 0 || bytes.Equal(trimmedVal, []byte("null")) {
				return errors.New(`access_mode must be "view" or "control", not null`)
			}
			var modeVal string
			if err := json.Unmarshal(trimmedVal, &modeVal); err != nil {
				return errors.New("access_mode must be a string")
			}
			if strings.TrimSpace(modeVal) == "" {
				return errors.New(`access_mode must be "view" or "control"`)
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return errors.New("malformed JSON object")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON content")
	}

	strict := json.NewDecoder(bytes.NewReader(trimmed))
	strict.DisallowUnknownFields()
	return strict.Decode(dst)
}

func mapComposableError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return internal.ErrPayloadTooLarge.Wrap(err)
	}
	switch {
	case errors.Is(err, composable.ErrSlotExecUnsupported),
		errors.Is(err, composable.ErrWorkspaceCodeUnsupported),
		errors.Is(err, instance.ErrExecUnsupported),
		errors.Is(err, instance.ErrFileTransferUnsupported):
		return internal.ErrInstanceUnsupported.Wrap(err)
	case errors.Is(err, instance.ErrFileNotFound):
		return internal.ErrFileNotFound.Wrap(err)
	case errors.Is(err, instance.ErrFileIsDirectory):
		return internal.ErrFileIsDirectory.Wrap(err)
	case errors.Is(err, instance.ErrFilePermissionDenied):
		return internal.ErrFilePermissionDenied.Wrap(err)
	case errors.Is(err, instance.ErrFileSymlinkBlocked):
		return internal.ErrFileSymlinkBlocked.Wrap(err)
	case errors.Is(err, instance.ErrFileTooLarge):
		return internal.ErrPayloadTooLarge.Wrap(err)
	case errors.Is(err, instance.ErrFilePathInvalid),
		errors.Is(err, instance.ErrArchiveInvalid),
		errors.Is(err, instance.ErrInvalidSpec),
		errors.Is(err, composable.ErrInvalidWorkspace),
		errors.Is(err, composable.ErrUnknownCapability),
		errors.Is(err, composable.ErrCapabilityDisabled),
		errors.Is(err, workspace.ErrMultiSlotUnsupported):
		return internal.ErrInstanceInvalidSpec.Wrap(err)
	case errors.Is(err, composable.ErrWorkspaceMissing),
		errors.Is(err, composable.ErrSlotMissing),
		errors.Is(err, composable.ErrSnapshotMissing),
		errors.Is(err, instance.ErrNotFound),
		errors.Is(err, gateway.ErrGrantNotFound),
		errors.Is(err, gateway.ErrSlotUnavailable):
		return internal.ErrInstanceNotFound.Wrap(err)
	case errors.Is(err, composable.ErrWorkspaceExists),
		errors.Is(err, instance.ErrAlreadyExists):
		return internal.ErrInstanceAlreadyExists.Wrap(err)
	case errors.Is(err, composable.ErrWorkspaceBusy),
		errors.Is(err, composable.ErrStaleGeneration),
		errors.Is(err, composable.ErrAmbiguousProvider),
		errors.Is(err, instance.ErrInvalidTransition),
		errors.Is(err, instance.ErrWorkspaceBusy):
		return internal.ErrInstanceWorkspaceBusy.Wrap(err)
	case errors.Is(err, instance.ErrWorkspaceProtected),
		errors.Is(err, composable.ErrSnapshotCorrupted),
		errors.Is(err, composable.ErrSnapshotExpired),
		errors.Is(err, composable.ErrSnapshotProtected),
		errors.Is(err, composable.ErrRollbackUnauthorized):
		return internal.ErrInstanceWorkspaceProtected.Wrap(err)
	case errors.Is(err, composable.ErrCapacityExceeded),
		errors.Is(err, gateway.ErrGrantLimitExceed):
		return internal.ErrInstanceLimitExceeded.Wrap(err)
	default:
		return internal.ErrSystem.Wrap(err)
	}
}
