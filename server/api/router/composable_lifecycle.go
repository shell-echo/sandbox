package router

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

var (
	// ErrLifecycleUnsupported indicates hibernation or erasure is disabled.
	ErrLifecycleUnsupported = errors.New("lifecycle capability is not enabled")
	// ErrLifecycleNotFound indicates no matching workspace or lifecycle record exists.
	ErrLifecycleNotFound = errors.New("lifecycle resource not found")
	// ErrLifecycleInvalid indicates invalid caller input.
	ErrLifecycleInvalid = errors.New("invalid lifecycle request")
	// ErrLifecycleConflict indicates stale generation, busy lock, or invalid state transition.
	ErrLifecycleConflict = errors.New("lifecycle conflict or invalid transition")
	// ErrLifecycleProtected indicates snapshot verification, resume policy, KMS, or orphan verification failed.
	ErrLifecycleProtected = errors.New("lifecycle verification or policy protection failed")
)

// ComposableHibernationSnapshotDTO summarizes the verified archive bound to a
// hibernated workspace (zero host paths or raw storage URIs).
type ComposableHibernationSnapshotDTO struct {
	SnapshotID   string    `json:"snapshot_id"`
	SHA256       string    `json:"sha256"`
	ArchiveBytes int64     `json:"archive_bytes"`
	EntryCount   int       `json:"entry_count"`
	CreatedAt    time.Time `json:"created_at"`
}

// ComposableHibernationRecordDTO is the wire DTO for workspace hibernation state.
type ComposableHibernationRecordDTO struct {
	WorkspaceID           string                            `json:"workspace_id"`
	WorkspaceGeneration   uint64                            `json:"workspace_generation,omitempty"`
	HibernationGeneration uint64                            `json:"hibernation_generation"`
	State                 string                            `json:"state"`
	NetworkPolicyRef      string                            `json:"network_policy_ref,omitempty"`
	LastSnapshot          *ComposableHibernationSnapshotDTO `json:"last_snapshot,omitempty"`
	UpdatedAt             time.Time                         `json:"updated_at"`
}

// ComposableHibernationService is the focused optional port wired into the
// Local Composable router when [composable.hibernation] is enabled (ADR 0062).
type ComposableHibernationService interface {
	HibernateWorkspace(ctx context.Context, tenantID, workspaceID string, expectedWSGen uint64) (ComposableHibernationRecordDTO, error)
	HydrateWorkspace(ctx context.Context, tenantID, workspaceID string, expectedHibGen uint64) (ComposableHibernationRecordDTO, error)
	GetHibernationStatus(ctx context.Context, tenantID, workspaceID string) (ComposableHibernationRecordDTO, bool, error)
}

// ComposableErasureRequest is the authenticated request to erase a workspace.
type ComposableErasureRequest struct {
	TenantID           string
	WorkspaceID        string
	ExpectedGeneration uint64
	RequestedBy        string
	KMSKeyID           string
}

// ComposableErasureReceiptDTO is the verifiable SHA-256 compliance proof DTO.
type ComposableErasureReceiptDTO struct {
	ReceiptID           string    `json:"receipt_id"`
	WorkspaceID         string    `json:"workspace_id"`
	WorkspaceGeneration uint64    `json:"workspace_generation"`
	RequestedBy         string    `json:"requested_by"`
	State               string    `json:"state"`
	VolumesRemoved      int       `json:"volumes_removed"`
	SnapshotsRemoved    int       `json:"snapshots_removed"`
	KMSShredded         bool      `json:"kms_shredded"`
	RemainingVolumes    int       `json:"remaining_volumes"`
	RemainingSnapshots  int       `json:"remaining_snapshots"`
	CompletedAt         time.Time `json:"completed_at"`
	DigestSHA256        string    `json:"digest_sha256"`
}

// ComposableErasureStatusDTO describes an in-progress or completed erasure record.
type ComposableErasureStatusDTO struct {
	WorkspaceID         string                       `json:"workspace_id"`
	WorkspaceGeneration uint64                       `json:"workspace_generation"`
	State               string                       `json:"state"`
	VolumesRemoved      int                          `json:"volumes_removed"`
	SnapshotsRemoved    int                          `json:"snapshots_removed"`
	KMSShredded         bool                         `json:"kms_shredded"`
	Receipt             *ComposableErasureReceiptDTO `json:"receipt,omitempty"`
	UpdatedAt           time.Time                    `json:"updated_at"`
}

// ComposableErasureService is the focused optional port wired into the Local
// Composable router when [composable.erasure] is enabled (ADR 0062).
type ComposableErasureService interface {
	EraseWorkspace(ctx context.Context, req ComposableErasureRequest) (ComposableErasureReceiptDTO, error)
	GetErasureStatus(ctx context.Context, tenantID, workspaceID string, workspaceGen uint64) (ComposableErasureStatusDTO, bool, error)
}

type hibernateWorkspaceRequestDTO struct {
	ExpectedGeneration *uint64 `json:"expected_generation,omitempty"`
}

type hydrateWorkspaceRequestDTO struct {
	ExpectedGeneration *uint64 `json:"expected_generation,omitempty"`
}

type eraseWorkspaceRequestDTO struct {
	ExpectedGeneration *uint64 `json:"expected_generation,omitempty"`
	KMSKeyID           string  `json:"kms_key_id,omitempty"`
}

func mapLifecycleError(err error) error {
	switch {
	case errors.Is(err, ErrLifecycleUnsupported):
		return internal.ErrInstanceUnsupported.Wrap(err)
	case errors.Is(err, ErrLifecycleInvalid):
		return internal.ErrInstanceInvalidSpec.Wrap(err)
	case errors.Is(err, ErrLifecycleNotFound):
		return internal.ErrInstanceNotFound.Wrap(err)
	case errors.Is(err, ErrLifecycleConflict):
		return internal.ErrInstanceWorkspaceBusy.Wrap(err)
	case errors.Is(err, ErrLifecycleProtected):
		return internal.ErrInstanceWorkspaceProtected.Wrap(err)
	default:
		return mapComposableError(err)
	}
}

func validateAllowedQueryKeys(c *gonic.Context, allowed ...string) error {
	if c.Request.URL.RawQuery == "" {
		return nil
	}
	q, err := url.ParseQuery(c.Request.URL.RawQuery)
	if err != nil {
		return errors.New("malformed query string")
	}
	for k := range q {
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
				break
			}
		}
		if !ok {
			return errors.New("unknown query parameter")
		}
	}
	return nil
}

func (h composableHandler) hibernateWorkspace(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.hibernation == nil {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(ErrLifecycleUnsupported))
		return
	}
	if err := validateAllowedQueryKeys(c, "expected_generation"); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	wsID := c.Param("id")
	if err := instance.ValidateID(wsID); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	var req hibernateWorkspaceRequestDTO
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
	rec, err := h.hibernation.HibernateWorkspace(c.Request.Context(), principal.TenantID, wsID, expectedGen)
	if err != nil {
		c.Resp(mapLifecycleError(err))
		return
	}
	c.Resp(rec)
}

func (h composableHandler) hydrateWorkspace(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.hibernation == nil {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(ErrLifecycleUnsupported))
		return
	}
	if err := validateAllowedQueryKeys(c, "expected_generation"); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	wsID := c.Param("id")
	if err := instance.ValidateID(wsID); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	var req hydrateWorkspaceRequestDTO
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
	rec, err := h.hibernation.HydrateWorkspace(c.Request.Context(), principal.TenantID, wsID, expectedGen)
	if err != nil {
		c.Resp(mapLifecycleError(err))
		return
	}
	c.Resp(rec)
}

func (h composableHandler) getHibernationStatus(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.hibernation == nil {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(ErrLifecycleUnsupported))
		return
	}
	if err := validateAllowedQueryKeys(c); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	wsID := c.Param("id")
	if err := instance.ValidateID(wsID); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	rec, found, err := h.hibernation.GetHibernationStatus(c.Request.Context(), principal.TenantID, wsID)
	if err != nil {
		c.Resp(mapLifecycleError(err))
		return
	}
	if !found {
		c.Resp(internal.ErrInstanceNotFound.Wrap(ErrLifecycleNotFound))
		return
	}
	c.Resp(rec)
}

func (h composableHandler) eraseWorkspace(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.erasure == nil {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(ErrLifecycleUnsupported))
		return
	}
	if err := validateAllowedQueryKeys(c, "expected_generation"); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	wsID := c.Param("id")
	if err := instance.ValidateID(wsID); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	var req eraseWorkspaceRequestDTO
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
	kmsKeyID := strings.TrimSpace(req.KMSKeyID)
	if len(kmsKeyID) > 256 || strings.ContainsAny(kmsKeyID, "\r\n\x00") {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("invalid kms_key_id")))
		return
	}
	rcpt, err := h.erasure.EraseWorkspace(c.Request.Context(), ComposableErasureRequest{
		TenantID:           principal.TenantID,
		WorkspaceID:        wsID,
		ExpectedGeneration: expectedGen,
		RequestedBy:        principal.Subject,
		KMSKeyID:           kmsKeyID,
	})
	if err != nil {
		c.Resp(mapLifecycleError(err))
		return
	}
	c.Resp(rcpt)
}

func (h composableHandler) getErasureStatus(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.erasure == nil {
		c.Resp(internal.ErrInstanceUnsupported.Wrap(ErrLifecycleUnsupported))
		return
	}
	wsID := c.Param("id")
	if err := instance.ValidateID(wsID); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}
	var wsGen uint64
	if c.Request.URL.RawQuery != "" {
		q, err := url.ParseQuery(c.Request.URL.RawQuery)
		if err != nil {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("malformed query string")))
			return
		}
		for k, vals := range q {
			if k != "generation" {
				c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("unknown query parameter")))
				return
			}
			for _, raw := range vals {
				v, pErr := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
				if pErr != nil || v == 0 {
					c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("generation must be a positive integer")))
					return
				}
				if wsGen != 0 && wsGen != v {
					c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("conflicting generation values")))
					return
				}
				wsGen = v
			}
		}
	}
	status, found, err := h.erasure.GetErasureStatus(c.Request.Context(), principal.TenantID, wsID, wsGen)
	if err != nil {
		c.Resp(mapLifecycleError(err))
		return
	}
	if !found {
		c.Resp(internal.ErrInstanceNotFound.Wrap(ErrLifecycleNotFound))
		return
	}
	c.Resp(status)
}
