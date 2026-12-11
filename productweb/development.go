package productweb

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/product"
)

const (
	maxDevelopmentBodyBytes         int64 = 16 << 10
	defaultDevelopmentResumeTimeout       = 10 * time.Second
	maxDevelopmentResumeTimeout           = 60 * time.Second
	maxDevelopmentIdempotencyKeyLen       = 128
)

// ProductDevelopmentService is the narrow Product Development port exposed by
// the authenticated Web BFF under /web/development/... (never /gate/development).
type ProductDevelopmentService interface {
	Start(context.Context, string, product.ActorRef, string, string, product.StartDevelopmentRequest) (product.DevelopmentEnvironment, bool, error)
	Resume(context.Context, string, product.ActorRef, string, time.Duration) (product.DevelopmentEnvironment, error)
}

type developmentStartRequestDTO struct {
	TemplateID            string `json:"template_id"`
	RevisionID            string `json:"revision_id"`
	StartupTimeoutSeconds int64  `json:"startup_timeout_seconds,omitempty"`
}

type developmentResumeRequestDTO struct {
	TimeoutSeconds int64 `json:"timeout_seconds,omitempty"`
}

// developmentEnvironmentDTO is the closed public projection for Development
// environments. It deliberately omits backend guest IDs, host paths, raw
// endpoints, and internal diagnostics.
type developmentEnvironmentDTO struct {
	StartupID        string    `json:"startup_id"`
	WorkspaceID      string    `json:"workspace_id"`
	SlotKey          string    `json:"slot_key"`
	TemplateID       string    `json:"template_id"`
	TemplateRevision string    `json:"template_revision"`
	RevisionID       string    `json:"revision_id"`
	State            string    `json:"state"`
	ErrorCode        string    `json:"error_code,omitempty"`
	Attempt          int       `json:"attempt"`
	StartedAt        time.Time `json:"started_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	Replayed         bool      `json:"replayed"`
}

func projectDevelopmentEnvironment(env product.DevelopmentEnvironment, replayed bool) developmentEnvironmentDTO {
	return developmentEnvironmentDTO{
		StartupID:        env.ID,
		WorkspaceID:      env.WorkspaceID,
		SlotKey:          env.SlotKey,
		TemplateID:       env.TemplateID,
		TemplateRevision: env.TemplateRevision,
		RevisionID:       env.RevisionID,
		State:            env.State,
		ErrorCode:        env.ErrorCode,
		Attempt:          env.Attempt,
		StartedAt:        env.StartedAt.UTC(),
		UpdatedAt:        env.UpdatedAt.UTC(),
		Replayed:         replayed,
	}
}

func (s *Server) developmentRoute(writer http.ResponseWriter, request *http.Request) {
	if s.development == nil {
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_DEVELOPMENT_UNAVAILABLE", "development service unavailable")
		return
	}
	if request.Method != http.MethodPost {
		writeWebError(writer, http.StatusMethodNotAllowed, "WEB_METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	_, session, ok := s.requireSession(writer, request)
	if !ok || !s.authorizeMutation(writer, request, session) {
		return
	}
	tail := strings.TrimPrefix(request.URL.Path, "/web/development/")
	parts := strings.Split(tail, "/")
	switch {
	case len(parts) == 3 && parts[0] == "workspaces" && parts[1] != "" && parts[2] == "start":
		s.handleDevelopmentStart(writer, request, session, parts[1])
	case len(parts) == 3 && parts[0] == "startups" && parts[1] != "" && parts[2] == "resume":
		s.handleDevelopmentResume(writer, request, session, parts[1])
	default:
		writeWebError(writer, http.StatusNotFound, "WEB_NOT_FOUND", "resource not found")
	}
}

func (s *Server) handleDevelopmentStart(writer http.ResponseWriter, request *http.Request, session browserSession, workspaceID string) {
	idempotencyKey := strings.TrimSpace(request.Header.Get("Idempotency-Key"))
	if idempotencyKey == "" || len(idempotencyKey) > maxDevelopmentIdempotencyKeyLen || strings.ContainsAny(idempotencyKey, "\r\n\x00") {
		writeWebError(writer, http.StatusBadRequest, "WEB_INVALID_REQUEST", "Idempotency-Key header is required")
		return
	}
	var payload developmentStartRequestDTO
	if err := decodeStrictBoundedJSON(writer, request.Body, maxDevelopmentBodyBytes, &payload); err != nil {
		writeWebError(writer, http.StatusBadRequest, "WEB_INVALID_REQUEST", "invalid development start request")
		return
	}
	if strings.TrimSpace(payload.TemplateID) == "" || strings.TrimSpace(payload.RevisionID) == "" ||
		payload.StartupTimeoutSeconds < 0 || payload.StartupTimeoutSeconds > 60 {
		writeWebError(writer, http.StatusBadRequest, "WEB_INVALID_REQUEST", "invalid development start request")
		return
	}
	env, replayed, err := s.development.Start(
		request.Context(),
		session.principal.TenantID,
		session.principal.Actor,
		workspaceID,
		idempotencyKey,
		product.StartDevelopmentRequest{
			TemplateID:            payload.TemplateID,
			RevisionID:            payload.RevisionID,
			StartupTimeoutSeconds: payload.StartupTimeoutSeconds,
		},
	)
	if err != nil {
		writeDevelopmentError(writer, err)
		return
	}
	status := http.StatusCreated
	if replayed {
		status = http.StatusOK
	}
	writeWebJSON(writer, status, projectDevelopmentEnvironment(env, replayed))
}

func (s *Server) handleDevelopmentResume(writer http.ResponseWriter, request *http.Request, session browserSession, startupID string) {
	timeout := defaultDevelopmentResumeTimeout
	if request.Body != nil && request.ContentLength != 0 {
		var payload developmentResumeRequestDTO
		if err := decodeStrictBoundedJSON(writer, request.Body, maxDevelopmentBodyBytes, &payload); err != nil {
			writeWebError(writer, http.StatusBadRequest, "WEB_INVALID_REQUEST", "invalid development resume request")
			return
		}
		if payload.TimeoutSeconds < 0 || time.Duration(payload.TimeoutSeconds)*time.Second > maxDevelopmentResumeTimeout {
			writeWebError(writer, http.StatusBadRequest, "WEB_INVALID_REQUEST", "invalid development resume timeout")
			return
		}
		if payload.TimeoutSeconds > 0 {
			timeout = time.Duration(payload.TimeoutSeconds) * time.Second
		}
	}
	env, err := s.development.Resume(
		request.Context(),
		session.principal.TenantID,
		session.principal.Actor,
		startupID,
		timeout,
	)
	if err != nil {
		writeDevelopmentError(writer, err)
		return
	}
	writeWebJSON(writer, http.StatusOK, projectDevelopmentEnvironment(env, false))
}

func decodeStrictBoundedJSON(writer http.ResponseWriter, body io.ReadCloser, maxBytes int64, dst any) error {
	if body == nil {
		return errors.New("empty body")
	}
	reader := http.MaxBytesReader(writer, body, maxBytes)
	dec := json.NewDecoder(reader)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if !errors.Is(dec.Decode(&trailing), io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func writeDevelopmentError(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, product.ErrInvalid):
		writeWebError(writer, http.StatusBadRequest, "WEB_INVALID_REQUEST", "invalid request")
	case errors.Is(err, product.ErrForbidden):
		writeWebError(writer, http.StatusForbidden, "WEB_FORBIDDEN", "action is forbidden")
	case errors.Is(err, product.ErrNotFound):
		writeWebError(writer, http.StatusNotFound, "WEB_NOT_FOUND", "resource not found")
	case errors.Is(err, product.ErrVersionConflict), errors.Is(err, product.ErrControlStale), errors.Is(err, product.ErrIdempotencyConflict):
		writeWebError(writer, http.StatusConflict, "WEB_CONFLICT", "request conflicts with current state")
	case errors.Is(err, product.ErrQuotaExceeded):
		writeWebError(writer, http.StatusTooManyRequests, "WEB_QUOTA_EXCEEDED", "quota exceeded")
	case errors.Is(err, product.ErrCapabilityUnsupported):
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_DEVELOPMENT_UNAVAILABLE", "development service unavailable")
	default:
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_DEPENDENCY_UNAVAILABLE", "dependency unavailable")
	}
}
