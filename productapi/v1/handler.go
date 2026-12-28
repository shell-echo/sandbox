package productapiv1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/shell-echo/sandbox/product"
	"github.com/shell-echo/sandbox/productapi"
)

const maxCreateWorkspaceBytes int64 = 65536

type Handler struct {
	application         *product.Application
	authenticator       productapi.Authenticator
	requestIDs          product.IDGenerator
	controls            *product.ControlService
	sessions            *product.SessionService
	grants              *product.GrantService
	catalog             *product.CatalogService
	recordings          atomic.Pointer[product.RecordingService]
	slots               *product.SlotService
	capabilities        CapabilitySource
	desiredStateEnabled atomic.Bool
}

// CapabilitySource returns one request-frozen, tenant-aware readiness
// snapshot. Implementations must derive ready state from the complete wired
// dependency graph; route registration or configuration alone is insufficient.
type CapabilitySource interface {
	Snapshot(context.Context, productapi.Principal) ([]ProductCapability, error)
}

type CapabilitySourceFunc func(context.Context, productapi.Principal) ([]ProductCapability, error)

func (f CapabilitySourceFunc) Snapshot(ctx context.Context, principal productapi.Principal) ([]ProductCapability, error) {
	return f(ctx, principal)
}

func NewHandler(application *product.Application, authenticator productapi.Authenticator, requestIDs product.IDGenerator) (*Handler, error) {
	return NewHandlerWithControl(application, nil, authenticator, requestIDs)
}

func NewHandlerWithControl(application *product.Application, controls *product.ControlService, authenticator productapi.Authenticator, requestIDs product.IDGenerator) (*Handler, error) {
	return NewHandlerWithServices(application, controls, nil, authenticator, requestIDs)
}

func NewHandlerWithServices(application *product.Application, controls *product.ControlService, sessions *product.SessionService, authenticator productapi.Authenticator, requestIDs product.IDGenerator) (*Handler, error) {
	return NewCompleteHandler(application, controls, sessions, nil, authenticator, requestIDs)
}

func NewCompleteHandler(application *product.Application, controls *product.ControlService, sessions *product.SessionService, grants *product.GrantService, authenticator productapi.Authenticator, requestIDs product.IDGenerator) (*Handler, error) {
	return NewHandlerWithCatalog(application, controls, sessions, grants, nil, authenticator, requestIDs)
}

func NewHandlerWithCatalog(application *product.Application, controls *product.ControlService, sessions *product.SessionService, grants *product.GrantService, catalog *product.CatalogService, authenticator productapi.Authenticator, requestIDs product.IDGenerator) (*Handler, error) {
	return NewHandlerWithCapabilities(application, controls, sessions, grants, catalog, nil, authenticator, requestIDs)
}

func NewHandlerWithCapabilities(application *product.Application, controls *product.ControlService, sessions *product.SessionService, grants *product.GrantService, catalog *product.CatalogService, capabilities CapabilitySource, authenticator productapi.Authenticator, requestIDs product.IDGenerator) (*Handler, error) {
	return NewHandlerWithSlots(application, controls, sessions, grants, catalog, nil, capabilities, authenticator, requestIDs)
}

func NewHandlerWithSlots(application *product.Application, controls *product.ControlService, sessions *product.SessionService, grants *product.GrantService, catalog *product.CatalogService, slots *product.SlotService, capabilities CapabilitySource, authenticator productapi.Authenticator, requestIDs product.IDGenerator) (*Handler, error) {
	return NewHandlerWithRecordings(application, controls, sessions, grants, catalog, nil, slots, capabilities, authenticator, requestIDs)
}

func NewHandlerWithRecordings(application *product.Application, controls *product.ControlService, sessions *product.SessionService, grants *product.GrantService, catalog *product.CatalogService, recordings *product.RecordingService, slots *product.SlotService, capabilities CapabilitySource, authenticator productapi.Authenticator, requestIDs product.IDGenerator) (*Handler, error) {
	if application == nil || productapi.IsNilAuthenticator(authenticator) || requestIDs == nil {
		return nil, product.ErrInvalid
	}
	h := &Handler{application: application, controls: controls, sessions: sessions, grants: grants, catalog: catalog, slots: slots, capabilities: capabilities, authenticator: authenticator, requestIDs: requestIDs}
	h.recordings.Store(recordings)
	return h, nil
}

// BindRecordings attaches a composed RecordingService to an existing Handler
// so DELETE /api/v1/recordings/{recording_id} is enabled once recording ports
// are verified and composed.
func (h *Handler) BindRecordings(recordings *product.RecordingService) {
	if h == nil {
		return
	}
	h.recordings.Store(recordings)
}

// EnableWorkspaceDesiredState opts into POST /api/v1/workspaces/{id}/desired-state
// when Product primary coding execution is explicitly composed and enabled.
func (h *Handler) EnableWorkspaceDesiredState() {
	if h == nil {
		return
	}
	h.desiredStateEnabled.Store(true)
}

func (h *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	requestID, err := h.requestIDs.NewID("req")
	if err != nil {
		requestID = "req_unavailable"
	}
	if supplied := request.Header.Values("X-Request-ID"); len(supplied) == 1 && validRequestID(supplied[0]) {
		requestID = supplied[0]
	}
	writer.Header().Set("X-Request-ID", requestID)
	writer.Header().Set("Cache-Control", "no-store")

	principal, ok := h.authenticate(request)
	if !ok {
		writer.Header().Set("WWW-Authenticate", "Bearer")
		writeError(writer, http.StatusUnauthorized, "PRODUCT_UNAUTHENTICATED", "authentication is required", false, requestID)
		return
	}

	switch {
	case request.Method == http.MethodGet && request.URL.Path == "/api/v1/capabilities":
		capabilities := []ProductCapability{}
		if h.capabilities != nil {
			capabilities, err = h.capabilities.Snapshot(request.Context(), principal)
			if err != nil {
				writeApplicationError(writer, product.ErrStoreUnavailable, requestID)
				return
			}
			if capabilities == nil {
				capabilities = []ProductCapability{}
			}
		}
		writeJSON(writer, http.StatusOK, CapabilityDocument{
			ContractNamespace: "urn:shell-echo:sandbox:product-v1alpha1",
			ContractVersion:   "0.1.0", Capabilities: capabilities, MaxPageSize: 200,
		})
	case request.Method == http.MethodPost && request.URL.Path == "/api/v1/workspaces":
		h.createWorkspace(writer, request, principal, requestID)
	case request.Method == http.MethodGet && request.URL.Path == "/api/v1/workspaces":
		h.listWorkspaces(writer, request, principal, requestID)
	case request.Method == http.MethodPost && isDesiredStateCandidate(request.URL.Path):
		if !h.desiredStateEnabled.Load() {
			writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
			return
		}
		workspaceID, ok := desiredStatePath(request.URL.Path)
		if !ok {
			writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
			return
		}
		h.setWorkspaceDesiredState(writer, request, principal, requestID, workspaceID)
	case request.Method == http.MethodPost && strings.Contains(request.URL.Path, "/control-leases"):
		h.controlLease(writer, request, principal, requestID)
	case (request.Method == http.MethodGet || request.Method == http.MethodPost) && strings.Contains(request.URL.Path, "/sessions"):
		h.sessionsRoute(writer, request, principal, requestID)
	case request.Method == http.MethodGet && (strings.Contains(request.URL.Path, "/artifacts") || strings.Contains(request.URL.Path, "/recordings")):
		h.catalogRoute(writer, request, principal, requestID)
	case request.Method == http.MethodDelete && strings.HasPrefix(request.URL.Path, "/api/v1/recordings/"):
		h.deleteRecordingRoute(writer, request, principal, requestID)
	case (request.Method == http.MethodGet || request.Method == http.MethodPut) && strings.Contains(request.URL.Path, "/slots/"):
		h.slotRoute(writer, request, principal, requestID)
	case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/api/v1/workspaces/"):
		identifier, exact := singleIdentifier(request.URL.Path, "/api/v1/workspaces/")
		if !exact {
			writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
			return
		}
		h.getWorkspace(writer, request, principal, requestID, identifier)
	case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/api/v1/operations/"):
		identifier, exact := singleIdentifier(request.URL.Path, "/api/v1/operations/")
		if !exact {
			writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
			return
		}
		h.getOperation(writer, request, principal, requestID, identifier)
	default:
		writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
	}
}

func (h *Handler) slotRoute(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID string) {
	if h.slots == nil {
		writeApplicationError(writer, product.ErrCapabilityUnsupported, requestID)
		return
	}
	workspaceID, slotKey, exact := slotPath(request.URL.Path)
	if !exact {
		writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
		return
	}
	if request.Method == http.MethodGet {
		slot, err := h.slots.Get(request.Context(), principal.TenantID, principal.Actor, workspaceID, slotKey)
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusOK, toWorkspaceSlot(slot))
		return
	}
	if principal.Role != productapi.RoleOwner {
		writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
		return
	}
	if !jsonContentType(request.Header.Get("Content-Type")) {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "content type must be application/json", false, requestID)
		return
	}
	keys := request.Header.Values("Idempotency-Key")
	if len(keys) != 1 {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "exactly one idempotency key is required", false, requestID)
		return
	}
	var input PutSlotRequest
	if err := decodeStrict(request.Context(), writer, request.Body, maxCreateWorkspaceBytes, &input); err != nil {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
		return
	}
	capabilities := make([]product.CapabilityRequirement, 0, len(input.RequiredCapabilities))
	for _, capability := range input.RequiredCapabilities {
		capabilities = append(capabilities, product.CapabilityRequirement{CapabilityID: capability.CapabilityID, Version: capability.Version, ProfileID: capability.ProfileID})
	}
	operation, _, err := h.slots.Put(request.Context(), principal.TenantID, principal.Actor, workspaceID, slotKey, keys[0], product.PutSlotRequest{
		ExpectedWorkspaceVersion: input.ExpectedWorkspaceVersion, Kind: input.Kind, ProfileID: input.ProfileID,
		RequiredCapabilities: capabilities, DesiredState: input.DesiredState,
	})
	if err != nil {
		writeApplicationError(writer, err, requestID)
		return
	}
	writeJSON(writer, http.StatusAccepted, toOperation(operation))
}

func (h *Handler) catalogRoute(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID string) {
	if h.catalog == nil {
		writeApplicationError(writer, product.ErrCapabilityUnsupported, requestID)
		return
	}
	if identifier, exact := singleIdentifier(request.URL.Path, "/api/v1/artifacts/"); exact {
		item, err := h.catalog.GetArtifact(request.Context(), principal.TenantID, principal.Actor, identifier)
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusOK, toArtifact(item))
		return
	}
	if identifier, exact := singleIdentifier(request.URL.Path, "/api/v1/recordings/"); exact {
		item, err := h.catalog.GetRecording(request.Context(), principal.TenantID, principal.Actor, identifier)
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusOK, toRecording(item))
		return
	}
	workspaceID, kind, ok := parseCatalogListPath(request.URL.Path)
	if !ok {
		writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
		return
	}
	cursor, limit, ok := catalogPagination(request)
	if !ok {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid pagination", false, requestID)
		return
	}
	if kind == "artifacts" {
		page, err := h.catalog.ListArtifacts(request.Context(), principal.TenantID, principal.Actor, workspaceID, cursor, limit)
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		items := make([]Artifact, 0, len(page.Items))
		for _, item := range page.Items {
			items = append(items, toArtifact(item))
		}
		writeJSON(writer, http.StatusOK, ArtifactPage{Items: items, NextCursor: page.NextCursor})
		return
	}
	page, err := h.catalog.ListRecordings(request.Context(), principal.TenantID, principal.Actor, workspaceID, cursor, limit)
	if err != nil {
		writeApplicationError(writer, err, requestID)
		return
	}
	items := make([]Recording, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, toRecording(item))
	}
	writeJSON(writer, http.StatusOK, RecordingPage{Items: items, NextCursor: page.NextCursor})
}

func (h *Handler) deleteRecordingRoute(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID string) {
	identifier, exact := singleIdentifier(request.URL.Path, "/api/v1/recordings/")
	if !exact {
		writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
		return
	}
	if principal.Role != productapi.RoleOwner {
		writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
		return
	}
	if request.URL.RawQuery != "" {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "unexpected query parameters", false, requestID)
		return
	}
	idempotencyKey, ok := singleHeader(request, "Idempotency-Key")
	if !ok || !validIdempotencyKeyHeader(idempotencyKey) {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "exactly one valid idempotency key is required", false, requestID)
		return
	}
	if request.Body != nil {
		var probe [1]byte
		n, err := request.Body.Read(probe[:])
		if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "delete recording must not include a request body", false, requestID)
			return
		}
	}
	recordings := h.recordings.Load()
	if recordings == nil {
		writeApplicationError(writer, product.ErrCapabilityUnsupported, requestID)
		return
	}
	erased, err := recordings.EraseWithIdempotency(request.Context(), principal.TenantID, principal.Actor, identifier, idempotencyKey)
	if err != nil {
		writeApplicationError(writer, err, requestID)
		return
	}
	writeJSON(writer, http.StatusOK, toRecording(erased))
}

func parseCatalogListPath(value string) (string, string, bool) {
	prefix := "/api/v1/workspaces/"
	if !strings.HasPrefix(value, prefix) {
		return "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(value, prefix), "/")
	if len(parts) != 2 || parts[0] == "" || (parts[1] != "artifacts" && parts[1] != "recordings") {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func catalogPagination(request *http.Request) (string, int, bool) {
	query := request.URL.Query()
	for name := range query {
		if name != "cursor" && name != "limit" {
			return "", 0, false
		}
	}
	cursor, ok := singleQuery(query, "cursor")
	if !ok || len(cursor) > 1024 {
		return "", 0, false
	}
	limit := 50
	if values, present := query["limit"]; present {
		if len(values) != 1 {
			return "", 0, false
		}
		parsed, err := strconv.Atoi(values[0])
		if err != nil || parsed < 1 || parsed > 200 {
			return "", 0, false
		}
		limit = parsed
	}
	return cursor, limit, true
}

func (h *Handler) listWorkspaces(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID string) {
	query := request.URL.Query()
	for name := range query {
		if name != "cursor" && name != "limit" {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid query parameter", false, requestID)
			return
		}
	}
	cursor, ok := singleQuery(query, "cursor")
	if !ok || len(cursor) > 1024 {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid cursor", false, requestID)
		return
	}
	limit := 50
	if value, present := query["limit"]; present {
		if len(value) != 1 {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid limit", false, requestID)
			return
		}
		parsed, err := strconv.Atoi(value[0])
		if err != nil || parsed < 1 || parsed > 200 {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid limit", false, requestID)
			return
		}
		limit = parsed
	}
	items, next, err := h.application.ListWorkspaces(request.Context(), principal.TenantID, principal.Actor, cursor, limit)
	if err != nil {
		writeApplicationError(writer, err, requestID)
		return
	}
	projected := make([]Workspace, 0, len(items))
	for _, item := range items {
		projected = append(projected, toWorkspace(item))
	}
	writeJSON(writer, http.StatusOK, WorkspacePage{Items: projected, NextCursor: next})
}

func singleQuery(query map[string][]string, name string) (string, bool) {
	values, present := query[name]
	if !present {
		return "", true
	}
	if len(values) != 1 || values[0] == "" {
		return "", false
	}
	return values[0], true
}

func (h *Handler) sessionsRoute(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID string) {
	if h.sessions == nil {
		writeApplicationError(writer, product.ErrCapabilityUnsupported, requestID)
		return
	}
	if strings.HasPrefix(request.URL.Path, "/api/v1/workspaces/") && strings.HasSuffix(request.URL.Path, "/sessions") {
		workspaceID := strings.TrimSuffix(strings.TrimPrefix(request.URL.Path, "/api/v1/workspaces/"), "/sessions")
		if workspaceID == "" || strings.Contains(workspaceID, "/") {
			writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
			return
		}
		if request.Method == http.MethodGet {
			items, err := h.sessions.List(request.Context(), principal.TenantID, principal.Actor, workspaceID, 50)
			if err != nil {
				writeApplicationError(writer, err, requestID)
				return
			}
			projected := make([]RuntimeSession, 0, len(items))
			for _, item := range items {
				projected = append(projected, toSession(item))
			}
			writeJSON(writer, http.StatusOK, SessionPage{Items: projected})
			return
		}
		if principal.Role != productapi.RoleOwner {
			writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
			return
		}
		key, ok := singleHeader(request, "Idempotency-Key")
		if !ok || !jsonContentType(request.Header.Get("Content-Type")) {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid mutation metadata", false, requestID)
			return
		}
		var input CreateSessionRequest
		if err := decodeStrict(request.Context(), writer, request.Body, 65536, &input); err != nil {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
			return
		}
		operation, _, err := h.sessions.Create(request.Context(), principal.TenantID, principal.Actor, workspaceID, key, product.CreateSessionRequest{ExpectedWorkspaceVersion: input.ExpectedWorkspaceVersion, SlotKey: input.SlotKey, Kind: input.Kind, ProtocolProfile: input.ProtocolProfile, ExpiresInSeconds: input.ExpiresInSeconds, RecordingPolicy: input.RecordingPolicy})
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusAccepted, toOperation(operation))
		return
	}
	if !strings.HasPrefix(request.URL.Path, "/api/v1/sessions/") {
		writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
		return
	}
	value := strings.TrimPrefix(request.URL.Path, "/api/v1/sessions/")
	if request.Method == http.MethodPost && strings.HasSuffix(value, "/connections") {
		if h.grants == nil {
			writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
			return
		}
		sessionID := strings.TrimSuffix(value, "/connections")
		if sessionID == "" || strings.Contains(sessionID, "/") {
			writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
			return
		}
		key, ok := singleHeader(request, "Idempotency-Key")
		if !ok || !jsonContentType(request.Header.Get("Content-Type")) {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid mutation metadata", false, requestID)
			return
		}
		var input CreateConnectionRequest
		if err := decodeStrict(request.Context(), writer, request.Body, 32768, &input); err != nil {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
			return
		}
		if input.AccessMode == "" {
			input.AccessMode = product.GrantAccessControl
		}
		if (principal.Role == productapi.RoleViewer && input.AccessMode != product.GrantAccessView) ||
			(principal.Role == productapi.RoleController && input.AccessMode != product.GrantAccessView && input.AccessMode != product.GrantAccessControl) {
			writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
			return
		}
		grant, _, err := h.grants.Create(request.Context(), principal.TenantID, principal.Actor, sessionID, key, product.CreateConnectionRequest{ExpectedSessionVersion: input.ExpectedSessionVersion, ProtocolProfile: input.ProtocolProfile, ControlLeaseID: input.ControlLeaseID, ControlFence: input.ControlFence, AccessMode: input.AccessMode})
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusCreated, toConnectionGrant(grant))
		return
	}
	if request.Method == http.MethodGet && !strings.Contains(value, ":") {
		session, err := h.sessions.Get(request.Context(), principal.TenantID, principal.Actor, value)
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusOK, toSession(session))
		return
	}
	if request.Method != http.MethodPost || principal.Role != productapi.RoleOwner {
		writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
		return
	}
	key, ok := singleHeader(request, "Idempotency-Key")
	if !ok || !jsonContentType(request.Header.Get("Content-Type")) {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid mutation metadata", false, requestID)
		return
	}
	if strings.HasSuffix(value, ":close") {
		sessionID := strings.TrimSuffix(value, ":close")
		var input CloseSessionRequest
		if err := decodeStrict(request.Context(), writer, request.Body, 32768, &input); err != nil {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
			return
		}
		operation, _, err := h.sessions.Close(request.Context(), principal.TenantID, principal.Actor, sessionID, key, product.CloseSessionRequest{ExpectedVersion: input.ExpectedVersion, Reason: input.Reason})
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusAccepted, toOperation(operation))
		return
	}
	if strings.HasSuffix(value, ":resize") {
		sessionID := strings.TrimSuffix(value, ":resize")
		var input ResizeSessionRequest
		if err := decodeStrict(request.Context(), writer, request.Body, 32768, &input); err != nil {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
			return
		}
		operation, _, err := h.sessions.Resize(request.Context(), principal.TenantID, principal.Actor, sessionID, key, input.ExpectedVersion, input.Columns, input.Rows, input.ControlLeaseID, input.ControlFence)
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusAccepted, toOperation(operation))
		return
	}
	writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
}

func singleHeader(request *http.Request, name string) (string, bool) {
	values := request.Header.Values(name)
	return func() (string, bool) {
		if len(values) != 1 {
			return "", false
		}
		return values[0], true
	}()
}

func (h *Handler) controlLease(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID string) {
	if principal.Role == productapi.RoleViewer || h.controls == nil {
		writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
		return
	}
	keyValues := request.Header.Values("Idempotency-Key")
	if len(keyValues) != 1 {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "exactly one idempotency key is required", false, requestID)
		return
	}
	if !jsonContentType(request.Header.Get("Content-Type")) {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "content type must be application/json", false, requestID)
		return
	}
	workspaceID, leaseID, action, ok := parseControlPath(request.URL.Path)
	if !ok {
		writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
		return
	}
	switch action {
	case "acquire":
		var input AcquireControlLeaseRequest
		if err := decodeStrict(request.Context(), writer, request.Body, 32768, &input); err != nil {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
			return
		}
		lease, _, err := h.controls.Acquire(request.Context(), principal.TenantID, principal.Actor, workspaceID, keyValues[0], product.AcquireControlLeaseRequest{ExpectedWorkspaceVersion: input.ExpectedWorkspaceVersion, Scope: product.ControlScope{Type: input.Scope.ScopeType, ID: input.Scope.ScopeID}, DurationSeconds: input.DurationSeconds})
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusCreated, toControlLease(lease))
	case "renew":
		var input RenewControlLeaseRequest
		if err := decodeStrict(request.Context(), writer, request.Body, 32768, &input); err != nil {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
			return
		}
		lease, _, err := h.controls.Renew(request.Context(), principal.TenantID, principal.Actor, workspaceID, leaseID, keyValues[0], product.RenewControlLeaseRequest{Fence: input.Fence, DurationSeconds: input.DurationSeconds})
		if err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writeJSON(writer, http.StatusOK, toControlLease(lease))
	case "release":
		var input ReleaseControlLeaseRequest
		if err := decodeStrict(request.Context(), writer, request.Body, 32768, &input); err != nil {
			writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
			return
		}
		if _, err := h.controls.Release(request.Context(), principal.TenantID, principal.Actor, workspaceID, leaseID, keyValues[0], input.Fence, input.Reason); err != nil {
			writeApplicationError(writer, err, requestID)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func parseControlPath(path string) (workspaceID, leaseID, action string, ok bool) {
	prefix := "/api/v1/workspaces/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", "", false
	}
	remaining := strings.TrimPrefix(path, prefix)
	parts := strings.Split(remaining, "/")
	if len(parts) == 2 && parts[0] != "" && parts[1] == "control-leases" {
		return parts[0], "", "acquire", true
	}
	if len(parts) != 3 || parts[0] == "" || parts[1] != "control-leases" {
		return "", "", "", false
	}
	switch {
	case strings.HasSuffix(parts[2], ":renew"):
		return parts[0], strings.TrimSuffix(parts[2], ":renew"), "renew", strings.TrimSuffix(parts[2], ":renew") != ""
	case strings.HasSuffix(parts[2], ":release"):
		return parts[0], strings.TrimSuffix(parts[2], ":release"), "release", strings.TrimSuffix(parts[2], ":release") != ""
	}
	return "", "", "", false
}

func (h *Handler) authenticate(request *http.Request) (productapi.Principal, bool) {
	values := request.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return productapi.Principal{}, false
	}
	token := strings.TrimPrefix(values[0], "Bearer ")
	if token == "" || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
		return productapi.Principal{}, false
	}
	principal, err := h.authenticator.Authenticate(request.Context(), token)
	return principal, err == nil
}

func (h *Handler) createWorkspace(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID string) {
	if principal.Role != productapi.RoleOwner {
		writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
		return
	}
	if !jsonContentType(request.Header.Get("Content-Type")) {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "content type must be application/json", false, requestID)
		return
	}
	keys := request.Header.Values("Idempotency-Key")
	if len(keys) != 1 {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "exactly one idempotency key is required", false, requestID)
		return
	}
	var input CreateWorkspaceRequest
	if err := decodeStrict(request.Context(), writer, request.Body, maxCreateWorkspaceBytes, &input); err != nil {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
		return
	}
	capabilities := make([]product.CapabilityRequirement, 0, len(input.PrimarySlot.RequiredCapabilities))
	for _, capability := range input.PrimarySlot.RequiredCapabilities {
		capabilities = append(capabilities, product.CapabilityRequirement{
			CapabilityID: capability.CapabilityID, Version: capability.Version, ProfileID: capability.ProfileID,
		})
	}
	result, err := h.application.CreateWorkspace(request.Context(), principal.TenantID, principal.Actor, keys[0], product.CreateWorkspaceRequest{
		DisplayName: input.DisplayName, LifetimeSeconds: input.LifetimeSeconds,
		PrimarySlot: product.SlotSpec{
			SlotKey: input.PrimarySlot.SlotKey, Kind: input.PrimarySlot.Kind, ProfileID: input.PrimarySlot.ProfileID,
			RequiredCapabilities: capabilities, DesiredState: input.PrimarySlot.DesiredState,
		},
	})
	if err != nil {
		writeApplicationError(writer, err, requestID)
		return
	}
	writeJSON(writer, http.StatusAccepted, toOperation(result.Operation))
}

func (h *Handler) getWorkspace(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID, workspaceID string) {
	workspace, err := h.application.GetWorkspace(request.Context(), principal.TenantID, principal.Actor, workspaceID)
	if err != nil {
		writeApplicationError(writer, err, requestID)
		return
	}
	writeJSON(writer, http.StatusOK, toWorkspace(workspace))
}

func (h *Handler) getOperation(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID, operationID string) {
	operation, err := h.application.GetOperation(request.Context(), principal.TenantID, principal.Actor, operationID)
	if err != nil {
		writeApplicationError(writer, err, requestID)
		return
	}
	writeJSON(writer, http.StatusOK, toOperation(operation))
}

func (h *Handler) setWorkspaceDesiredState(writer http.ResponseWriter, request *http.Request, principal productapi.Principal, requestID, workspaceID string) {
	if principal.Role != productapi.RoleOwner {
		writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
		return
	}
	if request.URL.RawQuery != "" || request.URL.ForceQuery {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "query parameters are not allowed", false, requestID)
		return
	}
	if !jsonContentType(request.Header.Get("Content-Type")) {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "content type must be application/json", false, requestID)
		return
	}
	keys := request.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !validIdempotencyKeyHeader(keys[0]) {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "exactly one valid idempotency key is required", false, requestID)
		return
	}
	input, err := decodeStrictDesiredState(request.Context(), writer, request.Body)
	if err != nil {
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request body", false, requestID)
		return
	}
	result, err := h.application.SetWorkspaceDesiredState(request.Context(), principal.TenantID, principal.Actor, workspaceID, keys[0], product.SetWorkspaceDesiredStateRequest{
		ExpectedVersion: input.ExpectedVersion,
		DesiredState:    input.DesiredState,
		Reason:          input.Reason,
	})
	if err != nil {
		writeDesiredStateError(writer, err, requestID)
		return
	}
	writeJSON(writer, http.StatusAccepted, toOperation(result.Operation))
}

func decodeStrictDesiredState(ctx context.Context, writer http.ResponseWriter, source io.ReadCloser) (SetWorkspaceDesiredStateRequest, error) {
	if ctx == nil || source == nil {
		return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
	}
	defer source.Close()
	data, err := io.ReadAll(http.MaxBytesReader(writer, source, maxCreateWorkspaceBytes))
	if err != nil || !utf8.Valid(data) {
		return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
	}
	if err := rejectDuplicateMembers(data); err != nil {
		return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
	}
	// Verify single top-level JSON object with no trailing tokens.
	dec := json.NewDecoder(bytes.NewReader(data))
	var top json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(top, &raw); err != nil || len(raw) != 3 {
		return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
	}
	for _, key := range []string{"expected_version", "desired_state", "reason"} {
		val, ok := raw[key]
		if !ok || bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
			return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
		}
	}
	// N4: Parse expected_version using JSON Schema mathematical integer semantics
	// (accepting 1, 1.0, 2e0 while rejecting 1.5, "1", booleans, or overflow).
	expectedVersion, ok := parseStrictDesiredStateInt64(raw["expected_version"])
	if !ok {
		return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
	}
	desiredState, ok := parseStrictJSONString(raw["desired_state"])
	if !ok {
		return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
	}
	reason, ok := parseStrictJSONString(raw["reason"])
	if !ok {
		return SetWorkspaceDesiredStateRequest{}, product.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return SetWorkspaceDesiredStateRequest{}, err
	}
	return SetWorkspaceDesiredStateRequest{
		ExpectedVersion: expectedVersion,
		DesiredState:    desiredState,
		Reason:          reason,
	}, nil
}

func parseStrictJSONString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var out string
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return "", false
	}
	return out, true
}

func parseStrictDesiredStateInt64(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '"' {
		return 0, false
	}
	s := string(trimmed)
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v, true
	}
	if !isStrictDesiredStateJSONNumber(s) {
		return 0, false
	}
	rat, ok := new(big.Rat).SetString(s)
	if !ok || !rat.IsInt() || !rat.Num().IsInt64() {
		return 0, false
	}
	return rat.Num().Int64(), true
}

func isStrictDesiredStateJSONNumber(s string) bool {
	if len(s) == 0 {
		return false
	}
	i := 0
	if s[i] == '-' {
		i++
		if i == len(s) {
			return false
		}
	}
	if s[i] == '0' {
		i++
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i == len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i == len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i == len(s)
}

// writeDesiredStateError enforces the exact locked OpenAPI status codes
// (400/401/403/404/409/503 — never 422) and the exact 8 Design v6 §4.5 error
// codes for POST /api/v1/workspaces/{workspace_id}/desired-state.
func writeDesiredStateError(writer http.ResponseWriter, err error, requestID string) {
	switch {
	case errors.Is(err, product.ErrInvalid):
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request", false, requestID)
	case errors.Is(err, product.ErrNotFound):
		writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
	case errors.Is(err, product.ErrForbidden):
		writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
	case errors.Is(err, product.ErrVersionConflict):
		writeError(writer, http.StatusConflict, "PRODUCT_VERSION_CONFLICT", "resource version conflicts with retained state", false, requestID)
	case errors.Is(err, product.ErrIdempotencyConflict):
		writeError(writer, http.StatusConflict, "PRODUCT_IDEMPOTENCY_CONFLICT", "idempotency key conflicts with retained request", false, requestID)
	case errors.Is(err, product.ErrWorkspaceStateConflict), errors.Is(err, product.ErrControlConflict):
		writeError(writer, http.StatusConflict, "PRODUCT_CONTROL_CONFLICT", "workspace state conflicts with requested transition", false, requestID)
	default:
		writeError(writer, http.StatusServiceUnavailable, "PRODUCT_DEPENDENCY_UNAVAILABLE", "product dependency is unavailable", true, requestID)
	}
}

func isDesiredStateCandidate(path string) bool {
	return strings.HasPrefix(path, "/api/v1/workspaces/") && strings.HasSuffix(path, "/desired-state")
}

func desiredStatePath(path string) (string, bool) {
	const prefix = "/api/v1/workspaces/"
	const suffix = "/desired-state"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return "", false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	if inner == "" || strings.Contains(inner, "/") || strings.ContainsAny(inner, "?#") {
		return "", false
	}
	return inner, true
}

func writeApplicationError(writer http.ResponseWriter, err error, requestID string) {
	switch {
	case errors.Is(err, product.ErrInvalid):
		writeError(writer, http.StatusBadRequest, "PRODUCT_INVALID_REQUEST", "invalid request", false, requestID)
	case errors.Is(err, product.ErrNotFound):
		writeError(writer, http.StatusNotFound, "PRODUCT_NOT_FOUND", "resource not found", false, requestID)
	case errors.Is(err, product.ErrForbidden):
		writeError(writer, http.StatusForbidden, "PRODUCT_FORBIDDEN", "action is forbidden", false, requestID)
	case errors.Is(err, product.ErrIdempotencyConflict):
		writeError(writer, http.StatusConflict, "PRODUCT_IDEMPOTENCY_CONFLICT", "idempotency key conflicts with retained request", false, requestID)
	case errors.Is(err, product.ErrCapabilityUnsupported):
		writeError(writer, http.StatusUnprocessableEntity, "PRODUCT_CAPABILITY_UNSUPPORTED", "requested capability is unavailable", false, requestID)
	case errors.Is(err, product.ErrStoreOutcomeUnknown):
		writeError(writer, http.StatusServiceUnavailable, "PRODUCT_OUTCOME_UNKNOWN", "command outcome requires reconciliation", true, requestID)
	case errors.Is(err, product.ErrVersionConflict):
		writeError(writer, http.StatusConflict, "PRODUCT_VERSION_CONFLICT", "resource version conflicts with retained state", false, requestID)
	case errors.Is(err, product.ErrControlConflict):
		writeError(writer, http.StatusConflict, "PRODUCT_CONTROL_CONFLICT", "control scope is already held", false, requestID)
	case errors.Is(err, product.ErrControlStale):
		writeError(writer, http.StatusConflict, "PRODUCT_CONTROL_STALE", "control authority is stale", false, requestID)
	case errors.Is(err, product.ErrQuotaExceeded):
		writer.Header().Set("Retry-After", "1")
		writeError(writer, http.StatusTooManyRequests, "PRODUCT_RATE_LIMITED", "product quota is exhausted", true, requestID)
	default:
		writeError(writer, http.StatusServiceUnavailable, "PRODUCT_DEPENDENCY_UNAVAILABLE", "product dependency is unavailable", true, requestID)
	}
}

func writeError(writer http.ResponseWriter, status int, code, message string, retryable bool, requestID string) {
	writeJSON(writer, status, ProductError{Code: code, Message: message, Retryable: retryable, RequestID: requestID})
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func jsonContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && mediaType == "application/json"
}

func singleIdentifier(value, prefix string) (string, bool) {
	identifier := strings.TrimPrefix(value, prefix)
	if identifier == "" || strings.Contains(identifier, "/") || strings.ContainsAny(identifier, "?#") {
		return "", false
	}
	return identifier, true
}

func slotPath(path string) (string, string, bool) {
	const prefix = "/api/v1/workspaces/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(path, prefix), "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] != "slots" || parts[2] == "" ||
		strings.ContainsAny(parts[0], "?#") || strings.ContainsAny(parts[2], "?#") {
		return "", "", false
	}
	return parts[0], parts[2], true
}

func validRequestID(value string) bool {
	if len(value) < 1 || len(value) > 200 {
		return false
	}
	for index := range len(value) {
		character := value[index]
		if !(character >= 'A' && character <= 'Z') && !(character >= 'a' && character <= 'z') &&
			!(character >= '0' && character <= '9') && !strings.ContainsRune("._:-", rune(character)) {
			return false
		}
	}
	return true
}

func decodeStrict(ctx context.Context, writer http.ResponseWriter, source io.ReadCloser, maximum int64, destination any) error {
	if ctx == nil || source == nil || maximum <= 0 {
		return product.ErrInvalid
	}
	defer source.Close()
	data, err := io.ReadAll(http.MaxBytesReader(writer, source, maximum))
	if err != nil {
		return err
	}
	if err := rejectDuplicateMembers(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("request contains trailing JSON")
	}
	return ctx.Err()
}

func rejectDuplicateMembers(document []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(document))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, object := token.(json.Delim)
		if !object {
			return nil
		}
		switch delimiter {
		case '{':
			members := map[string]bool{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok || members[key] {
					return errors.New("request contains a duplicate JSON member")
				}
				members[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		default:
			return errors.New("invalid JSON delimiter")
		}
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("request contains trailing JSON")
	}
	return nil
}

func validIdempotencyKeyHeader(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}
