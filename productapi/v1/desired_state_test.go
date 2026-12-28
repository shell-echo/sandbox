package productapiv1

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/product"
	"github.com/shell-echo/sandbox/productapi"
)

type desiredStateTestStore struct {
	desiredErr error
	desiredOp  product.Operation
	lastCmd    product.SetWorkspaceDesiredStateCommand
}

func (s *desiredStateTestStore) CreateWorkspace(context.Context, product.CreateWorkspaceCommand) (product.CreateWorkspaceResult, error) {
	return product.CreateWorkspaceResult{}, product.ErrCapabilityUnsupported
}
func (s *desiredStateTestStore) ListWorkspaces(context.Context, string, product.ActorRef, string, int) ([]product.Workspace, string, error) {
	return nil, "", nil
}
func (s *desiredStateTestStore) GetWorkspace(context.Context, string, string) (product.Workspace, error) {
	return product.Workspace{}, product.ErrNotFound
}
func (s *desiredStateTestStore) GetOperation(context.Context, string, string) (product.Operation, error) {
	return product.Operation{}, product.ErrNotFound
}
func (s *desiredStateTestStore) SetWorkspaceDesiredState(_ context.Context, cmd product.SetWorkspaceDesiredStateCommand) (product.CreateWorkspaceResult, error) {
	s.lastCmd = cmd
	if s.desiredErr != nil {
		return product.CreateWorkspaceResult{}, s.desiredErr
	}
	op := s.desiredOp
	if op.ID == "" {
		now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
		op = product.Operation{
			ID: cmd.OperationID, Type: "set_workspace_desired_state", WorkspaceID: cmd.WorkspaceID,
			SlotKey: product.PrimarySlotKey, SubmittedBy: cmd.Actor, State: "accepted",
			ReconciliationStatus: "pending", Version: 1, AcceptedAt: now, UpdatedAt: now,
		}
	}
	return product.CreateWorkspaceResult{Operation: op}, nil
}

type allowAllPolicy struct{}

func (allowAllPolicy) AuthorizePrimarySlot(context.Context, product.SlotSpec) error { return nil }

type staticRoleAuth struct {
	principal productapi.Principal
	fail      bool
}

func (a staticRoleAuth) Authenticate(context.Context, string) (productapi.Principal, error) {
	if a.fail {
		return productapi.Principal{}, product.ErrForbidden
	}
	return a.principal, nil
}

func TestDesiredStateRouteDisabledReturns404SchemaValid(t *testing.T) {
	store := &desiredStateTestStore{}
	app, err := product.NewApplication(store, allowAllPolicy{}, product.CryptoIDGenerator{})
	if err != nil {
		t.Fatal(err)
	}
	auth := staticRoleAuth{principal: productapi.Principal{
		TenantID: "tenant-1", Actor: product.ActorRef{Type: product.ActorHuman, ID: "owner-1"}, Role: productapi.RoleOwner,
	}}
	h, err := NewHandler(app, auth, product.CryptoIDGenerator{})
	if err != nil {
		t.Fatal(err)
	}
	// Default: EnableWorkspaceDesiredState() NOT called -> 404 PRODUCT_NOT_FOUND,
	// including workspace IDs containing "sessions" or "control-leases" (M6).
	for _, wsID := range []string{"wrk-1", "sessions-1", "control-leases-1"} {
		req := authenticatedRequest(http.MethodPost, "/api/v1/workspaces/"+wsID+"/desired-state", `{"expected_version":1,"desired_state":"terminated","reason":"cleanup"}`)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "idem-disabled-"+wsID)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 when disabled for %q, got %d body=%s", wsID, rec.Code, rec.Body.String())
		}
		validateDefinition(t, "ProductError", rec.Body.Bytes())
		var pe ProductError
		_ = json.Unmarshal(rec.Body.Bytes(), &pe)
		if pe.Code != "PRODUCT_NOT_FOUND" {
			t.Fatalf("expected PRODUCT_NOT_FOUND for %q, got %+v", wsID, pe)
		}
	}
}

func TestDesiredStateRouteOpenAPIAndSchemaConformance(t *testing.T) {
	store := &desiredStateTestStore{}
	app, err := product.NewApplication(store, allowAllPolicy{}, product.CryptoIDGenerator{})
	if err != nil {
		t.Fatal(err)
	}
	ownerAuth := staticRoleAuth{principal: productapi.Principal{
		TenantID: "tenant-1", Actor: product.ActorRef{Type: product.ActorHuman, ID: "owner-1"}, Role: productapi.RoleOwner,
	}}
	h, err := NewHandler(app, ownerAuth, product.CryptoIDGenerator{})
	if err != nil {
		t.Fatal(err)
	}
	h.EnableWorkspaceDesiredState()

	// 1. 202 Accepted validates against ProductOperation schema.
	req := authenticatedRequest(http.MethodPost, "/api/v1/workspaces/wrk-1/desired-state", `{"expected_version":2,"desired_state":"terminated","reason":"owner_done"}`)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "idem-ok-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d body=%s", rec.Code, rec.Body.String())
	}
	validateDefinition(t, "ProductOperation", rec.Body.Bytes())

	// 1b. Workspace IDs containing "sessions" or "control-leases" MUST route to desired-state (202), NEVER 422 (M6)!
	for _, specialWS := range []string{"sessions-1", "control-leases-1"} {
		sr := authenticatedRequest(http.MethodPost, "/api/v1/workspaces/"+specialWS+"/desired-state", `{"expected_version":1,"desired_state":"terminated","reason":"owner_done"}`)
		sr.Header.Set("Content-Type", "application/json")
		sr.Header.Set("Idempotency-Key", "idem-special-"+specialWS)
		sw := httptest.NewRecorder()
		h.ServeHTTP(sw, sr)
		if sw.Code != http.StatusAccepted {
			t.Fatalf("workspace %q misrouted: got status %d body=%s, want 202", specialWS, sw.Code, sw.Body.String())
		}
		validateDefinition(t, "ProductOperation", sw.Body.Bytes())
	}

	// 2. 401 Unauthenticated.
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/workspaces/wrk-1/desired-state", strings.NewReader(`{"expected_version":1,"desired_state":"terminated","reason":"done"}`))
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthRec.Code)
	}
	validateDefinition(t, "ProductError", unauthRec.Body.Bytes())

	// 3. 403 Forbidden (non-owner role).
	viewerH, err := NewHandler(app, staticRoleAuth{principal: productapi.Principal{
		TenantID: "tenant-1", Actor: product.ActorRef{Type: product.ActorHuman, ID: "viewer-1"}, Role: productapi.RoleViewer,
	}}, product.CryptoIDGenerator{})
	if err != nil {
		t.Fatal(err)
	}
	viewerH.EnableWorkspaceDesiredState()
	forbReq := authenticatedRequest(http.MethodPost, "/api/v1/workspaces/wrk-1/desired-state", `{"expected_version":1,"desired_state":"terminated","reason":"done"}`)
	forbReq.Header.Set("Content-Type", "application/json")
	forbReq.Header.Set("Idempotency-Key", "idem-forb-1")
	forbRec := httptest.NewRecorder()
	viewerH.ServeHTTP(forbRec, forbReq)
	if forbRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", forbRec.Code)
	}
	validateDefinition(t, "ProductError", forbRec.Body.Bytes())

	// N4: Mathematical JSON integers (1.0, 2e0) must be accepted per JSON Schema integer semantics.
	for _, mathIntBody := range []string{
		`{"expected_version":1.0,"desired_state":"terminated","reason":"owner_done"}`,
		`{"expected_version":2e0,"desired_state":"terminated","reason":"owner_done"}`,
	} {
		mr := authenticatedRequest(http.MethodPost, "/api/v1/workspaces/wrk-1/desired-state", mathIntBody)
		mr.Header.Set("Content-Type", "application/json")
		mr.Header.Set("Idempotency-Key", "idem-mathint")
		mw := httptest.NewRecorder()
		h.ServeHTTP(mw, mr)
		if mw.Code != http.StatusAccepted {
			t.Fatalf("N4: mathematical integer body %s expected 202, got %d body=%s", mathIntBody, mw.Code, mw.Body.String())
		}
		validateDefinition(t, "ProductOperation", mw.Body.Bytes())
	}

	// 4. Strict 400 validation matrix (never 422!).
	badRequests := []struct {
		name        string
		target      string
		contentType string
		idemKey     string
		body        string
	}{
		{"query param rejected", "/api/v1/workspaces/wrk-1/desired-state?x=1", "application/json", "idem-1", `{"expected_version":1,"desired_state":"terminated","reason":"ok"}`},
		{"empty query rejected", "/api/v1/workspaces/wrk-1/desired-state?", "application/json", "idem-1", `{"expected_version":1,"desired_state":"terminated","reason":"ok"}`},
		{"bad content type", "/api/v1/workspaces/wrk-1/desired-state", "text/plain", "idem-1", `{"expected_version":1,"desired_state":"terminated","reason":"ok"}`},
		{"missing idempotency key", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "", `{"expected_version":1,"desired_state":"terminated","reason":"ok"}`},
		{"case-insensitive key rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1,"desired_state":"terminated","Reason":"ok"}`},
		{"null field rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1,"desired_state":"terminated","reason":null}`},
		{"unknown field rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1,"desired_state":"terminated","reason":"ok","extra":true}`},
		{"duplicate key rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1,"expected_version":2,"desired_state":"terminated","reason":"ok"}`},
		{"trailing JSON rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1,"desired_state":"terminated","reason":"ok"} {}`},
		{"invalid UTF-8 rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", "{\"expected_version\":1,\"desired_state\":\"terminated\",\"reason\":\"\xff\"}"},
		{"oversize body rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1,"desired_state":"terminated","reason":"` + strings.Repeat("a", 70000) + `"}`},
		{"suspended desired_state is 400 not 422", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1,"desired_state":"suspended","reason":"ok"}`},
		{"expected_version 0 rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":0,"desired_state":"terminated","reason":"ok"}`},
		{"expected_version fractional rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1.5,"desired_state":"terminated","reason":"ok"}`},
		{"expected_version quoted rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":"1","desired_state":"terminated","reason":"ok"}`},
		{"expected_version overflow rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1e30,"desired_state":"terminated","reason":"ok"}`},
		{"whitespace reason rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1,"desired_state":"terminated","reason":"   "}`},
		{"reason > 256 runes rejected", "/api/v1/workspaces/wrk-1/desired-state", "application/json", "idem-1", `{"expected_version":1,"desired_state":"terminated","reason":"` + strings.Repeat("r", 257) + `"}`},
	}
	for _, tc := range badRequests {
		t.Run(tc.name, func(t *testing.T) {
			r := authenticatedRequest(http.MethodPost, tc.target, tc.body)
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			if tc.idemKey != "" {
				r.Header.Set("Idempotency-Key", tc.idemKey)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("got status %d body=%s, want 400", w.Code, w.Body.String())
			}
			validateDefinition(t, "ProductError", w.Body.Bytes())
			var pe ProductError
			_ = json.Unmarshal(w.Body.Bytes(), &pe)
			if pe.Code != "PRODUCT_INVALID_REQUEST" {
				t.Fatalf("got code %q, want PRODUCT_INVALID_REQUEST", pe.Code)
			}
		})
	}

	// 5. Locked OpenAPI error mapping (404 / 409 / 503 — zero 422, zero custom codes!).
	storeErrCases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"not found", product.ErrNotFound, http.StatusNotFound, "PRODUCT_NOT_FOUND"},
		{"version conflict", product.ErrVersionConflict, http.StatusConflict, "PRODUCT_VERSION_CONFLICT"},
		{"idempotency conflict", product.ErrIdempotencyConflict, http.StatusConflict, "PRODUCT_IDEMPOTENCY_CONFLICT"},
		{"workspace state conflict uses PRODUCT_CONTROL_CONFLICT", product.ErrWorkspaceStateConflict, http.StatusConflict, "PRODUCT_CONTROL_CONFLICT"},
		{"outcome unknown maps to closed 8-code PRODUCT_DEPENDENCY_UNAVAILABLE", product.ErrStoreOutcomeUnknown, http.StatusServiceUnavailable, "PRODUCT_DEPENDENCY_UNAVAILABLE"},
		{"store unavailable", product.ErrStoreUnavailable, http.StatusServiceUnavailable, "PRODUCT_DEPENDENCY_UNAVAILABLE"},
		{"capability unsupported maps to 503 not 422", product.ErrCapabilityUnsupported, http.StatusServiceUnavailable, "PRODUCT_DEPENDENCY_UNAVAILABLE"},
	}
	for _, tc := range storeErrCases {
		t.Run(tc.name, func(t *testing.T) {
			store.desiredErr = tc.err
			r := authenticatedRequest(http.MethodPost, "/api/v1/workspaces/wrk-1/desired-state", `{"expected_version":1,"desired_state":"terminated","reason":"ok"}`)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", "idem-err-"+strings.ReplaceAll(tc.name, " ", "-"))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.wantStatus {
				t.Fatalf("got status %d body=%s, want %d", w.Code, w.Body.String(), tc.wantStatus)
			}
			validateDefinition(t, "ProductError", w.Body.Bytes())
			var pe ProductError
			_ = json.Unmarshal(w.Body.Bytes(), &pe)
			if pe.Code != tc.wantCode {
				t.Fatalf("got code %q, want %q", pe.Code, tc.wantCode)
			}
		})
	}
}
