package productweb

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/product"
	"github.com/shell-echo/sandbox-runtime/productapi"
)

type devTestAuthenticator struct {
	tokens map[string]string
}

func (a devTestAuthenticator) Authenticate(_ context.Context, token string) (productapi.Principal, error) {
	tenant, ok := a.tokens[token]
	if !ok {
		return productapi.Principal{}, product.ErrForbidden
	}
	return productapi.Principal{
		TenantID: tenant,
		Actor:    product.ActorRef{Type: product.ActorType("user"), ID: "user_1"},
	}, nil
}

type stubDevelopmentService struct {
	startFn  func(context.Context, string, product.ActorRef, string, string, product.StartDevelopmentRequest) (product.DevelopmentEnvironment, bool, error)
	resumeFn func(context.Context, string, product.ActorRef, string, time.Duration) (product.DevelopmentEnvironment, error)
}

func (s *stubDevelopmentService) Start(ctx context.Context, tenantID string, actor product.ActorRef, workspaceID, key string, req product.StartDevelopmentRequest) (product.DevelopmentEnvironment, bool, error) {
	return s.startFn(ctx, tenantID, actor, workspaceID, key, req)
}

func (s *stubDevelopmentService) Resume(ctx context.Context, tenantID string, actor product.ActorRef, startupID string, timeout time.Duration) (product.DevelopmentEnvironment, error) {
	return s.resumeFn(ctx, tenantID, actor, startupID, timeout)
}

func TestDevelopmentRoutesRequireAuthCSRFFailClosedAndHideGuestID(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var gotTenant, gotWorkspace, gotKey string
	devSvc := &stubDevelopmentService{
		startFn: func(_ context.Context, tenantID string, _ product.ActorRef, workspaceID, key string, req product.StartDevelopmentRequest) (product.DevelopmentEnvironment, bool, error) {
			gotTenant, gotWorkspace, gotKey = tenantID, workspaceID, key
			return product.DevelopmentEnvironment{
				ID:               "dev_start_1",
				TenantID:         tenantID,
				WorkspaceID:      workspaceID,
				SlotKey:          "primary",
				GuestID:          "secret-backend-guest-id-never-expose",
				TemplateID:       req.TemplateID,
				TemplateRevision: "sha256:" + strings.Repeat("a", 64),
				RevisionID:       req.RevisionID,
				State:            "ready",
				Attempt:          1,
				StartedAt:        now,
				UpdatedAt:        now,
			}, key == "idem-replay", nil
		},
		resumeFn: func(_ context.Context, tenantID string, _ product.ActorRef, startupID string, timeout time.Duration) (product.DevelopmentEnvironment, error) {
			if startupID == "missing" {
				return product.DevelopmentEnvironment{}, product.ErrNotFound
			}
			if timeout != 15*time.Second {
				t.Fatalf("resume timeout = %v, want 15s", timeout)
			}
			return product.DevelopmentEnvironment{
				ID:               startupID,
				TenantID:         tenantID,
				WorkspaceID:      "ws_1",
				SlotKey:          "primary",
				GuestID:          "secret-backend-guest-id-never-expose",
				TemplateID:       product.DevelopmentTemplateID,
				TemplateRevision: "sha256:" + strings.Repeat("a", 64),
				RevisionID:       "rev_1",
				State:            "ready",
				Attempt:          2,
				StartedAt:        now,
				UpdatedAt:        now,
			}, nil
		},
	}

	server, err := New(Options{
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        devTestAuthenticator{tokens: map[string]string{"good-token": "tenant-a"}},
		Development:          devSvc,
		SessionEncryptionKey: bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:         "https://product.example.test",
		Clock:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	// Unauthenticated request rejected.
	unauthReq := httptest.NewRequest(http.MethodPost, "https://product.example.test/web/development/workspaces/ws_1/start",
		strings.NewReader(`{"template_id":"coding-shell-base-v1","revision_id":"rev_1"}`))
	unauthRec := httptest.NewRecorder()
	server.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauthRec.Code)
	}

	// Test-only /gate/development route must never be published (404).
	gateReq := httptest.NewRequest(http.MethodPost, "https://product.example.test/gate/development", nil)
	gateRec := httptest.NewRecorder()
	server.ServeHTTP(gateRec, gateReq)
	if gateRec.Code != http.StatusNotFound {
		t.Fatalf("/gate/development status = %d, want 404", gateRec.Code)
	}

	cookie, csrf := loginDevelopmentWebSession(t, server, "good-token")

	// Start without Idempotency-Key fails closed (400).
	noKeyReq := newMutationRequest(http.MethodPost, "https://product.example.test/web/development/workspaces/ws_1/start",
		`{"template_id":"coding-shell-base-v1","revision_id":"rev_1"}`, cookie, csrf)
	noKeyRec := httptest.NewRecorder()
	server.ServeHTTP(noKeyRec, noKeyReq)
	if noKeyRec.Code != http.StatusBadRequest {
		t.Fatalf("missing Idempotency-Key status = %d, want 400", noKeyRec.Code)
	}

	// Unknown JSON field fails closed (400).
	unkReq := newMutationRequest(http.MethodPost, "https://product.example.test/web/development/workspaces/ws_1/start",
		`{"template_id":"coding-shell-base-v1","revision_id":"rev_1","extra":1}`, cookie, csrf)
	unkReq.Header.Set("Idempotency-Key", "idem-1")
	unkRec := httptest.NewRecorder()
	server.ServeHTTP(unkRec, unkReq)
	if unkRec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d, want 400", unkRec.Code)
	}

	// Valid Start returns 201 and never leaks GuestID.
	startReq := newMutationRequest(http.MethodPost, "https://product.example.test/web/development/workspaces/ws_1/start",
		`{"template_id":"coding-shell-base-v1","revision_id":"rev_1","startup_timeout_seconds":20}`, cookie, csrf)
	startReq.Header.Set("Idempotency-Key", "idem-1")
	startRec := httptest.NewRecorder()
	server.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusCreated {
		t.Fatalf("valid start status = %d, body=%s", startRec.Code, startRec.Body.String())
	}
	if gotTenant != "tenant-a" || gotWorkspace != "ws_1" || gotKey != "idem-1" {
		t.Fatalf("unexpected service args: tenant=%q ws=%q key=%q", gotTenant, gotWorkspace, gotKey)
	}
	if strings.Contains(startRec.Body.String(), "secret-backend-guest-id-never-expose") {
		t.Fatalf("response leaked GuestID: %s", startRec.Body.String())
	}
	var envResp developmentEnvironmentDTO
	if err := json.Unmarshal(startRec.Body.Bytes(), &envResp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if envResp.StartupID != "dev_start_1" || envResp.Replayed {
		t.Fatalf("unexpected start response: %+v", envResp)
	}

	// Idempotent replay returns 200 with replayed=true.
	replayReq := newMutationRequest(http.MethodPost, "https://product.example.test/web/development/workspaces/ws_1/start",
		`{"template_id":"coding-shell-base-v1","revision_id":"rev_1"}`, cookie, csrf)
	replayReq.Header.Set("Idempotency-Key", "idem-replay")
	replayRec := httptest.NewRecorder()
	server.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusOK {
		t.Fatalf("replay status = %d, want 200", replayRec.Code)
	}

	// Valid Resume returns 200 and hides GuestID.
	resumeReq := newMutationRequest(http.MethodPost, "https://product.example.test/web/development/startups/dev_start_1/resume",
		`{"timeout_seconds":15}`, cookie, csrf)
	resumeRec := httptest.NewRecorder()
	server.ServeHTTP(resumeRec, resumeReq)
	if resumeRec.Code != http.StatusOK || strings.Contains(resumeRec.Body.String(), "secret-backend-guest-id-never-expose") {
		t.Fatalf("resume status=%d body=%s", resumeRec.Code, resumeRec.Body.String())
	}

	// Missing startup returns 404.
	missReq := newMutationRequest(http.MethodPost, "https://product.example.test/web/development/startups/missing/resume",
		`{"timeout_seconds":15}`, cookie, csrf)
	missRec := httptest.NewRecorder()
	server.ServeHTTP(missRec, missReq)
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("missing resume status = %d, want 404", missRec.Code)
	}
}

func TestDevelopmentRouteUnavailableWhenServiceNil(t *testing.T) {
	server, err := New(Options{
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        devTestAuthenticator{tokens: map[string]string{"good-token": "tenant-a"}},
		SessionEncryptionKey: bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:         "https://product.example.test",
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://product.example.test/web/development/workspaces/ws_1/start", nil)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil development service status = %d, want 503", rec.Code)
	}
}

func loginDevelopmentWebSession(t *testing.T, server *Server, token string) (*http.Cookie, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://product.example.test/web/session", nil)
	req.Header.Set("Origin", "https://product.example.test")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("missing session cookie")
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.CSRFToken == "" {
		t.Fatalf("login body=%s err=%v", rec.Body.String(), err)
	}
	return sessionCookie, body.CSRFToken
}

func newMutationRequest(method, target, payload string, cookie *http.Cookie, csrf string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(payload))
	req.AddCookie(cookie)
	req.Header.Set("Origin", "https://product.example.test")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Content-Type", "application/json")
	return req
}
