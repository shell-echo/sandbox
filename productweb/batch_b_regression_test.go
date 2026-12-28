package productweb

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/product"
	"github.com/shell-echo/sandbox/productapi"
)

type revocableAuth struct {
	mu        sync.Mutex
	principal productapi.Principal
	revoked   bool
}

func (a *revocableAuth) Authenticate(_ context.Context, token string) (productapi.Principal, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.revoked || token == "" {
		return productapi.Principal{}, errors.New("revoked")
	}
	return a.principal, nil
}

func TestBatchBProductWebReauthCSPFormActionAndMultiTabCSRF(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	auth := &revocableAuth{
		principal: productapi.Principal{
			TenantID: "tenant_a",
			Actor:    product.ActorRef{Type: "user", ID: "user_a"},
			Role:     productapi.RoleOwner,
		},
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	srv, err := New(Options{
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        auth,
		PublicOrigin:         "https://product.example.test",
		SessionEncryptionKey: key,
		Clock:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New productweb: %v", err)
	}

	// M-02: index.html has form-action 'none', no name="bearer", and submit disabled until JS runs.
	idxRec := httptest.NewRecorder()
	srv.ServeHTTP(idxRec, webRequest(http.MethodGet, "/", ""))
	if idxRec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", idxRec.Code)
	}
	if !strings.Contains(idxRec.Header().Get("Content-Security-Policy"), "form-action 'none'") {
		t.Fatalf("M-02: expected CSP form-action 'none', got %q", idxRec.Header().Get("Content-Security-Policy"))
	}
	if strings.Contains(idxRec.Body.String(), `name="bearer"`) {
		t.Fatal("M-02: login input must not have name=\"bearer\"")
	}

	// Login to get tab1 CSRF, then GET /web/session for tab2 CSRF.
	cookie, csrfTab1 := loginWebSession(t, srv)
	bootReq := webRequest(http.MethodGet, "/web/session", "")
	bootReq.AddCookie(cookie)
	bootRec := httptest.NewRecorder()
	srv.ServeHTTP(bootRec, bootReq)
	if bootRec.Code != http.StatusOK {
		t.Fatalf("GET /web/session status=%d", bootRec.Code)
	}
	var doc struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(bootRec.Body.Bytes(), &doc)
	if doc.CSRFToken == "" || doc.CSRFToken == csrfTab1 {
		t.Fatalf("expected fresh tab2 CSRF token, got %q", doc.CSRFToken)
	}

	// M-03: Tab1 CSRF token must still work for logout (not invalidated by tab2 bootstrap).
	// First check H-19: role downgrade is observed immediately via re-authentication.
	auth.mu.Lock()
	auth.principal.Role = productapi.RoleViewer
	auth.mu.Unlock()
	checkReq := webRequest(http.MethodGet, "/web/session", "")
	checkReq.AddCookie(cookie)
	checkRec := httptest.NewRecorder()
	srv.ServeHTTP(checkRec, checkReq)
	if checkRec.Code != http.StatusOK || !strings.Contains(checkRec.Body.String(), `"role":"viewer"`) {
		t.Fatalf("H-19: expected immediate role refresh to viewer, got %d %s", checkRec.Code, checkRec.Body.String())
	}

	// M-03: Tab1 CSRF still accepted on DELETE /web/session.
	logoutReq := webRequest(http.MethodDelete, "/web/session", "")
	logoutReq.AddCookie(cookie)
	logoutReq.Header.Set("Origin", "https://product.example.test")
	logoutReq.Header.Set("X-CSRF-Token", csrfTab1)
	logoutRec := httptest.NewRecorder()
	srv.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusNoContent {
		t.Fatalf("M-03: expected tab1 CSRF logout to succeed (204), got %d %s", logoutRec.Code, logoutRec.Body.String())
	}

	// H-19: Revoking upstream token immediately invalidates session on next request.
	cookie2, _ := loginWebSession(t, srv)
	auth.mu.Lock()
	auth.revoked = true
	auth.mu.Unlock()
	revReq := webRequest(http.MethodGet, "/web/session", "")
	revReq.AddCookie(cookie2)
	revRec := httptest.NewRecorder()
	srv.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusUnauthorized {
		t.Fatalf("H-19: expected 401 immediately after upstream token revocation, got %d", revRec.Code)
	}

	// M-03: Embedded app.js must release terminal control leases on WS init error,
	// socket close/error, explicit disconnect, and pagehide (with keepalive: true),
	// and the /web releaseControlLease route must accept that request end-to-end.
	jsRec := httptest.NewRecorder()
	srv.ServeHTTP(jsRec, webRequest(http.MethodGet, "/assets/app.js", ""))
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET /assets/app.js status=%d", jsRec.Code)
	}
	js := jsRec.Body.String()
	for _, needle := range []string{
		"function releaseTerminalLeaseEntry(",
		"state.pendingTerminalLease = leaseEntry;",
		"keepalive: true",
		"productOperations.releaseControlLease",
		"terminal websocket init failed",
		"terminal socket closed",
		"terminal socket error",
		`window.addEventListener("pagehide"`,
		`releaseTerminalLeaseEntry(state.terminalLease, "page unloading", { keepalive: true })`,
		`releaseTerminalLeaseEntry(state.pendingTerminalLease, "page unloading", { keepalive: true })`,
		// M-06 & H-R01: workspace switch must synchronously clear stale files/recordings
		// and reset file path to "" (valid guest root path, NOT "/").
		`$("#file-path").value = "";`,
		`const fileBody = $("#file-list");`,
		`fileBody.replaceChildren();`,
		`const recBody = $("#recording-list");`,
		`recBody.replaceChildren();`,
	} {
		if !strings.Contains(js, needle) {
			t.Fatalf("M-03/M-06: expected app.js to contain %q", needle)
		}
	}
	if strings.Contains(js, `$("#file-path").value = "/";`) {
		t.Fatal(`H-R01: app.js must reset #file-path to "" (backend root), not "/"`)
	}
	// Verify loadRecordings clears #recording-list on fetch error while honoring workspaceSwitchSeq,
	// and switching to a workspace without browser/desktop replaces the loading placeholder.
	if !strings.Contains(js, `if (expectedSeq === state.workspaceSwitchSeq && state.workspace?.workspace_id === targetWorkspaceId)`) {
		t.Fatal("M-06: expected loadRecordings error handler to guard clearing #recording-list with expectedSeq")
	}
	if !strings.Contains(js, `appendEmptyRow(recBody, 6, "当前工作空间未启用浏览器或桌面能力")`) {
		t.Fatal("M-06: expected selectWorkspace to replace recording loading placeholder when browser/desktop are unavailable")
	}
	if !strings.Contains(js, `appendEmptyRow(recBody, 6, "工作空间加载失败")`) {
		t.Fatal("M-R04-01: expected selectWorkspace to replace recording loading placeholder if getWorkspace fails")
	}

	// Behavioral end-to-end check over real HTTPS transport: releaseControlLease
	// POST on /web with CSRF + Idempotency-Key + {fence, reason} reaches ProductAPI.
	var (
		relMu            sync.Mutex
		gotReleaseMethod string
		gotReleasePath   string
		gotReleaseBody   string
	)
	auth.mu.Lock()
	auth.revoked = false
	auth.principal.Role = productapi.RoleOwner
	auth.mu.Unlock()
	ts := httptest.NewUnstartedServer(nil)
	liveOrigin := "https://" + ts.Listener.Addr().String()
	srvRelease, err := New(Options{
		ProductAPI: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			buf := new(strings.Builder)
			var raw [1024]byte
			n, _ := r.Body.Read(raw[:])
			buf.Write(raw[:n])
			relMu.Lock()
			gotReleaseMethod = r.Method
			gotReleasePath = r.URL.Path
			gotReleaseBody = buf.String()
			relMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}),
		Authenticator:        auth,
		PublicOrigin:         liveOrigin,
		SessionEncryptionKey: key,
		Clock:                func() time.Time { return now },
	})
	if err != nil {
		ts.Close()
		t.Fatalf("New productweb release test: %v", err)
	}
	ts.Config.Handler = srvRelease
	ts.StartTLS()
	defer ts.Close()

	client := ts.Client()
	loginReq, err := http.NewRequest(http.MethodPost, ts.URL+"/web/session", nil)
	if err != nil {
		t.Fatalf("NewRequest login: %v", err)
	}
	loginReq.Header.Set("Origin", ts.URL)
	loginReq.Header.Set("Authorization", "Bearer bearer-live-test")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		t.Fatalf("live POST /web/session: %v", err)
	}
	defer loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusCreated {
		t.Fatalf("live POST /web/session status=%d", loginResp.StatusCode)
	}
	var loginDoc struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(loginResp.Body).Decode(&loginDoc); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if len(loginResp.Cookies()) == 0 || loginDoc.CSRFToken == "" {
		t.Fatalf("expected session cookie and csrf_token from live login")
	}

	relReq, err := http.NewRequest(http.MethodPost, ts.URL+"/web/api/v1/workspaces/ws-1/control-leases/lease-1:release", strings.NewReader(`{"fence":7,"reason":"page unloading"}`))
	if err != nil {
		t.Fatalf("NewRequest release: %v", err)
	}
	relReq.Header.Set("Origin", ts.URL)
	relReq.Header.Set("Content-Type", "application/json")
	relReq.Header.Set("X-CSRF-Token", loginDoc.CSRFToken)
	relReq.Header.Set("Idempotency-Key", "control-release-test-1")
	for _, c := range loginResp.Cookies() {
		relReq.AddCookie(c)
	}
	relResp, err := client.Do(relReq)
	if err != nil {
		t.Fatalf("live POST /web releaseControlLease: %v", err)
	}
	defer relResp.Body.Close()
	if relResp.StatusCode != http.StatusNoContent {
		t.Fatalf("M-03: expected 204 from live /web releaseControlLease, got %d", relResp.StatusCode)
	}
	relMu.Lock()
	m, p, b := gotReleaseMethod, gotReleasePath, gotReleaseBody
	relMu.Unlock()
	if m != http.MethodPost || p != "/api/v1/workspaces/ws-1/control-leases/lease-1:release" || !strings.Contains(b, `"fence":7`) {
		t.Fatalf("M-03: unexpected forwarded release request: %s %s %s", m, p, b)
	}
}
