package fleet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

type testSource struct {
	mu   sync.Mutex
	snap fleetcore.SourceSnapshot
}

func (s *testSource) Descriptor() fleetcore.SourceDescriptor {
	return fleetcore.SourceDescriptor{Name: "solo_composable"}
}

func (s *testSource) Fetch(_ context.Context) (fleetcore.SourceSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snap, nil
}

func setupTestFleetServer(t *testing.T, tlsMode bool) (*Server, *fleetcore.AdminAuthenticator, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	credPath := filepath.Join(dir, "fleet-admins.json")
	adminToken := "fleet-admin-super-secret-token-0123456789"
	sum := sha256.Sum256([]byte(adminToken))
	doc := fmt.Sprintf(`{
		"version": 1,
		"admins": [
			{"subject": "ops-root", "role": "fleet_admin", "token_sha256": %q, "scopes": ["fleet:read"]}
		]
	}`, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(credPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := fleetcore.LoadAdminAuthenticator(credPath)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	src := &testSource{
		snap: fleetcore.SourceSnapshot{
			ObservedAt: now,
			Workspaces: []fleetcore.RawWorkspace{
				{
					WorkspaceID:      "ws-internal-raw-01",
					TenantID:         "tenant-raw-secret",
					Generation:       3,
					State:            "ready",
					IsolationProfile: fleetcore.IsolationStandard,
					NetworkPolicyRef: "dev-approved-web",
					CreatedAt:        now.Add(-5 * time.Minute),
					Slots: []fleetcore.RawSlot{
						{
							SlotID:           "docker-deadbeef1234567890",
							CapabilityID:     "coding",
							SlotGeneration:   1,
							AccessMode:       "control",
							State:            "ready",
							MemoryLimitBytes: 512 << 20,
							EgressPolicyRef:  "dev-approved-web",
							LastErrorCode:    "exec failed at /Users/host/secret/path 10.200.1.5",
							CreatedAt:        now.Add(-5 * time.Minute),
							LastActivity:     now.Add(-1 * time.Minute),
						},
					},
				},
			},
		},
	}
	proj, err := fleetcore.NewProjection(fleetcore.ProjectionConfig{StaleAfter: time.Minute}, []fleetcore.InventorySource{src}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	proj.SyncOnce(context.Background())

	origin := "http://127.0.0.1:8088"
	if tlsMode {
		origin = "https://fleet.example.test:8443"
	}
	opts := Options{
		Host:                  "127.0.0.1",
		Port:                  8088,
		AllowedOrigins:        []string{origin},
		TLSMode:               tlsMode,
		Authenticator:         auth,
		Projection:            proj,
		MaxConcurrentRequests: 8,
	}
	if tlsMode {
		opts.Host = "fleet.example.test"
		opts.Port = 8443
	}
	srv, err := New(opts)
	if err != nil {
		if tlsMode {
			return nil, auth, credPath, adminToken, origin
		}
		t.Fatalf("New fleet server: %v", err)
	}
	return srv, auth, credPath, adminToken, origin
}

func doReq(srv http.Handler, method, target, host string, headers map[string]string, cookies []*http.Cookie, body string) *httptest.ResponseRecorder {
	var rBody io.Reader
	if body != "" {
		rBody = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rBody)
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func loginSession(t *testing.T, srv *Server, host, origin, token string) ([]*http.Cookie, string) {
	t.Helper()
	rec := doReq(srv, http.MethodPost, "/auth/session", host, map[string]string{
		"Origin":        origin,
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	}, nil, "{}")
	if rec.Code != http.StatusCreated {
		t.Fatalf("login failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var doc struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.CSRFToken == "" {
		t.Fatalf("missing csrf_token in login response: %s", rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected session cookies: %+v", cookies)
	}
	return cookies, doc.CSRFToken
}

func TestFleetServerFailClosedAuthStaticAssetsHostOriginCSRFAndSanitization(t *testing.T) {
	srv, auth, credPath, adminToken, origin := setupTestFleetServer(t, false)
	host := "127.0.0.1:8088"

	// 1. Unauthenticated requests to /, /assets/*, /api/v1/*, /health, /metrics MUST fail with 401.
	for _, tc := range []struct {
		method string
		path   string
		accept string
	}{
		{http.MethodGet, "/", "application/json"},
		{http.MethodGet, "/", "text/html,application/xhtml+xml"},
		{http.MethodGet, "/assets/app.js", "*/*"},
		{http.MethodGet, "/assets/rfb.js", "*/*"},
		{http.MethodGet, "/assets/app.css", "*/*"},
		{http.MethodGet, "/api/v1/overview", "application/json"},
		{http.MethodGet, "/api/v1/workspaces", "application/json"},
		{http.MethodPost, "/api/v1/workspaces", "application/json"},
		{http.MethodGet, "/health", "*/*"},
		{http.MethodGet, "/metrics", "*/*"},
		{http.MethodGet, "/auth/session", "application/json"},
	} {
		rec := doReq(srv, tc.method, tc.path, host, map[string]string{"Accept": tc.accept}, nil, "")
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s (Accept=%s): got %d want 401", tc.method, tc.path, tc.accept, rec.Code)
		}
		assertSecurityHeaders(t, rec.Header())
		if strings.Contains(rec.Body.String(), "kpi-workspaces") {
			t.Fatalf("unauthenticated %s leaked console HTML", tc.path)
		}
	}

	// 2. DNS rebinding / bad Host rejected with 403 even on /login; /auth/logo.png serves official PNG brand icon.
	for _, badHost := range []string{"evil.example:8088", "localhost:8088", "127.0.0.1:8088.", "127.0.0.1:9999"} {
		rec := doReq(srv, http.MethodGet, "/login", badHost, nil, nil, "")
		if rec.Code != http.StatusForbidden {
			t.Errorf("bad host %q: got %d want 403", badHost, rec.Code)
		}
	}
	logoRec := doReq(srv, http.MethodGet, "/auth/logo.png", host, map[string]string{"Sec-Fetch-Site": "same-origin"}, nil, "")
	if logoRec.Code != http.StatusOK || logoRec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("GET /auth/logo.png got status=%d ct=%q len=%d", logoRec.Code, logoRec.Header().Get("Content-Type"), logoRec.Body.Len())
	}
	logoCfg, err := png.DecodeConfig(bytes.NewReader(logoRec.Body.Bytes()))
	if err != nil || logoCfg.Width != 128 || logoCfg.Height != 128 {
		t.Fatalf("GET /auth/logo.png invalid PNG config=(%dx%d, err=%v)", logoCfg.Width, logoCfg.Height, err)
	}
	if _, err := png.Decode(bytes.NewReader(logoRec.Body.Bytes())); err != nil {
		t.Fatalf("GET /auth/logo.png full PNG decode failed: %v", err)
	}
	assertSecurityHeaders(t, logoRec.Header())
	if headLogo := doReq(srv, http.MethodHead, "/auth/logo.png", host, map[string]string{"Sec-Fetch-Site": "none"}, nil, ""); headLogo.Code != http.StatusOK || headLogo.Body.Len() != 0 {
		t.Fatalf("HEAD /auth/logo.png got status=%d bodyLen=%d want 200/0", headLogo.Code, headLogo.Body.Len())
	}
	if postLogo := doReq(srv, http.MethodPost, "/auth/logo.png", host, map[string]string{"Origin": origin}, nil, ""); postLogo.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /auth/logo.png got %d want 405", postLogo.Code)
	}
	if badHostLogo := doReq(srv, http.MethodGet, "/auth/logo.png", "evil.example:8088", nil, nil, ""); badHostLogo.Code != http.StatusForbidden {
		t.Fatalf("bad Host /auth/logo.png got %d want 403", badHostLogo.Code)
	}
	if crossSiteLogo := doReq(srv, http.MethodGet, "/auth/logo.png", host, map[string]string{"Sec-Fetch-Site": "cross-site"}, nil, ""); crossSiteLogo.Code != http.StatusForbidden {
		t.Fatalf("cross-site /auth/logo.png got %d want 403", crossSiteLogo.Code)
	}
	if authHdrLogo := doReq(srv, http.MethodGet, "/auth/logo.png", host, map[string]string{"Authorization": "Bearer " + adminToken}, nil, ""); authHdrLogo.Code != http.StatusBadRequest {
		t.Fatalf("Authorization header on /auth/logo.png got %d want 400", authHdrLogo.Code)
	}
	if badLogoQ := doReq(srv, http.MethodGet, "/auth/logo.png?v=1", host, nil, nil, ""); badLogoQ.Code != http.StatusBadRequest {
		t.Fatalf("GET /auth/logo.png?v=1 got %d want 400", badLogoQ.Code)
	}

	// 3. Cross-Origin, null Origin, sibling-port Origin, and same-site/cross-site Sec-Fetch-Site rejected with 403.
	for _, hdrs := range []map[string]string{
		{"Origin": "http://evil.example"},
		{"Origin": "null"},
		{"Origin": "http://127.0.0.1:3000"},
		{"Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Site": "same-site"},
	} {
		rec := doReq(srv, http.MethodGet, "/api/v1/overview", host, hdrs, nil, "")
		if rec.Code != http.StatusForbidden {
			t.Errorf("headers %+v: got %d want 403", hdrs, rec.Code)
		}
	}

	// 4. Wrong token / local tenant token fails with 401; form-encoded login body fails with 400.
	recBadTok := doReq(srv, http.MethodPost, "/auth/session", host, map[string]string{
		"Origin":        origin,
		"Authorization": "Bearer local-tenant-token-not-fleet-admin",
	}, nil, "")
	if recBadTok.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token got %d want 401", recBadTok.Code)
	}
	recForm := doReq(srv, http.MethodPost, "/auth/session", host, map[string]string{
		"Origin":        origin,
		"Authorization": "Bearer " + adminToken,
		"Content-Type":  "application/x-www-form-urlencoded",
	}, nil, "a=b")
	if recForm.Code != http.StatusBadRequest {
		t.Fatalf("form-encoded body got %d want 400", recForm.Code)
	}

	// 5. Valid login succeeds and unlocks /, /assets/*, and /api/v1/*.
	cookies, csrf := loginSession(t, srv, host, origin, adminToken)

	// Authorization header on session-authenticated /api/v1/* must be rejected.
	recAuthHdr := doReq(srv, http.MethodGet, "/api/v1/overview", host, map[string]string{
		"Authorization": "Bearer " + adminToken,
	}, cookies, "")
	if recAuthHdr.Code != http.StatusBadRequest {
		t.Fatalf("Authorization header on /api/v1/overview got %d want 400", recAuthHdr.Code)
	}

	// Cookie tossing (duplicate session cookie) must fail closed with 401.
	dupCookies := []*http.Cookie{cookies[0], {Name: cookies[0].Name, Value: strings.Repeat("a", 43)}}
	recDup := doReq(srv, http.MethodGet, "/api/v1/overview", host, nil, dupCookies, "")
	if recDup.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate cookie got %d want 401", recDup.Code)
	}

	// Protected static assets & pages succeed with valid session.
	for _, path := range []string{"/", "/assets/app.js", "/assets/rfb.js", "/assets/app.css"} {
		rec := doReq(srv, http.MethodGet, path, host, map[string]string{"Sec-Fetch-Site": "same-origin"}, cookies, "")
		if rec.Code != http.StatusOK {
			t.Errorf("authenticated GET %s: got %d want 200", path, rec.Code)
		}
		assertSecurityHeaders(t, rec.Header())
	}

	// Read-only API enforcement: POST/PUT/PATCH/DELETE on /api/v1/* -> 405.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := doReq(srv, method, "/api/v1/workspaces", host, map[string]string{"Origin": origin}, cookies, "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/v1/workspaces: got %d want 405", method, rec.Code)
		}
	}

	// Unknown query params, malformed raw queries, invalid enum filter -> 400.
	if rec := doReq(srv, http.MethodGet, "/api/v1/overview?foo=bar", host, nil, cookies, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown query param on overview got %d want 400", rec.Code)
	}
	if rec := doReq(srv, http.MethodGet, "/api/v1/overview?%ZZ=1", host, nil, cookies, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed query on overview got %d want 400", rec.Code)
	}
	if rec := doReq(srv, http.MethodGet, "/api/v1/workspaces?limit=10;bogus=1", host, nil, cookies, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("semicolon query on workspaces got %d want 400", rec.Code)
	}
	if rec := doReq(srv, http.MethodGet, "/api/v1/workspaces?state=bogus", host, nil, cookies, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid state filter got %d want 400", rec.Code)
	}

	// Empty query parameter values must be rejected with 400 (L4).
	for _, badTarget := range []string{
		"/api/v1/workspaces?limit=",
		"/api/v1/workspaces?state=",
		"/api/v1/workspaces?anomaly=",
		"/api/v1/workspaces?cursor=",
	} {
		if rec := doReq(srv, http.MethodGet, badTarget, host, nil, cookies, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s got %d want 400", badTarget, rec.Code)
		}
	}
	// Duplicate raw Cookie header with malformed second cookie must fail closed (L4).
	recBadRawCookie := doReq(srv, http.MethodGet, "/api/v1/overview", host, map[string]string{
		"Cookie": cookies[0].Name + "=" + cookies[0].Value + "; " + cookies[0].Name + "=\"bad",
	}, nil, "")
	if recBadRawCookie.Code != http.StatusUnauthorized {
		t.Fatalf("malformed duplicate raw cookie got %d want 401", recBadRawCookie.Code)
	}

	// Overview + List + Detail JSON sanitization regression.
	recOv := doReq(srv, http.MethodGet, "/api/v1/overview", host, nil, cookies, "")
	if recOv.Code != http.StatusOK {
		t.Fatalf("overview got %d: %s", recOv.Code, recOv.Body.String())
	}
	recList := doReq(srv, http.MethodGet, "/api/v1/workspaces?limit=10", host, nil, cookies, "")
	if recList.Code != http.StatusOK {
		t.Fatalf("list got %d: %s", recList.Code, recList.Body.String())
	}
	var listResp fleetcore.WorkspaceListResponse
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil || len(listResp.Items) != 1 {
		t.Fatalf("decode listResp: err=%v len=%d", err, len(listResp.Items))
	}
	recDet := doReq(srv, http.MethodGet, "/api/v1/workspaces/"+listResp.Items[0].ResourceRef, host, nil, cookies, "")
	if recDet.Code != http.StatusOK {
		t.Fatalf("detail got %d: %s", recDet.Code, recDet.Body.String())
	}
	combined := recOv.Body.String() + "\n" + recList.Body.String() + "\n" + recDet.Body.String()
	for _, forbidden := range []string{
		"ws-internal-raw-01",
		"tenant-raw-secret",
		"docker-deadbeef1234567890",
		"/Users/host/secret/path",
		"10.200.1.5",
		adminToken,
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("API response leaked sensitive string %q", forbidden)
		}
	}

	// 6. CSRF check on logout (DELETE /auth/session).
	recNoCSRF := doReq(srv, http.MethodDelete, "/auth/session", host, map[string]string{"Origin": origin}, cookies, "")
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF got %d want 403", recNoCSRF.Code)
	}
	recBadCSRF := doReq(srv, http.MethodDelete, "/auth/session", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": "wrong-csrf",
	}, cookies, "")
	if recBadCSRF.Code != http.StatusForbidden {
		t.Fatalf("logout with wrong CSRF got %d want 403", recBadCSRF.Code)
	}
	recLogout := doReq(srv, http.MethodDelete, "/auth/session", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": csrf,
	}, cookies, "")
	if recLogout.Code != http.StatusNoContent {
		t.Fatalf("logout got %d want 204", recLogout.Code)
	}
	// Revoked session is immediately rejected.
	if recAfter := doReq(srv, http.MethodGet, "/api/v1/overview", host, nil, cookies, ""); recAfter.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session got %d want 401", recAfter.Code)
	}

	// 7. Credential reload revokes active sessions, prevents resurrection on
	// re-add, and frees session capacity immediately (H4).
	cookies2, _ := loginSession(t, srv, host, origin, adminToken)
	origSum := sha256.Sum256([]byte(adminToken))
	origDoc := fmt.Sprintf(`{"version":1,"admins":[{"subject":"ops-root","role":"fleet_admin","token_sha256":%q,"scopes":["fleet:read"]}]}`, hex.EncodeToString(origSum[:]))
	newSum := sha256.Sum256([]byte("brand-new-rotated-admin-token-9876543210"))
	rotatedDoc := fmt.Sprintf(`{"version":1,"admins":[{"subject":"ops-rotated","role":"fleet_admin","token_sha256":%q,"scopes":["fleet:read"]}]}`, hex.EncodeToString(newSum[:]))
	if err := os.WriteFile(credPath, []byte(rotatedDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := auth.Reload(); err != nil {
		t.Fatal(err)
	}
	// Reload hook must have proactively purged the revoked session even before any request.
	if remainingAfterPurge := srv.sessions.Len(); remainingAfterPurge != 0 {
		t.Fatalf("expected 0 sessions after reload purge, got %d", remainingAfterPurge)
	}
	// Re-adding the original token hash MUST NOT resurrect cookies2!
	if err := os.WriteFile(credPath, []byte(origDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := auth.Reload(); err != nil {
		t.Fatal(err)
	}
	if recResurrect := doReq(srv, http.MethodGet, "/api/v1/overview", host, nil, cookies2, ""); recResurrect.Code != http.StatusUnauthorized {
		t.Fatalf("removed-then-readded token resurrected old session: got %d want 401", recResurrect.Code)
	}
}

func TestFleetServerLoginBodyValidationAndRateLimit(t *testing.T) {
	srv, _, _, adminToken, origin := setupTestFleetServer(t, false)
	host := "127.0.0.1:8088"

	// Whitespace-only non-JSON body must be rejected (L4).
	if rec := doReq(srv, http.MethodPost, "/auth/session", host, map[string]string{
		"Origin":        origin,
		"Authorization": "Bearer " + adminToken,
	}, nil, "   "); rec.Code != http.StatusBadRequest {
		t.Fatalf("whitespace-only non-JSON login body got %d want 400", rec.Code)
	}
	// JSON null login body & non-JSON media type prefix must be rejected.
	if rec := doReq(srv, http.MethodPost, "/auth/session", host, map[string]string{
		"Origin":        origin,
		"Authorization": "Bearer " + adminToken,
		"Content-Type":  "application/json",
	}, nil, "null"); rec.Code != http.StatusBadRequest {
		t.Fatalf("JSON null login body got %d want 400", rec.Code)
	}
	if rec := doReq(srv, http.MethodPost, "/auth/session", host, map[string]string{
		"Origin":        origin,
		"Authorization": "Bearer " + adminToken,
		"Content-Type":  "application/json-evil",
	}, nil, "{}"); rec.Code != http.StatusBadRequest {
		t.Fatalf("application/json-evil login body got %d want 400", rec.Code)
	}
	// Exhaust burst (5 total) and verify 429 rate limiting.
	got429 := false
	for i := 0; i < 6; i++ {
		rec := doReq(srv, http.MethodPost, "/auth/session", host, map[string]string{
			"Origin":        origin,
			"Authorization": "Bearer wrong-token",
		}, nil, "")
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 FLEET_RATE_LIMITED after exceeding login burst")
	}
}

func TestFleetServerRejectsTLSModeInPhase1(t *testing.T) {
	srv, _, _, _, _ := setupTestFleetServer(t, true)
	if srv != nil {
		t.Fatal("expected TLSMode=true to be rejected fail-closed in Phase 1 until real TLS listener is wired")
	}
}

func TestFleetServerRejectsPort80AndNonLoopbackPreboundListener(t *testing.T) {
	srv, auth, _, _, _ := setupTestFleetServer(t, false)
	proj := srv.projection

	// M9: Port 80 must be rejected in Solo HTTP mode.
	if _, err := New(Options{
		Host:          "127.0.0.1",
		Port:          80,
		Authenticator: auth,
		Projection:    proj,
	}); err == nil {
		t.Fatal("expected Port=80 to be rejected in Solo HTTP mode")
	}

	// H2: Non-loopback pre-bound listener (0.0.0.0) must be rejected fail-closed.
	wildLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen 0.0.0.0:0: %v", err)
	}
	defer wildLn.Close()
	wildPort := wildLn.Addr().(*net.TCPAddr).Port
	if _, err := New(Options{
		Host:          "127.0.0.1",
		Port:          wildPort,
		Listener:      wildLn,
		Authenticator: auth,
		Projection:    proj,
	}); err == nil {
		t.Fatal("expected wildcard 0.0.0.0 pre-bound listener to be rejected")
	}
}

func TestFleetServerLiveTCPRejectsOptionsStarAndAbsoluteFormURI(t *testing.T) {
	baseSrv, auth, _, adminToken, _ := setupTestFleetServer(t, false)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	host := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	origin := "http://" + host

	liveSrv, err := New(Options{
		Host:           "127.0.0.1",
		Port:           port,
		Listener:       ln,
		AllowedOrigins: []string{origin},
		Authenticator:  auth,
		Projection:     baseSrv.projection,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("New with pre-bound loopback listener: %v", err)
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- liveSrv.Startup(runCtx) }()
	defer func() {
		cancelRun()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = liveSrv.Shutdown(shutCtx)
		<-serveErr
	}()

	// Verify raw TCP OPTIONS * and absolute-form request target are both rejected
	// with security headers intact (M1).
	for _, rawReq := range []string{
		fmt.Sprintf("OPTIONS * HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host),
		fmt.Sprintf("GET http://%s/login HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host, host),
	} {
		conn, err := net.DialTimeout("tcp", host, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", host, err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(conn, rawReq); err != nil {
			_ = conn.Close()
			t.Fatalf("write raw request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("read response for %q: %v", rawReq, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("raw request %q: got status %d want 400", rawReq, resp.StatusCode)
		}
		assertSecurityHeaders(t, resp.Header)
	}

	// Verify real HTTP client login succeeds over the pre-bound loopback listener.
	req, err := http.NewRequest(http.MethodPost, origin+"/auth/session", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("real HTTP login failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("real HTTP login status = %d, want 201", resp.StatusCode)
	}
}

func TestFleetServerDuplicateCookieOnLoginNilReceiverAndExactIdleExpiry(t *testing.T) {
	// L1: Nil *Server receiver fails closed with 503 and security headers (no panic).
	var nilSrv *Server
	nilRec := doReq(nilSrv, http.MethodGet, "/login", "127.0.0.1:8088", nil, nil, "")
	if nilRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil Server got %d want 503", nilRec.Code)
	}
	assertSecurityHeaders(t, nilRec.Header())

	// M6: Duplicate session cookie on POST /auth/session rejected with 400 without
	// revoking the active session or minting a new one.
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	baseSrv, auth, _, adminToken, origin := setupTestFleetServer(t, false)
	srv, err := New(Options{
		Host:           "127.0.0.1",
		Port:           8088,
		AllowedOrigins: []string{origin},
		Authenticator:  auth,
		Projection:     baseSrv.projection,
		SessionTTL:     30 * time.Minute,
		IdleTTL:        5 * time.Minute,
		Clock:          clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	host := "127.0.0.1:8088"
	cookies, _ := loginSession(t, srv, host, origin, adminToken)

	dupLoginRec := doReq(srv, http.MethodPost, "/auth/session", host, map[string]string{
		"Origin":        origin,
		"Authorization": "Bearer " + adminToken,
		"Content-Type":  "application/json",
	}, []*http.Cookie{cookies[0], {Name: cookies[0].Name, Value: strings.Repeat("b", 43)}}, "{}")
	if dupLoginRec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate cookie on login got %d want 400", dupLoginRec.Code)
	}
	// Existing session remains intact.
	if rec := doReq(srv, http.MethodGet, "/api/v1/overview", host, nil, cookies, ""); rec.Code != http.StatusOK {
		t.Fatalf("existing session should remain active after rejected duplicate-cookie login, got %d", rec.Code)
	}

	// L2: Advancing clock by exact IdleTTL (5m) MUST expire the session (>= boundary).
	advance(5 * time.Minute)
	if rec := doReq(srv, http.MethodGet, "/api/v1/overview", host, nil, cookies, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("exact IdleTTL boundary got %d want 401", rec.Code)
	}
}

func TestLoginHTMLPreventsGETTokenLeak(t *testing.T) {
	raw, err := embeddedAssets.ReadFile("assets/login.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	if strings.Contains(html, `name="token"`) {
		t.Fatal("login.html password input must not have name attribute (prevents GET query token leak)")
	}
	if !strings.Contains(html, `id="submit-btn" type="submit" disabled`) {
		t.Fatal("login.html submit button must default to disabled until login.js binds submit handler")
	}
}

func TestFleetServerOverloadReturns429(t *testing.T) {
	srv, _, _, _, _ := setupTestFleetServer(t, false)
	// Saturate concurrency semaphore.
	for i := 0; i < cap(srv.concurrencySem); i++ {
		srv.concurrencySem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(srv.concurrencySem); i++ {
			<-srv.concurrencySem
		}
	}()
	rec := doReq(srv, http.MethodGet, "/login", "127.0.0.1:8088", nil, nil, "")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("saturated Fleet server got %d want 429", rec.Code)
	}
}

func TestEmbeddedAssetsZeroCDNZeroXSSZeroStorage(t *testing.T) {
	entries, err := embeddedAssets.ReadDir("assets")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 6 {
		t.Fatalf("expected embedded login and app assets, got %d", len(entries))
	}
	forbiddenSnippets := []string{
		"http://",
		"https://",
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"localStorage",
		"sessionStorage",
		"<style",
		"onload=",
		"onclick=",
	}
	for _, entry := range entries {
		raw, err := embeddedAssets.ReadFile("assets/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(entry.Name(), ".png") {
			cfg, err := png.DecodeConfig(bytes.NewReader(raw))
			if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 512 || cfg.Height > 512 {
				t.Errorf("embedded PNG %q invalid or out-of-bounds: %dx%d err=%v", entry.Name(), cfg.Width, cfg.Height, err)
			}
			continue
		}
		text := string(raw)
		for _, bad := range forbiddenSnippets {
			if strings.Contains(text, bad) {
				t.Errorf("embedded asset %q contains forbidden snippet %q", entry.Name(), bad)
			}
		}
		if strings.HasSuffix(entry.Name(), ".html") && strings.Contains(text, "<script>") {
			t.Errorf("embedded HTML %q contains inline <script>", entry.Name())
		}
	}
	for _, bad := range forbiddenSnippets {
		if strings.Contains(unauthenticatedRootHTML, bad) {
			t.Errorf("unauthenticatedRootHTML contains forbidden snippet %q", bad)
		}
	}
	if strings.Contains(strings.ToLower(unauthenticatedRootHTML), "<script") {
		t.Errorf("unauthenticatedRootHTML contains <script> tag")
	}
}

func assertSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	csp := h.Get("Content-Security-Policy")
	directives := make(map[string]struct{})
	for _, part := range strings.Split(csp, ";") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			directives[trimmed] = struct{}{}
		}
	}
	for _, required := range []string{"default-src 'none'", "script-src 'self'", "connect-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"} {
		if _, ok := directives[required]; !ok {
			t.Errorf("CSP %q missing exact directive %q", csp, required)
		}
	}
	_, hasImgSelf := directives["img-src 'self'"]
	_, hasImgSelfBlob := directives["img-src 'self' blob:"]
	if !hasImgSelf && !hasImgSelfBlob {
		t.Errorf("CSP %q missing exact img-src directive ('self' or 'self' blob:)", csp)
	}
	if h.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", h.Get("Cache-Control"))
	}
	if h.Get("X-Frame-Options") != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", h.Get("X-Frame-Options"))
	}
	if h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", h.Get("X-Content-Type-Options"))
	}
	if h.Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Errorf("Cross-Origin-Resource-Policy = %q, want same-origin", h.Get("Cross-Origin-Resource-Policy"))
	}
}

type stubExtraPromWriter struct {
	text string
}

func (s *stubExtraPromWriter) WritePrometheus(w io.Writer) error {
	_, err := io.WriteString(w, s.text)
	return err
}

func TestFleetServerInstancesRuntimesWorkspaceFiltersAndMetricsExtraWriters(t *testing.T) {
	dir := t.TempDir()
	credPath := filepath.Join(dir, "fleet-admins.json")
	adminToken := "fleet-admin-monitoring-upgrade-token-98765"
	sum := sha256.Sum256([]byte(adminToken))
	doc := fmt.Sprintf(`{"version":1,"admins":[{"subject":"ops-mon","role":"fleet_admin","token_sha256":%q,"scopes":["fleet:read"]}]}`, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(credPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := fleetcore.LoadAdminAuthenticator(credPath)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	src := &testSource{
		snap: fleetcore.SourceSnapshot{
			ObservedAt: now,
			Runtime: &fleetcore.RawRuntimeSummary{
				RuntimeKind:      "docker",
				IsolationProfile: fleetcore.IsolationHardened,
				Healthy:          true,
				Version:          "29.10.1",
				Capabilities:     []string{"file_transfer", "exec_stream", "projected_tmpfs"},
				ObservedAt:       now,
			},
			Catalog: &fleetcore.RawCatalogSummary{
				Available:    true,
				Revision:     2,
				BuiltinTotal: 1,
				EnabledTotal: 1,
				Capabilities: []fleetcore.RawCatalogCapability{
					{ID: "coding", Source: "builtin", Version: "1.0.0", Category: "coding", AdapterKind: "exec", Enabled: true, WorkspaceMountMode: "rw"},
				},
			},
			Workspaces: []fleetcore.RawWorkspace{
				{
					WorkspaceID:      "ws-s3",
					TenantID:         "ten-a",
					Generation:       1,
					State:            "ready",
					RuntimeKind:      "docker",
					IsolationProfile: fleetcore.IsolationHardened,
					Storage:          &fleetcore.RawStorageSummary{Backend: "s3", SyncState: "hydrated"},
					Slots: []fleetcore.RawSlot{
						{SlotID: "slot-s3", CapabilityID: "coding", CapabilitySource: "builtin", SlotGeneration: 1, AccessMode: "control", State: "ready"},
					},
				},
			},
			Instances: []fleetcore.RawInstance{
				{
					InstanceID:       "inst-standalone-raw-secret",
					RuntimeKind:      "apple_container",
					IsolationProfile: fleetcore.IsolationMicroVM,
					WorkloadType:     "coding-data",
					State:            "running",
					StorageBackend:   "posix",
					CreatedAt:        now.Add(-time.Minute),
					StartedAt:        now.Add(-time.Minute),
				},
			},
		},
	}
	metrics := fleetcore.NewMetrics()
	proj, err := fleetcore.NewProjection(fleetcore.ProjectionConfig{StaleAfter: time.Minute}, []fleetcore.InventorySource{src}, nil, metrics)
	if err != nil {
		t.Fatal(err)
	}
	proj.SyncOnce(context.Background())

	host := "127.0.0.1:8089"
	origin := "http://" + host
	srv, err := New(Options{
		Host:           "127.0.0.1",
		Port:           8089,
		AllowedOrigins: []string{origin},
		Authenticator:  auth,
		Projection:     proj,
	})
	if err != nil {
		t.Fatal(err)
	}
	cookies, _ := loginSession(t, srv, host, origin, adminToken)

	// Workspace runtime_kind & storage_backend query filters (valid & invalid).
	recWS := doReq(srv, http.MethodGet, "/api/v1/workspaces?runtime_kind=docker&storage_backend=s3", host, nil, cookies, "")
	if recWS.Code != http.StatusOK {
		t.Fatalf("filtered workspaces got %d: %s", recWS.Code, recWS.Body.String())
	}
	var wsResp fleetcore.WorkspaceListResponse
	if err := json.Unmarshal(recWS.Body.Bytes(), &wsResp); err != nil || len(wsResp.Items) != 1 {
		t.Fatalf("expected 1 filtered workspace, got %+v err=%v", wsResp, err)
	}
	if recBad := doReq(srv, http.MethodGet, "/api/v1/workspaces?runtime_kind=invalid", host, nil, cookies, ""); recBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid runtime_kind got %d want 400", recBad.Code)
	}
	if recBad := doReq(srv, http.MethodGet, "/api/v1/workspaces?storage_backend=invalid", host, nil, cookies, ""); recBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid storage_backend got %d want 400", recBad.Code)
	}

	// GET & HEAD /api/v1/runtimes; reject query params and POST.
	recRT := doReq(srv, http.MethodGet, "/api/v1/runtimes", host, nil, cookies, "")
	if recRT.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/runtimes got %d: %s", recRT.Code, recRT.Body.String())
	}
	var rtResp fleetcore.RuntimesResponse
	if err := json.Unmarshal(recRT.Body.Bytes(), &rtResp); err != nil || len(rtResp.Runtimes) != 1 || rtResp.Catalog == nil {
		t.Fatalf("unexpected /api/v1/runtimes response: %+v err=%v", rtResp, err)
	}
	if recHead := doReq(srv, http.MethodHead, "/api/v1/runtimes", host, nil, cookies, ""); recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD /api/v1/runtimes got %d len=%d", recHead.Code, recHead.Body.Len())
	}
	if recPost := doReq(srv, http.MethodPost, "/api/v1/runtimes", host, map[string]string{"Origin": origin}, cookies, "{}"); recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/runtimes got %d want 405", recPost.Code)
	}
	if recQ := doReq(srv, http.MethodGet, "/api/v1/runtimes?foo=1", host, nil, cookies, ""); recQ.Code != http.StatusBadRequest {
		t.Fatalf("GET /api/v1/runtimes?foo=1 got %d want 400", recQ.Code)
	}

	// GET /api/v1/instances & /api/v1/instances/{ref}; reject raw IDs and POST.
	recInst := doReq(srv, http.MethodGet, "/api/v1/instances?runtime_kind=apple_container&storage_backend=posix", host, nil, cookies, "")
	if recInst.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/instances got %d: %s", recInst.Code, recInst.Body.String())
	}
	var instList fleetcore.InstanceListResponse
	if err := json.Unmarshal(recInst.Body.Bytes(), &instList); err != nil || len(instList.Items) != 1 {
		t.Fatalf("unexpected /api/v1/instances: %+v err=%v", instList, err)
	}
	instRef := instList.Items[0].InstanceRef
	recInstDet := doReq(srv, http.MethodGet, "/api/v1/instances/"+instRef, host, nil, cookies, "")
	if recInstDet.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/instances/%s got %d: %s", instRef, recInstDet.Code, recInstDet.Body.String())
	}
	if strings.Contains(recInstDet.Body.String(), "inst-standalone-raw-secret") {
		t.Fatalf("instance detail leaked raw instance ID: %s", recInstDet.Body.String())
	}
	if recBadRef := doReq(srv, http.MethodGet, "/api/v1/instances/inst-standalone-raw-secret", host, nil, cookies, ""); recBadRef.Code != http.StatusBadRequest {
		t.Fatalf("invalid instance ref got %d want 400", recBadRef.Code)
	}
	if recPost := doReq(srv, http.MethodPost, "/api/v1/instances", host, map[string]string{"Origin": origin}, cookies, "{}"); recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/instances got %d want 405", recPost.Code)
	}

	// MetricsServer ExtraWriters (including typed-nil safety).
	var typedNil *stubExtraPromWriter
	ms, err := NewMetricsServer(MetricsServerOptions{
		Host:    "127.0.0.1",
		Port:    19091,
		Metrics: metrics,
		ExtraWriters: []MetricsWriter{
			nil,
			typedNil,
			&stubExtraPromWriter{text: "# TYPE sandbox_extra_test gauge\nsandbox_extra_test 1\n"},
		},
	})
	if err != nil {
		t.Fatalf("NewMetricsServer: %v", err)
	}
	mRec := doReq(ms, http.MethodGet, "/metrics", "127.0.0.1:19091", nil, nil, "")
	if mRec.Code != http.StatusOK {
		t.Fatalf("MetricsServer GET /metrics got %d: %s", mRec.Code, mRec.Body.String())
	}
	body := mRec.Body.String()
	if !strings.Contains(body, "sandbox_fleet_runtimes_healthy") || !strings.Contains(body, "sandbox_extra_test 1") {
		t.Fatalf("MetricsServer output missing fleet or extra writer metrics:\n%s", body)
	}
}

func TestEmbeddedAppJSEnZhI18NParity(t *testing.T) {
	raw, err := embeddedAssets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	i18nStart := strings.Index(src, "const I18N = {")
	if i18nStart < 0 {
		t.Fatal("failed to locate I18N dictionary in app.js")
	}
	enStart := strings.Index(src[i18nStart:], "en: {")
	zhStart := strings.Index(src[i18nStart:], "zh: {")
	endIdx := strings.Index(src[i18nStart+zhStart:], "\n  };")
	if enStart < 0 || zhStart < 0 || endIdx < 0 {
		t.Fatalf("failed to parse EN/ZH blocks in app.js (en=%d zh=%d end=%d)", enStart, zhStart, endIdx)
	}
	enBlock := src[i18nStart+enStart : i18nStart+zhStart]
	zhBlock := src[i18nStart+zhStart : i18nStart+zhStart+endIdx]

	keyRe := regexp.MustCompile(`(?m)^\s*([A-Za-z0-9_]+):\s*"([^"]*)"`)
	varRe := regexp.MustCompile(`\{[A-Za-z0-9_]+\}`)
	extract := func(block string) map[string]string {
		out := make(map[string]string)
		for _, m := range keyRe.FindAllStringSubmatch(block, -1) {
			out[m[1]] = m[2]
		}
		return out
	}
	enKeys := extract(enBlock)
	zhKeys := extract(zhBlock)
	if len(enKeys) < 100 {
		t.Fatalf("expected >= 100 i18n keys in EN, got %d", len(enKeys))
	}
	for k, enVal := range enKeys {
		zhVal, ok := zhKeys[k]
		if !ok {
			t.Errorf("i18n key %q present in EN but missing in ZH", k)
			continue
		}
		enVars := varRe.FindAllString(enVal, -1)
		zhVars := varRe.FindAllString(zhVal, -1)
		enSet := make(map[string]bool)
		for _, v := range enVars {
			enSet[v] = true
		}
		zhSet := make(map[string]bool)
		for _, v := range zhVars {
			zhSet[v] = true
		}
		for v := range zhSet {
			if !enSet[v] {
				t.Errorf("i18n key %q placeholder %s present in ZH (%q) but missing in EN (%q)", k, v, zhVal, enVal)
			}
		}
	}
	for k := range zhKeys {
		if _, ok := enKeys[k]; !ok {
			t.Errorf("i18n key %q present in ZH but missing in EN", k)
		}
	}
}
