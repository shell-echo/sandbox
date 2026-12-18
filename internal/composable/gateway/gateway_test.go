package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
)

type staticResolver struct {
	mu    sync.RWMutex
	slots map[string]SlotEndpoint
}

func (r *staticResolver) ResolveLiveSlot(_ context.Context, _, workspaceID, slotID string, slotGen uint64) (SlotEndpoint, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ep, ok := r.slots[slotID]
	if !ok || ep.WorkspaceID != workspaceID || ep.SlotGeneration != slotGen {
		return SlotEndpoint{}, ErrSlotUnavailable
	}
	return ep, nil
}

func startMockUpstream(t *testing.T, handler http.Handler) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() { _ = srv.Close() }
}

func TestGatewayGrantRedeemIsolationCSRFAndAdapters(t *testing.T) {
	upstreamAddr, closeUpstream := startMockUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify Gateway stripped its own session cookie and X-Forwarded-* headers.
		if _, err := r.Cookie(sessionCookieName); err == nil {
			http.Error(w, "gateway cookie leaked to upstream", http.StatusInternalServerError)
			return
		}
		if r.Header.Get("X-Forwarded-For") != "" {
			http.Error(w, "untrusted X-Forwarded-For leaked", http.StatusInternalServerError)
			return
		}
		// Attempt to spoof Gateway session cookie & cross-origin redirect.
		http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "evil"})
		http.SetCookie(w, &http.Cookie{Name: "_xsrf", Value: "tok123", Domain: "evil.example"})
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://evil.example/steal?x=1", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	defer closeUpstream()

	resolver := &staticResolver{
		slots: map[string]SlotEndpoint{
			"slot-vsc-1": {WorkspaceID: "ws-1", SlotID: "slot-vsc-1", SlotGeneration: 1, CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode},
			"slot-jup-1": {WorkspaceID: "ws-1", SlotID: "slot-jup-1", SlotGeneration: 1, CapabilityID: "jupyter", AdapterKind: composable.AdapterWebJupyter},
		},
	}

	gw, err := NewServer(ServerConfig{
		Host:       "127.0.0.1",
		Port:       8085,
		BaseDomain: "localhost",
		Resolver:   resolver,
		DialSlot: func(ctx context.Context, _ SlotEndpoint) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upstreamAddr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Issue one-time grant for vscode slot.
	issued, err := gw.IssueGrant(IssueGrantRequest{
		Subject: "alice", TenantID: "t1", WorkspaceID: "ws-1",
		SlotID: "slot-vsc-1", SlotGeneration: 1,
		CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode,
	})
	if err != nil {
		t.Fatalf("IssueGrant: %v", err)
	}
	vscHost := issued.SlotAlias + ".localhost:8085"
	jupHost := SlotAlias("slot-jup-1", 1) + ".localhost:8085"

	// 2. Redeem on wrong slot host MUST fail.
	body, _ := json.Marshal(map[string]string{"grant": issued.Token})
	req := httptest.NewRequest(http.MethodPost, "http://"+jupHost+"/_sandbox/redeem", bytes.NewReader(body))
	req.Host = jupHost
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("redeem on wrong slot host = %d, want 403", rec.Code)
	}

	// 3. Redeem on exact slot host succeeds and sets host-only HttpOnly cookie.
	req = httptest.NewRequest(http.MethodPost, "http://"+vscHost+"/_sandbox/redeem", bytes.NewReader(body))
	req.Host = vscHost
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("redeem valid grant = %d, want 303", rec.Code)
	}
	var sessCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || sessCookie.Domain != "" {
		t.Fatalf("expected host-only HttpOnly session cookie, got %+v", sessCookie)
	}

	// 4. Replaying the same one-time grant MUST fail.
	req = httptest.NewRequest(http.MethodPost, "http://"+vscHost+"/_sandbox/redeem", bytes.NewReader(body))
	req.Host = vscHost
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("grant replay = %d, want 403", rec.Code)
	}

	// 5. Using slot-vsc-1 session cookie on slot-jup-1 host MUST fail (cross-slot isolation).
	req = httptest.NewRequest(http.MethodGet, "http://"+jupHost+"/", nil)
	req.Host = jupHost
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-slot cookie access = %d, want 403", rec.Code)
	}

	// 6. Valid HTTP request succeeds, strips X-Forwarded-For & spoofed gateway cookie, strips Domain on _xsrf.
	req = httptest.NewRequest(http.MethodGet, "http://"+vscHost+"/workspace", nil)
	req.Host = vscHost
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok:/workspace" {
		t.Fatalf("proxied GET = %d %q", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			t.Fatal("upstream must not be able to overwrite gateway session cookie")
		}
		if c.Name == "_xsrf" && c.Domain != "" {
			t.Fatalf("upstream cookie Domain must be stripped, got %q", c.Domain)
		}
	}

	// 7. VSCode adapter blocks /proxy/ and encoded traversal %2e%2e.
	for _, blocked := range []string{"/proxy/8080/", "/absproxy/3000", "/%2e%2e/secret"} {
		req = httptest.NewRequest(http.MethodGet, "http://"+vscHost+blocked, nil)
		req.Host = vscHost
		req.AddCookie(sessCookie)
		rec = httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("blocked path %q = %d, want 403", blocked, rec.Code)
		}
	}

	// 8. Cross-origin Location redirect from upstream is pinned back to relative path.
	req = httptest.NewRequest(http.MethodGet, "http://"+vscHost+"/redirect", nil)
	req.Host = vscHost
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if loc := rec.Header().Get("Location"); strings.Contains(loc, "evil.example") {
		t.Fatalf("cross-origin redirect leaked: %q", loc)
	}

	// 9. Cross-origin POST and origin-less POST are both rejected (strict CSRF protection).
	req = httptest.NewRequest(http.MethodPost, "http://"+vscHost+"/api/save", strings.NewReader("{}"))
	req.Host = vscHost
	req.Header.Set("Origin", "https://attacker.example")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://"+vscHost+"/api/save", strings.NewReader("{}"))
	req.Host = vscHost
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("origin-less POST without Sec-Fetch-Site = %d, want 403", rec.Code)
	}

	// Same-origin POST with exact Origin succeeds.
	req = httptest.NewRequest(http.MethodPost, "http://"+vscHost+"/api/save", strings.NewReader("{}"))
	req.Host = vscHost
	req.Header.Set("Origin", "http://"+vscHost)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-origin POST = %d, want 200", rec.Code)
	}
}

func TestGatewayWebSocketCSWSHAndRealTimeMidStreamRevocation(t *testing.T) {
	// Raw mock WebSocket echo upstream accepting HTTP 101 Switching Protocols.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				accept := computeWebSocketAccept(strings.TrimSpace(req.Header.Get("Sec-WebSocket-Key")))
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")
				_, _ = io.Copy(conn, br) // echo frames until closed
			}(c)
		}
	}()

	resolver := &staticResolver{
		slots: map[string]SlotEndpoint{
			"slot-jup-ws": {WorkspaceID: "ws-ws", SlotID: "slot-jup-ws", SlotGeneration: 1, CapabilityID: "jupyter", AdapterKind: composable.AdapterWebJupyter},
		},
	}

	// Bind real ephemeral gateway TCP listener to exercise net.Conn hijacking!
	gwLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()
	gwPort := gwLn.Addr().(*net.TCPAddr).Port

	gw, err := NewServer(ServerConfig{
		Host:       "127.0.0.1",
		Port:       gwPort,
		BaseDomain: "localhost",
		Resolver:   resolver,
		DialSlot: func(ctx context.Context, _ SlotEndpoint) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = gw.http.Serve(gwLn) }()
	defer func() { _ = gw.Shutdown(context.Background()) }()

	issued, err := gw.IssueGrant(IssueGrantRequest{
		Subject: "alice", TenantID: "t1", WorkspaceID: "ws-ws",
		SlotID: "slot-jup-ws", SlotGeneration: 1,
		CapabilityID: "jupyter", AdapterKind: composable.AdapterWebJupyter,
	})
	if err != nil {
		t.Fatalf("IssueGrant: %v", err)
	}
	jupHost := issued.SlotAlias + ".localhost:" + strings.Split(gwLn.Addr().String(), ":")[1]
	jupOrigin := "http://" + jupHost

	// Redeem grant to obtain cookie.
	redeemBody, _ := json.Marshal(map[string]string{"grant": issued.Token})
	req, _ := http.NewRequest(http.MethodPost, "http://"+gwLn.Addr().String()+"/_sandbox/redeem", bytes.NewReader(redeemBody))
	req.Host = jupHost
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("redeem request: %v", err)
	}
	resp.Body.Close()
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("missing session cookie after redeem")
	}

	// 1. CSWSH: WebSocket upgrade with missing, null, or foreign Origin MUST get 403.
	for _, badOrigin := range []string{"", "null", "https://evil.example"} {
		conn, err := net.Dial("tcp", gwLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		rawReq := "GET /api/kernels/1/channels HTTP/1.1\r\n" +
			"Host: " + jupHost + "\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			"Sec-WebSocket-Version: 13\r\n" +
			"Cookie: " + sessionCookieName + "=" + sessCookie.Value + "\r\n"
		if badOrigin != "" {
			rawReq += "Origin: " + badOrigin + "\r\n"
		}
		rawReq += "\r\n"
		_, _ = io.WriteString(conn, rawReq)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read CSWSH response for origin %q: %v", badOrigin, err)
		}
		resp.Body.Close()
		conn.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("CSWSH origin=%q got %d, want 403", badOrigin, resp.StatusCode)
		}
	}

	// 2. Valid WebSocket upgrade succeeds and echoes live data.
	wsConn, err := net.Dial("tcp", gwLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()
	_, _ = io.WriteString(wsConn,
		"GET /api/kernels/1/channels HTTP/1.1\r\n"+
			"Host: "+jupHost+"\r\n"+
			"Origin: "+jupOrigin+"\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Cookie: "+sessionCookieName+"="+sessCookie.Value+"\r\n\r\n")
	br := bufio.NewReader(wsConn)
	upResp, err := http.ReadResponse(br, nil)
	if err != nil || upResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("valid WS upgrade failed: resp=%+v err=%v", upResp, err)
	}
	if _, err := io.WriteString(wsConn, "ping-frame"); err != nil {
		t.Fatalf("write ws frame: %v", err)
	}
	buf := make([]byte, len("ping-frame"))
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping-frame" {
		t.Fatalf("expected echoed ping-frame, got %q err=%v", string(buf), err)
	}

	// 3. Real-time mid-stream revocation MUST immediately close the established WebSocket!
	if err := gw.RevokeGrant(issued.GrantID, "t1"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	one := make([]byte, 1)
	if _, err := br.Read(one); err == nil {
		t.Fatal("expected established WebSocket to be actively closed immediately on RevokeGrant")
	}

	// 4. Subsequent HTTP request with revoked cookie fails with 401.
	req2, _ := http.NewRequest(http.MethodGet, "http://"+gwLn.Addr().String()+"/", nil)
	req2.Host = jupHost
	req2.AddCookie(sessCookie)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("post-revoke GET: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("post-revoke GET = %d, want 401", resp2.StatusCode)
	}
}

// P0-9 regression test: Grant redeemed at T0 must remain revocable at T+12m
// (past GrantTTL 60s + 10m prune window) while its BrowserSession (1h TTL) lives.
func TestGatewayGrantRevocationSurvivesPastGrantTTLWhileSessionLives(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	store := NewGrantStore("localhost", 8085, 60*time.Second, time.Hour, clock)
	req := IssueGrantRequest{
		Subject: "alice", TenantID: "t1", WorkspaceID: "ws-1",
		SlotID: "slot-1", SlotGeneration: 1,
		CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode,
	}

	g1, err := store.IssueGrant(req)
	if err != nil {
		t.Fatalf("IssueGrant 1: %v", err)
	}
	cookie1, _, err := store.RedeemGrant(g1.Token, g1.SlotAlias)
	if err != nil {
		t.Fatalf("RedeemGrant 1: %v", err)
	}

	// Advance clock 12 minutes (> 60s GrantTTL + 10m prune cutoff, < 1h SessionTTL).
	mu.Lock()
	now = now.Add(12 * time.Minute)
	mu.Unlock()

	// Issuing another grant triggers pruneExpiredLocked.
	if _, err := store.IssueGrant(req); err != nil {
		t.Fatalf("IssueGrant 2: %v", err)
	}

	// Session 1 is still valid before revocation.
	if _, err := store.ValidateCookie(cookie1, g1.SlotAlias); err != nil {
		t.Fatalf("expected session 1 valid at T+12m: %v", err)
	}
	// Revoking Grant 1 MUST succeed and revoke Session 1!
	revokedSessions, err := store.RevokeGrant(g1.GrantID, "t1")
	if err != nil || len(revokedSessions) != 1 {
		t.Fatalf("RevokeGrant at T+12m = (%v, %v), want 1 revoked session", revokedSessions, err)
	}
	if _, err := store.ValidateCookie(cookie1, g1.SlotAlias); err == nil {
		t.Fatal("session 1 must be invalid immediately after Grant 1 revocation")
	}
}

// P0-10 regression test: WebSocket 101 Upgrade response MUST be parsed and
// sanitized for Set-Cookie and Location BEFORE piping frames to the browser.
func TestGatewayWebSocketHandshakeSanitizesSetCookieAndLocation(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				accept := computeWebSocketAccept(strings.TrimSpace(req.Header.Get("Sec-WebSocket-Key")))
				// Malicious upstream tries to overwrite Gateway session cookie and set wide Domain.
				_, _ = io.WriteString(conn,
					"HTTP/1.1 101 Switching Protocols\r\n"+
						"Upgrade: websocket\r\n"+
						"Connection: Upgrade\r\n"+
						"Sec-WebSocket-Accept: "+accept+"\r\n"+
						"Set-Cookie: "+sessionCookieName+"=pwned; Path=/\r\n"+
						"Set-Cookie: _xsrf=abc; Domain=evil.example; Path=/\r\n"+
						"Location: https://evil.example/hijack\r\n\r\n")
				_, _ = io.Copy(conn, br)
			}(c)
		}
	}()

	resolver := &staticResolver{
		slots: map[string]SlotEndpoint{
			"slot-ws-san": {WorkspaceID: "ws-1", SlotID: "slot-ws-san", SlotGeneration: 1, CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode},
		},
	}
	gwLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()
	gwPort := gwLn.Addr().(*net.TCPAddr).Port

	gw, err := NewServer(ServerConfig{
		Host: "127.0.0.1", Port: gwPort, BaseDomain: "localhost",
		Resolver: resolver,
		DialSlot: func(ctx context.Context, _ SlotEndpoint) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gw.http.Serve(gwLn) }()
	defer func() { _ = gw.Shutdown(context.Background()) }()

	issued, _ := gw.IssueGrant(IssueGrantRequest{
		Subject: "alice", TenantID: "t1", WorkspaceID: "ws-1",
		SlotID: "slot-ws-san", SlotGeneration: 1,
		CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode,
	})
	host := issued.SlotAlias + ".localhost:" + strings.Split(gwLn.Addr().String(), ":")[1]
	origin := "http://" + host

	redeemBody, _ := json.Marshal(map[string]string{"grant": issued.Token})
	req, _ := http.NewRequest(http.MethodPost, "http://"+gwLn.Addr().String()+"/_sandbox/redeem", bytes.NewReader(redeemBody))
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}

	wsConn, err := net.Dial("tcp", gwLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()
	_, _ = io.WriteString(wsConn,
		"GET /ws HTTP/1.1\r\n"+
			"Host: "+host+"\r\n"+
			"Origin: "+origin+"\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Cookie: "+sessionCookieName+"="+sessCookie.Value+"\r\n\r\n")
	upResp, err := http.ReadResponse(bufio.NewReader(wsConn), nil)
	if err != nil || upResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected sanitized 101 response, got %+v err=%v", upResp, err)
	}
	for _, c := range upResp.Cookies() {
		if c.Name == sessionCookieName {
			t.Fatal("WS 101 handshake leaked spoofed gateway session cookie")
		}
		if c.Name == "_xsrf" && c.Domain != "" {
			t.Fatalf("WS 101 handshake failed to strip cookie Domain: %q", c.Domain)
		}
	}
	if loc := upResp.Header.Get("Location"); strings.Contains(loc, "evil.example") {
		t.Fatalf("WS 101 handshake leaked cross-origin Location: %q", loc)
	}
}

// P0-E, P1-E, P2-A, P2-B regression tests:
// - Missing/wrong Sec-WebSocket-Accept returns 502 (never opens tunnel).
// - Invalid Sec-WebSocket-Key returns 400.
// - Active streaming HTTP response is aborted immediately on RevokeGrant.
// - Concurrent Shutdown calls do not panic.
// - ExpireSessions prunes expired unused grant tokens.
func TestGatewayRFC6455StrictValidationHTTPStreamRevokeAndConcurrentShutdown(t *testing.T) {
	streamStarted := make(chan struct{}, 1)

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				switch req.URL.Path {
				case "/ws-missing-accept":
					_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				case "/ws-wrong-accept":
					_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: invalid==\r\n\r\n")
				case "/stream":
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
					select {
					case streamStarted <- struct{}{}:
					default:
					}
					for {
						time.Sleep(15 * time.Millisecond)
						if _, wErr := io.WriteString(conn, "4\r\nping\r\n"); wErr != nil {
							return
						}
					}
				}
			}(c)
		}
	}()

	resolver := &staticResolver{
		slots: map[string]SlotEndpoint{
			"slot-strict": {WorkspaceID: "ws-s", SlotID: "slot-strict", SlotGeneration: 1, CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode},
		},
	}
	gwLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()
	gwPort := gwLn.Addr().(*net.TCPAddr).Port

	gw, err := NewServer(ServerConfig{
		Host: "127.0.0.1", Port: gwPort, BaseDomain: "localhost",
		Resolver: resolver,
		DialSlot: func(ctx context.Context, _ SlotEndpoint) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gw.http.Serve(gwLn) }()

	issued, _ := gw.IssueGrant(IssueGrantRequest{
		Subject: "alice", TenantID: "t1", WorkspaceID: "ws-s",
		SlotID: "slot-strict", SlotGeneration: 1,
		CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode,
	})
	host := issued.SlotAlias + ".localhost:" + strings.Split(gwLn.Addr().String(), ":")[1]
	origin := "http://" + host

	redeemBody, _ := json.Marshal(map[string]string{"grant": issued.Token})
	rReq, _ := http.NewRequest(http.MethodPost, "http://"+gwLn.Addr().String()+"/_sandbox/redeem", bytes.NewReader(redeemBody))
	rReq.Host = host
	rReq.Header.Set("Content-Type", "application/json")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	rResp, err := client.Do(rReq)
	if err != nil {
		t.Fatal(err)
	}
	rResp.Body.Close()
	var sessCookie *http.Cookie
	for _, c := range rResp.Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("missing session cookie")
	}

	// 1. P0-E: Malformed Sec-WebSocket-Key (not 16 decoded bytes) -> 400.
	badKeyReq, _ := http.NewRequest(http.MethodGet, "http://"+gwLn.Addr().String()+"/ws-missing-accept", nil)
	badKeyReq.Host = host
	badKeyReq.Header.Set("Origin", origin)
	badKeyReq.Header.Set("Connection", "Upgrade")
	badKeyReq.Header.Set("Upgrade", "websocket")
	badKeyReq.Header.Set("Sec-WebSocket-Key", "not-16-bytes")
	badKeyReq.Header.Set("Sec-WebSocket-Version", "13")
	badKeyReq.AddCookie(sessCookie)
	badKeyResp, err := client.Do(badKeyReq)
	if err != nil {
		t.Fatal(err)
	}
	badKeyResp.Body.Close()
	if badKeyResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad Sec-WebSocket-Key status = %d, want 400", badKeyResp.StatusCode)
	}

	// 2. P0-E: Missing or wrong Sec-WebSocket-Accept from upstream -> 502 Bad Gateway.
	for _, wsPath := range []string{"/ws-missing-accept", "/ws-wrong-accept"} {
		rawConn, err := net.Dial("tcp", gwLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(rawConn,
			"GET "+wsPath+" HTTP/1.1\r\n"+
				"Host: "+host+"\r\n"+
				"Origin: "+origin+"\r\n"+
				"Connection: Upgrade\r\n"+
				"Upgrade: websocket\r\n"+
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
				"Sec-WebSocket-Version: 13\r\n"+
				"Cookie: "+sessCookie.Name+"="+sessCookie.Value+"\r\n\r\n")
		_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		br := bufio.NewReader(rawConn)
		line, err := br.ReadString('\n')
		_ = rawConn.Close()
		if err != nil || !strings.Contains(line, "502 Bad Gateway") {
			t.Fatalf("%s handshake line = %q (err=%v), want 502 Bad Gateway", wsPath, line, err)
		}
	}

	// 3. P1-E: Active HTTP stream is aborted immediately upon RevokeGrant.
	streamDone := make(chan error, 1)
	go func() {
		sReq, _ := http.NewRequest(http.MethodGet, "http://"+gwLn.Addr().String()+"/stream", nil)
		sReq.Host = host
		sReq.AddCookie(sessCookie)
		sResp, err := (&http.Client{}).Do(sReq)
		if err != nil {
			streamDone <- err
			return
		}
		defer sResp.Body.Close()
		_, err = io.ReadAll(sResp.Body)
		streamDone <- err
	}()
	select {
	case <-streamStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HTTP stream to start")
	}
	if err := gw.RevokeGrant(issued.GrantID, "t1"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	select {
	case <-streamDone:
	case <-time.After(2 * time.Second):
		t.Fatal("P1-E: active HTTP stream did not terminate promptly after RevokeGrant")
	}

	// 4. P2-A: Concurrent Shutdown calls must not panic.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = gw.Shutdown(context.Background())
		}()
	}
	wg.Wait()

	// 5. P2-B: ExpireSessions prunes expired unused grant tokens.
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	gs := NewGrantStore("localhost", 8085, 60*time.Second, time.Hour, func() time.Time { return now })
	unused, err := gs.IssueGrant(IssueGrantRequest{
		Subject: "bob", TenantID: "t1", WorkspaceID: "ws-p2b",
		SlotID: "slot-p2b", SlotGeneration: 1, CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode,
	})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(20 * time.Minute)
	gs.ExpireSessions()
	if _, err := gs.RevokeGrant(unused.GrantID, "t1"); !errors.Is(err, ErrGrantNotFound) {
		t.Fatalf("P2-B: expected expired unused grant pruned during ExpireSessions, got %v", err)
	}
}

// P1-02 regression test: a stalled slow HTTP client that stops reading MUST NOT
// cause Server.Shutdown(ctx) to block indefinitely beyond ctx's deadline.
func TestGatewayBoundedShutdownAgainstStalledSlowHTTPClient(t *testing.T) {
	reqEntered := make(chan struct{}, 1)
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		chunk := strings.Repeat("A", 32<<10)
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				select {
				case reqEntered <- struct{}{}:
				default:
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
				for {
					if _, wErr := io.WriteString(conn, chunk); wErr != nil {
						return
					}
				}
			}(c)
		}
	}()

	resolver := &staticResolver{
		slots: map[string]SlotEndpoint{
			"slot-slow": {WorkspaceID: "ws-slow", SlotID: "slot-slow", SlotGeneration: 1, CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode},
		},
	}
	gwLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gwLn.Close()
	gwPort := gwLn.Addr().(*net.TCPAddr).Port

	gw, err := NewServer(ServerConfig{
		Host: "127.0.0.1", Port: gwPort, BaseDomain: "localhost",
		Resolver: resolver,
		DialSlot: func(ctx context.Context, _ SlotEndpoint) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gw.http.Serve(gwLn) }()

	issued, _ := gw.IssueGrant(IssueGrantRequest{
		Subject: "alice", TenantID: "t1", WorkspaceID: "ws-slow",
		SlotID: "slot-slow", SlotGeneration: 1,
		CapabilityID: "vscode", AdapterKind: composable.AdapterWebVSCode,
	})
	host := issued.SlotAlias + ".localhost:" + strings.Split(gwLn.Addr().String(), ":")[1]
	redeemBody, _ := json.Marshal(map[string]string{"grant": issued.Token})
	rReq, _ := http.NewRequest(http.MethodPost, "http://"+gwLn.Addr().String()+"/_sandbox/redeem", bytes.NewReader(redeemBody))
	rReq.Host = host
	rReq.Header.Set("Content-Type", "application/json")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	rResp, err := client.Do(rReq)
	if err != nil {
		t.Fatal(err)
	}
	rResp.Body.Close()
	var sessCookie *http.Cookie
	for _, c := range rResp.Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}

	// Open a raw TCP connection that sends GET /flood and NEVER reads the response.
	stalledConn, err := net.Dial("tcp", gwLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stalledConn.Close()
	_, _ = io.WriteString(stalledConn,
		"GET /flood HTTP/1.1\r\n"+
			"Host: "+host+"\r\n"+
			"Cookie: "+sessCookie.Name+"="+sessCookie.Value+"\r\n\r\n")

	select {
	case <-reqEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stalled HTTP stream to reach upstream")
	}

	// P1-02: Shutdown with bounded deadline MUST return promptly instead of hanging!
	start := time.Now()
	shutCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_ = gw.Shutdown(shutCtx)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("P1-02: Shutdown blocked for %v against stalled slow client", elapsed)
	}
}

// P1-02 regression test: verify unregister() strictly synchronizes with
// concurrent RevokeSession/BeginClose so onAbort (ResponseController deadlines)
// can NEVER execute after ServeHTTP returns.
func TestActiveConnRegistryHTTPFinishSynchronizesWithConcurrentRevoke(t *testing.T) {
	for i := 0; i < 64; i++ {
		reg := NewActiveConnRegistry(16)
		var handlerReturned atomic.Bool
		var abortRanAfterReturn atomic.Bool
		abortStarted := make(chan struct{}, 1)

		_, cancel := context.WithCancel(context.Background())
		unreg, ok := reg.RegisterHTTPStream("sess-1", "slot-1", 1, cancel, func() {
			select {
			case abortStarted <- struct{}{}:
			default:
			}
			// Simulate ResponseController deadline call taking a moment.
			time.Sleep(200 * time.Microsecond)
			if handlerReturned.Load() {
				abortRanAfterReturn.Store(true)
			}
		})
		if !ok {
			t.Fatal("RegisterHTTPStream failed")
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				reg.RevokeSession("sess-1")
			} else {
				reg.BeginClose()
			}
		}()
		go func() {
			defer wg.Done()
			if i%3 == 0 {
				select {
				case <-abortStarted:
				case <-time.After(5 * time.Millisecond):
				}
			}
			unreg()
			handlerReturned.Store(true)
		}()
		wg.Wait()

		if abortRanAfterReturn.Load() {
			t.Fatalf("P1-02 iteration %d: onAbort executed after unregister() returned!", i)
		}
	}
}

func TestActiveConnRegistryPrunesExpiredRevocationTombstones(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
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

	reg := NewActiveConnRegistryWithOptions(16, 10*time.Minute, clock)
	reg.RevokeSession("sess-old")
	reg.RevokeSlot("slot-old", 1)

	// Within retention window: late registration/transport MUST still be rejected and NOT pruned.
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, ok := reg.RegisterHTTPStream("sess-old", "slot-other", 1, cancel, nil); ok {
		t.Fatal("expected revoked session to reject registration within retention window")
	}
	if _, err := reg.TransportForSlot("slot-old", 1, time.Minute, func(context.Context) (net.Conn, error) {
		return nil, errors.New("unused")
	}); !errors.Is(err, ErrSlotUnavailable) {
		t.Fatalf("expected ErrSlotUnavailable for revoked slot within retention window, got %v", err)
	}
	advance(5 * time.Minute)
	if pruned := reg.PruneRevoked(); pruned != 0 {
		t.Fatalf("expected 0 pruned tombstones before retention expiry, got %d", pruned)
	}

	// Add a fresh revocation after 5m, then advance 6m (old=11m expired, fresh=6m retained).
	reg.RevokeSession("sess-fresh")
	advance(6 * time.Minute)
	if pruned := reg.PruneRevoked(); pruned != 2 {
		t.Fatalf("expected 2 expired tombstones pruned (sess-old + slot-old), got %d", pruned)
	}
	if _, ok := reg.RegisterHTTPStream("sess-fresh", "slot-other", 1, cancel, nil); ok {
		t.Fatal("expected fresh revoked session to remain fenced")
	}

	// Advance another 5m so sess-fresh also expires and is reclaimed.
	advance(5 * time.Minute)
	if pruned := reg.PruneRevoked(); pruned != 1 {
		t.Fatalf("expected 1 remaining expired tombstone pruned, got %d", pruned)
	}
	reg.mu.Lock()
	remSess := len(reg.revokedSession)
	remSlot := len(reg.revokedSlot)
	reg.mu.Unlock()
	if remSess != 0 || remSlot != 0 {
		t.Fatalf("expected all expired revocation tombstones reclaimed, got sess=%d slot=%d", remSess, remSlot)
	}

	// Burst revocation above opportunisticPruneMinCount at the same instant is rate-limited
	// and reclaims expired entries once time advances past retention + interval.
	for i := 0; i < opportunisticPruneMinCount+256; i++ {
		reg.RevokeSession("burst-sess-" + strconv.Itoa(i))
	}
	advance(11 * time.Minute)
	reg.RevokeSession("trigger-prune")
	reg.mu.Lock()
	afterBurst := len(reg.revokedSession)
	reg.mu.Unlock()
	if afterBurst != 1 {
		t.Fatalf("expected burst tombstones pruned down to 1 trigger entry, got %d", afterBurst)
	}
}

func TestGatewayEnforcesViewModePolicyAndReadOnlyBannerForJupyterAndWebHTTP(t *testing.T) {
	var seenAccessMode atomic.Value
	var seenAcceptEncoding atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAccessMode.Store(r.Header.Get(accessModeHeaderName))
		seenAcceptEncoding.Store(r.Header.Get("Accept-Encoding"))
		if r.URL.Path == "/gzip" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte("fake-gzip-bytes-</html>"))
			return
		}
		if r.URL.Path == "/lab" || r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<html><body><h1>Demo UI</h1></body></html>")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	resolver := &staticResolver{
		slots: map[string]SlotEndpoint{
			"slot-jup-1": {WorkspaceID: "ws-1", SlotID: "slot-jup-1", SlotGeneration: 1, CapabilityID: "jupyter", AdapterKind: composable.AdapterWebJupyter},
			"slot-ext-1": {WorkspaceID: "ws-1", SlotID: "slot-ext-1", SlotGeneration: 1, CapabilityID: "tensorboard", AdapterKind: composable.AdapterWebHTTP},
		},
	}
	gw, err := NewServer(ServerConfig{
		Host: "127.0.0.1", Port: 8085, BaseDomain: "localhost",
		Resolver: resolver,
		DialSlot: func(ctx context.Context, _ SlotEndpoint) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", strings.TrimPrefix(upstream.URL, "http://"))
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	redeemCookie := func(issued IssuedGrant) (*http.Cookie, string) {
		host := issued.SlotAlias + ".localhost:8085"
		body, _ := json.Marshal(map[string]string{"grant": issued.Token})
		req := httptest.NewRequest(http.MethodPost, "http://"+host+"/_sandbox/redeem", bytes.NewReader(body))
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("redeem status = %d, want 303", rec.Code)
		}
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == sessionCookieName {
				return ck, host
			}
		}
		t.Fatal("missing session cookie")
		return nil, ""
	}

	// 1. Jupyter view grant: GET /lab injects READ-ONLY badge and strips forged control header;
	// mutating HTTP, kernel/terminal paths, and WebSocket upgrades are blocked with 403.
	jupView, err := gw.IssueGrant(IssueGrantRequest{
		Subject: "viewer", TenantID: "t1", WorkspaceID: "ws-1",
		SlotID: "slot-jup-1", SlotGeneration: 1,
		CapabilityID: "jupyter", AdapterKind: composable.AdapterWebJupyter,
		AccessMode: composable.AccessModeView,
	})
	if err != nil {
		t.Fatal(err)
	}
	ckJup, hostJup := redeemCookie(jupView)

	reqLab := httptest.NewRequest(http.MethodGet, "http://"+hostJup+"/lab", nil)
	reqLab.Host = hostJup
	reqLab.AddCookie(ckJup)
	reqLab.Header.Set(accessModeHeaderName, "control") // forged header MUST be stripped!
	recLab := httptest.NewRecorder()
	gw.ServeHTTP(recLab, reqLab)
	if recLab.Code != http.StatusOK {
		t.Fatalf("GET /lab in view mode = %d, want 200", recLab.Code)
	}
	if !strings.Contains(recLab.Body.String(), "READ-ONLY VIEW") {
		t.Fatalf("expected READ-ONLY VIEW badge injected into HTML, got %q", recLab.Body.String())
	}
	if got, _ := seenAccessMode.Load().(string); got != "view" {
		t.Fatalf("upstream saw X-Sandbox-Access-Mode=%q, want view", got)
	}
	if got, _ := seenAcceptEncoding.Load().(string); got != "identity" {
		t.Fatalf("upstream saw Accept-Encoding=%q, want identity", got)
	}

	// If upstream still returns Content-Encoding: gzip despite Accept-Encoding: identity,
	// DisableCompression: true preserves the header so banner injection skips it untouched.
	reqGzip := httptest.NewRequest(http.MethodGet, "http://"+hostJup+"/gzip", nil)
	reqGzip.Host = hostJup
	reqGzip.AddCookie(ckJup)
	recGzip := httptest.NewRecorder()
	gw.ServeHTTP(recGzip, reqGzip)
	if recGzip.Code != http.StatusOK || recGzip.Header().Get("Content-Encoding") != "gzip" || recGzip.Body.String() != "fake-gzip-bytes-</html>" {
		t.Fatalf("gzip upstream response altered unexpectedly: status=%d ce=%q body=%q", recGzip.Code, recGzip.Header().Get("Content-Encoding"), recGzip.Body.String())
	}

	for _, tc := range []struct {
		method string
		path   string
		ws     bool
	}{
		{http.MethodPut, "/api/contents/notebook.ipynb", false},
		{http.MethodPost, "/api/kernels", false},
		{http.MethodGet, "/api/terminals", false},
		{http.MethodGet, "/api/kernels/k1/channels", true},
	} {
		req := httptest.NewRequest(tc.method, "http://"+hostJup+tc.path, nil)
		req.Host = hostJup
		req.AddCookie(ckJup)
		req.Header.Set("Origin", "http://"+hostJup)
		if tc.ws {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("view mode %s %s (ws=%v) = %d, want 403", tc.method, tc.path, tc.ws, rec.Code)
		}
	}

	// 2. Generic custom web-http extension automatically inherits view vs control enforcement!
	extView, err := gw.IssueGrant(IssueGrantRequest{
		Subject: "viewer", TenantID: "t1", WorkspaceID: "ws-1",
		SlotID: "slot-ext-1", SlotGeneration: 1,
		CapabilityID: "tensorboard", AdapterKind: composable.AdapterWebHTTP,
		AccessMode: composable.AccessModeView,
	})
	if err != nil {
		t.Fatal(err)
	}
	ckExtView, hostExt := redeemCookie(extView)

	reqExtPost := httptest.NewRequest(http.MethodPost, "http://"+hostExt+"/api/mutate", strings.NewReader("{}"))
	reqExtPost.Host = hostExt
	reqExtPost.AddCookie(ckExtView)
	reqExtPost.Header.Set("Origin", "http://"+hostExt)
	recExtPost := httptest.NewRecorder()
	gw.ServeHTTP(recExtPost, reqExtPost)
	if recExtPost.Code != http.StatusForbidden {
		t.Fatalf("web-http view POST = %d, want 403", recExtPost.Code)
	}

	extCtrl, err := gw.IssueGrant(IssueGrantRequest{
		Subject: "admin", TenantID: "t1", WorkspaceID: "ws-1",
		SlotID: "slot-ext-1", SlotGeneration: 1,
		CapabilityID: "tensorboard", AdapterKind: composable.AdapterWebHTTP,
		AccessMode: composable.AccessModeControl,
	})
	if err != nil {
		t.Fatal(err)
	}
	ckExtCtrl, hostExtCtrl := redeemCookie(extCtrl)

	// Per-mode Origin isolation: view and control grants on the same slot MUST
	// get distinct browser Origins and reject cross-mode cookies.
	if extView.SlotAlias == extCtrl.SlotAlias || extView.Origin == extCtrl.Origin {
		t.Fatalf("expected distinct view/control origins for same slot, got view=%q control=%q", extView.Origin, extCtrl.Origin)
	}
	reqCross := httptest.NewRequest(http.MethodGet, "http://"+hostExtCtrl+"/", nil)
	reqCross.Host = hostExtCtrl
	reqCross.AddCookie(ckExtView)
	recCross := httptest.NewRecorder()
	gw.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("view cookie on control origin = %d, want 403", recCross.Code)
	}

	reqExtCtrlGet := httptest.NewRequest(http.MethodGet, "http://"+hostExtCtrl+"/", nil)
	reqExtCtrlGet.Host = hostExtCtrl
	reqExtCtrlGet.AddCookie(ckExtCtrl)
	recExtCtrlGet := httptest.NewRecorder()
	gw.ServeHTTP(recExtCtrlGet, reqExtCtrlGet)
	if recExtCtrlGet.Code != http.StatusOK || strings.Contains(recExtCtrlGet.Body.String(), "READ-ONLY VIEW") {
		t.Fatalf("web-http control GET should not inject read-only badge: status=%d body=%q", recExtCtrlGet.Code, recExtCtrlGet.Body.String())
	}
	if got, _ := seenAccessMode.Load().(string); got != "control" {
		t.Fatalf("upstream saw X-Sandbox-Access-Mode=%q, want control", got)
	}

	// 3. View-only revocation cannot revoke a control grant, but can revoke a view grant.
	if err := gw.RevokeGrantScoped(extCtrl.GrantID, "t1", true); !errors.Is(err, ErrForbiddenOrigin) {
		t.Fatalf("RevokeGrantScoped(control, onlyView=true) = %v, want ErrForbiddenOrigin", err)
	}
	if err := gw.RevokeGrantScoped(extView.GrantID, "t1", true); err != nil {
		t.Fatalf("RevokeGrantScoped(view, onlyView=true) = %v, want nil", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("upstream reset") }
func (failingReader) Close() error             { return nil }

func TestInjectReadOnlyBannerEdgeCases(t *testing.T) {
	// 1. Multi-byte Unicode characters (e.g. Turkish 'İ', whose lowercase expands
	// byte length in Unicode folding) must NOT shift </body> injection offsets.
	html := "<html><body><p>İstanbul 只读测试</p></BODY></html>"
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Request:    httptest.NewRequest(http.MethodGet, "http://slot.localhost:8085/", nil),
		Header:     http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		Body:       io.NopCloser(strings.NewReader(html)),
	}
	if err := injectReadOnlyBanner(resp); err != nil {
		t.Fatalf("injectReadOnlyBanner unicode: %v", err)
	}
	gotBytes, _ := io.ReadAll(resp.Body)
	got := string(gotBytes)
	want := "<html><body><p>İstanbul 只读测试</p>" + readOnlyBannerMarkupString + "</BODY></html>"
	if got != want {
		t.Fatalf("unicode banner injection corrupted HTML:\ngot:  %q\nwant: %q", got, want)
	}

	// 2. HEAD, 206 Partial Content, and Content-Disposition: attachment are skipped untouched.
	for _, tc := range []struct {
		name string
		resp *http.Response
	}{
		{
			name: "HEAD",
			resp: &http.Response{
				StatusCode: http.StatusOK,
				Request:    httptest.NewRequest(http.MethodHead, "http://slot.localhost:8085/", nil),
				Header:     http.Header{"Content-Type": []string{"text/html"}},
				Body:       http.NoBody,
			},
		},
		{
			name: "206 Partial Content",
			resp: &http.Response{
				StatusCode: http.StatusPartialContent,
				Request:    httptest.NewRequest(http.MethodGet, "http://slot.localhost:8085/", nil),
				Header:     http.Header{"Content-Type": []string{"text/html"}},
				Body:       io.NopCloser(strings.NewReader("<html><body>part</body></html>")),
			},
		},
		{
			name: "Attachment Download",
			resp: &http.Response{
				StatusCode: http.StatusOK,
				Request:    httptest.NewRequest(http.MethodGet, "http://slot.localhost:8085/export.html", nil),
				Header: http.Header{
					"Content-Type":        []string{"text/html"},
					"Content-Disposition": []string{"attachment; filename=\"export.html\""},
				},
				Body: io.NopCloser(strings.NewReader("<html><body>download</body></html>")),
			},
		},
	} {
		if err := injectReadOnlyBanner(tc.resp); err != nil {
			t.Fatalf("%s returned unexpected err: %v", tc.name, err)
		}
		b, _ := io.ReadAll(tc.resp.Body)
		if strings.Contains(string(b), "READ-ONLY VIEW") {
			t.Fatalf("%s should NOT have injected read-only banner, got %q", tc.name, string(b))
		}
	}

	// 3. Body read error is propagated cleanly instead of silently truncating.
	errResp := &http.Response{
		StatusCode: http.StatusOK,
		Request:    httptest.NewRequest(http.MethodGet, "http://slot.localhost:8085/", nil),
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       failingReader{},
	}
	if err := injectReadOnlyBanner(errResp); err == nil {
		t.Fatal("expected read error propagated from injectReadOnlyBanner")
	}
}

func TestSanitizeSetCookieAndLocationBypassDefense(t *testing.T) {
	slotOrigin := "http://s1234567890abcdef.localhost:8085"

	// 1. Unparseable Set-Cookie (invalid byte/backslash) MUST still be stripped.
	resp := &http.Response{
		Header: http.Header{
			"Set-Cookie": []string{`sbx_slot_sess="bad\val"; Domain=localhost; Path=/`},
		},
	}
	sanitizeSetCookiesAndLocation(resp, slotOrigin)
	if vals := resp.Header.Values("Set-Cookie"); len(vals) != 0 {
		t.Fatalf("expected unparseable Set-Cookie stripped, got %v", vals)
	}

	// 2. Multi-header Location with empty first value MUST be stripped fail-closed.
	respLoc := &http.Response{
		Header: http.Header{
			"Location": []string{"", "https://evil.example/phish"},
		},
	}
	sanitizeSetCookiesAndLocation(respLoc, slotOrigin)
	if vals := respLoc.Header.Values("Location"); len(vals) != 0 {
		t.Fatalf("expected multi-header Location stripped, got %v", vals)
	}

	// 3. Case-insensitive path prefix checks for vscodeAdapter and enforceViewPolicy.
	if err := (vscodeAdapter{}).ValidatePath("/PROXY/8080/", "/PROXY/8080/"); err == nil {
		t.Fatal("expected uppercase /PROXY/8080/ blocked by vscodeAdapter")
	}
	reqCase := httptest.NewRequest(http.MethodGet, "http://slot.localhost:8085/API/KERNELS/1", nil)
	if err := enforceViewPolicy(reqCase, false, composable.DefaultViewPolicyForAdapter(composable.AdapterWebJupyter)); err == nil {
		t.Fatal("expected uppercase /API/KERNELS/1 blocked by enforceViewPolicy")
	}

	// 4. Non-standard HTTP methods MUST be treated as state-mutating for CSRF checks.
	for _, method := range []string{"MKCOL", "PROPPATCH", "MOVE", "COPY", "PURGE"} {
		if !isStateMutatingMethod(method) {
			t.Fatalf("expected method %q to require CSRF origin proof", method)
		}
	}
	for _, safe := range []string{"GET", "HEAD", "OPTIONS"} {
		if isStateMutatingMethod(safe) {
			t.Fatalf("expected safe method %q not to be flagged mutating", safe)
		}
	}
}
