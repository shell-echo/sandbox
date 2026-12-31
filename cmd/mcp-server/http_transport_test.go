package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeTempSecretFile(t *testing.T, name, content string, perm os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), perm); err != nil {
		t.Fatalf("WriteFile(%s): %v", p, err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatalf("Chmod(%s): %v", p, err)
	}
	return p
}

func generateSelfSignedCertFiles(t *testing.T) (certPath, keyPath string, caPool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost", "mcp.internal.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "server.crt")
	keyPath = filepath.Join(dir, "server.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("AppendCertsFromPEM failed")
	}
	return certPath, keyPath, pool
}

func TestStreamableHTTPConfigFailClosedValidation(t *testing.T) {
	goodTokenFile := writeTempSecretFile(t, "token", "super-secret-token\n", 0o600)
	widePermTokenFile := writeTempSecretFile(t, "token-wide", "super-secret-token\n", 0o644)
	symlinkToken := filepath.Join(t.TempDir(), "token-link")
	if err := os.Symlink(goodTokenFile, symlinkToken); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	certFile, keyFile, _ := generateSelfSignedCertFiles(t)

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "non-loopback missing auth token fails closed",
			args:    []string{"--transport", "streamable-http", "--listen", "0.0.0.0:8090", "--tls-cert-file", certFile, "--tls-key-file", keyFile},
			wantErr: "--auth-token-file",
		},
		{
			name:    "wildcard port-only listen missing auth token fails closed",
			args:    []string{"--transport", "streamable-http", "--listen", ":8090", "--allow-insecure-http"},
			wantErr: "--auth-token-file",
		},
		{
			name:    "non-loopback ipv6 wildcard missing tls fails closed",
			args:    []string{"--transport", "streamable-http", "--listen", "[::]:8090", "--auth-token-file", goodTokenFile},
			wantErr: "--tls-cert-file",
		},
		{
			name:    "non-loopback missing tls fails closed",
			args:    []string{"--transport", "streamable-http", "--listen", "0.0.0.0:8090", "--auth-token-file", goodTokenFile},
			wantErr: "--tls-cert-file",
		},
		{
			name:    "non-loopback with auth token and allow-insecure-http allowed",
			args:    []string{"--transport", "streamable-http", "--listen", "0.0.0.0:8090", "--auth-token-file", goodTokenFile, "--allow-insecure-http"},
			wantErr: "",
		},
		{
			name:    "non-loopback with auth token and tls allowed",
			args:    []string{"--transport", "streamable-http", "--listen", "0.0.0.0:8090", "--auth-token-file", goodTokenFile, "--tls-cert-file", certFile, "--tls-key-file", keyFile},
			wantErr: "",
		},
		{
			name:    "partial tls cert without key fails closed on loopback",
			args:    []string{"--transport", "streamable-http", "--listen", "127.0.0.1:8090", "--tls-cert-file", certFile},
			wantErr: "must both be provided",
		},
		{
			name:    "mode-0644 auth token file rejected by secretfile",
			args:    []string{"--transport", "streamable-http", "--listen", "127.0.0.1:8090", "--auth-token-file", widePermTokenFile},
			wantErr: "--auth-token-file",
		},
		{
			name:    "symlink auth token file rejected by secretfile",
			args:    []string{"--transport", "streamable-http", "--listen", "127.0.0.1:8090", "--auth-token-file", symlinkToken},
			wantErr: "--auth-token-file",
		},
		{
			name:    "wildcard allowed-origins rejected",
			args:    []string{"--transport", "streamable-http", "--listen", "127.0.0.1:8090", "--allowed-origins", "*"},
			wantErr: "wildcard",
		},
		{
			name:    "origin with path rejected",
			args:    []string{"--transport", "streamable-http", "--listen", "127.0.0.1:8090", "--allowed-origins", "https://app.example.com/path"},
			wantErr: "invalid origin",
		},
		{
			name:    "valid loopback with allowlisted origins and poll interval",
			args:    []string{"--transport", "streamable-http", "--listen", "127.0.0.1:8090", "--auth-token-file", goodTokenFile, "--allowed-origins", "https://app.example.com,http://localhost:3000", "--poll-interval", "2s"},
			wantErr: "",
		},
		{
			name:    "invalid transport rejected",
			args:    []string{"--transport", "grpc"},
			wantErr: "invalid --transport",
		},
		{
			name:    "negative poll interval rejected",
			args:    []string{"--poll-interval", "-1s"},
			wantErr: "invalid --poll-interval",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseCLIConfig(tc.args, func(string) string { return "" })
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got err=%v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.Transport == "streamable-http" && cfg.HTTP.AuthTokenFile != "" && cfg.HTTP.AuthToken != "super-secret-token" {
				t.Fatalf("expected trimmed auth token from file, got %q", cfg.HTTP.AuthToken)
			}
		})
	}
}

func TestStreamableHTTPAuthOriginHostAndCORS(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"success":true,"data":{"status":"ok"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "backend-tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	tokenFile := writeTempSecretFile(t, "mcp-token", "mcp-bearer-secret\n", 0o600)
	h, err := newStreamableHTTPHandler(srv, streamableHTTPConfig{
		ListenAddr:     "127.0.0.1:8090",
		AuthTokenFile:  tokenFile,
		AllowedOrigins: []string{"https://console.example.com"},
	})
	if err != nil {
		t.Fatalf("newStreamableHTTPHandler: %v", err)
	}
	defer h.Close()

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`

	// 1. Unknown/DNS-rebinding Host headers rejected with 403.
	for _, badHost := range []string{"evil.attacker.com:8090", "localhost.evil.com:8090", "192.168.1.50:8090", "localhost.:8090", "127.0.0.1:99999", ""} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/mcp", strings.NewReader(initBody))
		req.Host = badHost
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer mcp-bearer-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Host %q: got status %d, want 403", badHost, rec.Code)
		}
	}

	// 2. Unknown Origin rejected with 403 (no CORS header).
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/mcp", strings.NewReader(initBody))
	req.Host = "127.0.0.1:8090"
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mcp-bearer-secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unknown Origin: status=%d acao=%q, want 403 and empty ACAO", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 3. Duplicate Origin headers rejected with 403.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/mcp", strings.NewReader(initBody))
	req.Host = "127.0.0.1:8090"
	req.Header.Add("Origin", "https://console.example.com")
	req.Header.Add("Origin", "https://evil.example.com")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mcp-bearer-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("duplicate Origin headers: got %d, want 403", rec.Code)
	}

	// 4. OPTIONS preflight: allowlisted Origin -> 204 with exact Origin (NEVER '*'); unknown/absent -> 403.
	optGood := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8090/mcp", nil)
	optGood.Host = "localhost:8090"
	optGood.Header.Set("Origin", "https://console.example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, optGood)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowlisted OPTIONS: got %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://console.example.com" || got == "*" {
		t.Fatalf("allowlisted OPTIONS ACAO = %q, want exact origin", got)
	}
	if !strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "Authorization") ||
		!strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "Mcp-Session-Id") {
		t.Fatalf("allowlisted OPTIONS missing required allowed headers: %q", rec.Header().Get("Access-Control-Allow-Headers"))
	}

	optNoOrigin := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8090/mcp", nil)
	optNoOrigin.Host = "127.0.0.1:8090"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, optNoOrigin)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("OPTIONS without Origin: status=%d acao=%q, want 403", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 5. Missing/wrong Bearer auth rejected with 401.
	for _, badAuth := range []string{"", "Basic dXNlcjpwYXNz", "Bearer wrong-token", "Bearer "} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/mcp", strings.NewReader(initBody))
		req.Host = "127.0.0.1:8090"
		req.Header.Set("Content-Type", "application/json")
		if badAuth != "" {
			req.Header.Set("Authorization", badAuth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("Authorization %q: got %d, want 401", badAuth, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Fatalf("expected WWW-Authenticate Bearer header on 401")
		}
	}

	// 6. Absent Origin with valid Bearer auth succeeds (non-browser CLI/SDK client).
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/mcp", strings.NewReader(initBody))
	req.Host = "[::1]:8090"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mcp-bearer-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("CLI initialize without Origin: got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected no ACAO when Origin is absent, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if sid := rec.Header().Get(mcpSessionIDHeader); len(sid) != 64 {
		t.Fatalf("expected 64-hex cryptographic Mcp-Session-Id, got %q", sid)
	}
	if !strings.Contains(rec.Body.String(), `"protocolVersion":"2025-03-26"`) || !strings.Contains(rec.Body.String(), `"listChanged":true`) {
		t.Fatalf("unexpected initialize payload: %s", rec.Body.String())
	}

	// 7. Oversized (> 1 MiB) request body returns 413.
	oversized := `{"jsonrpc":"2.0","id":2,"method":"ping","params":{"pad":"` + strings.Repeat("a", maxMCPRequestBytes) + `"}}`
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/mcp", strings.NewReader(oversized))
	req.Host = "127.0.0.1:8090"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mcp-bearer-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: got %d, want 413", rec.Code)
	}
}

func TestStreamableHTTPSessionLifecycleSSELiveListChangedAndCancellation(t *testing.T) {
	var (
		capMu     sync.Mutex
		capJSON   = `{"success":true,"data":[{"id":"coding","adapter":"exec","source":"builtin","description":"Shell execution"}]}`
		blockHit  = make(chan struct{}, 2)
		blockDone = make(chan struct{}, 2)
	)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			capMu.Lock()
			payload := capJSON
			capMu.Unlock()
			_, _ = w.Write([]byte(payload))
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			_, _ = w.Write([]byte(`{"success":true,"data":{"status":"ok"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/instances":
			blockHit <- struct{}{}
			select {
			case <-r.Context().Done():
				blockDone <- struct{}{}
			case <-time.After(5 * time.Second):
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "backend-tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.SetPollInterval(25 * time.Millisecond)

	h, err := newStreamableHTTPHandler(srv, streamableHTTPConfig{
		ListenAddr:           "127.0.0.1:8090",
		AuthToken:            "http-tok",
		MaxSessions:          2,
		SessionIdleTTL:       10 * time.Second,
		SSEKeepaliveInterval: 60 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("newStreamableHTTPHandler: %v", err)
	}
	defer h.Close()

	mcpSrv := httptest.NewServer(h)
	defer mcpSrv.Close()

	pollCtx, cancelPoll := context.WithCancel(context.Background())
	stopPoller := srv.startCapabilityPoller(pollCtx)
	defer func() {
		cancelPoll()
		stopPoller()
	}()

	client := mcpSrv.Client()
	doPost := func(ctx context.Context, sessionID, body string) *http.Response {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, mcpSrv.URL+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer http-tok")
		req.Header.Set("Content-Type", "application/json")
		if sessionID != "" {
			req.Header.Set(mcpSessionIDHeader, sessionID)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /mcp: %v", err)
		}
		return resp
	}

	// 1. Initialize session (2025-03-26) and verify legacy 2024-11-05 negotiation on a 2nd session.
	initResp := doPost(context.Background(), "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	sessionID := initResp.Header.Get(mcpSessionIDHeader)
	initRaw, _ := io.ReadAll(initResp.Body)
	initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || sessionID == "" {
		t.Fatalf("initialize failed: status=%d sid=%q body=%s", initResp.StatusCode, sessionID, initRaw)
	}

	initLegacy := doPost(context.Background(), "", `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	legacySID := initLegacy.Header.Get(mcpSessionIDHeader)
	legacyRaw, _ := io.ReadAll(initLegacy.Body)
	initLegacy.Body.Close()
	if initLegacy.StatusCode != http.StatusOK || initLegacy.Header.Get(mcpProtocolVersionHeader) != "2024-11-05" || !strings.Contains(string(legacyRaw), `"protocolVersion":"2024-11-05"`) {
		t.Fatalf("legacy initialize failed: status=%d hdr=%q body=%s", initLegacy.StatusCode, initLegacy.Header.Get(mcpProtocolVersionHeader), legacyRaw)
	}

	// 2. Max sessions cap (MaxSessions=2) rejects 3rd session with 503.
	overResp := doPost(context.Background(), "", `{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}`)
	overResp.Body.Close()
	if overResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("3rd session beyond MaxSessions=2: got %d, want 503", overResp.StatusCode)
	}

	// 3. Notification returns 202 Accepted.
	notifResp := doPost(context.Background(), sessionID, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	notifResp.Body.Close()
	if notifResp.StatusCode != http.StatusAccepted {
		t.Fatalf("notifications/initialized: got %d, want 202", notifResp.StatusCode)
	}

	// 4. Open GET /mcp SSE stream and verify max 1 active SSE stream per session (2nd -> 409).
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, mcpSrv.URL+"/mcp", nil)
	sseReq.Header.Set("Authorization", "Bearer http-tok")
	sseReq.Header.Set("Accept", "text/event-stream")
	sseReq.Header.Set(mcpSessionIDHeader, sessionID)
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /mcp SSE: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.HasPrefix(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE response: status=%d ct=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}

	sseDupReq, _ := http.NewRequest(http.MethodGet, mcpSrv.URL+"/mcp", nil)
	sseDupReq.Header.Set("Authorization", "Bearer http-tok")
	sseDupReq.Header.Set(mcpSessionIDHeader, sessionID)
	sseDupResp, err := client.Do(sseDupReq)
	if err != nil {
		t.Fatalf("duplicate GET /mcp: %v", err)
	}
	sseDupResp.Body.Close()
	if sseDupResp.StatusCode != http.StatusConflict {
		t.Fatalf("2nd SSE stream on same session: got %d, want 409", sseDupResp.StatusCode)
	}

	// 5. Mutate backend /composable/capabilities (simulating SIGHUP plugin hot-load) and verify live SSE notification!
	sseLines := make(chan string, 64)
	go func() {
		defer close(sseLines)
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			sseLines <- sc.Text()
		}
	}()

	capMu.Lock()
	capJSON = `{"success":true,"data":[{"id":"coding","adapter":"exec","source":"builtin","description":"Shell execution"},{"id":"gpu-ml","adapter":"exec","source":"plugin","description":"CUDA ML plugin"}]}`
	capMu.Unlock()

	sawKeepalive := false
	sawListChanged := false
	deadline := time.After(3 * time.Second)
	for !sawListChanged || !sawKeepalive {
		select {
		case line, ok := <-sseLines:
			if !ok {
				t.Fatalf("SSE stream closed prematurely (keepalive=%v listChanged=%v)", sawKeepalive, sawListChanged)
			}
			if line == ": keepalive" {
				sawKeepalive = true
			}
			if strings.HasPrefix(line, "data: ") {
				var notif rpcNotification
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &notif); err == nil &&
					notif.JSONRPC == "2.0" && notif.Method == "notifications/tools/list_changed" {
					sawListChanged = true
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE keepalive=%v and list_changed=%v", sawKeepalive, sawListChanged)
		}
	}

	// Verify tools/list immediately exposes the hot-loaded gpu-ml plugin capability.
	listResp := doPost(context.Background(), sessionID, `{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}`)
	listBody, _ := io.ReadAll(listResp.Body)
	listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK || !strings.Contains(string(listBody), `"gpu-ml"`) {
		t.Fatalf("tools/list missing hot-loaded gpu-ml plugin: status=%d body=%s", listResp.StatusCode, listBody)
	}

	// 6. Test in-flight cancellation via notifications/cancelled.
	callDone := make(chan string, 1)
	go func() {
		r := doPost(context.Background(), sessionID, `{"jsonrpc":"2.0","id":55,"method":"tools/call","params":{"name":"sandbox_list","arguments":{}}}`)
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		callDone <- string(b)
	}()
	select {
	case <-blockHit:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight sandbox_list did not reach backend")
	}
	cancelNotif := doPost(context.Background(), sessionID, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":55}}`)
	cancelNotif.Body.Close()
	if cancelNotif.StatusCode != http.StatusAccepted {
		t.Fatalf("notifications/cancelled: got %d, want 202", cancelNotif.StatusCode)
	}
	select {
	case <-blockDone:
	case <-time.After(2 * time.Second):
		t.Fatal("notifications/cancelled did not cancel backend request")
	}
	select {
	case body := <-callDone:
		if !strings.Contains(body, "request cancelled") {
			t.Fatalf("expected cancelled tool output, got %s", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled POST /mcp did not return")
	}

	// 7. Test in-flight cancellation via DELETE /mcp (also closes open SSE stream and returns 204).
	deleteCallDone := make(chan struct{})
	go func() {
		defer close(deleteCallDone)
		req, _ := http.NewRequest(http.MethodPost, mcpSrv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":56,"method":"tools/call","params":{"name":"sandbox_list","arguments":{}}}`))
		req.Header.Set("Authorization", "Bearer http-tok")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(mcpSessionIDHeader, sessionID)
		if r, err := client.Do(req); err == nil {
			_, _ = io.ReadAll(r.Body)
			r.Body.Close()
		}
	}()
	select {
	case <-blockHit:
	case <-time.After(2 * time.Second):
		t.Fatal("2nd in-flight sandbox_list did not reach backend")
	}

	delReq, _ := http.NewRequest(http.MethodDelete, mcpSrv.URL+"/mcp", nil)
	delReq.Header.Set("Authorization", "Bearer http-tok")
	delReq.Header.Set(mcpSessionIDHeader, sessionID)
	delResp, err := client.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /mcp: %v", err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /mcp: got %d, want 204", delResp.StatusCode)
	}
	select {
	case <-blockDone:
	case <-time.After(2 * time.Second):
		t.Fatal("DELETE /mcp did not cancel in-flight backend call")
	}
	select {
	case <-deleteCallDone:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight POST after DELETE did not return")
	}
	// SSE stream must close promptly after DELETE /mcp.
	sseClosed := false
	sseDrainDeadline := time.After(2 * time.Second)
	for !sseClosed {
		select {
		case _, ok := <-sseLines:
			if !ok {
				sseClosed = true
			}
		case <-sseDrainDeadline:
			t.Fatal("SSE stream did not close after DELETE /mcp")
		}
	}

	// Subsequent request on deleted session returns 404.
	postAfterDel := doPost(context.Background(), sessionID, `{"jsonrpc":"2.0","id":99,"method":"ping"}`)
	postAfterDel.Body.Close()
	if postAfterDel.StatusCode != http.StatusNotFound {
		t.Fatalf("POST after DELETE: got %d, want 404", postAfterDel.StatusCode)
	}

	// 8. Test r.Context().Done() cancellation (client aborts HTTP request) on legacySID.
	reqCtx, abortReq := context.WithCancel(context.Background())
	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, mcpSrv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":57,"method":"tools/call","params":{"name":"sandbox_list","arguments":{}}}`))
		req.Header.Set("Authorization", "Bearer http-tok")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(mcpSessionIDHeader, legacySID)
		if r, err := client.Do(req); err == nil {
			r.Body.Close()
		}
	}()
	select {
	case <-blockHit:
	case <-time.After(2 * time.Second):
		t.Fatal("3rd in-flight sandbox_list did not reach backend")
	}
	abortReq()
	select {
	case <-blockDone:
	case <-time.After(2 * time.Second):
		t.Fatal("client disconnect (r.Context().Done()) did not cancel backend request")
	}
	<-reqDone
}

func TestStreamableHTTPSessionIdleTTLExpiration(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer backend.Close()
	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	var (
		mu      sync.Mutex
		nowTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	)
	h, err := newStreamableHTTPHandler(srv, streamableHTTPConfig{
		ListenAddr:     "127.0.0.1:8090",
		SessionIdleTTL: 30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("newStreamableHTTPHandler: %v", err)
	}
	defer h.Close()
	h.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return nowTime
	}

	initReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	initReq.Host = "127.0.0.1:8090"
	initReq.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, initReq)
	sid := rec.Header().Get(mcpSessionIDHeader)
	if rec.Code != http.StatusOK || sid == "" {
		t.Fatalf("initialize failed: %d", rec.Code)
	}

	// Advance past 30m idle TTL -> session must expire and return 404.
	mu.Lock()
	nowTime = nowTime.Add(31 * time.Minute)
	mu.Unlock()

	pingReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	pingReq.Host = "127.0.0.1:8090"
	pingReq.Header.Set("Content-Type", "application/json")
	pingReq.Header.Set(mcpSessionIDHeader, sid)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, pingReq)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expired session ping: got %d, want 404", rec.Code)
	}
}

func TestServeStreamableHTTPTLSAndGracefulShutdown(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"success":true,"data":{"status":"ok"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer backend.Close()
	srv, err := newServer(backend.URL, "backend-tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	// Reserve a free ephemeral port on 127.0.0.1.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := probeLn.Addr().String()
	probeLn.Close()

	certFile, keyFile, caPool := generateSelfSignedCertFiles(t)
	tokFile := writeTempSecretFile(t, "tls-token", "tls-bearer-tok\n", 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.serveStreamableHTTP(ctx, streamableHTTPConfig{
			ListenAddr:    addr,
			AuthTokenFile: tokFile,
			TLSCertFile:   certFile,
			TLSKeyFile:    keyFile,
			PollInterval:  0,
		})
	}()

	tlsClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	var initResp *http.Response
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodPost, "https://"+addr+"/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		req.Header.Set("Authorization", "Bearer tls-bearer-tok")
		req.Header.Set("Content-Type", "application/json")
		resp, err := tlsClient.Do(req)
		if err == nil {
			initResp = resp
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if initResp == nil {
		cancel()
		t.Fatal("failed to connect to TLS streamable-http server")
	}
	raw, _ := io.ReadAll(initResp.Body)
	initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"protocolVersion":"2025-03-26"`) {
		cancel()
		t.Fatalf("TLS initialize failed: status=%d body=%s", initResp.StatusCode, raw)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("serveStreamableHTTP returned error on shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveStreamableHTTP did not shut down gracefully")
	}
}
