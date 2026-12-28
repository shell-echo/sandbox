package fleet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

type stubFramePreviewer struct{}

func (stubFramePreviewer) CaptureSlotFrame(_ context.Context, _ fleetcore.FramePreviewRequest) (fleetcore.FramePreviewResult, error) {
	return fleetcore.FramePreviewResult{ContentType: "image/png", Width: 640, Height: 480, Data: []byte("PNGDATA")}, nil
}

func makeSelfSignedTLSBundle(t *testing.T, spiffe string) (caPool *x509.CertPool, serverCert, clientCert tls.Certificate, clientX509 *x509.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sandbox-fleet-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	serverCert = tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(spiffe)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "sre-mtls@corp"},
		URIs:         []*url.URL{u},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	cliDER, _ := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	clientCert = tls.Certificate{Certificate: [][]byte{cliDER}, PrivateKey: cliKey}
	clientX509, _ = x509.ParseCertificate(cliDER)
	return caPool, serverCert, clientCert, clientX509
}

func TestEnterpriseTLSHttpsServerSecureCookieMTLSBreakGlassAndMetrics(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	caPool, srvCert, cliCert, cliX509 := makeSelfSignedTLSBundle(t, "spiffe://corp.internal/ns/ops/sa/fleet-sre")
	cliSum := sha256.Sum256(cliX509.Raw)

	mtlsPolicy, _ := json.Marshal(map[string]any{
		"version": 1,
		"admins": []map[string]any{
			{
				"subject":     "sre-mtls@corp",
				"role":        fleetcore.RoleFleetAdmin,
				"spiffe_id":   "spiffe://corp.internal/ns/ops/sa/fleet-sre",
				"cert_sha256": hex.EncodeToString(cliSum[:]),
				"scopes":      []string{fleetcore.ScopeFleetRead, fleetcore.ScopeFleetFrame, fleetcore.ScopeFleetBreakGlass},
			},
		},
	})
	mtlsAuth, err := fleetcore.ParseMTLSAdminAuthenticator(mtlsPolicy)
	if err != nil {
		t.Fatalf("ParseMTLSAdminAuthenticator: %v", err)
	}

	reqPub, reqPriv, _ := ed25519.GenerateKey(rand.Reader)
	appPub, appPriv, _ := ed25519.GenerateKey(rand.Reader)
	keyring, _ := json.Marshal(fleetcore.BreakGlassKeyringFile{
		Version:    1,
		Requesters: map[string]string{"sre-mtls@corp": base64.RawURLEncoding.EncodeToString(reqPub)},
		Approvers:  map[string]string{"lead-bob@corp": base64.RawURLEncoding.EncodeToString(appPub)},
	})
	bgVerifier, err := fleetcore.NewDualApprovalBreakGlassVerifier(fleetcore.DualApprovalVerifierConfig{
		KeyringBytes: keyring,
		ConsumedFile: filepath.Join(dir, "consumed.jsonl"),
		MaxTicketTTL: 15 * time.Minute,
		Clock:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewDualApprovalBreakGlassVerifier: %v", err)
	}
	defer bgVerifier.Close()

	auditPath := filepath.Join(dir, "audit.jsonl")
	auditLedger, err := fleetcore.NewAuditLedger(fleetcore.AuditLedgerConfig{
		FilePath:   auditPath,
		SyncWrites: true,
		Clock:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuditLedger: %v", err)
	}
	defer auditLedger.Close()

	metrics := fleetcore.NewMetrics()
	proj, err := fleetcore.NewProjection(fleetcore.ProjectionConfig{Clock: func() time.Time { return now }}, []fleetcore.InventorySource{
		staticInventorySource{
			name: "enterprise_k8s",
			snap: fleetcore.SourceSnapshot{
				ObservedAt: now,
				Workspaces: []fleetcore.RawWorkspace{
					{
						WorkspaceID:      "ws-ent-1",
						TenantID:         "tenant-ent",
						Generation:       1,
						State:            "ready",
						IsolationProfile: fleetcore.IsolationHardened,
						Slots:            []fleetcore.RawSlot{{SlotID: "slot-1", CapabilityID: "desktop", State: "ready", MemoryLimitBytes: 2 << 30}},
					},
				},
			},
		},
	}, nil, metrics)
	if err != nil {
		t.Fatalf("NewProjection: %v", err)
	}
	proj.SyncOnce(context.Background())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	origin := "https://" + ln.Addr().String()

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	// Fail closed: TLSMode with RequireBreakGlass=true and nil BreakGlassVerifier MUST error!
	if _, err := New(Options{
		Host:           "127.0.0.1",
		Port:           port,
		AllowedOrigins: []string{origin},
		TLSMode:        true,
		TLSConfig:      tlsCfg,
		Authenticator:  mtlsAuth,
		Projection:     proj,
		Capabilities:   CapabilityOptions{FramePreviewEnabled: true, FrameRequireBreakGlass: true},
		Frames:         stubFramePreviewer{},
		Audit:          auditLedger,
	}); err == nil {
		t.Fatal("expected TLSMode with RequireBreakGlass and nil BreakGlassVerifier to fail closed")
	}

	srv, err := New(Options{
		Host:           "127.0.0.1",
		Port:           port,
		Listener:       ln,
		AllowedOrigins: []string{origin},
		TLSMode:        true,
		TLSConfig:      tlsCfg,
		Authenticator:  mtlsAuth,
		Projection:     proj,
		Capabilities:   CapabilityOptions{FramePreviewEnabled: true, FrameRequireBreakGlass: true},
		Frames:         stubFramePreviewer{},
		BreakGlass:     bgVerifier,
		Audit:          auditLedger,
		Metrics:        metrics,
		Clock:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New Enterprise TLS Server: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Startup(runCtx) }()

	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      caPool,
				Certificates: []tls.Certificate{cliCert},
				MinVersion:   tls.VersionTLS12,
			},
		},
	}

	// 0. M-02: GET /auth/mode advertises "mtls" cleanly so the browser login shell shows certificate login!
	modeResp, err := httpClient.Get(origin + "/auth/mode")
	if err != nil || modeResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/mode = (%v, %v)", modeResp, err)
	}
	var modeDoc map[string]string
	_ = json.NewDecoder(modeResp.Body).Decode(&modeDoc)
	modeResp.Body.Close()
	if modeDoc["auth_mode"] != "mtls" {
		t.Fatalf("expected auth_mode=mtls, got %+v", modeDoc)
	}

	// 1. Exchange mTLS client cert for __Host-sandbox_fleet_session Secure cookie!
	req, _ := http.NewRequest(http.MethodPost, origin+"/auth/session", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("mTLS POST /auth/session: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("mTLS login status=%d body=%s", resp.StatusCode, string(b))
	}
	if hsts := resp.Header.Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=") {
		t.Fatalf("missing HSTS header on Enterprise TLS response: %q", hsts)
	}
	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == enterpriseSessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.Secure || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected __Host- Secure HttpOnly Strict cookie, got %+v", sessionCookie)
	}
	var sessDoc struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sessDoc)

	// 2. Fetch workspace list & grab opaque refs.
	listReq, _ := http.NewRequest(http.MethodGet, origin+"/api/v1/workspaces", nil)
	listReq.AddCookie(sessionCookie)
	listResp, err := httpClient.Do(listReq)
	if err != nil || listResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/workspaces = (%v, %v)", listResp, err)
	}
	var listBody fleetcore.WorkspaceListResponse
	_ = json.NewDecoder(listResp.Body).Decode(&listBody)
	listResp.Body.Close()
	wsRef := listBody.Items[0].ResourceRef

	detReq, _ := http.NewRequest(http.MethodGet, origin+"/api/v1/workspaces/"+wsRef, nil)
	detReq.AddCookie(sessionCookie)
	detResp, err := httpClient.Do(detReq)
	if err != nil || detResp.StatusCode != http.StatusOK {
		t.Fatalf("GET detail = (%v, %v)", detResp, err)
	}
	var detBody fleetcore.WorkspaceDetailResponse
	_ = json.NewDecoder(detResp.Body).Decode(&detBody)
	detResp.Body.Close()
	slotRef := detBody.Workspace.Slots[0].SlotRef

	// 3. Call frame-preview with a REAL Ed25519 dual-approval Break-Glass ticket!
	reason := "SEV-1 enterprise desktop stall"
	rSum := sha256.Sum256([]byte(reason))
	signedTicket, err := fleetcore.SignDualApprovalTicket(fleetcore.DualApprovalTicket{
		TicketID:     "INC-9001",
		RequesterID:  "sre-mtls@corp",
		ApproverID:   "lead-bob@corp",
		Capability:   "frame_preview",
		Action:       "slot.frame_preview",
		ResourceRef:  wsRef,
		SlotRef:      slotRef,
		ReasonSHA256: hex.EncodeToString(rSum[:]),
		IssuedAt:     now.Add(-time.Minute).Format(time.RFC3339Nano),
		ExpiresAt:    now.Add(5 * time.Minute).Format(time.RFC3339Nano),
		Nonce:        "nonce-enterprise-frame-1",
	}, reqPriv, appPriv)
	if err != nil {
		t.Fatalf("SignDualApprovalTicket: %v", err)
	}

	frameBody, _ := json.Marshal(map[string]any{"reason": reason, "ticket_id": signedTicket})
	fReq, _ := http.NewRequest(http.MethodPost, origin+"/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/frame-preview", bytes.NewReader(frameBody))
	fReq.AddCookie(sessionCookie)
	fReq.Header.Set("Origin", origin)
	fReq.Header.Set("Content-Type", "application/json")
	fReq.Header.Set("X-CSRF-Token", sessDoc.CSRFToken)
	fResp, err := httpClient.Do(fReq)
	if err != nil || fResp.StatusCode != http.StatusOK {
		t.Fatalf("first dual-approval frame-preview = (%v, %v)", fResp, err)
	}
	fResp.Body.Close()

	// Replaying the EXACT same signed Break-Glass ticket MUST fail closed with 403!
	fReq2, _ := http.NewRequest(http.MethodPost, origin+"/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/frame-preview", bytes.NewReader(frameBody))
	fReq2.AddCookie(sessionCookie)
	fReq2.Header.Set("Origin", origin)
	fReq2.Header.Set("Content-Type", "application/json")
	fReq2.Header.Set("X-CSRF-Token", sessDoc.CSRFToken)
	fResp2, err := httpClient.Do(fReq2)
	if err != nil || fResp2.StatusCode != http.StatusForbidden {
		t.Fatalf("replayed break-glass ticket must return 403, got (%v, %v)", fResp2, err)
	}
	fResp2.Body.Close()

	// Verify immutable hash-chained AuditLedger captured pre-execution durable
	// intent + succeeded outcome (sharing one OpID) AND the denied replay!
	auditEntries := auditLedger.List(10)
	if auditEntries.Total != 3 ||
		auditEntries.Items[2].Outcome != "requested" ||
		auditEntries.Items[1].Outcome != "succeeded" ||
		auditEntries.Items[1].OpID != auditEntries.Items[2].OpID ||
		auditEntries.Items[1].ApproverSubject != "lead-bob@corp" ||
		auditEntries.Items[1].ApprovalDigest == "" ||
		auditEntries.Items[0].Outcome != "denied" {
		t.Fatalf("unexpected Enterprise audit entries: %+v", auditEntries)
	}
	if n, _, err := fleetcore.VerifyAuditLogFile(auditPath); err != nil || n != 3 {
		t.Fatalf("VerifyAuditLogFile = (%d, %v)", n, err)
	}

	// 4. Verify standalone low-cardinality Prometheus MetricsServer enforces Host allowlist and non-loopback TLS (H-06)!
	if _, err := NewMetricsServer(MetricsServerOptions{Host: "0.0.0.0", Port: 19088, Metrics: metrics}); err == nil {
		t.Fatal("expected non-loopback MetricsServer without TLSConfig to fail closed")
	}
	mSrv, err := NewMetricsServer(MetricsServerOptions{Host: "127.0.0.1", Port: 19088, Metrics: metrics})
	if err != nil {
		t.Fatalf("NewMetricsServer: %v", err)
	}
	// Spoofed Host header MUST be rejected with 403!
	badHostReq := httptest.NewRequest(http.MethodGet, "http://evil.example:19088/metrics", nil)
	badHostRec := httptest.NewRecorder()
	mSrv.ServeHTTP(badHostRec, badHostReq)
	if badHostRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for spoofed Host on /metrics, got %d", badHostRec.Code)
	}
	goodReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19088/metrics", nil)
	rec := httptest.NewRecorder()
	mSrv.ServeHTTP(rec, goodReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sandbox_fleet_workspaces") {
		t.Fatalf("GET /metrics = (%d, %s)", rec.Code, rec.Body.String())
	}
	for _, forbidden := range []string{"tenant-ent", "ws-ent-1", wsRef, slotRef, "sre-mtls@corp"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("Prometheus /metrics leaked high-cardinality/sensitive string %q", forbidden)
		}
	}

	cancel()
	<-errCh
}

func TestEnterpriseOIDCSessionCappedByJWTExpiration(t *testing.T) {
	var curTime = time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	clock := func() time.Time { return curTime }

	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	jwks, _ := json.Marshal(map[string]any{
		"keys": []map[string]any{
			{"kid": "k1", "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(edPub)},
		},
	})
	oidcAuth, err := fleetcore.NewOIDCAdminAuthenticator(fleetcore.OIDCAuthenticatorConfig{
		Issuer:    "https://idp.corp.internal",
		Audience:  "sandbox-fleet",
		JWKSBytes: jwks,
		ClockSkew: 30 * time.Second,
		Clock:     clock,
	})
	if err != nil {
		t.Fatalf("NewOIDCAdminAuthenticator: %v", err)
	}
	caPool, srvCert, _, _ := makeSelfSignedTLSBundle(t, "spiffe://corp.internal/ns/ops/sa/unused")
	proj, _ := fleetcore.NewProjection(fleetcore.ProjectionConfig{Clock: clock}, []fleetcore.InventorySource{
		staticInventorySource{name: "ent", snap: fleetcore.SourceSnapshot{ObservedAt: curTime}},
	}, nil, nil)
	proj.SyncOnce(context.Background())

	srv, err := New(Options{
		Host:           "127.0.0.1",
		Port:           18455,
		AllowedOrigins: []string{"https://127.0.0.1:18455"},
		TLSMode:        true,
		TLSConfig:      &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srvCert}, RootCAs: caPool},
		Authenticator:  oidcAuth,
		Projection:     proj,
		SessionTTL:     30 * time.Minute,
		IdleTTL:        15 * time.Minute,
		Clock:          clock,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Mint an EdDSA JWT that expires in exactly 3 minutes (< 30m SessionTTL).
	jwtExp := curTime.Add(3 * time.Minute)
	hdr, _ := json.Marshal(map[string]any{"alg": "EdDSA", "kid": "k1", "typ": "JWT"})
	pay, _ := json.Marshal(map[string]any{
		"iss": "https://idp.corp.internal", "aud": "sandbox-fleet", "sub": "alice@corp", "jti": "jti-cap-1",
		"iat": curTime.Add(-time.Minute).Unix(), "exp": jwtExp.Unix(),
		"role": fleetcore.RoleFleetAdmin, "scopes": []string{fleetcore.ScopeFleetRead},
	})
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	tok := input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(edPriv, []byte(input)))

	req := httptest.NewRequest(http.MethodPost, "/auth/session", bytes.NewReader([]byte(`{}`)))
	req.Host = "127.0.0.1:18455"
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	req.Header.Set("Origin", "https://127.0.0.1:18455")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("OIDC login status=%d body=%s", rec.Code, rec.Body.String())
	}
	var doc struct {
		ExpiresAt string `json:"expires_at"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	if doc.ExpiresAt != jwtExp.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("session expires_at=%q, want capped to jwt.exp %q", doc.ExpiresAt, jwtExp.UTC().Format(time.RFC3339Nano))
	}
	var sessCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == enterpriseSessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || sessCookie.MaxAge != 180 {
		t.Fatalf("expected cookie MaxAge=180 capped to jwt.exp, got %+v", sessCookie)
	}

	// Advance clock to exact jwt.exp -> session MUST immediately be rejected with 401!
	curTime = jwtExp
	ovReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	ovReq.Host = "127.0.0.1:18455"
	ovReq.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	ovReq.AddCookie(sessCookie)
	ovRec := httptest.NewRecorder()
	srv.ServeHTTP(ovRec, ovReq)
	if ovRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 at exact jwt.exp boundary, got %d", ovRec.Code)
	}
}

func TestEnterpriseSecurityReleaseFixes_C01_C02_H04_H05_M08(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	caPool, srvCert, _, cliX509A := makeSelfSignedTLSBundle(t, "spiffe://corp.internal/ns/ops/sa/sre-a")
	_, _, _, cliX509B := makeSelfSignedTLSBundle(t, "spiffe://corp.internal/ns/ops/sa/sre-b")
	sumA := sha256.Sum256(cliX509A.Raw)
	sumB := sha256.Sum256(cliX509B.Raw)

	mtlsPolicy, _ := json.Marshal(map[string]any{
		"version": 1,
		"admins": []map[string]any{
			{
				"subject":     "sre-a@corp",
				"role":        fleetcore.RoleFleetAdmin,
				"spiffe_id":   "spiffe://corp.internal/ns/ops/sa/sre-a",
				"cert_sha256": hex.EncodeToString(sumA[:]),
				"scopes":      []string{fleetcore.ScopeFleetRead, fleetcore.ScopeFleetFrame, fleetcore.ScopeFleetLive, fleetcore.ScopeFleetTakeover, fleetcore.ScopeFleetPlayback, fleetcore.ScopeFleetBreakGlass},
			},
			{
				"subject":     "sre-b@corp",
				"role":        fleetcore.RoleFleetAdmin,
				"spiffe_id":   "spiffe://corp.internal/ns/ops/sa/sre-b",
				"cert_sha256": hex.EncodeToString(sumB[:]),
				"scopes":      []string{fleetcore.ScopeFleetRead},
			},
		},
	})
	mtlsAuth, err := fleetcore.ParseMTLSAdminAuthenticator(mtlsPolicy)
	if err != nil {
		t.Fatalf("ParseMTLSAdminAuthenticator: %v", err)
	}

	reqPub, reqPriv, _ := ed25519.GenerateKey(rand.Reader)
	appPub, appPriv, _ := ed25519.GenerateKey(rand.Reader)
	keyring, _ := json.Marshal(fleetcore.BreakGlassKeyringFile{
		Version:    1,
		Requesters: map[string]string{"sre-a@corp": base64.RawURLEncoding.EncodeToString(reqPub)},
		Approvers:  map[string]string{"lead-bob@corp": base64.RawURLEncoding.EncodeToString(appPub)},
	})
	consumedPath := filepath.Join(dir, "consumed.jsonl")
	bgVerifier, err := fleetcore.NewDualApprovalBreakGlassVerifier(fleetcore.DualApprovalVerifierConfig{
		KeyringBytes: keyring,
		ConsumedFile: consumedPath,
		MaxTicketTTL: 15 * time.Minute,
		Clock:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewDualApprovalBreakGlassVerifier: %v", err)
	}
	defer bgVerifier.Close()

	auditPath := filepath.Join(dir, "audit.jsonl")
	auditLedger, err := fleetcore.NewAuditLedger(fleetcore.AuditLedgerConfig{
		FilePath:   auditPath,
		SyncWrites: true,
		Clock:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuditLedger: %v", err)
	}

	proj, _ := fleetcore.NewProjection(fleetcore.ProjectionConfig{Clock: func() time.Time { return now }}, []fleetcore.InventorySource{
		staticInventorySource{
			name: "ent",
			snap: fleetcore.SourceSnapshot{
				ObservedAt: now,
				Workspaces: []fleetcore.RawWorkspace{
					{WorkspaceID: "ws-a", TenantID: "t1", Generation: 1, State: "ready", IsolationProfile: fleetcore.IsolationHardened, Slots: []fleetcore.RawSlot{{SlotID: "slot-a", CapabilityID: "desktop", State: "ready"}}},
					{WorkspaceID: "ws-b", TenantID: "t1", Generation: 1, State: "ready", IsolationProfile: fleetcore.IsolationHardened, Slots: []fleetcore.RawSlot{{SlotID: "slot-b", CapabilityID: "desktop", State: "ready"}}},
				},
			},
		},
	}, nil, nil)
	proj.SyncOnce(context.Background())
	listResp, _ := proj.ListWorkspaces(fleetcore.WorkspaceFilter{Limit: 10})
	wsA := listResp.Items[0].ResourceRef
	wsB := listResp.Items[1].ResourceRef
	detA, _ := proj.GetWorkspace(wsA)
	detB, _ := proj.GetWorkspace(wsB)
	slotA := detA.Workspace.Slots[0].SlotRef
	slotB := detB.Workspace.Slots[0].SlotRef

	liveStub := newStubLive()
	srv, err := New(Options{
		Host:           "127.0.0.1",
		Port:           18456,
		AllowedOrigins: []string{"https://127.0.0.1:18456"},
		TLSMode:        true,
		TLSConfig:      &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srvCert}, ClientCAs: caPool, ClientAuth: tls.RequireAndVerifyClientCert},
		Authenticator:  mtlsAuth,
		Projection:     proj,
		Capabilities: CapabilityOptions{
			FramePreviewEnabled:    true,
			FrameRequireBreakGlass: true,
			LiveEnabled:            true,
			LiveAllowTakeover:      true,
			LiveRequireBreakGlass:  true,
		},
		Frames:     stubFramePreviewer{},
		Live:       liveStub,
		BreakGlass: bgVerifier,
		Audit:      auditLedger,
		Clock:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tlsStateA := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cliX509A}}
	tlsStateB := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cliX509B}}

	// Login with cert A.
	loginReq := httptest.NewRequest(http.MethodPost, "/auth/session", bytes.NewReader([]byte(`{}`)))
	loginReq.Host = "127.0.0.1:18456"
	loginReq.TLS = tlsStateA
	loginReq.Header.Set("Origin", "https://127.0.0.1:18456")
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusCreated {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var sessDoc struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &sessDoc)
	var cookieA *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == enterpriseSessionCookieName {
			cookieA = c
		}
	}

	// Open a live view session on wsA/slotA with a signed "live" ticket.
	signTicket := func(capName, action, wsRef, slotRef, reason, nonce string) string {
		rSum := sha256.Sum256([]byte(reason))
		tok, err := fleetcore.SignDualApprovalTicket(fleetcore.DualApprovalTicket{
			TicketID:     "INC-" + nonce,
			RequesterID:  "sre-a@corp",
			ApproverID:   "lead-bob@corp",
			Capability:   capName,
			Action:       action,
			ResourceRef:  wsRef,
			SlotRef:      slotRef,
			ReasonSHA256: hex.EncodeToString(rSum[:]),
			IssuedAt:     now.Add(-time.Minute).Format(time.RFC3339Nano),
			ExpiresAt:    now.Add(5 * time.Minute).Format(time.RFC3339Nano),
			Nonce:        "nonce-sec-test-" + nonce,
		}, reqPriv, appPriv)
		if err != nil {
			t.Fatalf("signTicket: %v", err)
		}
		return tok
	}

	openBody, _ := json.Marshal(map[string]any{
		"protocol_profile": "product-rfb.v1",
		"access_mode":      "view",
		"reason":           "SEV-1 view desktop A",
		"ticket_id":        signTicket("live", "slot.live_session.open", wsA, slotA, "SEV-1 view desktop A", "openA"),
	})
	openReq := httptest.NewRequest(http.MethodPost, "/api/v1/workspaces/"+wsA+"/slots/"+slotA+"/live-sessions", bytes.NewReader(openBody))
	openReq.Host = "127.0.0.1:18456"
	openReq.TLS = tlsStateA
	openReq.AddCookie(cookieA)
	openReq.Header.Set("Origin", "https://127.0.0.1:18456")
	openReq.Header.Set("Content-Type", "application/json")
	openReq.Header.Set("X-CSRF-Token", sessDoc.CSRFToken)
	openRec := httptest.NewRecorder()
	srv.ServeHTTP(openRec, openReq)
	if openRec.Code != http.StatusCreated {
		t.Fatalf("open live session failed: %d %s", openRec.Code, openRec.Body.String())
	}
	var liveSess fleetcore.LiveSessionSummary
	_ = json.Unmarshal(openRec.Body.Bytes(), &liveSess)

	// C-01: Trying to elevate wsA's live session using a takeover ticket minted for wsB/slotB MUST be rejected (403)!
	wrongTargetBody, _ := json.Marshal(map[string]any{
		"access_mode": "control",
		"reason":      "SEV-1 takeover desktop",
		"ticket_id":   signTicket("takeover", "slot.live_session.mode_control", wsB, slotB, "SEV-1 takeover desktop", "wrongB"),
	})
	mReq1 := httptest.NewRequest(http.MethodPost, "/api/v1/live-sessions/"+liveSess.SessionID+"/mode", bytes.NewReader(wrongTargetBody))
	mReq1.Host = "127.0.0.1:18456"
	mReq1.TLS = tlsStateA
	mReq1.AddCookie(cookieA)
	mReq1.Header.Set("Origin", "https://127.0.0.1:18456")
	mReq1.Header.Set("Content-Type", "application/json")
	mReq1.Header.Set("X-CSRF-Token", sessDoc.CSRFToken)
	mRec1 := httptest.NewRecorder()
	srv.ServeHTTP(mRec1, mReq1)
	if mRec1.Code != http.StatusForbidden {
		t.Fatalf("C-01: expected 403 for cross-resource takeover ticket, got %d %s", mRec1.Code, mRec1.Body.String())
	}

	// C-01: Takeover ticket bound to exact wsA/slotA succeeds!
	rightTargetBody, _ := json.Marshal(map[string]any{
		"access_mode": "control",
		"reason":      "SEV-1 takeover desktop",
		"ticket_id":   signTicket("takeover", "slot.live_session.mode_control", wsA, slotA, "SEV-1 takeover desktop", "rightA"),
	})
	mReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/live-sessions/"+liveSess.SessionID+"/mode", bytes.NewReader(rightTargetBody))
	mReq2.Host = "127.0.0.1:18456"
	mReq2.TLS = tlsStateA
	mReq2.AddCookie(cookieA)
	mReq2.Header.Set("Origin", "https://127.0.0.1:18456")
	mReq2.Header.Set("Content-Type", "application/json")
	mReq2.Header.Set("X-CSRF-Token", sessDoc.CSRFToken)
	mRec2 := httptest.NewRecorder()
	srv.ServeHTTP(mRec2, mReq2)
	if mRec2.Code != http.StatusOK {
		t.Fatalf("C-01: expected 200 for exact-target takeover ticket, got %d %s", mRec2.Code, mRec2.Body.String())
	}

	// M-08: Downgrading back to view MUST succeed WITHOUT requiring or consuming a ticket!
	downBody, _ := json.Marshal(map[string]any{
		"access_mode": "view",
		"reason":      "Release takeover control",
	})
	mReq3 := httptest.NewRequest(http.MethodPost, "/api/v1/live-sessions/"+liveSess.SessionID+"/mode", bytes.NewReader(downBody))
	mReq3.Host = "127.0.0.1:18456"
	mReq3.TLS = tlsStateA
	mReq3.AddCookie(cookieA)
	mReq3.Header.Set("Origin", "https://127.0.0.1:18456")
	mReq3.Header.Set("Content-Type", "application/json")
	mReq3.Header.Set("X-CSRF-Token", sessDoc.CSRFToken)
	mRec3 := httptest.NewRecorder()
	srv.ServeHTTP(mRec3, mReq3)
	if mRec3.Code != http.StatusOK {
		t.Fatalf("M-08: downgrade to view must succeed without ticket, got %d %s", mRec3.Code, mRec3.Body.String())
	}

	// C-02: Fault/close durable AuditLedger -> frame-preview AND concurrent playback video GETs MUST ALL return 503 with ZERO media bytes!
	recRef := "rec_0123456789abcdef0123456789abcdef"
	srv.recordings = &stubRecordings{recRef: recRef, payload: []byte("WEBM-SECRET-STREAM")}
	srv.caps.PlaybackEnabled = true
	srv.caps.PlaybackRequireBreakGlass = false
	srv.playbackMu.Lock()
	srv.playbackGrants[playbackGrantKey{
		sessionKey:   sessionKeyHex(cookieA.Value),
		actorSubject: "sre-a@corp",
		recordingRef: recRef,
	}] = &playbackGrant{
		grantID:   "pbg_test_concurrent",
		reason:    "SEV-1 playback audit check",
		expiresAt: now.Add(5 * time.Minute),
	}
	srv.playbackMu.Unlock()

	_ = auditLedger.Close()
	if !auditLedger.IsSyncDurable() {
		t.Fatal("C-02: IsSyncDurable must remain true after Close() so pre-execution durable intent cannot be bypassed during shutdown")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			vReq := httptest.NewRequest(http.MethodGet, "/api/v1/recordings/"+recRef+"/video", nil)
			vReq.Host = "127.0.0.1:18456"
			vReq.TLS = tlsStateA
			vReq.AddCookie(cookieA)
			vRec := httptest.NewRecorder()
			srv.ServeHTTP(vRec, vReq)
			if vRec.Code != http.StatusServiceUnavailable || strings.Contains(vRec.Body.String(), "WEBM") {
				t.Errorf("C-02: concurrent playback GET must return 503 with zero video bytes on faulted audit, got %d %q", vRec.Code, vRec.Body.String())
			}
		}()
	}
	wg.Wait()

	frameBody, _ := json.Marshal(map[string]any{
		"reason":    "SEV-1 frame check",
		"ticket_id": signTicket("frame_preview", "slot.frame_preview", wsA, slotA, "SEV-1 frame check", "frameFault"),
	})
	fReq := httptest.NewRequest(http.MethodPost, "/api/v1/workspaces/"+wsA+"/slots/"+slotA+"/frame-preview", bytes.NewReader(frameBody))
	fReq.Host = "127.0.0.1:18456"
	fReq.TLS = tlsStateA
	fReq.AddCookie(cookieA)
	fReq.Header.Set("Origin", "https://127.0.0.1:18456")
	fReq.Header.Set("Content-Type", "application/json")
	fReq.Header.Set("X-CSRF-Token", sessDoc.CSRFToken)
	fRec := httptest.NewRecorder()
	srv.ServeHTTP(fRec, fReq)
	if fRec.Code != http.StatusServiceUnavailable || strings.Contains(fRec.Body.String(), "PNGDATA") {
		t.Fatalf("C-02: expected 503 with zero frame data on faulted audit ledger, got %d %s", fRec.Code, fRec.Body.String())
	}

	// H-05: Presenting session cookie A over TLS connection with client cert B MUST return 401 and revoke session!
	hijackReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	hijackReq.Host = "127.0.0.1:18456"
	hijackReq.TLS = tlsStateB
	hijackReq.AddCookie(cookieA)
	hijackRec := httptest.NewRecorder()
	srv.ServeHTTP(hijackRec, hijackReq)
	if hijackRec.Code != http.StatusUnauthorized {
		t.Fatalf("H-05: expected 401 when mTLS client cert does not match session, got %d", hijackRec.Code)
	}
	// Session A is now revoked even when cert A returns!
	retryReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	retryReq.Host = "127.0.0.1:18456"
	retryReq.TLS = tlsStateA
	retryReq.AddCookie(cookieA)
	retryRec := httptest.NewRecorder()
	srv.ServeHTTP(retryRec, retryReq)
	if retryRec.Code != http.StatusUnauthorized {
		t.Fatalf("H-05: expected revoked session A to return 401, got %d", retryRec.Code)
	}

	// H-04: Removing .head checkpoint from a non-empty durable audit log MUST fail startup fail-closed!
	if err := os.Remove(auditPath + ".head"); err != nil {
		t.Fatalf("remove .head: %v", err)
	}
	if _, err := fleetcore.NewAuditLedger(fleetcore.AuditLedgerConfig{FilePath: auditPath, SyncWrites: true}); err == nil {
		t.Fatal("H-04: expected NewAuditLedger(SyncWrites=true) to fail when .head checkpoint is deleted")
	}

	// M-01: Restarting DualApprovalBreakGlassVerifier after tickets expire skips expired historical rows cleanly!
	_ = bgVerifier.Close()
	reloadedBG, err := fleetcore.NewDualApprovalBreakGlassVerifier(fleetcore.DualApprovalVerifierConfig{
		KeyringBytes: keyring,
		ConsumedFile: consumedPath,
		MaxTicketTTL: 15 * time.Minute,
		Clock:        func() time.Time { return now.Add(time.Hour) },
	})
	if err != nil {
		t.Fatalf("M-01: expected reload after ticket expiry to succeed, got %v", err)
	}
	_ = reloadedBG.Close()
}

type staticInventorySource struct {
	name string
	snap fleetcore.SourceSnapshot
}

func (s staticInventorySource) Descriptor() fleetcore.SourceDescriptor {
	return fleetcore.SourceDescriptor{Name: s.name}
}

func (s staticInventorySource) Fetch(_ context.Context) (fleetcore.SourceSnapshot, error) {
	return s.snap, nil
}
