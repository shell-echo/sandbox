package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

type batchBInventory struct{}

func (batchBInventory) Overview() fleetcore.OverviewResponse { return fleetcore.OverviewResponse{} }
func (batchBInventory) ListWorkspaces(fleetcore.WorkspaceFilter) (fleetcore.WorkspaceListResponse, error) {
	return fleetcore.WorkspaceListResponse{}, nil
}
func (batchBInventory) GetWorkspace(string) (fleetcore.WorkspaceDetailResponse, error) {
	return fleetcore.WorkspaceDetailResponse{}, fleetcore.ErrNotFound
}

func selfSignedTestLeafCert(t *testing.T, cn string, serial int64, notAfter time.Time) *x509.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().UTC().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestBatchBFleetSessionTimerMTLSLeafBindingPlaybackCancelAndFaultedAuditDowngrade(t *testing.T) {
	// H-15: memorySessionStore timer proactively evicts expired sessions without incoming HTTP traffic.
	var evictedCount atomic.Int32
	store := newMemorySessionStore(8, 60*time.Millisecond, time.Now, func(sessionKey string) {
		if sessionKey != "" {
			evictedCount.Add(1)
		}
	})
	defer store.Close()

	now := time.Now().UTC()
	if !store.Create("sess-auto-expire", SessionRecord{
		Principal:  fleetcore.AdminPrincipal{Subject: "sre@corp", Role: fleetcore.RoleFleetAdmin},
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(60 * time.Millisecond),
	}) {
		t.Fatal("Create session failed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if evictedCount.Load() > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if evictedCount.Load() != 1 {
		t.Fatalf("H-15: expected proactive background eviction count=1, got %d", evictedCount.Load())
	}

	// H-16: Two different leaf certs with identical CN cannot share an mTLS session cookie!
	mtlsPolicyJSON := `{"version":1,"admins":[{"subject":"sre-leaf@corp","role":"fleet_admin","cert_cn":"sre-leaf@corp","scopes":["fleet:read","fleet:live","fleet:takeover","fleet:breakglass"]}]}`
	mtlsAuth, err := fleetcore.ParseMTLSAdminAuthenticator([]byte(mtlsPolicyJSON))
	if err != nil {
		t.Fatalf("ParseMTLSAdminAuthenticator: %v", err)
	}
	leaf1 := selfSignedTestLeafCert(t, "sre-leaf@corp", 101, time.Now().UTC().Add(time.Hour))
	leaf2 := selfSignedTestLeafCert(t, "sre-leaf@corp", 202, time.Now().UTC().Add(time.Hour))
	if bytes.Equal(leaf1.Raw, leaf2.Raw) {
		t.Fatal("expected distinct leaf certs")
	}

	// H-17: ctxReadSeeker cancels immediately when playback grant is revoked.
	gCtx, gCancel := context.WithCancel(context.Background())
	rs := &ctxReadSeeker{ctx: gCtx, rs: bytes.NewReader([]byte("webm-data"))}
	buf := make([]byte, 4)
	if n, err := rs.Read(buf); err != nil || n != 4 {
		t.Fatalf("initial read failed: n=%d err=%v", n, err)
	}
	gCancel()
	if _, err := rs.Read(buf); err == nil {
		t.Fatal("H-17: expected read after playback grant cancellation to fail")
	}

	// H-18 + H-16 + M-09: Build an enterprise Server with mTLS and a faulted audit ledger.
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	auditLedger, err := fleetcore.NewAuditLedger(fleetcore.AuditLedgerConfig{
		FilePath: auditPath,
	})
	if err != nil {
		t.Fatalf("NewAuditLedger: %v", err)
	}
	srvCert := selfSignedTestLeafCert(t, "127.0.0.1", 303, time.Now().UTC().Add(time.Hour))
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvCert.Raw}}},
	}
	liveStub := newStubLive()
	proj := batchBInventory{}
	srv, err := New(Options{
		Host:           "127.0.0.1",
		Port:           18460,
		AllowedOrigins: []string{"https://127.0.0.1:18460"},
		TLSMode:        true,
		TLSConfig:      tlsCfg,
		Authenticator:  mtlsAuth,
		Projection:     proj,
		Live:           liveStub,
		Audit:          auditLedger,
		Capabilities: CapabilityOptions{
			LiveEnabled:       true,
			LiveAllowTakeover: true,
		},
	})
	if err != nil {
		t.Fatalf("New Fleet Server: %v", err)
	}

	// Login with leaf1.
	makeLoginReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/auth/session", bytes.NewReader([]byte("{}")))
		req.Host = "127.0.0.1:18460"
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf1}}
		req.Header.Set("Origin", "https://127.0.0.1:18460")
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	loginRec := httptest.NewRecorder()
	srv.ServeHTTP(loginRec, makeLoginReq())
	if loginRec.Code != http.StatusCreated {
		t.Fatalf("mTLS login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var sessDoc struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &sessDoc)
	cookie := loginRec.Result().Cookies()[0]

	// H-16: Sibling leaf2 with SAME CN MUST be rejected on session reuse!
	siblingReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	siblingReq.Host = "127.0.0.1:18460"
	siblingReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf2}}
	siblingReq.AddCookie(cookie)
	siblingRec := httptest.NewRecorder()
	srv.ServeHTTP(siblingRec, siblingReq)
	if siblingRec.Code != http.StatusUnauthorized {
		t.Fatalf("H-16: expected 401 when presenting sibling leaf cert with same CN, got %d", siblingRec.Code)
	}

	// Re-login with leaf1, close audit ledger to simulate fault, then verify H-18 emergency downgrade & revoke STILL succeed!
	loginRec2 := httptest.NewRecorder()
	srv.ServeHTTP(loginRec2, makeLoginReq())
	if loginRec2.Code != http.StatusCreated {
		t.Fatalf("re-login failed: %d", loginRec2.Code)
	}
	_ = json.Unmarshal(loginRec2.Body.Bytes(), &sessDoc)
	cookie = loginRec2.Result().Cookies()[0]

	// Seed a tracked live session owned by this Fleet session before faulting the audit ledger.
	const liveID = "fsess_0123456789abcdef01234567"
	liveStub.sessions[liveID] = &stubLiveOwner{
		fleetSessionID: sessionKeyHex(cookie.Value),
		actorSubject:   "sre-leaf@corp",
		wsRef:          "ws_0123456789abcdef01234567",
		slotRef:        "slot_0123456789abcdef01234567",
		mode:           fleetcore.AccessModeControl,
	}

	_ = auditLedger.Close()

	downBody := `{"access_mode":"view","reason":"Emergency downgrade during audit fault"}`
	downReq := httptest.NewRequest(http.MethodPost, "/api/v1/live-sessions/"+liveID+"/mode", bytes.NewReader([]byte(downBody)))
	downReq.Host = "127.0.0.1:18460"
	downReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf1}}
	downReq.AddCookie(cookie)
	downReq.Header.Set("Origin", "https://127.0.0.1:18460")
	downReq.Header.Set("Content-Type", "application/json")
	downReq.Header.Set("X-CSRF-Token", sessDoc.CSRFToken)
	downRec := httptest.NewRecorder()
	srv.ServeHTTP(downRec, downReq)
	if downRec.Code != http.StatusOK {
		t.Fatalf("H-18: emergency downgrade to view must succeed despite faulted audit ledger, got %d %s", downRec.Code, downRec.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/live-sessions/"+liveID, nil)
	delReq.Host = "127.0.0.1:18460"
	delReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf1}}
	delReq.AddCookie(cookie)
	delReq.Header.Set("Origin", "https://127.0.0.1:18460")
	delReq.Header.Set("X-CSRF-Token", sessDoc.CSRFToken)
	delRec := httptest.NewRecorder()
	srv.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("H-18: emergency live revoke must succeed despite faulted audit ledger, got %d %s", delRec.Code, delRec.Body.String())
	}

	// M-09: After Shutdown, closing barrier rejects new requests with 503.
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	postShut := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	postShut.Host = "127.0.0.1:18460"
	postShut.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf1}}
	postShutRec := httptest.NewRecorder()
	srv.ServeHTTP(postShutRec, postShut)
	if postShutRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("M-09: expected 503 after Shutdown closing barrier, got %d", postShutRec.Code)
	}

	// M-08: DualApprovalBreakGlassVerifier rejects cross-action ticket reuse (playback_grant -> finalize).
	reqPub, reqPriv, _ := ed25519.GenerateKey(rand.Reader)
	appPub, appPriv, _ := ed25519.GenerateKey(rand.Reader)
	keyringPath := filepath.Join(dir, "keyring.json")
	krDoc, _ := json.Marshal(fleetcore.BreakGlassKeyringFile{
		Version:    1,
		Requesters: map[string]string{"alice@corp": hex.EncodeToString(reqPub)},
		Approvers:  map[string]string{"bob@corp": hex.EncodeToString(appPub)},
	})
	if err := os.WriteFile(keyringPath, krDoc, 0o600); err != nil {
		t.Fatalf("write keyring: %v", err)
	}
	verifier, err := fleetcore.NewDualApprovalBreakGlassVerifier(fleetcore.DualApprovalVerifierConfig{
		KeyringFile:  keyringPath,
		ConsumedFile: filepath.Join(dir, "consumed.jsonl"),
	})
	if err != nil {
		t.Fatalf("NewDualApprovalBreakGlassVerifier: %v", err)
	}
	defer verifier.Close()
	rSum := sha256.Sum256([]byte("SEV-1 playback review"))
	tok, err := fleetcore.SignDualApprovalTicket(fleetcore.DualApprovalTicket{
		TicketID:     "INC-ACT-1",
		RequesterID:  "alice@corp",
		ApproverID:   "bob@corp",
		Capability:   "playback",
		Action:       "slot.recording.playback_grant",
		RecordingRef: "rec_0123456789abcdef0123456789abcdef",
		ReasonSHA256: hex.EncodeToString(rSum[:]),
		IssuedAt:     time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
		ExpiresAt:    time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339Nano),
		Nonce:        "nonce-action-mismatch-1",
	}, reqPriv, appPriv)
	if err != nil {
		t.Fatalf("SignDualApprovalTicket: %v", err)
	}
	if _, err := verifier.VerifyAndConsume(context.Background(), fleetcore.BreakGlassVerificationRequest{
		TicketRaw:    tok,
		ActorSubject: "alice@corp",
		Capability:   "playback",
		Action:       "slot.recording.finalize",
		RecordingRef: "rec_0123456789abcdef0123456789abcdef",
		Reason:       "SEV-1 playback review",
	}); err == nil {
		t.Fatal("M-08: expected cross-action break-glass ticket reuse to be denied")
	}
}
