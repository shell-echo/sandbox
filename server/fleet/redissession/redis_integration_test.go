//go:build redisintegration

package redissession

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
	fleethttp "github.com/shell-echo/sandbox/server/fleet"
)

// TestRealRedisTLSMultiReplicaHAIntegration exercises redissession.Store and
// two independent server/fleet.Server replicas against a REAL TLS/mTLS Redis or
// Valkey server using production defaults (Clock == nil -> authoritative Redis
// TIME in Lua, real TLS + password auth, real Pub/Sub cross-replica revocation).
//
// Run with:
//
//	SANDBOX_TEST_REDIS_ADDR=127.0.0.1:16379 \
//	SANDBOX_TEST_REDIS_CA=/path/to/ca.crt \
//	SANDBOX_TEST_REDIS_CERT=/path/to/client.crt \
//	SANDBOX_TEST_REDIS_KEY=/path/to/client.key \
//	SANDBOX_TEST_REDIS_PASSWORD_FILE=/path/to/password.txt \
//	go test -v -race -tags redisintegration ./server/fleet/redissession
func TestRealRedisTLSMultiReplicaHAIntegration(t *testing.T) {
	addr := strings.TrimSpace(os.Getenv("SANDBOX_TEST_REDIS_ADDR"))
	if addr == "" {
		t.Skip("SANDBOX_TEST_REDIS_ADDR not set; skipping real Redis/Valkey TLS integration test")
	}
	caFile := strings.TrimSpace(os.Getenv("SANDBOX_TEST_REDIS_CA"))
	certFile := strings.TrimSpace(os.Getenv("SANDBOX_TEST_REDIS_CERT"))
	keyFile := strings.TrimSpace(os.Getenv("SANDBOX_TEST_REDIS_KEY"))
	passFile := strings.TrimSpace(os.Getenv("SANDBOX_TEST_REDIS_PASSWORD_FILE"))

	prefix := fmt.Sprintf("it-%d", time.Now().UTC().UnixNano()%1_000_000_000)

	newStore := func(idleTTL, sessTTL time.Duration, maxSess int) *Store {
		t.Helper()
		st, err := New(Options{
			Address:        addr,
			PasswordFile:   passFile,
			KeyPrefix:      prefix,
			TLSRequired:    true,
			CAFile:         caFile,
			ClientCertFile: certFile,
			ClientKeyFile:  keyFile,
			MaxSessions:    maxSess,
			IdleTTL:        idleTTL,
			SessionTTL:     sessTTL,
			// Clock intentionally nil -> tests production Redis server TIME in Lua!
		})
		if err != nil {
			t.Fatalf("redissession.New against real Redis TLS failed: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}

	ctx := context.Background()

	// --- Phase 1: Direct Store multi-replica Lua + real Redis TIME + Pub/Sub ---
	replicaA := newStore(1200*time.Millisecond, 10*time.Second, 2)
	replicaB := newStore(1200*time.Millisecond, 10*time.Second, 2)

	revokedCh := make(chan string, 4)
	unsub := replicaB.OnRevoke(func(sessionKey string) {
		revokedCh <- sessionKey
	})
	defer unsub()
	// Give Pub/Sub subscription brief time to register on real Redis.
	time.Sleep(150 * time.Millisecond)

	now := time.Now().UTC()
	rec := fleethttp.SessionRecord{
		Principal: fleetcore.AdminPrincipal{
			Subject:              "redis-ha-admin",
			Role:                 fleetcore.RoleFleetAdmin,
			Scopes:               []string{fleetcore.ScopeFleetRead, fleetcore.ScopeFleetPlayback},
			TokenHash:            sha256.Sum256([]byte("real-redis-tok")),
			CredentialGeneration: 77,
		},
		CSRFToken:  "real-redis-csrf-1",
		CSRFDigest: sha256.Sum256([]byte("real-redis-csrf-1")),
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(10 * time.Second),
	}

	// 1. Create on Replica A -> read on Replica B.
	if err := replicaA.Create(ctx, "real-sess-cookie-1", rec); err != nil {
		t.Fatalf("Create sess 1: %v", err)
	}
	gotB, ok, err := replicaB.GetAndTouch(ctx, "real-sess-cookie-1")
	if err != nil || !ok {
		t.Fatalf("GetAndTouch on replicaB failed: ok=%v err=%v", ok, err)
	}
	if gotB.Principal.Subject != "redis-ha-admin" || gotB.Principal.CredentialGeneration != 77 || gotB.CSRFToken != "real-redis-csrf-1" {
		t.Fatalf("unexpected session payload from real Redis: %+v", gotB)
	}

	// 2. IsActive checks hashed SessionKey without extending idle deadline.
	active, err := replicaB.IsActive(ctx, gotB.SessionKey)
	if err != nil || !active {
		t.Fatalf("IsActive expected true, got %v err=%v", active, err)
	}
	if activeRaw, err := replicaB.IsActive(ctx, "real-sess-cookie-1"); err != nil || activeRaw {
		t.Fatalf("IsActive(rawID) must be false, got %v err=%v", activeRaw, err)
	}

	// 3. Global max_sessions=2 enforced atomically across replicas.
	if err := replicaB.Create(ctx, "real-sess-cookie-2", rec); err != nil {
		t.Fatalf("Create sess 2: %v", err)
	}
	if err := replicaA.Create(ctx, "real-sess-cookie-3", rec); !errors.Is(err, fleethttp.ErrSessionCapacity) {
		t.Fatalf("expected ErrSessionCapacity on 3rd session, got %v", err)
	}
	cnt, err := replicaA.Count(ctx)
	if err != nil || cnt != 2 {
		t.Fatalf("Count expected 2, got %d err=%v", cnt, err)
	}

	// 4. Revoke on Replica A -> instant real Redis Pub/Sub fan-out to Replica B!
	if err := replicaA.Revoke(ctx, "real-sess-cookie-1"); err != nil {
		t.Fatalf("Revoke sess 1: %v", err)
	}
	select {
	case gotKey := <-revokedCh:
		if gotKey != gotB.SessionKey {
			t.Fatalf("Pub/Sub revoked key mismatch: got %q want %q", gotKey, gotB.SessionKey)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for real Redis Pub/Sub revocation fan-out")
	}
	if activeAfter, err := replicaB.IsActive(ctx, gotB.SessionKey); err != nil || activeAfter {
		t.Fatalf("expected sess 1 inactive immediately after revoke, got %v err=%v", activeAfter, err)
	}

	// 5. Real Redis server TIME sliding idle expiry (IdleTTL = 1.2s; IsActive must NOT extend).
	sess2Key := hashSessionID("real-sess-cookie-2")
	time.Sleep(600 * time.Millisecond)
	if still, err := replicaB.IsActive(ctx, sess2Key); err != nil || !still {
		t.Fatalf("expected sess 2 still active at 600ms, got %v err=%v", still, err)
	}
	time.Sleep(850 * time.Millisecond) // total ~1450ms > 1200ms IdleTTL
	if expired, err := replicaB.IsActive(ctx, sess2Key); err != nil || expired {
		t.Fatalf("expected sess 2 expired by real Redis TIME after 1.45s, got active=%v err=%v", expired, err)
	}
	if _, ok2, err := replicaB.GetAndTouch(ctx, "real-sess-cookie-2"); err != nil || ok2 {
		t.Fatalf("expected GetAndTouch expired sess 2 to return false, got ok=%v err=%v", ok2, err)
	}
	if cntAfter, err := replicaA.Count(ctx); err != nil || cntAfter != 0 {
		t.Fatalf("expected Count == 0 after real Redis TIME expiry, got %d err=%v", cntAfter, err)
	}

	// --- Phase 2: Full Two-Replica server/fleet.Server HA flow over real Redis TLS ---
	prefix = prefix + "-srv"
	srvStoreA := newStore(5*time.Minute, 15*time.Minute, 16)
	srvStoreB := newStore(5*time.Minute, 15*time.Minute, 16)
	time.Sleep(150 * time.Millisecond)

	tok := "real-redis-ha-admin-token-0123456789abcdef"
	tokSum := sha256.Sum256([]byte(tok))
	authJSON := `{"version":1,"admins":[{"subject":"ha-ops","role":"fleet_admin","token_sha256":"` + hex.EncodeToString(tokSum[:]) + `","scopes":["fleet:read","fleet:playback"]}]}`
	authA, err := fleetcore.ParseAdminAuthenticator([]byte(authJSON))
	if err != nil {
		t.Fatalf("authA: %v", err)
	}
	authB, err := fleetcore.ParseAdminAuthenticator([]byte(authJSON))
	if err != nil {
		t.Fatalf("authB: %v", err)
	}
	authA.EnableDeterministicHA(1)
	authB.EnableDeterministicHA(1)

	sharedKey := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 1)
	}
	redA, _ := fleetcore.NewRedactorWithKey(sharedKey)
	redB, _ := fleetcore.NewRedactorWithKey(sharedKey)
	projA, _ := fleetcore.NewProjection(fleetcore.ProjectionConfig{}, nil, redA, nil)
	projB, _ := fleetcore.NewProjection(fleetcore.ProjectionConfig{}, nil, redB, nil)
	auditA, _ := fleetcore.NewAuditLedger(fleetcore.AuditLedgerConfig{MaxEntries: 32})
	auditB, _ := fleetcore.NewAuditLedger(fleetcore.AuditLedgerConfig{MaxEntries: 32})

	srvA, err := fleethttp.New(fleethttp.Options{
		Host:          "127.0.0.1",
		Port:          18199,
		Authenticator: authA,
		Projection:    projA,
		SessionRepo:   srvStoreA,
		Audit:         auditA,
		Recordings:    realRedisStubRecordings{},
		Capabilities:  fleethttp.CapabilityOptions{PlaybackEnabled: true},
	})
	if err != nil {
		t.Fatalf("srvA: %v", err)
	}
	defer srvA.Shutdown(ctx)

	srvB, err := fleethttp.New(fleethttp.Options{
		Host:          "127.0.0.1",
		Port:          18199,
		Authenticator: authB,
		Projection:    projB,
		SessionRepo:   srvStoreB,
		Audit:         auditB,
		Recordings:    realRedisStubRecordings{},
		Capabilities:  fleethttp.CapabilityOptions{PlaybackEnabled: true},
	})
	if err != nil {
		t.Fatalf("srvB: %v", err)
	}
	defer srvB.Shutdown(ctx)

	origin := "http://127.0.0.1:18199"
	// Login on Replica A.
	loginReq := httptest.NewRequest(http.MethodPost, "/auth/session", strings.NewReader("{}"))
	loginReq.Host = "127.0.0.1:18199"
	loginReq.Header.Set("Origin", origin)
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Authorization", "Bearer "+tok)
	loginRec := httptest.NewRecorder()
	srvA.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusCreated {
		t.Fatalf("login on replica A failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookie := loginRec.Result().Cookies()[0]
	var loginDoc struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginDoc)

	// Authenticate + mint playback grant on Replica B using Replica A's cookie!
	recRef := redB.RecordingRefScoped("us-east", "rec-1")
	pgReq := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"verify real redis cross-replica grant"}`))
	pgReq.Host = "127.0.0.1:18199"
	pgReq.Header.Set("Origin", origin)
	pgReq.Header.Set("Content-Type", "application/json")
	pgReq.Header.Set("X-CSRF-Token", loginDoc.CSRFToken)
	pgReq.AddCookie(cookie)
	pgRec := httptest.NewRecorder()
	srvB.ServeHTTP(pgRec, pgReq)
	if pgRec.Code != http.StatusCreated {
		t.Fatalf("playback grant on replica B failed: %d %s", pgRec.Code, pgRec.Body.String())
	}

	// Logout on Replica A -> real Redis Pub/Sub revokes session AND Replica B rejects immediately!
	delReq := httptest.NewRequest(http.MethodDelete, "/auth/session", nil)
	delReq.Host = "127.0.0.1:18199"
	delReq.Header.Set("Origin", origin)
	delReq.Header.Set("X-CSRF-Token", loginDoc.CSRFToken)
	delReq.AddCookie(cookie)
	delRec := httptest.NewRecorder()
	srvA.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("logout on replica A failed: %d %s", delRec.Code, delRec.Body.String())
	}

	// Verify Replica B rejects session immediately after Replica A logout!
	checkReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	checkReq.Host = "127.0.0.1:18199"
	checkReq.AddCookie(cookie)
	checkRec := httptest.NewRecorder()
	srvB.ServeHTTP(checkRec, checkReq)
	if checkRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replica B immediately after logout on replica A, got %d %s", checkRec.Code, checkRec.Body.String())
	}
}

type realRedisStubRecordings struct{}

func (realRedisStubRecordings) ListSlotRecordings(_ context.Context, wsRef, slotRef string, _ int) (fleetcore.RecordingListResponse, error) {
	return fleetcore.RecordingListResponse{ResourceRef: wsRef, SlotRef: slotRef}, nil
}
func (realRedisStubRecordings) StartSlotRecording(_ context.Context, _, _ string, _, _ uint64) (fleetcore.RecordingSummary, error) {
	return fleetcore.RecordingSummary{}, fleetcore.ErrUnsupportedSlot
}
func (realRedisStubRecordings) FinalizeRecording(_ context.Context, _ string) (fleetcore.RecordingSummary, bool, error) {
	return fleetcore.RecordingSummary{}, false, fleetcore.ErrUnsupportedSlot
}
func (realRedisStubRecordings) OpenRecordingVideo(_ context.Context, _ string) (fleetcore.RecordingVideoStream, error) {
	return fleetcore.RecordingVideoStream{}, fleetcore.ErrNotFound
}
