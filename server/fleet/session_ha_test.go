package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

type failingRevokeSessionRepo struct {
	mu          sync.Mutex
	inner       *memorySessionStore
	failRevoke  bool
	onIsActive  func(sessionKey string)
	revokeHooks []func(string)
}

func (r *failingRevokeSessionRepo) Create(_ context.Context, sid string, sess SessionRecord) error {
	if !r.inner.Create(sid, sess) {
		return ErrSessionCapacity
	}
	return nil
}

func (r *failingRevokeSessionRepo) GetAndTouch(_ context.Context, sid string) (SessionRecord, bool, error) {
	sess, ok := r.inner.Get(sid)
	return sess, ok, nil
}

func (r *failingRevokeSessionRepo) IsActive(_ context.Context, sessionKey string) (bool, error) {
	r.mu.Lock()
	cb := r.onIsActive
	r.mu.Unlock()
	if cb != nil {
		cb(sessionKey)
	}
	return r.inner.HasSessionKey(sessionKey), nil
}

func (r *failingRevokeSessionRepo) Revoke(_ context.Context, sid string) error {
	r.mu.Lock()
	fail := r.failRevoke
	r.mu.Unlock()
	if fail {
		return ErrSessionStoreFault
	}
	r.inner.Delete(sid)
	return nil
}

func (r *failingRevokeSessionRepo) PurgeInvalid(_ context.Context, isValid func(SessionRecord) bool) error {
	r.inner.PurgeInvalid(isValid)
	return nil
}

func (r *failingRevokeSessionRepo) Count(_ context.Context) (int, error) {
	return r.inner.Len(), nil
}

func (r *failingRevokeSessionRepo) OnRevoke(fn func(sessionKey string)) func() {
	r.mu.Lock()
	r.revokeHooks = append(r.revokeHooks, fn)
	r.mu.Unlock()
	return func() {}
}

func (r *failingRevokeSessionRepo) fireRevoke(sessionKey string) {
	r.mu.Lock()
	hooks := slices.Clone(r.revokeHooks)
	r.mu.Unlock()
	for _, h := range hooks {
		h(sessionKey)
	}
}

type noopRecordingController struct{}

func (noopRecordingController) ListSlotRecordings(_ context.Context, wsRef, slotRef string, _ int) (fleetcore.RecordingListResponse, error) {
	return fleetcore.RecordingListResponse{ResourceRef: wsRef, SlotRef: slotRef}, nil
}
func (noopRecordingController) StartSlotRecording(_ context.Context, _, _ string, _, _ uint64) (fleetcore.RecordingSummary, error) {
	return fleetcore.RecordingSummary{}, errors.New("unsupported")
}
func (noopRecordingController) FinalizeRecording(_ context.Context, _ string) (fleetcore.RecordingSummary, bool, error) {
	return fleetcore.RecordingSummary{}, false, errors.New("unsupported")
}
func (noopRecordingController) OpenRecordingVideo(_ context.Context, _ string) (fleetcore.RecordingVideoStream, error) {
	return fleetcore.RecordingVideoStream{}, errors.New("unsupported")
}

type validatingRecordingController struct {
	noopRecordingController
	mu          sync.Mutex
	active      map[string]*atomic.Bool
	subs        []func(string)
	suppressSub bool // M13 test toggle: simulate atomic invalidation BEFORE async subscriber callback runs
}

func (v *validatingRecordingController) HasRecordingRef(ref string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	flag, ok := v.active[ref]
	return ok && !flag.Load()
}

func (v *validatingRecordingController) PinRecordingRef(ref string) (func() bool, func(), bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	flag, ok := v.active[ref]
	if !ok || flag.Load() {
		return nil, nil, false
	}
	return func() bool { return !flag.Load() }, func() {}, true
}

func (v *validatingRecordingController) OnRecordingInvalidated(fn func(string)) func() {
	v.mu.Lock()
	v.subs = append(v.subs, fn)
	v.mu.Unlock()
	return func() {}
}

func (v *validatingRecordingController) addActive(ref string) {
	v.mu.Lock()
	if v.active == nil {
		v.active = make(map[string]*atomic.Bool)
	}
	v.active[ref] = &atomic.Bool{}
	v.mu.Unlock()
}

func (v *validatingRecordingController) invalidate(ref string) {
	v.mu.Lock()
	if flag, ok := v.active[ref]; ok {
		flag.Store(true)
	}
	delete(v.active, ref)
	suppress := v.suppressSub
	subs := make([]func(string), len(v.subs))
	copy(subs, v.subs)
	v.mu.Unlock()
	if suppress {
		return
	}
	for _, fn := range subs {
		fn(ref)
	}
}

func TestLogoutFailClosed503AndLockFreePlaybackGrantLiveness(t *testing.T) {
	tok := "ha-test-admin-token-0123456789abcdef"
	tokSum := sha256.Sum256([]byte(tok))
	authJSON := `{"version":1,"admins":[{"subject":"ha-admin","role":"fleet_admin","token_sha256":"` + hex.EncodeToString(tokSum[:]) + `","scopes":["fleet:read","fleet:playback"]}]}`
	auth, err := fleetcore.ParseAdminAuthenticator([]byte(authJSON))
	if err != nil {
		t.Fatalf("auth: %v", err)
	}

	now := time.Now().UTC()
	redactor, _ := fleetcore.NewRedactor(nil)
	proj, err := fleetcore.NewProjection(fleetcore.ProjectionConfig{}, []fleetcore.InventorySource{
		&stubClusterSource{
			desc: fleetcore.SourceDescriptor{Name: "peer-us", SourceID: "us", ClusterAlias: "us-east", ScopedRefs: true},
			snap: fleetcore.SourceSnapshot{
				ObservedAt: now,
				Workspaces: []fleetcore.RawWorkspace{{TenantID: "t1", WorkspaceID: "ws1", Generation: 1, State: "ready"}},
			},
		},
	}, redactor, nil)
	if err != nil {
		t.Fatalf("proj: %v", err)
	}
	proj.SyncOnce(context.Background())

	var auditClockHook atomic.Pointer[func()]
	audit, err := fleetcore.NewAuditLedger(fleetcore.AuditLedgerConfig{
		MaxEntries: 64,
		FilePath:   filepath.Join(t.TempDir(), "audit.jsonl"),
		SyncWrites: true,
		Clock: func() time.Time {
			if fnPtr := auditClockHook.Load(); fnPtr != nil && *fnPtr != nil {
				(*fnPtr)()
			}
			return time.Now().UTC()
		},
	})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}

	recRefInit := redactor.RecordingRefScoped("us", "r1")
	recCtrl := &validatingRecordingController{}
	recCtrl.addActive(recRefInit)

	repo := &failingRevokeSessionRepo{
		inner: newMemorySessionStore(16, 10*time.Minute, time.Now, nil),
	}
	srv, err := New(Options{
		Host:          "127.0.0.1",
		Port:          18099,
		Authenticator: auth,
		Projection:    proj,
		SessionRepo:   repo,
		Audit:         audit,
		Recordings:    recCtrl,
		Capabilities:  CapabilityOptions{PlaybackEnabled: true},
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	defer srv.Shutdown(context.Background())

	origin := "http://127.0.0.1:18099"
	// 1. Login.
	loginReq := httptest.NewRequest(http.MethodPost, "/auth/session", strings.NewReader("{}"))
	loginReq.Host = "127.0.0.1:18099"
	loginReq.Header.Set("Origin", origin)
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Authorization", "Bearer "+tok)
	loginRec := httptest.NewRecorder()
	srv.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusCreated {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookie := loginRec.Result().Cookies()[0]
	var loginDoc struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginDoc); err != nil || loginDoc.CSRFToken == "" {
		t.Fatalf("decode login csrf: %v %s", err, loginRec.Body.String())
	}
	csrf := loginDoc.CSRFToken

	// 2. Filter workspaces by cluster_alias.
	wsReq := httptest.NewRequest(http.MethodGet, "/api/v1/workspaces?cluster_alias=us-east", nil)
	wsReq.Host = "127.0.0.1:18099"
	wsReq.AddCookie(cookie)
	wsRec := httptest.NewRecorder()
	srv.ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusOK || !strings.Contains(wsRec.Body.String(), `"cluster_alias":"us-east"`) {
		t.Fatalf("cluster_alias filter failed: %d %s", wsRec.Code, wsRec.Body.String())
	}

	// 3. Verify playback-grants calls IsActive WITHOUT holding playbackMu:
	//    Inside IsActive, fire concurrent revocation -> must NOT deadlock AND must reject grant with 401!
	repo.mu.Lock()
	repo.onIsActive = func(sk string) {
		repo.inner.Delete(cookie.Value)
		repo.fireRevoke(sk) // acquires srv.playbackMu! Would deadlock if playbackMu were held across IsActive!
	}
	repo.mu.Unlock()

	recRef := redactor.RecordingRefScoped("us", "r1")
	pgReq := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"investigating playback lock safety"}`))
	pgReq.Host = "127.0.0.1:18099"
	pgReq.Header.Set("Origin", origin)
	pgReq.Header.Set("Content-Type", "application/json")
	pgReq.Header.Set("X-CSRF-Token", csrf)
	pgReq.AddCookie(cookie)
	pgRec := httptest.NewRecorder()
	srv.ServeHTTP(pgRec, pgReq)
	if pgRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when session revoked during lock-free liveness check, got %d %s", pgRec.Code, pgRec.Body.String())
	}

	// 4. Re-login and verify DELETE /auth/session fails closed with 503 when SessionRepository.Revoke errors.
	repo.mu.Lock()
	repo.onIsActive = nil
	repo.mu.Unlock()

	loginReq2 := httptest.NewRequest(http.MethodPost, "/auth/session", strings.NewReader("{}"))
	loginReq2.Host = "127.0.0.1:18099"
	loginReq2.Header.Set("Origin", origin)
	loginReq2.Header.Set("Content-Type", "application/json")
	loginReq2.Header.Set("Authorization", "Bearer "+tok)
	loginRec2 := httptest.NewRecorder()
	srv.ServeHTTP(loginRec2, loginReq2)
	if loginRec2.Code != http.StatusCreated {
		t.Fatalf("re-login failed: %d", loginRec2.Code)
	}
	cookie2 := loginRec2.Result().Cookies()[0]
	var loginDoc2 struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRec2.Body.Bytes(), &loginDoc2); err != nil || loginDoc2.CSRFToken == "" {
		t.Fatalf("decode login2 csrf: %v", err)
	}
	csrf2 := loginDoc2.CSRFToken

	repo.mu.Lock()
	repo.failRevoke = true
	repo.mu.Unlock()

	delReq := httptest.NewRequest(http.MethodDelete, "/auth/session", nil)
	delReq.Host = "127.0.0.1:18099"
	delReq.Header.Set("Origin", origin)
	delReq.Header.Set("X-CSRF-Token", csrf2)
	delReq.AddCookie(cookie2)
	delRec := httptest.NewRecorder()
	srv.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed on Redis revoke fault, got %d %s", delRec.Code, delRec.Body.String())
	}
	// M21: Must NOT expire browser cookie when distributed revoke failed so operator can retry!
	if len(delRec.Result().Cookies()) != 0 {
		t.Fatalf("expected cookie NOT to be cleared on 503 revoke failure, got %+v", delRec.Result().Cookies())
	}

	// H13: ReverifyActiveSessions catches missed Pub/Sub revocations.
	repo.mu.Lock()
	repo.failRevoke = false
	repo.mu.Unlock()
	pgReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"verify reconnect session re-check"}`))
	pgReq2.Host = "127.0.0.1:18099"
	pgReq2.Header.Set("Origin", origin)
	pgReq2.Header.Set("Content-Type", "application/json")
	pgReq2.Header.Set("X-CSRF-Token", csrf2)
	pgReq2.AddCookie(cookie2)
	pgRec2 := httptest.NewRecorder()
	srv.ServeHTTP(pgRec2, pgReq2)
	if pgRec2.Code != http.StatusCreated {
		t.Fatalf("expected playback grant 201, got %d %s", pgRec2.Code, pgRec2.Body.String())
	}
	// Silently remove session from backing store WITHOUT firing Pub/Sub callback.
	repo.inner.Delete(cookie2.Value)
	srv.ReverifyActiveSessions(context.Background())
	srv.playbackMu.Lock()
	remaining := len(srv.playbackGrants)
	srv.playbackMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected ReverifyActiveSessions to revoke missed playback grant, remaining=%d", remaining)
	}

	// M13 + R3-01: Test RevokePlaybackGrantsForRecording and concurrent pending grant 429 guard.
	loginReq3 := httptest.NewRequest(http.MethodPost, "/auth/session", strings.NewReader("{}"))
	loginReq3.Host = "127.0.0.1:18099"
	loginReq3.Header.Set("Origin", origin)
	loginReq3.Header.Set("Content-Type", "application/json")
	loginReq3.Header.Set("Authorization", "Bearer "+tok)
	loginRec3 := httptest.NewRecorder()
	srv.ServeHTTP(loginRec3, loginReq3)
	if loginRec3.Code != http.StatusCreated {
		t.Fatalf("login3 failed: %d %s", loginRec3.Code, loginRec3.Body.String())
	}
	var login3Resp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec3.Body.Bytes(), &login3Resp)
	cookie3 := loginRec3.Result().Cookies()[0]

	pgReq3 := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"verify peer removal grant revocation"}`))
	pgReq3.Host = "127.0.0.1:18099"
	pgReq3.Header.Set("Origin", origin)
	pgReq3.Header.Set("Content-Type", "application/json")
	pgReq3.Header.Set("X-CSRF-Token", login3Resp.CSRFToken)
	pgReq3.AddCookie(cookie3)
	pgRec3 := httptest.NewRecorder()
	srv.ServeHTTP(pgRec3, pgReq3)
	if pgRec3.Code != http.StatusCreated {
		t.Fatalf("expected playback grant3 201, got %d %s", pgRec3.Code, pgRec3.Body.String())
	}
	srv.RevokePlaybackGrantsForRecording(recRef)
	srv.playbackMu.Lock()
	afterRecRevoke := len(srv.playbackGrants)
	srv.playbackMu.Unlock()
	if afterRecRevoke != 0 {
		t.Fatalf("expected RevokePlaybackGrantsForRecording to clear grant, remaining=%d", afterRecRevoke)
	}

	// Simulate an in-flight pending grant on the same key -> concurrent POST must get 429 (R3-01).
	sessRec3, ok, _ := repo.GetAndTouch(context.Background(), cookie3.Value)
	if !ok {
		t.Fatalf("expected session3 active")
	}
	pKey := playbackGrantKey{sessionKey: sessRec3.SessionKey, actorSubject: sessRec3.Principal.Subject, recordingRef: recRef}
	srv.playbackMu.Lock()
	srv.playbackGrants[pKey] = &playbackGrant{grantID: "pbg_pending", pending: true, expiresAt: time.Now().UTC().Add(time.Minute)}
	srv.playbackMu.Unlock()

	pgReq4 := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"concurrent duplicate grant attempt"}`))
	pgReq4.Host = "127.0.0.1:18099"
	pgReq4.Header.Set("Origin", origin)
	pgReq4.Header.Set("Content-Type", "application/json")
	pgReq4.Header.Set("X-CSRF-Token", login3Resp.CSRFToken)
	pgReq4.AddCookie(cookie3)
	pgRec4 := httptest.NewRecorder()
	srv.ServeHTTP(pgRec4, pgReq4)
	if pgRec4.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on concurrent pending grant for same key, got %d %s", pgRec4.Code, pgRec4.Body.String())
	}

	// R3-01 / M20: Deterministic revocation DURING playback-grant audit flush when
	// replacing an existing active grant -> MUST revoke BOTH new AND prevReplaced
	// grant contexts, clear map, return 401, and persist compensating "revoked"
	// audit record sharing the EXACT same OpID!
	srv.playbackMu.Lock()
	delete(srv.playbackGrants, pKey)
	srv.playbackMu.Unlock()

	pgPrev := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"initial active grant before replacement"}`))
	pgPrev.Host = "127.0.0.1:18099"
	pgPrev.Header.Set("Origin", origin)
	pgPrev.Header.Set("Content-Type", "application/json")
	pgPrev.Header.Set("X-CSRF-Token", login3Resp.CSRFToken)
	pgPrev.AddCookie(cookie3)
	pgPrevRec := httptest.NewRecorder()
	srv.ServeHTTP(pgPrevRec, pgPrev)
	if pgPrevRec.Code != http.StatusCreated {
		t.Fatalf("expected initial grant 201, got %d %s", pgPrevRec.Code, pgPrevRec.Body.String())
	}
	srv.playbackMu.Lock()
	prevGrantCtx := srv.playbackGrants[pKey].ctx
	srv.playbackMu.Unlock()

	var revokeHookCalls atomic.Int32
	hookFn := func() {
		// With SyncWrites=true, call 1 is the durable ".requested" intent and
		// call 2 is the durable "succeeded" commit (after storedGrant replaced prevReplaced).
		if revokeHookCalls.Add(1) == 2 {
			repo.inner.Delete(cookie3.Value)
			srv.revokeSessionBoundResources(sessRec3.SessionKey)
		}
	}
	auditClockHook.Store(&hookFn)

	pgRep := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"replacement grant interrupted by revocation"}`))
	pgRep.Host = "127.0.0.1:18099"
	pgRep.Header.Set("Origin", origin)
	pgRep.Header.Set("Content-Type", "application/json")
	pgRep.Header.Set("X-CSRF-Token", login3Resp.CSRFToken)
	pgRep.AddCookie(cookie3)
	pgRepRec := httptest.NewRecorder()
	srv.ServeHTTP(pgRepRec, pgRep)
	auditClockHook.Store(nil)

	if pgRepRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when session revoked during grant audit, got %d %s", pgRepRec.Code, pgRepRec.Body.String())
	}
	if prevGrantCtx.Err() == nil {
		t.Fatalf("R3-01: expected prevReplaced grant context to be canceled when revoked during replacement audit")
	}
	srv.playbackMu.Lock()
	_, stillPresent := srv.playbackGrants[pKey]
	srv.playbackMu.Unlock()
	if stillPresent {
		t.Fatalf("R3-01: expected no grant remaining in map after revocation during audit")
	}
	// Verify compensating "slot.recording.playback_grant_revoked" shares exact OpID with the "succeeded" entry!
	entries := audit.List(20)
	var succOpID, revOpID string
	for _, e := range entries.Items {
		if e.Reason == "replacement grant interrupted by revocation" {
			if e.Action == "slot.recording.playback_grant" && e.Outcome == "succeeded" {
				succOpID = e.OpID
			}
			if e.Action == "slot.recording.playback_grant_revoked" && e.Outcome == "revoked" {
				revOpID = e.OpID
			}
		}
	}
	if succOpID == "" || revOpID == "" || succOpID != revOpID {
		t.Fatalf("R3-01/M20: expected matching OpID on succeeded (%q) and compensating revoked (%q) audit entries", succOpID, revOpID)
	}

	// M13: Recording invalidated/evicted BEFORE playback-grant -> rejected 404 (never commits stale grant)!
	loginReq4 := httptest.NewRequest(http.MethodPost, "/auth/session", strings.NewReader("{}"))
	loginReq4.Host = "127.0.0.1:18099"
	loginReq4.Header.Set("Origin", origin)
	loginReq4.Header.Set("Content-Type", "application/json")
	loginReq4.Header.Set("Authorization", "Bearer "+tok)
	loginRec4 := httptest.NewRecorder()
	srv.ServeHTTP(loginRec4, loginReq4)
	if loginRec4.Code != http.StatusCreated {
		t.Fatalf("login4 failed: %d", loginRec4.Code)
	}
	var login4Resp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec4.Body.Bytes(), &login4Resp)
	cookie4 := loginRec4.Result().Cookies()[0]

	// Issue active grant, then invalidate recording via notifier -> grant revoked immediately,
	// AND a subsequent grant attempt for the evicted recRef fails 404!
	pgM13 := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"verify combined eviction invalidation"}`))
	pgM13.Host = "127.0.0.1:18099"
	pgM13.Header.Set("Origin", origin)
	pgM13.Header.Set("Content-Type", "application/json")
	pgM13.Header.Set("X-CSRF-Token", login4Resp.CSRFToken)
	pgM13.AddCookie(cookie4)
	pgM13Rec := httptest.NewRecorder()
	srv.ServeHTTP(pgM13Rec, pgM13)
	if pgM13Rec.Code != http.StatusCreated {
		t.Fatalf("expected M13 grant 201, got %d %s", pgM13Rec.Code, pgM13Rec.Body.String())
	}
	sessRec4, ok, _ := repo.GetAndTouch(context.Background(), cookie4.Value)
	if !ok {
		t.Fatalf("session4 missing")
	}
	pKey4 := playbackGrantKey{sessionKey: sessRec4.SessionKey, actorSubject: sessRec4.Principal.Subject, recordingRef: recRef}
	srv.playbackMu.Lock()
	m13Ctx := srv.playbackGrants[pKey4].ctx
	srv.playbackMu.Unlock()

	recCtrl.invalidate(recRef)
	if m13Ctx.Err() == nil {
		t.Fatalf("M13: expected active playback grant canceled on recording invalidation")
	}
	pgAfterEvict := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"grant attempt after eviction"}`))
	pgAfterEvict.Host = "127.0.0.1:18099"
	pgAfterEvict.Header.Set("Origin", origin)
	pgAfterEvict.Header.Set("Content-Type", "application/json")
	pgAfterEvict.Header.Set("X-CSRF-Token", login4Resp.CSRFToken)
	pgAfterEvict.AddCookie(cookie4)
	pgAfterEvictRec := httptest.NewRecorder()
	srv.ServeHTTP(pgAfterEvictRec, pgAfterEvict)
	if pgAfterEvictRec.Code != http.StatusNotFound {
		t.Fatalf("M13: expected 404 for evicted recording ref, got %d %s", pgAfterEvictRec.Code, pgAfterEvictRec.Body.String())
	}

	// M13: Concurrent invalidation occurring RIGHT BEFORE activation (even BEFORE the
	// subscriber callback delivers recInvalidSeq!) MUST STILL be rejected via the
	// lock-free atomic PinRecordingRef check — NEVER activating or returning 201!
	recCtrl.addActive(recRef)
	recCtrl.mu.Lock()
	recCtrl.suppressSub = true // simulate RemovePeer invalidating atomically before callback runs
	recCtrl.mu.Unlock()
	var m13RaceCalls atomic.Int32
	m13RaceHook := func() {
		if m13RaceCalls.Add(1) == 2 {
			recCtrl.invalidate(recRef)
		}
	}
	auditClockHook.Store(&m13RaceHook)
	pgM13Race := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"grant raced with peer removal before callback"}`))
	pgM13Race.Host = "127.0.0.1:18099"
	pgM13Race.Header.Set("Origin", origin)
	pgM13Race.Header.Set("Content-Type", "application/json")
	pgM13Race.Header.Set("X-CSRF-Token", login4Resp.CSRFToken)
	pgM13Race.AddCookie(cookie4)
	pgM13RaceRec := httptest.NewRecorder()
	srv.ServeHTTP(pgM13RaceRec, pgM13Race)
	auditClockHook.Store(nil)
	recCtrl.mu.Lock()
	recCtrl.suppressSub = false
	recCtrl.mu.Unlock()
	if pgM13RaceRec.Code != http.StatusUnauthorized {
		t.Fatalf("M13: expected 401 when recording invalidated atomically before activation, got %d %s", pgM13RaceRec.Code, pgM13RaceRec.Body.String())
	}
	srv.playbackMu.Lock()
	_, leakedM13 := srv.playbackGrants[pKey4]
	srv.playbackMu.Unlock()
	if leakedM13 {
		t.Fatalf("M13: expected zero grant activated after concurrent atomic invalidation")
	}

	// R3-01: Overlapping synchronous audit failure + session revocation MUST cancel prevReplaced too!
	recCtrl.addActive(recRef)
	pgBeforeFail := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"grant active before sync audit fail"}`))
	pgBeforeFail.Host = "127.0.0.1:18099"
	pgBeforeFail.Header.Set("Origin", origin)
	pgBeforeFail.Header.Set("Content-Type", "application/json")
	pgBeforeFail.Header.Set("X-CSRF-Token", login4Resp.CSRFToken)
	pgBeforeFail.AddCookie(cookie4)
	pgBeforeFailRec := httptest.NewRecorder()
	srv.ServeHTTP(pgBeforeFailRec, pgBeforeFail)
	if pgBeforeFailRec.Code != http.StatusCreated {
		t.Fatalf("expected grant before fail 201, got %d %s", pgBeforeFailRec.Code, pgBeforeFailRec.Body.String())
	}
	srv.playbackMu.Lock()
	prevFailCtx := srv.playbackGrants[pKey4].ctx
	srv.playbackMu.Unlock()

	// Let call 1 (".requested" intent) succeed durably; then on call 2 ("succeeded"
	// commit, AFTER storedGrant has replaced prevReplaced in map), close the ledger
	// so SyncWrites RecordStrict fails AND revoke the session concurrently!
	var failHookCalls atomic.Int32
	failHook := func() {
		if failHookCalls.Add(1) == 2 {
			_ = audit.Close()
			repo.inner.Delete(cookie4.Value)
			srv.revokeSessionBoundResources(sessRec4.SessionKey)
		}
	}
	auditClockHook.Store(&failHook)

	pgFailRep := httptest.NewRequest(http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", strings.NewReader(`{"reason":"replacement with audit failure and revoke"}`))
	pgFailRep.Host = "127.0.0.1:18099"
	pgFailRep.Header.Set("Origin", origin)
	pgFailRep.Header.Set("Content-Type", "application/json")
	pgFailRep.Header.Set("X-CSRF-Token", login4Resp.CSRFToken)
	pgFailRep.AddCookie(cookie4)
	pgFailRepRec := httptest.NewRecorder()
	srv.ServeHTTP(pgFailRepRec, pgFailRep)
	auditClockHook.Store(nil)

	if pgFailRepRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when durable audit write fails, got %d %s", pgFailRepRec.Code, pgFailRepRec.Body.String())
	}
	if prevFailCtx.Err() == nil {
		t.Fatalf("R3-01: expected prevReplaced grant canceled when audit fails concurrently with session revocation")
	}
	srv.playbackMu.Lock()
	_, leftover := srv.playbackGrants[pKey4]
	srv.playbackMu.Unlock()
	if leftover {
		t.Fatalf("R3-01: expected zero leftover grants in map after audit failure + revocation")
	}
}

type stubClusterSource struct {
	desc fleetcore.SourceDescriptor
	snap fleetcore.SourceSnapshot
}

func (s *stubClusterSource) Descriptor() fleetcore.SourceDescriptor { return s.desc }
func (s *stubClusterSource) Fetch(_ context.Context) (fleetcore.SourceSnapshot, error) {
	return s.snap, nil
}
