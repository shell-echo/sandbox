package fleet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

type stubOps struct {
	wsGen     uint64
	slotGen   uint64
	destroyed bool
}

func (s *stubOps) RevokeWorkspaceAccess(_ context.Context, _ string, expectedWSGen uint64) error {
	if expectedWSGen != s.wsGen {
		return fleetcore.ErrGenerationConflict
	}
	return nil
}

func (s *stubOps) RevokeSlotAccess(_ context.Context, _, _ string, expectedWSGen, expectedSlotGen uint64) error {
	if expectedWSGen != s.wsGen || expectedSlotGen != s.slotGen {
		return fleetcore.ErrGenerationConflict
	}
	return nil
}

func (s *stubOps) DetachSlot(_ context.Context, _, _ string, expectedWSGen, expectedSlotGen uint64) error {
	if expectedWSGen != s.wsGen || expectedSlotGen != s.slotGen {
		return fleetcore.ErrGenerationConflict
	}
	return nil
}

func (s *stubOps) DestroyWorkspace(_ context.Context, _ string, expectedWSGen uint64) error {
	if expectedWSGen != s.wsGen {
		return fleetcore.ErrGenerationConflict
	}
	s.destroyed = true
	return nil
}

type stubFrames struct{}

func (s *stubFrames) CaptureSlotFrame(_ context.Context, _ fleetcore.FramePreviewRequest) (fleetcore.FramePreviewResult, error) {
	return fleetcore.FramePreviewResult{
		ContentType: "image/png",
		Data:        []byte("\x89PNG\r\n\x1a\nFAKEPNG"),
		Width:       1280,
		Height:      720,
		Surface:     "desktop_display",
		CapturedAt:  time.Now().UTC(),
	}, nil
}

type stubLiveOwner struct {
	fleetSessionID string
	actorSubject   string
	wsRef          string
	slotRef        string
	mode           fleetcore.AccessMode
}

type stubLive struct {
	mu                   sync.Mutex
	seq                  int
	sessions             map[string]*stubLiveOwner
	revokedFleetSessions []string
	revokedAll           int
	wsBlockCh            chan struct{}
	wsEnteredCh          chan struct{}
}

func newStubLive() *stubLive {
	return &stubLive{sessions: make(map[string]*stubLiveOwner)}
}

func (s *stubLive) SupportedProtocols() []string {
	return []string{"product-terminal.v1", "product-rfb.v1"}
}

func (s *stubLive) IssueLiveSession(_ context.Context, req fleetcore.LiveSessionRequest) (fleetcore.LiveSessionSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	id := fmt.Sprintf("fsess_%024x", s.seq)
	s.sessions[id] = &stubLiveOwner{
		fleetSessionID: req.FleetSessionID,
		actorSubject:   req.ActorSubject,
		wsRef:          req.WorkspaceRef,
		slotRef:        req.SlotRef,
		mode:           req.AccessMode,
	}
	return fleetcore.LiveSessionSummary{
		SessionID:           id,
		ResourceRef:         req.WorkspaceRef,
		SlotRef:             req.SlotRef,
		ProtocolProfile:     "product-rfb.v1",
		AccessMode:          req.AccessMode,
		SupportsDynamicMode: true,
		ControlFence:        1,
		WebSocketPath:       "/api/v1/live-sessions/" + id + "/ws",
		ConnectSubprotocol:  "fleet-ticket.0123456789abcdef0123456789abcdef0123456789abcdef",
		ExpiresAt:           time.Now().UTC().Add(time.Minute),
		IdleReclaimPaused:   true,
	}, nil
}

func (s *stubLive) ResolveLiveSessionTarget(fleetSessionID, actorSubject, sessionID string) (string, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	own, ok := s.sessions[sessionID]
	if !ok || own.fleetSessionID != fleetSessionID || own.actorSubject != actorSubject {
		return "", "", false
	}
	return own.wsRef, own.slotRef, true
}

func (s *stubLive) UpdateLiveSessionMode(_ context.Context, fleetSessionID, actorSubject, sessionID string, mode fleetcore.AccessMode, allowControl bool, ticketID string) (fleetcore.LiveModeResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	own, ok := s.sessions[sessionID]
	if !ok || own.fleetSessionID != fleetSessionID || own.actorSubject != actorSubject {
		return fleetcore.LiveModeResult{}, fleetcore.ErrLiveSessionNotFound
	}
	if mode == fleetcore.AccessModeControl && !allowControl {
		return fleetcore.LiveModeResult{}, fleetcore.ErrCapabilityDisabled
	}
	own.mode = mode
	return fleetcore.LiveModeResult{SessionID: sessionID, AccessMode: mode, ControlFence: 2, TicketID: ticketID}, nil
}

func (s *stubLive) RevokeLiveSession(_ context.Context, fleetSessionID, actorSubject, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	own, ok := s.sessions[sessionID]
	if !ok || own.fleetSessionID != fleetSessionID || own.actorSubject != actorSubject {
		return fleetcore.ErrLiveSessionNotFound
	}
	delete(s.sessions, sessionID)
	return nil
}

func (s *stubLive) RevokeFleetSession(fleetSessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokedFleetSessions = append(s.revokedFleetSessions, fleetSessionID)
	for id, own := range s.sessions {
		if own.fleetSessionID == fleetSessionID {
			delete(s.sessions, id)
		}
	}
}

func (s *stubLive) RevokeAllSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokedAll++
	s.sessions = make(map[string]*stubLiveOwner)
}

func (s *stubLive) ServeLiveWebSocket(w http.ResponseWriter, _ *http.Request, fleetSessionID, actorSubject, sessionID string) error {
	s.mu.Lock()
	own, ok := s.sessions[sessionID]
	blockCh := s.wsBlockCh
	enteredCh := s.wsEnteredCh
	s.mu.Unlock()
	if !ok || own.fleetSessionID != fleetSessionID || own.actorSubject != actorSubject {
		return fleetcore.ErrLiveSessionNotFound
	}
	if enteredCh != nil {
		select {
		case enteredCh <- struct{}{}:
		default:
		}
	}
	if blockCh != nil {
		<-blockCh
	}
	w.WriteHeader(http.StatusSwitchingProtocols)
	return nil
}

type stubRecordings struct {
	recRef        string
	payload       []byte
	finalizeAsync bool
}

func (s *stubRecordings) ListSlotRecordings(_ context.Context, wsRef, slotRef string, _ int) (fleetcore.RecordingListResponse, error) {
	return fleetcore.RecordingListResponse{
		ResourceRef: wsRef,
		SlotRef:     slotRef,
		Items: []fleetcore.RecordingSummary{
			{
				RecordingRef: s.recRef,
				ResourceRef:  wsRef,
				SlotRef:      slotRef,
				State:        "ready",
				Width:        1280,
				Height:       720,
				FPS:          15,
				DurationMS:   4000,
				BytesTotal:   int64(len(s.payload)),
				Playable:     true,
				CreatedAt:    time.Now().UTC(),
			},
		},
	}, nil
}

func (s *stubRecordings) StartSlotRecording(_ context.Context, wsRef, slotRef string, _, _ uint64) (fleetcore.RecordingSummary, error) {
	return fleetcore.RecordingSummary{
		RecordingRef: s.recRef,
		ResourceRef:  wsRef,
		SlotRef:      slotRef,
		State:        "recording",
		CreatedAt:    time.Now().UTC(),
	}, nil
}

func (s *stubRecordings) FinalizeRecording(_ context.Context, recRef string) (fleetcore.RecordingSummary, bool, error) {
	state := "ready"
	playable := true
	if s.finalizeAsync {
		state = "finalizing"
		playable = false
	}
	return fleetcore.RecordingSummary{
		RecordingRef: recRef,
		State:        state,
		Playable:     playable,
		CreatedAt:    time.Now().UTC(),
	}, s.finalizeAsync, nil
}

func (s *stubRecordings) OpenRecordingVideo(_ context.Context, recRef string) (fleetcore.RecordingVideoStream, error) {
	if recRef != s.recRef {
		return fleetcore.RecordingVideoStream{}, fleetcore.ErrNotFound
	}
	return fleetcore.RecordingVideoStream{
		Reader:      bytes.NewReader(s.payload),
		ContentType: "video/webm",
		ModTime:     time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC),
		SizeBytes:   int64(len(s.payload)),
		Close:       func() error { return nil },
	}, nil
}

func TestPhase2OptionalCapabilitiesScopesFencingAuditBreakGlassAndRangePlayback(t *testing.T) {
	dir := t.TempDir()
	credPath := filepath.Join(dir, "fleet-admins.json")
	auditPath := filepath.Join(dir, "fleet-audit.jsonl")

	roToken := "fleet-ro-admin-token-0123456789abcdef"
	liveViewToken := "fleet-live-view-token-0123456789abcdef"
	fullToken := "fleet-full-admin-token-0123456789abcdef"
	full2Token := "fleet-full2-admin-token-0123456789abcd"

	hashOf := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	doc := fmt.Sprintf(`{
		"version": 1,
		"admins": [
			{"subject": "ops-ro", "role": "fleet_admin", "token_sha256": %q, "scopes": ["fleet:read"]},
			{"subject": "ops-viewer", "role": "fleet_admin", "token_sha256": %q, "scopes": ["fleet:read", "fleet:live", "fleet:breakglass"]},
			{"subject": "ops-full", "role": "fleet_admin", "token_sha256": %q, "scopes": ["fleet:read", "fleet:ops", "fleet:frame", "fleet:live", "fleet:takeover", "fleet:playback", "fleet:breakglass"]},
			{"subject": "ops-full-2", "role": "fleet_admin", "token_sha256": %q, "scopes": ["fleet:read", "fleet:ops", "fleet:frame", "fleet:live", "fleet:takeover", "fleet:playback", "fleet:breakglass"]}
		]
	}`, hashOf(roToken), hashOf(liveViewToken), hashOf(fullToken), hashOf(full2Token))
	if err := os.WriteFile(credPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := fleetcore.LoadAdminAuthenticator(credPath)
	if err != nil {
		t.Fatal(err)
	}

	baseSrv, _, _, _, origin := setupTestFleetServer(t, false)
	host := "127.0.0.1:8088"
	listResp, err := baseSrv.projection.ListWorkspaces(fleetcore.WorkspaceFilter{Limit: 10})
	if err != nil || len(listResp.Items) != 1 {
		t.Fatalf("list workspaces: %v", err)
	}
	wsRef := listResp.Items[0].ResourceRef
	detResp, err := baseSrv.projection.GetWorkspace(wsRef)
	if err != nil || len(detResp.Workspace.Slots) != 1 {
		t.Fatalf("get workspace: %v", err)
	}
	slotRef := detResp.Workspace.Slots[0].SlotRef
	recRef := "rec_0123456789abcdef0123456789abcdef"

	// M8: Fail closed when any Phase 2 capability is enabled while Audit == nil.
	if _, err := New(Options{
		Host:           "127.0.0.1",
		Port:           8088,
		AllowedOrigins: []string{origin},
		Authenticator:  auth,
		Projection:     baseSrv.projection,
		Capabilities:   CapabilityOptions{OpsEnabled: true},
		Ops:            &stubOps{wsGen: 3, slotGen: 1},
		Audit:          nil,
	}); err == nil {
		t.Fatal("expected New() to fail closed when Phase 2 capability is enabled with Audit == nil (M8)")
	}

	// 1. When all capabilities are disabled (default), routes MUST fail closed (403)
	//    and CSP must not include blob: or media-src.
	baseCookies, baseCSRF := loginSession(t, baseSrv, host, origin, "fleet-admin-super-secret-token-0123456789")
	recOff := doReq(baseSrv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/actions/revoke-access", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": baseCSRF,
		"Content-Type": "application/json",
	}, baseCookies, `{"expected_workspace_generation":3,"reason":"attempt when ops disabled"}`)
	if recOff.Code != http.StatusForbidden {
		t.Fatalf("disabled ops action got %d want 403", recOff.Code)
	}
	if strings.Contains(recOff.Header().Get("Content-Security-Policy"), "blob:") {
		t.Fatalf("disabled frame preview must not add blob: to CSP: %s", recOff.Header().Get("Content-Security-Policy"))
	}

	// 2. Full modular server with all Phase 2A/2B capabilities enabled + Break-Glass tickets.
	auditLedger, err := fleetcore.NewAuditLedger(fleetcore.AuditLedgerConfig{MaxEntries: 64, FilePath: auditPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auditLedger.Close() })
	opsStub := &stubOps{wsGen: 3, slotGen: 1}
	liveStub := newStubLive()
	recStub := &stubRecordings{recRef: recRef, payload: []byte("0123456789abcdef-seekable-vp8-webm-bytes")}

	srv, err := New(Options{
		Host:           "127.0.0.1",
		Port:           8088,
		AllowedOrigins: []string{origin},
		Authenticator:  auth,
		Projection:     baseSrv.projection,
		Capabilities: CapabilityOptions{
			OpsEnabled:                true,
			FramePreviewEnabled:       true,
			FrameRequireBreakGlass:    true,
			LiveEnabled:               true,
			LiveAllowTakeover:         true,
			LiveRequireBreakGlass:     true,
			PlaybackEnabled:           true,
			PlaybackAllowControl:      true,
			PlaybackRequireBreakGlass: true,
		},
		Ops:        opsStub,
		Frames:     &stubFrames{},
		Live:       liveStub,
		Recordings: recStub,
		Audit:      auditLedger,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Scope isolation: read-only admin gets 403 on ops, frame, live, playback even when enabled.
	roCookies, roCSRF := loginSession(t, srv, host, origin, roToken)
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/workspaces/" + wsRef + "/actions/revoke-access", `{"expected_workspace_generation":3,"reason":"ro admin should be rejected"}`},
		{http.MethodPost, "/api/v1/workspaces/" + wsRef + "/slots/" + slotRef + "/frame-preview", `{"reason":"ro admin frame attempt","ticket_id":"INC-100"}`},
		{http.MethodPost, "/api/v1/workspaces/" + wsRef + "/slots/" + slotRef + "/live-sessions", `{"reason":"ro admin live attempt","ticket_id":"INC-100"}`},
		{http.MethodGet, "/api/v1/workspaces/" + wsRef + "/slots/" + slotRef + "/recordings", ""},
	} {
		rec := doReq(srv, tc.method, tc.path, host, map[string]string{
			"Origin":       origin,
			"X-CSRF-Token": roCSRF,
			"Content-Type": "application/json",
		}, roCookies, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("read-only admin %s %s got %d want 403", tc.method, tc.path, rec.Code)
		}
	}

	// Scope isolation: fleet:live WITHOUT fleet:takeover can open view session,
	// but MUST get 403 on elevating to control.
	viewerCookies, viewerCSRF := loginSession(t, srv, host, origin, liveViewToken)
	recView := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/live-sessions", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": viewerCSRF,
		"Content-Type": "application/json",
	}, viewerCookies, `{"access_mode":"view","reason":"viewer inspects live desktop","ticket_id":"INC-VIEW-1"}`)
	if recView.Code != http.StatusCreated {
		t.Fatalf("live viewer open got %d want 201: %s", recView.Code, recView.Body.String())
	}
	var viewerLive fleetcore.LiveSessionSummary
	if err := json.Unmarshal(recView.Body.Bytes(), &viewerLive); err != nil {
		t.Fatal(err)
	}
	recElev := doReq(srv, http.MethodPost, "/api/v1/live-sessions/"+viewerLive.SessionID+"/mode", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": viewerCSRF,
		"Content-Type": "application/json",
	}, viewerCookies, `{"access_mode":"control","reason":"viewer attempts unauthorized takeover","ticket_id":"INC-VIEW-1"}`)
	if recElev.Code != http.StatusForbidden {
		t.Fatalf("viewer without fleet:takeover elevation got %d want 403", recElev.Code)
	}

	// Full admin A & Full admin B: test ownership isolation (H1), Break-Glass on /mode (M1),
	// strict JSON & query validation (L3), frame preview, fenced ops, playback-grants (H4),
	// async finalize (M10), and logout/reload/shutdown revocation (H3).
	fullCookies, fullCSRF := loginSession(t, srv, host, origin, fullToken)
	full2Cookies, full2CSRF := loginSession(t, srv, host, origin, full2Token)

	// Open live session as Admin A.
	recFullLive := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/live-sessions", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"access_mode":"view","reason":"admin A opens live session","ticket_id":"INC-LIVE-1"}`)
	if recFullLive.Code != http.StatusCreated {
		t.Fatalf("admin A live open got %d: %s", recFullLive.Code, recFullLive.Body.String())
	}
	var adminALive fleetcore.LiveSessionSummary
	if err := json.Unmarshal(recFullLive.Body.Bytes(), &adminALive); err != nil {
		t.Fatal(err)
	}

	// M1: Admin A attempting /mode=control WITHOUT ticket_id when LiveRequireBreakGlass=true gets 400!
	recNoTicketMode := doReq(srv, http.MethodPost, "/api/v1/live-sessions/"+adminALive.SessionID+"/mode", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"access_mode":"control","reason":"missing breakglass ticket on elevation"}`)
	if recNoTicketMode.Code != http.StatusBadRequest {
		t.Fatalf("missing ticket_id on /mode elevation got %d want 400", recNoTicketMode.Code)
	}

	// H1: Admin B attempting POST /mode or DELETE or WS on Admin A's session MUST get 404!
	recCrossMode := doReq(srv, http.MethodPost, "/api/v1/live-sessions/"+adminALive.SessionID+"/mode", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": full2CSRF,
		"Content-Type": "application/json",
	}, full2Cookies, `{"access_mode":"control","reason":"admin B tries hijacking admin A session","ticket_id":"INC-HIJACK-1"}`)
	if recCrossMode.Code != http.StatusNotFound {
		t.Fatalf("cross-admin /mode got %d want 404 (H1)", recCrossMode.Code)
	}
	recCrossDel := doReq(srv, http.MethodDelete, "/api/v1/live-sessions/"+adminALive.SessionID, host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": full2CSRF,
	}, full2Cookies, "")
	if recCrossDel.Code != http.StatusNotFound {
		t.Fatalf("cross-admin DELETE live session got %d want 404 (H1)", recCrossDel.Code)
	}
	recCrossWS := doReq(srv, http.MethodGet, "/api/v1/live-sessions/"+adminALive.SessionID+"/ws", host, map[string]string{
		"Origin": origin,
	}, full2Cookies, "")
	if recCrossWS.Code != http.StatusNotFound {
		t.Fatalf("cross-admin WS live session got %d want 404 (H1/H2)", recCrossWS.Code)
	}

	// L3: Invalid live session ID, duplicate JSON keys, and unexpected query string rejected with 400!
	recBadSessID := doReq(srv, http.MethodDelete, "/api/v1/live-sessions/fsess_bad", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
	}, fullCookies, "")
	if recBadSessID.Code != http.StatusBadRequest {
		t.Fatalf("invalid live session id got %d want 400 (L3)", recBadSessID.Code)
	}
	recDupJSON := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/actions/revoke-access", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"expected_workspace_generation":3,"reason":"first reason ok","reason":"second reason ok"}`)
	if recDupJSON.Code != http.StatusBadRequest {
		t.Fatalf("duplicate JSON key got %d want 400 (L3)", recDupJSON.Code)
	}
	recBadQuery := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/actions/revoke-access?extra=1", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"expected_workspace_generation":3,"reason":"query string should be rejected"}`)
	if recBadQuery.Code != http.StatusBadRequest {
		t.Fatalf("query string on mutating action got %d want 400 (L3)", recBadQuery.Code)
	}

	// Missing ticket_id rejected when FrameRequireBreakGlass=true.
	recNoTicket := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/frame-preview", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"reason":"missing ticket should fail"}`)
	if recNoTicket.Code != http.StatusBadRequest {
		t.Fatalf("missing breakglass ticket got %d want 400", recNoTicket.Code)
	}

	// Valid Break-Glass ticket returns binary PNG and sets blob: in CSP.
	recFrame := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/frame-preview", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"format":"png","reason":"incident screenshot inspection","ticket_id":"INC-2026-404"}`)
	if recFrame.Code != http.StatusOK || recFrame.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("valid frame preview got %d ct=%q", recFrame.Code, recFrame.Header().Get("Content-Type"))
	}
	if !strings.Contains(recFrame.Header().Get("Content-Security-Policy"), "img-src 'self' blob:") {
		t.Fatalf("enabled frame preview missing blob: in CSP: %s", recFrame.Header().Get("Content-Security-Policy"))
	}

	// Fenced ops: wrong generation -> 409; wrong confirm_resource_ref -> 400; valid destroy -> 200.
	recConflict := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/actions/revoke-access", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"expected_workspace_generation":999,"reason":"stale generation test"}`)
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("stale generation got %d want 409", recConflict.Code)
	}

	recBadConfirm := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/actions/destroy", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"expected_workspace_generation":3,"confirm_resource_ref":"ws_wrong","reason":"wrong confirm test"}`)
	if recBadConfirm.Code != http.StatusBadRequest {
		t.Fatalf("wrong confirm_resource_ref got %d want 400", recBadConfirm.Code)
	}

	recDestroy := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/actions/destroy", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, fmt.Sprintf(`{"expected_workspace_generation":3,"confirm_resource_ref":%q,"reason":"emergency teardown of runaway workspace"}`, wsRef))
	if recDestroy.Code != http.StatusOK || !opsStub.destroyed {
		t.Fatalf("valid destroy got %d destroyed=%v body=%s", recDestroy.Code, opsStub.destroyed, recDestroy.Body.String())
	}

	// Recording list + M10 async finalize (202 Accepted) + H4 explicit POST /playback-grants before GET/Range video!
	recRecList := doReq(srv, http.MethodGet, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/recordings", host, nil, fullCookies, "")
	if recRecList.Code != http.StatusOK || !strings.Contains(recRecList.Body.String(), recRef) {
		t.Fatalf("recordings list got %d body=%s", recRecList.Code, recRecList.Body.String())
	}

	recStub.finalizeAsync = true
	recFinAsync := doReq(srv, http.MethodPost, "/api/v1/recordings/"+recRef+"/finalize", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"reason":"seal async recording for audit","ticket_id":"INC-REC-1"}`)
	if recFinAsync.Code != http.StatusAccepted || !strings.Contains(recFinAsync.Body.String(), `"accepted_async":true`) {
		t.Fatalf("async finalize got %d body=%s want 202 accepted_async=true (M10)", recFinAsync.Code, recFinAsync.Body.String())
	}

	// H4: Direct GET /video WITHOUT POST /playback-grants MUST fail closed with 403 FLEET_PLAYBACK_GRANT_REQUIRED!
	recVideoDenied := doReq(srv, http.MethodGet, "/api/v1/recordings/"+recRef+"/video", host, map[string]string{
		"Range": "bytes=0-15",
	}, fullCookies, "")
	if recVideoDenied.Code != http.StatusForbidden || !strings.Contains(recVideoDenied.Body.String(), "FLEET_PLAYBACK_GRANT_REQUIRED") {
		t.Fatalf("direct /video without playback grant got %d body=%s want 403 FLEET_PLAYBACK_GRANT_REQUIRED (H4)", recVideoDenied.Code, recVideoDenied.Body.String())
	}

	// H4: POST /playback-grants enforces Break-Glass ticket_id when PlaybackRequireBreakGlass=true.
	recGrantNoTicket := doReq(srv, http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"reason":"missing ticket for playback grant"}`)
	if recGrantNoTicket.Code != http.StatusBadRequest {
		t.Fatalf("playback-grant missing ticket got %d want 400 (H4)", recGrantNoTicket.Code)
	}

	// Valid POST /playback-grants authorizes Range playback for Admin A only (NOT Admin B!).
	recGrant := doReq(srv, http.MethodPost, "/api/v1/recordings/"+recRef+"/playback-grants", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
		"Content-Type": "application/json",
	}, fullCookies, `{"reason":"authorized forensic video playback","ticket_id":"INC-VID-1"}`)
	if recGrant.Code != http.StatusCreated {
		t.Fatalf("valid playback-grant got %d body=%s", recGrant.Code, recGrant.Body.String())
	}

	// Admin B still cannot fetch /video using Admin A's grant!
	recVideoOther := doReq(srv, http.MethodGet, "/api/v1/recordings/"+recRef+"/video", host, map[string]string{
		"Range": "bytes=0-15",
	}, full2Cookies, "")
	if recVideoOther.Code != http.StatusForbidden {
		t.Fatalf("admin B /video without own grant got %d want 403 (H4)", recVideoOther.Code)
	}

	// Admin A Range request returns 206 AND audits slot.recording.playback_stream!
	recVideo := doReq(srv, http.MethodGet, "/api/v1/recordings/"+recRef+"/video", host, map[string]string{
		"Range": "bytes=0-15",
	}, fullCookies, "")
	if recVideo.Code != http.StatusPartialContent || recVideo.Body.String() != "0123456789abcdef" {
		t.Fatalf("HTTP 206 Range playback got %d body=%q", recVideo.Code, recVideo.Body.String())
	}
	if !strings.Contains(recVideo.Header().Get("Content-Security-Policy"), "media-src 'self'") {
		t.Fatalf("enabled playback missing media-src 'self' in CSP: %s", recVideo.Header().Get("Content-Security-Policy"))
	}
	// Second Range seek succeeds without spamming a duplicate stream audit entry.
	recVideo2 := doReq(srv, http.MethodGet, "/api/v1/recordings/"+recRef+"/video", host, map[string]string{
		"Range": "bytes=16-23",
	}, fullCookies, "")
	if recVideo2.Code != http.StatusPartialContent {
		t.Fatalf("second HTTP 206 Range seek got %d", recVideo2.Code)
	}

	// Operations Audit Ledger records playback_grant AND playback_stream (exactly once for the grant) + workspace.destroy!
	recOps := doReq(srv, http.MethodGet, "/api/v1/operations?limit=50", host, nil, fullCookies, "")
	if recOps.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/operations got %d", recOps.Code)
	}
	var auditResp fleetcore.AuditListResponse
	if err := json.Unmarshal(recOps.Body.Bytes(), &auditResp); err != nil {
		t.Fatal(err)
	}
	grantAudits, streamAudits := 0, 0
	for _, it := range auditResp.Items {
		switch it.Action {
		case "slot.recording.playback_grant":
			grantAudits++
		case "slot.recording.playback_stream":
			streamAudits++
		}
	}
	if grantAudits != 1 || streamAudits != 1 {
		t.Fatalf("expected 1 playback_grant and 1 playback_stream audit entry, got grant=%d stream=%d", grantAudits, streamAudits)
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil || !strings.Contains(string(auditBytes), `"workspace.destroy"`) {
		t.Fatalf("expected JSONL audit file to contain workspace.destroy: err=%v", err)
	}
	if strings.Contains(string(auditBytes), fullToken) {
		t.Fatal("audit log leaked raw admin token")
	}

	// H3: Logout (DELETE /auth/session) revokes Admin A's live sessions AND clears Admin A's playback grants!
	recLogout := doReq(srv, http.MethodDelete, "/auth/session", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": fullCSRF,
	}, fullCookies, "")
	if recLogout.Code != http.StatusNoContent {
		t.Fatalf("logout got %d want 204", recLogout.Code)
	}
	liveStub.mu.Lock()
	revokedCount := len(liveStub.revokedFleetSessions)
	_, adminAStillPresent := liveStub.sessions[adminALive.SessionID]
	liveStub.mu.Unlock()
	if revokedCount == 0 || adminAStillPresent {
		t.Fatalf("logout must call RevokeFleetSession and delete Admin A live sessions (revoked=%d stillPresent=%v)", revokedCount, adminAStillPresent)
	}
	srv.playbackMu.Lock()
	remainingGrants := len(srv.playbackGrants)
	srv.playbackMu.Unlock()
	if remainingGrants != 0 {
		t.Fatalf("logout must clear session-bound playbackGrants, got %d remaining", remainingGrants)
	}

	// H3: Shutdown revokes all remaining sessions (e.g. viewerLive).
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	liveStub.mu.Lock()
	revokedAll := liveStub.revokedAll
	liveStub.mu.Unlock()
	if revokedAll != 1 {
		t.Fatalf("expected Shutdown to invoke RevokeAllSessions once, got %d", revokedAll)
	}
}

func TestPhase2LongLivedLiveWSNeverStarvesControlEndpoints(t *testing.T) {
	// M3: With MaxConcurrentRequests=1, a long-lived WebSocket occupying liveWSSem
	// MUST NOT block concurrent logout / revoke / ops on concurrencySem!
	baseSrv, _, _, _, origin := setupTestFleetServer(t, false)
	host := "127.0.0.1:8088"

	dir := t.TempDir()
	credPath := filepath.Join(dir, "fleet-admins.json")
	tok := "fleet-m3-token-0123456789abcdef"
	sum := sha256.Sum256([]byte(tok))
	doc := fmt.Sprintf(`{"version":1,"admins":[{"subject":"ops-m3","role":"fleet_admin","token_sha256":%q,"scopes":["fleet:read","fleet:live"]}]}`, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(credPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := fleetcore.LoadAdminAuthenticator(credPath)
	if err != nil {
		t.Fatal(err)
	}
	auditLedger, err := fleetcore.NewAuditLedger(fleetcore.AuditLedgerConfig{MaxEntries: 16})
	if err != nil {
		t.Fatal(err)
	}
	liveStub := newStubLive()
	liveStub.wsBlockCh = make(chan struct{})
	liveStub.wsEnteredCh = make(chan struct{}, 1)

	srv, err := New(Options{
		Host:                  "127.0.0.1",
		Port:                  8088,
		AllowedOrigins:        []string{origin},
		Authenticator:         auth,
		Projection:            baseSrv.projection,
		MaxConcurrentRequests: 1, // deliberately tiny!
		Capabilities: CapabilityOptions{
			LiveEnabled: true,
		},
		Live:  liveStub,
		Audit: auditLedger,
	})
	if err != nil {
		t.Fatal(err)
	}

	cookies, csrf := loginSession(t, srv, host, origin, tok)
	listResp, _ := baseSrv.projection.ListWorkspaces(fleetcore.WorkspaceFilter{Limit: 1})
	wsRef := listResp.Items[0].ResourceRef
	detResp, _ := baseSrv.projection.GetWorkspace(wsRef)
	slotRef := detResp.Workspace.Slots[0].SlotRef

	recCreate := doReq(srv, http.MethodPost, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/live-sessions", host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": csrf,
		"Content-Type": "application/json",
	}, cookies, `{"access_mode":"view","reason":"open ws for starvation isolation test"}`)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("create live session got %d: %s", recCreate.Code, recCreate.Body.String())
	}
	var liveSummary fleetcore.LiveSessionSummary
	if err := json.Unmarshal(recCreate.Body.Bytes(), &liveSummary); err != nil {
		t.Fatal(err)
	}

	// Start a blocking WS request in a goroutine.
	wsDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/live-sessions/"+liveSummary.SessionID+"/ws", nil)
		req.Host = host
		req.Header.Set("Origin", origin)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		wsDone <- rr.Code
	}()

	select {
	case <-liveStub.wsEnteredCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WS handler to enter")
	}

	// While WS is blocked, DELETE revoke on the same server MUST succeed (204), NEVER 503!
	recRevoke := doReq(srv, http.MethodDelete, "/api/v1/live-sessions/"+liveSummary.SessionID, host, map[string]string{
		"Origin":       origin,
		"X-CSRF-Token": csrf,
	}, cookies, "")
	close(liveStub.wsBlockCh)
	<-wsDone

	if recRevoke.Code != http.StatusNoContent {
		t.Fatalf("concurrent DELETE revoke while WS active got %d want 204 (M3 semaphore isolation)", recRevoke.Code)
	}
}
