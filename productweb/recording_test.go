package productweb

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/product"
)

type stubRecordingService struct {
	startFn    func(context.Context, string, product.ActorRef, string, product.StartRecordingRequest) (product.Recording, error)
	finalizeFn func(context.Context, string, product.ActorRef, string) (product.Recording, error)
	replayFn   func(context.Context, string, product.ActorRef, string) ([][]byte, error)
}

func (s *stubRecordingService) Start(ctx context.Context, tenantID string, actor product.ActorRef, workspaceID string, req product.StartRecordingRequest) (product.Recording, error) {
	return s.startFn(ctx, tenantID, actor, workspaceID, req)
}

func (s *stubRecordingService) Finalize(ctx context.Context, tenantID string, actor product.ActorRef, recordingID string) (product.Recording, error) {
	return s.finalizeFn(ctx, tenantID, actor, recordingID)
}

func (s *stubRecordingService) Replay(ctx context.Context, tenantID string, actor product.ActorRef, recordingID string) ([][]byte, error) {
	return s.replayFn(ctx, tenantID, actor, recordingID)
}

func TestRecordingRoutesEnforceAuthCSRFAndReplaySafely(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	recSvc := &stubRecordingService{
		startFn: func(_ context.Context, tenantID string, _ product.ActorRef, workspaceID string, req product.StartRecordingRequest) (product.Recording, error) {
			return product.Recording{
				ID:                 "rec_01",
				WorkspaceID:        workspaceID,
				SessionID:          req.SessionID,
				Type:               req.RecordingType,
				State:              "recording",
				StartedAt:          now,
				RetentionExpiresAt: now.Add(time.Duration(req.RetentionSeconds) * time.Second),
			}, nil
		},
		finalizeFn: func(_ context.Context, tenantID string, _ product.ActorRef, recordingID string) (product.Recording, error) {
			if recordingID == "forbidden" {
				return product.Recording{}, product.ErrForbidden
			}
			return product.Recording{
				ID:          recordingID,
				WorkspaceID: "ws_1",
				SessionID:   "sess_1",
				Type:        "browser_events",
				State:       "completed",
				Digest:      "sha256:" + strings.Repeat("b", 64),
				SizeBytes:   22,
				StartedAt:   now,
				CompletedAt: now.Add(time.Minute),
			}, nil
		},
		replayFn: func(_ context.Context, tenantID string, _ product.ActorRef, recordingID string) ([][]byte, error) {
			if recordingID == "missing" {
				return nil, product.ErrNotFound
			}
			return [][]byte{[]byte("segment-1"), []byte("segment-2")}, nil
		},
	}

	server, err := New(Options{
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        devTestAuthenticator{tokens: map[string]string{"good-token": "tenant-a"}},
		Recordings:           recSvc,
		SessionEncryptionKey: bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:         "https://product.example.test",
		Clock:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	// Unauthenticated start fails closed (401).
	unauthReq := httptest.NewRequest(http.MethodPost, "https://product.example.test/web/recordings/workspaces/ws_1/start",
		strings.NewReader(`{"session_id":"sess_1","recording_type":"browser_events","consent_reference":"consent_1","retention_seconds":3600}`))
	unauthRec := httptest.NewRecorder()
	server.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated start status = %d, want 401", unauthRec.Code)
	}

	cookie, csrf := loginDevelopmentWebSession(t, server, "good-token")

	// Start returns 201 and does not leak consent_reference.
	startReq := newMutationRequest(http.MethodPost, "https://product.example.test/web/recordings/workspaces/ws_1/start",
		`{"session_id":"sess_1","recording_type":"browser_events","consent_reference":"consent-secret-ref","retention_seconds":3600}`, cookie, csrf)
	startRec := httptest.NewRecorder()
	server.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusCreated || strings.Contains(startRec.Body.String(), "consent-secret-ref") {
		t.Fatalf("start status=%d body=%s", startRec.Code, startRec.Body.String())
	}

	// Finalize returns 200.
	finReq := newMutationRequest(http.MethodPost, "https://product.example.test/web/recordings/rec_01/finalize", "", cookie, csrf)
	finRec := httptest.NewRecorder()
	server.ServeHTTP(finRec, finReq)
	if finRec.Code != http.StatusOK {
		t.Fatalf("finalize status=%d body=%s", finRec.Code, finRec.Body.String())
	}

	// Cross-tenant/forbidden finalize returns 403.
	forbReq := newMutationRequest(http.MethodPost, "https://product.example.test/web/recordings/forbidden/finalize", "", cookie, csrf)
	forbRec := httptest.NewRecorder()
	server.ServeHTTP(forbRec, forbReq)
	if forbRec.Code != http.StatusForbidden {
		t.Fatalf("forbidden finalize status=%d, want 403", forbRec.Code)
	}

	// Authenticated replay returns 200 with base64 segments.
	repReq := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec_01/replay", nil)
	repReq.AddCookie(cookie)
	repReq.Header.Set("Sec-Fetch-Site", "same-origin")
	repRec := httptest.NewRecorder()
	server.ServeHTTP(repRec, repReq)
	if repRec.Code != http.StatusOK {
		t.Fatalf("replay status=%d body=%s", repRec.Code, repRec.Body.String())
	}
	var replay recordingReplayDTO
	if err := json.Unmarshal(repRec.Body.Bytes(), &replay); err != nil {
		t.Fatalf("unmarshal replay: %v", err)
	}
	if replay.SegmentCount != 2 {
		t.Fatalf("segment_count = %d, want 2", replay.SegmentCount)
	}
	decoded0, err := base64.StdEncoding.DecodeString(replay.Segments[0])
	if err != nil || string(decoded0) != "segment-1" {
		t.Fatalf("segment[0] = (%q, %v)", decoded0, err)
	}

	// Missing recording replay returns 404.
	missReq := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/missing/replay", nil)
	missReq.AddCookie(cookie)
	missReq.Header.Set("Sec-Fetch-Site", "same-origin")
	missRec := httptest.NewRecorder()
	server.ServeHTTP(missRec, missReq)
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("missing replay status=%d, want 404", missRec.Code)
	}
}

func TestRecordingRouteUnavailableWhenServiceNil(t *testing.T) {
	server, err := New(Options{
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        devTestAuthenticator{tokens: map[string]string{"good-token": "tenant-a"}},
		SessionEncryptionKey: bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:         "https://product.example.test",
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec_01/replay", nil)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil recording service status=%d, want 503", rec.Code)
	}
}
