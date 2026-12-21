package productweb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/product"
	"github.com/shell-echo/sandbox/productapi"
)

type stubErasureRecordingService struct {
	stubRecordingService
	eraseCalls int
	eraseFn    func(context.Context, string, product.ActorRef, string) (product.Recording, error)
}

func (s *stubErasureRecordingService) Erase(ctx context.Context, tenantID string, actor product.ActorRef, recordingID string) (product.Recording, error) {
	s.eraseCalls++
	return s.eraseFn(ctx, tenantID, actor, recordingID)
}

type roleTestAuthenticator struct {
	principals map[string]productapi.Principal
}

func (a roleTestAuthenticator) Authenticate(_ context.Context, token string) (productapi.Principal, error) {
	p, ok := a.principals[token]
	if !ok {
		return productapi.Principal{}, errors.New("unauthenticated")
	}
	return p, nil
}

func TestWebRecordingDelete_EnforcesOwnerRoleAndCSRF(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	recSvc := &stubErasureRecordingService{
		eraseFn: func(_ context.Context, _ string, _ product.ActorRef, recordingID string) (product.Recording, error) {
			return product.Recording{
				ID:          recordingID,
				WorkspaceID: "ws_1",
				SessionID:   "sess_1",
				Type:        "media",
				State:       "deleted",
				StartedAt:   now,
			}, nil
		},
	}

	auth := roleTestAuthenticator{
		principals: map[string]productapi.Principal{
			"tok-owner":      {TenantID: "tenant-a", Actor: product.ActorRef{Type: product.ActorHuman, ID: "u_owner"}, Role: productapi.RoleOwner},
			"tok-viewer":     {TenantID: "tenant-a", Actor: product.ActorRef{Type: product.ActorHuman, ID: "u_owner"}, Role: productapi.RoleViewer},
			"tok-controller": {TenantID: "tenant-a", Actor: product.ActorRef{Type: product.ActorHuman, ID: "u_owner"}, Role: productapi.RoleController},
		},
	}

	server, err := New(Options{
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        auth,
		Recordings:           recSvc,
		SessionEncryptionKey: bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:         "https://product.example.test",
		Clock:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	// 1. Viewer with same Actor ID as workspace owner must still be rejected with 403.
	viewerCookie, viewerCSRF := loginDevelopmentWebSession(t, server, "tok-viewer")
	viewerReq := newMutationRequest(http.MethodDelete, "https://product.example.test/web/recordings/rec_01", "", viewerCookie, viewerCSRF)
	viewerRec := httptest.NewRecorder()
	server.ServeHTTP(viewerRec, viewerReq)
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE status = %d, want 403", viewerRec.Code)
	}

	// 2. Controller with same Actor ID as workspace owner must still be rejected with 403.
	ctrlCookie, ctrlCSRF := loginDevelopmentWebSession(t, server, "tok-controller")
	ctrlReq := newMutationRequest(http.MethodDelete, "https://product.example.test/web/recordings/rec_01", "", ctrlCookie, ctrlCSRF)
	ctrlRec := httptest.NewRecorder()
	server.ServeHTTP(ctrlRec, ctrlReq)
	if ctrlRec.Code != http.StatusForbidden {
		t.Fatalf("controller DELETE status = %d, want 403", ctrlRec.Code)
	}
	if recSvc.eraseCalls != 0 {
		t.Fatalf("non-owner calls must not invoke Erase; got %d calls", recSvc.eraseCalls)
	}

	// 3. Owner without CSRF must be rejected with 403.
	ownerCookie, ownerCSRF := loginDevelopmentWebSession(t, server, "tok-owner")
	noCSRFReq := newMutationRequest(http.MethodDelete, "https://product.example.test/web/recordings/rec_01", "", ownerCookie, "bad-csrf")
	noCSRFRec := httptest.NewRecorder()
	server.ServeHTTP(noCSRFRec, noCSRFReq)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("owner DELETE with bad CSRF status = %d, want 403", noCSRFRec.Code)
	}

	// 4. Owner with valid CSRF succeeds with 200 OK and state="deleted".
	okReq := newMutationRequest(http.MethodDelete, "https://product.example.test/web/recordings/rec_01", "", ownerCookie, ownerCSRF)
	okRec := httptest.NewRecorder()
	server.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("owner DELETE status = %d, body = %s", okRec.Code, okRec.Body.String())
	}
	var dto recordingDTO
	if err := json.Unmarshal(okRec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode dto: %v", err)
	}
	if dto.RecordingID != "rec_01" || dto.State != "deleted" {
		t.Fatalf("unexpected delete response dto: %+v", dto)
	}
}

func TestRecordingReplay_EnforcesByteAndConcurrencyBounds(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	inFlight := make(chan struct{})
	release := make(chan struct{})
	bigChunk := bytes.Repeat([]byte("a"), 1500)

	recSvc := &streamingStubRecordingService{
		inspectFn: func(_ context.Context, _ string, _ product.ActorRef, recordingID string) (product.Recording, int, error) {
			switch recordingID {
			case "rec_small":
				return product.Recording{ID: "rec_small", State: "available", SizeBytes: 100}, 1, nil
			case "rec_header_big":
				return product.Recording{ID: "rec_header_big", State: "available", SizeBytes: 4096}, 2, nil
			case "rec_stream_big":
				return product.Recording{ID: "rec_stream_big", State: "available", SizeBytes: 512}, 2, nil
			case "rec_slow":
				return product.Recording{ID: "rec_slow", State: "available", SizeBytes: 16}, 1, nil
			default:
				return product.Recording{}, 0, product.ErrNotFound
			}
		},
		streamFn: func(_ context.Context, _ string, _ product.ActorRef, recordingID string, fn func([]byte) error) error {
			switch recordingID {
			case "rec_small":
				return fn([]byte("hello"))
			case "rec_stream_big":
				if err := fn(bigChunk); err != nil {
					return err
				}
				return fn(bigChunk)
			case "rec_slow":
				close(inFlight)
				<-release
				return fn([]byte("slow-ok"))
			default:
				return product.ErrNotFound
			}
		},
	}

	server, err := New(Options{
		ProductAPI:              http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:           humanTestAuthenticator{tokens: map[string]string{"tok": "tenant-a"}},
		Recordings:              recSvc,
		SessionEncryptionKey:    bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:            "https://product.example.test",
		MaxConcurrentReplays:    1,
		MaxRecordingReplayBytes: 2048,
		Clock:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	cookie, _ := loginDevelopmentWebSession(t, server, "tok")
	doReplay := func(id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/"+id+"/replay", nil)
		req.AddCookie(cookie)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		return rec
	}

	// 1. Metadata SizeBytes > MaxRecordingReplayBytes rejected before streaming.
	if rec := doReplay("rec_header_big"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("header-oversized replay status=%d, want 503", rec.Code)
	}

	// 2. Cumulative streamed bytes > MaxRecordingReplayBytes rejected mid-stream.
	if rec := doReplay("rec_stream_big"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("stream-oversized replay status=%d, want 503", rec.Code)
	}

	// 3. Concurrency semaphore rejects concurrent caller with 503 WEB_RECORDING_BUSY + Retry-After: 5.
	done := make(chan int, 1)
	go func() {
		done <- doReplay("rec_slow").Code
	}()
	<-inFlight
	busy := doReplay("rec_small")
	close(release)
	if slowStatus := <-done; slowStatus != http.StatusOK {
		t.Fatalf("in-flight replay status=%d, want 200", slowStatus)
	}
	if busy.Code != http.StatusServiceUnavailable || busy.Header().Get("Retry-After") != "5" || !bytes.Contains(busy.Body.Bytes(), []byte("WEB_RECORDING_BUSY")) {
		t.Fatalf("busy replay status=%d retry-after=%q body=%s", busy.Code, busy.Header().Get("Retry-After"), busy.Body.String())
	}

	// 4. Fallback non-streaming Replay path also rejects oversized total bytes.
	fallbackServer, err := New(Options{
		ProductAPI:    http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator: humanTestAuthenticator{tokens: map[string]string{"tok": "tenant-a"}},
		Recordings: &stubRecordingService{
			replayFn: func(context.Context, string, product.ActorRef, string) ([][]byte, error) {
				return [][]byte{bigChunk, bigChunk}, nil
			},
		},
		SessionEncryptionKey:    bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:            "https://product.example.test",
		MaxRecordingReplayBytes: 2048,
		Clock:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New(fallback): %v", err)
	}
	fbCookie, _ := loginDevelopmentWebSession(t, fallbackServer, "tok")
	fbReq := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec_big/replay", nil)
	fbReq.AddCookie(fbCookie)
	fbReq.Header.Set("Sec-Fetch-Site", "same-origin")
	fbRec := httptest.NewRecorder()
	fallbackServer.ServeHTTP(fbRec, fbReq)
	if fbRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("fallback oversized replay status=%d, want 503", fbRec.Code)
	}
}
