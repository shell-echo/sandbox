package productweb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/rtp"
	"github.com/shell-echo/sandbox/product"
	"github.com/shell-echo/sandbox/productapi"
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
		Authenticator:        humanTestAuthenticator{tokens: map[string]string{"good-token": "tenant-a"}},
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

func makeTestVP8RecordingSegment(t *testing.T, ts time.Time) []byte {
	t.Helper()
	frame := make([]byte, 32)
	frame[0] = 0x10 // VP8 keyframe
	frame[3], frame[4], frame[5] = 0x9d, 0x01, 0x2a
	binary.LittleEndian.PutUint16(frame[6:8], 640)
	binary.LittleEndian.PutUint16(frame[8:10], 360)
	pkt := rtp.Packet{
		Header:  rtp.Header{Version: 2, PayloadType: 96, SequenceNumber: 1, Timestamp: 90000, SSRC: 1, Marker: true},
		Payload: append([]byte{0x10}, frame...),
	}
	raw, err := pkt.Marshal()
	if err != nil {
		t.Fatalf("marshal rtp: %v", err)
	}
	line, err := json.Marshal(map[string]any{"type": "video.rtp", "at": ts, "payload": raw})
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	return append(line, '\n')
}

func TestRecordingWebMExportCachingNoVideoAndBackpressure(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	videoSeg := makeTestVP8RecordingSegment(t, now)
	inFlight := make(chan struct{})
	releaseInFlight := make(chan struct{})

	recSvc := &stubRecordingService{
		replayFn: func(_ context.Context, _ string, _ product.ActorRef, recordingID string) ([][]byte, error) {
			switch recordingID {
			case "rec_video":
				return [][]byte{videoSeg}, nil
			case "rec_slow":
				close(inFlight)
				<-releaseInFlight
				return [][]byte{videoSeg}, nil
			case "rec_events_only":
				return [][]byte{[]byte(`{"type":"input","action_kind":"pointer"}` + "\n")}, nil
			default:
				return nil, product.ErrNotFound
			}
		},
	}

	server, err := New(Options{
		ProductAPI:               http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:            devTestAuthenticator{tokens: map[string]string{"good-token": "tenant-a"}},
		Recordings:               recSvc,
		SessionEncryptionKey:     bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:             "https://product.example.test",
		MaxConcurrentWebMExports: 1,
		Clock:                    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	cookie, _ := loginDevelopmentWebSession(t, server, "good-token")

	// 1. Valid VP8 recording exports as standard video/webm with ETag + immutable Cache-Control.
	req := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec_video/video.webm", nil)
	req.AddCookie(cookie)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("video.webm status=%d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "video/webm" {
		t.Fatalf("Content-Type = %q, want video/webm", ct)
	}
	if !bytes.HasPrefix(rec.Body.Bytes(), []byte{0x1A, 0x45, 0xDF, 0xA3}) || !bytes.Contains(rec.Body.Bytes(), []byte("V_VP8")) {
		t.Fatalf("response is not valid VP8 WebM (%d bytes)", rec.Body.Len())
	}
	etag := rec.Header().Get("ETag")
	if etag == "" || rec.Header().Get("Cache-Control") != "private, no-cache, must-revalidate" || rec.Header().Get("Vary") != "Cookie" {
		t.Fatalf("unexpected cache headers: etag=%q cc=%q vary=%q", etag, rec.Header().Get("Cache-Control"), rec.Header().Get("Vary"))
	}

	// 2. Conditional GET with matching ETag returns 304 Not Modified without re-muxing.
	req304 := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec_video/video.webm", nil)
	req304.AddCookie(cookie)
	req304.Header.Set("Sec-Fetch-Site", "same-origin")
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	server.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 || rec304.Header().Get("Cache-Control") != "private, no-cache, must-revalidate" {
		t.Fatalf("304 check status=%d len=%d cc=%q", rec304.Code, rec304.Body.Len(), rec304.Header().Get("Cache-Control"))
	}

	// 3. Metadata-only recording fails cleanly with 422 before committing video headers.
	reqNoVid := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec_events_only/video.webm", nil)
	reqNoVid.AddCookie(cookie)
	reqNoVid.Header.Set("Sec-Fetch-Site", "same-origin")
	recNoVid := httptest.NewRecorder()
	server.ServeHTTP(recNoVid, reqNoVid)
	if recNoVid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("no-video status=%d, want 422", recNoVid.Code)
	}

	// 4. Concurrency semaphore fails closed with 503 + Retry-After when saturated.
	done := make(chan int, 1)
	go func() {
		slowReq := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec_slow/video.webm", nil)
		slowReq.AddCookie(cookie)
		slowReq.Header.Set("Sec-Fetch-Site", "same-origin")
		slowRec := httptest.NewRecorder()
		server.ServeHTTP(slowRec, slowReq)
		done <- slowRec.Code
	}()
	<-inFlight

	busyReq := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec_video/video.webm", nil)
	busyReq.AddCookie(cookie)
	busyReq.Header.Set("Sec-Fetch-Site", "same-origin")
	busyRec := httptest.NewRecorder()
	server.ServeHTTP(busyRec, busyReq)
	close(releaseInFlight)
	if slowStatus := <-done; slowStatus != http.StatusOK {
		t.Fatalf("in-flight export status=%d, want 200", slowStatus)
	}
	if busyRec.Code != http.StatusServiceUnavailable || busyRec.Header().Get("Retry-After") != "5" {
		t.Fatalf("busy export status=%d retry-after=%q, want 503 + Retry-After=5", busyRec.Code, busyRec.Header().Get("Retry-After"))
	}
}

type streamingStubRecordingService struct {
	stubRecordingService
	inspectFn func(context.Context, string, product.ActorRef, string) (product.Recording, int, error)
	streamFn  func(context.Context, string, product.ActorRef, string, func([]byte) error) error
}

func (s *streamingStubRecordingService) InspectRecording(ctx context.Context, tenantID string, actor product.ActorRef, recordingID string) (product.Recording, int, error) {
	return s.inspectFn(ctx, tenantID, actor, recordingID)
}

func (s *streamingStubRecordingService) StreamSegments(ctx context.Context, tenantID string, actor product.ActorRef, recordingID string, fn func([]byte) error) error {
	return s.streamFn(ctx, tenantID, actor, recordingID, fn)
}

func TestRecordingWebMStreamingMetadata304SkipsDecryptionAndAbortsOnMidStreamError(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	videoSeg := makeTestVP8RecordingSegment(t, now)
	var streamCalls atomic.Int32

	recSvc := &streamingStubRecordingService{
		inspectFn: func(_ context.Context, _ string, _ product.ActorRef, recordingID string) (product.Recording, int, error) {
			switch recordingID {
			case "rec_stream":
				return product.Recording{
					ID:        "rec_stream",
					State:     "available",
					Digest:    "sha256:" + strings.Repeat("a", 64),
					SizeBytes: int64(len(videoSeg)),
				}, 1, nil
			case "rec_abort":
				return product.Recording{
					ID:        "rec_abort",
					State:     "available",
					Digest:    "sha256:" + strings.Repeat("c", 64),
					SizeBytes: int64(len(videoSeg) * 2),
				}, 2, nil
			default:
				return product.Recording{}, 0, product.ErrNotFound
			}
		},
		streamFn: func(_ context.Context, _ string, _ product.ActorRef, recordingID string, fn func([]byte) error) error {
			streamCalls.Add(1)
			if recordingID == "rec_abort" {
				// Emit first valid segment (commits HTTP 200 + WebM header + first frame),
				// then simulate storage/decryption failure on the second segment.
				if err := fn(videoSeg); err != nil {
					return err
				}
				return errors.New("segment decryption failed mid-stream")
			}
			return fn(videoSeg)
		},
	}

	var tlsServer *httptest.Server
	// Placeholder server to discover TLS URL before constructing Server with matching PublicOrigin.
	var handler http.Handler
	tlsServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	defer tlsServer.Close()

	server, err := New(Options{
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        humanTestAuthenticator{tokens: map[string]string{"good-token": "tenant-a"}},
		Recordings:           recSvc,
		SessionEncryptionKey: bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:         tlsServer.URL,
		Clock:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	handler = server

	// Login against the real TLS server to obtain a valid session cookie.
	loginReq, _ := http.NewRequest(http.MethodPost, tlsServer.URL+"/web/session", nil)
	loginReq.Header.Set("Origin", tlsServer.URL)
	loginReq.Header.Set("Authorization", "Bearer good-token")
	loginResp, err := tlsServer.Client().Do(loginReq)
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}
	_ = loginResp.Body.Close()
	if (loginResp.StatusCode != http.StatusCreated && loginResp.StatusCode != http.StatusOK) || len(loginResp.Cookies()) == 0 {
		t.Fatalf("login status=%d cookies=%d", loginResp.StatusCode, len(loginResp.Cookies()))
	}
	var cookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == sessionCookieName {
			cookie = c
			break
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie from login")
	}

	// 1. Initial streaming export streams 1 time and returns ETag + revocable Cache-Control.
	req1, _ := http.NewRequest(http.MethodGet, tlsServer.URL+"/web/recordings/rec_stream/video.webm", nil)
	req1.AddCookie(cookie)
	req1.Header.Set("Sec-Fetch-Site", "same-origin")
	resp1, err := tlsServer.Client().Do(req1)
	if err != nil {
		t.Fatalf("GET video.webm failed: %v", err)
	}
	body1, err := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if err != nil || resp1.StatusCode != http.StatusOK || !bytes.HasPrefix(body1, []byte{0x1A, 0x45, 0xDF, 0xA3}) {
		t.Fatalf("initial stream status=%d len=%d err=%v", resp1.StatusCode, len(body1), err)
	}
	if streamCalls.Load() != 1 {
		t.Fatalf("streamCalls = %d; want 1", streamCalls.Load())
	}
	etag := resp1.Header.Get("ETag")
	if etag == "" || resp1.Header.Get("Cache-Control") != "private, no-cache, must-revalidate" {
		t.Fatalf("unexpected headers: etag=%q cc=%q", etag, resp1.Header.Get("Cache-Control"))
	}

	// 2. Conditional GET with RFC If-None-Match list & weak ETag returns 304 WITHOUT calling StreamSegments (zero decryption!).
	req2, _ := http.NewRequest(http.MethodGet, tlsServer.URL+"/web/recordings/rec_stream/video.webm", nil)
	req2.AddCookie(cookie)
	req2.Header.Set("Sec-Fetch-Site", "same-origin")
	req2.Header.Set("If-None-Match", `"other-tag", W/`+etag)
	resp2, err := tlsServer.Client().Do(req2)
	if err != nil {
		t.Fatalf("conditional GET failed: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotModified {
		t.Fatalf("conditional GET status=%d; want 304", resp2.StatusCode)
	}
	if streamCalls.Load() != 1 {
		t.Fatalf("304 triggered segment decryption: streamCalls=%d; want 1", streamCalls.Load())
	}

	// 3. Mid-stream failure after HTTP 200 MUST abort the HTTP transfer so client detects truncation
	//    and increment the abort counter.
	req3, _ := http.NewRequest(http.MethodGet, tlsServer.URL+"/web/recordings/rec_abort/video.webm", nil)
	req3.AddCookie(cookie)
	req3.Header.Set("Sec-Fetch-Site", "same-origin")
	resp3, err := tlsServer.Client().Do(req3)
	if err == nil {
		_, readErr := io.ReadAll(resp3.Body)
		_ = resp3.Body.Close()
		if readErr == nil {
			t.Fatal("client received clean EOF on mid-stream aborted WebM export; want transport/EOF error")
		}
	}
	if got := server.WebMExportAbortedCount(); got < 1 {
		t.Fatalf("WebMExportAbortedCount() = %d; want >= 1", got)
	}
}

func TestIfNoneMatchRespectsQuotedCommas(t *testing.T) {
	if !ifNoneMatchMatches([]string{`"x", W/"ok"`}, `"ok"`) {
		t.Fatal("expected weak tag list match")
	}
	if !ifNoneMatchMatches([]string{`*`}, `"ok"`) {
		t.Fatal("expected wildcard match")
	}
	if ifNoneMatchMatches([]string{`"bad"`}, `"ok"`) {
		t.Fatal("unexpected mismatch hit")
	}
	if ifNoneMatchMatches([]string{`"a,*,b"`}, `"ok"`) {
		t.Fatal("quoted comma opaque-tag falsely matched wildcard")
	}
	if ifNoneMatchMatches([]string{`"ok"junk`}, `"ok"`) {
		t.Fatal("malformed trailing suffix falsely matched")
	}
	if ifNoneMatchMatches([]string{`"x""ok"`}, `"ok"`) {
		t.Fatal("missing comma separator falsely matched")
	}
	if ifNoneMatchMatches([]string{`"ok", "bad"junk`}, `"ok"`) {
		t.Fatal("malformed list element falsely matched")
	}
	// F5-P3-01: RFC 9110 combined multi-header validation, standalone wildcard, and etagc character rules.
	if ifNoneMatchMatches([]string{`"ok"`, `"bad"junk`}, `"ok"`) {
		t.Fatal("multi-header with malformed second line falsely matched")
	}
	if ifNoneMatchMatches([]string{`"ok", "bad tag"`}, `"ok"`) {
		t.Fatal("opaque-tag containing illegal space (non-etagc) falsely matched")
	}
	if ifNoneMatchMatches([]string{`*`, `"ok"`}, `"ok"`) {
		t.Fatal("multi-header combining wildcard and entity-tag falsely matched")
	}
	if ifNoneMatchMatches([]string{"\"ok\", \"bad\x7ftag\""}, `"ok"`) {
		t.Fatal("opaque-tag containing DEL control byte falsely matched")
	}
	if ifNoneMatchMatches([]string{`w/"ok"`}, `"ok"`) {
		t.Fatal("lowercase weak prefix w/ falsely matched")
	}
	if !ifNoneMatchMatches([]string{`"x"`, `W/"ok"`}, `"ok"`) {
		t.Fatal("expected valid multi-header list to match")
	}
}

type singleSummaryCatalogSpy struct {
	product.CatalogStore
	record       product.RecordingRecord
	summaryCalls atomic.Int32
	pageCalls    atomic.Int32
}

func (s *singleSummaryCatalogSpy) GetRecordingSummary(_ context.Context, _ string, _ product.ActorRef, _ string) (product.RecordingRecord, int, error) {
	s.summaryCalls.Add(1)
	header := s.record
	header.Segments = nil
	return header, len(s.record.Segments), nil
}

func (s *singleSummaryCatalogSpy) ListRecordingSegmentsAfter(_ context.Context, _, _ string, afterSequence int64, limit int) ([]product.RecordingSegment, error) {
	s.pageCalls.Add(1)
	var out []product.RecordingSegment
	for _, seg := range s.record.Segments {
		if seg.Sequence > afterSequence {
			out = append(out, seg)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

type staticSegmentContentSpy struct {
	product.RecordingContentStore
	payloads map[string][]byte
	reads    atomic.Int32
}

func (c *staticSegmentContentSpy) ReadSegment(_ context.Context, _, _, _ string, _ int64, ref string) ([]byte, error) {
	c.reads.Add(1)
	return append([]byte(nil), c.payloads[ref]...), nil
}

type passthroughRedactor struct{}

func (passthroughRedactor) Redact(_ context.Context, in []byte) ([]byte, error) { return in, nil }

type humanTestAuthenticator struct {
	tokens map[string]string
}

func (a humanTestAuthenticator) Authenticate(_ context.Context, token string) (productapi.Principal, error) {
	tenant, ok := a.tokens[token]
	if !ok {
		return productapi.Principal{}, product.ErrForbidden
	}
	return productapi.Principal{
		TenantID: tenant,
		Actor:    product.ActorRef{Type: product.ActorHuman, ID: "actor-1"},
	}, nil
}

func TestRecordingWebMFullExportQueriesSummaryExactlyOnce(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	seg := makeTestVP8RecordingSegment(t, now)
	// Compute exact chained digest matching product.RecordingService verification.
	h := sha256.New()
	_, _ = h.Write([]byte(""))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(seg)
	segDigest := "sha256:" + hex.EncodeToString(h.Sum(nil))

	cat := &singleSummaryCatalogSpy{
		record: product.RecordingRecord{
			Recording: product.Recording{
				ID:        "rec-once",
				State:     "available",
				Digest:    segDigest,
				SizeBytes: int64(len(seg)),
			},
			TenantID:     "tenant-a",
			KeyReference: "key-1",
			Segments: []product.RecordingSegment{{
				Sequence:        1,
				ObjectReference: "obj-1",
				Digest:          segDigest,
				PreviousDigest:  "",
				SizeBytes:       int64(len(seg)),
			}},
		},
	}
	content := &staticSegmentContentSpy{payloads: map[string][]byte{"obj-1": seg}}
	recSvc, err := product.NewRecordingService(cat, content, passthroughRedactor{}, product.CryptoIDGenerator{}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewRecordingService: %v", err)
	}

	server, err := New(Options{
		ProductAPI:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		Authenticator:        humanTestAuthenticator{tokens: map[string]string{"good-token": "tenant-a"}},
		Recordings:           recSvc,
		SessionEncryptionKey: bytes.Repeat([]byte{0x42}, 32),
		PublicOrigin:         "https://product.example.test",
		Clock:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	cookie, _ := loginDevelopmentWebSession(t, server, "good-token")

	// Full export MUST call GetRecordingSummary exactly ONCE (never twice!).
	req := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec-once/video.webm", nil)
	req.AddCookie(cookie)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if cat.summaryCalls.Load() != 1 || cat.pageCalls.Load() != 1 || content.reads.Load() != 1 {
		t.Fatalf("calls summary=%d page=%d reads=%d; want 1, 1, 1", cat.summaryCalls.Load(), cat.pageCalls.Load(), content.reads.Load())
	}
	etag := rec.Header().Get("ETag")
	if !strings.HasPrefix(etag, `"webm-v5-`) {
		t.Fatalf("etag=%q; want v5 muxer prefix", etag)
	}

	// 304 calls GetRecordingSummary once more (total 2), zero page loads, zero content reads.
	req304 := httptest.NewRequest(http.MethodGet, "https://product.example.test/web/recordings/rec-once/video.webm", nil)
	req304.AddCookie(cookie)
	req304.Header.Set("Sec-Fetch-Site", "same-origin")
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	server.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("304 status=%d", rec304.Code)
	}
	if cat.summaryCalls.Load() != 2 || cat.pageCalls.Load() != 1 || content.reads.Load() != 1 {
		t.Fatalf("after 304 calls summary=%d page=%d reads=%d; want 2, 1, 1", cat.summaryCalls.Load(), cat.pageCalls.Load(), content.reads.Load())
	}
}
