package router_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/recording"
	"github.com/shell-echo/sandbox/internal/recordingwebm"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
)

type testRecIVFStream struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	closed atomic.Bool
}

func newTestRecIVFStream(w, h, fps int) *testRecIVFStream {
	pr, pw := io.Pipe()
	st := &testRecIVFStream{r: pr, w: pw}
	go func() {
		defer func() { _ = pw.Close() }()
		hdr := make([]byte, 32)
		copy(hdr[0:4], "DKIF")
		binary.LittleEndian.PutUint16(hdr[6:8], 32)
		copy(hdr[8:12], "VP80")
		binary.LittleEndian.PutUint16(hdr[12:14], uint16(w))
		binary.LittleEndian.PutUint16(hdr[14:16], uint16(h))
		binary.LittleEndian.PutUint32(hdr[16:20], uint32(fps))
		binary.LittleEndian.PutUint32(hdr[20:24], 1)
		if _, err := pw.Write(hdr); err != nil {
			return
		}
		kfEvery := max(1, fps*2)
		for i := 0; !st.closed.Load(); i++ {
			var payload []byte
			if i%kfEvery == 0 {
				payload = make([]byte, 96)
				payload[0] = 0x10
				payload[3], payload[4], payload[5] = 0x9d, 0x01, 0x2a
				binary.LittleEndian.PutUint16(payload[6:8], uint16(w&0x3fff))
				binary.LittleEndian.PutUint16(payload[8:10], uint16(h&0x3fff))
			} else {
				payload = make([]byte, 48)
				payload[0] = 0x11
			}
			fh := make([]byte, 12+len(payload))
			binary.LittleEndian.PutUint32(fh[0:4], uint32(len(payload)))
			binary.LittleEndian.PutUint64(fh[4:12], uint64(i))
			copy(fh[12:], payload)
			if _, err := pw.Write(fh); err != nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return st
}

func (s *testRecIVFStream) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *testRecIVFStream) Close() error {
	s.closed.Store(true)
	_ = s.w.Close()
	return s.r.Close()
}

type testRecSource struct{}

func (testRecSource) OpenRecordingVideoStream(_ context.Context, _, _ string, opts composable.SlotRecordingVideoOptions) (composable.SlotVideoStream, error) {
	return newTestRecIVFStream(opts.Width, opts.Height, opts.MaxFPS), nil
}

type testRecVerifier struct {
	mgr *composable.Manager
}

func (v *testRecVerifier) VerifyRecordingSlot(_ context.Context, tenantID, workspaceID string, expectedWSGen uint64, capID composable.Capability, expectedSlotGen uint64) (recording.SlotBinding, error) {
	ws, err := v.mgr.SnapshotForTenant(tenantID, workspaceID)
	if err != nil || ws.State != composable.WorkspaceReady {
		return recording.SlotBinding{}, recording.ErrSlotUnavailable
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return recording.SlotBinding{}, recording.ErrStaleGeneration
	}
	slot, ok := ws.Slots[capID]
	if !ok || slot.State != composable.SlotReady {
		return recording.SlotBinding{}, recording.ErrSlotUnavailable
	}
	if expectedSlotGen != 0 && slot.SlotGeneration != expectedSlotGen {
		return recording.SlotBinding{}, recording.ErrStaleGeneration
	}
	spec, err := v.mgr.Registry().GetEnabled(string(capID))
	if err != nil {
		return recording.SlotBinding{}, recording.ErrSlotUnavailable
	}
	supportsDesktop := false
	for _, s := range composable.DeclaredFrameSurfaces(spec) {
		if s == composable.FrameSurfaceDesktopDisplay {
			supportsDesktop = true
		}
	}
	return recording.SlotBinding{
		TenantID:            ws.TenantID,
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		Capability:          capID,
		SlotID:              slot.SlotID,
		ResourceKind:        slot.ResourceKind,
		SlotGeneration:      slot.SlotGeneration,
		Display:             ":99",
		SupportsDesktop:     supportsDesktop,
	}, nil
}

func (v *testRecVerifier) PinSlot(slotID string) func() { return v.mgr.PinSlot(slotID) }
func (v *testRecVerifier) TouchSlotActivity(t, w string, c composable.Capability) {
	v.mgr.TouchSlotActivity(t, w, c)
}

type fakeSlotAlloc struct {
	mu  sync.Mutex
	seq int
}

func (a *fakeSlotAlloc) Allocate(_ context.Context, req composable.AllocationRequest) (composable.AllocationResult, error) {
	a.mu.Lock()
	a.seq++
	id := fmt.Sprintf("slot-%s-%d", req.Spec.ID, a.seq)
	a.mu.Unlock()
	return composable.AllocationResult{SlotID: id, ResourceKind: "composable-slot"}, nil
}

func (a *fakeSlotAlloc) DestroySlot(context.Context, string, composable.DestroySlotRequest) error {
	return nil
}

func setupRecordingRouterTest(t *testing.T) (*gonic.Engine, *composable.Manager, *recording.Service, string, string, string) {
	t.Helper()
	tTrue := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"coding":  {Enabled: &tTrue},
			"browser": {Enabled: &tTrue},
			"desktop": {Enabled: &tTrue},
			"full": {
				Enabled: &tTrue,
				Env:     map[string]string{"FULL_ENABLE_X11": "1", "FULL_ENABLE_CDP": "1"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile registry: %v", err)
	}
	recStore, err := recording.OpenLocalStore(filepath.Join(t.TempDir(), "recordings"))
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}
	t.Cleanup(func() { _ = recStore.Close() })

	pol := recording.DefaultPolicy()
	pol.Enabled = true
	verifier := &testRecVerifier{}
	recSvc, err := recording.NewService(recording.ServiceConfig{
		Policy:   pol,
		Source:   testRecSource{},
		Store:    recStore,
		Verifier: verifier,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(func() { _ = recSvc.Close(context.Background()) })

	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithRichAllocator(&fakeSlotAlloc{}),
		composable.WithRecordingFeatures(recSvc.FeatureFlags()),
		composable.WithSlotActivityProbe(recSvc.HasActiveSlot),
		composable.WithOnSlotRevoke(recSvc.RevokeSlot),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	verifier.mgr = mgr

	tokA := "tok-tenant-a-rw-0123456789abcdef"
	tokARead := "tok-tenant-a-rd-0123456789abcdef"
	tokB := "tok-tenant-b-rw-0123456789abcdef"
	shaHex := func(tok string) string {
		s := sha256.Sum256([]byte(tok))
		return hex.EncodeToString(s[:])
	}
	authFile := filepath.Join(t.TempDir(), "local-auth.json")
	authJSON, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{"subject": "alice", "tenant_id": "tenant-a", "token_sha256": shaHex(tokA), "scopes": []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW}},
			{"subject": "alice-ro", "tenant_id": "tenant-a", "token_sha256": shaHex(tokARead), "scopes": []string{middleware.ScopeComposableRd}},
			{"subject": "bob", "tenant_id": "tenant-b", "token_sha256": shaHex(tokB), "scopes": []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW}},
		},
	})
	if err := os.WriteFile(authFile, authJSON, 0o600); err != nil {
		t.Fatalf("write auth file: %v", err)
	}
	auth, err := middleware.LoadLocalAuthenticator(authFile)
	if err != nil {
		t.Fatalf("LoadLocalAuthenticator: %v", err)
	}

	engine := gonic.New()
	engine.Use(middleware.RequireLocalAuth(auth))
	engine.Use(middleware.Response(true))
	router.InitWithComposable(engine, nil, &router.ComposableDeps{
		Manager:    mgr,
		Recordings: recSvc,
	})
	return engine, mgr, recSvc, tokA, tokARead, tokB
}

func doRecHTTP(engine *gonic.Engine, method, path, token string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

func TestComposableRecordingHTTPRangeIdempotencyAndIsolation(t *testing.T) {
	engine, mgr, _, tokA, tokARead, tokB := setupRecordingRouterTest(t)

	// 1. Capability discovery honesty: full has recording=true + recording_profiles; coding & browser have recording=false.
	capResp := doRecHTTP(engine, http.MethodGet, "/composable/capabilities", tokA, nil, nil)
	if capResp.Code != http.StatusOK {
		t.Fatalf("GET /composable/capabilities: status=%d body=%s", capResp.Code, capResp.Body.String())
	}
	var capEnv struct {
		Data []struct {
			ID                  string                         `json:"id"`
			ObservationFeatures composable.ObservationFeatures `json:"observation_features"`
		} `json:"data"`
	}
	if err := json.Unmarshal(capResp.Body.Bytes(), &capEnv); err != nil {
		t.Fatalf("unmarshal capabilities: %v", err)
	}
	foundFull := false
	for _, c := range capEnv.Data {
		switch c.ID {
		case "full":
			foundFull = true
			if !c.ObservationFeatures.Recording || len(c.ObservationFeatures.RecordingProfiles) != 1 {
				t.Fatalf("expected full recording=true with 1 profile, got %+v", c.ObservationFeatures)
			}
			p := c.ObservationFeatures.RecordingProfiles[0]
			if p.ID != "webm-vp8" || !p.Seekable || !p.RangeRequests || p.MimeType != "video/webm" || p.Codec != "vp8" {
				t.Fatalf("unexpected recording profile: %+v", p)
			}
		case "coding", "browser":
			if c.ObservationFeatures.Recording || len(c.ObservationFeatures.RecordingProfiles) != 0 {
				t.Fatalf("expected %s recording=false, got %+v", c.ID, c.ObservationFeatures)
			}
		}
	}
	if !foundFull {
		t.Fatal("missing full capability in discovery")
	}

	// 2. Create workspace with full & coding slots.
	ws, err := mgr.CreateWorkspace(context.Background(), composable.WorkspaceSpec{
		ID:           "ws-rec-1",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityCoding, composable.CapabilityFull},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	// Read-only token rejected with 403 on create.
	if resp := doRecHTTP(engine, http.MethodPost, "/composable/workspaces/ws-rec-1/slots/full/recordings", tokARead, []byte(`{}`), nil); resp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only token, got %d", resp.Code)
	}

	// Non-desktop slot (coding) rejected with 422.
	if resp := doRecHTTP(engine, http.MethodPost, "/composable/workspaces/ws-rec-1/slots/coding/recordings", tokA, []byte(`{}`), nil); resp.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for coding slot, got %d body=%s", resp.Code, resp.Body.String())
	}

	// Unknown JSON field or case-alias duplicate rejected with 400 (P2-02).
	if resp := doRecHTTP(engine, http.MethodPost, "/composable/workspaces/ws-rec-1/slots/full/recordings", tokA, []byte(`{"bogus":1}`), nil); resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d", resp.Code)
	}
	if resp := doRecHTTP(engine, http.MethodPost, "/composable/workspaces/ws-rec-1/slots/full/recordings", tokA, []byte(`{"expected_slot_generation":7,"EXPECTED_SLOT_GENERATION":null}`), nil); resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for case-alias duplicate generation field, got %d", resp.Code)
	}

	// Stale generation rejected with 409.
	if resp := doRecHTTP(engine, http.MethodPost, "/composable/workspaces/ws-rec-1/slots/full/recordings", tokA, []byte(`{"expected_workspace_generation":999}`), nil); resp.Code != http.StatusConflict {
		t.Fatalf("expected 409 for stale generation, got %d body=%s", resp.Code, resp.Body.String())
	}

	// 3. Create recording with Idempotency-Key -> 202 Accepted + Location.
	createBody := fmt.Sprintf(`{"expected_workspace_generation":%d,"expected_slot_generation":%d,"fps":15}`, ws.Generation, ws.Slots[composable.CapabilityFull].SlotGeneration)
	createResp := doRecHTTP(engine, http.MethodPost, "/composable/workspaces/ws-rec-1/slots/full/recordings", tokA, []byte(createBody), map[string]string{
		"Idempotency-Key": "req-key-001",
	})
	if createResp.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d body=%s", createResp.Code, createResp.Body.String())
	}
	var createEnv struct {
		Data struct {
			RecordingID string `json:"recording_id"`
			State       string `json:"state"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createResp.Body.Bytes(), &createEnv); err != nil {
		t.Fatalf("unmarshal create response: %v", err)
	}
	recID := createEnv.Data.RecordingID
	if createResp.Header().Get("Location") != "/composable/recordings/"+recID {
		t.Fatalf("unexpected Location header: %q", createResp.Header().Get("Location"))
	}

	// Idempotent replay with same key & params returns same recording_id.
	replayResp := doRecHTTP(engine, http.MethodPost, "/composable/workspaces/ws-rec-1/slots/full/recordings", tokA, []byte(createBody), map[string]string{
		"Idempotency-Key": "req-key-001",
	})
	if replayResp.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on replay, got %d", replayResp.Code)
	}
	// Conflict on same key with different params -> 409.
	conflictResp := doRecHTTP(engine, http.MethodPost, "/composable/workspaces/ws-rec-1/slots/full/recordings", tokA, []byte(`{"fps":20}`), map[string]string{
		"Idempotency-Key": "req-key-001",
	})
	if conflictResp.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency conflict, got %d body=%s", conflictResp.Code, conflictResp.Body.String())
	}

	// Video read before ready returns 409 recording_not_ready; cross-tenant returns 404.
	notReadyResp := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokA, nil, nil)
	if notReadyResp.Code != http.StatusConflict || !strings.Contains(notReadyResp.Body.String(), "recording_not_ready") {
		t.Fatalf("expected 409 recording_not_ready, got %d body=%s", notReadyResp.Code, notReadyResp.Body.String())
	}
	crossResp := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokB, nil, nil)
	if crossResp.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant video read, got %d", crossResp.Code)
	}

	// Wait for media clock to advance >= 1000ms.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		clkResp := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/clock", tokARead, nil, nil)
		if clkResp.Code == http.StatusOK {
			var clkEnv struct {
				Data recording.ClockSample `json:"data"`
			}
			_ = json.Unmarshal(clkResp.Body.Bytes(), &clkEnv)
			if clkEnv.Data.MediaTimeMS >= 1000 && clkEnv.Data.ClockID != "" {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 4. Finalize and wait until ready.
	finResp := doRecHTTP(engine, http.MethodPost, "/composable/recordings/"+recID+"/finalize", tokA, nil, nil)
	if finResp.Code != http.StatusAccepted && finResp.Code != http.StatusOK {
		t.Fatalf("expected 202 or 200 on finalize, got %d body=%s", finResp.Code, finResp.Body.String())
	}

	var readyETag string
	var readySize int64
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		getResp := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID, tokARead, nil, nil)
		if getResp.Code == http.StatusOK {
			var getEnv struct {
				Data struct {
					State    string               `json:"state"`
					Playable bool                 `json:"playable"`
					ETag     string               `json:"etag"`
					Media    *recording.MediaInfo `json:"media"`
				} `json:"data"`
			}
			_ = json.Unmarshal(getResp.Body.Bytes(), &getEnv)
			if getEnv.Data.State == "ready" && getEnv.Data.Playable && getEnv.Data.Media != nil {
				readyETag = getEnv.Data.ETag
				readySize = getEnv.Data.Media.SizeBytes
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if readySize <= 0 || readyETag == "" {
		t.Fatalf("recording did not reach ready state cleanly")
	}

	// 5. Full GET + verify headers + verify Seekable WebM.
	fullResp := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokARead, nil, nil)
	if fullResp.Code != http.StatusOK {
		t.Fatalf("GET /video: status=%d", fullResp.Code)
	}
	if fullResp.Header().Get("Content-Type") != "video/webm" ||
		fullResp.Header().Get("Accept-Ranges") != "bytes" ||
		fullResp.Header().Get("Cache-Control") != "private, no-store" ||
		fullResp.Header().Get("X-Content-Type-Options") != "nosniff" ||
		fullResp.Header().Get("Content-Encoding") != "" ||
		fullResp.Header().Get("ETag") != readyETag {
		t.Fatalf("unexpected /video headers: %+v", fullResp.Header())
	}
	fullBytes := fullResp.Body.Bytes()
	if int64(len(fullBytes)) != readySize {
		t.Fatalf("full bytes len %d != readySize %d", len(fullBytes), readySize)
	}
	if _, err := recordingwebm.VerifySeekableWebM(bytes.NewReader(fullBytes), int64(len(fullBytes))); err != nil {
		t.Fatalf("VerifySeekableWebM on HTTP /video body failed: %v", err)
	}

	// 6. HEAD /video (RFC 9110 §14.2: HEAD ignores Range and returns 200 with full Content-Length)
	headResp := doRecHTTP(engine, http.MethodHead, "/composable/recordings/"+recID+"/video", tokARead, nil, map[string]string{"Range": "bytes=0-10"})
	if headResp.Code != http.StatusOK || headResp.Body.Len() != 0 || headResp.Header().Get("Accept-Ranges") != "bytes" || headResp.Header().Get("Content-Length") != strconv.FormatInt(readySize, 10) {
		t.Fatalf("HEAD /video unexpected: status=%d len=%d hdr=%+v", headResp.Code, headResp.Body.Len(), headResp.Header())
	}

	// 7. Range: bytes=0-
	r0 := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokARead, nil, map[string]string{"Range": "bytes=0-"})
	if r0.Code != http.StatusPartialContent || !bytes.Equal(r0.Body.Bytes(), fullBytes) || r0.Header().Get("Content-Range") != fmt.Sprintf("bytes 0-%d/%d", readySize-1, readySize) {
		t.Fatalf("Range bytes=0- failed: status=%d cr=%q", r0.Code, r0.Header().Get("Content-Range"))
	}

	// 8. Range: bytes=64-191 + matching If-Range
	rMid := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokARead, nil, map[string]string{
		"Range":    "bytes=64-191",
		"If-Range": readyETag,
	})
	if rMid.Code != http.StatusPartialContent || !bytes.Equal(rMid.Body.Bytes(), fullBytes[64:192]) || rMid.Header().Get("Content-Range") != fmt.Sprintf("bytes 64-191/%d", readySize) {
		t.Fatalf("Range bytes=64-191 failed: status=%d len=%d cr=%q", rMid.Code, rMid.Body.Len(), rMid.Header().Get("Content-Range"))
	}

	// 9. Suffix Range: bytes=-64
	rTail := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokARead, nil, map[string]string{"Range": "bytes=-64"})
	if rTail.Code != http.StatusPartialContent || !bytes.Equal(rTail.Body.Bytes(), fullBytes[readySize-64:]) {
		t.Fatalf("Range bytes=-64 failed: status=%d len=%d", rTail.Code, rTail.Body.Len())
	}

	// 10. If-Range mismatch -> 200 OK full video
	rMismatch := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokARead, nil, map[string]string{
		"Range":    "bytes=0-15",
		"If-Range": `"different-etag"`,
	})
	if rMismatch.Code != http.StatusOK || !bytes.Equal(rMismatch.Body.Bytes(), fullBytes) {
		t.Fatalf("If-Range mismatch expected 200 full video, got %d len=%d", rMismatch.Code, rMismatch.Body.Len())
	}

	// 11. Unsatisfiable / malformed / multi-range -> 416 with Content-Range: bytes */<total>
	for _, badRange := range []string{"bytes=99999999-", "bytes=200-100", "bytes=-0", "bytes=0-10, 20-30", "bytes=+0-10", "bytes=0- 10"} {
		r416 := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokARead, nil, map[string]string{"Range": badRange})
		if r416.Code != http.StatusRequestedRangeNotSatisfiable || r416.Header().Get("Content-Range") != fmt.Sprintf("bytes */%d", readySize) {
			t.Fatalf("Range %q expected 416, got %d cr=%q", badRange, r416.Code, r416.Header().Get("Content-Range"))
		}
	}
	// RFC 9110 §14.1.2: case-insensitive bytes= unit & huge last-pos clamped to size-1.
	rClamp := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokARead, nil, map[string]string{"Range": "BYTES=0-999999999999999999999999999"})
	if rClamp.Code != http.StatusPartialContent || !bytes.Equal(rClamp.Body.Bytes(), fullBytes) || rClamp.Header().Get("Content-Range") != fmt.Sprintf("bytes 0-%d/%d", readySize-1, readySize) {
		t.Fatalf("Range BYTES=0-<huge> failed: status=%d cr=%q", rClamp.Code, rClamp.Header().Get("Content-Range"))
	}
	// Multiple Range headers -> 416 fail-closed.
	reqMultiRange := httptest.NewRequest(http.MethodGet, "/composable/recordings/"+recID+"/video", nil)
	reqMultiRange.Header.Set("Authorization", "Bearer "+tokARead)
	reqMultiRange.Header.Add("Range", "bytes=0-10")
	reqMultiRange.Header.Add("Range", "bytes=20-30")
	recMultiRange := httptest.NewRecorder()
	engine.ServeHTTP(recMultiRange, reqMultiRange)
	if recMultiRange.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("multiple Range headers expected 416, got %d", recMultiRange.Code)
	}
	// Multiple Idempotency-Key headers -> 400 fail-closed.
	reqMultiIdem := httptest.NewRequest(http.MethodPost, "/composable/workspaces/ws-rec-1/slots/full/recordings", bytes.NewReader([]byte(`{}`)))
	reqMultiIdem.Header.Set("Authorization", "Bearer "+tokA)
	reqMultiIdem.Header.Set("Content-Type", "application/json")
	reqMultiIdem.Header.Add("Idempotency-Key", "k1")
	reqMultiIdem.Header.Add("Idempotency-Key", "k2")
	recMultiIdem := httptest.NewRecorder()
	engine.ServeHTTP(recMultiIdem, reqMultiIdem)
	if recMultiIdem.Code != http.StatusBadRequest {
		t.Fatalf("multiple Idempotency-Key headers expected 400, got %d", recMultiIdem.Code)
	}

	// 12. DELETE revokes access immediately & is idempotent; cross-tenant DELETE returns 404.
	if resp := doRecHTTP(engine, http.MethodDelete, "/composable/recordings/"+recID, tokB, nil, nil); resp.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant DELETE, got %d", resp.Code)
	}
	if resp := doRecHTTP(engine, http.MethodDelete, "/composable/recordings/"+recID, tokA, nil, nil); resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d body=%s", resp.Code, resp.Body.String())
	}
	if resp := doRecHTTP(engine, http.MethodDelete, "/composable/recordings/"+recID, tokA, nil, nil); resp.Code != http.StatusOK {
		t.Fatalf("expected idempotent 200 on second DELETE, got %d", resp.Code)
	}
	if resp := doRecHTTP(engine, http.MethodGet, "/composable/recordings/"+recID+"/video", tokA, nil, nil); resp.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on /video after DELETE, got %d", resp.Code)
	}
}
