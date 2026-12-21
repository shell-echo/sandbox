package router_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/warmpool"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type routerFakeFrameCapturer struct {
	mu sync.Mutex
	fn func(ctx context.Context, slotID, resourceKind string, req composable.DriverFrameCaptureRequest) (composable.DriverFrameCaptureResult, error)
}

func (f *routerFakeFrameCapturer) CaptureSlotFrame(ctx context.Context, slotID, resourceKind string, req composable.DriverFrameCaptureRequest) (composable.DriverFrameCaptureResult, error) {
	f.mu.Lock()
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, slotID, resourceKind, req)
	}
	if req.Format == composable.FrameFormatWebP {
		return composable.DriverFrameCaptureResult{
			Data:        []byte("RIFF\x16\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00\xff\x04\x00\xcf\x02\x00"),
			Format:      composable.FrameFormatWebP,
			ContentType: "image/webp",
			Surface:     composable.FrameSurfaceDesktopDisplay,
			Width:       1280,
			Height:      720,
		}, nil
	}
	return composable.DriverFrameCaptureResult{
		Data:        []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0},
		Format:      composable.FrameFormatPNG,
		ContentType: "image/png",
		Surface:     composable.FrameSurfaceDesktopDisplay,
		Width:       1280,
		Height:      720,
	}, nil
}

type routerFrameStubAllocator struct {
	mu  sync.Mutex
	seq int
}

func (a *routerFrameStubAllocator) Claim(_ context.Context, profile string, _ warmpool.TenantBinding) (warmpool.ClaimedSlot, error) {
	a.mu.Lock()
	a.seq++
	id := "slot-" + profile + "-" + string(rune('0'+a.seq))
	a.mu.Unlock()
	return warmpool.ClaimedSlot{ID: id, Profile: profile}, nil
}

func (a *routerFrameStubAllocator) Destroy(_ context.Context, _ string) error { return nil }

func setupFrameTestRouter(t *testing.T, capturer composable.SlotFrameCapturer) (*gonic.Engine, *time.Time, *sync.Mutex) {
	t.Helper()
	tBool := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetCoding:  {Enabled: &tBool},
			composable.PresetDesktop: {Enabled: &tBool},
			composable.PresetBrowser: {Enabled: &tBool},
			composable.PresetFull: {
				Enabled: &tBool,
				Env:     map[string]string{"FULL_ENABLE_X11": "1"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	var clkMu sync.Mutex
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	opts := []composable.ManagerOption{
		composable.WithRegistry(reg),
		composable.WithClock(func() time.Time {
			clkMu.Lock()
			defer clkMu.Unlock()
			return now
		}),
	}
	if capturer != nil {
		opts = append(opts, composable.WithSlotFrameCapturer(capturer))
	}
	mgr, err := composable.NewManager(&routerFrameStubAllocator{}, opts...)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	gin.SetMode(gin.TestMode)
	credJSON, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{"subject": "alice-full", "tenant_id": "tenant-a", "token_sha256": sha256Hex("tok-a-full"), "scopes": []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW}},
			{"subject": "alice-rw-only", "tenant_id": "tenant-a", "token_sha256": sha256Hex("tok-a-rw"), "scopes": []string{middleware.ScopeComposableRW}},
			{"subject": "bob-full", "tenant_id": "tenant-b", "token_sha256": sha256Hex("tok-b-full"), "scopes": []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW}},
		},
	})
	auth, err := middleware.ParseLocalAuthenticator(credJSON)
	if err != nil {
		t.Fatalf("ParseLocalAuthenticator: %v", err)
	}

	engine := gonic.New()
	engine.Use(middleware.RequireLocalAuth(auth))
	engine.Use(middleware.Response(false))
	router.InitWithComposable(engine, nil, &router.ComposableDeps{Manager: mgr})
	return engine, &now, &clkMu
}

func TestComposableFrameHTTP_EndToEndAndSecurity(t *testing.T) {
	capturer := &routerFakeFrameCapturer{}
	engine, nowPtr, clkMu := setupFrameTestRouter(t, capturer)

	// 1. Capabilities endpoint must expose honest observation_features.
	capReq := httptest.NewRequest(http.MethodGet, "/composable/capabilities", nil)
	capReq.Header.Set("Authorization", "Bearer tok-a-full")
	capRec := httptest.NewRecorder()
	engine.ServeHTTP(capRec, capReq)
	if capRec.Code != http.StatusOK {
		t.Fatalf("GET /composable/capabilities status = %d body = %s", capRec.Code, capRec.Body.String())
	}
	var capEnv struct {
		Data []struct {
			ID                  string                         `json:"id"`
			ObservationFeatures composable.ObservationFeatures `json:"observation_features"`
		} `json:"data"`
	}
	if err := json.Unmarshal(capRec.Body.Bytes(), &capEnv); err != nil {
		t.Fatalf("decode capabilities: %v", err)
	}
	obsByID := map[string]composable.ObservationFeatures{}
	for _, c := range capEnv.Data {
		obsByID[c.ID] = c.ObservationFeatures
	}
	if obsByID["coding"].FrameCapture {
		t.Fatalf("coding must advertise frame_capture=false")
	}
	if !obsByID["desktop"].FrameCapture || !obsByID["browser"].FrameCapture || !obsByID["full"].FrameCapture {
		t.Fatalf("expected desktop/browser/full frame_capture=true, got %+v", obsByID)
	}

	// 2. Create workspace with coding + desktop slots and verify slot_generation is exposed.
	createReq := httptest.NewRequest(http.MethodPost, "/composable/workspaces", bytes.NewBufferString(`{"id":"ws-http-frame","capabilities":["coding","desktop"]}`))
	createReq.Header.Set("Authorization", "Bearer tok-a-full")
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	engine.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusOK {
		t.Fatalf("create workspace status = %d body = %s", createRec.Code, createRec.Body.String())
	}
	var wsEnv struct {
		Data struct {
			ID         string `json:"id"`
			Generation uint64 `json:"generation"`
			Slots      []struct {
				Capability     string `json:"capability"`
				SlotGeneration uint64 `json:"slot_generation"`
			} `json:"slots"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &wsEnv); err != nil {
		t.Fatalf("decode workspace: %v", err)
	}
	var deskSlotGen uint64
	for _, s := range wsEnv.Data.Slots {
		if s.Capability == "desktop" {
			deskSlotGen = s.SlotGeneration
		}
	}
	if deskSlotGen == 0 {
		t.Fatalf("expected non-zero slot_generation in workspace DTO, got %+v", wsEnv.Data.Slots)
	}

	// 3. Unauthenticated -> 401.
	unauthRec := httptest.NewRecorder()
	engine.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", unauthRec.Code)
	}

	// 4. Missing composable:read scope -> 403.
	noReadReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame", nil)
	noReadReq.Header.Set("Authorization", "Bearer tok-a-rw")
	noReadRec := httptest.NewRecorder()
	engine.ServeHTTP(noReadRec, noReadReq)
	if noReadRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without composable:read scope, got %d", noReadRec.Code)
	}

	// 5. Cross-tenant IDOR -> 404.
	idorReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame", nil)
	idorReq.Header.Set("Authorization", "Bearer tok-b-full")
	idorRec := httptest.NewRecorder()
	engine.ServeHTTP(idorRec, idorReq)
	if idorRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant IDOR, got %d", idorRec.Code)
	}

	// 6. Non-graphical coding slot -> 422.
	codingReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/coding/frame", nil)
	codingReq.Header.Set("Authorization", "Bearer tok-a-full")
	codingRec := httptest.NewRecorder()
	engine.ServeHTTP(codingRec, codingReq)
	if codingRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on coding slot, got %d body=%s", codingRec.Code, codingRec.Body.String())
	}

	// 7. Unknown query parameter & oversized max_width -> 400.
	badQueryReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame?unknown=1", nil)
	badQueryReq.Header.Set("Authorization", "Bearer tok-a-full")
	badQueryRec := httptest.NewRecorder()
	engine.ServeHTTP(badQueryRec, badQueryReq)
	if badQueryRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown query param, got %d", badQueryRec.Code)
	}
	wideReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame?max_width=4096", nil)
	wideReq.Header.Set("Authorization", "Bearer tok-a-full")
	wideRec := httptest.NewRecorder()
	engine.ServeHTTP(wideRec, wideReq)
	if wideRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on max_width=4096, got %d", wideRec.Code)
	}

	// 8. Generation mismatch -> 409 Conflict.
	staleReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame?expected_generation=999", nil)
	staleReq.Header.Set("Authorization", "Bearer tok-a-full")
	staleRec := httptest.NewRecorder()
	engine.ServeHTTP(staleRec, staleReq)
	if staleRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale generation, got %d", staleRec.Code)
	}

	// 9. Happy path PNG capture -> 200 OK with required headers & raw binary PNG.
	okReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame?expected_generation=1&max_width=1280", nil)
	okReq.Header.Set("Authorization", "Bearer tok-a-full")
	okRec := httptest.NewRecorder()
	engine.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d body=%s", okRec.Code, okRec.Body.String())
	}
	if ct := okRec.Header().Get("Content-Type"); ct != "image/png" {
		t.Fatalf("unexpected Content-Type %q", ct)
	}
	if cc := okRec.Header().Get("Cache-Control"); cc != "no-store, private" {
		t.Fatalf("unexpected Cache-Control %q", cc)
	}
	if okRec.Header().Get("X-Sandbox-Generation") != "1" ||
		okRec.Header().Get("X-Sandbox-Frame-Seq") != "1" ||
		okRec.Header().Get("X-Sandbox-Captured-At") == "" ||
		okRec.Header().Get("ETag") == "" {
		t.Fatalf("missing required frame response headers: %+v", okRec.Header())
	}
	if !bytes.HasPrefix(okRec.Body.Bytes(), []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("expected raw PNG binary body, got %x", okRec.Body.Bytes())
	}
	etag1 := okRec.Header().Get("ETag")

	// 10. Immediate repeat within rate limit -> 429 with Retry-After.
	rlReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame", nil)
	rlReq.Header.Set("Authorization", "Bearer tok-a-full")
	rlRec := httptest.NewRecorder()
	engine.ServeHTTP(rlRec, rlReq)
	if rlRec.Code != http.StatusTooManyRequests || rlRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 + Retry-After, got status=%d headers=%+v", rlRec.Code, rlRec.Header())
	}

	// 11. Advance clock and send If-None-Match -> 304 Not Modified with empty body.
	clkMu.Lock()
	*nowPtr = nowPtr.Add(1 * time.Second)
	clkMu.Unlock()
	nmReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame", nil)
	nmReq.Header.Set("Authorization", "Bearer tok-a-full")
	nmReq.Header.Set("If-None-Match", etag1)
	nmRec := httptest.NewRecorder()
	engine.ServeHTTP(nmRec, nmReq)
	if nmRec.Code != http.StatusNotModified || nmRec.Body.Len() != 0 {
		t.Fatalf("expected 304 empty body, got status=%d len=%d", nmRec.Code, nmRec.Body.Len())
	}
	if nmRec.Header().Get("X-Sandbox-Frame-Seq") != "2" {
		t.Fatalf("expected seq=2 on 304, got %q", nmRec.Header().Get("X-Sandbox-Frame-Seq"))
	}

	// 12. Advance clock and negotiate WebP via Accept header -> 200 image/webp.
	clkMu.Lock()
	*nowPtr = nowPtr.Add(1 * time.Second)
	clkMu.Unlock()
	webpReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame", nil)
	webpReq.Header.Set("Authorization", "Bearer tok-a-full")
	webpReq.Header.Set("Accept", "image/webp")
	webpRec := httptest.NewRecorder()
	engine.ServeHTTP(webpRec, webpReq)
	if webpRec.Code != http.StatusOK || webpRec.Header().Get("Content-Type") != "image/webp" {
		t.Fatalf("expected 200 image/webp, got status=%d ct=%q", webpRec.Code, webpRec.Header().Get("Content-Type"))
	}
	if !strings.HasPrefix(webpRec.Body.String(), "RIFF") {
		t.Fatalf("expected raw WebP binary body")
	}

	// 13. Surface unavailable -> 503.
	clkMu.Lock()
	*nowPtr = nowPtr.Add(1 * time.Second)
	clkMu.Unlock()
	capturer.mu.Lock()
	capturer.fn = func(context.Context, string, string, composable.DriverFrameCaptureRequest) (composable.DriverFrameCaptureResult, error) {
		return composable.DriverFrameCaptureResult{}, composable.ErrFrameSurfaceUnavailable
	}
	capturer.mu.Unlock()
	unavailReq := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-http-frame/slots/desktop/frame", nil)
	unavailReq.Header.Set("Authorization", "Bearer tok-a-full")
	unavailRec := httptest.NewRecorder()
	engine.ServeHTTP(unavailRec, unavailReq)
	if unavailRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when surface unavailable, got %d", unavailRec.Code)
	}
}

func TestComposableFrameHTTP_UnsupportedDriverReturns501(t *testing.T) {
	engine, _, _ := setupFrameTestRouter(t, nil)

	createReq := httptest.NewRequest(http.MethodPost, "/composable/workspaces", bytes.NewBufferString(`{"id":"ws-no-cap","capabilities":["desktop"]}`))
	createReq.Header.Set("Authorization", "Bearer tok-a-full")
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	engine.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusOK {
		t.Fatalf("create workspace: %d %s", createRec.Code, createRec.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/composable/workspaces/ws-no-cap/slots/desktop/frame", nil)
	req.Header.Set("Authorization", "Bearer tok-a-full")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 without SlotFrameCapturer, got %d body=%s", rec.Code, rec.Body.String())
	}
}
