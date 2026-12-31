package router

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/gateway"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

type stubRichAllocator struct{}

func (stubRichAllocator) Allocate(_ context.Context, req composable.AllocationRequest) (composable.AllocationResult, error) {
	return composable.AllocationResult{SlotID: req.SlotID}, nil
}

func (stubRichAllocator) DestroySlot(_ context.Context, _ string, _ composable.DestroySlotRequest) error {
	return nil
}

func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func boolP(v bool) *bool { return &v }

func TestComposableRouterStrictDTOsCrossTenantIsolationAndGrants(t *testing.T) {
	gin.SetMode(gin.TestMode)

	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetVSCode: {Enabled: boolP(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	mgr, err := composable.NewManager(nil, composable.WithRegistry(reg), composable.WithRichAllocator(stubRichAllocator{}))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	grantStore := gateway.NewGrantStore("localhost", 8085, 0, 0, nil)
	grantAuth := struct {
		*gateway.GrantStore
	}{grantStore}
	_ = grantAuth

	// Wrap GrantStore to satisfy ComposableGrantAuthority cleanly.
	grants := &grantStoreAdapter{store: grantStore}

	tokenA := "token-tenant-a-secret"
	tokenB := "token-tenant-b-secret"
	credJSON, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{
				"subject":      "alice",
				"tenant_id":    "tenant-a",
				"token_sha256": shaHex(tokenA),
				"scopes":       []string{middleware.ScopeInstancesAdmin, middleware.ScopeComposableRd, middleware.ScopeComposableRW, middleware.ScopeComposableGrt},
			},
			{
				"subject":      "bob",
				"tenant_id":    "tenant-b",
				"token_sha256": shaHex(tokenB),
				"scopes":       []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW, middleware.ScopeComposableGrt},
			},
		},
	})
	auth, err := middleware.ParseLocalAuthenticator(credJSON)
	if err != nil {
		t.Fatalf("ParseLocalAuthenticator: %v", err)
	}

	instSvc, err := instance.NewService(memory.NewRepository(), fake.NewDriver())
	if err != nil {
		t.Fatalf("instance.NewService: %v", err)
	}
	engine := gonic.New()
	engine.Use(middleware.RequireLocalAuth(auth))
	engine.Use(middleware.Response(false))
	InitWithComposable(engine, instSvc, &ComposableDeps{Manager: mgr, Grants: grants})

	doReq := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. Capabilities discovery returns ONLY enabled capabilities (coding + vscode, NOT jupyter).
	rec := doReq(http.MethodGet, "/composable/capabilities", tokenA, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"vscode"`) || strings.Contains(rec.Body.String(), `"jupyter"`) {
		t.Fatalf("GET /composable/capabilities = %d %s", rec.Code, rec.Body.String())
	}

	// 2. Reject unknown/forbidden fields like shared_volume, tenant_id, or image.
	for _, badBody := range []string{
		`{"id":"ws-1","capabilities":["coding"],"shared_volume":"evil-vol"}`,
		`{"id":"ws-1","capabilities":["coding"],"tenant_id":"tenant-b"}`,
		`{"id":"ws-1","capabilities":["coding"],"image":"evil:latest"}`,
	} {
		rec = doReq(http.MethodPost, "/composable/workspaces", tokenA, badBody)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for forbidden field %s, got %d %s", badBody, rec.Code, rec.Body.String())
		}
	}

	// 3. Create workspace as tenant-a; verify DTO leaks no internal volume/session/socket fields.
	rec = doReq(http.MethodPost, "/composable/workspaces", tokenA, `{"id":"ws-a","capabilities":["coding","vscode"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create workspace = %d %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("shared_volume")) || bytes.Contains(rec.Body.Bytes(), []byte("session_id")) || bytes.Contains(rec.Body.Bytes(), []byte("socket")) {
		t.Fatalf("workspace DTO leaked internal fields: %s", rec.Body.String())
	}

	// 4. Cross-tenant isolation: tenant-b MUST get 404 on inspect, attach, grant, and delete of ws-a.
	if rec := doReq(http.MethodGet, "/composable/workspaces/ws-a", tokenB, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant inspect = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/composable/workspaces/ws-a/slots/vscode/grants", tokenB, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant grant = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/composable/workspaces/ws-a", tokenB, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d, want 404", rec.Code)
	}

	// 5. Issue and revoke Web IDE grant as tenant-a.
	rec = doReq(http.MethodPost, "/composable/workspaces/ws-a/slots/vscode/grants", tokenA, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"grant_token"`) {
		t.Fatalf("issue vscode grant = %d %s", rec.Code, rec.Body.String())
	}
	// Non-web coding slot refuses grant issuance.
	if rec := doReq(http.MethodPost, "/composable/workspaces/ws-a/slots/coding/grants", tokenA, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("grant for non-web coding slot = %d, want 400", rec.Code)
	}
	// Disabled jupyter attach fails with 400.
	if rec := doReq(http.MethodPost, "/composable/workspaces/ws-a/slots", tokenA, `{"capability":"jupyter"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("attach disabled jupyter = %d, want 400", rec.Code)
	}

	// P0-1: /instances MUST reject reserved "sbx-ws-*" Composable physical volume prefix,
	// AND tenant-b without instances:admin MUST receive 403 on /instances.
	if rec := doReq(http.MethodPost, "/instances", tokenA, `{"name":"steal","workload":"shell","workspace_volume":"sbx-ws-0123456789abcdef"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /instances with reserved sbx-ws- volume = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/instances", tokenB, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("tenant-b GET /instances without instances:admin = %d, want 403", rec.Code)
	}
}

type grantStoreAdapter struct {
	store *gateway.GrantStore
}

func (g *grantStoreAdapter) IssueGrant(req gateway.IssueGrantRequest) (gateway.IssuedGrant, error) {
	return g.store.IssueGrant(req)
}

func (g *grantStoreAdapter) RevokeGrant(grantID, tenantID string) error {
	_, err := g.store.RevokeGrant(grantID, tenantID)
	return err
}

func (g *grantStoreAdapter) RevokeGrantScoped(grantID, tenantID string, onlyView bool) error {
	_, err := g.store.RevokeGrantScoped(grantID, tenantID, onlyView)
	return err
}

// P1-A regression test: same-tenant stale write requests carrying If-Match or
// expected_generation for a deleted generation MUST be rejected with 409 Conflict.
func TestComposableRouterGenerationPreconditionRejectsStaleSameTenantRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetVSCode: {Enabled: boolP(true)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := composable.NewManager(nil, composable.WithRegistry(reg), composable.WithRichAllocator(stubRichAllocator{}))
	if err != nil {
		t.Fatal(err)
	}
	tokenA := "token-gen-a-secret"
	credJSON, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{
				"subject":      "alice",
				"tenant_id":    "t1",
				"token_sha256": shaHex(tokenA),
				"scopes":       []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW},
			},
		},
	})
	auth, err := middleware.ParseLocalAuthenticator(credJSON)
	if err != nil {
		t.Fatal(err)
	}
	instSvc, err := instance.NewService(memory.NewRepository(), fake.NewDriver())
	if err != nil {
		t.Fatal(err)
	}
	engine := gonic.New()
	engine.Use(middleware.RequireLocalAuth(auth))
	engine.Use(middleware.Response(false))
	InitWithComposable(engine, instSvc, &ComposableDeps{Manager: mgr})

	doReq := func(method, path, body, ifMatch string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tokenA)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}

	// Create gen 1 -> destroy gen 1 -> recreate gen 2 under same tenant & ID.
	if w := doReq(http.MethodPost, "/composable/workspaces", `{"id":"ws-gen","capabilities":["coding"]}`, ""); w.Code != http.StatusOK || w.Header().Get("ETag") != `"1"` {
		t.Fatalf("create gen1 = %d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-gen", "", `"1"`); w.Code != http.StatusOK {
		t.Fatalf("destroy gen1 = %d body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/composable/workspaces", `{"id":"ws-gen","capabilities":["coding"]}`, ""); w.Code != http.StatusOK || w.Header().Get("ETag") != `"2"` {
		t.Fatalf("create gen2 = %d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}

	// Stale gen 1 Attach / Detach / Destroy MUST return 409 Conflict!
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-gen/slots", `{"capability":"vscode","expected_generation":1}`, ""); w.Code != http.StatusConflict {
		t.Fatalf("stale Attach gen1 = %d, want 409 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-gen/slots/coding", "", `"1"`); w.Code != http.StatusConflict {
		t.Fatalf("stale Detach gen1 = %d, want 409 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-gen", "", `"1"`); w.Code != http.StatusConflict {
		t.Fatalf("stale Destroy gen1 = %d, want 409 body=%s", w.Code, w.Body.String())
	}

	// P1-04: Explicit 0 in JSON, unbalanced quotes, conflicting If-Match + query,
	// and conflicting repeated query parameters MUST all return 400 Bad Request.
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-gen/slots", `{"capability":"vscode","expected_generation":0}`, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("P1-04 explicit zero expected_generation = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-gen", "", `"2`); w.Code != http.StatusBadRequest {
		t.Fatalf("P1-04 unbalanced quote If-Match = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-gen?expected_generation=1", "", `"2"`); w.Code != http.StatusBadRequest {
		t.Fatalf("P1-04 conflicting If-Match + query = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-gen?expected_generation=2&expected_generation=1", "", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("P1-04 conflicting repeated query params = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-gen?expected_generation=%ZZ", "", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("P1-04 malformed percent-encoded query = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-gen?expected_generation=1;invalid", "", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("P1-04 semicolon query = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-gen/slots", `{"capability":"vscode","expected_generation":1,"expected_generation":2}`, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("P1-04 duplicate JSON expected_generation = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-gen/slots", `{"capability":"vscode","expected_generation":null}`, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("P1-04 explicit null expected_generation = %d, want 400 body=%s", w.Code, w.Body.String())
	}

	// Current gen 2 Destroy succeeds.
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-gen", "", `"2"`); w.Code != http.StatusOK {
		t.Fatalf("valid Destroy gen2 = %d body=%s", w.Code, w.Body.String())
	}
}

func TestComposableRouterAccessModeGrantsAndViewOnlyScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			composable.PresetBrowser: {Enabled: boolP(true)},
			composable.PresetVSCode:  {Enabled: boolP(true)},
			composable.PresetJupyter: {Enabled: boolP(true)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := composable.NewManager(nil, composable.WithRegistry(reg), composable.WithRichAllocator(stubRichAllocator{}))
	if err != nil {
		t.Fatal(err)
	}
	gs := gateway.NewGrantStore("localhost", 8085, time.Minute, time.Hour, nil)

	adminTok := "admin-grant-secret"
	viewerTok := "viewer-grant-secret"
	credJSON, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{
				"subject":      "admin",
				"tenant_id":    "t1",
				"token_sha256": shaHex(adminTok),
				"scopes":       []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW, middleware.ScopeComposableGrt},
			},
			{
				"subject":      "viewer",
				"tenant_id":    "t1",
				"token_sha256": shaHex(viewerTok),
				"scopes":       []string{middleware.ScopeComposableRd, middleware.ScopeComposableGrtView},
			},
		},
	})
	auth, err := middleware.ParseLocalAuthenticator(credJSON)
	if err != nil {
		t.Fatal(err)
	}
	instSvc, err := instance.NewService(memory.NewRepository(), fake.NewDriver())
	if err != nil {
		t.Fatal(err)
	}
	engine := gonic.New()
	engine.Use(middleware.RequireLocalAuth(auth))
	engine.Use(middleware.Response(false))
	InitWithComposable(engine, instSvc, &ComposableDeps{Manager: mgr, Grants: &grantStoreAdapter{store: gs}})

	doReq := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}

	if w := doReq(http.MethodPost, "/composable/workspaces", adminTok, `{"id":"ws-perm","capabilities":["coding"]}`); w.Code != http.StatusOK {
		t.Fatalf("create ws = %d body=%s", w.Code, w.Body.String())
	}

	// 1. Attach vscode in default control mode: view grant MUST fail closed (requires ro/view slot).
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots", adminTok, `{"capability":"vscode","access_mode":"control"}`); w.Code != http.StatusOK {
		t.Fatalf("attach vscode control = %d body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/vscode/grants", viewerTok, `{"access_mode":"view"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("vscode view grant on rw control slot = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	// Switching attached vscode slot from control -> view without detach MUST return 409.
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots", adminTok, `{"capability":"vscode","access_mode":"view"}`); w.Code != http.StatusConflict {
		t.Fatalf("attach vscode view while control attached = %d, want 409 body=%s", w.Code, w.Body.String())
	}

	// Detach vscode control -> re-attach vscode view -> view grant succeeds, control grant returns 403!
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-perm/slots/vscode", adminTok, ""); w.Code != http.StatusOK {
		t.Fatalf("detach vscode = %d", w.Code)
	}
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots", adminTok, `{"capability":"vscode","access_mode":"view"}`); w.Code != http.StatusOK {
		t.Fatalf("attach vscode view = %d body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/vscode/grants", adminTok, `{"access_mode":"control"}`); w.Code != http.StatusForbidden {
		t.Fatalf("control grant on view vscode slot = %d, want 403 body=%s", w.Code, w.Body.String())
	}
	wView := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/vscode/grants", viewerTok, "")
	if wView.Code != http.StatusOK || !strings.Contains(wView.Body.String(), `"access_mode":"view"`) {
		t.Fatalf("viewer default grant on view vscode slot = %d body=%s", wView.Code, wView.Body.String())
	}

	// 2. Attach jupyter in control mode: BOTH admin control grant AND viewer view grant succeed,
	// while viewer requesting control grant or revoking admin's control grant gets 403!
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots", adminTok, `{"capability":"jupyter","access_mode":"control"}`); w.Code != http.StatusOK {
		t.Fatalf("attach jupyter control = %d body=%s", w.Code, w.Body.String())
	}
	wCtrl := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/jupyter/grants", adminTok, `{"access_mode":"control"}`)
	if wCtrl.Code != http.StatusOK {
		t.Fatalf("admin jupyter control grant = %d body=%s", wCtrl.Code, wCtrl.Body.String())
	}
	var ctrlEnv struct {
		Data struct {
			GrantID string `json:"grant_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wCtrl.Body.Bytes(), &ctrlEnv)

	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/jupyter/grants", viewerTok, `{"access_mode":"control"}`); w.Code != http.StatusForbidden {
		t.Fatalf("viewer requesting jupyter control grant = %d, want 403 body=%s", w.Code, w.Body.String())
	}
	wJupView := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/jupyter/grants", viewerTok, `{"access_mode":"view"}`)
	if wJupView.Code != http.StatusOK || !strings.Contains(wJupView.Body.String(), `"access_mode":"view"`) {
		t.Fatalf("viewer jupyter view grant = %d body=%s", wJupView.Code, wJupView.Body.String())
	}
	var viewEnv struct {
		Data struct {
			GrantID string `json:"grant_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wJupView.Body.Bytes(), &viewEnv)

	// Explicit empty/blank access_mode MUST fail with 400 (never fall back to control).
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots", adminTok, `{"capability":"vscode","access_mode":""}`); w.Code != http.StatusBadRequest {
		t.Fatalf("attach empty access_mode = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots", adminTok, `{"capability":"vscode","access_mode":"   "}`); w.Code != http.StatusBadRequest {
		t.Fatalf("attach whitespace access_mode = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/jupyter/grants", adminTok, `{"access_mode":""}`); w.Code != http.StatusBadRequest {
		t.Fatalf("grant empty access_mode = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/jupyter/grants", adminTok, `{"access_mode":"  "}`); w.Code != http.StatusBadRequest {
		t.Fatalf("grant whitespace access_mode = %d, want 400 body=%s", w.Code, w.Body.String())
	}

	// Viewer cannot revoke admin's control grant, but CAN revoke its own view grant.
	if w := doReq(http.MethodDelete, "/composable/grants/"+ctrlEnv.Data.GrantID, viewerTok, ""); w.Code != http.StatusForbidden {
		t.Fatalf("viewer revoking control grant = %d, want 403 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/grants/"+viewEnv.Data.GrantID, viewerTok, ""); w.Code != http.StatusOK {
		t.Fatalf("viewer revoking view grant = %d, want 200 body=%s", w.Code, w.Body.String())
	}

	// Plug-and-play ensure endpoint + scope-gated auto_attach on grant issuance.
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/capabilities/coding/ensure", adminTok, `{}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reused":true`) {
		t.Fatalf("ensure existing coding slot = %d body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/composable/workspaces/ws-perm/slots/jupyter", adminTok, ""); w.Code != http.StatusOK {
		t.Fatalf("detach jupyter before auto_attach test = %d body=%s", w.Code, w.Body.String())
	}
	// Viewer without composable:rw MUST NOT be allowed to auto_attach a detached slot (fail-closed 403).
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/jupyter/grants", viewerTok, `{"access_mode":"view","auto_attach":true}`); w.Code != http.StatusForbidden {
		t.Fatalf("viewer auto_attach grant = %d, want 403 body=%s", w.Code, w.Body.String())
	}
	// Admin with composable:rw + composable:grant CAN auto_attach and issue grant in one call.
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/jupyter/grants", adminTok, `{"access_mode":"view","auto_attach":true}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"access_mode":"view"`) {
		t.Fatalf("admin auto_attach jupyter view grant = %d body=%s", w.Code, w.Body.String())
	}
	// P2-3: Explicit null expected_generation / auto_attach and duplicate keys MUST fail closed with 400.
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/capabilities/coding/ensure", adminTok, `{"expected_generation":null}`); w.Code != http.StatusBadRequest {
		t.Fatalf("ensure null expected_generation = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/slots/jupyter/grants", adminTok, `{"auto_attach":null}`); w.Code != http.StatusBadRequest {
		t.Fatalf("grant null auto_attach = %d, want 400 body=%s", w.Code, w.Body.String())
	}

	// Ensure strict access_mode decoding: empty body and {} remain valid omitted-mode requests,
	// whereas explicit empty, whitespace, or null access_mode MUST fail with 400.
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/capabilities/coding/ensure", adminTok, ``); w.Code != http.StatusOK {
		t.Fatalf("ensure empty body = %d, want 200 body=%s", w.Code, w.Body.String())
	}
	for name, body := range map[string]string{
		"empty":                  `{"access_mode":""}`,
		"whitespace":             `{"access_mode":"   "}`,
		"null":                   `{"access_mode":null}`,
		"unicode_fold_empty":     "{\"acce\u017fs_mode\":\"\"}",
		"unicode_fold_null":      "{\"acce\u017fs_mode\":null}",
		"unicode_fold_duplicate": "{\"access_mode\":\"view\",\"acce\u017fs_mode\":\"control\"}",
	} {
		if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/capabilities/coding/ensure", adminTok, body); w.Code != http.StatusBadRequest {
			t.Fatalf("ensure %s access_mode = %d, want 400 body=%s", name, w.Code, w.Body.String())
		}
	}
	// Unsupported explicit mode on target returns 400 (browser is view-only).
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/capabilities/browser/ensure", adminTok, `{"access_mode":"control"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("ensure unsupported control on view-only browser = %d, want 400 body=%s", w.Code, w.Body.String())
	}
	// Supported explicit mode conflicting with an already-attached direct slot returns 409
	// (jupyter is currently attached in view mode and supports control).
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/capabilities/jupyter/ensure", adminTok, `{"access_mode":"control"}`); w.Code != http.StatusConflict {
		t.Fatalf("ensure conflicting control on view jupyter = %d, want 409 body=%s", w.Code, w.Body.String())
	}
	// Excessive top-level JSON fields fail fast with 400.
	var manyFields strings.Builder
	manyFields.WriteByte('{')
	for i := 0; i < maxStrictComposableJSONFields+1; i++ {
		if i > 0 {
			manyFields.WriteByte(',')
		}
		fmt.Fprintf(&manyFields, `"f%d":1`, i)
	}
	manyFields.WriteByte('}')
	if w := doReq(http.MethodPost, "/composable/workspaces/ws-perm/capabilities/coding/ensure", adminTok, manyFields.String()); w.Code != http.StatusBadRequest {
		t.Fatalf("ensure excessive JSON fields = %d, want 400 body=%s", w.Code, w.Body.String())
	}
}

func TestDecodeStrictComposableJSONFieldCapAndCanonicalFoldKey(t *testing.T) {
	// Verify canonicalFoldKey equivalence on ASCII and Unicode SimpleFold orbits (S/s/ſ, K/k/K).
	pairs := [][2]string{
		{"access_mode", "ACCESS_MODE"},
		{"access_mode", "acce\u017fs_mode"},
		{"k_key", "\u212a_KEY"},
		{"expected_generation", "Expected_Generation"},
	}
	for _, p := range pairs {
		if canonicalFoldKey(p[0]) != canonicalFoldKey(p[1]) {
			t.Fatalf("canonicalFoldKey(%q)=%q != canonicalFoldKey(%q)=%q", p[0], canonicalFoldKey(p[0]), p[1], canonicalFoldKey(p[1]))
		}
		if !strings.EqualFold(p[0], p[1]) {
			t.Fatalf("expected strings.EqualFold(%q, %q) == true", p[0], p[1])
		}
	}

	buildBody := func(n int) string {
		var b strings.Builder
		b.WriteByte('{')
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"f%d":1`, i)
		}
		b.WriteByte('}')
		return b.String()
	}

	// Exactly 64 fields passes first-pass field cap (reaches second-pass unknown-field check).
	w64 := httptest.NewRecorder()
	gc64, _ := gin.CreateTestContext(w64)
	gc64.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(buildBody(maxStrictComposableJSONFields)))
	var dto ensureCapabilityRequestDTO
	err64 := decodeStrictComposableJSON(&gonic.Context{Context: gc64}, &dto, false)
	if err64 == nil || strings.Contains(err64.Error(), "too many JSON fields") {
		t.Fatalf("64 fields should pass field cap and fail on unknown field, got %v", err64)
	}

	// 65 fields fails fast in first pass with explicit field-cap error.
	w65 := httptest.NewRecorder()
	gc65, _ := gin.CreateTestContext(w65)
	gc65.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(buildBody(maxStrictComposableJSONFields+1)))
	err65 := decodeStrictComposableJSON(&gonic.Context{Context: gc65}, &dto, false)
	if err65 == nil || !strings.Contains(err65.Error(), "too many JSON fields") {
		t.Fatalf("65 fields must fail with field-cap error, got %v", err65)
	}
}

type fakeVFSAllocator struct {
	vfs *fake.Driver
}

func (a *fakeVFSAllocator) Allocate(ctx context.Context, req composable.AllocationRequest) (composable.AllocationResult, error) {
	_ = a.vfs.Remove(ctx, req.SlotID)
	if err := a.vfs.Create(ctx, req.SlotID, instance.Spec{Name: req.Spec.ID, Workload: instance.WorkloadShell}); err != nil {
		return composable.AllocationResult{}, err
	}
	if err := a.vfs.Start(ctx, req.SlotID); err != nil {
		return composable.AllocationResult{}, err
	}
	return composable.AllocationResult{SlotID: req.SlotID, ResourceKind: composable.ResourceKindComposableSlot}, nil
}

func (a *fakeVFSAllocator) DestroySlot(ctx context.Context, slotID string, _ composable.DestroySlotRequest) error {
	return a.vfs.Remove(ctx, slotID)
}

type routerStreamExecStub struct {
	started  chan struct{}
	canceled chan struct{}
}

func (s *routerStreamExecStub) ExecStreamInSlot(ctx context.Context, _, _ string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	if req.Command == "fast-stream" {
		_, _ = io.WriteString(stdout, "hello-sse\n")
		_, _ = io.WriteString(stderr, "warn-sse\n")
		return 0, nil
	}
	_, _ = io.WriteString(stdout, "blocking\n")
	if s.started != nil {
		select {
		case <-s.started:
		default:
			close(s.started)
		}
	}
	<-ctx.Done()
	if s.canceled != nil {
		select {
		case <-s.canceled:
		default:
			close(s.canceled)
		}
	}
	return 0, ctx.Err()
}

func TestComposableRouterFilesArchiveAndAsyncExecJobs(t *testing.T) {
	gin.SetMode(gin.TestMode)

	enabled := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"coding-dev": {Enabled: &enabled, Image: "sandbox/coding-dev:local"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeVFS := fake.NewDriver()
	streamStub := &routerStreamExecStub{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	mgr, err := composable.NewManager(
		nil,
		composable.WithRegistry(reg),
		composable.WithRichAllocator(&fakeVFSAllocator{vfs: fakeVFS}),
		composable.WithSlotFileTransfer(fakeVFS),
		composable.WithSlotStreamExecutor(streamStub),
	)
	if err != nil {
		t.Fatal(err)
	}

	tokRW := "tok-rw"
	tokRD := "tok-rd"
	tokOther := "tok-other"
	credJSON, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{
				"subject":      "alice",
				"tenant_id":    "tenant-a",
				"token_sha256": shaHex(tokRW),
				"scopes":       []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW},
			},
			{
				"subject":      "alice-ro",
				"tenant_id":    "tenant-a",
				"token_sha256": shaHex(tokRD),
				"scopes":       []string{middleware.ScopeComposableRd},
			},
			{
				"subject":      "bob",
				"tenant_id":    "tenant-b",
				"token_sha256": shaHex(tokOther),
				"scopes":       []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW},
			},
		},
	})
	auth, err := middleware.ParseLocalAuthenticator(credJSON)
	if err != nil {
		t.Fatal(err)
	}
	instSvc, err := instance.NewService(memory.NewRepository(), fake.NewDriver())
	if err != nil {
		t.Fatal(err)
	}
	engine := gonic.New()
	engine.Use(middleware.BodyLimitWithOverrides(
		64<<10,
		middleware.RouteBodyLimit{Method: http.MethodPut, FullPath: "/composable/workspaces/:id/files", MaxBytes: instance.MaxFileTransferBytes},
		middleware.RouteBodyLimit{Method: http.MethodPut, FullPath: "/composable/workspaces/:id/files/archive", MaxBytes: instance.MaxFileTransferBytes},
	))
	engine.Use(middleware.RequireLocalAuth(auth))
	engine.Use(middleware.Response(false))
	InitWithComposable(engine, instSvc, &ComposableDeps{Manager: mgr})

	doRaw := func(method, path, token, ct string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	// Create workspace.
	rec := doRaw(http.MethodPost, "/composable/workspaces", tokRW, "application/json", []byte(`{"id":"ws-io","capabilities":["coding"]}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("create workspace = %d %s", rec.Code, rec.Body.String())
	}

	// 1. Scope checks: read-only principal gets 403 on PUT/DELETE files & POST exec jobs/cancel.
	if r := doRaw(http.MethodPut, "/composable/workspaces/ws-io/files?path=/mnt/user-data/a.bin", tokRD, "application/octet-stream", []byte("x")); r.Code != http.StatusForbidden {
		t.Fatalf("rd PUT file = %d, want 403", r.Code)
	}
	if r := doRaw(http.MethodPost, "/composable/workspaces/ws-io/exec/jobs", tokRD, "application/json", []byte(`{"command":"fast-stream"}`)); r.Code != http.StatusForbidden {
		t.Fatalf("rd POST exec/jobs = %d, want 403", r.Code)
	}

	// 1b. Read-only GET /files* targeting an unattached capability MUST return 404
	// and MUST NOT cold-attach/spawn a new slot container!
	if r := doRaw(http.MethodGet, "/composable/workspaces/ws-io/files?path=/mnt/user-data/big.bin&capability=coding-dev", tokRD, "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("rd GET file unattached coding-dev = %d %s, want 404", r.Code, r.Body.String())
	}
	if r := doRaw(http.MethodGet, "/composable/workspaces/ws-io/files/archive?path=/mnt/user-data&capability=coding-dev", tokRD, "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("rd GET archive unattached coding-dev = %d %s, want 404", r.Code, r.Body.String())
	}
	if wsRec := doRaw(http.MethodGet, "/composable/workspaces/ws-io", tokRD, "", nil); wsRec.Code != http.StatusOK {
		t.Fatalf("GET workspace = %d %s", wsRec.Code, wsRec.Body.String())
	} else if strings.Contains(wsRec.Body.String(), `"coding-dev"`) {
		t.Fatalf("composable:read GET /files* unexpectedly cold-attached coding-dev slot: %s", wsRec.Body.String())
	}

	// 2. PUT > 64 KiB file succeeds and returns workspace_generation; GET succeeds with rd scope and header.
	big := bytes.Repeat([]byte{0x00, 0xfe, 'x', 'y'}, 25<<10) // 100 KiB
	putRec := doRaw(http.MethodPut, "/composable/workspaces/ws-io/files?path=/mnt/user-data/big.bin", tokRW, "application/octet-stream", big)
	if putRec.Code != http.StatusOK || !strings.Contains(putRec.Body.String(), `"workspace_generation":1`) {
		t.Fatalf("PUT ws file = %d %s", putRec.Code, putRec.Body.String())
	}
	getRec := doRaw(http.MethodGet, "/composable/workspaces/ws-io/files?path=/mnt/user-data/big.bin", tokRD, "", nil)
	if getRec.Code != http.StatusOK || getRec.Header().Get("X-Sandbox-Workspace-Generation") != "1" || !bytes.Equal(getRec.Body.Bytes(), big) {
		t.Fatalf("GET ws file = %d gen=%q len=%d", getRec.Code, getRec.Header().Get("X-Sandbox-Workspace-Generation"), getRec.Body.Len())
	}

	// Cross-tenant 404 & stale generation 409.
	if r := doRaw(http.MethodGet, "/composable/workspaces/ws-io/files?path=/mnt/user-data/big.bin", tokOther, "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant GET ws file = %d, want 404", r.Code)
	}
	if r := doRaw(http.MethodDelete, "/composable/workspaces/ws-io/files?path=/mnt/user-data/big.bin&expected_generation=99", tokRW, "", nil); r.Code != http.StatusConflict {
		t.Fatalf("stale generation DELETE ws file = %d, want 409 body=%s", r.Code, r.Body.String())
	}

	// 3. Archive PUT/GET on /mnt/projected.
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "public/b.md", Mode: 0o644, Size: 5})
	_, _ = tw.Write([]byte("hello"))
	_ = tw.Close()
	arcPut := doRaw(http.MethodPut, "/composable/workspaces/ws-io/files/archive?dest=/mnt/projected&replace=public,custom&read_only=true", tokRW, "application/x-tar", tarBuf.Bytes())
	if arcPut.Code != http.StatusOK || !strings.Contains(arcPut.Body.String(), `"workspace_generation":1`) {
		t.Fatalf("PUT ws archive = %d %s", arcPut.Code, arcPut.Body.String())
	}
	arcGet := doRaw(http.MethodGet, "/composable/workspaces/ws-io/files/archive?path=/mnt/projected", tokRD, "", nil)
	if arcGet.Code != http.StatusOK || arcGet.Header().Get("X-Sandbox-Workspace-Generation") != "1" || arcGet.Header().Get("Content-Type") != "application/x-tar" {
		t.Fatalf("GET ws archive = %d headers=%+v", arcGet.Code, arcGet.Header())
	}

	// 4. Async exec job start + lookup by client_call_id + SSE stream.
	startRec := doRaw(http.MethodPost, "/composable/workspaces/ws-io/exec/jobs", tokRW, "application/json", []byte(`{"command":"fast-stream","client_call_id":"call-sse-1"}`))
	if startRec.Code != http.StatusOK {
		t.Fatalf("POST exec/jobs = %d %s", startRec.Code, startRec.Body.String())
	}
	var startEnv struct {
		Data composable.WorkspaceExecJobSnapshot `json:"data"`
	}
	if err := json.Unmarshal(startRec.Body.Bytes(), &startEnv); err != nil || startEnv.Data.JobID == "" {
		t.Fatalf("decode start job: %v body=%s", err, startRec.Body.String())
	}
	jobID := startEnv.Data.JobID

	streamRec := doRaw(http.MethodGet, "/composable/workspaces/ws-io/exec/jobs/"+jobID+"/stream", tokRD, "", nil)
	if streamRec.Code != http.StatusOK || !strings.Contains(streamRec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("GET exec/jobs stream = %d headers=%+v body=%s", streamRec.Code, streamRec.Header(), streamRec.Body.String())
	}
	sseBody := streamRec.Body.String()
	if !strings.Contains(sseBody, "event: chunk") || !strings.Contains(sseBody, "hello-sse") || !strings.Contains(sseBody, "event: done") {
		t.Fatalf("unexpected SSE stream body:\n%s", sseBody)
	}

	lookupRec := doRaw(http.MethodGet, "/composable/workspaces/ws-io/exec/jobs?client_call_id=call-sse-1", tokRD, "", nil)
	if lookupRec.Code != http.StatusOK || !strings.Contains(lookupRec.Body.String(), jobID) {
		t.Fatalf("lookup by client_call_id = %d %s", lookupRec.Code, lookupRec.Body.String())
	}
	if r := doRaw(http.MethodGet, "/composable/workspaces/ws-io/exec/jobs/"+jobID, tokOther, "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant poll job = %d, want 404", r.Code)
	}

	// 5. Async exec job cancellation triggers context cancellation inside slot executor.
	blockRec := doRaw(http.MethodPost, "/composable/workspaces/ws-io/exec/jobs", tokRW, "application/json", []byte(`{"command":"sleep 60"}`))
	if blockRec.Code != http.StatusOK {
		t.Fatalf("POST blocking exec/jobs = %d %s", blockRec.Code, blockRec.Body.String())
	}
	var blockEnv struct {
		Data composable.WorkspaceExecJobSnapshot `json:"data"`
	}
	_ = json.Unmarshal(blockRec.Body.Bytes(), &blockEnv)
	<-streamStub.started

	if r := doRaw(http.MethodPost, "/composable/workspaces/ws-io/exec/jobs/"+blockEnv.Data.JobID+"/cancel", tokRD, "", nil); r.Code != http.StatusForbidden {
		t.Fatalf("rd cancel = %d, want 403", r.Code)
	}
	cancelRec := doRaw(http.MethodPost, "/composable/workspaces/ws-io/exec/jobs/"+blockEnv.Data.JobID+"/cancel", tokRW, "", nil)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("POST cancel = %d %s", cancelRec.Code, cancelRec.Body.String())
	}
	select {
	case <-streamStub.canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for slot stream exec cancellation")
	}
}

type deadlineTrackingResponseWriter struct {
	*httptest.ResponseRecorder
	readDeadlines  []time.Time
	writeDeadlines []time.Time
}

func (w *deadlineTrackingResponseWriter) SetReadDeadline(d time.Time) error {
	w.readDeadlines = append(w.readDeadlines, d)
	return nil
}

func (w *deadlineTrackingResponseWriter) SetWriteDeadline(d time.Time) error {
	w.writeDeadlines = append(w.writeDeadlines, d)
	return nil
}

func TestExtendFileTransferDeadlinesResetsWriteDeadlineOnExit(t *testing.T) {
	rw := &deadlineTrackingResponseWriter{ResponseRecorder: httptest.NewRecorder()}
	func() {
		defer extendFileTransferDeadlines(rw)()
		if len(rw.writeDeadlines) != 1 || rw.writeDeadlines[0].IsZero() {
			t.Fatalf("expected non-zero write deadline while handler runs, got %v", rw.writeDeadlines)
		}
		if len(rw.readDeadlines) != 1 || rw.readDeadlines[0].IsZero() {
			t.Fatalf("expected non-zero read deadline while handler runs, got %v", rw.readDeadlines)
		}
	}()
	if len(rw.writeDeadlines) != 2 || !rw.writeDeadlines[1].IsZero() {
		t.Fatalf("expected write deadline reset to zero on handler exit (keep-alive safety), got %v", rw.writeDeadlines)
	}
}
