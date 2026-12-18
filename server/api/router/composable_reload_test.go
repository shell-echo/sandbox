package router

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

func TestComposableCapabilitiesMetadataAndAdminReload(t *testing.T) {
	gin.SetMode(gin.TestMode)

	reg1, err := composable.Compile(composable.CompileInput{})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg1),
		composable.WithRichAllocator(stubRichAllocator{}),
		composable.WithStartupGatewayFlags(false, false),
	)
	if err != nil {
		t.Fatal(err)
	}

	credJSON, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{
				"subject":      "user-a",
				"tenant_id":    "tenant-a",
				"token_sha256": shaHex("tok-tenant"),
				"scopes":       []string{middleware.ScopeComposableRd, middleware.ScopeComposableRW},
			},
			{
				"subject":      "ops",
				"tenant_id":    "tenant-admin",
				"token_sha256": shaHex("tok-admin"),
				"scopes":       []string{middleware.ScopeInstancesAdmin, middleware.ScopeComposableRd},
			},
		},
	})
	auth, err := middleware.ParseLocalAuthenticator(credJSON)
	if err != nil {
		t.Fatal(err)
	}

	failNextReload := false
	reloadFn := func(context.Context) error {
		if failNextReload {
			return fmt.Errorf("%w: open /secret/host/plugins/bad.yaml: invalid manifest", capabilities.ErrInvalidCatalog)
		}
		m, err := capabilities.Parse([]byte(`apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: flutter
  version: 1.2.0
  description: "Flutter SDK"
  category: toolchain
  tags: [flutter, dart]
spec:
  adapter: exec
  runtime:
    image: "sandbox/flutter:local"
    command: ["/bin/sh", "-c", "sleep 60"]
`))
		if err != nil {
			return err
		}
		cat, err := capabilities.NewCatalog([]capabilities.Manifest{m})
		if err != nil {
			return err
		}
		reg2, err := composable.Compile(composable.CompileInput{
			Plugins:        cat,
			EnabledPlugins: []string{"flutter"},
		})
		if err != nil {
			return err
		}
		return mgr.ReloadRegistry(reg2)
	}

	instSvc, err := instance.NewService(memory.NewRepository(), fake.NewDriver())
	if err != nil {
		t.Fatal(err)
	}
	engine := gonic.New()
	engine.Use(middleware.RequireLocalAuth(auth))
	engine.Use(middleware.Response(false))
	InitWithComposable(engine, instSvc, &ComposableDeps{
		Manager:            mgr,
		ReloadCapabilities: reloadFn,
	})

	// 1. GET /composable/capabilities exposes version/category/tags/source metadata for built-in coding.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/composable/capabilities", nil)
	req.Header.Set("Authorization", "Bearer tok-tenant")
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /composable/capabilities status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var listEnv struct {
		Data []capabilitySummaryDTO `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listEnv); err != nil {
		t.Fatal(err)
	}
	if len(listEnv.Data) != 1 || listEnv.Data[0].ID != "coding" || listEnv.Data[0].Source != "builtin" || listEnv.Data[0].Version != "1.0.0" {
		t.Fatalf("unexpected initial capability metadata: %+v", listEnv.Data)
	}

	// 2. Tenant-scoped composable:rw principal MUST be denied POST /composable/capabilities/reload (403).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/composable/capabilities/reload", nil)
	req.Header.Set("Authorization", "Bearer tok-tenant")
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("tenant reload status = %d, want 403", rec.Code)
	}

	// 3. Failed reload by admin must return 400 and NEVER leak host paths!
	failNextReload = true
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/composable/capabilities/reload", nil)
	req.Header.Set("Authorization", "Bearer tok-admin")
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("failed reload status = %d, want 400, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "/secret/host/plugins") {
		t.Fatalf("reload error leaked host path: %s", rec.Body.String())
	}

	// 4. Successful reload by admin adds flutter plugin and exposes source="plugin", tags=["flutter","dart"].
	failNextReload = false
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/composable/capabilities/reload", nil)
	req.Header.Set("Authorization", "Bearer tok-admin")
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin reload status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var reloadEnv struct {
		Data struct {
			Reloaded     bool                   `json:"reloaded"`
			Capabilities []capabilitySummaryDTO `json:"capabilities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reloadEnv); err != nil {
		t.Fatal(err)
	}
	if !reloadEnv.Data.Reloaded || len(reloadEnv.Data.Capabilities) != 2 {
		t.Fatalf("unexpected reload payload: %+v", reloadEnv.Data)
	}
	foundFlutter := false
	for _, c := range reloadEnv.Data.Capabilities {
		if c.ID == "flutter" {
			foundFlutter = true
			if c.Source != "plugin" || c.Version != "1.2.0" || c.Category != "toolchain" || len(c.Tags) != 2 {
				t.Fatalf("unexpected flutter capability metadata: %+v", c)
			}
		}
	}
	if !foundFlutter {
		t.Fatalf("expected flutter in reloaded capabilities: %+v", reloadEnv.Data.Capabilities)
	}
}
