package middleware

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/shell-echo/sandbox/server/api/gonic"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestLocalAuthenticatorStrictParsingAndMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)

	dir := t.TempDir()
	credPath := filepath.Join(dir, "auth.json")
	tokenFull := "sbx-secret-token-alice-12345"
	tokenReadOnly := "sbx-secret-token-bob-67890"
	raw, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{
				"subject":      "alice",
				"tenant_id":    "tenant-a",
				"token_sha256": sha256Hex(tokenFull),
				"scopes":       []string{ScopeInstancesAdmin, ScopeComposableRd, ScopeComposableRW, ScopeComposableGrt},
			},
			{
				"subject":      "bob",
				"tenant_id":    "tenant-b",
				"token_sha256": sha256Hex(tokenReadOnly),
				"scopes":       []string{ScopeComposableRd},
			},
		},
	})
	if err := os.WriteFile(credPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	auth, err := LoadLocalAuthenticator(credPath)
	if err != nil {
		t.Fatalf("LoadLocalAuthenticator: %v", err)
	}

	engine := gonic.New()
	engine.Use(RequireLocalAuth(auth))
	engine.GET("/health", func(c *gonic.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) })
	engine.POST("/instances", RequireScope(ScopeInstancesAdmin), func(c *gonic.Context) {
		p, _ := PrincipalFromContext(c)
		c.JSON(http.StatusOK, gin.H{"subject": p.Subject})
	})
	engine.GET("/composable/capabilities", RequireScope(ScopeComposableRd), func(c *gonic.Context) {
		c.JSON(http.StatusOK, gin.H{"caps": []string{"coding"}})
	})

	// 1. /health works without auth.
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health = %d, want 200", rec.Code)
	}

	// 2. Unauthenticated /instances is rejected with 401 (closes bypass!).
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/instances", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth POST /instances = %d, want 401", rec.Code)
	}

	// 3. Read-only principal bob can read capabilities but gets 403 on /instances.
	req := httptest.NewRequest(http.MethodGet, "/composable/capabilities", nil)
	req.Header.Set("Authorization", "Bearer "+tokenReadOnly)
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob GET /composable/capabilities = %d, want 200", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/instances", nil)
	req.Header.Set("Authorization", "Bearer "+tokenReadOnly)
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bob POST /instances = %d, want 403", rec.Code)
	}

	// 4. Full principal alice succeeds on /instances.
	req = httptest.NewRequest(http.MethodPost, "/instances", nil)
	req.Header.Set("Authorization", "Bearer "+tokenFull)
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice POST /instances = %d, want 200", rec.Code)
	}
}
