package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/option"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

func TestServerExposesMetricsAndPropagatesTraceParent(t *testing.T) {
	srv, err := NewServer(false, option.HTTP{Host: "127.0.0.1", Port: 8080}, newInstanceService(t))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	const incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Traceparent", incoming)
	rec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health status=%d want 200", rec.Code)
	}
	tp, err := telemetry.ParseTraceParent(rec.Header().Get("Traceparent"))
	if err != nil || tp.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("unexpected response Traceparent=%q err=%v", rec.Header().Get("Traceparent"), err)
	}

	mrec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(mrec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mrec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status=%d want 200", mrec.Code)
	}
	if !strings.Contains(mrec.Body.String(), "sandbox_api_requests_total 1\n") {
		t.Fatalf("unexpected /metrics output:\n%s", mrec.Body.String())
	}
}

func TestMetricsRequiresInstancesAdminScopeWhenAuthEnabled(t *testing.T) {
	dir := t.TempDir()
	credPath := filepath.Join(dir, "auth.json")
	adminTok := "sbx-admin-token-metrics-123"
	readTok := "sbx-read-token-metrics-456"
	sumHex := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	raw, _ := json.Marshal(map[string]any{
		"version": 1,
		"principals": []map[string]any{
			{"subject": "admin", "tenant_id": "t1", "token_sha256": sumHex(adminTok), "scopes": []string{middleware.ScopeInstancesAdmin}},
			{"subject": "reader", "tenant_id": "t1", "token_sha256": sumHex(readTok), "scopes": []string{middleware.ScopeComposableRd}},
		},
	})
	if err := os.WriteFile(credPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := middleware.LoadLocalAuthenticator(credPath)
	if err != nil {
		t.Fatalf("LoadLocalAuthenticator: %v", err)
	}
	srv, err := NewServer(false, option.HTTP{Host: "127.0.0.1", Port: 8080}, newInstanceService(t), WithLocalAuthenticator(auth))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Unauthenticated -> 401
	rec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /metrics = %d, want 401", rec.Code)
	}

	// Non-admin scope -> 403
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+readTok)
	rec = httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reader GET /metrics = %d, want 403", rec.Code)
	}

	// Admin scope -> 200
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET /metrics = %d, want 200", rec.Code)
	}
}

func TestWithExtraMetricsComposesMultiPrometheusWriters(t *testing.T) {
	plat := telemetry.NewPlatformMetricsRecorder()
	plat.AddActiveWorkspaces(2)
	plat.AddActiveSlot("coding-data", "microvm", 1)

	rt := telemetry.NewRuntimeMetricsRecorder()
	rt.SetRuntimeInfo("apple_container", "microvm")
	rt.SetRuntimeHealthy("apple_container", true)
	rt.RecordFileOp("instances", "write", "workspace", "ok")

	var typedNil *telemetry.EgressMetricsRecorder
	srv, err := NewServer(
		false,
		option.HTTP{Host: "127.0.0.1", Port: 8080},
		newInstanceService(t),
		WithExtraMetrics(nil, typedNil, plat, rt),
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	mrec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(mrec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mrec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status=%d want 200", mrec.Code)
	}
	body := mrec.Body.String()
	for _, want := range []string{
		"sandbox_api_requests_total",
		`sandbox_slots_active{capability="coding-data",isolation_profile="microvm"} 1`,
		`sandbox_runtime_info{runtime_kind="apple_container",isolation_profile="microvm"} 1`,
		`sandbox_runtime_healthy{runtime_kind="apple_container"} 1`,
		`sandbox_file_ops_total{surface="instances",operation="write",target_root="workspace",result="ok"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /metrics missing %q in:\n%s", want, body)
		}
	}
}
