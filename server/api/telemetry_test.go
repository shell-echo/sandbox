package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox-runtime/internal/telemetry"
	"github.com/shell-echo/sandbox-runtime/option"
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
	if !strings.Contains(mrec.Body.String(), "sandbox_runtime_api_requests_total 1\n") {
		t.Fatalf("unexpected /metrics output:\n%s", mrec.Body.String())
	}
}
