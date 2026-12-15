package telemetry

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPMiddlewarePropagatesTraceAndCountsMetrics(t *testing.T) {
	reg, err := New([]Metric{
		{Name: "sandbox_runtime_api_requests_total"},
		{Name: "sandbox_runtime_api_errors_total"},
	})
	if err != nil {
		t.Fatalf("New registry: %v", err)
	}

	const incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	var seen TraceContext
	handler := HTTPMiddleware(reg, "sandbox_runtime_api_requests_total", "sandbox_runtime_api_errors_total")(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tc, ok := TraceFromContext(r.Context())
			if !ok {
				t.Fatal("missing TraceContext in request context")
			}
			seen = tc
			if r.URL.Path == "/fail" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		}),
	)

	// 1. Valid incoming traceparent preserves TraceID and rotates SpanID.
	req := httptest.NewRequest(http.MethodGet, "/ok", nil)
	req.Header.Set("Traceparent", incoming)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", rec.Code)
	}
	if seen.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || seen.SpanID == "00f067aa0ba902b7" {
		t.Fatalf("unexpected child span: %+v", seen)
	}
	if got := rec.Header().Get("Traceparent"); got != seen.String() {
		t.Fatalf("response Traceparent=%q want %q", got, seen.String())
	}

	// 2. Invalid incoming traceparent starts a fresh valid root span and counts 5xx.
	req2 := httptest.NewRequest(http.MethodGet, "/fail", nil)
	req2.Header.Set("Traceparent", "invalid-header")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want 500", rec2.Code)
	}
	if _, err := ParseTraceParent(rec2.Header().Get("Traceparent")); err != nil {
		t.Fatalf("expected valid generated traceparent, got %q: %v", rec2.Header().Get("Traceparent"), err)
	}

	// 3. Metrics endpoint exposes deterministic counters and rejects POST.
	metricsRec := httptest.NewRecorder()
	MetricsHandler(reg).ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("metrics status=%d want 200", metricsRec.Code)
	}
	body := metricsRec.Body.String()
	if !strings.Contains(body, "sandbox_runtime_api_requests_total 2\n") ||
		!strings.Contains(body, "sandbox_runtime_api_errors_total 1\n") {
		t.Fatalf("unexpected metrics body:\n%s", body)
	}

	postRec := httptest.NewRecorder()
	MetricsHandler(reg).ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("metrics POST status=%d want 405", postRec.Code)
	}
}
