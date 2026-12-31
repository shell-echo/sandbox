package telemetry

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPMiddlewarePropagatesTraceAndCountsMetrics(t *testing.T) {
	reg, err := New([]Metric{
		{Name: "sandbox_api_requests_total"},
		{Name: "sandbox_api_errors_total"},
	})
	if err != nil {
		t.Fatalf("New registry: %v", err)
	}

	const incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	var seen TraceContext
	handler := HTTPMiddleware(reg, "sandbox_api_requests_total", "sandbox_api_errors_total")(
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
	if !strings.Contains(body, "sandbox_api_requests_total 2\n") ||
		!strings.Contains(body, "sandbox_api_errors_total 1\n") {
		t.Fatalf("unexpected metrics body:\n%s", body)
	}

	postRec := httptest.NewRecorder()
	MetricsHandler(reg).ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("metrics POST status=%d want 405", postRec.Code)
	}
}

type failingPromWriter struct{}

func (failingPromWriter) WritePrometheus(io.Writer) error { return errors.New("broken writer") }

func TestMultiMetricsHandlerComposesWritersAndHandlesNils(t *testing.T) {
	reg, err := New([]Metric{{Name: "sandbox_api_requests_total"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = reg.Inc("sandbox_api_requests_total")

	pm := NewPlatformMetricsRecorder()
	pm.AddActiveWorkspaces(2)
	pm.AddActiveSlot("coding-data", "hardened", 1)

	rm := NewRuntimeMetricsRecorder()
	rm.SetRuntimeHealthy("docker", true)

	var typedNilEgress *EgressMetricsRecorder
	handler := MultiMetricsHandler(nil, reg, typedNilEgress, pm, rm)

	// GET composes all active writers cleanly.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status=%d want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("Content-Type=%q", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"sandbox_api_requests_total 1\n",
		"sandbox_workspaces_active 2\n",
		`sandbox_slots_active{capability="coding-data",isolation_profile="hardened"} 1`,
		`sandbox_runtime_healthy{runtime_kind="docker"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in composed metrics body:\n%s", want, body)
		}
	}

	// HEAD returns 200 with empty body.
	headRec := httptest.NewRecorder()
	handler.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/metrics", nil))
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /metrics = (%d, len=%d)", headRec.Code, headRec.Body.Len())
	}

	// POST rejected with 405.
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /metrics status=%d want 405", postRec.Code)
	}

	// All-nil writers return 503.
	emptyRec := httptest.NewRecorder()
	MultiMetricsHandler(nil, typedNilEgress).ServeHTTP(emptyRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if emptyRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("empty MultiMetricsHandler status=%d want 503", emptyRec.Code)
	}

	// Writer error returns 500.
	errRec := httptest.NewRecorder()
	MultiMetricsHandler(reg, failingPromWriter{}).ServeHTTP(errRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if errRec.Code != http.StatusInternalServerError {
		t.Fatalf("failing MultiMetricsHandler status=%d want 500", errRec.Code)
	}
}
