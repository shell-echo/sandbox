package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

type traceContextKey struct{}

// NewRootSpan generates a fresh W3C TraceContext with random non-zero 128-bit
// TraceID and 64-bit SpanID and sampled flag "01".
func NewRootSpan() (TraceContext, error) {
	var traceBuf [16]byte
	var spanBuf [8]byte
	for range 4 {
		if _, err := rand.Read(traceBuf[:]); err != nil {
			return TraceContext{}, ErrInvalidTraceParent
		}
		if _, err := rand.Read(spanBuf[:]); err != nil {
			return TraceContext{}, ErrInvalidTraceParent
		}
		traceID := hex.EncodeToString(traceBuf[:])
		spanID := hex.EncodeToString(spanBuf[:])
		if traceID != allZeroTraceID && spanID != allZeroSpanID {
			return TraceContext{TraceID: traceID, SpanID: spanID, Flags: "01"}, nil
		}
	}
	return TraceContext{}, ErrInvalidTraceParent
}

// WithTrace attaches a validated W3C TraceContext to ctx.
func WithTrace(ctx context.Context, tc TraceContext) context.Context {
	return context.WithValue(ctx, traceContextKey{}, tc)
}

// TraceFromContext extracts a W3C TraceContext from ctx if present.
func TraceFromContext(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceContextKey{}).(TraceContext)
	return tc, ok
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// HTTPMiddleware propagates valid incoming W3C traceparent headers (creating a
// fresh child span for the local hop) or starts a new root span, attaches it to
// the request context and response header, and increments fixed low-cardinality
// counters in registry when provided.
func HTTPMiddleware(registry *Registry, requestMetric, errorMetric string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var span TraceContext
			if incoming, err := ParseTraceParent(r.Header.Get("Traceparent")); err == nil {
				if child, err := incoming.NewChildSpan(); err == nil {
					span = child
				}
			}
			if span.TraceID == "" {
				if root, err := NewRootSpan(); err == nil {
					span = root
				}
			}
			if span.TraceID != "" {
				w.Header().Set("Traceparent", span.String())
				r = r.WithContext(WithTrace(r.Context(), span))
			}

			capture := &statusCaptureWriter{ResponseWriter: w}
			next.ServeHTTP(capture, r)
			status := capture.status
			if status == 0 {
				status = http.StatusOK
			}
			if registry != nil {
				if requestMetric != "" {
					_ = registry.Inc(requestMetric)
				}
				if errorMetric != "" && status >= http.StatusInternalServerError {
					_ = registry.Inc(errorMetric)
				}
			}
		})
	}
}

// MetricsHandler exposes a Prometheus text exposition endpoint for registry.
func MetricsHandler(registry *Registry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if registry == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_ = registry.WritePrometheus(w)
	})
}
