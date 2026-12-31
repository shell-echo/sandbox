// Package api implements the HTTP API server: a gin engine wrapped in a
// net/http.Server with sensible timeouts, satisfying the server.Server
// lifecycle interface.
package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/option"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
)

// Server timeouts. WriteTimeout is left at 0 (no write deadline) so long-lived
// or streamed responses are not cut off; set a bound here if every response is
// expected to be small.
const (
	readHeaderTimeout        = 10 * time.Second
	readTimeout              = 30 * time.Second
	idleTimeout              = 120 * time.Second
	writeTimeout             = 0 * time.Second
	maxRequestBodyBytes      = 64 << 10
	maxFileTransferBodyBytes = instance.MaxFileTransferBytes
)

// Server is the HTTP API server. It wraps a net/http.Server and satisfies
// server.Server (Startup/Shutdown).
type Server struct {
	http *http.Server
}

// ServerOption configures optional Local API server components such as
// Bearer authentication and Composable workspace routes.
type ServerOption func(*serverOptions)

type serverOptions struct {
	auth         *middleware.LocalAuthenticator
	composable   *router.ComposableDeps
	extraMetrics []telemetry.PrometheusWriter
}

// WithExtraMetrics composes additional low-cardinality Prometheus writers
// (such as PlatformMetricsRecorder, EgressMetricsRecorder, and
// RuntimeMetricsRecorder) onto GET /metrics alongside API request counters.
func WithExtraMetrics(writers ...telemetry.PrometheusWriter) ServerOption {
	return func(o *serverOptions) {
		o.extraMetrics = append(o.extraMetrics, writers...)
	}
}

// WithLocalAuthenticator installs mandatory Bearer authentication across the
// Local HTTP control plane (/instances and /composable).
func WithLocalAuthenticator(auth *middleware.LocalAuthenticator) ServerOption {
	return func(o *serverOptions) {
		o.auth = auth
	}
}

// WithComposableAPI mounts the Local /composable routes. Enabling Composable
// routes without a LocalAuthenticator is rejected fail-closed (P0-03).
func WithComposableAPI(deps *router.ComposableDeps) ServerOption {
	return func(o *serverOptions) {
		o.composable = deps
	}
}

// NewServer builds the API server with its process-scoped dependencies. The
// composition root owns dependency construction; the API layer never chooses a
// runtime backend.
func NewServer(debug bool, opts option.HTTP, instances instance.Service, serverOpts ...ServerOption) (*Server, error) {
	if instances == nil {
		return nil, errors.New("instance service is required")
	}
	var cfg serverOptions
	for _, opt := range serverOpts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.composable != nil && cfg.auth == nil {
		return nil, errors.New("composable API requires local bearer authentication to be enabled")
	}

	if debug {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}

	engine := gonic.New()
	engine.HandleMethodNotAllowed = true // enable 405 (NoMethod) handling
	engine.Use(middleware.Recovery(debug))
	engine.Use(middleware.RequestID())
	engine.Use(middleware.BodyLimitWithOverrides(
		maxRequestBodyBytes,
		middleware.RouteBodyLimit{Method: http.MethodPut, FullPath: "/instances/:id/files", MaxBytes: maxFileTransferBodyBytes},
		middleware.RouteBodyLimit{Method: http.MethodPut, FullPath: "/instances/:id/files/archive", MaxBytes: maxFileTransferBodyBytes},
		middleware.RouteBodyLimit{Method: http.MethodPut, FullPath: "/composable/workspaces/:id/files", MaxBytes: maxFileTransferBodyBytes},
		middleware.RouteBodyLimit{Method: http.MethodPut, FullPath: "/composable/workspaces/:id/files/archive", MaxBytes: maxFileTransferBodyBytes},
	))
	engine.Use(middleware.AccessLog())
	if cfg.auth != nil {
		engine.Use(middleware.RequireLocalAuth(cfg.auth))
	}
	engine.Use(middleware.Response(debug))

	// Trust no proxies by default; client IPs are taken from the direct peer.
	// (Wire this to configuration once reverse-proxy support is needed.)
	if err := engine.SetTrustedProxies(nil); err != nil {
		return nil, fmt.Errorf("set trusted proxies: %w", err)
	}

	metricsRegistry, err := telemetry.New([]telemetry.Metric{
		{Name: "sandbox_api_requests_total"},
		{Name: "sandbox_api_errors_total"},
	})
	if err != nil {
		return nil, fmt.Errorf("init telemetry registry: %w", err)
	}

	router.InitWithComposable(engine, instances, cfg.composable)
	writers := make([]telemetry.PrometheusWriter, 0, 1+len(cfg.extraMetrics))
	writers = append(writers, metricsRegistry)
	writers = append(writers, cfg.extraMetrics...)
	metricsHandler := telemetry.MultiMetricsHandler(writers...)
	engine.GET("/metrics", middleware.RequireScope(middleware.ScopeInstancesAdmin), func(c *gonic.Context) {
		metricsHandler.ServeHTTP(c.Writer, c.Request)
	})

	handler := telemetry.HTTPMiddleware(
		metricsRegistry,
		"sandbox_api_requests_total",
		"sandbox_api_errors_total",
	)(engine.Handler())

	return &Server{
		http: &http.Server{
			Addr:              opts.Addr(),
			Handler:           handler,
			ReadHeaderTimeout: readHeaderTimeout,
			ReadTimeout:       readTimeout,
			WriteTimeout:      writeTimeout,
			IdleTimeout:       idleTimeout,
		},
	}, nil
}

// Startup runs the HTTP server until it is shut down. http.ErrServerClosed is
// the expected error after Shutdown and is not reported.
func (s *Server) Startup(ctx context.Context) error {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.http.Addr)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return fmt.Errorf("bind api server: %w", err)
	}
	stopClosingListener := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopClosingListener()

	if err := s.http.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !(ctx.Err() != nil && errors.Is(err, net.ErrClosed)) {
		return fmt.Errorf("start api server: %w", err)
	}
	return nil
}

// Shutdown gracefully stops the HTTP server, honouring the context deadline.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.http.Shutdown(ctx)
}
