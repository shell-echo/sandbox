package fleet

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/server"
)

// MetricsWriter matches any low-cardinality Prometheus text exposition writer
// without coupling server/fleet to internal/telemetry.
type MetricsWriter = interface {
	WritePrometheus(w io.Writer) error
}

// MetricsServerOptions configures a dedicated low-cardinality Prometheus
// /metrics HTTP(S) listener for Fleet Console observability (ADR 0064).
type MetricsServerOptions struct {
	Host                  string
	Port                  int
	Listener              net.Listener
	TLSConfig             *tls.Config // REQUIRED when Host is non-loopback (H-06)
	AllowedHosts          []string    // optional extra canonical host:port entries for Prometheus scraping
	Metrics               *fleetcore.Metrics
	ExtraWriters          []MetricsWriter
	MaxConcurrentRequests int
}

// MetricsServer serves ONLY GET/HEAD /metrics via fleetcore.Metrics.WritePrometheus
// plus any optional low-cardinality ExtraWriters. It never exposes tenant,
// workspace, slot, or runtime identifiers, and enforces strict Host allowlist
// and loopback-HTTP or TLS transport boundaries (H-06).
type MetricsServer struct {
	addr           string
	tlsConfig      *tls.Config
	allowedHosts   map[string]struct{}
	metrics        *fleetcore.Metrics
	extraWriters   []MetricsWriter
	concurrencySem chan struct{}

	mu         sync.Mutex
	httpServer *http.Server
	listener   net.Listener
}

var _ server.Server = (*MetricsServer)(nil)

// NewMetricsServer constructs a hardened standalone Prometheus metrics server.
func NewMetricsServer(opts MetricsServerOptions) (*MetricsServer, error) {
	if opts.Metrics == nil {
		return nil, errors.New("fleet metrics server requires non-nil Metrics collector")
	}
	host := strings.TrimSpace(opts.Host)
	ip := net.ParseIP(host)
	if ip == nil || host != ip.String() {
		return nil, fmt.Errorf("fleet metrics server requires canonical literal bind IP, got %q", opts.Host)
	}
	if opts.Port < 1 || opts.Port > 65535 {
		return nil, fmt.Errorf("fleet metrics server port %d must be 1..65535", opts.Port)
	}
	// H-06: Enforce ADR 0064 transport invariant (loopback HTTP or explicit TLS).
	if !ip.IsLoopback() && opts.TLSConfig == nil {
		return nil, errors.New("fleet metrics server requires TLSConfig when binding a non-loopback IP")
	}
	if opts.Listener != nil {
		tcpAddr, ok := opts.Listener.Addr().(*net.TCPAddr)
		if !ok || tcpAddr == nil || tcpAddr.IP == nil || !tcpAddr.IP.Equal(ip) || tcpAddr.Port != opts.Port {
			return nil, errors.New("fleet metrics pre-bound listener must match configured host and port")
		}
	}
	var tlsCfg *tls.Config
	if opts.TLSConfig != nil {
		tlsCfg = opts.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}
	maxConc := opts.MaxConcurrentRequests
	if maxConc <= 0 {
		maxConc = 16
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(opts.Port))
	allowedHosts := map[string]struct{}{addr: {}}
	if ip.IsLoopback() {
		allowedHosts[net.JoinHostPort("localhost", strconv.Itoa(opts.Port))] = struct{}{}
	}
	for _, extra := range opts.AllowedHosts {
		h := strings.TrimSpace(extra)
		if h != "" && !strings.ContainsAny(h, " \t\r\n/") {
			allowedHosts[h] = struct{}{}
		}
	}
	extraWriters := make([]MetricsWriter, 0, len(opts.ExtraWriters))
	for _, w := range opts.ExtraWriters {
		if !isNilMetricsWriter(w) {
			extraWriters = append(extraWriters, w)
		}
	}
	return &MetricsServer{
		addr:           addr,
		tlsConfig:      tlsCfg,
		allowedHosts:   allowedHosts,
		metrics:        opts.Metrics,
		extraWriters:   extraWriters,
		concurrencySem: make(chan struct{}, maxConc),
		listener:       opts.Listener,
	}, nil
}

func isNilMetricsWriter(w MetricsWriter) bool {
	if w == nil {
		return true
	}
	v := reflect.ValueOf(w)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func:
		return v.IsNil()
	default:
		return false
	}
}

// Address returns the bound address.
func (s *MetricsServer) Address() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.addr
}

// Startup binds and serves GET/HEAD /metrics until Shutdown or context cancellation.
func (s *MetricsServer) Startup(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln == nil {
		var lc net.ListenConfig
		var err error
		ln, err = lc.Listen(ctx, "tcp", s.addr)
		if err != nil {
			return fmt.Errorf("listen fleet metrics on %s: %w", s.addr, err)
		}
	}
	if s.tlsConfig != nil {
		ln = tls.NewListener(ln, s.tlsConfig)
	}
	httpSrv := &http.Server{
		Handler:                      s,
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            5 * time.Second,
		ReadTimeout:                  5 * time.Second,
		WriteTimeout:                 10 * time.Second,
		IdleTimeout:                  30 * time.Second,
		MaxHeaderBytes:               8 << 10,
	}
	s.mu.Lock()
	s.listener = ln
	s.httpServer = httpSrv
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		cancel()
		return ctx.Err()
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Shutdown gracefully stops the metrics HTTP server.
func (s *MetricsServer) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	srv := s.httpServer
	ln := s.listener
	s.mu.Unlock()
	if srv != nil {
		return srv.Shutdown(ctx)
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *MetricsServer) validHost(r *http.Request) bool {
	if r == nil || r.Host == "" || strings.HasSuffix(r.Host, ".") || strings.ContainsAny(r.Host, " \t\r\n/") {
		return false
	}
	if len(r.Header.Values("Host")) > 1 {
		return false
	}
	_, ok := s.allowedHosts[r.Host]
	return ok
}

// ServeHTTP serves strictly GET/HEAD /metrics with Host allowlist enforcement
// and low-cardinality Prometheus text output (H-06).
func (s *MetricsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if s.tlsConfig != nil || r.TLS != nil {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	if s.tlsConfig != nil && r.TLS == nil {
		http.Error(w, "TLS required", http.StatusUpgradeRequired)
		return
	}
	if !s.validHost(r) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}

	select {
	case s.concurrencySem <- struct{}{}:
		defer func() { <-s.concurrencySem }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "metrics server overloaded", http.StatusTooManyRequests)
		return
	}

	if r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query parameters", http.StatusBadRequest)
		return
	}
	var buf bytes.Buffer
	if err := s.metrics.WritePrometheus(&buf); err != nil {
		http.Error(w, "failed to encode metrics", http.StatusInternalServerError)
		return
	}
	for _, extra := range s.extraWriters {
		if buf.Len() > 0 && buf.Bytes()[buf.Len()-1] != '\n' {
			_ = buf.WriteByte('\n')
		}
		if err := extra.WritePrometheus(&buf); err != nil {
			http.Error(w, "failed to encode metrics", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}
