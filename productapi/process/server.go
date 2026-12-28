// Package process implements the independent Product HTTP process transport.
// It keeps process probes separate from Product capability readiness.
package process

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"time"

	"golang.org/x/net/netutil"

	"github.com/shell-echo/sandbox/option"
)

const (
	readHeaderTimeout           = 5 * time.Second
	readTimeout                 = 30 * time.Second
	writeTimeout                = 30 * time.Second
	idleTimeout                 = 60 * time.Second
	maxHeaderBytes              = 32 << 10
	defaultMaxPublicConnections = 256
)

// Readiness checks only process-level dependencies. A successful result does
// not imply that any Product capability is ready.
type Readiness interface {
	Ready(context.Context) error
}

type ReadinessFunc func(context.Context) error

func (f ReadinessFunc) Ready(ctx context.Context) error { return f(ctx) }

// Server serves the public Product HTTP/TLS listener (/api/, optional Web BFF,
// and /livez / /readyz probes) with a bounded in-process connection cap.
// Note: /livez and /readyz share this listener capacity with public traffic.
type Server struct {
	http           *http.Server
	tlsConfig      *tls.Config
	maxConnections int
}

func NewServer(address option.HTTP, api http.Handler, readiness Readiness) (*Server, error) {
	return newServer(address, api, nil, readiness, nil)
}

// NewServerWithWeb constructs the Product transport with both /api/ and an
// optional Product Web BFF handler mounted at /, while preserving /livez and
// /readyz as process probes.
func NewServerWithWeb(address option.HTTP, api, web http.Handler, readiness Readiness) (*Server, error) {
	return newServer(address, api, web, readiness, nil)
}

// NewTLSServer constructs the production Product transport. The supplied TLS
// configuration is cloned and must select exactly one validated static
// certificate or a live certificate callback, never both.
func NewTLSServer(address option.HTTP, api http.Handler, readiness Readiness, tlsConfig *tls.Config) (*Server, error) {
	return NewTLSServerWithWeb(address, api, nil, readiness, tlsConfig)
}

// NewTLSServerWithWeb constructs the production TLS Product transport with an
// optional Product Web BFF handler mounted at / alongside /api/, /livez, and
// /readyz.
func NewTLSServerWithWeb(address option.HTTP, api, web http.Handler, readiness Readiness, tlsConfig *tls.Config) (*Server, error) {
	if tlsConfig == nil || tlsConfig.MinVersion != tls.VersionTLS13 || tlsConfig.MaxVersion != tls.VersionTLS13 ||
		!((len(tlsConfig.Certificates) == 1 && tlsConfig.GetCertificate == nil) ||
			(len(tlsConfig.Certificates) == 0 && tlsConfig.GetCertificate != nil)) {
		return nil, errors.New("Product TLS configuration is required")
	}
	return newServer(address, api, web, readiness, tlsConfig.Clone())
}

func newServer(address option.HTTP, api, web http.Handler, readiness Readiness, tlsConfig *tls.Config) (*Server, error) {
	if err := address.Validate(); err != nil {
		return nil, fmt.Errorf("Product API address: %w", err)
	}
	if isNil(api) || isNil(readiness) {
		return nil, errors.New("Product API and readiness dependencies are required")
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", api)
	if !isNil(web) {
		mux.Handle("/", web)
	}
	mux.HandleFunc("/livez", func(writer http.ResponseWriter, request *http.Request) {
		if !getOnly(writer, request) {
			return
		}
		writeStatus(writer, http.StatusOK, "live")
	})
	mux.HandleFunc("/readyz", func(writer http.ResponseWriter, request *http.Request) {
		if !getOnly(writer, request) {
			return
		}
		if err := readiness.Ready(request.Context()); err != nil {
			writeStatus(writer, http.StatusServiceUnavailable, "not_ready")
			return
		}
		writeStatus(writer, http.StatusOK, "ready")
	})
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		if tlsConfig != nil {
			writer.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		mux.ServeHTTP(writer, request)
	})
	return &Server{http: &http.Server{
		Addr: address.Addr(), Handler: handler, ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout: readTimeout, WriteTimeout: writeTimeout, IdleTimeout: idleTimeout,
		MaxHeaderBytes: maxHeaderBytes, TLSConfig: tlsConfig,
	}, tlsConfig: tlsConfig, maxConnections: defaultMaxPublicConnections}, nil
}

func (s *Server) Startup(ctx context.Context) error {
	if s == nil || s.http == nil {
		return errors.New("Product server is not initialized")
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.http.Addr)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return fmt.Errorf("bind Product API: %w", err)
	}
	return s.serve(ctx, listener)
}

func (s *Server) serve(ctx context.Context, rawListener net.Listener) error {
	maxConns := s.maxConnections
	if maxConns < 1 {
		maxConns = defaultMaxPublicConnections
	}
	// Apply connection cap before TLS wrapping so net/http still sees concrete
	// *tls.Conn instances, and close the wrapper on cancellation so Accept
	// wakes cleanly even when saturated.
	limited := netutil.LimitListener(rawListener, maxConns)
	stopClosing := context.AfterFunc(ctx, func() { _ = limited.Close() })
	defer stopClosing()
	serveListener := limited
	if s.tlsConfig != nil {
		serveListener = tls.NewListener(limited, s.tlsConfig.Clone())
	}
	if err := s.http.Serve(serveListener); err != nil && !errors.Is(err, http.ErrServerClosed) && !(ctx.Err() != nil && errors.Is(err, net.ErrClosed)) {
		return fmt.Errorf("serve Product API: %w", err)
	}
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil || s.http == nil {
		return nil
	}
	if err := s.http.Shutdown(ctx); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func getOnly(writer http.ResponseWriter, request *http.Request) bool {
	if request.Method == http.MethodGet {
		return true
	}
	writer.Header().Set("Allow", http.MethodGet)
	writeStatus(writer, http.StatusMethodNotAllowed, "method_not_allowed")
	return false
}

func writeStatus(writer http.ResponseWriter, status int, value string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(struct {
		Status string `json:"status"`
	}{Status: value})
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
