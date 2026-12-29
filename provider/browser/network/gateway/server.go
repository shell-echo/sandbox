package gateway

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/egressgateway"
)

const (
	DNSPort             = egressgateway.DNSPort
	HTTPPort            = egressgateway.HTTPPort
	TLSPort             = egressgateway.TLSPort
	dnsResponseTTL      = 30
	upstreamDialTimeout = 10 * time.Second
)

type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type netIPResolverAdapter struct {
	inner Resolver
}

func (a netIPResolverAdapter) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	addresses, err := a.inner.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IPAddr, 0, len(addresses))
	for _, addr := range addresses {
		out = append(out, net.IPAddr{IP: net.IP(addr.AsSlice())})
	}
	return out, nil
}

// Server delegates Provider restricted-egress DNS/HTTP/TLS enforcement to the
// unified internal/egressgateway runtime while preserving Provider gateway
// interfaces and compatibility tests.
type Server struct {
	config Config
	inner  *egressgateway.Server
}

func New(config Config, resolver Resolver, dialer Dialer) (*Server, error) {
	normalized, err := normalizeConfig(config)
	if err != nil || resolver == nil || dialer == nil {
		return nil, ErrInvalidConfig
	}
	gwCfg, err := normalized.ToEgressGatewayConfig()
	if err != nil {
		return nil, ErrInvalidConfig
	}
	inner, err := egressgateway.New(gwCfg, egressgateway.Options{
		Resolver: netIPResolverAdapter{inner: resolver},
		Dialer:   dialer,
	})
	if err != nil {
		return nil, ErrInvalidConfig
	}
	return &Server{config: normalized, inner: inner}, nil
}

func NewSystem(config Config) (*Server, error) {
	dialer := &net.Dialer{Timeout: upstreamDialTimeout, KeepAlive: 15 * time.Second}
	return New(config, net.DefaultResolver, dialer)
}

func Healthcheck(ctx context.Context, config Config) error {
	normalized, err := normalizeConfig(config)
	if err != nil || ctx == nil {
		return ErrInvalidConfig
	}
	gwCfg, err := normalized.ToEgressGatewayConfig()
	if err != nil {
		return ErrInvalidConfig
	}
	if err := egressgateway.Healthcheck(ctx, gwCfg); err != nil {
		return ErrPolicyDenied
	}
	return nil
}

func (s *Server) Serve(ctx context.Context) error {
	if s == nil || s.inner == nil || ctx == nil {
		return ErrInvalidConfig
	}
	return s.inner.Serve(ctx)
}

func (s *Server) serveHTTP(response http.ResponseWriter, request *http.Request) {
	s.inner.ServeHTTP(response, request)
}

func (s *Server) handleTLS(parent context.Context, client net.Conn) {
	s.inner.HandleTLS(parent, client)
}

func (s *Server) dnsResponse(request []byte) ([]byte, bool) {
	return s.inner.HandleDNSQuery(request)
}

func (s *Server) handleDNSTCP(ctx context.Context, conn net.Conn) {
	s.inner.HandleDNSTCP(ctx, conn)
}

func destinationHost(value string, port int) (string, error) {
	host := value
	if parsedHost, parsedPort, err := net.SplitHostPort(value); err == nil {
		if parsedPort != strconv.Itoa(port) {
			return "", ErrPolicyDenied
		}
		host = parsedHost
	} else if strings.Contains(value, ":") {
		return "", ErrPolicyDenied
	}
	return normalizeDestinationHost(host)
}

func copyResponseHeaders(destination, source http.Header) {
	nominated := make(map[string]struct{})
	for _, raw := range source.Values("Connection") {
		for _, tok := range strings.Split(raw, ",") {
			if name := strings.ToLower(strings.TrimSpace(tok)); name != "" {
				nominated[name] = struct{}{}
			}
		}
	}
	for key, values := range source {
		lk := strings.ToLower(key)
		if _, skip := nominated[lk]; skip {
			continue
		}
		switch lk {
		case "connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
			continue
		}
		for _, value := range values {
			destination.Add(key, value)
		}
	}
}

func proxyContext(ctx context.Context, left, right net.Conn) {
	var once sync.Once
	closeBoth := func() { _ = left.Close(); _ = right.Close() }
	done := make(chan struct{}, 2)
	copySide := func(destination, source net.Conn) {
		_, _ = copyStream(destination, source)
		if tcp, ok := destination.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}
	go copySide(left, right)
	go copySide(right, left)
	select {
	case <-ctx.Done():
		once.Do(closeBoth)
	case <-done:
		select {
		case <-done:
		case <-ctx.Done():
			once.Do(closeBoth)
		}
	}
}

func copyStream(dst, src net.Conn) (int64, error) {
	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			written, wErr := dst.Write(buf[:n])
			total += int64(written)
			if wErr != nil {
				return total, wErr
			}
		}
		if rErr != nil {
			return total, rErr
		}
	}
}
