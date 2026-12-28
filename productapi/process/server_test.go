package process

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/option"
)

func TestProcessProbesAndAPIBoundary(t *testing.T) {
	ready := false
	api := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusTeapot)
	})
	server, err := NewServer(option.HTTP{Host: "127.0.0.1", Port: 8082}, api, ReadinessFunc(func(context.Context) error {
		if !ready {
			return errors.New("dependency unavailable")
		}
		return nil
	}))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	assertResponse(t, server.http.Handler, http.MethodGet, "/livez", http.StatusOK, `"status":"live"`)
	assertResponse(t, server.http.Handler, http.MethodGet, "/readyz", http.StatusServiceUnavailable, `"status":"not_ready"`)
	ready = true
	assertResponse(t, server.http.Handler, http.MethodGet, "/readyz", http.StatusOK, `"status":"ready"`)
	assertResponse(t, server.http.Handler, http.MethodGet, "/api/v1/capabilities", http.StatusTeapot, "")
	assertResponse(t, server.http.Handler, http.MethodPost, "/readyz", http.StatusMethodNotAllowed, `"status":"method_not_allowed"`)
}

func TestNewServerRequiresDependencies(t *testing.T) {
	address := option.HTTP{Host: "127.0.0.1", Port: 8082}
	if _, err := NewServer(address, nil, ReadinessFunc(func(context.Context) error { return nil })); err == nil {
		t.Fatal("accepted nil API")
	}
	if _, err := NewServer(address, http.NotFoundHandler(), nil); err == nil {
		t.Fatal("accepted nil readiness")
	}
}

func TestNewTLSServerRequiresExactlyOneTLS13CertificateSource(t *testing.T) {
	address := option.HTTP{Host: "127.0.0.1", Port: 8082}
	ready := ReadinessFunc(func(context.Context) error { return nil })
	if _, err := NewTLSServer(address, http.NotFoundHandler(), ready, nil); err == nil {
		t.Fatal("accepted nil TLS")
	}
	if _, err := NewTLSServer(address, http.NotFoundHandler(), ready, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{}}}); err == nil {
		t.Fatal("accepted TLS 1.2")
	}
	if _, err := NewTLSServer(address, http.NotFoundHandler(), ready, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}); err == nil {
		t.Fatal("accepted absent certificate source")
	}
	callback := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &tls.Certificate{}, nil }
	if _, err := NewTLSServer(address, http.NotFoundHandler(), ready, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{}}, GetCertificate: callback}); err == nil {
		t.Fatal("accepted mixed static and live certificate sources")
	}
	if _, err := NewTLSServer(address, http.NotFoundHandler(), ready, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		GetCertificate: callback}); err != nil {
		t.Fatalf("live TLS callback rejected: %v", err)
	}
	server, err := NewTLSServer(address, http.NotFoundHandler(), ready, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{}}})
	if err != nil {
		t.Fatalf("NewTLSServer: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/livez", nil)
	response := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(response, request)
	if response.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("TLS response missing HSTS")
	}
}

func assertResponse(t *testing.T, handler http.Handler, method, path string, status int, contains string) {
	t.Helper()
	request := httptest.NewRequest(method, path, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != status {
		t.Fatalf("%s %s status = %d, want %d", method, path, response.Code, status)
	}
	if contains != "" && !strings.Contains(response.Body.String(), contains) {
		t.Fatalf("%s %s body = %q", method, path, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s missing no-store", method, path)
	}
}

func makeLoopbackTLS13Config(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, pool
}

type acceptNotifyListener struct {
	net.Listener
	accepted chan struct{}
}

func (l *acceptNotifyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil && l.accepted != nil {
		select {
		case l.accepted <- struct{}{}:
		default:
		}
	}
	return c, err
}

func waitSignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func TestPublicListenerCapacityRecoveryAndCancel(t *testing.T) {
	for _, tc := range []struct {
		name   string
		useTLS bool
	}{
		{name: "plaintext", useTLS: false},
		{name: "tls13", useTLS: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{}, 8)
			release := make(chan struct{})
			api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/hold" {
					entered <- struct{}{}
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("api-ok"))
			})
			ready := ReadinessFunc(func(context.Context) error { return nil })

			var (
				srv    *Server
				client *http.Client
				scheme string
				err    error
			)
			addr := option.HTTP{Host: "127.0.0.1", Port: 8082}
			if tc.useTLS {
				tlsCfg, pool := makeLoopbackTLS13Config(t)
				srv, err = NewTLSServer(addr, api, ready, tlsCfg)
				scheme = "https"
				client = &http.Client{
					Timeout: 3 * time.Second,
					Transport: &http.Transport{
						DisableKeepAlives: true,
						TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
					},
				}
			} else {
				srv, err = NewServer(addr, api, ready)
				scheme = "http"
				client = &http.Client{
					Timeout:   3 * time.Second,
					Transport: &http.Transport{DisableKeepAlives: true},
				}
			}
			if err != nil {
				t.Fatalf("construct server: %v", err)
			}
			srv.maxConnections = 2

			rawLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			accepted := make(chan struct{}, 16)
			ln := &acceptNotifyListener{Listener: rawLn, accepted: accepted}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.serve(ctx, ln) }()

			baseURL := scheme + "://" + ln.Addr().String()

			// 1. Saturate both listener slots with held /api/hold requests.
			var holdWG sync.WaitGroup
			holdErrs := make(chan error, 2)
			for i := 0; i < 2; i++ {
				holdWG.Add(1)
				go func() {
					defer holdWG.Done()
					resp, err := client.Get(baseURL + "/api/hold")
					if err != nil {
						holdErrs <- err
						return
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}()
				waitSignal(t, entered, "held /api/hold request")
				waitSignal(t, accepted, "held /api/hold Accept")
			}

			// A third request (probe) must block while all slots are occupied.
			probeDone := make(chan *http.Response, 1)
			probeErr := make(chan error, 1)
			go func() {
				resp, err := client.Get(baseURL + "/readyz")
				if err != nil {
					probeErr <- err
					return
				}
				probeDone <- resp
			}()
			select {
			case resp := <-probeDone:
				_ = resp.Body.Close()
				t.Fatal("third concurrent request bypassed maxConnections=2 limit")
			case err := <-probeErr:
				t.Fatalf("third concurrent request failed unexpectedly before release: %v", err)
			case <-time.After(80 * time.Millisecond):
			}

			// Release held requests; /readyz must complete cleanly with expected headers.
			close(release)
			holdWG.Wait()
			close(holdErrs)
			for err := range holdErrs {
				t.Fatalf("held /api/hold request failed: %v", err)
			}

			select {
			case resp := <-probeDone:
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"ready"`) {
					t.Fatalf("/readyz after release got %d %q", resp.StatusCode, string(body))
				}
				if tc.useTLS && resp.Header.Get("Strict-Transport-Security") == "" {
					t.Fatal("TLS /readyz missing HSTS header")
				}
			case err := <-probeErr:
				t.Fatalf("/readyz after release failed: %v", err)
			case <-time.After(2 * time.Second):
				t.Fatal("/readyz did not recover after capacity release")
			}
			waitSignal(t, accepted, "/readyz Accept")

			// Verify /livez also succeeds cleanly.
			respLive, err := client.Get(baseURL + "/livez")
			if err != nil {
				t.Fatalf("/livez failed: %v", err)
			}
			_, _ = io.Copy(io.Discard, respLive.Body)
			_ = respLive.Body.Close()
			if respLive.StatusCode != http.StatusOK {
				t.Fatalf("/livez status = %d, want 200", respLive.StatusCode)
			}
			waitSignal(t, accepted, "/livez Accept")

			// 2. Saturate again with raw TCP connections, confirm server-side Accept on BOTH,
			// then cancel while STILL saturated so serve() proves LimitListener.Close wakes Accept.
			raw1, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatalf("dial raw1: %v", err)
			}
			defer raw1.Close()
			waitSignal(t, accepted, "raw1 Accept")

			raw2, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatalf("dial raw2: %v", err)
			}
			defer raw2.Close()
			waitSignal(t, accepted, "raw2 Accept")

			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("serve returned error on cancel: %v", err)
				}
			case <-time.After(1 * time.Second):
				t.Fatal("serve hung on saturated LimitListener during cancel")
			}
		})
	}
}

func TestPublicListenerGracefulShutdownWhileOccupied(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("drained"))
	})
	ready := ReadinessFunc(func(context.Context) error { return nil })
	srv, err := NewServer(option.HTTP{Host: "127.0.0.1", Port: 8082}, api, ready)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.maxConnections = 1

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	accepted := make(chan struct{}, 4)
	ln := &acceptNotifyListener{Listener: rawLn, accepted: accepted}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.serve(ctx, ln) }()

	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	reqDone := make(chan error, 1)
	go func() {
		resp, err := client.Get("http://" + ln.Addr().String() + "/api/work")
		if err != nil {
			reqDone <- err
			return
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			reqDone <- fmt.Errorf("read /api/work body: %w", readErr)
			return
		}
		if resp.StatusCode != http.StatusOK || string(body) != "drained" {
			reqDone <- fmt.Errorf("unexpected /api/work response: status=%d body=%q", resp.StatusCode, string(body))
			return
		}
		reqDone <- nil
	}()
	waitSignal(t, entered, "in-flight /api/work request")
	waitSignal(t, accepted, "in-flight /api/work Accept")

	// Start Shutdown while the sole listener slot is occupied.
	shutDone := make(chan error, 1)
	go func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		shutDone <- srv.Shutdown(shutCtx)
	}()
	select {
	case err := <-shutDone:
		t.Fatalf("Shutdown returned early while request still in-flight: %v", err)
	case <-time.After(60 * time.Millisecond):
	}

	// Release in-flight request; both request, Shutdown, and serve must finish cleanly.
	close(release)
	select {
	case err := <-reqDone:
		if err != nil {
			t.Fatalf("in-flight request failed during graceful shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight request did not finish")
	}
	select {
	case err := <-shutDone:
		if err != nil {
			t.Fatalf("Shutdown returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not finish after in-flight request drained")
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("serve returned error after Shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not exit after Shutdown")
	}
}
