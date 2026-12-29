package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/internal/slottransport"
)

type pipeRWC struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeRWC) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeRWC) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeRWC) Close() error {
	_ = p.r.Close()
	return p.w.Close()
}

func newPipePair() (io.ReadWriteCloser, io.ReadWriteCloser) {
	a2bR, a2bW := io.Pipe()
	b2aR, b2aW := io.Pipe()
	return &pipeRWC{r: b2aR, w: a2bW}, &pipeRWC{r: a2bR, w: b2aW}
}

func TestUDSMuxEndToEndHTTPAndGenerationFencing(t *testing.T) {
	udsDir, err := os.MkdirTemp("/tmp", "shim-uds-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	sockPath := filepath.Join(udsDir, "cap.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix: %v", err)
	}
	defer ln.Close()

	appSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Shim-App", "vscode")
			_, _ = w.Write([]byte("ok:" + r.URL.Path))
		}),
	}
	go func() { _ = appSrv.Serve(ln) }()
	defer appSrv.Close()

	cliRW, srvRW := newPipePair()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	shimDone := make(chan error, 1)
	go func() {
		shimDone <- runUDSMux(ctx, srvRW, sockPath, 5, 16)
	}()

	muxCli, err := slottransport.NewMuxClient(cliRW, slottransport.MuxConfig{})
	if err != nil {
		t.Fatalf("NewMuxClient: %v", err)
	}

	// Wrong generation fails closed.
	if _, err := muxCli.OpenStream(ctx, 4, sockPath); err == nil || !strings.Contains(err.Error(), "generation") {
		t.Fatalf("expected generation mismatch rejection, got %v", err)
	}
	// Arbitrary socket path pivot fails closed.
	if _, err := muxCli.OpenStream(ctx, 5, "/var/run/docker.sock"); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected target pivot rejection, got %v", err)
	}

	// Valid generation proxies real HTTP cleanly over the UDS.
	httpCli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				return muxCli.OpenStream(dCtx, 5, sockPath)
			},
		},
	}
	resp, err := httpCli.Get("http://ide.local/healthz")
	if err != nil {
		t.Fatalf("HTTP over uds-mux: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Shim-App") != "vscode" || string(body) != "ok:/healthz" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// Closing client side sends EOF and exits shim cleanly.
	_ = muxCli.Close()
	if err := <-shimDone; err != nil {
		t.Fatalf("runUDSMux exit error: %v", err)
	}
}

func TestPortMuxEnforcesReservedPortDenylistAndForwardsAllowedPort(t *testing.T) {
	// Reserved ports MUST fail closed immediately.
	for _, reserved := range []int{5900, 5999, 8443, 8444, 9222, 9223, 18080} {
		cRW, sRW := newPipePair()
		err := runPortMux(context.Background(), sRW, reserved, 1, 16)
		_ = cRW.Close()
		_ = sRW.Close()
		if !errors.Is(err, slottransport.ErrTargetDenied) {
			t.Fatalf("reserved port %d = %v, want ErrTargetDenied", reserved, err)
		}
	}

	// Start local dev server on an ephemeral loopback port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen tcp: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	devSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("dev:" + r.URL.Path))
		}),
	}
	go func() { _ = devSrv.Serve(ln) }()
	defer devSrv.Close()

	cliRW, srvRW := newPipePair()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	shimDone := make(chan error, 1)
	go func() {
		shimDone <- runPortMux(ctx, srvRW, port, 9, 16)
	}()

	muxCli, err := slottransport.NewMuxClient(cliRW, slottransport.MuxConfig{})
	if err != nil {
		t.Fatalf("NewMuxClient: %v", err)
	}
	httpCli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				return muxCli.OpenStream(dCtx, 9, "")
			},
		},
	}
	resp, err := httpCli.Get("http://preview.local/app")
	if err != nil {
		t.Fatalf("HTTP over port-mux: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "dev:/app" {
		t.Fatalf("unexpected port-mux response: status=%d body=%q", resp.StatusCode, string(body))
	}

	_ = muxCli.Close()
	if err := <-shimDone; err != nil {
		t.Fatalf("runPortMux exit error: %v", err)
	}
}

func TestPortMuxCLIFlagAllowPortsCSVAndPrivilegedPortRejection(t *testing.T) {
	// Privileged ports (<1024) MUST fail closed via runCLI.
	for _, priv := range []string{"22", "80", "443", "1023"} {
		_, sRW := newPipePair()
		err := runCLI(context.Background(), sRW, []string{"port-mux", "--allow-ports", priv, "--slot-gen", "1"})
		_ = sRW.Close()
		if !errors.Is(err, slottransport.ErrTargetDenied) {
			t.Fatalf("privileged port %s = %v, want ErrTargetDenied", priv, err)
		}
	}

	// Exact driver/docker/slot_mux.go invocation: --allow-ports <p1>,<p2> --slot-gen <g> --max-conns <n> (H07).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	devSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("cli-ok:" + r.URL.Path))
	})}
	go func() { _ = devSrv.Serve(ln) }()
	defer devSrv.Close()

	cliRW, srvRW := newPipePair()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	shimDone := make(chan error, 1)
	go func() {
		args := []string{"port-mux", "--allow-ports", fmt.Sprintf("%d,3000", port), "--slot-gen", "4", "--max-conns", "64"}
		shimDone <- runCLI(ctx, srvRW, args)
	}()

	muxCli, err := slottransport.NewMuxClient(cliRW, slottransport.MuxConfig{})
	if err != nil {
		t.Fatalf("NewMuxClient: %v", err)
	}
	// Disallowed port MUST fail closed.
	if _, err := muxCli.OpenStream(ctx, 4, "port:5173"); err == nil {
		t.Fatal("expected disallowed port 5173 to be rejected")
	}
	// Allowed port via canonical target "port:<port>" succeeds!
	httpCli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				return muxCli.OpenStream(dCtx, 4, fmt.Sprintf("port:%d", port))
			},
		},
	}
	resp, err := httpCli.Get("http://preview.local/via-cli")
	if err != nil {
		t.Fatalf("HTTP over runCLI port-mux: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "cli-ok:/via-cli" {
		t.Fatalf("unexpected CLI port-mux response: %d %q", resp.StatusCode, string(body))
	}
	_ = muxCli.Close()
	if err := <-shimDone; err != nil {
		t.Fatalf("runCLI port-mux exit: %v", err)
	}
}
