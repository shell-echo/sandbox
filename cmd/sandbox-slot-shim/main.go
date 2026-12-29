// Command sandbox-slot-shim is a tiny, zero-privilege, statically buildable
// in-container stream multiplexer launched on demand via Docker
// ContainerExecAttach (non-TTY) for:
//   - uds-mux: cross-kernel Web capability access (macOS Docker Desktop, Remote
//     Docker, gVisor, Kata-on-Docker) forwarding to /run/sandbox-cap/cap.sock
//     while keeping NetworkMode="none" and zero host TCP ports (ADR 0066 Phase 2).
//   - port-mux: explicit PreviewGrant loopback port forwarding for Alpine coding
//     slots (0 RAM / 0 process when idle; ADR 0066 Phase 3).
//
// Build static Linux binary:
//
//	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sandbox-slot-shim ./cmd/sandbox-slot-shim
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/internal/slottransport"
)

const (
	defaultMaxStreams    = 64
	hardMaxStreams       = 256
	upstreamDialTTL      = 5 * time.Second
	halfCloseDrainWindow = 1 * time.Second
)

// isReservedPreviewPort enforces the ADR 0066 non-overridable reserved port
// denylist (privileged <1024, >65535, Xvnc 5900-5999, CDP 9222-9223, egress
// bridge 18080, supervisor 8443-8444).
func isReservedPreviewPort(port int) bool {
	if port < 1024 || port > 65535 {
		return true
	}
	if port >= 5900 && port <= 5999 {
		return true
	}
	switch port {
	case 8443, 8444, 9222, 9223, 18080:
		return true
	default:
		return false
	}
}

type stdioRWC struct {
	in  *os.File
	out *os.File
}

func (s *stdioRWC) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s *stdioRWC) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s *stdioRWC) Close() error {
	_ = s.in.Close()
	return s.out.Close()
}

func spliceStream(stream *slottransport.MuxStream, upstream net.Conn) {
	defer func() {
		_ = upstream.Close()
		_ = stream.Close()
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(upstream, stream)
		if err != nil {
			// Abnormal stream reset/abort: close upstream immediately so the
			// reverse copy unblocks and never leaks goroutines or FDs.
			_ = upstream.Close()
			return
		}
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		// Bound how long an idle upstream can hold the half-closed socket open.
		_ = upstream.SetReadDeadline(time.Now().Add(halfCloseDrainWindow))
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, upstream)
		if err != nil {
			_ = stream.Close()
			return
		}
		_ = stream.CloseWrite()
	}()
	wg.Wait()
}

func validateUDSPath(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" || !filepath.IsAbs(clean) || filepath.Clean(clean) != clean {
		return "", fmt.Errorf("invalid --socket %q: must be a clean absolute path", raw)
	}
	if !strings.HasPrefix(clean, "/run/") && !strings.HasPrefix(clean, "/tmp/") {
		return "", fmt.Errorf("invalid --socket %q: must reside under /run/ or /tmp/", raw)
	}
	return clean, nil
}

func parseAllowPorts(singlePort int, portsCSV string) ([]int, error) {
	var out []int
	seen := make(map[int]struct{})
	addPort := func(p int) error {
		if isReservedPreviewPort(p) {
			return fmt.Errorf("%w: port %d is reserved or out of bounds (1024..65535)", slottransport.ErrTargetDenied, p)
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
		return nil
	}
	if singlePort != 0 {
		if err := addPort(singlePort); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(portsCSV) != "" {
		for _, tok := range strings.Split(portsCSV, ",") {
			trimmed := strings.TrimSpace(tok)
			if trimmed == "" {
				return nil, errors.New("empty entry in --allow-ports")
			}
			p, err := strconv.Atoi(trimmed)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q in --allow-ports", trimmed)
			}
			if err := addPort(p); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one allowed port (--allow-port or --allow-ports) is required")
	}
	return out, nil
}

func runUDSMux(ctx context.Context, rw io.ReadWriteCloser, sockPath string, expectedGen uint64, maxStreams int) error {
	cleanSock, err := validateUDSPath(sockPath)
	if err != nil {
		return err
	}
	if expectedGen == 0 {
		return errors.New("--slot-gen must be a positive integer")
	}
	if maxStreams <= 0 || maxStreams > hardMaxStreams {
		return fmt.Errorf("--max-streams must be between 1 and %d", hardMaxStreams)
	}

	srv, err := slottransport.NewMuxServer(rw, slottransport.MuxConfig{MaxStreams: maxStreams}, func(slotGen uint64, target string) (func(*slottransport.MuxStream), error) {
		if slotGen != expectedGen {
			return nil, fmt.Errorf("%w: got %d want %d", slottransport.ErrGenerationMismatch, slotGen, expectedGen)
		}
		// Always dial ONLY the fixed --socket path configured at launch; never
		// let a caller pivot to an arbitrary container socket path.
		if target != "" && target != cleanSock && target != slottransport.DefaultContainerWebSocketPath {
			return nil, fmt.Errorf("%w: unexpected target %q", slottransport.ErrTargetDenied, target)
		}
		up, dErr := net.DialTimeout("unix", cleanSock, upstreamDialTTL)
		if dErr != nil {
			return nil, fmt.Errorf("dial upstream UDS: %w", dErr)
		}
		return func(st *slottransport.MuxStream) {
			spliceStream(st, up)
		}, nil
	})
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		_ = srv.Close()
	case <-srv.Done():
	}
	return nil
}

func runPortMux(ctx context.Context, rw io.ReadWriteCloser, allowPort int, expectedGen uint64, maxConns int) error {
	return runPortMuxList(ctx, rw, []int{allowPort}, expectedGen, maxConns)
}

func runPortMuxList(ctx context.Context, rw io.ReadWriteCloser, allowPorts []int, expectedGen uint64, maxConns int) error {
	if len(allowPorts) == 0 {
		return errors.New("at least one allowed port is required")
	}
	allowed := make(map[string]string, len(allowPorts))
	defaultAddr := ""
	for _, p := range allowPorts {
		if isReservedPreviewPort(p) {
			return fmt.Errorf("%w: port %d is reserved and cannot be exposed", slottransport.ErrTargetDenied, p)
		}
		targetKey := fmt.Sprintf("port:%d", p)
		addr := fmt.Sprintf("127.0.0.1:%d", p)
		allowed[targetKey] = addr
		if defaultAddr == "" {
			defaultAddr = addr
		}
	}
	if expectedGen == 0 {
		return errors.New("--slot-gen must be a positive integer")
	}
	if maxConns <= 0 || maxConns > hardMaxStreams {
		return fmt.Errorf("--max-conns must be between 1 and %d", hardMaxStreams)
	}

	srv, err := slottransport.NewMuxServer(rw, slottransport.MuxConfig{MaxStreams: maxConns}, func(slotGen uint64, target string) (func(*slottransport.MuxStream), error) {
		if slotGen != expectedGen {
			return nil, fmt.Errorf("%w: got %d want %d", slottransport.ErrGenerationMismatch, slotGen, expectedGen)
		}
		var addr string
		if target == "" && len(allowed) == 1 {
			addr = defaultAddr
		} else {
			var ok bool
			addr, ok = allowed[target]
			if !ok {
				return nil, fmt.Errorf("%w: unexpected target %q", slottransport.ErrTargetDenied, target)
			}
		}
		up, dErr := net.DialTimeout("tcp", addr, upstreamDialTTL)
		if dErr != nil {
			return nil, fmt.Errorf("dial loopback %s: %w", addr, dErr)
		}
		return func(st *slottransport.MuxStream) {
			spliceStream(st, up)
		}, nil
	})
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		_ = srv.Close()
	case <-srv.Done():
	}
	return nil
}

// runCLI parses subcommand flags and runs the requested shim mode over rw.
func runCLI(ctx context.Context, rw io.ReadWriteCloser, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: sandbox-slot-shim <uds-mux|port-mux> [flags]")
	}
	switch args[0] {
	case "uds-mux":
		fs := flag.NewFlagSet("uds-mux", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sockPath := fs.String("socket", slottransport.DefaultContainerWebSocketPath, "target container-local UDS path")
		slotGen := fs.Uint64("slot-gen", 0, "expected positive slot generation")
		maxStreams := fs.Int("max-streams", defaultMaxStreams, "maximum concurrent streams")
		if pErr := fs.Parse(args[1:]); pErr != nil {
			return pErr
		}
		return runUDSMux(ctx, rw, *sockPath, *slotGen, *maxStreams)
	case "port-mux":
		fs := flag.NewFlagSet("port-mux", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		allowPort := fs.Int("allow-port", 0, "single permitted 127.0.0.1 target port")
		allowPorts := fs.String("allow-ports", "", "comma-separated permitted 127.0.0.1 target ports")
		slotGen := fs.Uint64("slot-gen", 0, "expected positive slot generation")
		maxConns := fs.Int("max-conns", defaultMaxStreams, "maximum concurrent connections")
		if pErr := fs.Parse(args[1:]); pErr != nil {
			return pErr
		}
		ports, err := parseAllowPorts(*allowPort, *allowPorts)
		if err != nil {
			return err
		}
		return runPortMuxList(ctx, rw, ports, *slotGen, *maxConns)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sandbox-slot-shim <uds-mux|port-mux> [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	rw := &stdioRWC{in: os.Stdin, out: os.Stdout}
	if err := runCLI(ctx, rw, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "sandbox-slot-shim: %v\n", err)
		os.Exit(1)
	}
}
