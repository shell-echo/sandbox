// Command sandbox-egress-relay runs the unprivileged, fixed-origin Scoped API
// Relay sidecar backed by internal/egressrelay and internal/egresscore
// (ADR 0056 P3). Workloads call http://<listen_addr>/relays/<name>/... without
// ever holding upstream API credentials.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressrelay"
	"github.com/shell-echo/sandbox/internal/telemetry"
)

type jsonAuditSink struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (s *jsonAuditSink) Emit(_ context.Context, ev egresscore.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enc.Encode(ev)
}

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "sandbox-egress-relay: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, auditOut io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: sandbox-egress-relay <serve|healthcheck> --config <path>")
	}
	mode := args[0]
	fs := flag.NewFlagSet("sandbox-egress-relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "/etc/sandbox-egress-relay/config.json", "path to strict relay JSON config")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}

	cfg, err := egressrelay.LoadServerConfigFile(*configPath)
	if err != nil {
		return err
	}

	switch mode {
	case "healthcheck":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return healthcheck(ctx, cfg.ListenAddr)

	case "serve":
		metrics := telemetry.NewEgressMetricsRecorder()
		mux, err := egressrelay.NewRelayMux(cfg.Relays, egressrelay.Options{
			Audit:   &jsonAuditSink{enc: json.NewEncoder(auditOut)},
			Metrics: metrics,
		})
		if err != nil {
			return err
		}

		ln, err := net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			_ = mux.Close(context.Background())
			return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
		}

		srv := &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			// Do not set a short global WriteTimeout or IdleTimeout that would
			// prematurely kill long-lived SSE streams; Handler enforces per-relay
			// RequestTimeout and sliding IdleTimeout instead.
			IdleTimeout:    5 * time.Minute,
			MaxHeaderBytes: 64 << 10,
		}

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		errCh := make(chan error, 1)
		go func() {
			errCh <- srv.Serve(ln)
		}()

		select {
		case err := <-errCh:
			_ = mux.Close(context.Background())
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-ctx.Done():
			drainCtx, cancel := context.WithTimeout(context.Background(), cfg.DrainTimeout)
			defer cancel()
			shutdownErr := srv.Shutdown(drainCtx)
			closeErr := mux.Close(drainCtx)
			if shutdownErr != nil {
				return shutdownErr
			}
			return closeErr
		}

	default:
		return fmt.Errorf("unsupported mode %q (expected serve or healthcheck)", mode)
	}
}

func healthcheck(ctx context.Context, listenAddr string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listenAddr+"/healthz", nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("relay healthcheck failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("relay healthcheck status %d", resp.StatusCode)
	}
	return nil
}
