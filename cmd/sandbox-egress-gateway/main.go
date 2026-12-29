// Command sandbox-egress-gateway runs the unprivileged per-slot transparent
// DNS/HTTP/TLS egress gateway backed by internal/egresscore (ADR 0056).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressgateway"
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
	if err := run(os.Args[1:], os.Getenv(egressgateway.ConfigEnvironment), os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "sandbox-egress-gateway: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, encoded string, auditOut io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: sandbox-egress-gateway <serve|healthcheck>")
	}
	cfg, err := egressgateway.DecodeConfig(encoded)
	if err != nil {
		return err
	}
	switch args[0] {
	case "serve":
		metrics := telemetry.NewEgressMetricsRecorder()
		srv, err := egressgateway.New(cfg, egressgateway.Options{
			Audit:   &jsonAuditSink{enc: json.NewEncoder(auditOut)},
			Metrics: metrics,
		})
		if err != nil {
			return err
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		var metricsSrv *http.Server
		if cfg.MetricsListenAddress != "" {
			mux := http.NewServeMux()
			mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
				_ = metrics.WritePrometheus(w)
			})
			metricsSrv = &http.Server{
				Addr:              cfg.MetricsListenAddress,
				Handler:           mux,
				ReadHeaderTimeout: 3 * time.Second,
			}
			go func() {
				_ = metricsSrv.ListenAndServe()
			}()
			defer func() {
				shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer shutCancel()
				_ = metricsSrv.Shutdown(shutCtx)
			}()
		}
		err = srv.Serve(ctx)
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	case "healthcheck":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return egressgateway.Healthcheck(ctx, cfg)
	default:
		return fmt.Errorf("unsupported mode %q", args[0])
	}
}
