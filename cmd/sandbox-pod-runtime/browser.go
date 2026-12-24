package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"strings"
	"time"

	podbrowser "github.com/shell-echo/sandbox/podruntime/browser"
)

func runBrowser(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("browser", flag.ContinueOnError)
	var (
		listenAddr   = fs.String("listen", "127.0.0.1:9223", "strictly scoped /cdp/* proxy listen address")
		healthListen = fs.String("health-listen", "", "optional dedicated /livez listen address")
		publicWSBase = fs.String("public-ws-base", "ws://127.0.0.1:9223/cdp", "public WebSocket base URL for rewritten webSocketDebuggerUrl")
		browserBin   = fs.String("browser-bin", "chromium", "headless browser executable path")
		browserArgs  = fs.String("browser-args", "--headless=new,--disable-gpu,--disable-dev-shm-usage,--remote-debugging-address=127.0.0.1,--remote-debugging-port=9222", "comma-separated browser arguments")
		upstreamCDP  = fs.String("upstream-cdp", "http://127.0.0.1:9222", "internal browser CDP HTTP endpoint")
		readyTimeout = fs.Duration("ready-timeout", 15*time.Second, "max wait for browser /json/version readiness")
		idleTimeout  = fs.Duration("idle-timeout", 0, "optional idle duration before automatically stopping the browser subprocess")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	var parsedArgs []string
	for _, item := range strings.Split(*browserArgs, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			parsedArgs = append(parsedArgs, trimmed)
		}
	}

	mgr, err := podbrowser.NewManagerWithConfig(podbrowser.ManagerConfig{
		Launcher: &podbrowser.ExecLauncher{
			Binary:       *browserBin,
			Args:         parsedArgs,
			EndpointURL:  *upstreamCDP,
			ReadyTimeout: *readyTimeout,
		},
		IdleTimeout: *idleTimeout,
	})
	if err != nil {
		return err
	}
	defer mgr.Close()

	cdpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           podbrowser.CDPProxyHandler(mgr, *publicWSBase),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var healthSrv *http.Server
	if strings.TrimSpace(*healthListen) != "" {
		hmux := http.NewServeMux()
		hmux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "alive"})
		})
		healthSrv = &http.Server{
			Addr:              *healthListen,
			Handler:           hmux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			_ = healthSrv.ListenAndServe()
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		if err := cdpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("cdp proxy serve: %w", err)
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil {
			return err
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if healthSrv != nil {
		_ = healthSrv.Shutdown(shutdownCtx)
	}
	return cdpSrv.Shutdown(shutdownCtx)
}
