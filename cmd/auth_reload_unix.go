//go:build unix

package cmd

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/server/api/middleware"
)

func startLocalAuthReloadWatcher(auth *middleware.LocalAuthenticator, reloadCapabilities func(context.Context) error) func() {
	if auth == nil && reloadCapabilities == nil {
		return func() {}
	}
	sigCh := make(chan os.Signal, 1)
	stopCh := make(chan struct{})
	signal.Notify(sigCh, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-stopCh:
				return
			case <-sigCh:
				if auth != nil {
					if err := auth.Reload(); err != nil {
						slog.Warn("local api auth reload failed; keeping previous credentials", "error", err)
					} else {
						slog.Info("local api auth credentials reloaded")
					}
				}
				if reloadCapabilities != nil {
					rCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					err := reloadCapabilities(rCtx)
					cancel()
					if err != nil {
						slog.Warn("composable capability plugins reload failed; keeping previous registry", "error", err)
					} else {
						slog.Info("composable capability plugins reloaded")
					}
				}
			}
		}
	}()
	return func() {
		signal.Stop(sigCh)
		close(stopCh)
	}
}
