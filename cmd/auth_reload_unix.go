//go:build unix

package cmd

import (
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/shell-echo/sandbox/server/api/middleware"
)

func startLocalAuthReloadWatcher(auth *middleware.LocalAuthenticator) func() {
	if auth == nil {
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
				if err := auth.Reload(); err != nil {
					slog.Warn("local api auth reload failed; keeping previous credentials", "error", err)
				} else {
					slog.Info("local api auth credentials reloaded")
				}
			}
		}
	}()
	return func() {
		signal.Stop(sigCh)
		close(stopCh)
	}
}
