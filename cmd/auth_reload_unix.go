//go:build unix

package cmd

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/server/api/middleware"
)

func startLocalAuthReloadWatcher(auth *middleware.LocalAuthenticator, reloadCapabilities func(context.Context) error, reloadFleetAuth func() error) func() {
	if auth == nil && reloadCapabilities == nil && reloadFleetAuth == nil {
		return func() {}
	}
	watchCtx, cancelWatch := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-watchCtx.Done():
				return
			case <-sigCh:
				if auth != nil {
					if err := auth.Reload(); err != nil {
						slog.Warn("local api auth reload failed; keeping previous credentials", "error", err)
					} else {
						slog.Info("local api auth credentials reloaded")
					}
				}
				if reloadFleetAuth != nil {
					if err := reloadFleetAuth(); err != nil {
						slog.Warn("solo fleet auth reload failed; keeping previous credentials")
					} else {
						slog.Info("solo fleet auth credentials reloaded")
					}
				}
				if reloadCapabilities != nil {
					rCtx, cancel := context.WithTimeout(watchCtx, 10*time.Second)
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
	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			signal.Stop(sigCh)
			cancelWatch()
			wg.Wait()
		})
	}
}
