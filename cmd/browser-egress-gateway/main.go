package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/internal/egressgateway"
	"github.com/shell-echo/sandbox/provider/browser/network/gateway"
)

func main() {
	if err := runDual(os.Args[1:], os.Getenv(gateway.ConfigEnvironment), os.Getenv(egressgateway.ConfigEnvironment)); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "browser egress gateway failed")
		os.Exit(1)
	}
}

func run(arguments []string, encodedConfig string) error {
	return runDual(arguments, encodedConfig, "")
}

func runDual(arguments []string, legacyConfig, unifiedConfig string) error {
	if len(arguments) != 1 {
		return errors.New("exactly one mode is required")
	}
	hasLegacy := strings.TrimSpace(legacyConfig) != ""
	hasUnified := strings.TrimSpace(unifiedConfig) != ""
	if hasLegacy && hasUnified {
		return errors.New("ambiguous configuration: both legacy and unified egress gateway env vars are set")
	}
	if !hasLegacy && !hasUnified {
		return gateway.ErrInvalidConfig
	}

	if hasUnified {
		cfg, err := egressgateway.DecodeConfig(unifiedConfig)
		if err != nil {
			return err
		}
		switch arguments[0] {
		case "serve":
			server, err := egressgateway.New(cfg, egressgateway.Options{})
			if err != nil {
				return err
			}
			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			return server.Serve(ctx)
		case "healthcheck":
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			return egressgateway.Healthcheck(ctx, cfg)
		default:
			return errors.New("unsupported mode")
		}
	}

	cfg, err := gateway.DecodeConfig(legacyConfig)
	if err != nil {
		return err
	}
	switch arguments[0] {
	case "serve":
		server, err := gateway.NewSystem(cfg)
		if err != nil {
			return err
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		return server.Serve(ctx)
	case "healthcheck":
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return gateway.Healthcheck(ctx, cfg)
	default:
		return errors.New("unsupported mode")
	}
}
