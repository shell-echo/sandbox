package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/shell-echo/sandbox-e2e/internal/caller"
)

func main() {
	configPath := flag.String("config", "", "black-box Browser caller JSON configuration")
	flag.Parse()
	if *configPath == "" {
		_, _ = fmt.Fprintln(os.Stderr, "-config is required")
		os.Exit(2)
	}
	config, err := caller.LoadConfig(*configPath)
	if err == nil && config.Profile != caller.ProfileBrowser {
		err = fmt.Errorf("Browser caller requires profile %q", caller.ProfileBrowser)
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	report, err := caller.Run(ctx, config)
	if encodeErr := json.NewEncoder(os.Stdout).Encode(report); encodeErr != nil && err == nil {
		err = encodeErr
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
