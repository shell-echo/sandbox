//go:build nofleet

package cmd

import (
	"context"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/config"
)

func TestNoFleetBuildTagAllowsDisabledAndRejectsEnabled(t *testing.T) {
	srv, closeFn, err := newFleetServer(
		context.Background(),
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{},
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.ComposableConfig{},
		nil,
		&config.FleetConfig{Enabled: false},
		nil,
		nil,
	)
	if err != nil || srv != nil {
		t.Fatalf("disabled fleet under nofleet must succeed with nil server: srv=%v err=%v", srv, err)
	}
	if err := closeFn(); err != nil {
		t.Fatalf("closeFn: %v", err)
	}

	_, _, err = newFleetServer(
		context.Background(),
		&config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode},
		&config.ServerConfig{},
		&config.RuntimeConfig{Driver: config.RuntimeFakeDriver},
		&config.ComposableConfig{Enabled: true},
		nil,
		&config.FleetConfig{Enabled: true},
		nil,
		nil,
	)
	if err == nil || !strings.Contains(err.Error(), "-tags nofleet") {
		t.Fatalf("enabled fleet under nofleet must fail closed, got %v", err)
	}
}
