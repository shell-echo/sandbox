//go:build nofleet

package cmd

import (
	"context"
	"errors"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/server"
)

type fleetPreparedStartup struct{}

func (p *fleetPreparedStartup) CloseUnused() error { return nil }

func noOpFleetClose() error { return nil }

func newFleetContainerStatsCache(
	_ context.Context,
	_ *config.FleetConfig,
	_ instance.Driver,
) (instance.ContainerStatsDriver, func()) {
	return nil, func() {}
}

func validateFleetServePrecheck(
	appCfg *config.ApplicationConfig,
	_ *config.ServerConfig,
	_ *config.ComposableConfig,
	_ map[string]config.CapabilityConfig,
	fleetCfg *config.FleetConfig,
) error {
	if appCfg != nil && appCfg.Mode == config.ApplicationProductionMode {
		if fleetCfg != nil && (fleetCfg.Enabled || fleetCfg.IsNonDefault()) {
			return errors.New("production mode rejects Local Solo Fleet Console configuration; deploy an independent Enterprise read-only Fleet source once qualified")
		}
		return nil
	}
	if fleetCfg != nil && fleetCfg.Enabled {
		return errors.New("fleet console is unavailable in binaries built with -tags nofleet; rebuild without nofleet or set fleet.enabled=false")
	}
	return nil
}

func prepareFleetStartup(
	_ context.Context,
	appCfg *config.ApplicationConfig,
	serverCfg *config.ServerConfig,
	compCfg *config.ComposableConfig,
	capsCfg map[string]config.CapabilityConfig,
	fleetCfg *config.FleetConfig,
) (*fleetPreparedStartup, error) {
	if err := validateFleetServePrecheck(appCfg, serverCfg, compCfg, capsCfg, fleetCfg); err != nil {
		return nil, err
	}
	return nil, nil
}

func newFleetServer(
	_ context.Context,
	appCfg *config.ApplicationConfig,
	serverCfg *config.ServerConfig,
	_ *config.RuntimeConfig,
	compCfg *config.ComposableConfig,
	capsCfg map[string]config.CapabilityConfig,
	fleetCfg *config.FleetConfig,
	_ *composableAssembly,
	_ *fleetPreparedStartup,
	_ ...fleetRuntimeDeps,
) (server.Server, func() error, error) {
	if err := validateFleetServePrecheck(appCfg, serverCfg, compCfg, capsCfg, fleetCfg); err != nil {
		return nil, noOpFleetClose, err
	}
	return nil, noOpFleetClose, nil
}
