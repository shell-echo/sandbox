//go:build !nofleet

package cmd

import (
	"errors"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/logger"
	"github.com/shell-echo/sandbox/server"
	fleetserver "github.com/shell-echo/sandbox/server/fleet"
	"github.com/spf13/cobra"
)

var fleetCmd = &cobra.Command{
	Use:   "fleet",
	Short: "Operate the independent Enterprise Fleet Console process",
}

var fleetServeCmd = &cobra.Command{
	Use:          "serve",
	Short:        "Start the independent Enterprise HTTPS Fleet Console process (ADR 0064)",
	SilenceUsage: true,
	RunE:         runFleetServe,
}

func init() {
	fleetCmd.AddCommand(fleetServeCmd)
	rootCmd.AddCommand(fleetCmd)
}

func runFleetServe(cmd *cobra.Command, _ []string) (result error) {
	if config.Fleet == nil || !config.Fleet.Enabled {
		return errors.New("fleet serve requires fleet.enabled=true and fleet.mode=\"enterprise\"")
	}
	if config.Fleet.EffectiveMode() != config.FleetModeEnterprise {
		return errors.New("fleet serve is restricted to fleet.mode=\"enterprise\"; use `sandbox serve` for Solo development mode")
	}
	var k8sCfg config.RuntimeKubernetesConfig
	if config.Runtime != nil {
		k8sCfg = config.Runtime.Kubernetes
	}
	var extraWriters []fleetserver.MetricsWriter
	if config.Fleet.Metrics.Enabled {
		// Standalone Enterprise Fleet Hub already reports real per-cluster
		// runtime health via sandbox_fleet_runtimes_healthy; do not seed an
		// unprobed local runtime_healthy gauge here.
		extraWriters = append(extraWriters,
			telemetry.NewRuntimeMetricsRecorder(),
			telemetry.NewPlatformMetricsRecorder(),
			telemetry.NewEgressMetricsRecorder(),
		)
	}
	assembly, err := NewEnterpriseFleetAssembly(cmd.Context(), EnterpriseFleetOptions{
		FleetConfig:  *config.Fleet,
		K8sConfig:    k8sCfg,
		ExtraWriters: extraWriters,
	})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, assembly.Close()) }()

	// H-05: Wire SIGHUP hot-reload for Enterprise OIDC JWKS / mTLS policy /
	// bearer credentials; failures preserve the previous active keyset and log
	// only a sanitized fault category.
	stopReload := startEnterpriseFleetReloadWatcher(assembly)
	defer stopReload()

	return server.RunE(assembly.Servers())
}

func startEnterpriseFleetReloadWatcher(assembly *EnterpriseFleetAssembly) func() {
	if assembly == nil || assembly.reloader == nil {
		return func() {}
	}
	sigCh := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigCh, syscall.SIGHUP)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			case <-sigCh:
				if err := assembly.ReloadAuth(); err != nil {
					logger.Errorf("enterprise fleet auth reload failed category=auth_reload_failed")
				} else {
					logger.Infof("enterprise fleet auth credentials reloaded")
				}
			}
		}
	}()
	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			signal.Stop(sigCh)
			close(done)
			wg.Wait()
		})
	}
}
