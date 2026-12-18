package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/spf13/cobra"
)

var doctorJSON bool

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type doctorReport struct {
	Platform string        `json:"platform"`
	Go       string        `json:"go_version"`
	Healthy  bool          `json:"healthy"`
	Checks   []doctorCheck `json:"checks"`
}

var doctorCmd = &cobra.Command{
	Use:               "doctor",
	Short:             "Diagnose runtime prerequisites, configuration, and port availability",
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runDoctor(configPath, doctorJSON, cmd.OutOrStdout())
	},
}

func init() {
	doctorCmd.Flags().BoolVar(&doctorJSON, "json", false, "output diagnostic report as JSON")
	rootCmd.AddCommand(doctorCmd)
}

func runDoctor(cfgPath string, asJSON bool, out io.Writer) error {
	report := doctorReport{
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Go:       runtime.Version(),
		Healthy:  true,
	}

	// 1. Container runtime availability (Docker or Apple Container on macOS).
	report.Checks = append(report.Checks, checkContainerRuntime())

	// 2. Configuration check.
	report.Checks = append(report.Checks, checkConfigFile(cfgPath))

	// 3. Default HTTP API port availability check.
	report.Checks = append(report.Checks, checkTCPPort("127.0.0.1:8080"))

	for _, c := range report.Checks {
		if c.Status == "fail" {
			report.Healthy = false
		}
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	_, _ = fmt.Fprintf(out, "sandbox doctor (%s, %s)\n\n", report.Platform, report.Go)
	for _, c := range report.Checks {
		icon := "OK"
		switch c.Status {
		case "warn":
			icon = "WARN"
		case "fail":
			icon = "FAIL"
		}
		_, _ = fmt.Fprintf(out, "[%-4s] %-22s %s\n", icon, c.Name, c.Detail)
		if c.Hint != "" {
			_, _ = fmt.Fprintf(out, "       hint: %s\n", c.Hint)
		}
	}
	if !report.Healthy {
		return fmt.Errorf("doctor found failing checks; follow the hints above and re-run")
	}
	return nil
}

func checkContainerRuntime() doctorCheck {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if path, err := exec.LookPath("docker"); err == nil {
		cmd := exec.CommandContext(ctx, path, "info", "--format", "{{.ServerVersion}}")
		if out, err := cmd.CombinedOutput(); err == nil {
			return doctorCheck{
				Name:   "container_runtime",
				Status: "ok",
				Detail: "Docker daemon reachable (server " + strings.TrimSpace(string(out)) + ")",
			}
		}
		return doctorCheck{
			Name:   "container_runtime",
			Status: "warn",
			Detail: "docker CLI found, but daemon is not reachable",
			Hint:   "Start Docker Desktop / dockerd, or run in development fake-runtime mode",
		}
	}
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("container"); err == nil {
			return doctorCheck{
				Name:   "container_runtime",
				Status: "ok",
				Detail: "Apple Container CLI found",
			}
		}
	}
	return doctorCheck{
		Name:   "container_runtime",
		Status: "warn",
		Detail: "no Docker or Apple Container CLI found in PATH",
		Hint:   "Install Docker for real sandboxes; local fake-runtime mode still works without Docker",
	}
}

func checkConfigFile(cfgPath string) doctorCheck {
	target := strings.TrimSpace(cfgPath)
	if target == "" {
		if _, err := os.Stat(config.DefaultPath); err == nil {
			target = config.DefaultPath
		} else {
			return doctorCheck{
				Name:   "configuration",
				Status: "ok",
				Detail: "using built-in development defaults (no config.toml present)",
				Hint:   "Run `sandbox init --profile dev` to generate an explicit config.toml",
			}
		}
	}
	if err := config.Load(target); err != nil {
		return doctorCheck{
			Name:   "configuration",
			Status: "fail",
			Detail: fmt.Sprintf("failed to load %s: %v", target, err),
			Hint:   "Run `sandbox init --profile dev --force` or check missing required fields in docs/deployment.md",
		}
	}
	if config.Application.Mode == config.ApplicationProductionMode {
		if err := validateServeConfiguration(config.Application, config.Server, config.Runtime, config.Repository); err != nil {
			return doctorCheck{
				Name:   "configuration",
				Status: "fail",
				Detail: fmt.Sprintf("production configuration check failed for %s: %v", target, err),
				Hint:   "Fix unsafe production settings or switch application.mode to development for local testing",
			}
		}
		if err := validateProductionComposablePrecheck(config.Application, config.Repository, config.Composable, config.CloneCapabilities()); err != nil {
			return doctorCheck{
				Name:   "configuration",
				Status: "fail",
				Detail: fmt.Sprintf("production composable check failed for %s: %v", target, err),
				Hint:   "Disable Local Composable and clean up persisted local composable state before running in production mode",
			}
		}
	}
	return doctorCheck{
		Name:   "configuration",
		Status: "ok",
		Detail: fmt.Sprintf("loaded %s (mode=%s, deployment=%s)", target, config.Application.Mode, config.Deployment.Mode),
	}
}

func checkTCPPort(addr string) doctorCheck {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return doctorCheck{
			Name:   "default_api_port",
			Status: "warn",
			Detail: fmt.Sprintf("%s is already in use", addr),
			Hint:   "Override with SANDBOX_SERVER_API_PORT=<port> or edit [server.api] in config.toml",
		}
	}
	_ = ln.Close()
	return doctorCheck{
		Name:   "default_api_port",
		Status: "ok",
		Detail: fmt.Sprintf("%s is available", addr),
	}
}
