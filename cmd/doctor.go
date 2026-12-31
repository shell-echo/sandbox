package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable/uds"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/spf13/cobra"
)

const (
	doctorRoleServe           = "serve"
	doctorRoleProductServe    = "product_serve"
	doctorRoleProductMigrate  = "product_migrate"
	doctorRoleProviderServe   = "provider_serve"
	doctorRoleProviderMigrate = "provider_migrate"
	doctorRoleConflict        = "conflict"
)

var (
	doctorJSON     bool
	doctorStrict   bool
	doctorStatFile = os.Stat
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type doctorReport struct {
	Platform string        `json:"platform"`
	Go       string        `json:"go_version"`
	Role     string        `json:"role,omitempty"`
	Healthy  bool          `json:"healthy"`
	Ready    bool          `json:"ready"`
	Checks   []doctorCheck `json:"checks"`
}

var doctorCmd = &cobra.Command{
	Use:               "doctor",
	Short:             "Diagnose runtime prerequisites, role configuration, and port availability",
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runDoctorWithOptions(configPath, doctorJSON, doctorStrict, cmd.OutOrStdout())
	},
}

func init() {
	doctorCmd.Flags().BoolVar(&doctorJSON, "json", false, "output diagnostic report as JSON")
	doctorCmd.Flags().BoolVar(&doctorStrict, "strict", false, "exit non-zero if any warning remains (requires ready=true)")
	rootCmd.AddCommand(doctorCmd)
}

func runDoctor(cfgPath string, asJSON bool, out io.Writer) error {
	return runDoctorWithOptions(cfgPath, asJSON, false, out)
}

func runDoctorWithOptions(cfgPath string, asJSON, strict bool, out io.Writer) error {
	report := doctorReport{
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Go:       runtime.Version(),
		Healthy:  true,
		Ready:    true,
	}

	target, usedDefaults, cfgLoaded, cfgErr := loadDoctorConfig(cfgPath)
	if !cfgLoaded {
		// Config failed to load: never consult global config structs because they
		// may retain state from an earlier successful Load in the same process.
		report.Checks = append(report.Checks,
			checkContainerRuntime(),
			doctorCheck{
				Name:   "configuration",
				Status: "fail",
				Detail: fmt.Sprintf("failed to load %s: %v", target, cfgErr),
				Hint:   "Run `sandbox init --profile dev --force` or check missing required fields in docs/deployment.md",
			},
			checkTCPPort("127.0.0.1:8080"),
		)
	} else {
		// cfgLoaded == true: safe to dispatch on freshly committed package globals.
		enabledRoles := detectEnabledProductionRoles()
		switch {
		case len(enabledRoles) > 1:
			report.Role = doctorRoleConflict
			report.Checks = append(report.Checks, doctorCheck{
				Name:   "configuration",
				Status: "fail",
				Detail: fmt.Sprintf("multiple production role authorities enabled in %s (%s); each role must run as an isolated OS process", target, strings.Join(enabledRoles, ", ")),
				Hint:   "Enable at most one of product_process, product_migration, provider_process, or provider_migration per config file",
			})
		case len(enabledRoles) == 1:
			report.Role = enabledRoles[0]
			report.Checks = append(report.Checks, runProductionRoleDoctorChecks(enabledRoles[0], target)...)
		default:
			report.Role = doctorRoleServe
			report.Checks = append(report.Checks, runLegacyServeDoctorChecks(target, usedDefaults)...)
		}
	}

	for _, c := range report.Checks {
		switch c.Status {
		case "fail":
			report.Healthy = false
			report.Ready = false
		case "warn":
			report.Ready = false
		}
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
		if !report.Healthy {
			return errors.New("doctor found failing checks; inspect JSON output for details")
		}
		if strict && !report.Ready {
			return errors.New("doctor --strict found unresolved warnings; configuration is not production-ready")
		}
		return nil
	}

	if report.Role != "" {
		_, _ = fmt.Fprintf(out, "sandbox doctor (%s, %s, role=%s)\n\n", report.Platform, report.Go, report.Role)
	} else {
		_, _ = fmt.Fprintf(out, "sandbox doctor (%s, %s)\n\n", report.Platform, report.Go)
	}
	for _, c := range report.Checks {
		icon := "OK"
		switch c.Status {
		case "warn":
			icon = "WARN"
		case "fail":
			icon = "FAIL"
		}
		_, _ = fmt.Fprintf(out, "[%-4s] %-28s %s\n", icon, c.Name, c.Detail)
		if c.Hint != "" {
			_, _ = fmt.Fprintf(out, "       hint: %s\n", c.Hint)
		}
	}
	if !report.Healthy {
		return errors.New("doctor found failing checks; follow the hints above and re-run")
	}
	if !report.Ready {
		_, _ = fmt.Fprintf(out, "\nStatus: configuration valid, NOT production-ready yet (resolve WARN items above before production launch).\n")
		if strict {
			return errors.New("doctor --strict found unresolved warnings; resolve WARN items before production launch")
		}
		return nil
	}
	_, _ = fmt.Fprintf(out, "\nStatus: ready (all checks passed).\n")
	return nil
}

// loadDoctorConfig mirrors config.Load semantics strictly:
//   - An explicit --config path must exist and load cleanly.
//   - When no path is passed, DefaultPath is checked with os.Stat; only
//     os.ErrNotExist falls back to built-in defaults + SANDBOX_* env overrides
//     (still loaded via config.Load("") so env overrides are validated and
//     stale globals are cleanly replaced). Permission or other stat errors fail.
func loadDoctorConfig(cfgPath string) (target string, usedDefaults bool, loaded bool, err error) {
	// Pass cfgPath verbatim (matching config.Load / serve entrypoints without trimming)
	// so explicit whitespace paths fail instead of silently falling back to defaults.
	target = cfgPath
	if target == "" {
		_, statErr := doctorStatFile(config.DefaultPath)
		switch {
		case statErr == nil:
			target = config.DefaultPath
		case errors.Is(statErr, os.ErrNotExist):
			if loadErr := config.Load(""); loadErr != nil {
				return "(built-in defaults / env)", true, false, loadErr
			}
			return "(built-in defaults)", true, true, nil
		default:
			return config.DefaultPath, false, false, statErr
		}
	}
	if loadErr := config.Load(target); loadErr != nil {
		return target, false, false, loadErr
	}
	return target, false, true, nil
}

func detectEnabledProductionRoles() []string {
	var roles []string
	if config.ProductProcess != nil && config.ProductProcess.Enabled {
		roles = append(roles, doctorRoleProductServe)
	}
	if config.ProductMigration != nil && config.ProductMigration.Enabled {
		roles = append(roles, doctorRoleProductMigrate)
	}
	if config.ProviderProcess != nil && config.ProviderProcess.Enabled {
		roles = append(roles, doctorRoleProviderServe)
	}
	if config.ProviderMigration != nil && config.ProviderMigration.Enabled {
		roles = append(roles, doctorRoleProviderMigrate)
	}
	return roles
}

func runLegacyServeDoctorChecks(target string, usedDefaults bool) []doctorCheck {
	checks := []doctorCheck{checkContainerRuntime()}

	var cfgCheck doctorCheck
	if usedDefaults {
		cfgCheck = doctorCheck{
			Name:   "configuration",
			Status: "ok",
			Detail: fmt.Sprintf("using built-in defaults (no config.toml present; mode=%s, deployment=%s)", config.Application.Mode, config.Deployment.Mode),
			Hint:   "Run `sandbox init --profile dev` to generate an explicit config.toml",
		}
	} else {
		cfgCheck = doctorCheck{
			Name:   "configuration",
			Status: "ok",
			Detail: fmt.Sprintf("loaded %s (mode=%s, deployment=%s)", target, config.Application.Mode, config.Deployment.Mode),
		}
	}
	if config.Application.Mode == config.ApplicationProductionMode {
		if err := validateServeConfiguration(config.Application, config.Server, config.Runtime, config.Repository); err != nil {
			cfgCheck = doctorCheck{
				Name:   "configuration",
				Status: "fail",
				Detail: fmt.Sprintf("production configuration check failed for %s: %v", target, err),
				Hint:   "Fix unsafe production settings or switch application.mode to development for local testing",
			}
		} else if err := validateProductionComposablePrecheck(config.Application, config.Repository, config.Composable, config.CloneCapabilities()); err != nil {
			cfgCheck = doctorCheck{
				Name:   "configuration",
				Status: "fail",
				Detail: fmt.Sprintf("production composable check failed for %s: %v", target, err),
				Hint:   "Disable Local Composable and clean up persisted local composable state before running in production mode",
			}
		}
	}
	checks = append(checks, cfgCheck)
	checks = append(checks, checkWorkspaceStoragePOSIXIdentity(config.Runtime, config.Composable)...)

	if (config.Application == nil || config.Application.Mode != config.ApplicationProductionMode) &&
		config.Composable != nil && config.Composable.Enabled &&
		len(config.Composable.NetworkPolicies) > 0 {
		switch {
		case config.Composable.EgressGateway.Enabled && config.Runtime != nil && config.Runtime.Driver == config.RuntimeDockerDriver:
			checks = append(checks, checkEgressGatewayRuntime(config.Runtime.Docker.Host, config.Composable.EgressGateway))
		case strings.TrimSpace(config.Composable.UDS.EgressSocketRoot) != "" && config.Runtime != nil && config.Runtime.Driver == config.RuntimeDockerDriver:
			checks = append(checks, checkEgressUDSPlatform(config.Runtime.Docker.Host))
		case !config.Composable.EgressGateway.Enabled && strings.TrimSpace(config.Composable.UDS.EgressSocketRoot) == "":
			checks = append(checks, doctorCheck{
				Name:   "composable_egress_transport",
				Status: "warn",
				Detail: fmt.Sprintf("%d composable network_policies configured, but neither [composable.egress_gateway] nor [composable.uds].egress_socket_root is enabled", len(config.Composable.NetworkPolicies)),
				Hint:   "Enable [composable.egress_gateway] (recommended cross-platform) or [composable.uds].egress_socket_root (native Linux only) so workspaces can use network_policy_ref",
			})
		}
	}

	apiAddr := "127.0.0.1:8080"
	if config.Server != nil && config.Server.API.Host != "" && config.Server.API.Port > 0 {
		apiAddr = config.Server.API.Addr()
	}
	checks = append(checks, checkTCPPort(apiAddr))
	return checks
}

func checkContainerRuntime() doctorCheck {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if path, err := exec.LookPath("docker"); err == nil {
		cmd := exec.CommandContext(ctx, path, "info", "--format", "{{.OSType}}")
		if _, err := cmd.CombinedOutput(); err == nil {
			return doctorCheck{
				Name:   "container_runtime",
				Status: "ok",
				Detail: "Docker daemon reachable",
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

const egressUDSPlatformHint = "Enable [composable.egress_gateway] for cross-platform transparent restricted egress (works on macOS Docker Desktop and Linux), or run `sandbox serve` on native Linux / inside a Linux VM alongside dockerd so host and containers share the Linux kernel"

func checkEgressGatewayRuntime(configuredDockerHost string, gwCfg config.ComposableEgressGatewayConfig) doctorCheck {
	path, err := exec.LookPath("docker")
	if err != nil {
		return doctorCheck{
			Name:   "egress_gateway_runtime",
			Status: "warn",
			Detail: "docker CLI not found; cannot verify composable egress gateway image and uplink network",
			Hint:   "Install Docker and pre-create the dedicated uplink_network + gateway image",
		}
	}
	runDocker := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...)
		if host := strings.TrimSpace(configuredDockerHost); host != "" {
			cmd.Env = envWithDockerHost(host)
		}
		return cmd.Output()
	}
	if _, err := runDocker("image", "inspect", gwCfg.Image); err != nil {
		return doctorCheck{
			Name:   "egress_gateway_runtime",
			Status: "warn",
			Detail: fmt.Sprintf("egress gateway image %q not present locally", gwCfg.Image),
			Hint:   fmt.Sprintf("Build it with: docker build -f profiles/egress-gateway/Dockerfile -t %s .", gwCfg.Image),
		}
	}
	netOut, err := runDocker("network", "inspect", gwCfg.UplinkNetwork, "--format", "{{json .}}")
	if err != nil {
		return doctorCheck{
			Name:   "egress_gateway_runtime",
			Status: "fail",
			Detail: fmt.Sprintf("dedicated uplink_network %q does not exist or Docker daemon is unreachable", gwCfg.UplinkNetwork),
			Hint:   fmt.Sprintf("Create it with: docker network create --driver bridge -o com.docker.network.bridge.enable_icc=false %s", gwCfg.UplinkNetwork),
		}
	}
	var netInfo struct {
		Driver     string `json:"Driver"`
		Internal   bool   `json:"Internal"`
		EnableIPv6 bool   `json:"EnableIPv6"`
	}
	if err := json.Unmarshal(netOut, &netInfo); err != nil {
		return doctorCheck{
			Name:   "egress_gateway_runtime",
			Status: "fail",
			Detail: fmt.Sprintf("failed to parse Docker inspect output for uplink_network %q", gwCfg.UplinkNetwork),
			Hint:   fmt.Sprintf("Inspect %s manually and verify driver=bridge, internal=false, ipv6=false", gwCfg.UplinkNetwork),
		}
	}
	if netInfo.Driver != "bridge" || netInfo.Internal || netInfo.EnableIPv6 {
		return doctorCheck{
			Name:   "egress_gateway_runtime",
			Status: "fail",
			Detail: fmt.Sprintf("uplink_network %q has unsafe settings (driver=%q internal=%v ipv6=%v)", gwCfg.UplinkNetwork, netInfo.Driver, netInfo.Internal, netInfo.EnableIPv6),
			Hint:   fmt.Sprintf("Recreate %s as a non-internal IPv4 bridge with enable_icc=false", gwCfg.UplinkNetwork),
		}
	}
	return doctorCheck{
		Name:   "egress_gateway_runtime",
		Status: "ok",
		Detail: fmt.Sprintf("egress gateway image %q and dedicated bridge uplink %q are ready", gwCfg.Image, gwCfg.UplinkNetwork),
	}
}

func checkEgressUDSPlatform(configuredDockerHost string) doctorCheck {
	info, err := queryDockerPlatformInfo(configuredDockerHost)
	return evaluateEgressUDSPlatform(runtime.GOOS, configuredDockerHost, info, err)
}

func queryDockerPlatformInfo(configuredDockerHost string) (*uds.DockerEnginePlatformInfo, error) {
	path, err := exec.LookPath("docker")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "info", "--format", "{{json .}}")
	if host := strings.TrimSpace(configuredDockerHost); host != "" {
		cmd.Env = envWithDockerHost(host)
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var raw struct {
		OSType          string   `json:"OSType"`
		OperatingSystem string   `json:"OperatingSystem"`
		SecurityOptions []string `json:"SecurityOptions"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, err
	}
	return &uds.DockerEnginePlatformInfo{
		OSType:          raw.OSType,
		OperatingSystem: raw.OperatingSystem,
		SecurityOptions: raw.SecurityOptions,
	}, nil
}

func envWithDockerHost(host string) []string {
	base := os.Environ()
	filtered := make([]string, 0, len(base)+1)
	for _, entry := range base {
		if strings.HasPrefix(entry, "DOCKER_HOST=") || strings.HasPrefix(entry, "DOCKER_CONTEXT=") {
			continue
		}
		filtered = append(filtered, entry)
	}
	return append(filtered, "DOCKER_HOST="+host)
}

func evaluateEgressUDSPlatform(goos, configuredDockerHost string, info *uds.DockerEnginePlatformInfo, dockerErr error) doctorCheck {
	if goos != "linux" {
		return doctorCheck{
			Name:   "egress_uds_platform",
			Status: "fail",
			Detail: "host OS is not native Linux; host-to-container egress_socket_root UDS requires a shared Linux kernel",
			Hint:   egressUDSPlatformHint,
		}
	}
	effectiveHost := strings.TrimSpace(configuredDockerHost)
	if effectiveHost == "" {
		effectiveHost = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if effectiveHost != "" && !strings.HasPrefix(effectiveHost, "unix://") {
		return doctorCheck{
			Name:   "egress_uds_platform",
			Status: "fail",
			Detail: "non-local Docker host cannot share a native Linux kernel boundary for egress_socket_root",
			Hint:   egressUDSPlatformHint,
		}
	}
	if dockerErr != nil || info == nil {
		return doctorCheck{
			Name:   "egress_uds_platform",
			Status: "warn",
			Detail: "cannot inspect Docker daemon to verify native Linux kernel boundary for egress_socket_root",
			Hint:   egressUDSPlatformHint,
		}
	}
	if err := uds.CheckEgressSocketPlatformSupportForOS(goos, configuredDockerHost, *info); err != nil {
		return doctorCheck{
			Name:   "egress_uds_platform",
			Status: "fail",
			Detail: "Docker engine does not share the host Linux kernel (cross-VM or non-Linux engine rejected for egress_socket_root)",
			Hint:   egressUDSPlatformHint,
		}
	}
	return doctorCheck{
		Name:   "egress_uds_platform",
		Status: "ok",
		Detail: "native Linux local Docker supports host-to-container egress_socket_root UDS",
	}
}

func checkWorkspaceStoragePOSIXIdentity(runtimeCfg *config.RuntimeConfig, compCfg *config.ComposableConfig) []doctorCheck {
	if runtimeCfg == nil || runtimeCfg.Driver != config.RuntimeDockerDriver {
		return nil
	}
	wsMode := runtimeCfg.Docker.WorkspaceStorage.EffectiveMode()
	if wsMode != config.WorkspaceStoragePOSIX && wsMode != config.WorkspaceStorageS3 {
		return nil
	}
	var checks []doctorCheck
	if _, err := workspace.VerifyWorkloadDirectoryAccess(runtimeCfg.Docker.User); err != nil {
		checks = append(checks, doctorCheck{
			Name:   "workspace_storage_posix_identity",
			Status: "fail",
			Detail: err.Error(),
			Hint:   `Align runtime.docker.user with the sandbox controller process UID:GID (for example "$(id -u):$(id -g)") or run sandbox serve under the matching numeric UID`,
		})
	} else {
		checks = append(checks, doctorCheck{
			Name:   "workspace_storage_posix_identity",
			Status: "ok",
			Detail: fmt.Sprintf("runtime.docker.user %q matches controller process UID for %s workspace storage", runtimeCfg.Docker.User, wsMode),
		})
	}
	if compCfg != nil && compCfg.Enabled && wsMode == config.WorkspaceStoragePOSIX {
		if compCfg.DefaultWorkloadUser != runtimeCfg.Docker.User {
			checks = append(checks, doctorCheck{
				Name:   "composable_posix_workload_user",
				Status: "fail",
				Detail: fmt.Sprintf("composable.default_workload_user %q does not match runtime.docker.user %q when workspace_storage.mode=%q", compCfg.DefaultWorkloadUser, runtimeCfg.Docker.User, wsMode),
				Hint:   fmt.Sprintf("Set composable.default_workload_user = %q in config.toml so composable slots match runtime.docker.user", runtimeCfg.Docker.User),
			})
		} else {
			checks = append(checks, doctorCheck{
				Name:   "composable_posix_workload_user",
				Status: "ok",
				Detail: fmt.Sprintf("composable.default_workload_user %q matches runtime.docker.user for posix workspace storage", compCfg.DefaultWorkloadUser),
			})
		}
	}
	return checks
}

func checkTCPPort(addr string) doctorCheck {
	return checkRoleTCPPort("default_api_port", addr, "Override with SANDBOX_SERVER_API_PORT=<port> or edit [server.api] in config.toml")
}

func checkRoleTCPPort(name, addr, hint string) doctorCheck {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return doctorCheck{
			Name:   name,
			Status: "warn",
			Detail: fmt.Sprintf("%s is already in use", addr),
			Hint:   hint,
		}
	}
	_ = ln.Close()
	return doctorCheck{
		Name:   name,
		Status: "ok",
		Detail: fmt.Sprintf("%s is available", addr),
	}
}
