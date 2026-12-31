package cmd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shell-echo/sandbox/config"
	dockerdriver "github.com/shell-echo/sandbox/driver/docker"
	"github.com/spf13/cobra"
)

const (
	quickstartDefaultOutDir  = "./local-sandbox"
	quickstartDefaultRuntime = "auto"
	quickstartDefaultMode    = "composable"
	quickstartDefaultProfile = "coding-dev"
	quickstartDefaultPort    = 8080

	quickstartAppleBinaryPath = "/usr/local/bin/container"
	quickstartProjectedTmpfs  = int64(64 << 20) // 64 MiB
	quickstartFleetPort       = 8088
	quickstartFleetAltPort    = 8089
	quickstartProbeTimeout    = 2 * time.Second
	quickstartSocketTimeout   = 300 * time.Millisecond
)

type quickstartProfileSpec struct {
	DefaultImage string
	BuildDir     string
}

func resolveQuickstartProfile(raw string) (string, quickstartProfileSpec, error) {
	profile := strings.ToLower(strings.TrimSpace(raw))
	if profile == "" {
		profile = quickstartDefaultProfile
	}
	switch profile {
	case "coding":
		return profile, quickstartProfileSpec{DefaultImage: "alpine:3.24"}, nil
	case "coding-dev":
		return profile, quickstartProfileSpec{DefaultImage: "sandbox/coding-dev:local", BuildDir: "profiles/coding-dev/image"}, nil
	case "coding-data":
		return profile, quickstartProfileSpec{DefaultImage: "sandbox/coding-data:local", BuildDir: "profiles/coding-data/image"}, nil
	case "full":
		return profile, quickstartProfileSpec{DefaultImage: "sandbox/full:local", BuildDir: "profiles/full"}, nil
	default:
		return "", quickstartProfileSpec{}, fmt.Errorf("unsupported --profile %q (expected coding, coding-dev, coding-data, or full)", raw)
	}
}

type quickstartOptions struct {
	OutDir  string
	Runtime string
	Mode    string
	Profile string
	Image   string
	Port    int
	Fleet   bool
	Force   bool
}

// Injectable platform probes and secret generator for deterministic unit tests.
var (
	quickstartGOOS          = func() string { return runtime.GOOS }
	quickstartProbeDocker   = probeQuickstartDocker
	quickstartProbeApple    = probeQuickstartAppleContainer
	quickstartGenerateToken = generateQuickstartBearerToken
)

var quickstartFlags quickstartOptions

var quickstartCmd = &cobra.Command{
	Use:   "quickstart",
	Short: "Scaffold a ready-to-run local sandbox configuration and secrets",
	Long: `Generate a zero-trust local sandbox configuration bundle with
auto-detected runtime, OS-aware workspace storage, and hashed Bearer
credentials.`,
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runQuickstart(quickstartFlags, cmd.OutOrStdout())
	},
}

func init() {
	quickstartCmd.Flags().StringVar(&quickstartFlags.OutDir, "out", quickstartDefaultOutDir, "target directory for generated files")
	quickstartCmd.Flags().StringVar(&quickstartFlags.Runtime, "runtime", quickstartDefaultRuntime, "container runtime: auto, docker, or apple_container")
	quickstartCmd.Flags().StringVar(&quickstartFlags.Mode, "mode", quickstartDefaultMode, "execution mode: composable or instances")
	quickstartCmd.Flags().StringVar(&quickstartFlags.Profile, "profile", quickstartDefaultProfile, "capability profile: coding, coding-dev, coding-data, or full")
	quickstartCmd.Flags().StringVar(&quickstartFlags.Image, "image", "", "optional container image override (defaults to the selected --profile image)")
	quickstartCmd.Flags().IntVar(&quickstartFlags.Port, "port", quickstartDefaultPort, "loopback HTTP API port (1..65535)")
	quickstartCmd.Flags().BoolVar(&quickstartFlags.Fleet, "fleet", false, "enable optional Solo Fleet Console with a separate hashed admin token")
	quickstartCmd.Flags().BoolVar(&quickstartFlags.Force, "force", false, "overwrite existing generated files")
	rootCmd.AddCommand(quickstartCmd)
}

type quickstartAPIAuthDoc struct {
	Version    int                        `json:"version"`
	Principals []quickstartAPIAuthAccount `json:"principals"`
}

type quickstartAPIAuthAccount struct {
	Subject     string   `json:"subject"`
	TenantID    string   `json:"tenant_id"`
	TokenSHA256 string   `json:"token_sha256"`
	Scopes      []string `json:"scopes"`
}

type quickstartFleetAuthDoc struct {
	Version int                       `json:"version"`
	Admins  []quickstartFleetAdminRec `json:"admins"`
}

type quickstartFleetAdminRec struct {
	Subject     string   `json:"subject"`
	Role        string   `json:"role"`
	TokenSHA256 string   `json:"token_sha256"`
	Scopes      []string `json:"scopes"`
}

func runQuickstart(opts quickstartOptions, out io.Writer) error {
	if opts.OutDir == "" {
		opts.OutDir = quickstartDefaultOutDir
	}
	rtChoice := strings.ToLower(strings.TrimSpace(opts.Runtime))
	if rtChoice == "" {
		rtChoice = quickstartDefaultRuntime
	}
	switch rtChoice {
	case "auto", string(config.RuntimeDockerDriver), string(config.RuntimeAppleContainerDriver):
	default:
		return fmt.Errorf("unsupported --runtime %q (expected auto, docker, or apple_container)", opts.Runtime)
	}

	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = quickstartDefaultMode
	}
	switch mode {
	case "composable", "instances":
	default:
		return fmt.Errorf("unsupported --mode %q (expected composable or instances)", opts.Mode)
	}

	profile, profileSpec, err := resolveQuickstartProfile(opts.Profile)
	if err != nil {
		return err
	}

	image := strings.TrimSpace(opts.Image)
	if image == "" {
		image = profileSpec.DefaultImage
	}
	if err := validateQuickstartImage(image); err != nil {
		return err
	}

	if opts.Port < 1 || opts.Port > 65535 {
		return fmt.Errorf("invalid --port %d (must be between 1 and 65535)", opts.Port)
	}

	target, err := resolveAndVerifyInitOutDir(opts.OutDir)
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	absOut := target.cleanOut

	effectiveRuntime, runtimeStatus, runtimeHint := resolveQuickstartRuntime(rtChoice)
	goos := quickstartGOOS()
	wsStorageMode := selectQuickstartWorkspaceStorage(goos, effectiveRuntime)

	apiToken, err := quickstartGenerateToken()
	if err != nil {
		return fmt.Errorf("generate API bearer token: %w", err)
	}
	apiTokenHash := sha256HexString(apiToken)

	apiAuthJSON, err := renderQuickstartAPIAuthJSON(apiTokenHash)
	if err != nil {
		return err
	}

	var (
		fleetToken    string
		fleetAuthJSON string
		fleetPort     int
		fleetCredPath string
	)
	if opts.Fleet {
		fleetPort = selectQuickstartFleetPort(opts.Port)
		fleetToken, err = quickstartGenerateToken()
		if err != nil {
			return fmt.Errorf("generate Fleet admin token: %w", err)
		}
		if fleetToken == apiToken {
			return errors.New("generated duplicate bearer token for fleet admin")
		}
		fleetAuthJSON, err = renderQuickstartFleetAuthJSON(sha256HexString(fleetToken))
		if err != nil {
			return err
		}
		fleetCredPath = filepath.Join(absOut, "secrets", "fleet-admins.json")
	}

	apiCredPath := filepath.Join(absOut, "secrets", "api-tokens.json")
	repoPath := filepath.Join(absOut, "data", "instances.json")

	configTOML := renderQuickstartConfigTOML(quickstartRenderParams{
		Runtime:          effectiveRuntime,
		WorkspaceStorage: wsStorageMode,
		Mode:             mode,
		Profile:          profile,
		Image:            image,
		Port:             opts.Port,
		APICredPath:      apiCredPath,
		RepoPath:         repoPath,
		FleetEnabled:     opts.Fleet,
		FleetPort:        fleetPort,
		FleetCredPath:    fleetCredPath,
	})
	envContent := renderQuickstartEnv(opts.Port, apiToken, opts.Fleet, fleetPort, fleetToken)

	dirs := []initDirSpec{
		{rel: "secrets", mode: 0o700},
		{rel: "data", mode: 0o700},
	}
	files := []initFileSpec{
		{name: "config.toml", content: configTOML, mode: 0o600},
		{name: "secrets/api-tokens.json", content: apiAuthJSON, mode: 0o600},
		{name: ".env", content: envContent, mode: 0o600},
	}
	if opts.Fleet {
		files = append(files, initFileSpec{
			name:    "secrets/fleet-admins.json",
			content: fleetAuthJSON,
			mode:    0o600,
		})
	}

	actualModes, err := writeInitBundleTarget(target, dirs, files, opts.Force)
	if err != nil {
		return err
	}

	writeQuickstartSummary(out, opts.OutDir, effectiveRuntime, runtimeStatus, runtimeHint, mode, profile, profileSpec.BuildDir, image, opts.Port, opts.Fleet, fleetPort, files, dirs, actualModes)
	return nil
}

func validateQuickstartImage(image string) error {
	if image == "" || !utf8.ValidString(image) {
		return errors.New("--image must be a non-empty valid UTF-8 image reference")
	}
	for _, r := range image {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("--image %q must not contain whitespace or control characters", image)
		}
	}
	return nil
}

func resolveQuickstartRuntime(choice string) (driver config.RuntimeDriver, status string, hint string) {
	switch choice {
	case string(config.RuntimeDockerDriver):
		return config.RuntimeDockerDriver, "explicit", ""
	case string(config.RuntimeAppleContainerDriver):
		return config.RuntimeAppleContainerDriver, "explicit", ""
	default:
		if quickstartProbeDocker() {
			return config.RuntimeDockerDriver, "auto-detected", ""
		}
		if quickstartProbeApple() {
			return config.RuntimeAppleContainerDriver, "auto-detected", ""
		}
		return config.RuntimeDockerDriver, "defaulted", "No running Docker daemon or Apple Container apiserver detected; start Docker Desktop / dockerd or run `container system start` before starting sandbox serve."
	}
}

func probeQuickstartDocker() bool {
	host, source := dockerdriver.ResolveEffectiveDockerHost("", false)
	if host == "" {
		return false
	}
	if strings.HasPrefix(host, "unix://") {
		sockPath := strings.TrimPrefix(host, "unix://")
		return dialQuickstartUnixSocket(sockPath)
	}
	// Explicit non-Unix DOCKER_HOST (or active non-Unix Docker context) configured.
	return source == dockerdriver.DockerHostSourceEnv || source == dockerdriver.DockerHostSourceDockerContext
}

func dialQuickstartUnixSocket(sockPath string) bool {
	if sockPath == "" {
		return false
	}
	info, err := os.Stat(sockPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return false
	}
	conn, err := net.DialTimeout("unix", sockPath, quickstartSocketTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func probeQuickstartAppleContainer() bool {
	if quickstartGOOS() != "darwin" {
		return false
	}
	if info, err := os.Stat(quickstartAppleBinaryPath); err != nil || info.IsDir() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), quickstartProbeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, quickstartAppleBinaryPath, "system", "status").CombinedOutput()
	if err != nil {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(string(out)))
	if lower == "" || strings.Contains(lower, "not running") || strings.Contains(lower, "unregistered") || strings.Contains(lower, "stopped") {
		return false
	}
	return strings.Contains(lower, "running")
}

// selectQuickstartWorkspaceStorage picks OS- and runtime-safe workspace storage:
// - docker (darwin & linux): docker_volume (avoids macOS UID 501 vs 1000:1000 POSIX mismatch)
// - apple_container: named volumes managed automatically by cmd/workspace_storage.go
func selectQuickstartWorkspaceStorage(_ string, drv config.RuntimeDriver) config.WorkspaceStorageMode {
	if drv == config.RuntimeAppleContainerDriver {
		return config.WorkspaceStorageDockerVolume
	}
	return config.WorkspaceStorageDockerVolume
}

func selectQuickstartFleetPort(apiPort int) int {
	if apiPort == quickstartFleetPort {
		return quickstartFleetAltPort
	}
	return quickstartFleetPort
}

func generateQuickstartBearerToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func sha256HexString(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func renderQuickstartAPIAuthJSON(tokenSHA256 string) (string, error) {
	doc := quickstartAPIAuthDoc{
		Version: 1,
		Principals: []quickstartAPIAuthAccount{
			{
				Subject:     "sandbox-local",
				TenantID:    "sandbox-local",
				TokenSHA256: tokenSHA256,
				Scopes: []string{
					"instances:admin",
					"composable:read",
					"composable:rw",
					"composable:grant",
				},
			},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal api-tokens.json: %w", err)
	}
	return string(raw) + "\n", nil
}

func renderQuickstartFleetAuthJSON(tokenSHA256 string) (string, error) {
	doc := quickstartFleetAuthDoc{
		Version: 1,
		Admins: []quickstartFleetAdminRec{
			{
				Subject:     "solo-ops",
				Role:        "fleet_admin",
				TokenSHA256: tokenSHA256,
				Scopes:      []string{"fleet:read"},
			},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal fleet-admins.json: %w", err)
	}
	return string(raw) + "\n", nil
}

type quickstartRenderParams struct {
	Runtime          config.RuntimeDriver
	WorkspaceStorage config.WorkspaceStorageMode
	Mode             string
	Profile          string
	Image            string
	Port             int
	APICredPath      string
	RepoPath         string
	FleetEnabled     bool
	FleetPort        int
	FleetCredPath    string
}

func quickstartPullPolicyForImage(image string) config.DockerPullPolicy {
	if strings.HasSuffix(image, ":local") {
		return config.DockerPullNever
	}
	return config.DockerPullIfNotPresent
}

func renderQuickstartConfigTOML(p quickstartRenderParams) string {
	var b strings.Builder
	pullPolicy := quickstartPullPolicyForImage(p.Image)

	fmt.Fprintf(&b, `# Generated by 'sandbox quickstart'.
# Loopback-only local development configuration with zero-trust bearer_file auth.

[application]
name = "sandbox"
mode = "development"

[server.api]
host = "127.0.0.1"
port = %d

[server.api_auth]
mode = "bearer_file"
credentials_file = %s

[repository]
driver = "file"

[repository.file]
path = %s

[runtime]
driver = %s
`,
		p.Port,
		encodeTOMLBasicString(p.APICredPath),
		encodeTOMLBasicString(p.RepoPath),
		encodeTOMLBasicString(string(p.Runtime)),
	)

	switch p.Runtime {
	case config.RuntimeAppleContainerDriver:
		fmt.Fprintf(&b, `
[runtime.apple_container]
binary_path = %s
image = %s
pull_policy = %s
cpus = 2
memory_bytes = 2147483648
pids_limit = 512
user = "1000:1000"
command = ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
namespace = "sandbox-local"
controller_id = "sandbox-quickstart"
projected_tmpfs_bytes = %d
network_mode = "none"
operation_timeout_seconds = 30
pull_timeout_seconds = 300
stop_timeout_seconds = 10
`,
			encodeTOMLBasicString(quickstartAppleBinaryPath),
			encodeTOMLBasicString(p.Image),
			encodeTOMLBasicString(string(pullPolicy)),
			quickstartProjectedTmpfs,
		)
	default:
		// Intentionally omit runtime.docker.host so driver/docker auto-detects
		// local Docker sockets without embedding $HOME paths in config.toml.
		fmt.Fprintf(&b, `
[runtime.docker]
image = %s
pull_policy = %s
memory_bytes = 2147483648
nano_cpus = 2000000000
pids_limit = 512
projected_tmpfs_bytes = %d
operation_timeout_seconds = 30
pull_timeout_seconds = 120
stop_timeout_seconds = 5
user = "1000:1000"
command = ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
namespace = "sandbox-local"
controller_id = "sandbox-quickstart"

[runtime.docker.workspace_storage]
mode = %s
`,
			encodeTOMLBasicString(p.Image),
			encodeTOMLBasicString(string(pullPolicy)),
			quickstartProjectedTmpfs,
			encodeTOMLBasicString(string(p.WorkspaceStorage)),
		)
	}

	if p.Mode == "composable" {
		b.WriteString(`
[composable]
enabled = true
default_workload_user = "1000:1000"
max_total_slots = 16
max_total_memory_bytes = 8589934592
max_workspace_slots = 4
max_workspace_memory_bytes = 4294967296
slot_idle_ttl_seconds = 600
slot_idle_protected_capabilities = ["coding-data", "coding-dev", "coding", "full"]
`)
		if p.Profile == "full" {
			// Composite capabilities require all declared composite_provides targets to be enabled.
			b.WriteString(`
[capabilities.coding]
enabled = true

[capabilities.browser]
enabled = true

[capabilities.desktop]
enabled = true
`)
		}
		fmt.Fprintf(&b, `
[capabilities.%s]
enabled = true
image = %s
workspace_mount_mode = "rw"
warm_min_ready = 0
warm_max_idle = 0
`,
			p.Profile,
			encodeTOMLBasicString(p.Image),
		)
	} else {
		b.WriteString(`
[composable]
enabled = false
`)
	}

	if p.FleetEnabled {
		fmt.Fprintf(&b, `
[fleet]
enabled = true
mode = "solo"
host = "127.0.0.1"
port = %d

[fleet.auth]
mode = "bearer_file"
credentials_file = %s
`,
			p.FleetPort,
			encodeTOMLBasicString(p.FleetCredPath),
		)
	}

	b.WriteString(`
[logger]
level = "info"
`)
	return b.String()
}

func renderQuickstartEnv(port int, apiToken string, fleetEnabled bool, fleetPort int, fleetToken string) string {
	var b strings.Builder
	b.WriteString("# Generated by 'sandbox quickstart' (mode 0600; do not commit).\n")
	b.WriteString("# Source before calling the sandbox API: set -a && source .env && set +a\n")
	fmt.Fprintf(&b, "SANDBOX_URL=http://127.0.0.1:%d\n", port)
	fmt.Fprintf(&b, "SANDBOX_TOKEN=%s\n", apiToken)
	if fleetEnabled {
		fmt.Fprintf(&b, "SANDBOX_FLEET_URL=http://127.0.0.1:%d\n", fleetPort)
		fmt.Fprintf(&b, "SANDBOX_FLEET_TOKEN=%s\n", fleetToken)
	}
	return b.String()
}

func writeQuickstartSummary(
	out io.Writer,
	outDir string,
	effectiveRuntime config.RuntimeDriver,
	runtimeStatus string,
	runtimeHint string,
	mode string,
	profile string,
	buildDir string,
	image string,
	port int,
	fleetEnabled bool,
	fleetPort int,
	files []initFileSpec,
	dirs []initDirSpec,
	actualModes map[string]os.FileMode,
) {
	cfgDisplay := shellQuotePath(filepath.Join(outDir, "config.toml"))
	envDisplay := shellQuotePath(filepath.Join(outDir, ".env"))

	_, _ = fmt.Fprintf(out, "Initialized local sandbox quickstart in %s\n", outDir)
	_, _ = fmt.Fprintf(out, "  runtime: %s (%s)\n", effectiveRuntime, runtimeStatus)
	_, _ = fmt.Fprintf(out, "  mode:    %s\n", mode)
	_, _ = fmt.Fprintf(out, "  profile: %s\n", profile)
	_, _ = fmt.Fprintf(out, "  image:   %s\n", image)
	_, _ = fmt.Fprintf(out, "  api:     http://127.0.0.1:%d\n", port)
	if fleetEnabled {
		_, _ = fmt.Fprintf(out, "  fleet:   http://127.0.0.1:%d/login (admin token stored in .env)\n", fleetPort)
	}
	for _, f := range files {
		_, _ = fmt.Fprintf(out, "  - %s (mode %04o)\n", filepath.Join(outDir, f.name), f.mode)
	}
	for _, d := range dirs {
		_, _ = fmt.Fprintf(out, "  - %s/ (mode %04o)\n", filepath.Join(outDir, d.rel), actualModes[d.rel])
	}
	if runtimeHint != "" {
		_, _ = fmt.Fprintf(out, "\nNote: %s\n", runtimeHint)
	}

	buildTool := "docker"
	if effectiveRuntime == config.RuntimeAppleContainerDriver {
		buildTool = "container"
	}

	_, _ = fmt.Fprintf(out, "\nNext steps:\n")
	if buildDir != "" && strings.HasSuffix(image, ":local") {
		_, _ = fmt.Fprintf(out, "  1. Build the local image (if not yet built) and run preflight checks:\n")
		_, _ = fmt.Fprintf(out, "       %s build -t %s %s\n", buildTool, shellQuotePath(image), buildDir)
		_, _ = fmt.Fprintf(out, "       sandbox doctor --config %s\n", cfgDisplay)
	} else {
		_, _ = fmt.Fprintf(out, "  1. Run preflight checks:\n")
		_, _ = fmt.Fprintf(out, "       sandbox doctor --config %s\n", cfgDisplay)
	}
	_, _ = fmt.Fprintf(out, "  2. Start the sandbox server:\n")
	_, _ = fmt.Fprintf(out, "       sandbox serve --config %s\n", cfgDisplay)
	_, _ = fmt.Fprintf(out, "  3. Load credentials from .env (raw token is never printed):\n")
	_, _ = fmt.Fprintf(out, "       set -a && source %s && set +a\n", envDisplay)
}
