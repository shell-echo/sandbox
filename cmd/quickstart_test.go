package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

func stubQuickstartProbes(t *testing.T, goos string, dockerLive, appleLive bool) {
	t.Helper()
	origGOOS := quickstartGOOS
	origDocker := quickstartProbeDocker
	origApple := quickstartProbeApple
	quickstartGOOS = func() string { return goos }
	quickstartProbeDocker = func() bool { return dockerLive }
	quickstartProbeApple = func() bool { return appleLive }
	t.Cleanup(func() {
		quickstartGOOS = origGOOS
		quickstartProbeDocker = origDocker
		quickstartProbeApple = origApple
	})
}

func parseDotenvSimple(t *testing.T, raw string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("invalid dotenv line %q", line)
		}
		out[k] = v
	}
	return out
}

func TestRunQuickstartProfilesModesRuntimesConfigLoadAndSecrets(t *testing.T) {
	saveGlobalConfigsForTest(t)

	cases := []struct {
		name            string
		goos            string
		dockerLive      bool
		appleLive       bool
		opts            quickstartOptions
		wantDriver      config.RuntimeDriver
		wantProfile     string
		wantImage       string
		wantComposable  bool
		wantFleet       bool
		wantFleetPort   int
		wantRuntimeHint bool
	}{
		{
			name:       "default_profile_coding_dev_auto_docker_composable_darwin",
			goos:       "darwin",
			dockerLive: true,
			appleLive:  true,
			opts: quickstartOptions{
				Runtime: "auto",
				Mode:    "composable",
				Port:    18080,
			},
			wantDriver:     config.RuntimeDockerDriver,
			wantProfile:    "coding-dev",
			wantImage:      "sandbox/coding-dev:local",
			wantComposable: true,
		},
		{
			name:       "coding_data_auto_apple_container_composable_darwin",
			goos:       "darwin",
			dockerLive: false,
			appleLive:  true,
			opts: quickstartOptions{
				Runtime: "auto",
				Mode:    "composable",
				Profile: "coding-data",
				Port:    18081,
			},
			wantDriver:     config.RuntimeAppleContainerDriver,
			wantProfile:    "coding-data",
			wantImage:      "sandbox/coding-data:local",
			wantComposable: true,
		},
		{
			name:       "coding_profile_auto_fallback_hint_instances_with_image_override",
			goos:       "linux",
			dockerLive: false,
			appleLive:  false,
			opts: quickstartOptions{
				Runtime: "auto",
				Mode:    "instances",
				Profile: "coding",
				Image:   "ghcr.io/example/coding-data:1.0.0",
				Port:    18082,
			},
			wantDriver:      config.RuntimeDockerDriver,
			wantProfile:     "coding",
			wantImage:       "ghcr.io/example/coding-data:1.0.0",
			wantComposable:  false,
			wantRuntimeHint: true,
		},
		{
			name:       "coding_profile_default_alpine_image_composable",
			goos:       "linux",
			dockerLive: true,
			appleLive:  false,
			opts: quickstartOptions{
				Runtime: "docker",
				Mode:    "composable",
				Profile: "coding",
				Port:    18084,
			},
			wantDriver:     config.RuntimeDockerDriver,
			wantProfile:    "coding",
			wantImage:      "alpine:3.24",
			wantComposable: true,
		},
		{
			name:       "full_profile_composable_enables_composite_dependencies",
			goos:       "linux",
			dockerLive: true,
			appleLive:  false,
			opts: quickstartOptions{
				Runtime: "docker",
				Mode:    "composable",
				Profile: "full",
				Port:    18085,
			},
			wantDriver:     config.RuntimeDockerDriver,
			wantProfile:    "full",
			wantImage:      "sandbox/full:local",
			wantComposable: true,
		},
		{
			name:       "explicit_docker_instances_with_fleet_and_port_collision_avoidance",
			goos:       "linux",
			dockerLive: false,
			appleLive:  false,
			opts: quickstartOptions{
				Runtime: "docker",
				Mode:    "instances",
				Profile: "coding-data",
				Port:    8088,
				Fleet:   true,
			},
			wantDriver:     config.RuntimeDockerDriver,
			wantProfile:    "coding-data",
			wantImage:      "sandbox/coding-data:local",
			wantComposable: false,
			wantFleet:      true,
			wantFleetPort:  8089,
		},
		{
			name:       "explicit_apple_container_composable_with_fleet",
			goos:       "darwin",
			dockerLive: true,
			appleLive:  false,
			opts: quickstartOptions{
				Runtime: "apple_container",
				Mode:    "composable",
				Profile: "coding-dev",
				Port:    18083,
				Fleet:   true,
			},
			wantDriver:     config.RuntimeAppleContainerDriver,
			wantProfile:    "coding-dev",
			wantImage:      "sandbox/coding-dev:local",
			wantComposable: true,
			wantFleet:      true,
			wantFleetPort:  8088,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubQuickstartProbes(t, tc.goos, tc.dockerLive, tc.appleLive)
			t.Setenv("HOME", "/fake/home/secret-user-should-not-leak")

			outDir := filepath.Join(t.TempDir(), "local-sandbox")
			opts := tc.opts
			opts.OutDir = outDir

			var stdout bytes.Buffer
			if err := runQuickstart(opts, &stdout); err != nil {
				t.Fatalf("runQuickstart failed: %v", err)
			}

			// Verify directory permissions.
			for _, sub := range []string{"secrets", "data"} {
				info, err := os.Lstat(filepath.Join(outDir, sub))
				if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
					t.Fatalf("subdir %s invalid: info=%v err=%v", sub, info, err)
				}
			}

			// Verify strict 0600 permissions on generated files and absence of consumer-specific YAML.
			for _, name := range []string{"config.toml", ".env", "secrets/api-tokens.json"} {
				info, err := os.Lstat(filepath.Join(outDir, name))
				if err != nil || !info.Mode().IsRegular() {
					t.Fatalf("file %s missing: err=%v", name, err)
				}
				if info.Mode().Perm() != 0o600 {
					t.Fatalf("file %s mode=%04o want 0600", name, info.Mode().Perm())
				}
			}
			entries, err := os.ReadDir(outDir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasSuffix(entry.Name(), ".yaml") || strings.HasSuffix(entry.Name(), ".yml") {
					t.Fatalf("unexpected consumer YAML file generated: %s", entry.Name())
				}
			}

			// Parse .env and verify raw secrets are NEVER leaked to stdout or config.toml.
			envRaw, err := os.ReadFile(filepath.Join(outDir, ".env"))
			if err != nil {
				t.Fatal(err)
			}
			envMap := parseDotenvSimple(t, string(envRaw))
			apiToken := envMap["SANDBOX_TOKEN"]
			if len(apiToken) != 64 {
				t.Fatalf("SANDBOX_TOKEN len=%d want 64 hex chars", len(apiToken))
			}
			if _, err := hex.DecodeString(apiToken); err != nil {
				t.Fatalf("SANDBOX_TOKEN is not valid hex: %v", err)
			}
			if gotURL, wantURL := envMap["SANDBOX_URL"], fmt.Sprintf("http://127.0.0.1:%d", opts.Port); gotURL != wantURL {
				t.Fatalf("SANDBOX_URL=%q want %q", gotURL, wantURL)
			}

			cfgRaw, err := os.ReadFile(filepath.Join(outDir, "config.toml"))
			if err != nil {
				t.Fatal(err)
			}
			apiAuthRaw, err := os.ReadFile(filepath.Join(outDir, "secrets", "api-tokens.json"))
			if err != nil {
				t.Fatal(err)
			}
			for label, body := range map[string]string{
				"stdout":          stdout.String(),
				"config.toml":     string(cfgRaw),
				".env":            string(envRaw),
				"api-tokens.json": string(apiAuthRaw),
			} {
				if label != ".env" && strings.Contains(body, apiToken) {
					t.Fatalf("%s leaked raw SANDBOX_TOKEN", label)
				}
				if strings.Contains(body, "secret-user-should-not-leak") || strings.Contains(body, "docker.sock") {
					t.Fatalf("%s leaked $HOME or Docker socket path:\n%s", label, body)
				}
				lower := strings.ToLower(body)
				if strings.Contains(lower, "deer"+"flow") || strings.Contains(lower, "skill") {
					t.Fatalf("%s must remain 100%% generic without consumer-specific identifiers:\n%s", label, body)
				}
			}

			if tc.wantRuntimeHint != strings.Contains(stdout.String(), "container system start") {
				t.Fatalf("runtime hint presence=%v want %v\nstdout:\n%s", strings.Contains(stdout.String(), "container system start"), tc.wantRuntimeHint, stdout.String())
			}

			// Verify API tokens file parses cleanly via middleware.LoadLocalAuthenticator
			// and authenticates the raw token from .env with generic subject/tenant and exact scopes.
			apiCredPath := filepath.Join(outDir, "secrets", "api-tokens.json")
			auth, err := middleware.LoadLocalAuthenticator(apiCredPath)
			if err != nil {
				t.Fatalf("LoadLocalAuthenticator failed: %v", err)
			}
			principal, ok := auth.Authenticate("Bearer " + apiToken)
			if !ok {
				t.Fatal("generated SANDBOX_TOKEN failed authentication against secrets/api-tokens.json")
			}
			if principal.Subject != "sandbox-local" || principal.TenantID != "sandbox-local" {
				t.Fatalf("unexpected principal identity: subject=%q tenant=%q", principal.Subject, principal.TenantID)
			}
			for _, scope := range []string{
				middleware.ScopeInstancesAdmin,
				middleware.ScopeComposableRd,
				middleware.ScopeComposableRW,
				middleware.ScopeComposableGrt,
			} {
				if !principal.HasScope(scope) {
					t.Fatalf("principal missing required scope %q", scope)
				}
			}

			// Verify generated config.toml passes strict config.Load AND matches expected settings.
			cfgPath := filepath.Join(outDir, "config.toml")
			if err := config.Load(cfgPath); err != nil {
				t.Fatalf("config.Load(%s) failed: %v\n%s", cfgPath, err, cfgRaw)
			}
			if config.Application.Mode != config.ApplicationDevelopmentMode {
				t.Fatalf("application.mode=%q want development", config.Application.Mode)
			}
			if config.Server.API.Host != "127.0.0.1" || config.Server.API.Port != opts.Port {
				t.Fatalf("server.api=%s:%d want 127.0.0.1:%d", config.Server.API.Host, config.Server.API.Port, opts.Port)
			}
			if config.Server.APIAuth.Mode != config.LocalAPIAuthBearerFile || config.Server.APIAuth.CredentialsFile != apiCredPath {
				t.Fatalf("server.api_auth=%+v", config.Server.APIAuth)
			}
			if config.Runtime.Driver != tc.wantDriver {
				t.Fatalf("runtime.driver=%q want %q", config.Runtime.Driver, tc.wantDriver)
			}
			switch tc.wantDriver {
			case config.RuntimeDockerDriver:
				if config.Runtime.Docker.Host != "" {
					t.Fatalf("runtime.docker.host must be empty (auto-detected at runtime), got %q", config.Runtime.Docker.Host)
				}
				if config.Runtime.Docker.ProjectedTmpfsBytes != quickstartProjectedTmpfs {
					t.Fatalf("runtime.docker.projected_tmpfs_bytes=%d want %d", config.Runtime.Docker.ProjectedTmpfsBytes, quickstartProjectedTmpfs)
				}
				if config.Runtime.Docker.Namespace != "sandbox-local" || config.Runtime.Docker.ControllerID != "sandbox-quickstart" {
					t.Fatalf("unexpected docker namespace/controller_id: %q / %q", config.Runtime.Docker.Namespace, config.Runtime.Docker.ControllerID)
				}
				if config.Runtime.Docker.WorkspaceStorage.EffectiveMode() != config.WorkspaceStorageDockerVolume {
					t.Fatalf("workspace_storage.mode=%q want docker_volume", config.Runtime.Docker.WorkspaceStorage.EffectiveMode())
				}
				if config.Runtime.Docker.Image != tc.wantImage {
					t.Fatalf("runtime.docker.image=%q want %q", config.Runtime.Docker.Image, tc.wantImage)
				}
			case config.RuntimeAppleContainerDriver:
				if config.Runtime.AppleContainer.ProjectedTmpfsBytes != quickstartProjectedTmpfs {
					t.Fatalf("runtime.apple_container.projected_tmpfs_bytes=%d want %d", config.Runtime.AppleContainer.ProjectedTmpfsBytes, quickstartProjectedTmpfs)
				}
				if config.Runtime.AppleContainer.Namespace != "sandbox-local" || config.Runtime.AppleContainer.ControllerID != "sandbox-quickstart" {
					t.Fatalf("unexpected apple_container namespace/controller_id: %q / %q", config.Runtime.AppleContainer.Namespace, config.Runtime.AppleContainer.ControllerID)
				}
				if config.Runtime.AppleContainer.Image != tc.wantImage {
					t.Fatalf("runtime.apple_container.image=%q want %q", config.Runtime.AppleContainer.Image, tc.wantImage)
				}
			}

			if config.Composable.Enabled != tc.wantComposable {
				t.Fatalf("composable.enabled=%v want %v", config.Composable.Enabled, tc.wantComposable)
			}
			if tc.wantComposable {
				caps := config.CloneCapabilities()
				profCap, ok := caps[tc.wantProfile]
				if !ok || profCap.Enabled == nil || !*profCap.Enabled || profCap.Image != tc.wantImage {
					t.Fatalf("capabilities.%s unexpected: %+v", tc.wantProfile, profCap)
				}
				reg, err := composable.Compile(composable.CompileInput{
					Overrides: caps,
					Policy:    composable.PolicyFromConfig(config.Composable),
				})
				if err != nil {
					t.Fatalf("composable.Compile failed: %v", err)
				}
				if _, ok := reg.Get(tc.wantProfile); !ok {
					t.Fatalf("compiled capability registry missing %s", tc.wantProfile)
				}
			}

			// Verify Fleet scaffolding when --fleet is enabled (and absent when disabled).
			fleetCredPath := filepath.Join(outDir, "secrets", "fleet-admins.json")
			if tc.wantFleet {
				if !config.Fleet.Enabled || config.Fleet.EffectiveMode() != config.FleetModeSolo ||
					config.Fleet.Host != "127.0.0.1" || config.Fleet.Port != tc.wantFleetPort ||
					config.Fleet.Auth.Mode != config.FleetAuthBearerFile || config.Fleet.Auth.CredentialsFile != fleetCredPath {
					t.Fatalf("fleet config unexpected: %+v", config.Fleet)
				}
				info, err := os.Lstat(fleetCredPath)
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("fleet-admins.json invalid: info=%v err=%v", info, err)
				}
				fleetToken := envMap["SANDBOX_FLEET_TOKEN"]
				if len(fleetToken) != 64 || fleetToken == apiToken {
					t.Fatalf("SANDBOX_FLEET_TOKEN invalid or collides with SANDBOX_TOKEN")
				}
				if strings.Contains(stdout.String(), fleetToken) || strings.Contains(string(cfgRaw), fleetToken) {
					t.Fatal("raw SANDBOX_FLEET_TOKEN leaked to stdout or config.toml")
				}
				fleetJSONRaw, err := os.ReadFile(fleetCredPath)
				if err != nil {
					t.Fatal(err)
				}
				var fleetDoc quickstartFleetAuthDoc
				if err := json.Unmarshal(fleetJSONRaw, &fleetDoc); err != nil {
					t.Fatalf("parse fleet-admins.json: %v", err)
				}
				wantHash := sha256.Sum256([]byte(fleetToken))
				if fleetDoc.Version != 1 || len(fleetDoc.Admins) != 1 ||
					fleetDoc.Admins[0].Role != "fleet_admin" ||
					fleetDoc.Admins[0].TokenSHA256 != hex.EncodeToString(wantHash[:]) ||
					len(fleetDoc.Admins[0].Scopes) != 1 || fleetDoc.Admins[0].Scopes[0] != "fleet:read" {
					t.Fatalf("unexpected fleet-admins.json: %+v", fleetDoc)
				}
			} else {
				if config.Fleet != nil && config.Fleet.Enabled {
					t.Fatalf("fleet should be disabled by default: %+v", config.Fleet)
				}
				if _, err := os.Lstat(fleetCredPath); !os.IsNotExist(err) {
					t.Fatalf("fleet-admins.json must not be created when --fleet=false (err=%v)", err)
				}
			}

			// Verify generated config passes sandbox doctor cleanly (healthy=true).
			var docOut bytes.Buffer
			if err := runDoctor(cfgPath, true, &docOut); err != nil {
				t.Fatalf("runDoctor(%s) failed: %v\n%s", cfgPath, err, docOut.String())
			}
			var report doctorReport
			if err := json.Unmarshal(docOut.Bytes(), &report); err != nil {
				t.Fatalf("parse doctor JSON: %v\n%s", err, docOut.String())
			}
			if !report.Healthy {
				t.Fatalf("doctor report unhealthy: %+v", report)
			}
		})
	}
}

func TestRunQuickstartOverwriteGuardAndForce(t *testing.T) {
	saveGlobalConfigsForTest(t)
	stubQuickstartProbes(t, "darwin", true, false)

	dir := t.TempDir()
	opts := quickstartOptions{
		OutDir:  dir,
		Runtime: "docker",
		Mode:    "composable",
		Profile: "coding-dev",
		Port:    18090,
	}
	if err := runQuickstart(opts, &bytes.Buffer{}); err != nil {
		t.Fatalf("initial runQuickstart: %v", err)
	}
	firstEnv, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}

	// Second run without --force MUST refuse overwrite and leave files untouched.
	if err := runQuickstart(opts, &bytes.Buffer{}); err == nil {
		t.Fatal("expected overwrite refusal without --force")
	}
	afterRefusalEnv, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstEnv, afterRefusalEnv) {
		t.Fatal(".env changed despite overwrite refusal")
	}

	// Re-run with --force succeeds, rotates token, and preserves 0600 permissions.
	opts.Force = true
	if err := runQuickstart(opts, &bytes.Buffer{}); err != nil {
		t.Fatalf("runQuickstart --force failed: %v", err)
	}
	secondEnv, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(firstEnv, secondEnv) {
		t.Fatal("expected --force run to rotate SANDBOX_TOKEN")
	}
	info, err := os.Lstat(filepath.Join(dir, "secrets", "api-tokens.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets/api-tokens.json mode after --force invalid: info=%v err=%v", info, err)
	}
}

func TestRunQuickstartInvalidFlags(t *testing.T) {
	dir := t.TempDir()
	invalid := []struct {
		name string
		opts quickstartOptions
	}{
		{
			name: "bad_runtime",
			opts: quickstartOptions{OutDir: dir, Runtime: "kubernetes", Mode: "composable", Profile: "coding-dev", Port: 8080},
		},
		{
			name: "bad_mode",
			opts: quickstartOptions{OutDir: dir, Runtime: "docker", Mode: "provider", Profile: "coding-dev", Port: 8080},
		},
		{
			name: "bad_profile",
			opts: quickstartOptions{OutDir: dir, Runtime: "docker", Mode: "composable", Profile: "unknown-profile", Port: 8080},
		},
		{
			name: "port_zero",
			opts: quickstartOptions{OutDir: dir, Runtime: "docker", Mode: "composable", Profile: "coding-dev", Port: 0},
		},
		{
			name: "port_too_high",
			opts: quickstartOptions{OutDir: dir, Runtime: "docker", Mode: "composable", Profile: "coding-dev", Port: 65536},
		},
		{
			name: "image_with_whitespace",
			opts: quickstartOptions{OutDir: dir, Runtime: "docker", Mode: "composable", Profile: "coding-dev", Image: "sandbox/coding dev:local", Port: 8080},
		},
		{
			name: "out_with_control_char",
			opts: quickstartOptions{OutDir: filepath.Join(dir, "bad\x00dir"), Runtime: "docker", Mode: "composable", Profile: "coding-dev", Port: 8080},
		},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := runQuickstart(tc.opts, &bytes.Buffer{}); err == nil {
				t.Fatalf("expected error for invalid case %s", tc.name)
			}
		})
	}
}

func TestQuickstartCommandFlagsRegistered(t *testing.T) {
	for _, flag := range []string{"out", "runtime", "mode", "profile", "image", "port", "fleet", "force"} {
		if quickstartCmd.Flags().Lookup(flag) == nil {
			t.Errorf("quickstart flag --%s not registered", flag)
		}
	}
	if quickstartCmd.Flags().Lookup("deer"+"flow") != nil {
		t.Errorf("consumer-specific flag must not be registered on generic quickstart command")
	}
}

func TestProbeQuickstartDocker(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "qs-sock-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	liveSock := filepath.Join(sockDir, "docker.sock")
	ln, err := net.Listen("unix", liveSock)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	t.Setenv("DOCKER_HOST", "unix://"+liveSock)
	if !probeQuickstartDocker() {
		t.Fatal("expected probeQuickstartDocker to return true for live unix socket")
	}

	t.Setenv("DOCKER_HOST", "unix://"+filepath.Join(sockDir, "missing.sock"))
	if probeQuickstartDocker() {
		t.Fatal("expected probeQuickstartDocker to return false for missing unix socket")
	}

	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:2375")
	if !probeQuickstartDocker() {
		t.Fatal("expected probeQuickstartDocker to return true for explicit non-unix DOCKER_HOST")
	}
}
