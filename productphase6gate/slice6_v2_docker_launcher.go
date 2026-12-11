//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

// slice6V2PrincipalConfigAttachment describes the optional read-only private
// runtime configuration file and non-secret env/args injected into a container.
type slice6V2PrincipalConfigAttachment struct {
	HostConfigPath      string
	ContainerConfigPath string
	ConfigDigest        string
	ExtraArgs           []string
	Env                 []string
	ReadySocketHostPath string
}

// slice6V2DockerExecFn executes a single docker CLI invocation.
type slice6V2DockerExecFn func(ctx context.Context, args ...string) ([]byte, error)

// slice6V2DockerLauncher implements slice6V2PrincipalLauncher using real
// Docker CLI calls (`docker create`, `docker network connect`, `docker start`,
// `docker inspect`, `docker stop`, `docker rm`).
type slice6V2DockerLauncher struct {
	profile       phase6security.ProfileV2
	principalBy   map[string]phase6security.Principal
	netName       func(string) string
	configFor     func(deploymentName string) (slice6V2PrincipalConfigAttachment, bool, error)
	execDocker    slice6V2DockerExecFn
	pollInterval  time.Duration
	readyTimeout  time.Duration
	skipHostMkdir bool
}

type slice6V2DockerLauncherOption func(*slice6V2DockerLauncher)

func withSlice6V2DockerExec(fn slice6V2DockerExecFn) slice6V2DockerLauncherOption {
	return func(l *slice6V2DockerLauncher) {
		l.execDocker = fn
	}
}

func withSlice6V2ConfigProvider(fn func(string) (slice6V2PrincipalConfigAttachment, bool, error)) slice6V2DockerLauncherOption {
	return func(l *slice6V2DockerLauncher) {
		l.configFor = fn
	}
}

func withSlice6V2PollTiming(interval, timeout time.Duration) slice6V2DockerLauncherOption {
	return func(l *slice6V2DockerLauncher) {
		if interval > 0 {
			l.pollInterval = interval
		}
		if timeout > 0 {
			l.readyTimeout = timeout
		}
	}
}

func withSlice6V2SkipHostMkdir(skip bool) slice6V2DockerLauncherOption {
	return func(l *slice6V2DockerLauncher) {
		l.skipHostMkdir = skip
	}
}

func newSlice6V2DockerLauncher(
	profile phase6security.ProfileV2,
	netName func(string) string,
	opts ...slice6V2DockerLauncherOption,
) (*slice6V2DockerLauncher, error) {
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("profile validate: %w", err)
	}
	byName := make(map[string]phase6security.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		byName[p.Name] = p
	}
	l := &slice6V2DockerLauncher{
		profile:      profile,
		principalBy:  byName,
		netName:      netName,
		pollInterval: 100 * time.Millisecond,
		readyTimeout: 30 * time.Second,
		execDocker: func(ctx context.Context, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, "docker", args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return out, fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			return out, nil
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(l)
		}
	}
	return l, nil
}

// buildDockerCreateArgs produces the deterministic `docker create` argument
// vector and extra network names (for `docker network connect`) for one
// ProfileV2 principal.
func (l *slice6V2DockerLauncher) buildDockerCreateArgs(
	spec slice6V2ProductionLaunchSpec,
	mounts []slice6V2VolumeBinding,
	cfg *slice6V2PrincipalConfigAttachment,
) (createArgs []string, extraNetworks []string, err error) {
	principal, ok := l.principalBy[spec.DeploymentName]
	if !ok {
		return nil, nil, fmt.Errorf("unknown principal %q", spec.DeploymentName)
	}
	if spec.ImageDigest == "" || spec.BinaryPath == "" {
		return nil, nil, fmt.Errorf("principal %s missing image digest or binary path", spec.DeploymentName)
	}

	args := []string{"create"}
	args = append(args, spec.DockerFlags...)

	// Append volume / tmpfs mounts deterministically.
	for _, m := range mounts {
		if m.MountPath == "" {
			return nil, nil, fmt.Errorf("principal %s has mount with empty target path", spec.DeploymentName)
		}
		if m.Kind == "tmpfs" || m.HostPath == "" {
			opts := "rw,noexec,nosuid,nodev"
			if m.ReadOnly {
				opts = "ro,noexec,nosuid,nodev"
			}
			if m.MaxBytes > 0 {
				opts += ",size=" + strconv.FormatInt(m.MaxBytes, 10)
			}
			args = append(args, "--tmpfs", m.MountPath+":"+opts)
			continue
		}
		if !l.skipHostMkdir && m.Kind != "daemon_socket" {
			if mkErr := os.MkdirAll(m.HostPath, 0o750); mkErr != nil {
				return nil, nil, fmt.Errorf("mkdir host volume %s for %s: %w", m.HostPath, spec.DeploymentName, mkErr)
			}
		}
		mountSpec := fmt.Sprintf("type=bind,source=%s,target=%s", m.HostPath, m.MountPath)
		if m.ReadOnly {
			mountSpec += ",readonly"
		}
		args = append(args, "--mount", mountSpec)
	}

	// Optional private read-only runtime config file and non-secret env vars.
	if cfg != nil {
		if cfg.HostConfigPath != "" && cfg.ContainerConfigPath != "" {
			args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=%s,readonly", cfg.HostConfigPath, cfg.ContainerConfigPath))
		}
		for _, envEntry := range cfg.Env {
			args = append(args, "-e", envEntry)
		}
	}

	// Override entrypoint directly to the verified production binary (never /bin/sh).
	args = append(args, "--entrypoint", spec.BinaryPath)
	args = append(args, spec.ImageDigest)
	args = append(args, spec.Args...)
	if cfg != nil && len(cfg.ExtraArgs) > 0 {
		args = append(args, cfg.ExtraArgs...)
	}

	// Secondary networks are attached between `docker create` and `docker start`.
	if len(principal.Networks) > 1 {
		extraNetworks = make([]string, 0, len(principal.Networks)-1)
		for _, rawNet := range principal.Networks[1:] {
			n := rawNet
			if l.netName != nil {
				n = l.netName(rawNet)
			}
			extraNetworks = append(extraNetworks, n)
		}
	}
	return args, extraNetworks, nil
}

func (l *slice6V2DockerLauncher) StartPrincipal(
	ctx context.Context,
	spec slice6V2ProductionLaunchSpec,
	mounts []slice6V2VolumeBinding,
) (string, []byte, string, error) {
	var cfgPtr *slice6V2PrincipalConfigAttachment
	configDigest := ""
	if l.configFor != nil {
		att, ok, err := l.configFor(spec.DeploymentName)
		if err != nil {
			return "", nil, "", fmt.Errorf("config for %s: %w", spec.DeploymentName, err)
		}
		if ok {
			cfgPtr = &att
			configDigest = att.ConfigDigest
		}
	}

	createArgs, extraNets, err := l.buildDockerCreateArgs(spec, mounts, cfgPtr)
	if err != nil {
		return "", nil, "", err
	}

	out, err := l.execDocker(ctx, createArgs...)
	if err != nil {
		return "", nil, "", fmt.Errorf("create %s: %w", spec.DeploymentName, err)
	}
	containerID := strings.TrimSpace(string(out))
	if containerID == "" {
		return "", nil, "", fmt.Errorf("create %s returned empty container ID", spec.DeploymentName)
	}

	for _, netName := range extraNets {
		if _, err := l.execDocker(ctx, "network", "connect", netName, containerID); err != nil {
			_, _ = l.execDocker(context.WithoutCancel(ctx), "rm", "-f", "-v", containerID)
			return "", nil, "", fmt.Errorf("connect %s to network %s: %w", spec.DeploymentName, netName, err)
		}
	}

	if _, err := l.execDocker(ctx, "start", containerID); err != nil {
		_, _ = l.execDocker(context.WithoutCancel(ctx), "rm", "-f", "-v", containerID)
		return "", nil, "", fmt.Errorf("start %s: %w", spec.DeploymentName, err)
	}

	cmdPayload := struct {
		DeploymentName string   `json:"deployment_name"`
		ContainerName  string   `json:"container_name"`
		ImageDigest    string   `json:"image_digest"`
		BinaryPath     string   `json:"binary_path"`
		Args           []string `json:"args"`
		ExtraNetworks  []string `json:"extra_networks,omitempty"`
	}{
		DeploymentName: spec.DeploymentName,
		ContainerName:  spec.ContainerName,
		ImageDigest:    spec.ImageDigest,
		BinaryPath:     spec.BinaryPath,
		Args:           spec.Args,
		ExtraNetworks:  extraNets,
	}
	cmdRaw, err := json.Marshal(cmdPayload)
	if err != nil {
		return "", nil, "", err
	}
	return containerID, cmdRaw, configDigest, nil
}

type slice6V2DockerState struct {
	Status     string `json:"Status"`
	Running    bool   `json:"Running"`
	ExitCode   int    `json:"ExitCode"`
	OOMKilled  bool   `json:"OOMKilled"`
	Error      string `json:"Error"`
	FinishedAt string `json:"FinishedAt"`
}

func parseSlice6V2DockerInspectState(raw []byte) (slice6V2DockerState, error) {
	var arr []struct {
		State slice6V2DockerState `json:"State"`
	}
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		return arr[0].State, nil
	}
	var single struct {
		State slice6V2DockerState `json:"State"`
	}
	if err := json.Unmarshal(raw, &single); err == nil && (single.State.Status != "" || single.State.Running) {
		return single.State, nil
	}
	return slice6V2DockerState{}, errors.New("docker inspect payload missing State object")
}

func (l *slice6V2DockerLauncher) WaitReady(ctx context.Context, spec slice6V2ProductionLaunchSpec, containerID string) error {
	waitCtx, cancel := context.WithTimeout(ctx, l.readyTimeout)
	defer cancel()

	var readySocket string
	if l.configFor != nil {
		if att, ok, err := l.configFor(spec.DeploymentName); err == nil && ok {
			readySocket = att.ReadySocketHostPath
		}
	}
	isMigration := strings.HasSuffix(spec.DeploymentName, "-migration-job")

	ticker := time.NewTicker(l.pollInterval)
	defer ticker.Stop()

	for {
		raw, err := l.execDocker(waitCtx, "inspect", containerID)
		if err != nil {
			return fmt.Errorf("inspect %s (%s): %w", spec.DeploymentName, containerID, err)
		}
		state, err := parseSlice6V2DockerInspectState(raw)
		if err != nil {
			return fmt.Errorf("parse inspect %s: %w", spec.DeploymentName, err)
		}

		if isMigration {
			if !state.Running && state.Status != "created" {
				if state.ExitCode != 0 {
					return fmt.Errorf("migration %s exited with code %d (oom=%v, err=%q)",
						spec.DeploymentName, state.ExitCode, state.OOMKilled, state.Error)
				}
				return nil
			}
		} else {
			if !state.Running && state.Status != "created" {
				return fmt.Errorf("principal %s exited prematurely (status=%s, code=%d, oom=%v)",
					spec.DeploymentName, state.Status, state.ExitCode, state.OOMKilled)
			}
			if state.Running {
				if readySocket == "" {
					return nil
				}
				if _, statErr := os.Stat(filepath.Clean(readySocket)); statErr == nil {
					return nil
				}
			}
		}

		select {
		case <-waitCtx.Done():
			return fmt.Errorf("wait ready %s timed out: %w", spec.DeploymentName, waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func (l *slice6V2DockerLauncher) InspectPrincipal(ctx context.Context, containerID string) ([]byte, error) {
	return l.execDocker(ctx, "inspect", containerID)
}

func (l *slice6V2DockerLauncher) StopPrincipal(ctx context.Context, containerID string, timeout time.Duration) (int, error) {
	sec := int(timeout.Seconds())
	if sec < 1 {
		sec = 1
	}
	if _, err := l.execDocker(ctx, "stop", "-t", strconv.Itoa(sec), containerID); err != nil {
		return -1, err
	}
	raw, err := l.execDocker(ctx, "inspect", containerID)
	if err != nil {
		return -1, err
	}
	state, err := parseSlice6V2DockerInspectState(raw)
	if err != nil {
		return -1, err
	}
	return state.ExitCode, nil
}

func (l *slice6V2DockerLauncher) RemovePrincipal(ctx context.Context, containerID string) error {
	_, err := l.execDocker(ctx, "rm", "-f", "-v", containerID)
	return err
}
