//go:build phase6slice6gate

package productphase6gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/phase6fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/phase6security"
)

// slice6V2PrincipalConfigAttachment describes the optional read-only private
// runtime configuration file, FD-loader stdin envelope payload (for the 58
// phase6-fd-loader principals), and non-secret env/args injected into a container.
type slice6V2PrincipalConfigAttachment struct {
	HostConfigPath      string
	ContainerConfigPath string
	ConfigDigest        string
	ExtraArgs           []string
	Env                 []string
	ReadySocketHostPath string
	FDLoaderTarget      string
	FDLoaderConfig      []byte
	FDLoaderFiles       []phase6fdloader.PrivateFile
	StdinConfig         []byte
}

// slice6V2DockerExecFn executes a single docker CLI invocation.
type slice6V2DockerExecFn func(ctx context.Context, args ...string) ([]byte, error)

// slice6V2DockerExecStdinFn executes a docker CLI invocation with a one-shot
// stdin payload (used for `docker start -i <cid>` FD-loader delivery).
type slice6V2DockerExecStdinFn func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)

// slice6V2DockerLauncher implements slice6V2PrincipalLauncher using real
// Docker CLI calls (`docker create`, `docker network connect`, `docker start`,
// `docker inspect`, `docker stop`, `docker rm`) with sealed stdin delivery for
// the 58 `phase6-fd-loader` principals.
type slice6V2DockerLauncher struct {
	profile                 phase6security.ProfileV2
	principalBy             map[string]phase6security.Principal
	runID                   string
	netName                 func(string) string
	configFor               func(deploymentName string) (slice6V2PrincipalConfigAttachment, bool, error)
	execDocker              slice6V2DockerExecFn
	execDockerStdin         slice6V2DockerExecStdinFn
	pollInterval            time.Duration
	readyTimeout            time.Duration
	skipHostMkdir           bool
	imageRefs               map[string]string
	desktopBrokerHostDir    string
	desktopCandidateHostDir string
	repoRootHostDir         string
}

type slice6V2DockerLauncherOption func(*slice6V2DockerLauncher)

func withSlice6V2DockerExec(fn slice6V2DockerExecFn) slice6V2DockerLauncherOption {
	return func(l *slice6V2DockerLauncher) {
		l.execDocker = fn
	}
}

func withSlice6V2DockerExecStdin(fn slice6V2DockerExecStdinFn) slice6V2DockerLauncherOption {
	return func(l *slice6V2DockerLauncher) {
		l.execDockerStdin = fn
	}
}

func withSlice6V2RunID(runID string) slice6V2DockerLauncherOption {
	return func(l *slice6V2DockerLauncher) {
		l.runID = runID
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

func withSlice6V2ImageRefs(refs map[string]string) slice6V2DockerLauncherOption {
	return func(l *slice6V2DockerLauncher) {
		l.imageRefs = refs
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
		execDockerStdin: func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, "docker", args...)
			stdinPipe, err := cmd.StdinPipe()
			if err != nil {
				return nil, fmt.Errorf("docker %s stdin pipe: %w", strings.Join(args, " "), err)
			}
			var outMu sync.Mutex
			var outBuf bytes.Buffer
			writer := &lockedSlice6Buffer{mu: &outMu, buf: &outBuf}
			cmd.Stdout = writer
			cmd.Stderr = writer
			if err := cmd.Start(); err != nil {
				_ = stdinPipe.Close()
				return nil, fmt.Errorf("docker %s start: %w", strings.Join(args, " "), err)
			}
			_, writeErr := stdinPipe.Write(stdin)
			closeErr := stdinPipe.Close()
			if writeErr != nil {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
				return nil, fmt.Errorf("docker %s write stdin: %w", strings.Join(args, " "), writeErr)
			}
			if closeErr != nil {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
				return nil, fmt.Errorf("docker %s close stdin: %w", strings.Join(args, " "), closeErr)
			}
			done := make(chan error, 1)
			go func() {
				done <- cmd.Wait()
			}()
			select {
			case waitErr := <-done:
				outMu.Lock()
				captured := append([]byte(nil), outBuf.Bytes()...)
				outMu.Unlock()
				if waitErr != nil {
					return captured, fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), waitErr, strings.TrimSpace(string(captured)))
				}
				return captured, nil
			case <-time.After(450 * time.Millisecond):
				// Long-running FD-loader daemon container stayed alive after consuming
				// stdin EOF; WaitReady will now verify running state + socket readiness.
				return nil, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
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
// ProfileV2 principal. When `spec.UsesFDLoader` is true, it passes `-i` and
// the required `SR_PHASE6_FD_*` environment bindings while preserving the
// image's built-in FD-loader entrypoint.
func (l *slice6V2DockerLauncher) buildDockerCreateArgs(
	spec slice6V2ProductionLaunchSpec,
	mounts []slice6V2VolumeBinding,
	cfg *slice6V2PrincipalConfigAttachment,
	fdNonce string,
) (createArgs []string, extraNetworks []string, err error) {
	principal, ok := l.principalBy[spec.DeploymentName]
	if !ok {
		return nil, nil, fmt.Errorf("unknown principal %q", spec.DeploymentName)
	}
	if spec.ImageDigest == "" || spec.BinaryPath == "" {
		return nil, nil, fmt.Errorf("principal %s missing image digest or binary path", spec.DeploymentName)
	}

	args := []string{"create"}
	if spec.UsesFDLoader || (cfg != nil && len(cfg.StdinConfig) > 0) {
		args = append(args, "-i")
	}
	args = append(args, spec.DockerFlags...)

	// Append volume / tmpfs mounts deterministically.
	for _, m := range mounts {
		if m.MountPath == "" {
			return nil, nil, fmt.Errorf("principal %s has mount with empty target path", spec.DeploymentName)
		}
		if m.Kind == "tmpfs" || m.HostPath == "" {
			opts := fmt.Sprintf("rw,noexec,nosuid,nodev,uid=%d,gid=%d,mode=0700", principal.UID, principal.GID)
			if m.ReadOnly {
				opts = fmt.Sprintf("ro,noexec,nosuid,nodev,uid=%d,gid=%d,mode=0500", principal.UID, principal.GID)
			}
			if m.MaxBytes > 0 {
				opts += ",size=" + strconv.FormatInt(m.MaxBytes, 10)
			}
			args = append(args, "--tmpfs", m.MountPath+":"+opts)
			continue
		}
		if !l.skipHostMkdir && m.Kind != "daemon_socket" {
			if _, statErr := os.Stat(m.HostPath); os.IsNotExist(statErr) {
				if mkErr := os.MkdirAll(m.HostPath, 0o750); mkErr != nil {
					return nil, nil, fmt.Errorf("mkdir host volume %s for %s: %w", m.HostPath, spec.DeploymentName, mkErr)
				}
			}
		}
		mountSpec := fmt.Sprintf("type=bind,source=%s,target=%s", m.HostPath, m.MountPath)
		if m.ReadOnly {
			mountSpec += ",readonly"
		}
		args = append(args, "--mount", mountSpec)
	}

	if spec.DeploymentName == "browser-sandbox-runtime" {
		args = append(args, "--tmpfs", fmt.Sprintf("/tmp:rw,noexec,nosuid,nodev,size=67108864,uid=%d,gid=%d,mode=0700", principal.UID, principal.GID))
		for _, cand := range []string{
			"../profiles/browser/image/chromium-seccomp.json",
			"profiles/browser/image/chromium-seccomp.json",
		} {
			if abs, err := filepath.Abs(cand); err == nil {
				if _, statErr := os.Stat(abs); statErr == nil {
					args = append(args, "--security-opt", "seccomp="+abs)
					break
				}
			}
		}
	}
	if spec.DeploymentName == "desktop-executor-backend" && l.desktopBrokerHostDir != "" {
		args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=/run/desktop-broker", l.desktopBrokerHostDir))
	}
	if spec.DeploymentName == "provider-browser-runtime" {
		for _, cand := range []string{"../profiles/browser/image", "profiles/browser/image"} {
			if abs, err := filepath.Abs(cand); err == nil {
				if info, statErr := os.Stat(abs); statErr == nil && info.IsDir() {
					args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=/run/phase6/image-manifests,readonly", abs))
					break
				}
			}
		}
	}
	if spec.DeploymentName == "provider-desktop-runtime" {
		for _, cand := range []string{"../profiles/desktop/image", "profiles/desktop/image"} {
			if abs, err := filepath.Abs(cand); err == nil {
				if info, statErr := os.Stat(abs); statErr == nil && info.IsDir() {
					args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=/run/phase6/image-manifests,readonly", abs))
					break
				}
			}
		}
		if l.desktopCandidateHostDir != "" {
			args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=/var/lib/desktop-candidate,readonly", l.desktopCandidateHostDir))
		}
		if l.repoRootHostDir != "" {
			args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=/var/lib/desktop-source,readonly", l.repoRootHostDir))
		}
	}
	if spec.DeploymentName == l.profile.DockerControl.Deployment {
		for _, gid := range l.profile.DockerControl.SupplementaryGIDs {
			args = append(args, "--group-add", strconv.FormatUint(uint64(gid), 10))
		}
	}

	// Optional private read-only runtime config file and non-secret env vars.
	if cfg != nil {
		if !spec.UsesFDLoader && cfg.HostConfigPath != "" && cfg.ContainerConfigPath != "" {
			args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=%s,readonly", cfg.HostConfigPath, cfg.ContainerConfigPath))
		}
		for _, envEntry := range cfg.Env {
			args = append(args, "-e", envEntry)
		}
	}

	// Bind static IP on primary network if a TrustEdge pins TargetAddress for this principal on Networks[0].
	if len(principal.Networks) > 0 {
		if ip := l.plannedStaticIP(spec.DeploymentName, principal.Networks[0]); ip != "" {
			args = append(args, "--ip", ip)
		}
	}

	imageRef := spec.ImageDigest
	if r := l.imageRefs[spec.ImageDigest]; r != "" {
		imageRef = r
	}

	if spec.UsesFDLoader {
		runID := l.runID
		if runID == "" {
			runID = extractRunIDFromFlags(spec.DockerFlags)
		}
		fdTarget := spec.BuildTarget
		if cfg != nil && cfg.FDLoaderTarget != "" {
			fdTarget = cfg.FDLoaderTarget
		}
		args = append(args,
			"-e", "SR_PHASE6_FD_RUN_ID="+runID,
			"-e", "SR_PHASE6_FD_TARGET="+fdTarget,
			"-e", "SR_PHASE6_FD_NONCE="+fdNonce,
			imageRef,
		)
	} else if principal.Kind == "sandbox" {
		// Sandbox images (browser-sandbox-runtime, desktop-sandbox-runtime) use
		// their own image-baked production entrypoint with zero CLI overrides.
		args = append(args, imageRef)
	} else {
		// Direct production binaries override entrypoint directly (never /bin/sh).
		args = append(args, "--entrypoint", spec.BinaryPath)
		args = append(args, imageRef)
		args = append(args, spec.Args...)
		if cfg != nil && len(cfg.ExtraArgs) > 0 {
			args = append(args, cfg.ExtraArgs...)
		}
	}

	// Secondary networks are attached between `docker create` and `docker start`.
	if len(principal.Networks) > 1 {
		extraNetworks = make([]string, 0, len(principal.Networks)-1)
		for _, rawNet := range principal.Networks[1:] {
			extraNetworks = append(extraNetworks, rawNet)
		}
	}
	return args, extraNetworks, nil
}

func (l *slice6V2DockerLauncher) plannedStaticIP(principalName, rawNet string) string {
	var subnet netip.Prefix
	for _, n := range l.profile.Networks {
		if n.Name == rawNet {
			if p, err := netip.ParsePrefix(n.IPv4Subnet); err == nil {
				subnet = p
			}
			break
		}
	}
	if !subnet.IsValid() {
		return ""
	}
	for _, edge := range l.profile.TrustEdges {
		if edge.To == principalName && edge.TargetAddress != "" {
			if ap, err := netip.ParseAddrPort(edge.TargetAddress); err == nil && subnet.Contains(ap.Addr()) {
				return ap.Addr().String()
			}
		}
	}
	for _, ib := range l.profile.IngressBindings {
		if ib.Relay == principalName && ib.FrontendNetwork == rawNet && ib.FrontendAddress != "" {
			if ap, err := netip.ParseAddrPort(ib.FrontendAddress); err == nil && subnet.Contains(ap.Addr()) {
				return ap.Addr().String()
			}
		}
		if ib.Target == principalName && ib.TrustNetwork == rawNet && ib.UpstreamAddress != "" {
			if ap, err := netip.ParseAddrPort(ib.UpstreamAddress); err == nil && subnet.Contains(ap.Addr()) {
				return ap.Addr().String()
			}
		}
	}
	if ip, err := phase6security.Slice6DesiredFinalServiceEndpointAddress(rawNet, principalName); err == nil && ip != "" {
		if addr, err := netip.ParseAddr(ip); err == nil && subnet.Contains(addr) {
			return addr.String()
		}
	}
	return ""
}

func extractRunIDFromFlags(flags []string) string {
	prefix := slice6V2RunLabelKey + "="
	for i := 0; i < len(flags)-1; i++ {
		if flags[i] == "--label" && strings.HasPrefix(flags[i+1], prefix) {
			return strings.TrimPrefix(flags[i+1], prefix)
		}
	}
	return ""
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

	fdNonce := ""
	if spec.UsesFDLoader {
		var err error
		fdNonce, err = phase6security.NewSlice6RunID()
		if err != nil {
			return "", nil, "", fmt.Errorf("generate fd nonce for %s: %w", spec.DeploymentName, err)
		}
	}

	createArgs, extraNets, err := l.buildDockerCreateArgs(spec, mounts, cfgPtr, fdNonce)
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

	for _, rawNet := range extraNets {
		netName := rawNet
		if l.netName != nil {
			netName = l.netName(rawNet)
		}
		connArgs := []string{"network", "connect"}
		if ip := l.plannedStaticIP(spec.DeploymentName, rawNet); ip != "" {
			connArgs = append(connArgs, "--ip", ip)
		}
		connArgs = append(connArgs, netName, containerID)
		if _, err := l.execDocker(ctx, connArgs...); err != nil {
			_, _ = l.execDocker(context.WithoutCancel(ctx), "rm", "-f", "-v", containerID)
			return "", nil, "", fmt.Errorf("connect %s to network %s: %w", spec.DeploymentName, netName, err)
		}
	}

	if spec.UsesFDLoader {
		runID := l.runID
		if runID == "" {
			runID = extractRunIDFromFlags(spec.DockerFlags)
		}
		envCfg := []byte(`{}`)
		fdTarget := spec.BuildTarget
		var envFiles []phase6fdloader.PrivateFile
		if cfgPtr != nil {
			if cfgPtr.FDLoaderTarget != "" {
				fdTarget = cfgPtr.FDLoaderTarget
			}
			if len(cfgPtr.FDLoaderConfig) > 0 {
				envCfg = cfgPtr.FDLoaderConfig
			}
			envFiles = cfgPtr.FDLoaderFiles
		}
		envProto := phase6fdloader.ProtocolID
		if ctrlProto := phase6fdloader.ControlStartupProtocol(fdTarget); ctrlProto != "" {
			envProto = ctrlProto
		}
		envelope := phase6fdloader.Envelope{
			Protocol:    envProto,
			RunID:       runID,
			Target:      fdTarget,
			ContainerID: containerID,
			Nonce:       fdNonce,
			Config:      envCfg,
			Files:       envFiles,
		}
		payload, err := json.Marshal(envelope)
		if err != nil {
			_, _ = l.execDocker(context.WithoutCancel(ctx), "rm", "-f", "-v", containerID)
			return "", nil, "", fmt.Errorf("marshal fd-loader envelope %s: %w", spec.DeploymentName, err)
		}
		defer clear(payload)
		wirePayload := payload
		if phase6fdloader.ControlStartupProtocol(fdTarget) != "" {
			var framed bytes.Buffer
			if err := phase6fdloader.WriteFrame(&framed, payload, phase6fdloader.MaxEnvelopeBytes); err != nil {
				_, _ = l.execDocker(context.WithoutCancel(ctx), "rm", "-f", "-v", containerID)
				return "", nil, "", fmt.Errorf("frame fd-loader envelope %s: %w", spec.DeploymentName, err)
			}
			wirePayload = framed.Bytes()
			defer clear(wirePayload)
		}
		if _, err := l.execDockerStdin(ctx, wirePayload, "start", "-i", containerID); err != nil {
			_, _ = l.execDocker(context.WithoutCancel(ctx), "rm", "-f", "-v", containerID)
			return "", nil, "", fmt.Errorf("start -i %s: %w", spec.DeploymentName, err)
		}
	} else if cfgPtr != nil && len(cfgPtr.StdinConfig) > 0 {
		if _, err := l.execDockerStdin(ctx, cfgPtr.StdinConfig, "start", "-i", containerID); err != nil {
			_, _ = l.execDocker(context.WithoutCancel(ctx), "rm", "-f", "-v", containerID)
			return "", nil, "", fmt.Errorf("start -i %s: %w", spec.DeploymentName, err)
		}
	} else {
		if _, err := l.execDocker(ctx, "start", containerID); err != nil {
			_, _ = l.execDocker(context.WithoutCancel(ctx), "rm", "-f", "-v", containerID)
			return "", nil, "", fmt.Errorf("start %s: %w", spec.DeploymentName, err)
		}
	}

	// Non-secret command metadata only (never include FD-loader payload or nonce).
	cmdPayload := struct {
		DeploymentName string   `json:"deployment_name"`
		ContainerName  string   `json:"container_name"`
		ImageDigest    string   `json:"image_digest"`
		BinaryPath     string   `json:"binary_path"`
		UsesFDLoader   bool     `json:"uses_fd_loader"`
		Args           []string `json:"args,omitempty"`
		ExtraNetworks  []string `json:"extra_networks,omitempty"`
	}{
		DeploymentName: spec.DeploymentName,
		ContainerName:  spec.ContainerName,
		ImageDigest:    spec.ImageDigest,
		BinaryPath:     spec.BinaryPath,
		UsesFDLoader:   spec.UsesFDLoader,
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
	Pid        int    `json:"Pid"`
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
	timeout := l.readyTimeout
	isScanner := l.profile.ArtifactScanner.Deployment != "" && spec.DeploymentName == l.profile.ArtifactScanner.Deployment
	if isScanner && timeout < 75*time.Second {
		timeout = 75 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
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
					logs, _ := l.execDocker(context.WithoutCancel(ctx), "logs", "--tail", "20", containerID)
					return fmt.Errorf("migration %s exited with code %d (oom=%v, err=%q, logs=%q)",
						spec.DeploymentName, state.ExitCode, state.OOMKilled, state.Error, strings.TrimSpace(string(logs)))
				}
				return nil
			}
		} else {
			if !state.Running && state.Status != "created" {
				logs, _ := l.execDocker(context.WithoutCancel(ctx), "logs", "--tail", "20", containerID)
				return fmt.Errorf("principal %s exited prematurely (status=%s, code=%d, oom=%v, logs=%q)",
					spec.DeploymentName, state.Status, state.ExitCode, state.OOMKilled, strings.TrimSpace(string(logs)))
			}
			if state.Running {
				if isScanner && state.Pid > 0 {
					if data, rErr := os.ReadFile(fmt.Sprintf("/proc/%d/net/tcp", state.Pid)); rErr == nil {
						listening := false
						for _, line := range strings.Split(string(data), "\n") {
							fields := strings.Fields(line)
							if len(fields) >= 4 && fields[3] == "0A" {
								listening = true
								break
							}
						}
						if listening {
							return nil
						}
					}
				} else if readySocket == "" {
					return nil
				} else if info, statErr := os.Stat(filepath.Clean(readySocket)); statErr == nil {
					if strings.HasSuffix(readySocket, "/current.sock") && info.Mode().Perm() != 0o666 {
						// Wait for egress-policy-state-authority to finish chmod 0666.
					} else {
						return nil
					}
				}
			}
		}

		select {
		case <-waitCtx.Done():
			logs, _ := l.execDocker(context.WithoutCancel(ctx), "logs", "--tail", "20", containerID)
			return fmt.Errorf("wait ready %s timed out (readySocket=%s, logs=%q): %w", spec.DeploymentName, readySocket, strings.TrimSpace(string(logs)), waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func (l *slice6V2DockerLauncher) InspectPrincipal(ctx context.Context, containerID string) ([]byte, error) {
	return l.execDocker(ctx, "inspect", containerID)
}

func (l *slice6V2DockerLauncher) QuiescePrincipal(ctx context.Context, containerID string) error {
	_, err := l.execDocker(ctx, "kill", "--signal=USR1", containerID)
	return err
}

func (l *slice6V2DockerLauncher) StopPrincipal(ctx context.Context, containerID string, timeout time.Duration) (int, error) {
	sec := int(timeout.Seconds())
	if sec < 1 {
		sec = 1
	}
	// For browser-sandbox-runtime (Chromium headless-shell), attempt graceful
	// CDP Browser.close inside its network namespace so Chromium exits 0
	// instead of 143 on SIGTERM.
	if nameOut, nErr := l.execDocker(ctx, "inspect", "--format", "{{.Name}} {{.State.Pid}}", containerID); nErr == nil {
		fields := strings.Fields(strings.TrimSpace(string(nameOut)))
		if len(fields) == 2 && strings.HasSuffix(fields[0], "-browser-sandbox-runtime") && fields[1] != "0" {
			tryGracefulBrowserCDPClose(ctx, fields[1])
		}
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
	if state.ExitCode != 0 {
		logs, _ := l.execDocker(context.WithoutCancel(ctx), "logs", "--tail", "10", containerID)
		nameOut, _ := l.execDocker(context.WithoutCancel(ctx), "inspect", "--format", "{{.Name}}", containerID)
		fmt.Fprintf(os.Stderr, "[NONZERO-EXIT] %s code=%d logs=%q\n", strings.TrimSpace(string(nameOut)), state.ExitCode, strings.TrimSpace(string(logs)))
	}
	return state.ExitCode, nil
}

func (l *slice6V2DockerLauncher) RemovePrincipal(ctx context.Context, containerID string) error {
	_, err := l.execDocker(ctx, "rm", "-f", "-v", containerID)
	return err
}

type lockedSlice6Buffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (b *lockedSlice6Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func tryGracefulBrowserCDPClose(ctx context.Context, pid string) {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	// Best-effort CDP Browser.close via host python3 inside container netns (Linux root).
	script := `import json, urllib.request, socket, base64, hashlib, struct, os
try:
    info = json.loads(urllib.request.urlopen("http://127.0.0.1:9222/json/version", timeout=1.5).read())
    ws = info.get("webSocketDebuggerUrl", "")
    if not ws.startswith("ws://127.0.0.1:9222/"):
        raise SystemExit(0)
    path = ws[len("ws://127.0.0.1:9222"):]
    s = socket.create_connection(("127.0.0.1", 9222), timeout=1.5)
    key = base64.b64encode(os.urandom(16)).decode()
    req = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    s.sendall(req.encode())
    s.recv(4096)
    msg = b'{"id":1,"method":"Browser.close"}'
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(msg))
    frame = bytes([0x81, 0x80 | len(msg)]) + mask + masked
    s.sendall(frame)
    s.settimeout(1.0)
    try: s.recv(1024)
    except Exception: pass
    s.close()
except Exception:
    pass
`
	cmd := exec.CommandContext(cctx, "nsenter", "-t", pid, "-n", "python3", "-c", script)
	_ = cmd.Run()
	time.Sleep(500 * time.Millisecond)
}
