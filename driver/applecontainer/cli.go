// Package applecontainer implements a first-class macOS single-host microVM
// runtime driver backed by the Apple Container CLI (`container` v1.5.0,
// Apple Virtualization.framework).
//
// Security boundary (ADR 0047): Apple Container is strictly a Development-level
// local macOS runtime. Production admission is rejected at startup wiring.
package applecontainer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/driver/internal/posixio"
	"github.com/shell-echo/sandbox/instance"
)

const (
	// DefaultBinaryPath is the default location of the Apple Container CLI on macOS.
	DefaultBinaryPath = "/usr/local/bin/container"

	cliErrorStderrCap   = 8 << 10
	cliJSONStdoutCap    = 4 << 20
	subprocessKillGrace = 750 * time.Millisecond

	// Apple CFAbsoluteTime epoch is 2001-01-01T00:00:00Z (Unix 978307200).
	appleReferenceEpochUnix = 978307200
)

var (
	// ErrBinaryNotFound indicates the configured Apple Container CLI binary is missing.
	ErrBinaryNotFound = errors.New("apple container CLI binary not found")
	// ErrDaemonNotRunning indicates the Apple Container apiserver is stopped or unregistered.
	// The driver intentionally never auto-starts the apiserver.
	ErrDaemonNotRunning = errors.New("apple container system services are not running; start explicitly with 'container system start'")
	// ErrKernelNotConfigured indicates no default Linux kernel is configured for Apple Container.
	// The driver intentionally never auto-downloads external kernel archives.
	ErrKernelNotConfigured = errors.New("apple container default linux kernel is not configured; install explicitly with 'container system kernel set --recommended'")
	// ErrUnsupportedFeature indicates a requested runtime capability is unsupported on Apple Container.
	ErrUnsupportedFeature = errors.New("feature is not supported by the apple container driver")
	// ErrSlotMuxUnsupported indicates the active runner cannot attach an interactive exec-mux stream.
	ErrSlotMuxUnsupported = errors.New("slot exec mux streaming is not supported by the active runtime")

	semverExtractPattern = regexp.MustCompile(`\b(\d+\.\d+(?:\.\d+)?)\b`)
)

// CommandRunner executes one Apple Container CLI invocation with explicit
// stdin, stdout, and stderr streams. Implementations MUST execute the binary
// directly without invoking a host shell.
type CommandRunner interface {
	Run(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args ...string) (exitCode int, err error)
}

// InteractiveSubprocess represents one long-lived bidirectional Apple Container
// CLI subprocess with independent stdin, stdout, and stderr streams.
type InteractiveSubprocess interface {
	Stdin() io.WriteCloser
	Stdout() io.ReadCloser
	Stderr() io.ReadCloser
	Wait() (exitCode int, err error)
	Close() error
}

// InteractiveCommandRunner is an optional capability on CommandRunner for
// starting long-lived streaming CLI subprocesses (interactive exec and slot
// exec-mux). When a CommandRunner does not implement this interface, the driver
// falls back to a pipe-backed adapter around CommandRunner.Run.
type InteractiveCommandRunner interface {
	Start(ctx context.Context, args ...string) (InteractiveSubprocess, error)
}

// OSCommandRunner executes the host Apple Container CLI binary via
// exec.CommandContext (never via a shell) and sanitizes start errors so host
// paths are never surfaced to stable API errors.
type OSCommandRunner struct {
	BinaryPath string
}

func (r OSCommandRunner) effectiveBinary() string {
	if strings.TrimSpace(r.BinaryPath) == "" {
		return DefaultBinaryPath
	}
	return r.BinaryPath
}

func validateCLIArgs(args []string) error {
	for _, a := range args {
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("%w: CLI argument contains NUL byte", instance.ErrInvalidSpec)
		}
	}
	return nil
}

// Run executes `binaryPath args...` directly via exec.CommandContext.
func (r OSCommandRunner) Run(
	ctx context.Context,
	stdin io.Reader,
	stdout, stderr io.Writer,
	args ...string,
) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateCLIArgs(args); err != nil {
		return 1, err
	}
	cmd := exec.CommandContext(ctx, r.effectiveBinary(), args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if ctx.Err() != nil {
			return exitErr.ExitCode(), ctx.Err()
		}
		return exitErr.ExitCode(), nil
	}
	if ctx.Err() != nil {
		return 1, ctx.Err()
	}
	return 1, sanitizeStartError(err)
}

// Start launches `binaryPath args...` directly via exec.CommandContext with
// piped stdin, stdout, and stderr for interactive or exec-mux sessions.
func (r OSCommandRunner) Start(ctx context.Context, args ...string) (InteractiveSubprocess, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateCLIArgs(args); err != nil {
		return nil, err
	}
	subCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(subCtx, r.effectiveBinary(), args...)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, errors.New("apple container CLI stdin pipe setup failed")
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		cancel()
		return nil, errors.New("apple container CLI stdout pipe setup failed")
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		cancel()
		return nil, errors.New("apple container CLI stderr pipe setup failed")
	}
	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		cancel()
		return nil, sanitizeStartError(err)
	}
	p := &osInteractiveSubprocess{
		cmd:    cmd,
		cancel: cancel,
		stdin:  stdinPipe,
		stdout: stdoutPipe,
		stderr: stderrPipe,
		done:   make(chan struct{}),
	}
	go func() {
		defer close(p.done)
		waitErr := cmd.Wait()
		if waitErr == nil {
			p.exitCode = 0
			return
		}
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			p.exitCode = exitErr.ExitCode()
			if subCtx.Err() != nil {
				p.waitErr = subCtx.Err()
			}
			return
		}
		p.exitCode = 1
		if subCtx.Err() != nil {
			p.waitErr = subCtx.Err()
		} else {
			p.waitErr = errors.New("apple container CLI process terminated unexpectedly")
		}
	}()
	return p, nil
}

type osInteractiveSubprocess struct {
	cmd       *exec.Cmd
	cancel    context.CancelFunc
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	stderr    io.ReadCloser
	done      chan struct{}
	exitCode  int
	waitErr   error
	closeOnce sync.Once
	closeErr  error
}

func (p *osInteractiveSubprocess) Stdin() io.WriteCloser { return p.stdin }
func (p *osInteractiveSubprocess) Stdout() io.ReadCloser { return p.stdout }
func (p *osInteractiveSubprocess) Stderr() io.ReadCloser { return p.stderr }

func (p *osInteractiveSubprocess) Wait() (int, error) {
	<-p.done
	return p.exitCode, p.waitErr
}

func (p *osInteractiveSubprocess) Close() error {
	p.closeOnce.Do(func() {
		_ = p.stdin.Close()
		select {
		case <-p.done:
		case <-time.After(200 * time.Millisecond):
			p.cancel()
			select {
			case <-p.done:
			case <-time.After(subprocessKillGrace):
				if p.cmd.Process != nil {
					_ = p.cmd.Process.Kill()
				}
				select {
				case <-p.done:
				case <-time.After(250 * time.Millisecond):
					p.closeErr = errors.New("apple container CLI subprocess did not exit cleanly")
				}
			}
		}
		_ = p.stdout.Close()
		_ = p.stderr.Close()
		p.cancel()
	})
	return p.closeErr
}

// runInteractiveSubprocess adapts any plain CommandRunner into an
// InteractiveSubprocess using io.Pipe streams.
type runInteractiveSubprocess struct {
	stdinW    *io.PipeWriter
	stdoutR   *io.PipeReader
	stderrR   *io.PipeReader
	cancel    context.CancelFunc
	done      chan struct{}
	exitCode  int
	waitErr   error
	closeOnce sync.Once
	closeErr  error
}

func startInteractiveViaRunner(ctx context.Context, runner CommandRunner, args ...string) (InteractiveSubprocess, error) {
	if ir, ok := runner.(InteractiveCommandRunner); ok {
		return ir.Start(ctx, args...)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateCLIArgs(args); err != nil {
		return nil, err
	}
	subCtx, cancel := context.WithCancel(ctx)
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	p := &runInteractiveSubprocess{
		stdinW:  stdinW,
		stdoutR: stdoutR,
		stderrR: stderrR,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	go func() {
		defer close(p.done)
		code, runErr := runner.Run(subCtx, stdinR, stdoutW, stderrW, args...)
		p.exitCode = code
		p.waitErr = runErr
		_ = stdinR.Close()
		if runErr != nil && !errors.Is(runErr, io.EOF) {
			_ = stdoutW.CloseWithError(runErr)
			_ = stderrW.CloseWithError(runErr)
		} else {
			_ = stdoutW.Close()
			_ = stderrW.Close()
		}
	}()
	return p, nil
}

func (p *runInteractiveSubprocess) Stdin() io.WriteCloser { return p.stdinW }
func (p *runInteractiveSubprocess) Stdout() io.ReadCloser { return p.stdoutR }
func (p *runInteractiveSubprocess) Stderr() io.ReadCloser { return p.stderrR }

func (p *runInteractiveSubprocess) Wait() (int, error) {
	<-p.done
	return p.exitCode, p.waitErr
}

func (p *runInteractiveSubprocess) Close() error {
	p.closeOnce.Do(func() {
		_ = p.stdinW.Close()
		select {
		case <-p.done:
		case <-time.After(150 * time.Millisecond):
			p.cancel()
			_ = p.stdoutR.Close()
			_ = p.stderrR.Close()
			select {
			case <-p.done:
			case <-time.After(subprocessKillGrace):
				p.closeErr = errors.New("apple container CLI subprocess did not exit cleanly")
			}
		}
		_ = p.stdoutR.Close()
		_ = p.stderrR.Close()
		p.cancel()
	})
	return p.closeErr
}

func sanitizeStartError(err error) error {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return ErrBinaryNotFound
	}
	if errors.Is(err, os.ErrPermission) {
		return errors.New("apple container CLI binary is not executable")
	}
	return errors.New("apple container CLI execution failed")
}

// --- Internal CLI protocol wrapper & JSON schema decoders ---

type cliClient struct {
	runner CommandRunner
}

type systemStatusInfo struct {
	Running bool
	Status  string
}

func (c *cliClient) version(ctx context.Context) (string, error) {
	stdout := posixio.NewBoundedBuffer(4096)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, stdout, stderr, "--version")
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", classifyCLIError("version", code, stderr.String())
	}
	ver := parseSanitizedVersion(stdout.String())
	if ver == "" {
		ver = parseSanitizedVersion(stderr.String())
	}
	return ver, nil
}

func parseSanitizedVersion(raw string) string {
	m := semverExtractPattern.FindStringSubmatch(raw)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

func (c *cliClient) systemStatus(ctx context.Context) (systemStatusInfo, error) {
	stdout := posixio.NewBoundedBuffer(16 << 10)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, stdout, stderr, "system", "status", "--format", "json")
	if err != nil {
		return systemStatusInfo{}, err
	}
	combined := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
	trimmed := strings.TrimSpace(stdout.String())
	if trimmed != "" {
		var payload struct {
			Status string `json:"status"`
		}
		if json.Unmarshal([]byte(trimmed), &payload) == nil && payload.Status != "" {
			st := strings.ToLower(strings.TrimSpace(payload.Status))
			if st == "running" && code == 0 {
				return systemStatusInfo{Running: true, Status: "running"}, nil
			}
			return systemStatusInfo{Running: false, Status: st}, ErrDaemonNotRunning
		}
	}
	if code != 0 {
		return systemStatusInfo{Running: false, Status: "stopped"}, classifyCLIError("system status", code, combined)
	}
	if trimmed == "" {
		return systemStatusInfo{Running: false, Status: "unknown"}, ErrDaemonNotRunning
	}
	// Fallback for plain table output (e.g. "status running" or "apiserver is running").
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "not running") || strings.Contains(lower, "unregistered") || strings.Contains(lower, "stopped") {
		return systemStatusInfo{Running: false, Status: "stopped"}, ErrDaemonNotRunning
	}
	if strings.Contains(lower, "running") {
		return systemStatusInfo{Running: true, Status: "running"}, nil
	}
	return systemStatusInfo{Running: false, Status: "unknown"}, ErrDaemonNotRunning
}

func (c *cliClient) imageInspect(ctx context.Context, image string) (bool, error) {
	stdout := posixio.NewBoundedBuffer(64 << 10)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, stdout, stderr, "image", "inspect", image)
	if err != nil {
		return false, err
	}
	if code == 0 {
		trimmed := strings.TrimSpace(stdout.String())
		if trimmed == "[]" {
			return false, nil
		}
		return true, nil
	}
	mapped := classifyCLIError("image inspect", code, stderr.String())
	if errors.Is(mapped, instance.ErrNotFound) {
		return false, nil
	}
	return false, mapped
}

func (c *cliClient) imagePull(ctx context.Context, image, arch string) error {
	args := []string{"image", "pull", "--progress", "none"}
	if arch != "" {
		args = append(args, "--arch", arch, "--os", "linux")
	}
	args = append(args, image)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, io.Discard, stderr, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return classifyCLIError("image pull", code, stderr.String())
	}
	return nil
}

func (c *cliClient) ensureImage(ctx context.Context, image string, policy PullPolicy, arch string) error {
	switch policy {
	case PullNever:
		present, err := c.imageInspect(ctx, image)
		if err != nil {
			return err
		}
		if !present {
			return errors.New("apple container image is not present locally (pull_policy=never)")
		}
		return nil
	case PullIfNotPresent:
		present, err := c.imageInspect(ctx, image)
		if err != nil {
			return err
		}
		if present {
			return nil
		}
		return c.imagePull(ctx, image, arch)
	case PullAlways:
		return c.imagePull(ctx, image, arch)
	default:
		return fmt.Errorf("invalid apple container pull policy %q", policy)
	}
}

func (c *cliClient) create(ctx context.Context, args []string) error {
	full := append([]string{"create"}, args...)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, io.Discard, stderr, full...)
	if err != nil {
		return err
	}
	if code != 0 {
		return classifyCLIError("create", code, stderr.String())
	}
	return nil
}

func (c *cliClient) start(ctx context.Context, name string) error {
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, io.Discard, stderr, "start", name)
	if err != nil {
		return err
	}
	if code != 0 {
		return classifyCLIError("start", code, stderr.String())
	}
	return nil
}

func (c *cliClient) stop(ctx context.Context, name string, timeoutSeconds int) error {
	if timeoutSeconds < 0 {
		timeoutSeconds = 0
	}
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, io.Discard, stderr, "stop", "-t", strconv.Itoa(timeoutSeconds), name)
	if err != nil {
		return err
	}
	if code != 0 {
		return classifyCLIError("stop", code, stderr.String())
	}
	return nil
}

func (c *cliClient) deleteForce(ctx context.Context, name string) error {
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, io.Discard, stderr, "delete", "-f", name)
	if err != nil {
		return err
	}
	if code != 0 {
		mapped := classifyCLIError("delete", code, stderr.String())
		if errors.Is(mapped, instance.ErrNotFound) {
			return nil
		}
		return mapped
	}
	return nil
}

func (c *cliClient) kill(ctx context.Context, name, signal string) error {
	if strings.TrimSpace(signal) == "" {
		signal = "KILL"
	}
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, io.Discard, stderr, "kill", "-s", signal, name)
	if err != nil {
		return err
	}
	if code != 0 {
		return classifyCLIError("kill", code, stderr.String())
	}
	return nil
}

func (c *cliClient) volumeInspect(ctx context.Context, name string) (bool, error) {
	stdout := posixio.NewBoundedBuffer(64 << 10)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, stdout, stderr, "volume", "inspect", name)
	if err != nil {
		return false, err
	}
	if code == 0 {
		if strings.TrimSpace(stdout.String()) == "[]" {
			return false, nil
		}
		return true, nil
	}
	mapped := classifyCLIError("volume inspect", code, stderr.String())
	if errors.Is(mapped, instance.ErrNotFound) {
		return false, nil
	}
	return false, mapped
}

func (c *cliClient) volumeCreate(ctx context.Context, name string, labels map[string]string, sizeSpec string) error {
	args := []string{"volume", "create"}
	for _, kv := range sortedLabelArgs(labels) {
		args = append(args, "--label", kv)
	}
	if sizeSpec != "" {
		args = append(args, "-s", sizeSpec)
	}
	args = append(args, name)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, io.Discard, stderr, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return classifyCLIError("volume create", code, stderr.String())
	}
	return nil
}

func (c *cliClient) volumeDelete(ctx context.Context, name string) error {
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, io.Discard, stderr, "volume", "delete", name)
	if err != nil {
		return err
	}
	if code != 0 {
		mapped := classifyCLIError("volume delete", code, stderr.String())
		if errors.Is(mapped, instance.ErrNotFound) {
			return nil
		}
		return mapped
	}
	return nil
}

type containerMountRecord struct {
	Kind        instance.WorkspaceMountKind
	RawType     string
	Source      string
	Destination string
	ReadWrite   bool
}

type containerRecord struct {
	Name        string
	Status      string
	Running     bool
	ExitCode    int
	OOMKilled   bool
	CPUs        int
	MemoryBytes int64
	StartedAt   time.Time
	CreatedAt   time.Time
	Labels      map[string]string
	Mounts      []containerMountRecord
}

func (c *cliClient) inspect(ctx context.Context, name string) (containerRecord, error) {
	stdout := posixio.NewBoundedBuffer(cliJSONStdoutCap)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, stdout, stderr, "inspect", name)
	if err != nil {
		return containerRecord{}, err
	}
	if code != 0 {
		return containerRecord{}, classifyCLIError("inspect", code, stderr.String())
	}
	records, err := parseContainerRecordsJSON(stdout.Bytes())
	if err != nil {
		return containerRecord{}, errors.New("apple container inspect returned malformed output")
	}
	if len(records) == 0 {
		return containerRecord{}, fmt.Errorf("inspect apple container: %w", instance.ErrNotFound)
	}
	return records[0], nil
}

func (c *cliClient) listAll(ctx context.Context) ([]containerRecord, error) {
	stdout := posixio.NewBoundedBuffer(cliJSONStdoutCap)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, stdout, stderr, "list", "--all", "--format", "json")
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, classifyCLIError("list", code, stderr.String())
	}
	trimmed := bytes.TrimSpace(stdout.Bytes())
	if len(trimmed) == 0 {
		return nil, nil
	}
	records, err := parseContainerRecordsJSON(trimmed)
	if err != nil {
		return nil, errors.New("apple container list returned malformed output")
	}
	return records, nil
}

type containerStatRecord struct {
	ID               string
	MemoryUsageBytes int64
	MemoryLimitBytes int64
	CPUUsageUsec     int64
	HasCPUUsageUsec  bool
	CPUUtilization   float64
	HasCPUUtil       bool
	NumProcesses     int64
}

func (c *cliClient) statsNoStream(ctx context.Context, names []string) ([]containerStatRecord, error) {
	args := []string{"stats", "--no-stream", "--format", "json"}
	args = append(args, names...)
	stdout := posixio.NewBoundedBuffer(cliJSONStdoutCap)
	stderr := posixio.NewBoundedBuffer(cliErrorStderrCap)
	code, err := c.runner.Run(ctx, nil, stdout, stderr, args...)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, classifyCLIError("stats", code, stderr.String())
	}
	trimmed := bytes.TrimSpace(stdout.Bytes())
	if len(trimmed) == 0 {
		return nil, nil
	}
	stats, err := parseContainerStatsJSON(trimmed)
	if err != nil {
		return nil, errors.New("apple container stats returned malformed output")
	}
	return stats, nil
}

type rawContainerSnapshot struct {
	ID            string          `json:"id"`
	Configuration rawContainerCfg `json:"configuration"`
	Status        json.RawMessage `json:"status"`
	StartedDate   json.RawMessage `json:"startedDate"`
	CreatedDate   json.RawMessage `json:"createdDate"`
}

type rawContainerCfg struct {
	ID        string            `json:"id"`
	Labels    map[string]string `json:"labels"`
	Mounts    []rawMount        `json:"mounts"`
	Resources struct {
		CPUs          int   `json:"cpus"`
		MemoryInBytes int64 `json:"memoryInBytes"`
	} `json:"resources"`
}

type rawMount struct {
	Type        json.RawMessage `json:"type"`
	Source      string          `json:"source"`
	Destination string          `json:"destination"`
	Target      string          `json:"target"`
	Options     []string        `json:"options"`
	ReadOnly    *bool           `json:"readOnly"`
	ReadOnlyAlt *bool           `json:"readonly"`
}

func parseContainerRecordsJSON(data []byte) ([]containerRecord, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var rawList []rawContainerSnapshot
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rawList); err != nil {
			return nil, err
		}
	} else {
		var single rawContainerSnapshot
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, err
		}
		rawList = []rawContainerSnapshot{single}
	}
	out := make([]containerRecord, 0, len(rawList))
	for _, raw := range rawList {
		name := strings.TrimSpace(raw.Configuration.ID)
		if name == "" {
			name = strings.TrimSpace(raw.ID)
		}
		statusStr, exitCode, oomKilled := parseStatusField(raw.Status)
		labels := make(map[string]string, len(raw.Configuration.Labels))
		for k, v := range raw.Configuration.Labels {
			labels[k] = v
		}
		mounts := make([]containerMountRecord, 0, len(raw.Configuration.Mounts))
		for _, m := range raw.Configuration.Mounts {
			dest := m.Destination
			if dest == "" {
				dest = m.Target
			}
			rawType, kind := parseMountType(m.Type)
			ro := false
			if m.ReadOnly != nil && *m.ReadOnly {
				ro = true
			}
			if m.ReadOnlyAlt != nil && *m.ReadOnlyAlt {
				ro = true
			}
			for _, opt := range m.Options {
				lo := strings.ToLower(strings.TrimSpace(opt))
				if lo == "ro" || lo == "readonly" {
					ro = true
					break
				}
			}
			mounts = append(mounts, containerMountRecord{
				Kind:        kind,
				RawType:     rawType,
				Source:      m.Source,
				Destination: dest,
				ReadWrite:   !ro,
			})
		}
		startedAt := parseAppleTimestamp(raw.StartedDate)
		createdAt := parseAppleTimestamp(raw.CreatedDate)
		if createdAt.IsZero() {
			createdAt = startedAt
		}
		out = append(out, containerRecord{
			Name:        name,
			Status:      statusStr,
			Running:     statusStr == "running",
			ExitCode:    exitCode,
			OOMKilled:   oomKilled,
			CPUs:        raw.Configuration.Resources.CPUs,
			MemoryBytes: raw.Configuration.Resources.MemoryInBytes,
			StartedAt:   startedAt,
			CreatedAt:   createdAt,
			Labels:      labels,
			Mounts:      mounts,
		})
	}
	return out, nil
}

func parseStatusField(raw json.RawMessage) (status string, exitCode int, oomKilled bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "unknown", 0, false
	}
	var str string
	if json.Unmarshal(trimmed, &str) == nil {
		return strings.ToLower(strings.TrimSpace(str)), 0, false
	}
	var obj struct {
		State     string `json:"state"`
		Status    string `json:"status"`
		ExitCode  int    `json:"exitCode"`
		OOMKilled bool   `json:"oomKilled"`
	}
	if json.Unmarshal(trimmed, &obj) == nil {
		st := strings.ToLower(strings.TrimSpace(obj.State))
		if st == "" {
			st = strings.ToLower(strings.TrimSpace(obj.Status))
		}
		if st == "" {
			st = "unknown"
		}
		return st, obj.ExitCode, obj.OOMKilled
	}
	return "unknown", 0, false
}

func parseMountType(raw json.RawMessage) (rawType string, kind instance.WorkspaceMountKind) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", ""
	}
	var str string
	if json.Unmarshal(trimmed, &str) == nil {
		rawType = strings.ToLower(strings.TrimSpace(str))
	} else {
		// Swift Codable enum representation: e.g. {"virtiofs":{}} or {"volume":{"name":"..."}}
		var obj map[string]json.RawMessage
		if json.Unmarshal(trimmed, &obj) == nil {
			for k := range obj {
				rawType = strings.ToLower(strings.TrimSpace(k))
				break
			}
		}
	}
	switch rawType {
	case "bind", "virtiofs":
		return rawType, instance.WorkspaceMountBind
	case "volume", "block":
		return rawType, instance.WorkspaceMountVolume
	default:
		return rawType, ""
	}
}

func parseAppleTimestamp(raw json.RawMessage) time.Time {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return time.Time{}
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return time.Time{}
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if ts, err := time.Parse(layout, s); err == nil {
				return ts.UTC()
			}
		}
		return time.Time{}
	}
	var f float64
	if json.Unmarshal(trimmed, &f) == nil && f > 0 {
		sec := int64(f)
		nsec := int64((f - float64(sec)) * float64(time.Second))
		// Swift Foundation JSONEncoder encodes Date as CFAbsoluteTime
		// (seconds since 2001-01-01). Distinguish from Unix epoch (>= 1.5e9).
		if sec < 1_500_000_000 {
			sec += appleReferenceEpochUnix
		}
		return time.Unix(sec, nsec).UTC()
	}
	return time.Time{}
}

type rawContainerStat struct {
	ID               string   `json:"id"`
	ContainerID      string   `json:"containerId"`
	MemoryUsageBytes int64    `json:"memoryUsageBytes"`
	MemoryLimitBytes int64    `json:"memoryLimitBytes"`
	CPUUsageUsec     *int64   `json:"cpuUsageUsec"`
	CPUUtilization   *float64 `json:"cpuUtilization"`
	NumProcesses     int64    `json:"numProcesses"`
	Pids             int64    `json:"pids"`
}

func parseContainerStatsJSON(data []byte) ([]containerStatRecord, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var rawList []rawContainerStat
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rawList); err != nil {
			return nil, err
		}
	} else {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		for {
			var item rawContainerStat
			if err := dec.Decode(&item); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return nil, err
			}
			rawList = append(rawList, item)
		}
	}
	out := make([]containerStatRecord, 0, len(rawList))
	for _, item := range rawList {
		id := strings.TrimSpace(item.ID)
		if id == "" {
			id = strings.TrimSpace(item.ContainerID)
		}
		if id == "" {
			continue
		}
		pids := item.NumProcesses
		if pids == 0 && item.Pids > 0 {
			pids = item.Pids
		}
		rec := containerStatRecord{
			ID:               id,
			MemoryUsageBytes: max(int64(0), item.MemoryUsageBytes),
			MemoryLimitBytes: max(int64(0), item.MemoryLimitBytes),
			NumProcesses:     max(int64(0), pids),
		}
		if item.CPUUsageUsec != nil && *item.CPUUsageUsec >= 0 {
			rec.CPUUsageUsec = *item.CPUUsageUsec
			rec.HasCPUUsageUsec = true
		}
		if item.CPUUtilization != nil && *item.CPUUtilization >= 0 {
			rec.CPUUtilization = *item.CPUUtilization
			rec.HasCPUUtil = true
		}
		out = append(out, rec)
	}
	return out, nil
}

// classifyCLIError maps raw CLI stderr into sanitized domain errors without
// ever leaking raw host paths, daemon diagnostics, or container stderr.
func classifyCLIError(op string, exitCode int, stderr string) error {
	lower := strings.ToLower(stderr)
	switch {
	case strings.Contains(lower, "apiserver is not running"),
		strings.Contains(lower, "not registered with launchd"),
		strings.Contains(lower, "unregistered"),
		strings.Contains(lower, "plugins are unavailable"),
		strings.Contains(lower, "container system start"),
		strings.Contains(lower, "xpc connection"),
		strings.Contains(lower, "daemon is not running"):
		return ErrDaemonNotRunning
	case strings.Contains(lower, "no default kernel"),
		strings.Contains(lower, "kernel not found"),
		strings.Contains(lower, "kernel set"),
		strings.Contains(lower, "missing kernel"):
		return ErrKernelNotConfigured
	case strings.Contains(lower, "already exists"),
		strings.Contains(lower, "container exists"),
		strings.Contains(lower, "duplicate"):
		return fmt.Errorf("apple container %s: %w", op, instance.ErrAlreadyExists)
	case strings.Contains(lower, "not found"),
		strings.Contains(lower, "does not exist"),
		strings.Contains(lower, "no such container"),
		strings.Contains(lower, "unknown container"),
		strings.Contains(lower, "no such image"),
		strings.Contains(lower, "no such volume"):
		return fmt.Errorf("apple container %s: %w", op, instance.ErrNotFound)
	default:
		return fmt.Errorf("apple container %s failed (exit %d)", op, exitCode)
	}
}
