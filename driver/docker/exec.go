package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

// binaryExecWatchdogScript runs a fixed argv command (passed strictly as
// positional parameters after "--", never interpolated) with two automatic
// termination guards:
//  1. Instant SIGTERM (and SIGKILL fallback) when stdin hits EOF via CloseWrite(),
//     so host-side context cancellation or ErrFrameTooLarge terminates the
//     container helper immediately even if it is blocked before writing stdout.
//  2. Bounded timeout ($1 seconds) so the helper cannot outlive a crashed host.
//
// Watchdog subshells close stdout/stderr immediately so stdcopy observes only
// the wrapped binary's clean output stream, and traps reap child sleep/cat
// processes so zero orphan processes remain on exit.
const binaryExecWatchdogScript = `sec=$1; shift
exec 3<&0
"$@" </dev/null 3<&- &
pid=$!
(
  trap 'kill "$c" 2>/dev/null; exit 0' TERM INT
  cat <&3 >/dev/null 2>&1 & c=$!
  wait "$c" 2>/dev/null
  kill -TERM "$pid" 2>/dev/null
  sleep 1 & s2=$!
  wait "$s2" 2>/dev/null
  kill -KILL "$pid" 2>/dev/null
) >/dev/null 2>&1 &
eof_wd=$!
(
  trap 'kill "$s" 2>/dev/null; exit 0' TERM INT
  sleep "$sec" & s=$!
  wait "$s" 2>/dev/null
  kill -TERM "$pid" 2>/dev/null
  sleep 1 & s2=$!
  wait "$s2" 2>/dev/null
  kill -KILL "$pid" 2>/dev/null
) </dev/null >/dev/null 2>&1 3<&- &
tm_wd=$!
exec 3<&-
wait "$pid"
rc=$?
kill -TERM "$eof_wd" "$tm_wd" 2>/dev/null || true
wait "$eof_wd" "$tm_wd" 2>/dev/null || true
exit "$rc"`

type execEngine interface {
	exec(ctx context.Context, containerID string, user string, req instance.ExecRequest) (instance.ExecResult, error)
}

type streamExecEngine interface {
	execStream(ctx context.Context, containerID string, user string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error)
}

type interactiveExecEngine interface {
	startInteractiveExec(ctx context.Context, containerID string, user string, req instance.ExecRequest) (instance.InteractiveExecProcess, error)
}

type binaryExecEngine interface {
	execBinary(ctx context.Context, containerID, user string, cmd, env []string, maxStdoutBytes, maxStderrBytes int) ([]byte, []byte, int, error)
}

type directInteractiveExecEngine interface {
	startDirectInteractiveExec(ctx context.Context, containerID, user string, cmd, env []string) (instance.InteractiveExecProcess, error)
}

type boundedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = b.buf.Write(p[:remaining])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	// Drain excess bytes cleanly so the container process never blocks on pipe writes.
	return len(p), nil
}

type strictLimitBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *strictLimitBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.max {
		return 0, ErrFrameTooLarge
	}
	return b.buf.Write(p)
}

// Exec runs a bounded command inside a managed, running Docker container.
func (d *Driver) Exec(ctx context.Context, id string, req instance.ExecRequest) (instance.ExecResult, error) {
	if err := instance.ValidateID(id); err != nil {
		return instance.ExecResult{}, err
	}
	if err := req.Validate(); err != nil {
		return instance.ExecResult{}, err
	}
	runner, ok := d.engine.(execEngine)
	if !ok {
		return instance.ExecResult{}, instance.ErrExecUnsupported
	}
	info, err := d.inspectOwned(ctx, id)
	if err != nil {
		return instance.ExecResult{}, err
	}
	if !info.running {
		return instance.ExecResult{}, fmt.Errorf("%w: docker container %q is not running", instance.ErrInvalidTransition, id)
	}
	return runner.exec(ctx, info.id, d.options.User, req)
}

// ExecStream runs a bounded command inside a managed, running Docker container
// and streams demultiplexed stdout and stderr chunks directly to the supplied
// writers in real time.
func (d *Driver) ExecStream(ctx context.Context, id string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	if err := instance.ValidateID(id); err != nil {
		return 0, err
	}
	if err := req.Validate(); err != nil {
		return 0, err
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if runner, ok := d.engine.(streamExecEngine); ok {
		info, err := d.inspectOwned(ctx, id)
		if err != nil {
			return 0, err
		}
		if !info.running {
			return 0, fmt.Errorf("%w: docker container %q is not running", instance.ErrInvalidTransition, id)
		}
		return runner.execStream(ctx, info.id, d.options.User, req, stdout, stderr)
	}
	res, err := d.Exec(ctx, id, req)
	if err != nil {
		return 0, err
	}
	if res.Stdout != "" {
		_, _ = io.WriteString(stdout, res.Stdout)
	}
	if res.Stderr != "" {
		_, _ = io.WriteString(stderr, res.Stderr)
	}
	return res.ExitCode, nil
}

// StartInteractiveExec attaches a bidirectional stdin/stdout/stderr command
// inside a managed, running Docker container (used by stateful code interpreter
// kernels).
func (d *Driver) StartInteractiveExec(ctx context.Context, id string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	if err := instance.ValidateID(id); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	runner, ok := d.engine.(interactiveExecEngine)
	if !ok {
		return nil, instance.ErrCodeInterpreterUnsupported
	}
	info, err := d.inspectOwned(ctx, id)
	if err != nil {
		return nil, err
	}
	if !info.running {
		return nil, fmt.Errorf("%w: docker container %q is not running", instance.ErrInvalidTransition, id)
	}
	return runner.startInteractiveExec(ctx, info.id, d.options.User, req)
}

func (e *mobyEngine) exec(ctx context.Context, containerID, user string, req instance.ExecRequest) (instance.ExecResult, error) {
	stdout := &boundedBuffer{max: instance.MaxExecOutputBytes}
	stderr := &boundedBuffer{max: instance.MaxExecOutputBytes}
	exitCode, err := e.execStream(ctx, containerID, user, req, stdout, stderr)
	if err != nil {
		return instance.ExecResult{}, err
	}
	return instance.ExecResult{
		Stdout:   stdout.buf.String(),
		Stderr:   stderr.buf.String(),
		ExitCode: exitCode,
	}, nil
}

func (e *mobyEngine) execStream(ctx context.Context, containerID, user string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdout: true,
		AttachStderr: true,
		User:         user,
		WorkingDir:   req.Cwd,
		Env:          req.SortedEnv(),
		Cmd:          []string{"/bin/sh", "-c", req.Command},
	})
	if err != nil {
		return 0, fmt.Errorf("create docker exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return 0, fmt.Errorf("attach docker exec: %w", err)
	}
	defer attached.Close()

	copyDone := make(chan error, 1)
	go func() {
		_, copyErr := stdcopy.StdCopy(stdout, stderr, attached.Reader)
		copyDone <- copyErr
	}()

	select {
	case <-ctx.Done():
		attached.Close()
		<-copyDone
		return 0, ctx.Err()
	case copyErr := <-copyDone:
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			return 0, fmt.Errorf("read docker exec output: %w", copyErr)
		}
	}

	inspectRes, err := e.client.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
	if err != nil {
		return 0, fmt.Errorf("inspect docker exec: %w", err)
	}
	return inspectRes.ExitCode, nil
}

type dockerInteractiveExec struct {
	execID      string
	attached    client.ExecAttachResult
	stdoutR     *io.PipeReader
	stderrR     *io.PipeReader
	copyDone    chan struct{}
	waitStopped func(execID string, maxWait time.Duration) error
	stopWatch   func() bool
	closeOnce   sync.Once
	closeErr    error
}

func (p *dockerInteractiveExec) Stdin() io.WriteCloser { return p.attached.Conn }
func (p *dockerInteractiveExec) Stdout() io.Reader     { return p.stdoutR }
func (p *dockerInteractiveExec) Stderr() io.Reader     { return p.stderrR }

func (p *dockerInteractiveExec) Close() error {
	p.closeOnce.Do(func() {
		if p.stopWatch != nil {
			p.stopWatch()
		}
		// Explicitly half-close stdin before closing the attach connection so
		// container helpers such as socat observe immediate EOF and exit cleanly.
		_ = p.attached.CloseWrite()
		p.attached.Close()
		_ = p.stdoutR.Close()
		_ = p.stderrR.Close()
		if p.copyDone != nil {
			select {
			case <-p.copyDone:
			case <-time.After(500 * time.Millisecond):
			}
		}
		if p.waitStopped != nil && p.execID != "" {
			p.closeErr = p.waitStopped(p.execID, 1500*time.Millisecond)
		}
	})
	return p.closeErr
}

func (e *mobyEngine) startInteractiveExec(ctx context.Context, containerID, user string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		User:         user,
		WorkingDir:   req.Cwd,
		Env:          req.SortedEnv(),
		Cmd:          []string{"/bin/sh", "-c", req.Command},
	})
	if err != nil {
		return nil, fmt.Errorf("create interactive docker exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return nil, fmt.Errorf("attach interactive docker exec: %w", err)
	}

	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	copyDone := make(chan struct{})
	proc := &dockerInteractiveExec{
		execID:      created.ID,
		attached:    attached,
		stdoutR:     stdoutR,
		stderrR:     stderrR,
		copyDone:    copyDone,
		waitStopped: e.waitExecStopped,
	}
	proc.stopWatch = context.AfterFunc(ctx, func() {
		_ = proc.Close()
	})

	go func() {
		defer close(copyDone)
		_, copyErr := stdcopy.StdCopy(stdoutW, stderrW, attached.Reader)
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			_ = stdoutW.CloseWithError(copyErr)
			_ = stderrW.CloseWithError(copyErr)
		} else {
			_ = stdoutW.Close()
			_ = stderrW.Close()
		}
	}()

	return proc, nil
}

func (e *mobyEngine) waitExecStopped(execID string, maxWait time.Duration) error {
	if execID == "" || maxWait <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), maxWait)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		inspectRes, err := e.client.ExecInspect(ctx, execID, client.ExecInspectOptions{})
		if err != nil {
			if cerrdefs.IsNotFound(err) {
				return nil
			}
			lastErr = err
		} else if !inspectRes.Running {
			return nil
		}
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("verify docker exec stopped: %w", lastErr)
			}
			return errors.New("docker exec process did not terminate within cleanup grace window")
		case <-ticker.C:
		}
	}
}

func (e *mobyEngine) execBinary(
	ctx context.Context,
	containerID, user string,
	cmd, env []string,
	maxStdoutBytes, maxStderrBytes int,
) ([]byte, []byte, int, error) {
	if len(cmd) == 0 {
		return nil, nil, 0, errors.New("binary exec command is required")
	}
	timeoutSec := int(HardFrameCaptureTimeout / time.Second)
	if deadline, ok := ctx.Deadline(); ok {
		rem := time.Until(deadline)
		sec := int((rem + time.Second - 1) / time.Second)
		if sec < 1 {
			sec = 1
		}
		if sec < timeoutSec {
			timeoutSec = sec
		}
	}
	wrappedCmd := make([]string, 0, 5+len(cmd))
	wrappedCmd = append(wrappedCmd, "/bin/sh", "-c", binaryExecWatchdogScript, "--", strconv.Itoa(timeoutSec))
	wrappedCmd = append(wrappedCmd, cmd...)

	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		TTY:          false,
		User:         user,
		Env:          append([]string(nil), env...),
		Cmd:          wrappedCmd,
	})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("create docker binary exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("attach docker binary exec: %w", err)
	}
	defer attached.Close()

	stdout := &strictLimitBuffer{max: maxStdoutBytes}
	stderr := &boundedBuffer{max: maxStderrBytes}

	copyDone := make(chan error, 1)
	go func() {
		_, copyErr := stdcopy.StdCopy(stdout, stderr, attached.Reader)
		copyDone <- copyErr
	}()

	select {
	case <-ctx.Done():
		// Deliver immediate stdin EOF so the watchdog terminates the helper,
		// then close attach, drain copyDone, and verify exec exit status.
		_ = attached.CloseWrite()
		attached.Close()
		<-copyDone
		if stopErr := e.waitExecStopped(created.ID, 1500*time.Millisecond); stopErr != nil {
			return nil, stderr.buf.Bytes(), 0, errors.Join(ctx.Err(), stopErr)
		}
		return nil, stderr.buf.Bytes(), 0, ctx.Err()
	case copyErr := <-copyDone:
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			if errors.Is(copyErr, ErrFrameTooLarge) {
				_ = attached.CloseWrite()
				attached.Close()
				if stopErr := e.waitExecStopped(created.ID, 1500*time.Millisecond); stopErr != nil {
					return nil, stderr.buf.Bytes(), 0, errors.Join(ErrFrameTooLarge, stopErr)
				}
				return nil, stderr.buf.Bytes(), 0, ErrFrameTooLarge
			}
			_ = attached.CloseWrite()
			attached.Close()
			_ = e.waitExecStopped(created.ID, 1500*time.Millisecond)
			return nil, stderr.buf.Bytes(), 0, fmt.Errorf("read docker binary exec output: %w", copyErr)
		}
	}

	inspectRes, err := e.client.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
	if err != nil {
		return nil, stderr.buf.Bytes(), 0, fmt.Errorf("inspect docker binary exec: %w", err)
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), inspectRes.ExitCode, nil
}

func (e *mobyEngine) startDirectInteractiveExec(
	ctx context.Context,
	containerID, user string,
	cmd, env []string,
) (instance.InteractiveExecProcess, error) {
	if len(cmd) == 0 {
		return nil, errors.New("direct interactive exec command is required")
	}
	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		TTY:          false,
		User:         user,
		Env:          append([]string(nil), env...),
		Cmd:          append([]string(nil), cmd...),
	})
	if err != nil {
		return nil, fmt.Errorf("create direct interactive docker exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return nil, fmt.Errorf("attach direct interactive docker exec: %w", err)
	}

	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	copyDone := make(chan struct{})
	proc := &dockerInteractiveExec{
		execID:      created.ID,
		attached:    attached,
		stdoutR:     stdoutR,
		stderrR:     stderrR,
		copyDone:    copyDone,
		waitStopped: e.waitExecStopped,
	}
	proc.stopWatch = context.AfterFunc(ctx, func() {
		_ = proc.Close()
	})

	go func() {
		defer close(copyDone)
		_, copyErr := stdcopy.StdCopy(stdoutW, stderrW, attached.Reader)
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			_ = stdoutW.CloseWithError(copyErr)
			_ = stderrW.CloseWithError(copyErr)
		} else {
			_ = stdoutW.Close()
			_ = stderrW.Close()
		}
	}()

	return proc, nil
}
