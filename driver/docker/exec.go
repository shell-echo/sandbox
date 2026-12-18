package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

type execEngine interface {
	exec(ctx context.Context, containerID string, user string, req instance.ExecRequest) (instance.ExecResult, error)
}

type streamExecEngine interface {
	execStream(ctx context.Context, containerID string, user string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error)
}

type interactiveExecEngine interface {
	startInteractiveExec(ctx context.Context, containerID string, user string, req instance.ExecRequest) (instance.InteractiveExecProcess, error)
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
	attached  client.ExecAttachResult
	stdoutR   *io.PipeReader
	stderrR   *io.PipeReader
	stopWatch func() bool
	closeOnce sync.Once
}

func (p *dockerInteractiveExec) Stdin() io.WriteCloser { return p.attached.Conn }
func (p *dockerInteractiveExec) Stdout() io.Reader     { return p.stdoutR }
func (p *dockerInteractiveExec) Stderr() io.Reader     { return p.stderrR }

func (p *dockerInteractiveExec) Close() error {
	p.closeOnce.Do(func() {
		if p.stopWatch != nil {
			p.stopWatch()
		}
		p.attached.Close()
		_ = p.stdoutR.Close()
		_ = p.stderrR.Close()
	})
	return nil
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
	proc := &dockerInteractiveExec{
		attached: attached,
		stdoutR:  stdoutR,
		stderrR:  stderrR,
	}
	proc.stopWatch = context.AfterFunc(ctx, func() {
		_ = proc.Close()
	})

	go func() {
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
