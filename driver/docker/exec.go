package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

type execEngine interface {
	exec(ctx context.Context, containerID string, user string, req instance.ExecRequest) (instance.ExecResult, error)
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

func (e *mobyEngine) exec(ctx context.Context, containerID, user string, req instance.ExecRequest) (instance.ExecResult, error) {
	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdout: true,
		AttachStderr: true,
		User:         user,
		WorkingDir:   req.Cwd,
		Env:          req.SortedEnv(),
		Cmd:          []string{"/bin/sh", "-c", req.Command},
	})
	if err != nil {
		return instance.ExecResult{}, fmt.Errorf("create docker exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return instance.ExecResult{}, fmt.Errorf("attach docker exec: %w", err)
	}
	defer attached.Close()

	stdout := &boundedBuffer{max: instance.MaxExecOutputBytes}
	stderr := &boundedBuffer{max: instance.MaxExecOutputBytes}

	copyDone := make(chan error, 1)
	go func() {
		_, copyErr := stdcopy.StdCopy(stdout, stderr, attached.Reader)
		copyDone <- copyErr
	}()

	select {
	case <-ctx.Done():
		attached.Close()
		<-copyDone
		return instance.ExecResult{}, ctx.Err()
	case copyErr := <-copyDone:
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			return instance.ExecResult{}, fmt.Errorf("read docker exec output: %w", copyErr)
		}
	}

	inspectRes, err := e.client.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
	if err != nil {
		return instance.ExecResult{}, fmt.Errorf("inspect docker exec: %w", err)
	}
	return instance.ExecResult{
		Stdout:   stdout.buf.String(),
		Stderr:   stderr.buf.String(),
		ExitCode: inspectRes.ExitCode,
	}, nil
}
