package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/driver/internal/posixio"
	"github.com/shell-echo/sandbox/instance"
)

type binaryIOExecEngine interface {
	execBinaryIO(
		ctx context.Context,
		containerID, user string,
		argv, env []string,
		stdin io.Reader,
		stdout, stderr io.Writer,
	) (int, error)
}

type binaryIORunnerAdapter struct {
	runner binaryIOExecEngine
}

func (a binaryIORunnerAdapter) ExecBinaryIO(
	ctx context.Context,
	targetID, user string,
	argv, env []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) (int, error) {
	return a.runner.execBinaryIO(ctx, targetID, user, argv, env, stdin, stdout, stderr)
}

func (e *mobyEngine) execBinaryIO(
	ctx context.Context,
	containerID, user string,
	argv, env []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) (int, error) {
	if len(argv) == 0 {
		return 0, errors.New("binary IO exec command is required")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	tag := posixio.RandomExecTag()
	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdin:  stdin != nil,
		AttachStdout: true,
		AttachStderr: true,
		TTY:          false,
		User:         user,
		Env:          posixio.AppendExecTagEnv(env, tag),
		Cmd:          append([]string(nil), argv...),
	})
	if err != nil {
		return 0, fmt.Errorf("create docker binary IO exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		if ctx.Err() != nil {
			e.forceKillExecTag(containerID, user, tag)
		}
		return 0, fmt.Errorf("attach docker binary IO exec: %w", err)
	}
	defer attached.Close()

	var stdinDone chan error
	if stdin != nil {
		stdinDone = make(chan error, 1)
		go func() {
			_, wErr := io.Copy(attached.Conn, stdin)
			_ = attached.CloseWrite()
			stdinDone <- wErr
		}()
	}

	copyDone := make(chan error, 1)
	go func() {
		_, copyErr := stdcopy.StdCopy(stdout, stderr, attached.Reader)
		copyDone <- copyErr
	}()

	drainStdin := func() {
		if stdinDone == nil {
			return
		}
		select {
		case <-stdinDone:
		case <-time.After(500 * time.Millisecond):
		}
	}

	select {
	case <-ctx.Done():
		_ = attached.CloseWrite()
		attached.Close()
		select {
		case <-copyDone:
		case <-time.After(500 * time.Millisecond):
		}
		drainStdin()
		e.forceKillExecTag(containerID, user, tag)
		_ = e.waitExecStopped(created.ID, 500*time.Millisecond)
		return 0, ctx.Err()
	case copyErr := <-copyDone:
		_ = attached.CloseWrite()
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			attached.Close()
			drainStdin()
			e.forceKillExecTag(containerID, user, tag)
			_ = e.waitExecStopped(created.ID, 500*time.Millisecond)
			if errors.Is(copyErr, instance.ErrFileTooLarge) {
				return 0, copyErr
			}
			return 0, fmt.Errorf("read docker binary IO exec output: %w", copyErr)
		}
		attached.Close()
		drainStdin()
	}

	inspectRes, err := e.client.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
	if err != nil {
		return 0, fmt.Errorf("inspect docker binary IO exec: %w", err)
	}
	if inspectRes.Running {
		_ = e.waitExecStopped(created.ID, 1500*time.Millisecond)
		inspectRes, err = e.client.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
		if err != nil {
			return 0, fmt.Errorf("inspect docker binary IO exec after stop: %w", err)
		}
	}
	return inspectRes.ExitCode, nil
}

// --- Instance FileTransferDriver implementation (delegated to posixio) ---

func (d *Driver) inspectRunningInstanceForFiles(ctx context.Context, id string) (posixio.BinaryIORunner, containerInfo, error) {
	if err := instance.ValidateID(id); err != nil {
		return nil, containerInfo{}, err
	}
	runner, ok := d.engine.(binaryIOExecEngine)
	if !ok {
		return nil, containerInfo{}, instance.ErrFileTransferUnsupported
	}
	info, err := d.inspectOwned(ctx, id)
	if err != nil {
		return nil, containerInfo{}, err
	}
	if !info.running {
		return nil, containerInfo{}, fmt.Errorf("%w: docker container %q is not running", instance.ErrInvalidTransition, id)
	}
	return binaryIORunnerAdapter{runner: runner}, info, nil
}

func (d *Driver) inspectRunningSlotForFiles(ctx context.Context, slotID, resourceKind string) (posixio.BinaryIORunner, containerInfo, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return nil, containerInfo{}, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return nil, containerInfo{}, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	runner, ok := d.engine.(binaryIOExecEngine)
	if !ok {
		return nil, containerInfo{}, instance.ErrFileTransferUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, containerInfo{}, err
	}
	if !info.running {
		return nil, containerInfo{}, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	return binaryIORunnerAdapter{runner: runner}, info, nil
}

func (d *Driver) ReadFile(ctx context.Context, id string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileReadResult{}, err
	}
	runner, info, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.FileReadResult{}, err
	}
	return posixio.ReadFile(ctx, runner, info.id, d.options.User, normReq, dst, d.fileCounters)
}

func (d *Driver) WriteFile(ctx context.Context, id string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileWriteResult{}, err
	}
	runner, info, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.FileWriteResult{}, err
	}
	return posixio.WriteFile(ctx, runner, info.id, d.options.User, normReq, src, d.fileCounters)
}

func (d *Driver) DeleteFile(ctx context.Context, id string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileDeleteResult{}, err
	}
	runner, info, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.FileDeleteResult{}, err
	}
	return posixio.DeleteFile(ctx, runner, info.id, d.options.User, normReq, d.fileCounters)
}

func (d *Driver) ExtractArchive(ctx context.Context, id string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.ArchiveExtractResult{}, err
	}
	runner, info, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	return posixio.ExtractArchive(ctx, runner, info.id, d.options.User, normReq, tarStream, d.fileCounters)
}

func (d *Driver) PackArchive(ctx context.Context, id string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.ArchivePackResult{}, err
	}
	runner, info, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.ArchivePackResult{}, err
	}
	return posixio.PackArchive(ctx, runner, info.id, d.options.User, normReq, dst, d.fileCounters)
}

// --- Composable Slot FileTransfer methods (delegated to posixio) ---

func (d *Driver) ReadComposableSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileReadResult{}, err
	}
	runner, info, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.FileReadResult{}, err
	}
	return posixio.ReadFile(ctx, runner, info.id, "", normReq, dst, d.fileCounters)
}

func (d *Driver) WriteComposableSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileWriteResult{}, err
	}
	runner, info, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.FileWriteResult{}, err
	}
	return posixio.WriteFile(ctx, runner, info.id, "", normReq, src, d.fileCounters)
}

func (d *Driver) DeleteComposableSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileDeleteResult{}, err
	}
	runner, info, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.FileDeleteResult{}, err
	}
	return posixio.DeleteFile(ctx, runner, info.id, "", normReq, d.fileCounters)
}

func (d *Driver) ExtractComposableSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.ArchiveExtractResult{}, err
	}
	runner, info, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	return posixio.ExtractArchive(ctx, runner, info.id, "", normReq, tarStream, d.fileCounters)
}

func (d *Driver) PackComposableSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.ArchivePackResult{}, err
	}
	runner, info, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.ArchivePackResult{}, err
	}
	return posixio.PackArchive(ctx, runner, info.id, "", normReq, dst, d.fileCounters)
}

// Compile-time checks.
var (
	_ instance.FileTransferDriver = (*Driver)(nil)
	_ binaryIOExecEngine          = (*mobyEngine)(nil)
	_ posixio.BinaryIORunner      = binaryIORunnerAdapter{}
)
