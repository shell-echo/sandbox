package k8sruntime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
	podclient "github.com/shell-echo/sandbox/podruntime/client"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
)

func (r *Runtime) resolveClientForSlot(ctx context.Context, slotID string, allowExternalView bool) (*podclient.Client, K8sRuntimeData, error) {
	if r == nil || r.executor == nil {
		return nil, K8sRuntimeData{}, errors.New("k8sruntime executor is not configured")
	}
	if err := instance.ValidateID(slotID); err != nil {
		return nil, K8sRuntimeData{}, err
	}

	r.mu.RLock()
	data, ok := r.podRefs[slotID]
	if !ok {
		data, ok = r.virtualRefs[slotID]
	}
	r.mu.RUnlock()

	if !ok {
		loaded, found, err := r.loadRef(ctx, slotID)
		if err != nil {
			return nil, K8sRuntimeData{}, fmt.Errorf("load runtime ref for slot %s: %w", slotID, err)
		}
		if !found {
			return nil, K8sRuntimeData{}, composable.ErrSlotMissing
		}
		data = loaded
	}

	if data.AttachmentMode == AttachmentExternalView && !allowExternalView {
		return nil, K8sRuntimeData{}, fmt.Errorf("%w: external_view slot %q is read-only", instance.ErrFilePermissionDenied, slotID)
	}

	targetSlotID := data.SlotID
	targetSlotGen := data.SlotGeneration
	if data.HostSlotID != "" {
		targetSlotID = data.HostSlotID
		targetSlotGen = data.HostSlotGen
		if err := r.ensureHostRefLoaded(ctx, data.HostSlotID); err != nil {
			return nil, K8sRuntimeData{}, err
		}
	}

	cli, _, err := r.executor.ClientForSlot(ctx, data.TenantID, data.WorkspaceID, targetSlotID, targetSlotGen)
	if err != nil {
		return nil, K8sRuntimeData{}, err
	}
	return cli, data, nil
}

func buildPodExecRequest(req instance.ExecRequest) (podexec.Request, error) {
	if err := req.Validate(); err != nil {
		return podexec.Request{}, err
	}
	opRand, err := randomHexToken(12)
	if err != nil {
		return podexec.Request{}, fmt.Errorf("generate operation_id: %w", err)
	}
	return podexec.Request{
		OperationID: "op-" + opRand,
		Command:     req.Command,
		WorkDir:     req.Cwd,
		Timeout:     req.Timeout(),
		Env:         req.SortedEnv(),
	}, nil
}

func splitExecResult(res podexec.Result) (stdout, stderr string, exitCode int, err error) {
	stdout = res.Stdout
	stderr = res.Stderr
	if stdout == "" && stderr == "" && res.Output != "" {
		stdout = res.Output
	}
	switch res.Status {
	case podexec.StatusCompleted:
		if res.ExitCode != nil {
			exitCode = *res.ExitCode
		}
		return stdout, stderr, exitCode, nil
	case podexec.StatusFailed:
		exitCode = 1
		if res.ExitCode != nil {
			exitCode = *res.ExitCode
		}
		return stdout, stderr, exitCode, nil
	case podexec.StatusTimedOut:
		return stdout, stderr, -1, context.DeadlineExceeded
	case podexec.StatusCancelled:
		return stdout, stderr, -1, context.Canceled
	default:
		return stdout, stderr, -1, errors.New("kubernetes slot command execution outcome unknown")
	}
}

// ExecInSlot implements composable.SlotExecutor by running a signed,
// Pod-UID-pinned command via the slot Pod's supervisor /v1/exec endpoint.
func (r *Runtime) ExecInSlot(ctx context.Context, slotID, _ string, req instance.ExecRequest) (instance.ExecResult, error) {
	podReq, err := buildPodExecRequest(req)
	if err != nil {
		return instance.ExecResult{}, err
	}
	cli, _, err := r.resolveClientForSlot(ctx, slotID, false)
	if err != nil {
		return instance.ExecResult{}, err
	}
	res, err := cli.Exec(ctx, podReq)
	if err != nil {
		if ctx.Err() != nil {
			cancelCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = cli.Cancel(cancelCtx, podReq.OperationID)
			cancel()
			return instance.ExecResult{}, ctx.Err()
		}
		return instance.ExecResult{}, err
	}
	stdout, stderr, exitCode, statusErr := splitExecResult(res)
	if statusErr != nil {
		return instance.ExecResult{Stdout: stdout, Stderr: stderr, ExitCode: exitCode}, statusErr
	}
	return instance.ExecResult{
		Stdout:   stdout,
		Stderr:   stderr,
		ExitCode: exitCode,
	}, nil
}

// ExecStreamInSlot implements composable.SlotStreamExecutor using signed
// StartExec + long-poll PollExec + Cancel on ctx.Done(), streaming incremental
// demultiplexed stdout/stderr chunks in real time.
func (r *Runtime) ExecStreamInSlot(ctx context.Context, slotID, _ string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	podReq, err := buildPodExecRequest(req)
	if err != nil {
		return -1, err
	}
	cli, _, err := r.resolveClientForSlot(ctx, slotID, false)
	if err != nil {
		return -1, err
	}
	res, err := cli.StreamExec(ctx, podReq, stdout, stderr)
	if err != nil {
		return -1, err
	}
	_, _, exitCode, statusErr := splitExecResult(res)
	if statusErr != nil {
		return -1, statusErr
	}
	return exitCode, nil
}

var (
	_ composable.SlotExecutor       = (*Runtime)(nil)
	_ composable.SlotStreamExecutor = (*Runtime)(nil)
)
