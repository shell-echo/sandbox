package instance_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
)

type streamTestDriver struct {
	*fake.Driver
	fn func(ctx context.Context, id string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error)
}

func (d *streamTestDriver) ExecStream(ctx context.Context, id string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	return d.fn(ctx, id, req, stdout, stderr)
}

func TestExecJobIncrementalStreamingCancelAndIdleTimeout(t *testing.T) {
	ctx := context.Background()
	chunk2Release := make(chan struct{})

	drv := &streamTestDriver{
		Driver: fake.NewDriver(),
		fn: func(ctx context.Context, _ string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
			switch req.Command {
			case "stream-two":
				_, _ = io.WriteString(stdout, "line-1\n")
				select {
				case <-chunk2Release:
				case <-ctx.Done():
					return 0, ctx.Err()
				}
				_, _ = io.WriteString(stderr, "warn-2\n")
				return 0, nil
			case "hang-silent":
				<-ctx.Done()
				return 0, ctx.Err()
			case "hang-silent-nil":
				<-ctx.Done()
				return 0, nil
			case "overflow":
				big := strings.Repeat("A", instance.MaxExecJobOutputBytes+1024)
				_, _ = io.WriteString(stdout, big)
				return 0, nil
			default:
				return 0, nil
			}
		},
	}

	svc, err := instance.NewService(memory.NewRepository(), drv)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	jobSvc := svc.(instance.ExecJobService)

	inst, err := svc.Create(ctx, instance.Spec{Name: "stream-box", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// 1. Incremental live streaming: first chunk arrives BEFORE command finishes.
	started, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{Command: "stream-two"})
	if err != nil {
		t.Fatalf("StartExecJob: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	snap1, err := jobSvc.WaitExecJobUpdate(waitCtx, inst.ID, started.JobID, 0)
	if err != nil {
		t.Fatalf("WaitExecJobUpdate 1: %v", err)
	}
	if snap1.State != instance.ExecJobRunning || len(snap1.Chunks) != 1 || snap1.Chunks[0].Stream != "stdout" || snap1.Chunks[0].Data != "line-1\n" {
		t.Fatalf("unexpected first live chunk: %+v", snap1)
	}

	close(chunk2Release)
	var finalSnap instance.ExecJobSnapshot
	cursor := snap1.NextSeq
	var seenStderr string
	for !finalSnap.State.IsTerminal() {
		next, err := jobSvc.WaitExecJobUpdate(waitCtx, inst.ID, started.JobID, cursor)
		if err != nil {
			t.Fatalf("WaitExecJobUpdate next: %v", err)
		}
		for _, ch := range next.Chunks {
			if ch.Stream == "stderr" {
				seenStderr += ch.Data
			}
			cursor = ch.Seq
		}
		finalSnap = next
	}
	if finalSnap.State != instance.ExecJobExited || finalSnap.ExitCode == nil || *finalSnap.ExitCode != 0 || seenStderr != "warn-2\n" {
		t.Fatalf("unexpected final stream state: snap=%+v stderr=%q", finalSnap, seenStderr)
	}

	// 2. Idle output timeout aborts silent hung commands cleanly (idle_timed_out).
	idleJob, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{
		Command:            "hang-silent",
		TimeoutSeconds:     30,
		IdleTimeoutSeconds: 1,
	})
	if err != nil {
		t.Fatalf("StartExecJob idle: %v", err)
	}
	idleSnap, err := jobSvc.WaitExecJobUpdate(waitCtx, inst.ID, idleJob.JobID, 0)
	if err != nil {
		t.Fatalf("WaitExecJobUpdate idle: %v", err)
	}
	if idleSnap.State != instance.ExecJobIdleTimedOut {
		t.Fatalf("expected idle_timed_out, got %+v", idleSnap)
	}

	// 3. Explicit cancel aborts running command cleanly (cancelled).
	cancelJob, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{Command: "hang-silent", TimeoutSeconds: 30})
	if err != nil {
		t.Fatalf("StartExecJob cancel: %v", err)
	}
	if _, err := jobSvc.CancelExecJob(ctx, inst.ID, cancelJob.JobID); err != nil {
		t.Fatalf("CancelExecJob: %v", err)
	}
	cancelSnap, err := jobSvc.WaitExecJobUpdate(waitCtx, inst.ID, cancelJob.JobID, 0)
	if err != nil {
		t.Fatalf("WaitExecJobUpdate cancel: %v", err)
	}
	if cancelSnap.State != instance.ExecJobCancelled {
		t.Fatalf("expected cancelled, got %+v", cancelSnap)
	}

	// 4. Oversized output truncates at MaxExecJobOutputBytes without blocking.
	overJob, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{Command: "overflow"})
	if err != nil {
		t.Fatalf("StartExecJob overflow: %v", err)
	}
	overSnap, err := jobSvc.WaitExecJobUpdate(waitCtx, inst.ID, overJob.JobID, 0)
	if err != nil {
		t.Fatalf("WaitExecJobUpdate overflow: %v", err)
	}
	for !overSnap.State.IsTerminal() {
		overSnap, err = jobSvc.WaitExecJobUpdate(waitCtx, inst.ID, overJob.JobID, overSnap.NextSeq)
		if err != nil {
			t.Fatalf("WaitExecJobUpdate overflow terminal: %v", err)
		}
	}
	if !overSnap.Truncated || overSnap.OutputBytes != instance.MaxExecJobOutputBytes {
		t.Fatalf("expected bounded truncation at %d, got truncated=%v bytes=%d", instance.MaxExecJobOutputBytes, overSnap.Truncated, overSnap.OutputBytes)
	}

	// 5. Idle timeout racing with driver returning nil error MUST still report idle_timed_out.
	idleNilJob, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{
		Command:            "hang-silent-nil",
		TimeoutSeconds:     30,
		IdleTimeoutSeconds: 1,
	})
	if err != nil {
		t.Fatalf("StartExecJob idle-nil: %v", err)
	}
	idleNilSnap, err := jobSvc.WaitExecJobUpdate(waitCtx, inst.ID, idleNilJob.JobID, 0)
	if err != nil {
		t.Fatalf("WaitExecJobUpdate idle-nil: %v", err)
	}
	if idleNilSnap.State != instance.ExecJobIdleTimedOut {
		t.Fatalf("expected idle_timed_out even when driver returns nil on cancel, got %+v", idleNilSnap)
	}

	// 6. Invalid idle_timeout_seconds fails closed.
	if _, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{Command: "echo hi", IdleTimeoutSeconds: -1}); !errors.Is(err, instance.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for negative idle_timeout_seconds, got %v", err)
	}

	// 7. Durable harness client_call_id idempotency & lookup.
	first, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{
		Command:      "stream-two",
		ClientCallID: "call:turn-1:tool-42",
	})
	if err != nil {
		t.Fatalf("StartExecJob with client_call_id: %v", err)
	}
	if first.ClientCallID != "call:turn-1:tool-42" {
		t.Fatalf("expected client_call_id echoed, got %q", first.ClientCallID)
	}
	replayed, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{
		Command:      "stream-two",
		ClientCallID: "call:turn-1:tool-42",
	})
	if err != nil {
		t.Fatalf("idempotent StartExecJob replay: %v", err)
	}
	if replayed.JobID != first.JobID {
		t.Fatalf("expected idempotent replay to return same job_id %q, got %q", first.JobID, replayed.JobID)
	}
	if _, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{
		Command:      "different-command",
		ClientCallID: "call:turn-1:tool-42",
	}); !errors.Is(err, instance.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists on conflicting client_call_id reuse, got %v", err)
	}
	lookupSvc, ok := svc.(instance.ExecJobLookupService)
	if !ok {
		t.Fatalf("expected service to implement ExecJobLookupService")
	}
	lookedUp, err := lookupSvc.LookupExecJobByCallID(ctx, inst.ID, "call:turn-1:tool-42", 0)
	if err != nil {
		t.Fatalf("LookupExecJobByCallID: %v", err)
	}
	if lookedUp.JobID != first.JobID {
		t.Fatalf("expected lookup job_id %q, got %q", first.JobID, lookedUp.JobID)
	}
	if _, err := jobSvc.StartExecJob(ctx, inst.ID, instance.ExecJobRequest{
		Command:      "stream-two",
		ClientCallID: "bad call/id",
	}); !errors.Is(err, instance.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for unsafe client_call_id, got %v", err)
	}
}
