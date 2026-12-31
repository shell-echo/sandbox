package composable

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
)

type stubSlotStreamExecutor struct {
	mu      sync.Mutex
	handler func(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error)
}

func (s *stubSlotStreamExecutor) ExecStreamInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	s.mu.Lock()
	h := s.handler
	s.mu.Unlock()
	if h != nil {
		return h(ctx, slotID, resourceKind, req, stdout, stderr)
	}
	_, _ = io.WriteString(stdout, "ok:"+req.Command)
	return 0, nil
}

func TestComposableAsyncExecJobsStreamCancelAndIdleReaperPin(t *testing.T) {
	ctx := context.Background()
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetBrowser: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	started := make(chan struct{})
	canceledObserved := make(chan struct{})
	streamExec := &stubSlotStreamExecutor{
		handler: func(execCtx context.Context, _, _ string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
			if req.Command == "stream-fast" {
				_, _ = io.WriteString(stdout, "chunk-1\n")
				_, _ = io.WriteString(stderr, "err-1\n")
				return 0, nil
			}
			_, _ = io.WriteString(stdout, "running\n")
			close(started)
			<-execCtx.Done()
			close(canceledObserved)
			return 0, execCtx.Err()
		},
	}

	alloc := &noopRichAllocator{}
	mgr, err := NewManager(
		nil,
		WithRegistry(reg),
		WithRichAllocator(alloc),
		WithSlotStreamExecutor(streamExec),
		WithClock(clock),
	)
	if err != nil {
		t.Fatal(err)
	}

	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-jobs",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []Capability{CapabilityCoding},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Streaming job + client_call_id idempotency + lookup + after_seq pagination.
	snap, err := mgr.StartWorkspaceExecJobForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.ExecJobRequest{
		Command:      "stream-fast",
		ClientCallID: "call-1",
	})
	if err != nil || snap.JobID == "" || snap.WorkspaceGeneration != ws.Generation {
		t.Fatalf("StartWorkspaceExecJobForTenant = (%+v, %v)", snap, err)
	}
	// Duplicate with identical fingerprint returns same job.
	dupSnap, err := mgr.StartWorkspaceExecJobForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.ExecJobRequest{
		Command:      "stream-fast",
		ClientCallID: "call-1",
	})
	if err != nil || dupSnap.JobID != snap.JobID {
		t.Fatalf("idempotent start = (%+v, %v), want job %q", dupSnap, err, snap.JobID)
	}
	// Duplicate with different command conflicts.
	if _, err := mgr.StartWorkspaceExecJobForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.ExecJobRequest{
		Command:      "different-cmd",
		ClientCallID: "call-1",
	}); !errors.Is(err, instance.ErrAlreadyExists) {
		t.Fatalf("conflicting client_call_id = %v, want ErrAlreadyExists", err)
	}

	// Wait until terminal.
	var final WorkspaceExecJobSnapshot
	var cursor uint64
	var outText, errText string
	for {
		wCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		upd, wErr := mgr.WaitWorkspaceExecJobUpdateForTenant(wCtx, "tenant-a", ws.ID, snap.JobID, cursor)
		cancel()
		if wErr != nil {
			t.Fatalf("WaitWorkspaceExecJobUpdateForTenant: %v", wErr)
		}
		for _, ch := range upd.Chunks {
			cursor = ch.Seq
			if ch.Stream == "stdout" {
				outText += ch.Data
			} else {
				errText += ch.Data
			}
		}
		if upd.State.IsTerminal() {
			final = upd
			break
		}
	}
	if final.State != instance.ExecJobExited || final.ExitCode == nil || *final.ExitCode != 0 {
		t.Fatalf("final snapshot = %+v", final)
	}
	if outText != "chunk-1\n" || errText != "err-1\n" {
		t.Fatalf("chunks out=%q err=%q", outText, errText)
	}
	lookedUp, err := mgr.LookupWorkspaceExecJobByCallIDForTenant(ctx, "tenant-a", ws.ID, "call-1", 0)
	if err != nil || lookedUp.JobID != snap.JobID || len(lookedUp.Chunks) != 2 {
		t.Fatalf("LookupWorkspaceExecJobByCallIDForTenant = (%+v, %v)", lookedUp, err)
	}

	// Cross-tenant isolation on lookup/poll/cancel.
	if _, err := mgr.PollWorkspaceExecJobForTenant(ctx, "tenant-b", ws.ID, snap.JobID, 0); !errors.Is(err, ErrWorkspaceMissing) {
		t.Fatalf("cross-tenant poll = %v, want ErrWorkspaceMissing", err)
	}
	if _, err := mgr.LookupWorkspaceExecJobByCallIDForTenant(ctx, "tenant-b", ws.ID, "call-1", 0); !errors.Is(err, ErrWorkspaceMissing) {
		t.Fatalf("cross-tenant lookup = %v, want ErrWorkspaceMissing", err)
	}

	// Non-exec capability rejected before attaching any slot.
	if _, err := mgr.StartWorkspaceExecJobForTenant(ctx, "tenant-a", ws.ID, ws.Generation, CapabilityBrowser, instance.ExecJobRequest{
		Command: "echo no",
	}); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("non-exec capability job = %v, want ErrInvalidWorkspace", err)
	}

	// 2. Long-running job keeps slot pinned against idle reaper, and cancel
	// terminates execCtx and releases the pin!
	longSnap, err := mgr.StartWorkspaceExecJobForTenant(ctx, "tenant-a", ws.ID, ws.Generation, "", instance.ExecJobRequest{
		Command: "sleep 60",
	})
	if err != nil {
		t.Fatalf("start long job: %v", err)
	}
	<-started

	// Advance clock well past idle TTL while job is running: slot MUST stay pinned!
	clockMu.Lock()
	now = now.Add(2 * time.Hour)
	clockMu.Unlock()
	reapedWhileRunning, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, nil)
	if err != nil {
		t.Fatalf("ReapIdleSlots while running: %v", err)
	}
	if len(reapedWhileRunning) != 0 {
		t.Fatalf("expected slot pinned while async exec job running, reaped=%+v", reapedWhileRunning)
	}

	// Cancel job -> execCtx cancelled -> terminal ExecJobCancelled -> slot unpinned.
	if _, err := mgr.CancelWorkspaceExecJobForTenant(ctx, "tenant-a", ws.ID, longSnap.JobID); err != nil {
		t.Fatalf("CancelWorkspaceExecJobForTenant: %v", err)
	}
	select {
	case <-canceledObserved:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for execCtx cancellation in driver")
	}

	// Wait for terminal cancelled state.
	var term WorkspaceExecJobSnapshot
	for {
		wCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		upd, wErr := mgr.WaitWorkspaceExecJobUpdateForTenant(wCtx, "tenant-a", ws.ID, longSnap.JobID, longSnap.NextSeq)
		cancel()
		if wErr != nil {
			t.Fatalf("wait cancelled: %v", wErr)
		}
		if upd.State.IsTerminal() {
			term = upd
			break
		}
		longSnap.NextSeq = upd.NextSeq
	}
	if term.State != instance.ExecJobCancelled {
		t.Fatalf("expected ExecJobCancelled, got %+v", term)
	}

	// Now advance clock again past idle TTL: slot MUST now be reapable!
	clockMu.Lock()
	now = now.Add(2 * time.Hour)
	clockMu.Unlock()
	reapedAfterDone, err := mgr.ReapIdleSlots(ctx, 10*time.Minute, nil)
	if err != nil {
		t.Fatalf("ReapIdleSlots after cancel: %v", err)
	}
	if len(reapedAfterDone) != 1 || reapedAfterDone[0].Capability != CapabilityCoding {
		t.Fatalf("expected coding slot reaped after job unpinned, got %+v", reapedAfterDone)
	}
}
