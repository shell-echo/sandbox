package composable

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

const (
	maxComposableExecJobChunks        = 4096
	maxComposableConcurrentJobsGlobal = 64
	maxComposableConcurrentJobsPerWS  = 8
	maxComposableRetainedJobsGlobal   = 256
)

// SlotStreamExecutor is a focused optional capability interface implemented by
// runtime drivers that can stream demultiplexed stdout/stderr chunks in real
// time from a running composable slot container and reap processes on context
// cancellation.
type SlotStreamExecutor interface {
	ExecStreamInSlot(ctx context.Context, slotID, resourceKind string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error)
}

// WithSlotStreamExecutor enables real-time streaming and cancellation for
// asynchronous Workspace exec jobs (/composable/workspaces/:id/exec/jobs).
func WithSlotStreamExecutor(exec SlotStreamExecutor) ManagerOption {
	return func(m *Manager) {
		if exec != nil {
			m.slotStreamExec = exec
		}
	}
}

// WorkspaceExecJobSnapshot is a point-in-time view of an asynchronous
// composable Workspace exec job and any chunks with Seq > after_seq.
type WorkspaceExecJobSnapshot struct {
	JobID               string                     `json:"job_id"`
	WorkspaceID         string                     `json:"workspace_id"`
	WorkspaceGeneration uint64                     `json:"workspace_generation"`
	Capability          Capability                 `json:"capability"`
	ProvidedBy          Capability                 `json:"provided_by"`
	SlotID              string                     `json:"slot_id"`
	AutoAttached        bool                       `json:"auto_attached,omitempty"`
	ClientCallID        string                     `json:"client_call_id,omitempty"`
	State               instance.ExecJobState      `json:"state"`
	ExitCode            *int                       `json:"exit_code,omitempty"`
	Error               string                     `json:"error,omitempty"`
	Truncated           bool                       `json:"truncated"`
	OutputBytes         int                        `json:"output_bytes"`
	NextSeq             uint64                     `json:"next_seq"`
	StartedAt           time.Time                  `json:"started_at"`
	FinishedAt          *time.Time                 `json:"finished_at,omitempty"`
	Chunks              []instance.ExecOutputChunk `json:"chunks,omitempty"`
}

type composableExecJob struct {
	id           string
	tenantID     string
	workspaceID  string
	wsGen        uint64
	capability   Capability
	providedBy   Capability
	slotID       string
	slotGen      uint64
	autoAttached bool
	clientCallID string
	fingerprint  string
	startedAt    time.Time

	mu           sync.Mutex
	state        instance.ExecJobState
	exitCode     *int
	errMsg       string
	truncated    bool
	outputBytes  int
	nextSeq      uint64
	finishedAt   *time.Time
	chunks       []instance.ExecOutputChunk
	notify       chan struct{}
	cancel       context.CancelFunc
	userCancel   bool
	idleTimedOut bool
	idleTimer    *time.Timer
	idleDuration time.Duration
}

func (j *composableExecJob) broadcastLocked() {
	if j.notify != nil {
		close(j.notify)
		j.notify = make(chan struct{})
	}
}

func (j *composableExecJob) appendChunk(stream string, p []byte, now time.Time) {
	if len(p) == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.state.IsTerminal() {
		return
	}
	if j.idleTimer != nil && j.idleDuration > 0 {
		j.idleTimer.Reset(j.idleDuration)
	}
	remaining := instance.MaxExecJobOutputBytes - j.outputBytes
	if remaining <= 0 {
		if !j.truncated {
			j.truncated = true
			j.broadcastLocked()
		}
		return
	}
	slice := p
	if len(slice) > remaining {
		slice = slice[:remaining]
		j.truncated = true
	}
	if len(j.chunks) >= maxComposableExecJobChunks {
		last := &j.chunks[len(j.chunks)-1]
		if last.Stream == stream {
			last.Data += string(slice)
			last.Time = now
			j.outputBytes += len(slice)
			j.broadcastLocked()
			return
		}
		j.truncated = true
		j.broadcastLocked()
		return
	}
	j.nextSeq++
	j.outputBytes += len(slice)
	j.chunks = append(j.chunks, instance.ExecOutputChunk{
		Seq:    j.nextSeq,
		Stream: stream,
		Data:   string(slice),
		Time:   now,
	})
	j.broadcastLocked()
}

func (j *composableExecJob) finish(state instance.ExecJobState, exitCode *int, errMsg string, now time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.idleTimer != nil {
		j.idleTimer.Stop()
		j.idleTimer = nil
	}
	if j.state.IsTerminal() {
		return
	}
	j.state = state
	if exitCode != nil {
		code := *exitCode
		j.exitCode = &code
	}
	j.errMsg = errMsg
	fin := now
	j.finishedAt = &fin
	j.broadcastLocked()
}

func (j *composableExecJob) snapshot(afterSeq uint64) (WorkspaceExecJobSnapshot, chan struct{}) {
	j.mu.Lock()
	defer j.mu.Unlock()
	snap := WorkspaceExecJobSnapshot{
		JobID:               j.id,
		WorkspaceID:         j.workspaceID,
		WorkspaceGeneration: j.wsGen,
		Capability:          j.capability,
		ProvidedBy:          j.providedBy,
		SlotID:              j.slotID,
		AutoAttached:        j.autoAttached,
		ClientCallID:        j.clientCallID,
		State:               j.state,
		Error:               j.errMsg,
		Truncated:           j.truncated,
		OutputBytes:         j.outputBytes,
		NextSeq:             j.nextSeq,
		StartedAt:           j.startedAt,
	}
	if j.exitCode != nil {
		code := *j.exitCode
		snap.ExitCode = &code
	}
	if j.finishedAt != nil {
		fin := *j.finishedAt
		snap.FinishedAt = &fin
	}
	if afterSeq < j.nextSeq {
		out := make([]instance.ExecOutputChunk, 0, len(j.chunks))
		for _, ch := range j.chunks {
			if ch.Seq > afterSeq {
				out = append(out, ch)
			}
		}
		if len(out) > 0 {
			snap.Chunks = out
		}
	}
	return snap, j.notify
}

func (j *composableExecJob) requestCancel(idle bool) {
	j.mu.Lock()
	if j.state.IsTerminal() {
		j.mu.Unlock()
		return
	}
	if idle {
		j.idleTimedOut = true
	} else {
		j.userCancel = true
	}
	cancel := j.cancel
	j.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type composableJobChunkWriter struct {
	job    *composableExecJob
	stream string
	now    func() time.Time
}

func (w *composableJobChunkWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.job.appendChunk(w.stream, p, w.now())
	return len(p), nil
}

type composableExecJobManager struct {
	mu       sync.Mutex
	jobs     map[string]*composableExecJob
	byCallID map[string]string
	order    []string
}

func newComposableExecJobManager() *composableExecJobManager {
	return &composableExecJobManager{
		jobs:     make(map[string]*composableExecJob),
		byCallID: make(map[string]string),
	}
}

func composableCallIDKey(tenantID, workspaceID, clientCallID string) string {
	return WorkspaceStoreKey(tenantID, workspaceID) + "\x00" + clientCallID
}

func composableJobFingerprint(capID Capability, req instance.ExecJobRequest) string {
	var b strings.Builder
	b.WriteString(string(capID))
	b.WriteByte(0)
	b.WriteString(req.Command)
	b.WriteByte(0)
	b.WriteString(req.Cwd)
	b.WriteByte(0)
	fmt.Fprintf(&b, "%d:%d", req.TimeoutSeconds, req.IdleTimeoutSeconds)
	for _, kv := range req.ExecRequest().SortedEnv() {
		b.WriteByte(0)
		b.WriteString(kv)
	}
	return b.String()
}

func (m *composableExecJobManager) register(job *composableExecJob) (*composableExecJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	wsKey := WorkspaceStoreKey(job.tenantID, job.workspaceID)
	if job.clientCallID != "" {
		ck := composableCallIDKey(job.tenantID, job.workspaceID, job.clientCallID)
		if existingID, ok := m.byCallID[ck]; ok {
			if existing, exists := m.jobs[existingID]; exists {
				if existing.fingerprint != job.fingerprint {
					return nil, fmt.Errorf("%w: client_call_id %q already bound to a different request", instance.ErrAlreadyExists, job.clientCallID)
				}
				return existing, nil
			}
			delete(m.byCallID, ck)
		}
	}

	runningGlobal := 0
	runningWS := 0
	for _, existing := range m.jobs {
		existing.mu.Lock()
		isRunning := !existing.state.IsTerminal()
		existing.mu.Unlock()
		if isRunning {
			runningGlobal++
			if WorkspaceStoreKey(existing.tenantID, existing.workspaceID) == wsKey {
				runningWS++
			}
		}
	}
	if runningGlobal >= maxComposableConcurrentJobsGlobal {
		return nil, fmt.Errorf("%w: maximum concurrent exec jobs (%d) reached", ErrCapacityExceeded, maxComposableConcurrentJobsGlobal)
	}
	if runningWS >= maxComposableConcurrentJobsPerWS {
		return nil, fmt.Errorf("%w: maximum concurrent exec jobs (%d) for workspace %q reached", ErrCapacityExceeded, maxComposableConcurrentJobsPerWS, job.workspaceID)
	}

	for len(m.jobs) >= maxComposableRetainedJobsGlobal {
		evicted := false
		for i, oid := range m.order {
			cand, ok := m.jobs[oid]
			if !ok {
				m.order = append(m.order[:i], m.order[i+1:]...)
				evicted = true
				break
			}
			cand.mu.Lock()
			done := cand.state.IsTerminal()
			cand.mu.Unlock()
			if done {
				delete(m.jobs, oid)
				if cand.clientCallID != "" {
					delete(m.byCallID, composableCallIDKey(cand.tenantID, cand.workspaceID, cand.clientCallID))
				}
				m.order = append(m.order[:i], m.order[i+1:]...)
				evicted = true
				break
			}
		}
		if !evicted {
			return nil, fmt.Errorf("%w: exec job table capacity (%d) exhausted", ErrCapacityExceeded, maxComposableRetainedJobsGlobal)
		}
	}

	m.jobs[job.id] = job
	if job.clientCallID != "" {
		m.byCallID[composableCallIDKey(job.tenantID, job.workspaceID, job.clientCallID)] = job.id
	}
	m.order = append(m.order, job.id)
	return nil, nil
}

func (m *composableExecJobManager) get(tenantID, workspaceID, jobID string) (*composableExecJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	job, ok := m.jobs[jobID]
	if !ok || WorkspaceStoreKey(job.tenantID, job.workspaceID) != WorkspaceStoreKey(tenantID, workspaceID) {
		return nil, false
	}
	return job, true
}

func (m *composableExecJobManager) getByCallID(tenantID, workspaceID, clientCallID string) (*composableExecJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	jobID, ok := m.byCallID[composableCallIDKey(tenantID, workspaceID, clientCallID)]
	if !ok {
		return nil, false
	}
	job, ok := m.jobs[jobID]
	if !ok || WorkspaceStoreKey(job.tenantID, job.workspaceID) != WorkspaceStoreKey(tenantID, workspaceID) {
		return nil, false
	}
	return job, true
}

func (m *composableExecJobManager) cancelSlot(slotID string, slotGen uint64) {
	if slotID == "" {
		return
	}
	m.mu.Lock()
	var targets []*composableExecJob
	for _, job := range m.jobs {
		if job.slotID == slotID && (slotGen == 0 || job.slotGen == slotGen) {
			targets = append(targets, job)
		}
	}
	m.mu.Unlock()
	for _, job := range targets {
		job.requestCancel(false)
	}
}

func (m *composableExecJobManager) cancelAll() {
	m.mu.Lock()
	targets := make([]*composableExecJob, 0, len(m.jobs))
	for _, job := range m.jobs {
		targets = append(targets, job)
	}
	m.mu.Unlock()
	for _, job := range targets {
		job.requestCancel(false)
	}
}

func randomComposableJobID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "job-" + hex.EncodeToString(raw[:]), nil
}

func (m *Manager) ensureExecJobManager() *composableExecJobManager {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.execJobs == nil {
		m.execJobs = newComposableExecJobManager()
	}
	return m.execJobs
}

func (m *Manager) cancelExecJobsForSlot(slotID string, slotGen uint64) {
	m.mu.Lock()
	jm := m.execJobs
	m.mu.Unlock()
	if jm != nil {
		jm.cancelSlot(slotID, slotGen)
	}
}

// CancelExecJobs cancels all running asynchronous composable exec jobs.
func (m *Manager) CancelExecJobs() {
	m.mu.Lock()
	jm := m.execJobs
	m.mu.Unlock()
	if jm != nil {
		jm.cancelAll()
	}
}

// StartWorkspaceExecJobForTenant launches an asynchronous, incrementally
// streamable command inside a running composable Workspace slot. The slot is
// pinned via tryPinSlotForGen until the job reaches a terminal state so the
// idle slot reaper cannot reap it mid-job.
func (m *Manager) StartWorkspaceExecJobForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	req instance.ExecJobRequest,
) (WorkspaceExecJobSnapshot, error) {
	streamExec := m.slotStreamExec
	if streamExec == nil && m.slotExec != nil {
		if se, ok := m.slotExec.(SlotStreamExecutor); ok {
			streamExec = se
		}
	}
	if streamExec == nil && m.slotExec == nil {
		return WorkspaceExecJobSnapshot{}, ErrSlotExecUnsupported
	}
	if err := req.Validate(); err != nil {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	targetCap := capability
	if strings.TrimSpace(string(targetCap)) == "" {
		targetCap = CapabilityCoding
	}
	if err := targetCap.Validate(); err != nil {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	reg := m.Registry()
	targetSpec, err := reg.GetEnabled(string(targetCap))
	if err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	if err := validateExecControlSpec(targetSpec, "command execution"); err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}

	ensured, err := m.EnsureCapabilityForTenant(ctx, tenantID, workspaceID, expectedWSGen, targetCap, AccessModeControl)
	if err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	providerSpec, err := m.Registry().GetEnabled(string(ensured.ProvidedBy))
	if err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	if err := validateExecControlSpec(providerSpec, "command execution"); err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}

	unpin, ok := m.tryPinSlotForGen(ctx, ensured.Slot.SlotID, ensured.Slot.SlotGeneration, "")
	if !ok {
		return WorkspaceExecJobSnapshot{}, ErrSlotMissing
	}
	if !m.isSlotReadyInStore(ensured.TenantID, ensured.WorkspaceID, ensured.WorkspaceGeneration, ensured.ProvidedBy, ensured.Slot.SlotID, ensured.Slot.SlotGeneration) {
		unpin()
		return WorkspaceExecJobSnapshot{}, ErrSlotMissing
	}
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)

	callID := strings.TrimSpace(req.ClientCallID)
	jobID, err := randomComposableJobID()
	if err != nil {
		unpin()
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("generate exec job id: %w", err)
	}
	execReq := req.ExecRequest()
	execCtx, cancel := context.WithTimeout(context.Background(), execReq.Timeout())
	now := m.clock().UTC()
	job := &composableExecJob{
		id:           jobID,
		tenantID:     ensured.TenantID,
		workspaceID:  ensured.WorkspaceID,
		wsGen:        ensured.WorkspaceGeneration,
		capability:   targetCap,
		providedBy:   ensured.ProvidedBy,
		slotID:       ensured.Slot.SlotID,
		slotGen:      ensured.Slot.SlotGeneration,
		autoAttached: !ensured.Reused,
		clientCallID: callID,
		fingerprint:  composableJobFingerprint(targetCap, req),
		startedAt:    now,
		state:        instance.ExecJobRunning,
		notify:       make(chan struct{}),
		cancel:       cancel,
		idleDuration: req.IdleTimeout(),
	}

	jm := m.ensureExecJobManager()
	existing, regErr := jm.register(job)
	if regErr != nil {
		cancel()
		unpin()
		return WorkspaceExecJobSnapshot{}, regErr
	}
	if existing != nil {
		cancel()
		unpin()
		snap, _ := existing.snapshot(0)
		return snap, nil
	}
	if job.idleDuration > 0 {
		job.mu.Lock()
		job.idleTimer = time.AfterFunc(job.idleDuration, func() {
			job.requestCancel(true)
		})
		job.mu.Unlock()
	}

	snap, _ := job.snapshot(0)
	slotID := ensured.Slot.SlotID
	resourceKind := ensured.Slot.ResourceKind
	slotExec := m.slotExec
	m.recordExecJobStarted()

	go func() {
		defer unpin()
		defer cancel()

		nowFn := func() time.Time { return m.clock().UTC() }
		stdoutWriter := &composableJobChunkWriter{job: job, stream: "stdout", now: nowFn}
		stderrWriter := &composableJobChunkWriter{job: job, stream: "stderr", now: nowFn}

		var (
			exitCode int
			runErr   error
		)
		if streamExec != nil {
			exitCode, runErr = streamExec.ExecStreamInSlot(execCtx, slotID, resourceKind, execReq, stdoutWriter, stderrWriter)
		} else {
			res, err := slotExec.ExecInSlot(execCtx, slotID, resourceKind, execReq)
			runErr = err
			if err == nil {
				if res.Stdout != "" {
					_, _ = stdoutWriter.Write([]byte(res.Stdout))
				}
				if res.Stderr != "" {
					_, _ = stderrWriter.Write([]byte(res.Stderr))
				}
				exitCode = res.ExitCode
			}
		}

		finTime := m.clock().UTC()
		job.mu.Lock()
		userCancelled := job.userCancel
		idleExpired := job.idleTimedOut
		job.mu.Unlock()

		var (
			finalState instance.ExecJobState
			finalExit  *int
		)
		switch {
		case idleExpired:
			finalState = instance.ExecJobIdleTimedOut
			job.finish(finalState, nil, "command exceeded idle output timeout", finTime)
		case userCancelled:
			finalState = instance.ExecJobCancelled
			job.finish(finalState, nil, "command cancelled", finTime)
		case runErr == nil:
			finalState = instance.ExecJobExited
			code := exitCode
			finalExit = &code
			job.finish(finalState, &exitCode, "", finTime)
		case errors.Is(runErr, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded):
			finalState = instance.ExecJobTimedOut
			job.finish(finalState, nil, "command timed out", finTime)
		case errors.Is(runErr, context.Canceled) || errors.Is(execCtx.Err(), context.Canceled):
			finalState = instance.ExecJobCancelled
			job.finish(finalState, nil, "command cancelled", finTime)
		default:
			finalState = instance.ExecJobFailed
			job.finish(finalState, nil, "command execution failed", finTime)
		}
		m.recordExecJobFinished(finalState, finalExit, finTime.Sub(job.startedAt))
		m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)
	}()

	return snap, nil
}

// LookupWorkspaceExecJobByCallIDForTenant looks up an existing workspace exec
// job by its client_call_id idempotency key, scoped strictly to tenantID.
func (m *Manager) LookupWorkspaceExecJobByCallIDForTenant(
	ctx context.Context,
	tenantID, workspaceID, clientCallID string,
	afterSeq uint64,
) (WorkspaceExecJobSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	ws, err := m.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	callID := strings.TrimSpace(clientCallID)
	if callID == "" {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: client_call_id is required", ErrInvalidWorkspace)
	}
	if err := instance.ValidateClientCallID(callID); err != nil {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	jm := m.ensureExecJobManager()
	job, ok := jm.getByCallID(ws.TenantID, ws.ID, callID)
	if !ok {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: exec job for client_call_id %q", instance.ErrNotFound, callID)
	}
	snap, _ := job.snapshot(afterSeq)
	return snap, nil
}

// PollWorkspaceExecJobForTenant returns the current snapshot of a workspace
// exec job and any chunks with Seq > afterSeq without blocking.
func (m *Manager) PollWorkspaceExecJobForTenant(
	ctx context.Context,
	tenantID, workspaceID, jobID string,
	afterSeq uint64,
) (WorkspaceExecJobSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	if err := instance.ValidateID(jobID); err != nil {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	ws, err := m.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	jm := m.ensureExecJobManager()
	job, ok := jm.get(ws.TenantID, ws.ID, jobID)
	if !ok {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: exec job %q", instance.ErrNotFound, jobID)
	}
	snap, _ := job.snapshot(afterSeq)
	return snap, nil
}

// WaitWorkspaceExecJobUpdateForTenant blocks until new output chunks arrive
// after afterSeq, the job reaches a terminal state, or ctx is cancelled.
func (m *Manager) WaitWorkspaceExecJobUpdateForTenant(
	ctx context.Context,
	tenantID, workspaceID, jobID string,
	afterSeq uint64,
) (WorkspaceExecJobSnapshot, error) {
	if err := instance.ValidateID(jobID); err != nil {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	ws, err := m.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	jm := m.ensureExecJobManager()
	job, ok := jm.get(ws.TenantID, ws.ID, jobID)
	if !ok {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: exec job %q", instance.ErrNotFound, jobID)
	}
	for {
		snap, ch := job.snapshot(afterSeq)
		if len(snap.Chunks) > 0 || snap.State.IsTerminal() {
			return snap, nil
		}
		select {
		case <-ctx.Done():
			return WorkspaceExecJobSnapshot{}, ctx.Err()
		case <-ch:
		}
	}
}

// CancelWorkspaceExecJobForTenant cancels a running workspace exec job (which
// cancels execCtx and triggers container-side SANDBOX_EXEC_TAG process reaping)
// and returns its latest snapshot.
func (m *Manager) CancelWorkspaceExecJobForTenant(
	ctx context.Context,
	tenantID, workspaceID, jobID string,
) (WorkspaceExecJobSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	if err := instance.ValidateID(jobID); err != nil {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	ws, err := m.SnapshotForTenant(tenantID, workspaceID)
	if err != nil {
		return WorkspaceExecJobSnapshot{}, err
	}
	jm := m.ensureExecJobManager()
	job, ok := jm.get(ws.TenantID, ws.ID, jobID)
	if !ok {
		return WorkspaceExecJobSnapshot{}, fmt.Errorf("%w: exec job %q", instance.ErrNotFound, jobID)
	}
	job.requestCancel(false)
	snap, _ := job.snapshot(0)
	return snap, nil
}
