package instance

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
)

const (
	MaxExecJobOutputBytes        = 512 << 10
	maxExecJobChunks             = 4096
	maxConcurrentJobsGlobal      = 64
	maxConcurrentJobsPerInstance = 8
	maxRetainedJobsGlobal        = 256
	maxClientCallIDBytes         = 128
)

// ExecJobState is the lifecycle state of an asynchronous streaming exec job.
type ExecJobState string

const (
	ExecJobRunning      ExecJobState = "running"
	ExecJobExited       ExecJobState = "exited"
	ExecJobTimedOut     ExecJobState = "timed_out"
	ExecJobIdleTimedOut ExecJobState = "idle_timed_out"
	ExecJobCancelled    ExecJobState = "cancelled"
	ExecJobFailed       ExecJobState = "failed"
)

// IsTerminal reports whether the exec job has finished running.
func (s ExecJobState) IsTerminal() bool {
	switch s {
	case ExecJobExited, ExecJobTimedOut, ExecJobIdleTimedOut, ExecJobCancelled, ExecJobFailed:
		return true
	default:
		return false
	}
}

// ExecJobRequest specifies one asynchronous, streamable command execution inside
// a running instance. IdleTimeoutSeconds optionally aborts silent/hung commands
// that produce neither stdout nor stderr for the configured duration.
type ExecJobRequest struct {
	Command            string            `json:"command"`
	Cwd                string            `json:"cwd,omitempty"`
	Env                map[string]string `json:"env,omitempty"`
	TimeoutSeconds     int               `json:"timeout_seconds,omitempty"`
	IdleTimeoutSeconds int               `json:"idle_timeout_seconds,omitempty"`
	ClientCallID       string            `json:"client_call_id,omitempty"`
}

// ValidateClientCallID checks that an optional caller idempotency key is safe
// and bounded for durable harness crash-recovery lookup.
func ValidateClientCallID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > maxClientCallIDBytes {
		return fmt.Errorf("%w: client_call_id exceeds %d bytes", ErrInvalidSpec, maxClientCallIDBytes)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':'
		if !ok {
			return fmt.Errorf("%w: client_call_id contains disallowed character", ErrInvalidSpec)
		}
	}
	return nil
}

// ExecRequest projects the common command execution fields.
func (r ExecJobRequest) ExecRequest() ExecRequest {
	return ExecRequest{
		Command:        r.Command,
		Cwd:            r.Cwd,
		Env:            r.Env,
		TimeoutSeconds: r.TimeoutSeconds,
	}
}

// Validate enforces all ExecRequest bounds plus bounded idle timeout.
func (r ExecJobRequest) Validate() error {
	if err := r.ExecRequest().Validate(); err != nil {
		return err
	}
	maxSecs := int(MaxExecTimeout / time.Second)
	if r.IdleTimeoutSeconds < 0 || r.IdleTimeoutSeconds > maxSecs {
		return fmt.Errorf("%w: idle_timeout_seconds must be between 0 and %d", ErrInvalidSpec, maxSecs)
	}
	if err := ValidateClientCallID(strings.TrimSpace(r.ClientCallID)); err != nil {
		return err
	}
	return nil
}

func (r ExecJobRequest) idempotencyFingerprint() string {
	var b strings.Builder
	b.WriteString(r.Command)
	b.WriteByte(0)
	b.WriteString(r.Cwd)
	b.WriteByte(0)
	fmt.Fprintf(&b, "%d:%d", r.TimeoutSeconds, r.IdleTimeoutSeconds)
	for _, kv := range r.ExecRequest().SortedEnv() {
		b.WriteByte(0)
		b.WriteString(kv)
	}
	return b.String()
}

// IdleTimeout returns the configured idle-output timeout (0 means disabled).
func (r ExecJobRequest) IdleTimeout() time.Duration {
	if r.IdleTimeoutSeconds <= 0 {
		return 0
	}
	return time.Duration(r.IdleTimeoutSeconds) * time.Second
}

// ExecOutputChunk is one ordered incremental output chunk emitted by a job.
type ExecOutputChunk struct {
	Seq    uint64    `json:"seq"`
	Stream string    `json:"stream"` // "stdout" | "stderr"
	Data   string    `json:"data"`
	Time   time.Time `json:"time"`
}

// ExecJobSnapshot is a point-in-time view of an exec job and any chunks with
// Seq > after_seq requested by the caller.
type ExecJobSnapshot struct {
	JobID        string            `json:"job_id"`
	InstanceID   string            `json:"instance_id"`
	ClientCallID string            `json:"client_call_id,omitempty"`
	State        ExecJobState      `json:"state"`
	ExitCode     *int              `json:"exit_code,omitempty"`
	Error        string            `json:"error,omitempty"`
	Truncated    bool              `json:"truncated"`
	OutputBytes  int               `json:"output_bytes"`
	NextSeq      uint64            `json:"next_seq"`
	StartedAt    time.Time         `json:"started_at"`
	FinishedAt   *time.Time        `json:"finished_at,omitempty"`
	Chunks       []ExecOutputChunk `json:"chunks,omitempty"`
}

// ExecJobLookupService is an optional capability interface for looking up an
// existing exec job by its durable harness client_call_id idempotency key.
type ExecJobLookupService interface {
	LookupExecJobByCallID(ctx context.Context, id, clientCallID string, afterSeq uint64) (ExecJobSnapshot, error)
}

// StreamExecDriver is a focused optional capability interface implemented by
// runtime drivers that can stream stdout/stderr chunks incrementally while a
// command runs.
type StreamExecDriver interface {
	ExecStream(ctx context.Context, id string, req ExecRequest, stdout, stderr io.Writer) (int, error)
}

// ExecJobService is an optional capability interface exposed by Service for
// asynchronous incremental command execution and live SSE streaming.
type ExecJobService interface {
	StartExecJob(ctx context.Context, id string, req ExecJobRequest) (ExecJobSnapshot, error)
	PollExecJob(ctx context.Context, id, jobID string, afterSeq uint64) (ExecJobSnapshot, error)
	WaitExecJobUpdate(ctx context.Context, id, jobID string, afterSeq uint64) (ExecJobSnapshot, error)
	CancelExecJob(ctx context.Context, id, jobID string) (ExecJobSnapshot, error)
}

type execJob struct {
	id           string
	instanceID   string
	clientCallID string
	fingerprint  string
	startedAt    time.Time

	mu           sync.Mutex
	state        ExecJobState
	exitCode     *int
	errMsg       string
	truncated    bool
	outputBytes  int
	nextSeq      uint64
	finishedAt   *time.Time
	chunks       []ExecOutputChunk
	notify       chan struct{}
	cancel       context.CancelFunc
	userCancel   bool
	reaped       bool
	idleTimedOut bool
	idleTimer    *time.Timer
	idleDuration time.Duration
}

func (j *execJob) broadcastLocked() {
	if j.notify != nil {
		close(j.notify)
		j.notify = make(chan struct{})
	}
}

func (j *execJob) appendChunk(stream string, p []byte, now time.Time) {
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
	remaining := MaxExecJobOutputBytes - j.outputBytes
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
	if len(j.chunks) >= maxExecJobChunks {
		// Coalesce into the tail chunk when it shares the same stream so 1-byte
		// writes cannot explode slice/metadata memory across retained jobs.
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
	j.chunks = append(j.chunks, ExecOutputChunk{
		Seq:    j.nextSeq,
		Stream: stream,
		Data:   string(slice),
		Time:   now,
	})
	j.broadcastLocked()
}

func (j *execJob) finishLocked(state ExecJobState, exitCode *int, errMsg string, now time.Time) (transitioned bool, reaped bool) {
	if j.idleTimer != nil {
		j.idleTimer.Stop()
		j.idleTimer = nil
	}
	if j.state.IsTerminal() {
		return false, false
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
	return true, j.reaped
}

func (j *execJob) snapshot(afterSeq uint64) (ExecJobSnapshot, chan struct{}) {
	j.mu.Lock()
	defer j.mu.Unlock()
	snap := ExecJobSnapshot{
		JobID:        j.id,
		InstanceID:   j.instanceID,
		ClientCallID: j.clientCallID,
		State:        j.state,
		Error:        j.errMsg,
		Truncated:    j.truncated,
		OutputBytes:  j.outputBytes,
		NextSeq:      j.nextSeq,
		StartedAt:    j.startedAt,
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
		out := make([]ExecOutputChunk, 0, len(j.chunks))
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

func (j *execJob) requestCancel(idle, reaped bool) {
	j.mu.Lock()
	if j.state.IsTerminal() {
		j.mu.Unlock()
		return
	}
	if idle {
		j.idleTimedOut = true
	} else {
		j.userCancel = true
		if reaped {
			j.reaped = true
		}
	}
	cancel := j.cancel
	j.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type jobChunkWriter struct {
	job    *execJob
	stream string
	now    func() time.Time
}

func (w *jobChunkWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.job.appendChunk(w.stream, p, w.now())
	// Always report all bytes written so container stdout/stderr pipes never block.
	return len(p), nil
}

type execJobManager struct {
	mu                sync.Mutex
	jobs              map[string]*execJob
	byCallID          map[string]string
	order             []string
	exitedTotal       int
	timedOutTotal     int
	idleTimedOutTotal int
	cancelledTotal    int
	failedTotal       int
	reapedTotal       int
}

func newExecJobManager() *execJobManager {
	return &execJobManager{
		jobs:     make(map[string]*execJob),
		byCallID: make(map[string]string),
	}
}

func callIDKey(instanceID, clientCallID string) string {
	return instanceID + "\x00" + clientCallID
}

func (m *execJobManager) register(job *execJob) (*execJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if job.clientCallID != "" {
		if existingID, ok := m.byCallID[callIDKey(job.instanceID, job.clientCallID)]; ok {
			if existing, exists := m.jobs[existingID]; exists {
				if existing.fingerprint != job.fingerprint {
					return nil, fmt.Errorf("%w: client_call_id %q already bound to a different request", ErrAlreadyExists, job.clientCallID)
				}
				return existing, nil
			}
			delete(m.byCallID, callIDKey(job.instanceID, job.clientCallID))
		}
	}

	runningGlobal := 0
	runningInstance := 0
	for _, existing := range m.jobs {
		existing.mu.Lock()
		isRunning := !existing.state.IsTerminal()
		existing.mu.Unlock()
		if isRunning {
			runningGlobal++
			if existing.instanceID == job.instanceID {
				runningInstance++
			}
		}
	}
	if runningGlobal >= maxConcurrentJobsGlobal {
		return nil, fmt.Errorf("%w: maximum concurrent exec jobs (%d) reached", ErrLimitExceeded, maxConcurrentJobsGlobal)
	}
	if runningInstance >= maxConcurrentJobsPerInstance {
		return nil, fmt.Errorf("%w: maximum concurrent exec jobs (%d) for instance %q reached", ErrLimitExceeded, maxConcurrentJobsPerInstance, job.instanceID)
	}

	// Evict oldest completed jobs when retained history reaches capacity.
	for len(m.jobs) >= maxRetainedJobsGlobal {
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
					delete(m.byCallID, callIDKey(cand.instanceID, cand.clientCallID))
				}
				m.order = append(m.order[:i], m.order[i+1:]...)
				evicted = true
				break
			}
		}
		if !evicted {
			return nil, fmt.Errorf("%w: exec job table capacity (%d) exhausted", ErrLimitExceeded, maxRetainedJobsGlobal)
		}
	}

	m.jobs[job.id] = job
	if job.clientCallID != "" {
		m.byCallID[callIDKey(job.instanceID, job.clientCallID)] = job.id
	}
	m.order = append(m.order, job.id)
	return nil, nil
}

func (m *execJobManager) getByCallID(instanceID, clientCallID string) (*execJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	jobID, ok := m.byCallID[callIDKey(instanceID, clientCallID)]
	if !ok {
		return nil, false
	}
	job, ok := m.jobs[jobID]
	if !ok || job.instanceID != instanceID {
		return nil, false
	}
	return job, true
}

func (m *execJobManager) get(instanceID, jobID string) (*execJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	job, ok := m.jobs[jobID]
	if !ok || job.instanceID != instanceID {
		return nil, false
	}
	return job, true
}

func (m *execJobManager) finishJob(job *execJob, state ExecJobState, exitCode *int, errMsg string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	job.mu.Lock()
	transitioned, reaped := job.finishLocked(state, exitCode, errMsg, now)
	job.mu.Unlock()
	if !transitioned {
		return
	}
	switch state {
	case ExecJobExited:
		m.exitedTotal++
	case ExecJobTimedOut:
		m.timedOutTotal++
	case ExecJobIdleTimedOut:
		m.idleTimedOutTotal++
	case ExecJobCancelled:
		m.cancelledTotal++
	case ExecJobFailed:
		m.failedTotal++
	}
	if reaped {
		m.reapedTotal++
	}
}

// observe returns a strictly read-only, sanitized summary of exec job totals,
// active counts per instance, and up to MaxObservedRecentExecJobs newest jobs
// per instance. Lock order strictly respects m.mu -> job.mu.
func (m *execJobManager) observe() (ObservedExecJobTotals, map[string]int, map[string][]ObservedInstanceExecJob) {
	m.mu.Lock()
	defer m.mu.Unlock()

	totals := ObservedExecJobTotals{
		Exited:       m.exitedTotal,
		TimedOut:     m.timedOutTotal,
		IdleTimedOut: m.idleTimedOutTotal,
		Cancelled:    m.cancelledTotal,
		Failed:       m.failedTotal,
		Reaped:       m.reapedTotal,
	}
	activeByID := make(map[string]int)
	recentByID := make(map[string][]ObservedInstanceExecJob)

	for i := len(m.order) - 1; i >= 0; i-- {
		job, ok := m.jobs[m.order[i]]
		if !ok {
			continue
		}
		job.mu.Lock()
		state := job.state
		outputBytes := job.outputBytes
		var exitCode *int
		if job.exitCode != nil {
			code := *job.exitCode
			exitCode = &code
		}
		var completedAt *time.Time
		if job.finishedAt != nil {
			fin := *job.finishedAt
			completedAt = &fin
		}
		job.mu.Unlock()

		if !state.IsTerminal() {
			totals.Active++
			activeByID[job.instanceID]++
		}
		if len(recentByID[job.instanceID]) < MaxObservedRecentExecJobs {
			recentByID[job.instanceID] = append(recentByID[job.instanceID], ObservedInstanceExecJob{
				ID:          job.id,
				State:       state,
				ExitCode:    exitCode,
				OutputBytes: outputBytes,
				CreatedAt:   job.startedAt,
				StartedAt:   job.startedAt,
				CompletedAt: completedAt,
			})
		}
	}
	return totals, activeByID, recentByID
}

func (m *execJobManager) cancelInstance(instanceID string) {
	m.mu.Lock()
	var targets []*execJob
	for _, job := range m.jobs {
		if job.instanceID == instanceID {
			targets = append(targets, job)
		}
	}
	m.mu.Unlock()
	for _, job := range targets {
		job.requestCancel(false, true)
	}
}

func randomJobID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "job-" + hex.EncodeToString(raw[:]), nil
}

// StartExecJob launches an asynchronous, incrementally streamable command inside
// a running instance. Drivers implementing StreamExecDriver stream stdout/stderr
// in real time; drivers implementing only ExecDriver emit output on completion.
func (s *service) StartExecJob(ctx context.Context, id string, req ExecJobRequest) (ExecJobSnapshot, error) {
	if err := ValidateID(id); err != nil {
		return ExecJobSnapshot{}, err
	}
	if err := req.Validate(); err != nil {
		return ExecJobSnapshot{}, err
	}
	streamDriver, hasStream := s.driver.(StreamExecDriver)
	execDriver, hasExec := s.driver.(ExecDriver)
	if !hasStream && !hasExec {
		return ExecJobSnapshot{}, ErrExecUnsupported
	}
	inst, err := s.Inspect(ctx, id)
	if err != nil {
		return ExecJobSnapshot{}, err
	}
	if inst.State != StateRunning {
		return ExecJobSnapshot{}, fmt.Errorf("%w: instance %q must be running to exec (current state %q)", ErrInvalidTransition, id, inst.State)
	}

	callID := strings.TrimSpace(req.ClientCallID)
	jobID, err := randomJobID()
	if err != nil {
		return ExecJobSnapshot{}, fmt.Errorf("generate exec job id: %w", err)
	}
	execReq := req.ExecRequest()
	execCtx, cancel := context.WithTimeout(context.Background(), execReq.Timeout())
	now := s.now()
	job := &execJob{
		id:           jobID,
		instanceID:   id,
		clientCallID: callID,
		fingerprint:  req.idempotencyFingerprint(),
		startedAt:    now,
		state:        ExecJobRunning,
		notify:       make(chan struct{}),
		cancel:       cancel,
		idleDuration: req.IdleTimeout(),
	}
	existing, err := s.jobs.register(job)
	if err != nil {
		cancel()
		return ExecJobSnapshot{}, err
	}
	if existing != nil {
		cancel()
		snap, _ := existing.snapshot(0)
		return snap, nil
	}
	if job.idleDuration > 0 {
		job.mu.Lock()
		job.idleTimer = time.AfterFunc(job.idleDuration, func() {
			job.requestCancel(true, false)
		})
		job.mu.Unlock()
	}

	snap, _ := job.snapshot(0)

	go func() {
		defer cancel()
		stdoutWriter := &jobChunkWriter{job: job, stream: "stdout", now: s.now}
		stderrWriter := &jobChunkWriter{job: job, stream: "stderr", now: s.now}

		var (
			exitCode int
			runErr   error
		)
		if hasStream {
			exitCode, runErr = streamDriver.ExecStream(execCtx, id, execReq, stdoutWriter, stderrWriter)
		} else {
			res, err := execDriver.Exec(execCtx, id, execReq)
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

		finTime := s.now()
		job.mu.Lock()
		userCancelled := job.userCancel
		idleExpired := job.idleTimedOut
		job.mu.Unlock()

		switch {
		case idleExpired:
			s.jobs.finishJob(job, ExecJobIdleTimedOut, nil, "command exceeded idle output timeout", finTime)
		case userCancelled:
			s.jobs.finishJob(job, ExecJobCancelled, nil, "command cancelled", finTime)
		case runErr == nil:
			s.jobs.finishJob(job, ExecJobExited, &exitCode, "", finTime)
		case errors.Is(runErr, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded):
			s.jobs.finishJob(job, ExecJobTimedOut, nil, "command timed out", finTime)
		case errors.Is(runErr, context.Canceled) || errors.Is(execCtx.Err(), context.Canceled):
			s.jobs.finishJob(job, ExecJobCancelled, nil, "command cancelled", finTime)
		default:
			s.jobs.finishJob(job, ExecJobFailed, nil, "command execution failed", finTime)
		}
	}()

	return snap, nil
}

// PollExecJob returns the current snapshot of an exec job and any chunks with
// Seq > afterSeq without blocking.
func (s *service) PollExecJob(ctx context.Context, id, jobID string, afterSeq uint64) (ExecJobSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return ExecJobSnapshot{}, err
	}
	if err := ValidateID(id); err != nil {
		return ExecJobSnapshot{}, err
	}
	if err := ValidateID(jobID); err != nil {
		return ExecJobSnapshot{}, err
	}
	job, ok := s.jobs.get(id, jobID)
	if !ok {
		return ExecJobSnapshot{}, fmt.Errorf("%w: exec job %q", ErrNotFound, jobID)
	}
	snap, _ := job.snapshot(afterSeq)
	return snap, nil
}

// WaitExecJobUpdate blocks until new output chunks arrive after afterSeq, the
// job reaches a terminal state, or ctx is cancelled.
func (s *service) WaitExecJobUpdate(ctx context.Context, id, jobID string, afterSeq uint64) (ExecJobSnapshot, error) {
	if err := ValidateID(id); err != nil {
		return ExecJobSnapshot{}, err
	}
	if err := ValidateID(jobID); err != nil {
		return ExecJobSnapshot{}, err
	}
	job, ok := s.jobs.get(id, jobID)
	if !ok {
		return ExecJobSnapshot{}, fmt.Errorf("%w: exec job %q", ErrNotFound, jobID)
	}
	for {
		snap, ch := job.snapshot(afterSeq)
		if len(snap.Chunks) > 0 || snap.State.IsTerminal() {
			return snap, nil
		}
		select {
		case <-ctx.Done():
			return ExecJobSnapshot{}, ctx.Err()
		case <-ch:
		}
	}
}

// LookupExecJobByCallID returns the existing job snapshot matching an
// instance-scoped durable harness client_call_id idempotency key.
func (s *service) LookupExecJobByCallID(ctx context.Context, id, clientCallID string, afterSeq uint64) (ExecJobSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return ExecJobSnapshot{}, err
	}
	if err := ValidateID(id); err != nil {
		return ExecJobSnapshot{}, err
	}
	callID := strings.TrimSpace(clientCallID)
	if callID == "" {
		return ExecJobSnapshot{}, fmt.Errorf("%w: client_call_id is required", ErrInvalidSpec)
	}
	if err := ValidateClientCallID(callID); err != nil {
		return ExecJobSnapshot{}, err
	}
	job, ok := s.jobs.getByCallID(id, callID)
	if !ok {
		return ExecJobSnapshot{}, fmt.Errorf("%w: exec job for client_call_id %q", ErrNotFound, callID)
	}
	snap, _ := job.snapshot(afterSeq)
	return snap, nil
}

// CancelExecJob cancels a running exec job and returns its latest snapshot.
func (s *service) CancelExecJob(ctx context.Context, id, jobID string) (ExecJobSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return ExecJobSnapshot{}, err
	}
	if err := ValidateID(id); err != nil {
		return ExecJobSnapshot{}, err
	}
	if err := ValidateID(jobID); err != nil {
		return ExecJobSnapshot{}, err
	}
	job, ok := s.jobs.get(id, jobID)
	if !ok {
		return ExecJobSnapshot{}, fmt.Errorf("%w: exec job %q", ErrNotFound, jobID)
	}
	job.requestCancel(false, false)
	snap, _ := job.snapshot(0)
	return snap, nil
}
