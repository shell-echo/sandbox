package supervisor

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podrpc "github.com/shell-echo/sandbox/podruntime/rpc"
)

const (
	maxStreamExecOutputBytes = 512 << 10 // 512 KiB bounded output retention per streaming exec op
	maxStreamExecChunks      = 4096
	maxRetainedStreamExecs   = 64
	defaultExecPollWaitMS    = 5000
	maxExecPollWaitMS        = 15000
)

// ExecStreamChunk is one ordered, signed incremental stdout/stderr chunk
// returned by GET /v1/exec/poll.
type ExecStreamChunk struct {
	Seq    uint64 `json:"seq"`
	Stream string `json:"stream"` // "stdout" | "stderr"
	Data   []byte `json:"data"`
}

// ExecStartResponse is returned by POST /v1/exec/start.
type ExecStartResponse struct {
	OperationID string          `json:"operation_id"`
	Status      podexec.Status  `json:"status"`
	Result      *podexec.Result `json:"result,omitempty"`
}

// ExecPollResponse is returned by GET /v1/exec/poll.
type ExecPollResponse struct {
	OperationID string            `json:"operation_id"`
	Status      podexec.Status    `json:"status"`
	NextSeq     uint64            `json:"next_seq"`
	Truncated   bool              `json:"truncated,omitempty"`
	Chunks      []ExecStreamChunk `json:"chunks,omitempty"`
	Done        bool              `json:"done"`
	Result      *podexec.Result   `json:"result,omitempty"`
	ErrCode     string            `json:"err_code,omitempty"`
	ErrMsg      string            `json:"err_msg,omitempty"`
}

type streamExecJob struct {
	opID   string
	digest string

	mu          sync.Mutex
	status      podexec.Status
	chunks      []ExecStreamChunk
	nextSeq     uint64
	outputBytes int
	truncated   bool
	done        bool
	result      *podexec.Result
	errCode     string
	errMsg      string
	notify      chan struct{}
}

func newStreamExecJob(opID, digest string) *streamExecJob {
	return &streamExecJob{
		opID:   opID,
		digest: digest,
		status: podexec.StatusRunning,
		notify: make(chan struct{}),
	}
}

func (j *streamExecJob) broadcastLocked() {
	if j.notify != nil {
		close(j.notify)
		j.notify = make(chan struct{})
	}
}

func (j *streamExecJob) appendChunk(stream string, data []byte) {
	if len(data) == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.done {
		return
	}
	remaining := maxStreamExecOutputBytes - j.outputBytes
	if remaining <= 0 {
		if !j.truncated {
			j.truncated = true
			j.broadcastLocked()
		}
		return
	}
	slice := data
	if len(slice) > remaining {
		slice = slice[:remaining]
		j.truncated = true
	}
	if len(j.chunks) >= maxStreamExecChunks {
		last := &j.chunks[len(j.chunks)-1]
		if last.Stream == stream {
			last.Data = append(last.Data, slice...)
			j.outputBytes += len(slice)
			j.broadcastLocked()
			return
		}
		j.truncated = true
		j.broadcastLocked()
		return
	}
	cp := make([]byte, len(slice))
	copy(cp, slice)
	j.nextSeq++
	j.outputBytes += len(cp)
	j.chunks = append(j.chunks, ExecStreamChunk{
		Seq:    j.nextSeq,
		Stream: stream,
		Data:   cp,
	})
	j.broadcastLocked()
}

func (j *streamExecJob) finish(res *podexec.Result, errCode, errMsg string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.done {
		return
	}
	j.done = true
	if res != nil {
		cp := *res
		j.result = &cp
		j.status = cp.Status
	} else {
		j.status = podexec.StatusFailed
	}
	j.errCode = errCode
	j.errMsg = errMsg
	j.broadcastLocked()
}

func (j *streamExecJob) snapshot(afterSeq uint64) (ExecPollResponse, chan struct{}) {
	j.mu.Lock()
	defer j.mu.Unlock()
	resp := ExecPollResponse{
		OperationID: j.opID,
		Status:      j.status,
		NextSeq:     j.nextSeq,
		Truncated:   j.truncated,
		Done:        j.done,
		ErrCode:     j.errCode,
		ErrMsg:      j.errMsg,
	}
	if j.result != nil {
		cp := *j.result
		resp.Result = &cp
	}
	if afterSeq < j.nextSeq {
		out := make([]ExecStreamChunk, 0, len(j.chunks))
		for _, ch := range j.chunks {
			if ch.Seq > afterSeq {
				cp := make([]byte, len(ch.Data))
				copy(cp, ch.Data)
				out = append(out, ExecStreamChunk{
					Seq:    ch.Seq,
					Stream: ch.Stream,
					Data:   cp,
				})
			}
		}
		if len(out) > 0 {
			resp.Chunks = out
		}
	}
	return resp, j.notify
}

type execStreamTracker struct {
	mu    sync.Mutex
	jobs  map[string]*streamExecJob
	order []string
}

func newExecStreamTracker() *execStreamTracker {
	return &execStreamTracker{
		jobs: make(map[string]*streamExecJob),
	}
}

func (t *execStreamTracker) register(job *streamExecJob) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.jobs[job.opID]; exists {
		for i, oid := range t.order {
			if oid == job.opID {
				t.order = append(t.order[:i], t.order[i+1:]...)
				break
			}
		}
		delete(t.jobs, job.opID)
	}
	for len(t.jobs) >= maxRetainedStreamExecs {
		evicted := false
		for i, oid := range t.order {
			cand, ok := t.jobs[oid]
			if !ok {
				t.order = append(t.order[:i], t.order[i+1:]...)
				evicted = true
				break
			}
			cand.mu.Lock()
			done := cand.done
			cand.mu.Unlock()
			if done {
				delete(t.jobs, oid)
				t.order = append(t.order[:i], t.order[i+1:]...)
				evicted = true
				break
			}
		}
		if !evicted {
			break
		}
	}
	t.jobs[job.opID] = job
	t.order = append(t.order, job.opID)
}

func (t *execStreamTracker) get(opID string) (*streamExecJob, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	j, ok := t.jobs[opID]
	return j, ok
}

func (t *execStreamTracker) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	jobs := make([]*streamExecJob, 0, len(t.jobs))
	for _, j := range t.jobs {
		jobs = append(jobs, j)
	}
	t.mu.Unlock()
	for _, j := range jobs {
		j.finish(nil, "server_closed", "supervisor closed")
	}
}

func (s *Server) handleExecStart(w http.ResponseWriter, r *http.Request) {
	if !s.requireReadyState(w) {
		return
	}
	worker := s.Worker()
	if worker == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "worker_unavailable", "worker is not attached")
		return
	}
	var body struct {
		OperationID       string   `json:"operation_id"`
		Command           string   `json:"command"`
		WorkDir           string   `json:"work_dir,omitempty"`
		TimeoutMS         int64    `json:"timeout_ms,omitempty"`
		NoOutputTimeoutMS int64    `json:"no_output_timeout_ms,omitempty"`
		Env               []string `json:"env,omitempty"`
	}
	if err := s.decodeStrictJSON(r, &body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload")
		return
	}
	if strings.TrimSpace(body.OperationID) == "" || len(body.OperationID) > podexec.DefaultMaxOperationID || body.Command == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "operation_id and command are required")
		return
	}
	if len(body.Command) > podexec.DefaultMaxCommandBytes {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "command exceeds maximum size")
		return
	}
	if body.TimeoutMS < 0 || body.TimeoutMS > int64(podexec.DefaultMaxTimeout/time.Millisecond) ||
		body.NoOutputTimeoutMS < 0 || body.NoOutputTimeoutMS > int64(podexec.DefaultMaxTimeout/time.Millisecond) {
		writeAPIError(w, http.StatusBadRequest, "invalid_timeout", "timeout_ms out of allowed bounds")
		return
	}

	effTimeout := time.Duration(body.TimeoutMS) * time.Millisecond
	if effTimeout <= 0 {
		effTimeout = podexec.DefaultTimeout
	}
	validatedEnv, envErr := podexec.ValidateEnv(body.Env)
	if envErr != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid execution environment")
		return
	}
	req := podexec.Request{
		OperationID:     body.OperationID,
		Command:         body.Command,
		WorkDir:         body.WorkDir,
		Timeout:         effTimeout,
		NoOutputTimeout: time.Duration(body.NoOutputTimeoutMS) * time.Millisecond,
		Env:             validatedEnv,
	}
	digest := podexec.RequestDigest(req)

	s.ledgerMu.Lock()
	if prev, ok := s.receipts[req.OperationID]; ok {
		s.ledgerMu.Unlock()
		if prev.RequestDigest != "" && prev.RequestDigest != digest {
			writeAPIError(w, http.StatusConflict, "payload_mismatch", "operation_id bound to a different request")
			return
		}
		writeJSON(w, http.StatusAccepted, ExecStartResponse{
			OperationID: req.OperationID,
			Status:      prev.Status,
			Result:      &prev,
		})
		return
	}
	if activeDigest, running := s.inFlightOps[req.OperationID]; running {
		s.ledgerMu.Unlock()
		if activeDigest != digest {
			writeAPIError(w, http.StatusConflict, "payload_mismatch", "operation_id bound to a different in-flight request")
			return
		}
		if _, tracked := s.execStreams.get(req.OperationID); tracked {
			writeJSON(w, http.StatusAccepted, ExecStartResponse{
				OperationID: req.OperationID,
				Status:      podexec.StatusRunning,
			})
			return
		}
		writeAPIError(w, http.StatusConflict, "in_flight", "operation is already running; query lookup for status")
		return
	}
	if _, cancelled := s.tombstones[req.OperationID]; cancelled {
		now := time.Now().UTC()
		res := podexec.Result{
			OperationID:    req.OperationID,
			BootGeneration: s.cfg.BootGeneration,
			RequestDigest:  digest,
			Status:         podexec.StatusCancelled,
			NotStarted:     true,
			CleanupState:   podexec.CleanupNotNeeded,
			StartedAt:      now,
			FinishedAt:     now,
		}
		s.receipts[req.OperationID] = res
		pErr := s.persistPrivateLedgerLocked()
		s.ledgerMu.Unlock()
		if pErr != nil {
			writeAPIError(w, http.StatusInternalServerError, "state_persist_failed", "failed persisting cancelled receipt")
			return
		}
		writeJSON(w, http.StatusAccepted, ExecStartResponse{
			OperationID: req.OperationID,
			Status:      res.Status,
			Result:      &res,
		})
		return
	}
	s.inFlightOps[req.OperationID] = digest
	admitPersistErr := s.persistPrivateLedgerLocked()
	s.ledgerMu.Unlock()
	if admitPersistErr != nil {
		s.ledgerMu.Lock()
		delete(s.inFlightOps, req.OperationID)
		s.ledgerMu.Unlock()
		writeAPIError(w, http.StatusInternalServerError, "state_persist_failed", "failed persisting execution admission intent")
		return
	}

	lease, err := s.coord.AcquireExecLease()
	if err != nil {
		s.ledgerMu.Lock()
		delete(s.inFlightOps, req.OperationID)
		_ = s.persistPrivateLedgerLocked()
		s.ledgerMu.Unlock()
		writeCoordError(w, err)
		return
	}

	job := newStreamExecJob(req.OperationID, digest)
	s.execStreams.register(job)

	go func() {
		resp, callErr := worker.CallExecStream(s.srvCtx, req, func(ch podrpc.StreamChunk) {
			job.appendChunk(ch.Stream, ch.Data)
		})
		mutated := callErr == nil
		var persistErr error
		if callErr != nil {
			if errors.Is(callErr, podexec.ErrQuarantined) {
				s.coord.SetWorkerHealth(false, true, "worker quarantined")
				s.probes.SetState(podboot.StateQuarantined)
			}
			commLost := !errors.Is(callErr, podexec.ErrInvalidRequest) && !errors.Is(callErr, podexec.ErrPayloadMismatch) && !errors.Is(callErr, podexec.ErrBusy) && !errors.Is(callErr, podexec.ErrQuarantined)
			s.ledgerMu.Lock()
			delete(s.inFlightOps, req.OperationID)
			if commLost {
				mutated = true
				s.coord.SetWorkerHealth(false, true, "worker communication lost during exec")
				s.probes.SetState(podboot.StateQuarantined)
				s.receipts[req.OperationID] = podexec.Result{
					OperationID:    req.OperationID,
					BootGeneration: s.cfg.BootGeneration,
					RequestDigest:  digest,
					Status:         podexec.StatusOutcomeUnknown,
					CleanupState:   podexec.CleanupFailed,
				}
			}
			_ = s.persistPrivateLedgerLocked()
			s.ledgerMu.Unlock()
		} else if resp.Result != nil {
			s.ledgerMu.Lock()
			delete(s.inFlightOps, req.OperationID)
			s.receipts[req.OperationID] = *resp.Result
			persistErr = s.persistPrivateLedgerLocked()
			s.ledgerMu.Unlock()

			switch resp.Result.CleanupState {
			case podexec.CleanupFailed:
				s.coord.SetWorkerHealth(false, true, "worker cleanup failed")
				s.probes.SetState(podboot.StateQuarantined)
			case podexec.CleanupPending:
				s.coord.SetWorkerHealth(true, false, "worker cleanup pending")
				s.probes.SetState(podboot.StateRestoreReady)
				go s.reconcilePendingCleanup(worker, req.OperationID)
			}
		}
		if persistErr != nil && callErr == nil {
			callErr = fmt.Errorf("%w: %v", podexec.ErrStatePersist, persistErr)
		}
		lease.Release(mutated)

		if callErr != nil {
			code := "worker_error"
			msg := "worker execution failed"
			switch {
			case errors.Is(callErr, podexec.ErrInvalidRequest):
				code, msg = "invalid_request", "invalid execution request"
			case errors.Is(callErr, podexec.ErrPayloadMismatch):
				code, msg = "payload_mismatch", "operation_id bound to a different request"
			case errors.Is(callErr, podexec.ErrBusy):
				code, msg = "busy", "execution domain is busy"
			case errors.Is(callErr, podexec.ErrQuarantined):
				code, msg = "quarantined", "execution domain is quarantined"
			case errors.Is(callErr, podexec.ErrStatePersist):
				code, msg = "state_persist_failed", "failed persisting execution receipt"
			}
			job.finish(nil, code, msg)
			return
		}
		job.finish(resp.Result, "", "")
	}()

	writeJSON(w, http.StatusAccepted, ExecStartResponse{
		OperationID: req.OperationID,
		Status:      podexec.StatusRunning,
	})
}

func (s *Server) handleExecPoll(w http.ResponseWriter, r *http.Request) {
	opID := strings.TrimSpace(r.URL.Query().Get("operation_id"))
	if opID == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "operation_id query param is required")
		return
	}
	var afterSeq uint64
	if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "after_seq must be a non-negative integer")
			return
		}
		afterSeq = parsed
	}
	waitMS := defaultExecPollWaitMS
	if raw := strings.TrimSpace(r.URL.Query().Get("wait_ms")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "wait_ms must be a non-negative integer")
			return
		}
		waitMS = min(parsed, maxExecPollWaitMS)
	}

	job, ok := s.execStreams.get(opID)
	if !ok {
		s.ledgerMu.Lock()
		rec, hasRec := s.receipts[opID]
		s.ledgerMu.Unlock()
		if hasRec {
			writeJSON(w, http.StatusOK, ExecPollResponse{
				OperationID: opID,
				Status:      rec.Status,
				Done:        true,
				Result:      &rec,
			})
			return
		}
		writeAPIError(w, http.StatusNotFound, "not_found", "streaming exec operation not found")
		return
	}

	var timer *time.Timer
	var timerCh <-chan time.Time
	if waitMS > 0 {
		timer = time.NewTimer(time.Duration(waitMS) * time.Millisecond)
		defer timer.Stop()
		timerCh = timer.C
	}

	for {
		snap, notifyCh := job.snapshot(afterSeq)
		if len(snap.Chunks) > 0 || snap.Done || waitMS == 0 {
			writeJSON(w, http.StatusOK, snap)
			return
		}
		select {
		case <-notifyCh:
		case <-timerCh:
			finalSnap, _ := job.snapshot(afterSeq)
			writeJSON(w, http.StatusOK, finalSnap)
			return
		case <-r.Context().Done():
			return
		case <-s.srvCtx.Done():
			finalSnap, _ := job.snapshot(afterSeq)
			writeJSON(w, http.StatusOK, finalSnap)
			return
		}
	}
}
