// Package exec implements general-purpose, reliable in-pod command execution
// supervision without Docker Socket or privileged cgroup delegation.
//
// Key guarantees:
//   - Non-interactive script execution via 0600 temp files with closed stdin
//     and a minimal explicit environment (never inheriting worker secrets).
//   - Canonical request digest covering command, work_dir, timeouts, and env;
//     durable pre-start admission, idempotent ledger, and cancel tombstones.
//   - Hard timeout + optional no-output timeout + WaitDelay handling for
//     detached grandchildren holding stdout/stderr descriptors.
//   - Single-lock linearization across execution, cancel, cleanup, quarantine,
//     and ledger updates so Lookup always reflects background cleanup closure.
package exec

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	DefaultTimeout          = 300 * time.Second
	DefaultMaxTimeout       = 3600 * time.Second
	DefaultMaxOutputBytes   = 256 << 10 // 256 KiB
	DefaultMaxCommandBytes  = 1 << 20   // 1 MiB script file ceiling
	DefaultSyncCleanupGrace = 2500 * time.Millisecond
	DefaultCleanupDeadline  = 10 * time.Second
	DefaultMaxTombstones    = 4096
	DefaultMaxLedgerEntries = 1024
	DefaultMaxLedgerBytes   = 16 << 20 // 16 MiB total buffered ledger output ceiling
	DefaultMaxEnvEntries    = 64
	DefaultMaxEnvEntryBytes = 4096
	DefaultMaxOperationID   = 128
)

type Status string

const (
	StatusRunning        Status = "running"
	StatusCompleted      Status = "completed"
	StatusFailed         Status = "failed"
	StatusTimedOut       Status = "timed_out"
	StatusCancelled      Status = "cancelled"
	StatusOutcomeUnknown Status = "outcome_unknown"
)

type CleanupState string

const (
	CleanupNotNeeded CleanupState = "not_needed"
	CleanupConfirmed CleanupState = "confirmed"
	CleanupPending   CleanupState = "pending"
	CleanupFailed    CleanupState = "failed"
)

type execPhase int

const (
	phaseIdle execPhase = iota
	phaseAdmitted
	phaseStarting
	phaseRunning
	phaseTerminating
)

var (
	ErrInvalidRequest   = errors.New("invalid exec request")
	ErrPayloadMismatch  = errors.New("operation_id already bound to a different request digest")
	ErrBusy             = errors.New("execution domain is busy with another active command")
	ErrQuarantined      = errors.New("execution domain is quarantined after unconfirmed cleanup")
	ErrStatePersist     = errors.New("failed to persist execution state")
	ErrUnsafeEnv        = errors.New("forbidden or malformed environment variable")
	ErrIsolationMissing = errors.New("isolated PID namespace sweeper is required")
)

var forbiddenEnvKeys = map[string]struct{}{
	"BASH_ENV": {}, "ENV": {}, "IFS": {}, "GCONV_PATH": {},
	"NLSPATH": {}, "LOCPATH": {}, "HOSTALIASES": {},
	"PYTHONSTARTUP": {}, "NODE_OPTIONS": {}, "PERL5OPT": {}, "RUBYOPT": {}, "ZDOTDIR": {},
}

// Sweeper verifies and terminates residual workload processes left after a
// command exits, times out, or is cancelled. Returning remaining == 0 confirms
// no residual processes were observed.
type Sweeper interface {
	Sweep(ctx context.Context, pgid int) (remaining int, err error)
}

// ExecHook allows downstream developers to plug auditing, metrics, or policy
// checks around command execution without modifying Runner internals.
type ExecHook interface {
	BeforeExec(ctx context.Context, req Request) error
	AfterExec(ctx context.Context, req Request, res Result, err error)
}

// Config configures an in-pod execution Runner.
type Config struct {
	ShellPath                   string
	ScriptDir                   string
	StateDir                    string
	BootGeneration              string
	BaseEnv                     []string // explicit minimal baseline env; never inherits os.Environ()
	DefaultTimeout              time.Duration
	MaxTimeout                  time.Duration
	MaxOutputBytes              int
	MaxCommandBytes             int
	SyncCleanupGrace            time.Duration
	CleanupDeadline             time.Duration
	MaxLedgerEntries            int
	MaxLedgerOutputBytes        int
	RequireIsolatedPIDNamespace bool
	Sweeper                     Sweeper
	Hooks                       []ExecHook
}

// Request describes one non-interactive command execution.
type Request struct {
	OperationID     string        `json:"operation_id"`
	Command         string        `json:"command"`
	WorkDir         string        `json:"work_dir,omitempty"`
	Timeout         time.Duration `json:"timeout,omitempty"`
	NoOutputTimeout time.Duration `json:"no_output_timeout,omitempty"`
	Env             []string      `json:"env,omitempty"`
}

// Result is the durable execution evidence for an OperationID.
// Output retains the combined stdout+stderr capture for backward compatibility,
// while Stdout and Stderr provide split stream captures.
type Result struct {
	OperationID    string       `json:"operation_id"`
	BootGeneration string       `json:"boot_generation"`
	RequestDigest  string       `json:"request_digest"`
	Status         Status       `json:"status"`
	ExitCode       *int         `json:"exit_code,omitempty"`
	Signal         string       `json:"signal,omitempty"`
	Output         string       `json:"output"`
	Stdout         string       `json:"stdout,omitempty"`
	Stderr         string       `json:"stderr,omitempty"`
	Truncated      bool         `json:"truncated"`
	NotStarted     bool         `json:"not_started,omitempty"`
	CleanupState   CleanupState `json:"cleanup_state"`
	StartedAt      time.Time    `json:"started_at"`
	FinishedAt     time.Time    `json:"finished_at"`
}

// OutputSink receives incremental stdout/stderr output chunks while a command
// executes inside ExecuteStream. stream is strictly "stdout" or "stderr".
type OutputSink func(stream string, p []byte)

type persistedState struct {
	BootGeneration string            `json:"boot_generation"`
	InFlightOpID   string            `json:"in_flight_op_id,omitempty"`
	InFlightDigest string            `json:"in_flight_digest,omitempty"`
	Ledger         map[string]Result `json:"ledger"`
	Tombstones     map[string]int64  `json:"tombstones"`
}

// Runner supervises single-active-domain non-interactive execution with
// idempotency, pre-start admission persistence, cancel tombstones, and
// fail-closed quarantine.
type Runner struct {
	cfg       Config
	sweeper   Sweeper
	persistMu sync.Mutex
	startMu   sync.Mutex // serializes cancel tombstone check + cmd.Start()

	mu              sync.Mutex
	phase           execPhase
	activeOpID      string
	activeDigest    string
	activeCancel    context.CancelFunc
	activePGID      int
	activeStartedAt time.Time
	quarantined     bool
	quarantineWhy   string
	cleanupPending  bool
	ledger          map[string]Result
	ledgerBytes     int
	tombstones      map[string]int64
}

// DefaultBaseEnv returns the minimal explicit environment passed to workload
// processes (never inheriting worker secrets or host variables).
func DefaultBaseEnv() []string {
	return []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		"TERM=dumb",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
	}
}

// NewRunner constructs a Runner and loads any persisted tombstones/receipts
// from cfg.StateDir if provided.
func NewRunner(cfg Config) (*Runner, error) {
	if cfg.ShellPath == "" {
		cfg.ShellPath = "/bin/bash"
	}
	if cfg.ScriptDir == "" {
		cfg.ScriptDir = os.TempDir()
	}
	if cfg.BootGeneration == "" {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, fmt.Errorf("generate boot_generation: %w", err)
		}
		cfg.BootGeneration = hex.EncodeToString(buf[:])
	}
	if len(cfg.BaseEnv) == 0 {
		cfg.BaseEnv = DefaultBaseEnv()
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = DefaultTimeout
	}
	if cfg.MaxTimeout <= 0 {
		cfg.MaxTimeout = DefaultMaxTimeout
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if cfg.MaxCommandBytes <= 0 {
		cfg.MaxCommandBytes = DefaultMaxCommandBytes
	}
	if cfg.SyncCleanupGrace <= 0 {
		cfg.SyncCleanupGrace = DefaultSyncCleanupGrace
	}
	if cfg.CleanupDeadline <= 0 {
		cfg.CleanupDeadline = DefaultCleanupDeadline
	}
	if cfg.MaxLedgerEntries <= 0 {
		cfg.MaxLedgerEntries = DefaultMaxLedgerEntries
	}
	if cfg.MaxLedgerOutputBytes <= 0 {
		cfg.MaxLedgerOutputBytes = DefaultMaxLedgerBytes
	}
	if err := os.MkdirAll(cfg.ScriptDir, 0o700); err != nil {
		return nil, fmt.Errorf("create script dir: %w", err)
	}
	sweeper := cfg.Sweeper
	if sweeper == nil {
		if cfg.RequireIsolatedPIDNamespace {
			if runtime.GOOS != "linux" || os.Getpid() != 1 {
				return nil, fmt.Errorf("%w: must run as PID 1 on Linux", ErrIsolationMissing)
			}
			sweeper = &PIDNamespaceSweeper{}
		} else {
			sweeper = &processGroupSweeper{}
		}
	}
	r := &Runner{
		cfg:        cfg,
		sweeper:    sweeper,
		ledger:     make(map[string]Result),
		tombstones: make(map[string]int64),
	}
	if cfg.StateDir != "" {
		if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
			return nil, fmt.Errorf("create state dir: %w", err)
		}
		if err := r.loadState(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *Runner) BootGeneration() string { return r.cfg.BootGeneration }

func (r *Runner) IsQuarantined() (bool, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.quarantined, r.quarantineWhy
}

func (r *Runner) CleanupPending() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cleanupPending
}

// ValidateEnv checks user-provided KEY=VALUE pairs against syntax, duplicates,
// size limits, and forbidden security-sensitive prefixes/keys.
func ValidateEnv(env []string) ([]string, error) {
	if len(env) > DefaultMaxEnvEntries {
		return nil, fmt.Errorf("%w: env entry count exceeds %d", ErrUnsafeEnv, DefaultMaxEnvEntries)
	}
	seen := make(map[string]struct{}, len(env))
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if len(entry) > DefaultMaxEnvEntryBytes || strings.ContainsAny(entry, "\x00") {
			return nil, fmt.Errorf("%w: env entry invalid or oversized", ErrUnsafeEnv)
		}
		k, _, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("%w: malformed env entry", ErrUnsafeEnv)
		}
		if strings.HasPrefix(k, "SANDBOX_") || strings.HasPrefix(k, "LD_") || strings.HasPrefix(k, "DYLD_") {
			return nil, fmt.Errorf("%w: forbidden env prefix %q", ErrUnsafeEnv, k)
		}
		if _, blocked := forbiddenEnvKeys[k]; blocked {
			return nil, fmt.Errorf("%w: forbidden env key %q", ErrUnsafeEnv, k)
		}
		if _, dup := seen[k]; dup {
			return nil, fmt.Errorf("%w: duplicate env key %q", ErrUnsafeEnv, k)
		}
		seen[k] = struct{}{}
		out = append(out, entry)
	}
	sort.Strings(out)
	return out, nil
}

// RequestDigest returns the canonical SHA-256 digest of a Request covering
// command, work_dir, effective timeout, no_output_timeout, and sorted env.
func RequestDigest(req Request) string {
	h := sha256.New()
	_, _ = io.WriteString(h, "exec-req-v2")
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, req.Command)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, req.WorkDir)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, req.Timeout.String())
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, req.NoOutputTimeout.String())
	sortedEnv := append([]string(nil), req.Env...)
	sort.Strings(sortedEnv)
	for _, kv := range sortedEnv {
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, kv)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Lookup returns recorded evidence for operationID, an active running status
// when currently executing, a cancelled-not-started record only when proven
// never started, or StatusOutcomeUnknown when no evidence exists.
func (r *Runner) Lookup(operationID string) Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	if res, ok := r.ledger[operationID]; ok {
		return res
	}
	if r.activeOpID == operationID && r.phase >= phaseStarting {
		return Result{
			OperationID:    operationID,
			BootGeneration: r.cfg.BootGeneration,
			RequestDigest:  r.activeDigest,
			Status:         StatusRunning,
			NotStarted:     false,
			CleanupState:   CleanupPending,
			StartedAt:      r.activeStartedAt,
		}
	}
	if _, cancelled := r.tombstones[operationID]; cancelled {
		return Result{
			OperationID:    operationID,
			BootGeneration: r.cfg.BootGeneration,
			Status:         StatusCancelled,
			NotStarted:     true,
			CleanupState:   CleanupNotNeeded,
		}
	}
	return Result{
		OperationID:    operationID,
		BootGeneration: r.cfg.BootGeneration,
		Status:         StatusOutcomeUnknown,
		CleanupState:   CleanupPending,
	}
}

// Cancel durably records a cancel tombstone for operationID and immediately
// signals any active execution of operationID. Persistence failures are
// propagated so callers never assume a cancel tombstone was saved when disk
// writes failed.
func (r *Runner) Cancel(operationID string) error {
	if operationID == "" || len(operationID) > DefaultMaxOperationID {
		return ErrInvalidRequest
	}
	r.startMu.Lock()
	r.mu.Lock()
	r.recordTombstoneLocked(operationID)
	cancelFn := context.CancelFunc(nil)
	if r.activeOpID == operationID && r.activeCancel != nil {
		cancelFn = r.activeCancel
	}
	stateCopy := r.snapshotStateLocked()
	r.mu.Unlock()
	r.startMu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	if err := r.persistState(stateCopy); err != nil {
		return fmt.Errorf("%w: %v", ErrStatePersist, err)
	}
	return nil
}

// Execute runs req as a non-interactive Bash script with closed stdin, explicit
// minimal environment, bounded output, no-output timeout, idempotency, durable
// pre-start admission, cancel tombstones, and cleanup verification.
func (r *Runner) Execute(ctx context.Context, req Request) (Result, error) {
	return r.ExecuteStream(ctx, req, nil)
}

// ExecuteStream behaves identically to Execute while optionally streaming
// incremental demultiplexed stdout/stderr chunks to sink as they arrive.
func (r *Runner) ExecuteStream(ctx context.Context, req Request, sink OutputSink) (res Result, err error) {
	if req.OperationID == "" || len(req.OperationID) > DefaultMaxOperationID || req.Command == "" {
		return Result{}, ErrInvalidRequest
	}
	if len(req.Command) > r.cfg.MaxCommandBytes {
		return Result{}, fmt.Errorf("%w: command exceeds %d bytes", ErrInvalidRequest, r.cfg.MaxCommandBytes)
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = r.cfg.DefaultTimeout
	}
	if timeout > r.cfg.MaxTimeout {
		return Result{}, fmt.Errorf("%w: timeout %s exceeds max %s", ErrInvalidRequest, timeout, r.cfg.MaxTimeout)
	}
	if req.NoOutputTimeout < 0 || req.NoOutputTimeout > r.cfg.MaxTimeout {
		return Result{}, fmt.Errorf("%w: no_output_timeout out of bounds", ErrInvalidRequest)
	}
	validatedEnv, envErr := ValidateEnv(req.Env)
	if envErr != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidRequest, envErr)
	}
	req.Timeout = timeout
	req.Env = validatedEnv
	digest := RequestDigest(req)

	for _, hook := range r.cfg.Hooks {
		if hErr := hook.BeforeExec(ctx, req); hErr != nil {
			return Result{}, hErr
		}
	}
	defer func() {
		for _, hook := range r.cfg.Hooks {
			hook.AfterExec(ctx, req, res, err)
		}
	}()

	r.mu.Lock()
	if prev, ok := r.ledger[req.OperationID]; ok {
		r.mu.Unlock()
		if prev.RequestDigest != "" && prev.RequestDigest != digest {
			return Result{}, ErrPayloadMismatch
		}
		return prev, nil
	}
	if _, cancelled := r.tombstones[req.OperationID]; cancelled {
		now := time.Now().UTC()
		cancelledRes := Result{
			OperationID:    req.OperationID,
			BootGeneration: r.cfg.BootGeneration,
			RequestDigest:  digest,
			Status:         StatusCancelled,
			NotStarted:     true,
			CleanupState:   CleanupNotNeeded,
			StartedAt:      now,
			FinishedAt:     now,
		}
		r.recordLedgerLocked(cancelledRes)
		snap := r.snapshotStateLocked()
		r.mu.Unlock()
		if pErr := r.persistState(snap); pErr != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrStatePersist, pErr)
		}
		return cancelledRes, nil
	}
	if err := ctx.Err(); err != nil {
		r.mu.Unlock()
		return Result{}, err
	}
	if r.quarantined {
		why := r.quarantineWhy
		r.mu.Unlock()
		return Result{}, fmt.Errorf("%w: %s", ErrQuarantined, why)
	}
	if r.phase != phaseIdle || r.activeOpID != "" {
		r.mu.Unlock()
		return Result{}, ErrBusy
	}

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	r.phase = phaseAdmitted
	r.activeOpID = req.OperationID
	r.activeDigest = digest
	r.activeCancel = cancel
	r.activeStartedAt = time.Now().UTC()
	admitSnap := r.snapshotStateLocked()
	r.mu.Unlock()

	defer func() {
		cancel()
		r.mu.Lock()
		if r.activeOpID == req.OperationID {
			r.phase = phaseIdle
			r.activeOpID = ""
			r.activeDigest = ""
			r.activeCancel = nil
			r.activePGID = 0
		}
		r.mu.Unlock()
	}()

	// Persist admission intent BEFORE staging/starting so crashes cannot lose
	// evidence of a possibly-started command.
	if pErr := r.persistState(admitSnap); pErr != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrStatePersist, pErr)
	}

	scriptPath, err := r.stageScript(req.Command)
	if err != nil {
		return Result{}, err
	}
	defer os.Remove(scriptPath)

	// Linearization point across tombstone check AND cmd.Start() under startMu
	// so Cancel and process spawn are strictly mutually exclusive.
	r.startMu.Lock()
	r.mu.Lock()
	if _, cancelled := r.tombstones[req.OperationID]; cancelled || execCtx.Err() != nil {
		now := time.Now().UTC()
		status := StatusCancelled
		if !cancelled && errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			status = StatusTimedOut
		}
		earlyRes := Result{
			OperationID:    req.OperationID,
			BootGeneration: r.cfg.BootGeneration,
			RequestDigest:  digest,
			Status:         status,
			NotStarted:     true,
			CleanupState:   CleanupNotNeeded,
			StartedAt:      now,
			FinishedAt:     now,
		}
		r.recordLedgerLocked(earlyRes)
		snap := r.snapshotStateLocked()
		r.mu.Unlock()
		r.startMu.Unlock()
		if pErr := r.persistState(snap); pErr != nil {
			return earlyRes, fmt.Errorf("%w: %v", ErrStatePersist, pErr)
		}
		return earlyRes, nil
	}
	r.phase = phaseStarting
	r.mu.Unlock()

	startedAt := time.Now().UTC()
	cmd := exec.Command(r.cfg.ShellPath, "--noprofile", "--norc", scriptPath)
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}
	cmd.Env = mergeBaseAndRequestEnv(r.cfg.BaseEnv, req.Env)
	cmd.Stdin = nil
	outBuf := newBoundedBuffer(r.cfg.MaxOutputBytes)
	stdoutBuf := newBoundedBuffer(r.cfg.MaxOutputBytes)
	stderrBuf := newBoundedBuffer(r.cfg.MaxOutputBytes)
	var sinkMu sync.Mutex
	cmd.Stdout = &streamOutputWriter{
		stream:   "stdout",
		own:      stdoutBuf,
		combined: outBuf,
		sink:     sink,
		sinkMu:   &sinkMu,
	}
	cmd.Stderr = &streamOutputWriter{
		stream:   "stderr",
		own:      stderrBuf,
		combined: outBuf,
		sink:     sink,
		sinkMu:   &sinkMu,
	}
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		r.startMu.Unlock()
		return Result{}, fmt.Errorf("start command: %w", err)
	}
	pgid := cmd.Process.Pid
	r.mu.Lock()
	r.phase = phaseRunning
	r.activePGID = pgid
	r.activeStartedAt = startedAt
	r.mu.Unlock()
	r.startMu.Unlock()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var noOutputCh <-chan time.Time
	var noOutputStop func()
	if req.NoOutputTimeout > 0 {
		ch := make(chan time.Time, 1)
		stopWatch := make(chan struct{})
		noOutputStop = func() { close(stopWatch) }
		noOutputCh = ch
		go func() {
			interval := min(req.NoOutputTimeout/4, 250*time.Millisecond)
			if interval < 10*time.Millisecond {
				interval = 10 * time.Millisecond
			}
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-stopWatch:
					return
				case now := <-ticker.C:
					last := time.Unix(0, outBuf.LastActivityUnixNano())
					if now.Sub(last) >= req.NoOutputTimeout {
						select {
						case ch <- now:
						default:
						}
						return
					}
				}
			}
		}()
	}
	if noOutputStop != nil {
		defer noOutputStop()
	}

	var (
		waitErr       error
		status        Status
		exitCode      *int
		sigName       string
		needKill      bool
		alreadyWaited bool
	)

	select {
	case waitErr = <-waitCh:
		alreadyWaited = true
		code := 0
		if waitErr != nil {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				code = exitErr.ExitCode()
				if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
					sigName = ws.Signal().String()
				}
				status = StatusFailed
			} else if errors.Is(waitErr, exec.ErrWaitDelay) {
				// Main process exited cleanly while detached grandchild held stdio pipes.
				status = StatusCompleted
				exitCode = &code
				needKill = true
			} else {
				status = StatusOutcomeUnknown
			}
		} else {
			status = StatusCompleted
		}
		if (status == StatusCompleted || status == StatusFailed) && exitCode == nil {
			exitCode = &code
		}
	case <-noOutputCh:
		needKill = true
		status = StatusTimedOut
	case <-execCtx.Done():
		needKill = true
		r.mu.Lock()
		_, wasCancelled := r.tombstones[req.OperationID]
		r.mu.Unlock()
		if wasCancelled || errors.Is(ctx.Err(), context.Canceled) {
			status = StatusCancelled
		} else {
			status = StatusTimedOut
		}
	}

	r.mu.Lock()
	r.phase = phaseTerminating
	r.mu.Unlock()

	baseRes := Result{
		OperationID:    req.OperationID,
		BootGeneration: r.cfg.BootGeneration,
		RequestDigest:  digest,
		Status:         status,
		ExitCode:       exitCode,
		Signal:         sigName,
		Output:         outBuf.String(),
		Stdout:         stdoutBuf.String(),
		Stderr:         stderrBuf.String(),
		Truncated:      outBuf.Truncated() || stdoutBuf.Truncated() || stderrBuf.Truncated(),
		StartedAt:      startedAt,
		FinishedAt:     time.Now().UTC(),
	}

	cleanupState, finalRes, persistErr := r.reapAndRecord(pgid, needKill, alreadyWaited, waitCh, baseRes)
	finalRes.CleanupState = cleanupState
	if persistErr != nil {
		return finalRes, fmt.Errorf("%w: %v", ErrStatePersist, persistErr)
	}
	return finalRes, nil
}

// reapAndRecord performs bounded synchronous cleanup and records the result
// using a single r.mu-protected opSweepState so timer expiry and background
// completion share one exact linearization point (zero stale-pending race).
func (r *Runner) reapAndRecord(pgid int, needKill, alreadyWaited bool, waitCh <-chan error, baseRes Result) (CleanupState, Result, error) {
	type opSweepState struct {
		done             bool
		mainRecorded     bool
		result           CleanupState
		notify           chan struct{}
		pendingPersisted chan struct{}
	}
	sw := &opSweepState{
		notify:           make(chan struct{}),
		pendingPersisted: make(chan struct{}),
	}

	runSweep := func(deadline time.Duration) CleanupState {
		sweepCtx, sweepCancel := context.WithTimeout(context.Background(), deadline)
		defer sweepCancel()
		if needKill && pgid > 0 {
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
			if !alreadyWaited {
				select {
				case <-waitCh:
				case <-time.After(min(300*time.Millisecond, deadline/4)):
					_ = syscall.Kill(-pgid, syscall.SIGKILL)
					select {
					case <-waitCh:
					case <-sweepCtx.Done():
					}
				}
			} else {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
		}
		remaining, err := r.sweeper.Sweep(sweepCtx, pgid)
		if err != nil || remaining != 0 {
			return CleanupFailed
		}
		return CleanupConfirmed
	}

	go func() {
		state := runSweep(r.cfg.CleanupDeadline)
		r.mu.Lock()
		sw.done = true
		sw.result = state
		if !sw.mainRecorded {
			// Main goroutine has not yet reached its linearization point; it
			// will record the final cleanup state and persist once.
			close(sw.notify)
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()

		// Main goroutine recorded CleanupPending; wait until its initial
		// pending snapshot finishes persisting so it cannot overwrite the
		// final snapshot on disk.
		<-sw.pendingPersisted

		// Build the candidate final snapshot without mutating live r.ledger
		// or lifting pending quarantine until persistence succeeds.
		r.mu.Lock()
		snap := r.snapshotStateLocked()
		if prev, ok := snap.Ledger[baseRes.OperationID]; ok && prev.CleanupState == CleanupPending {
			prev.CleanupState = state
			snap.Ledger[baseRes.OperationID] = prev
		}
		r.mu.Unlock()

		// Persist final cleanup state BEFORE publishing CleanupConfirmed or
		// lifting pending quarantine; if persistence fails, stay quarantined
		// fail-closed.
		pErr := r.persistState(snap)

		// Publish the final ledger CleanupState AND lift/update quarantine in
		// the exact same r.mu critical section so Lookup()==CleanupConfirmed
		// is never observable while quarantine is still pending.
		r.mu.Lock()
		finalState := state
		if pErr != nil {
			finalState = CleanupFailed
			r.quarantined = true
			r.quarantineWhy = "failed persisting final cleanup state"
			r.cleanupPending = false
		} else if state != CleanupConfirmed {
			r.quarantined = true
			r.quarantineWhy = "residual processes remained after cleanup deadline"
			r.cleanupPending = false
		} else if r.cleanupPending {
			r.cleanupPending = false
			if r.quarantineWhy == "cleanup pending" {
				r.quarantined = false
				r.quarantineWhy = ""
			}
		}
		if prev, ok := r.ledger[baseRes.OperationID]; ok && prev.CleanupState == CleanupPending {
			prev.CleanupState = finalState
			r.ledger[baseRes.OperationID] = prev
		}
		close(sw.notify)
		r.mu.Unlock()
	}()

	timer := time.NewTimer(r.cfg.SyncCleanupGrace)
	defer timer.Stop()

	select {
	case <-sw.notify:
	case <-timer.C:
	}

	// Single linearization point under r.mu: read sw.done directly instead of
	// probing a channel!
	r.mu.Lock()
	sw.mainRecorded = true
	var state CleanupState
	isPending := false
	if sw.done {
		state = sw.result
		if state != CleanupConfirmed {
			r.quarantined = true
			r.quarantineWhy = "cleanup unconfirmed"
		}
	} else {
		state = CleanupPending
		isPending = true
		r.quarantined = true
		r.quarantineWhy = "cleanup pending"
		r.cleanupPending = true
	}
	baseRes.CleanupState = state
	r.recordLedgerLocked(baseRes)
	snap := r.snapshotStateLocked()
	r.mu.Unlock()

	pErr := r.persistState(snap)
	if isPending {
		close(sw.pendingPersisted)
	}
	return state, baseRes, pErr
}

func mergeBaseAndRequestEnv(base, req []string) []string {
	merged := make(map[string]string, len(base)+len(req))
	for _, kv := range base {
		if k, v, ok := strings.Cut(kv, "="); ok {
			merged[k] = v
		}
	}
	for _, kv := range req {
		if k, v, ok := strings.Cut(kv, "="); ok {
			merged[k] = v
		}
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

func (r *Runner) stageScript(body string) (string, error) {
	f, err := os.CreateTemp(r.cfg.ScriptDir, ".exec-*.sh")
	if err != nil {
		return "", fmt.Errorf("stage script: %w", err)
	}
	path := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := io.WriteString(f, body); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func (r *Runner) recordTombstoneLocked(opID string) {
	if len(r.tombstones) >= DefaultMaxTombstones {
		var oldestKey string
		var oldestTS int64
		for k, ts := range r.tombstones {
			if oldestKey == "" || ts < oldestTS {
				oldestKey, oldestTS = k, ts
			}
		}
		delete(r.tombstones, oldestKey)
	}
	r.tombstones[opID] = time.Now().UnixNano()
}

func resultBufferedBytes(res Result) int {
	return len(res.Output) + len(res.Stdout) + len(res.Stderr)
}

func (r *Runner) recordLedgerLocked(res Result) {
	if old, exists := r.ledger[res.OperationID]; exists {
		r.ledgerBytes -= resultBufferedBytes(old)
	}
	r.ledger[res.OperationID] = res
	r.ledgerBytes += resultBufferedBytes(res)

	for len(r.ledger) > r.cfg.MaxLedgerEntries || r.ledgerBytes > r.cfg.MaxLedgerOutputBytes {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range r.ledger {
			if k == res.OperationID {
				continue
			}
			if oldestKey == "" || v.FinishedAt.Before(oldestTime) {
				oldestKey, oldestTime = k, v.FinishedAt
			}
		}
		if oldestKey == "" {
			break
		}
		r.ledgerBytes -= resultBufferedBytes(r.ledger[oldestKey])
		delete(r.ledger, oldestKey)
	}
}

func (r *Runner) snapshotStateLocked() persistedState {
	ledgerCopy := make(map[string]Result, len(r.ledger))
	for k, v := range r.ledger {
		ledgerCopy[k] = v
	}
	tombCopy := make(map[string]int64, len(r.tombstones))
	for k, v := range r.tombstones {
		tombCopy[k] = v
	}
	inFlightOp := ""
	inFlightDigest := ""
	if r.phase >= phaseAdmitted && r.phase < phaseTerminating {
		inFlightOp = r.activeOpID
		inFlightDigest = r.activeDigest
	}
	return persistedState{
		BootGeneration: r.cfg.BootGeneration,
		InFlightOpID:   inFlightOp,
		InFlightDigest: inFlightDigest,
		Ledger:         ledgerCopy,
		Tombstones:     tombCopy,
	}
}

func (r *Runner) stateFilePath() string {
	return filepath.Join(r.cfg.StateDir, "exec-state.json")
}

func (r *Runner) loadState() error {
	raw, err := os.ReadFile(r.stateFilePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read exec state: %w", err)
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("decode exec state: %w", err)
	}
	if st.Tombstones != nil {
		r.tombstones = st.Tombstones
	}
	if st.BootGeneration == r.cfg.BootGeneration && st.Ledger != nil {
		r.ledger = st.Ledger
		for _, v := range r.ledger {
			r.ledgerBytes += resultBufferedBytes(v)
		}
	}
	// If a previous process crashed while an operation was in flight, record
	// StatusOutcomeUnknown so retries never blindly re-execute side effects.
	if st.InFlightOpID != "" {
		if _, exists := r.ledger[st.InFlightOpID]; !exists {
			r.recordLedgerLocked(Result{
				OperationID:    st.InFlightOpID,
				BootGeneration: r.cfg.BootGeneration,
				RequestDigest:  st.InFlightDigest,
				Status:         StatusOutcomeUnknown,
				CleanupState:   CleanupFailed,
			})
		}
	}
	return nil
}

func (r *Runner) persistState(st persistedState) error {
	if r.cfg.StateDir == "" {
		return nil
	}
	r.persistMu.Lock()
	defer r.persistMu.Unlock()
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(r.cfg.StateDir, ".exec-state-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, r.stateFilePath()); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if dfd, err := unix.Open(r.cfg.StateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err == nil {
		syncErr := unix.Fsync(dfd)
		_ = unix.Close(dfd)
		return syncErr
	}
	return nil
}

type streamOutputWriter struct {
	stream   string
	own      *boundedBuffer
	combined *boundedBuffer
	sink     OutputSink
	sinkMu   *sync.Mutex
}

func (w *streamOutputWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	_, _ = w.own.Write(p)
	_, _ = w.combined.Write(p)
	if w.sink != nil {
		cp := make([]byte, len(p))
		copy(cp, p)
		w.sinkMu.Lock()
		w.sink(w.stream, cp)
		w.sinkMu.Unlock()
	}
	return len(p), nil
}

type boundedBuffer struct {
	mu           sync.Mutex
	max          int
	buf          bytes.Buffer
	truncated    bool
	lastActivity atomic.Int64
}

func newBoundedBuffer(max int) *boundedBuffer {
	b := &boundedBuffer{max: max}
	b.lastActivity.Store(time.Now().UnixNano())
	return b
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > 0 {
		b.lastActivity.Store(time.Now().UnixNano())
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *boundedBuffer) LastActivityUnixNano() int64 { return b.lastActivity.Load() }

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

type processGroupSweeper struct{}

func (s *processGroupSweeper) Sweep(ctx context.Context, pgid int) (int, error) {
	if pgid <= 0 {
		return 0, nil
	}
	// Terminate any surviving process-group members and confirm two consecutive
	// ESRCH observations to reduce race windows during process exit.
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	cleanPasses := 0
	for checks := 0; checks < 24; checks++ {
		if err := ctx.Err(); err != nil {
			return 1, err
		}
		err := syscall.Kill(-pgid, 0)
		if errors.Is(err, syscall.ESRCH) {
			cleanPasses++
			if cleanPasses >= 2 {
				return 0, nil
			}
			time.Sleep(15 * time.Millisecond)
			continue
		}
		cleanPasses = 0
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		time.Sleep(25 * time.Millisecond)
	}
	return 1, nil
}
