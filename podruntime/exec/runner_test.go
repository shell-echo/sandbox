package exec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubSweeper struct {
	mu        sync.Mutex
	delay     time.Duration
	remaining int
	err       error
	calls     int
}

func (s *stubSweeper) Sweep(ctx context.Context, _ int) (int, error) {
	s.mu.Lock()
	delay := s.delay
	rem := s.remaining
	err := s.err
	s.calls++
	s.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return 1, ctx.Err()
		}
	}
	return rem, err
}

func TestRunnerMultilineHeredocPipelineAndClosedStdin(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRunner(Config{
		ScriptDir:      filepath.Join(dir, "scripts"),
		StateDir:       filepath.Join(dir, "state"),
		BootGeneration: "boot-1",
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	script := `set -euo pipefail
cat <<'EOF' | tr 'a-z' 'A-Z'
hello world
line two
EOF
if read -r _unused; then
  echo "UNEXPECTED_STDIN"
else
  echo "STDIN_CLOSED"
fi
`
	res, err := r.Execute(context.Background(), Request{
		OperationID: "op-multiline",
		Command:     script,
		WorkDir:     dir,
		Timeout:     10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Status != StatusCompleted || res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !strings.Contains(res.Output, "HELLO WORLD\nLINE TWO\nSTDIN_CLOSED") {
		t.Fatalf("unexpected output: %q", res.Output)
	}
	if res.CleanupState != CleanupConfirmed {
		t.Fatalf("expected CleanupConfirmed, got %q", res.CleanupState)
	}
}

func TestRunnerExitCodeAndBoundedOutputTruncation(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRunner(Config{
		ScriptDir:      filepath.Join(dir, "scripts"),
		StateDir:       filepath.Join(dir, "state"),
		BootGeneration: "boot-1",
		MaxOutputBytes: 64,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	res, err := r.Execute(context.Background(), Request{
		OperationID: "op-trunc",
		Command:     "head -c 256 /dev/zero | tr '\\0' 'A'; exit 42",
		Timeout:     10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Status != StatusFailed || res.ExitCode == nil || *res.ExitCode != 42 {
		t.Fatalf("expected failed exit 42, got %+v", res)
	}
	if !res.Truncated || len(res.Output) != 64 {
		t.Fatalf("expected truncated 64-byte output, got truncated=%v len=%d", res.Truncated, len(res.Output))
	}
}

func TestRunnerIdempotencyPayloadMismatchAndCrossBootUnknown(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	marker := filepath.Join(dir, "counter.txt")

	r1, err := NewRunner(Config{
		ScriptDir:      filepath.Join(dir, "scripts"),
		StateDir:       stateDir,
		BootGeneration: "boot-a",
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	req := Request{
		OperationID: "op-idem-1",
		Command:     "echo hit >> " + marker,
		Timeout:     5 * time.Second,
	}
	first, err := r1.Execute(context.Background(), req)
	if err != nil {
		t.Fatalf("first Execute: %v", err)
	}
	second, err := r1.Execute(context.Background(), req)
	if err != nil {
		t.Fatalf("second Execute: %v", err)
	}
	if first.FinishedAt != second.FinishedAt || first.RequestDigest != second.RequestDigest {
		t.Fatalf("expected idempotent replay, got %+v vs %+v", first, second)
	}

	raw, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if strings.Count(string(raw), "hit") != 1 {
		t.Fatalf("command executed more than once: %q", string(raw))
	}

	// Same OperationID with mutated command must fail with ErrPayloadMismatch.
	mutated := req
	mutated.Command = "echo tampered"
	if _, err := r1.Execute(context.Background(), mutated); !errors.Is(err, ErrPayloadMismatch) {
		t.Fatalf("expected ErrPayloadMismatch, got %v", err)
	}

	// Across a new BootGeneration, Lookup must return StatusOutcomeUnknown
	// instead of falsely trusting prior generation receipts.
	r2, err := NewRunner(Config{
		ScriptDir:      filepath.Join(dir, "scripts"),
		StateDir:       stateDir,
		BootGeneration: "boot-b",
	})
	if err != nil {
		t.Fatalf("NewRunner boot-b: %v", err)
	}
	unknown := r2.Lookup("op-idem-1")
	if unknown.Status != StatusOutcomeUnknown || unknown.BootGeneration != "boot-b" {
		t.Fatalf("expected StatusOutcomeUnknown in new boot generation, got %+v", unknown)
	}
}

func TestRunnerCancelBeforeStartPersistsAcrossReload(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	marker := filepath.Join(dir, "should-not-exist")

	r1, err := NewRunner(Config{
		ScriptDir:      filepath.Join(dir, "scripts"),
		StateDir:       stateDir,
		BootGeneration: "boot-1",
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	if err := r1.Cancel("op-early-cancel"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}

	// Reload into a fresh Runner (even new BootGeneration); tombstone persists.
	r2, err := NewRunner(Config{
		ScriptDir:      filepath.Join(dir, "scripts"),
		StateDir:       stateDir,
		BootGeneration: "boot-2",
	})
	if err != nil {
		t.Fatalf("NewRunner reload: %v", err)
	}
	res, err := r2.Execute(context.Background(), Request{
		OperationID: "op-early-cancel",
		Command:     "touch " + marker,
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Execute after cancel: %v", err)
	}
	if res.Status != StatusCancelled || !res.NotStarted {
		t.Fatalf("expected cancelled not_started, got %+v", res)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled command should never have run")
	}
}

func TestRunnerFastReturnPendingCleanupClearsWhenVerified(t *testing.T) {
	dir := t.TempDir()
	sweeper := &stubSweeper{delay: 150 * time.Millisecond, remaining: 0}
	r, err := NewRunner(Config{
		ScriptDir:        filepath.Join(dir, "scripts"),
		StateDir:         filepath.Join(dir, "state"),
		BootGeneration:   "boot-1",
		SyncCleanupGrace: 40 * time.Millisecond,
		CleanupDeadline:  2 * time.Second,
		Sweeper:          sweeper,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	res, err := r.Execute(context.Background(), Request{
		OperationID: "op-pending",
		Command:     "echo done",
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.CleanupState != CleanupPending {
		t.Fatalf("expected CleanupPending on slow sweep, got %q", res.CleanupState)
	}
	if q, _ := r.IsQuarantined(); !q {
		t.Fatalf("expected runner quarantined while background cleanup is pending")
	}
	if _, err := r.Execute(context.Background(), Request{
		OperationID: "op-blocked",
		Command:     "echo nope",
	}); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("expected ErrQuarantined during pending cleanup, got %v", err)
	}

	// Wait for background cleanup to confirm 0 residual processes.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if q, _ := r.IsQuarantined(); !q {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if q, why := r.IsQuarantined(); q {
		t.Fatalf("expected quarantine to lift after confirmed cleanup, still quarantined: %s", why)
	}
}

func TestRunnerPermanentQuarantineWhenResidualProcessesRemain(t *testing.T) {
	dir := t.TempDir()
	sweeper := &stubSweeper{remaining: 2}
	r, err := NewRunner(Config{
		ScriptDir:        filepath.Join(dir, "scripts"),
		StateDir:         filepath.Join(dir, "state"),
		BootGeneration:   "boot-1",
		SyncCleanupGrace: 500 * time.Millisecond,
		CleanupDeadline:  2 * time.Second,
		Sweeper:          sweeper,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	res, err := r.Execute(context.Background(), Request{
		OperationID: "op-timeout",
		Command:     "sleep 5",
		Timeout:     80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Status != StatusTimedOut {
		t.Fatalf("expected StatusTimedOut, got %q", res.Status)
	}
	if res.CleanupState != CleanupFailed {
		t.Fatalf("expected CleanupFailed, got %q", res.CleanupState)
	}
	if q, _ := r.IsQuarantined(); !q {
		t.Fatalf("expected permanent quarantine after CleanupFailed")
	}
	if _, err := r.Execute(context.Background(), Request{
		OperationID: "op-after-fail",
		Command:     "echo blocked",
	}); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("expected ErrQuarantined after CleanupFailed, got %v", err)
	}
}

func TestRunnerNoOutputTimeoutCleanEnvAndLookupUpdatesAfterPendingCleanup(t *testing.T) {
	t.Setenv("SANDBOX_BOOTSTRAP_TOKEN", "must-never-leak")
	dir := t.TempDir()
	sweeper := &stubSweeper{delay: 120 * time.Millisecond, remaining: 0}
	r, err := NewRunner(Config{
		ScriptDir:        filepath.Join(dir, "scripts"),
		StateDir:         filepath.Join(dir, "state"),
		BootGeneration:   "boot-1",
		SyncCleanupGrace: 30 * time.Millisecond,
		CleanupDeadline:  2 * time.Second,
		Sweeper:          sweeper,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	// 1. Clean env: worker env vars must NOT leak into child script.
	envRes, err := r.Execute(context.Background(), Request{
		OperationID: "op-env-clean",
		Command:     `printf "TOK=%s|CUSTOM=%s" "${SANDBOX_BOOTSTRAP_TOKEN:-}" "${APP_FLAG:-}"`,
		Env:         []string{"APP_FLAG=ok"},
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Execute env: %v", err)
	}
	if envRes.Output != "TOK=|CUSTOM=ok" {
		t.Fatalf("unexpected env isolation output: %q", envRes.Output)
	}
	// RequestDigest must reject same op ID with different Env.
	if _, err := r.Execute(context.Background(), Request{
		OperationID: "op-env-clean",
		Command:     `printf "TOK=%s|CUSTOM=%s" "${SANDBOX_BOOTSTRAP_TOKEN:-}" "${APP_FLAG:-}"`,
		Env:         []string{"APP_FLAG=mutated"},
		Timeout:     5 * time.Second,
	}); !errors.Is(err, ErrPayloadMismatch) {
		t.Fatalf("expected ErrPayloadMismatch when Env differs, got %v", err)
	}

	// Wait for background cleanup of op-env-clean to finish and verify Lookup transitions from pending -> confirmed.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Lookup("op-env-clean").CleanupState == CleanupConfirmed {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := r.Lookup("op-env-clean").CleanupState; got != CleanupConfirmed {
		t.Fatalf("expected Lookup CleanupState=confirmed after bg sweep, got %q", got)
	}

	// 2. NoOutputTimeout triggers even when hard Timeout is much longer.
	noOutRes, err := r.Execute(context.Background(), Request{
		OperationID:     "op-no-output",
		Command:         "sleep 5",
		Timeout:         10 * time.Second,
		NoOutputTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Execute no-output: %v", err)
	}
	if noOutRes.Status != StatusTimedOut {
		t.Fatalf("expected StatusTimedOut on NoOutputTimeout, got %+v", noOutRes)
	}
}

func TestRunnerSplitStdoutStderrAndOutputSinkStreaming(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRunner(Config{
		ScriptDir:      filepath.Join(dir, "scripts"),
		StateDir:       filepath.Join(dir, "state"),
		BootGeneration: "boot-stream",
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	var (
		mu       sync.Mutex
		gotOut   strings.Builder
		gotErr   strings.Builder
		chunkCnt int
	)
	res, err := r.ExecuteStream(context.Background(), Request{
		OperationID: "op-split-1",
		Command:     `printf "out-1\n"; printf "err-1\n" >&2; sleep 0.05; printf "out-2\n"; printf "err-2\n" >&2`,
		Timeout:     5 * time.Second,
	}, func(stream string, p []byte) {
		mu.Lock()
		chunkCnt++
		if stream == "stderr" {
			gotErr.Write(p)
		} else {
			gotOut.Write(p)
		}
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("ExecuteStream: %v", err)
	}
	if res.Status != StatusCompleted || res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("unexpected ExecuteStream result: %+v", res)
	}
	if res.Stdout != "out-1\nout-2\n" || res.Stderr != "err-1\nerr-2\n" {
		t.Fatalf("split buffers mismatch: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
	if !strings.Contains(res.Output, "out-1") || !strings.Contains(res.Output, "err-2") {
		t.Fatalf("combined Output must preserve both streams for backward compat: %q", res.Output)
	}
	mu.Lock()
	sOut, sErr, cnt := gotOut.String(), gotErr.String(), chunkCnt
	mu.Unlock()
	if sOut != "out-1\nout-2\n" || sErr != "err-1\nerr-2\n" || cnt < 2 {
		t.Fatalf("OutputSink mismatch: stdout=%q stderr=%q chunks=%d", sOut, sErr, cnt)
	}
}
