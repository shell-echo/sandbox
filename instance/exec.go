package instance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	MaxExecCommandBytes = 32 << 10
	MaxExecOutputBytes  = 256 << 10
	DefaultExecTimeout  = 30 * time.Second
	MaxExecTimeout      = 300 * time.Second
)

// ErrExecUnsupported is returned when the configured runtime driver does not
// implement command execution.
var ErrExecUnsupported = errors.New("instance exec is not supported by the active driver")

// ExecRequest specifies one bounded command execution inside a running instance.
type ExecRequest struct {
	Command        string `json:"command"`
	Cwd            string `json:"cwd,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// Validate enforces bounded command length, clean working directory, and timeout.
func (r ExecRequest) Validate() error {
	if strings.TrimSpace(r.Command) == "" {
		return fmt.Errorf("%w: command is required", ErrInvalidSpec)
	}
	if len(r.Command) > MaxExecCommandBytes {
		return fmt.Errorf("%w: command exceeds %d bytes", ErrInvalidSpec, MaxExecCommandBytes)
	}
	if strings.ContainsRune(r.Command, 0) {
		return fmt.Errorf("%w: command contains NUL byte", ErrInvalidSpec)
	}
	if r.Cwd != "" {
		if !strings.HasPrefix(r.Cwd, "/") || strings.Contains(r.Cwd, "..") || strings.ContainsAny(r.Cwd, "\x00\r\n") {
			return fmt.Errorf("%w: cwd must be a clean absolute path", ErrInvalidSpec)
		}
	}
	if r.TimeoutSeconds < 0 || time.Duration(r.TimeoutSeconds)*time.Second > MaxExecTimeout {
		return fmt.Errorf("%w: timeout_seconds must be between 0 and %d", ErrInvalidSpec, int(MaxExecTimeout.Seconds()))
	}
	return nil
}

// Timeout returns the effective bounded timeout duration.
func (r ExecRequest) Timeout() time.Duration {
	if r.TimeoutSeconds <= 0 {
		return DefaultExecTimeout
	}
	return time.Duration(r.TimeoutSeconds) * time.Second
}

// ExecResult contains bounded stdout/stderr output and exit code.
type ExecResult struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
}

// ExecDriver is a focused optional capability interface implemented by drivers
// that support running commands inside a running instance.
type ExecDriver interface {
	Exec(context.Context, string, ExecRequest) (ExecResult, error)
}

// ExecService is an optional capability interface exposed by Service when command
// execution is available.
type ExecService interface {
	Exec(context.Context, string, ExecRequest) (ExecResult, error)
}

// Exec runs a bounded command inside a running instance via the driver's optional
// ExecDriver capability.
func (s *service) Exec(ctx context.Context, id string, req ExecRequest) (ExecResult, error) {
	if err := ValidateID(id); err != nil {
		return ExecResult{}, err
	}
	if err := req.Validate(); err != nil {
		return ExecResult{}, err
	}
	execDriver, ok := s.driver.(ExecDriver)
	if !ok {
		return ExecResult{}, ErrExecUnsupported
	}
	inst, err := s.Inspect(ctx, id)
	if err != nil {
		return ExecResult{}, err
	}
	if inst.State != StateRunning {
		return ExecResult{}, fmt.Errorf("%w: instance %q must be running to exec (current state %q)", ErrInvalidTransition, id, inst.State)
	}
	execCtx, cancel := context.WithTimeout(ctx, req.Timeout())
	defer cancel()
	return execDriver.Exec(execCtx, id, req)
}
