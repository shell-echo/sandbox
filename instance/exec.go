package instance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	MaxExecCommandBytes  = 32 << 10
	MaxExecOutputBytes   = 256 << 10
	MaxExecEnvVars       = 64
	MaxExecEnvKeyBytes   = 128
	MaxExecEnvValueBytes = 8 << 10
	MaxExecEnvTotalBytes = 32 << 10
	DefaultExecTimeout   = 30 * time.Second
	MaxExecTimeout       = 300 * time.Second
)

// ErrExecUnsupported is returned when the configured runtime driver does not
// implement command execution.
var ErrExecUnsupported = errors.New("instance exec is not supported by the active driver")

// ExecRequest specifies one bounded command execution inside a running instance.
type ExecRequest struct {
	Command        string            `json:"command"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
}

// Validate enforces bounded command length, clean working directory, valid
// POSIX environment variables, and bounded timeout.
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
	if len(r.Env) > MaxExecEnvVars {
		return fmt.Errorf("%w: env exceeds %d variables", ErrInvalidSpec, MaxExecEnvVars)
	}
	totalEnvBytes := 0
	for key, val := range r.Env {
		if !isValidExecEnvKey(key) {
			return fmt.Errorf("%w: invalid env variable name %q", ErrInvalidSpec, key)
		}
		if len(val) > MaxExecEnvValueBytes {
			return fmt.Errorf("%w: env variable %q exceeds %d bytes", ErrInvalidSpec, key, MaxExecEnvValueBytes)
		}
		if strings.ContainsRune(val, 0) {
			return fmt.Errorf("%w: env variable %q contains NUL byte", ErrInvalidSpec, key)
		}
		totalEnvBytes += len(key) + len(val) + 1
		if totalEnvBytes > MaxExecEnvTotalBytes {
			return fmt.Errorf("%w: total env size exceeds %d bytes", ErrInvalidSpec, MaxExecEnvTotalBytes)
		}
	}
	if r.TimeoutSeconds < 0 || time.Duration(r.TimeoutSeconds)*time.Second > MaxExecTimeout {
		return fmt.Errorf("%w: timeout_seconds must be between 0 and %d", ErrInvalidSpec, int(MaxExecTimeout.Seconds()))
	}
	return nil
}

// SortedEnv returns the request's environment variables in deterministic
// KEY=VALUE form for container exec APIs.
func (r ExecRequest) SortedEnv() []string {
	if len(r.Env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(r.Env))
	for k := range r.Env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+r.Env[k])
	}
	return out
}

func isValidExecEnvKey(key string) bool {
	if len(key) == 0 || len(key) > MaxExecEnvKeyBytes {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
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
