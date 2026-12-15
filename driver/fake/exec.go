package fake

import (
	"context"
	"fmt"

	"github.com/shell-echo/sandbox-runtime/instance"
)

// Exec simulates bounded command execution on a running fake instance.
func (d *Driver) Exec(ctx context.Context, id string, req instance.ExecRequest) (instance.ExecResult, error) {
	if err := contextError(ctx); err != nil {
		return instance.ExecResult{}, err
	}
	d.mu.Lock()
	state, exists := d.states[id]
	d.mu.Unlock()
	if !exists {
		return instance.ExecResult{}, fmt.Errorf("%w: %s", instance.ErrNotFound, id)
	}
	if state != runtimeRunning {
		return instance.ExecResult{}, fmt.Errorf("%w: %s is not running", instance.ErrInvalidTransition, id)
	}
	return instance.ExecResult{
		Stdout:   fmt.Sprintf("fake-exec: %s\n", req.Command),
		Stderr:   "",
		ExitCode: 0,
	}, nil
}
