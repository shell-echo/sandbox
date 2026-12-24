//go:build !linux

package exec

import (
	"context"
	"errors"
)

// HardenWorkerProcess is a no-op outside Linux.
func HardenWorkerProcess() error { return nil }

// PIDNamespaceSweeper is only supported inside a Linux PID namespace.
type PIDNamespaceSweeper struct{}

func (s *PIDNamespaceSweeper) Sweep(_ context.Context, _ int) (int, error) {
	return 1, errors.New("PIDNamespaceSweeper requires Linux PID namespace")
}
