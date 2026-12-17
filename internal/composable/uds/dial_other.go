//go:build !linux

package uds

import (
	"context"
	"net"
)

// DialTarget specifies the server-authoritative UDS endpoint and expected
// kernel peer identity for one active Composable capability slot.
type DialTarget struct {
	SocketRoot           string
	RelDir               string
	ExpectedUID          uint32
	ExpectedGID          uint32
	ExpectedContainerPID int
}

// SafeDial fails closed on non-Linux platforms (P0-04 Phase 1 boundary).
func SafeDial(_ context.Context, _ DialTarget) (*net.UnixConn, error) {
	return nil, ErrUnsupportedPlatform
}
