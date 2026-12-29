// Package slottransport provides the unified, zero-external-dependency
// cross-kernel transport layer connecting the Composable Web Gateway and
// Preview Broker to isolated sandbox slots without ambient host TCP ports
// (ADR 0066).
//
// Supported transport backends:
//   - linux_uds: native Linux runc fast path (openat O_NOFOLLOW + SO_PEERCRED + PID NS)
//   - docker_exec_mux: cross-kernel Docker transport (macOS Docker Desktop, Remote
//     Docker, gVisor runsc, Kata-on-Docker) over a single persistent non-TTY
//     ContainerExecAttach(immutable_container_ID) + stdcopy + credit-based mux
//   - pod_mtls: multi-node Kubernetes SPKI-pinned TLS 1.3 mTLS terminated by an
//     isolated supervisor container (ShareProcessNamespace=false)
//   - virtio_vsock_mtls: native MicroVM AF_VSOCK + SPKI-pinned TLS 1.3 mTLS
package slottransport

import (
	"context"
	"errors"
	"net"
)

// TransportKind selects an explicit, fail-closed slot transport backend.
type TransportKind string

const (
	KindLinuxUDS        TransportKind = "linux_uds"
	KindDockerExecMux   TransportKind = "docker_exec_mux"
	KindPodMTLS         TransportKind = "pod_mtls"
	KindVirtioVsockMTLS TransportKind = "virtio_vsock_mtls"
)

// DefaultContainerWebSocketPath is the fixed container-local Unix socket bound
// by built-in and custom Web capabilities (vscode, jupyter, web-http).
const DefaultContainerWebSocketPath = "/run/sandbox-cap/cap.sock"

var (
	ErrTransportClosed    = errors.New("slot transport is closed")
	ErrSlotRevoked        = errors.New("slot generation has been revoked")
	ErrGenerationMismatch = errors.New("slot generation mismatch")
	ErrTargetDenied       = errors.New("target service denied")
	ErrTooManyStreams     = errors.New("mux max concurrent streams exceeded")
	ErrFrameTooLarge      = errors.New("mux frame payload exceeds limit")
	ErrProtocolViolation  = errors.New("mux protocol violation")
	ErrPeerPinMismatch    = errors.New("peer SPKI or identity pin mismatch")
)

// Target identifies a verified, active slot endpoint for transport dialing and
// readiness probing.
type Target struct {
	SlotID         string
	SlotGeneration uint64
	CapabilityID   string
	ResourceKind   string

	// Linux UDS fields (KindLinuxUDS).
	SocketRelDir string
	ExpectedUID  uint32
	ExpectedGID  uint32
	ContainerPID int

	// Container-local target service (e.g. "/run/sandbox-cap/cap.sock" or "port:3000").
	ServiceTarget string

	// Remote mTLS fields (KindPodMTLS / KindVirtioVsockMTLS).
	RemoteAddr         string
	ExpectedSPKISHA256 [32]byte
	HasSPKIPin         bool
	ExpectedSANURI     string
}

// SlotTransport abstracts opening verified streams to a live slot and
// immediately severing all underlying transport sessions on slot revocation.
type SlotTransport interface {
	Kind() TransportKind
	DialStream(ctx context.Context, ep Target) (net.Conn, error)
	ProbeReady(ctx context.Context, ep Target) error
	RevokeSlot(slotID string, slotGen uint64)
	Close() error
}
