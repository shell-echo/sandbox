// Package execbroker implements a pure-Go, zero-TCP-port, length-prefixed
// binary/JSON multiplexed RPC protocol for running non-interactive commands
// inside a sandbox container over a single persistent io.ReadWriteCloser (such
// as a Docker non-TTY ExecAttach stream or Apple Container exec -i pipe).
//
// Security boundary (ADR 0066 Trust Invariant #3): exec-broker runs under the
// same non-root workload UID as the container process and is NEVER a security
// boundary. The host MUST continue validating all commands, environment keys,
// working directories, file paths, and archive payloads before dispatching RPCs
// and retain SANDBOX_EXEC_TAG process-tree reaping as a fallback on broken pipe.
package execbroker

import (
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	// ContainerBinaryPath is the fixed read-only mount target for the static
	// Linux sandbox-exec-broker executable inside sandbox containers.
	ContainerBinaryPath = "/run/sandbox-exec-broker"

	// ProtocolVersion is the current wire framing version.
	ProtocolVersion uint8 = 1

	// FrameHeaderSize is the fixed 12-byte big-endian frame header:
	//   [0]    version (uint8)
	//   [1]    type    (uint8)
	//   [2..3] flags   (uint16)
	//   [4..7] reqID   (uint32)
	//   [8..11] length (uint32)
	FrameHeaderSize = 12

	// MaxFramePayloadBytes bounds any single RPC frame payload to prevent
	// unbounded allocation from a misbehaving peer.
	MaxFramePayloadBytes = 256 << 10 // 256 KiB

	// StreamChunkBytes is the maximum stdout/stderr payload emitted per
	// streaming chunk frame.
	StreamChunkBytes = 32 << 10 // 32 KiB

	// DefaultMaxOutputBytes matches instance.MaxExecOutputBytes (64 KiB) for
	// buffered exec calls.
	DefaultMaxOutputBytes = 64 << 10

	// HardMaxOutputBytes caps buffered exec stdout/stderr capture per stream.
	HardMaxOutputBytes = 16 << 20 // 16 MiB

	// DefaultMaxConcurrent is the default concurrent subprocess cap per broker.
	DefaultMaxConcurrent = 64

	// HardMaxConcurrent is the upper bound for concurrent subprocesses.
	HardMaxConcurrent = 256

	// DefaultCancelGrace is the grace window between SIGTERM and SIGKILL when
	// cancelling a process group (-pgid).
	DefaultCancelGrace = 150 * time.Millisecond

	// MaxCommandBytes caps the command string length accepted by the broker.
	MaxCommandBytes = 16 << 10

	// MaxEnvEntries caps the number of environment entries in a single request.
	MaxEnvEntries = 256
)

// FrameType identifies the kind of multiplexed RPC frame.
type FrameType uint8

const (
	FramePing       FrameType = 1
	FramePong       FrameType = 2
	FrameExec       FrameType = 3
	FrameExecStream FrameType = 4
	FrameCancel     FrameType = 5
	FrameStdout     FrameType = 6
	FrameStderr     FrameType = 7
	FrameExecResult FrameType = 8
	FrameError      FrameType = 9
)

var (
	// ErrClosed indicates the underlying broker transport has been closed.
	ErrClosed = errors.New("execbroker: transport closed")
	// ErrProtocol indicates a malformed or unsupported wire frame.
	ErrProtocol = errors.New("execbroker: protocol error")
	// ErrFrameTooLarge indicates a frame exceeded MaxFramePayloadBytes.
	ErrFrameTooLarge = errors.New("execbroker: frame payload exceeds maximum size")
	// ErrTooManyInflight indicates the broker reached its concurrency cap.
	ErrTooManyInflight = errors.New("execbroker: too many concurrent exec requests")
)

// Frame is one length-prefixed multiplexed wire message.
type Frame struct {
	Type    FrameType
	Flags   uint16
	ReqID   uint32
	Payload []byte
}

// ExecRequest is the JSON payload for FrameExec and FrameExecStream.
type ExecRequest struct {
	Command        string   `json:"command"`
	Cwd            string   `json:"cwd,omitempty"`
	Env            []string `json:"env,omitempty"`
	TimeoutMillis  int64    `json:"timeout_ms,omitempty"`
	MaxOutputBytes int      `json:"max_output_bytes,omitempty"`
}

// Validate checks basic structural and size bounds on an ExecRequest.
func (r ExecRequest) Validate() error {
	if r.Command == "" {
		return fmt.Errorf("%w: command is required", ErrProtocol)
	}
	if len(r.Command) > MaxCommandBytes {
		return fmt.Errorf("%w: command exceeds %d bytes", ErrProtocol, MaxCommandBytes)
	}
	if len(r.Env) > MaxEnvEntries {
		return fmt.Errorf("%w: env entries exceed %d", ErrProtocol, MaxEnvEntries)
	}
	if r.TimeoutMillis < 0 {
		return fmt.Errorf("%w: timeout_ms must not be negative", ErrProtocol)
	}
	if r.MaxOutputBytes < 0 || r.MaxOutputBytes > HardMaxOutputBytes {
		return fmt.Errorf("%w: max_output_bytes out of bounds", ErrProtocol)
	}
	return nil
}

// ExecResponse is the JSON payload for FrameExecResult.
// For FrameExecStream, Stdout and Stderr are omitted because output was
// already streamed via FrameStdout and FrameStderr frames.
type ExecResponse struct {
	ExitCode        int    `json:"exit_code"`
	Stdout          []byte `json:"stdout,omitempty"`
	Stderr          []byte `json:"stderr,omitempty"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
	Canceled        bool   `json:"canceled,omitempty"`
	TimedOut        bool   `json:"timed_out,omitempty"`
	Error           string `json:"error,omitempty"`
}

// ErrorPayload is the JSON payload for FrameError.
type ErrorPayload struct {
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// WriteFrame encodes and writes a single length-prefixed frame to w.
// Callers sharing a writer across goroutines must serialize calls externally.
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxFramePayloadBytes {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(f.Payload), MaxFramePayloadBytes)
	}
	var hdr [FrameHeaderSize]byte
	hdr[0] = ProtocolVersion
	hdr[1] = byte(f.Type)
	binary.BigEndian.PutUint16(hdr[2:4], f.Flags)
	binary.BigEndian.PutUint32(hdr[4:8], f.ReqID)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(f.Payload)))

	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if len(f.Payload) > 0 {
		if err := writeAll(w, f.Payload); err != nil {
			return err
		}
	}
	return nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// ReadFrame reads and decodes a single length-prefixed frame from r.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	if hdr[0] != ProtocolVersion {
		return Frame{}, fmt.Errorf("%w: unsupported protocol version %d", ErrProtocol, hdr[0])
	}
	length := binary.BigEndian.Uint32(hdr[8:12])
	if length > MaxFramePayloadBytes {
		return Frame{}, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, length, MaxFramePayloadBytes)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{
		Type:    FrameType(hdr[1]),
		Flags:   binary.BigEndian.Uint16(hdr[2:4]),
		ReqID:   binary.BigEndian.Uint32(hdr[4:8]),
		Payload: payload,
	}, nil
}

func marshalJSONFrame(frameType FrameType, reqID uint32, v any) (Frame, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return Frame{}, err
	}
	if len(data) > MaxFramePayloadBytes {
		return Frame{}, fmt.Errorf("%w: encoded payload %d > %d", ErrFrameTooLarge, len(data), MaxFramePayloadBytes)
	}
	return Frame{
		Type:    frameType,
		ReqID:   reqID,
		Payload: data,
	}, nil
}

// ValidateBinaryELF verifies that path is a clean non-root absolute path
// pointing to a regular, non-symlink, executable 64-bit Linux ELF binary
// (amd64 or arm64), rejecting shell scripts, Mach-O binaries, and symlinks
// fail-closed before bind-mounting into containers.
func ValidateBinaryELF(path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return errors.New("exec_broker_binary must be a clean non-root absolute path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat exec_broker_binary: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("exec_broker_binary must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o111 == 0 {
		return errors.New("exec_broker_binary must have executable permissions")
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open exec_broker_binary: %w", err)
	}
	defer func() { _ = f.Close() }()
	ef, err := elf.NewFile(f)
	if err != nil {
		return errors.New("exec_broker_binary must be a valid Linux ELF binary (build with GOOS=linux CGO_ENABLED=0)")
	}
	defer func() { _ = ef.Close() }()
	if ef.Class != elf.ELFCLASS64 {
		return errors.New("exec_broker_binary must be a 64-bit Linux ELF binary")
	}
	if ef.OSABI != elf.ELFOSABI_NONE && ef.OSABI != elf.ELFOSABI_LINUX {
		return fmt.Errorf("exec_broker_binary has unsupported ELF OSABI %v (want Linux/SysV)", ef.OSABI)
	}
	if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
		return fmt.Errorf("exec_broker_binary has unsupported ELF type %v (want executable)", ef.Type)
	}
	if ef.Machine != elf.EM_X86_64 && ef.Machine != elf.EM_AARCH64 {
		return fmt.Errorf("exec_broker_binary has unsupported ELF architecture %v (want amd64 or arm64)", ef.Machine)
	}
	return nil
}
