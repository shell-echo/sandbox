package docker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

const (
	defaultMuxSocketPath   = SocketContainerTargetDir + "/cap.sock"
	defaultMuxWriteTimeout = 10 * time.Second
	defaultPortMuxMaxConns = 64
	hardMaxPortMuxConns    = 256
)

// IsReservedPreviewPort reports whether port belongs to a reserved internal
// sandbox surface (Xvnc 5900-5999, supervisor/gateway 8443-8444, CDP 9222-9223,
// egress bridge 18080, or privileged <1024 / >65535) that MUST never be exposed
// through cross-slot preview port-muxing (ADR 0066).
func IsReservedPreviewPort(port int) bool {
	if port < 1024 || port > 65535 {
		return true
	}
	if port >= 5900 && port <= 5999 {
		return true
	}
	switch port {
	case 8443, 8444, 9222, 9223, 18080:
		return true
	}
	return false
}

// ErrSlotMuxUnsupported indicates the active Docker engine does not support
// non-TTY interactive exec streams required for docker_exec_mux transport.
var ErrSlotMuxUnsupported = errors.New("slot exec mux streaming is not supported by the active runtime")

var validMuxSocketPathPattern = regexp.MustCompile(`^/(tmp|run)/[A-Za-z0-9._/-]{1,128}$`)

func normalizeSlotMuxSocketPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return defaultMuxSocketPath, nil
	}
	clean := path.Clean(p)
	if clean != p || strings.Contains(p, "..") || !validMuxSocketPathPattern.MatchString(p) {
		return "", fmt.Errorf("%w: invalid mux unix socket path %q", instance.ErrInvalidSpec, p)
	}
	return p, nil
}

func randomMuxTag() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("mux-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}

// muxForceKillScript sweeps any lingering sandbox-slot-shim process carrying
// this session's unique SANDBOX_MUX_TAG inside the target container.
const muxForceKillScript = `tag="SANDBOX_MUX_TAG=$1"
self="$$"
pids=""
for f in /proc/[0-9]*/environ; do
  p="${f#/proc/}"
  p="${p%/environ}"
  [ "$p" = "$self" ] && continue
  if tr '\0' '\n' < "$f" 2>/dev/null | grep -Fxq "$tag"; then
    pids="$pids $p"
  fi
done
[ -z "$pids" ] && exit 0
kill -TERM $pids 2>/dev/null || true
sleep 0.1 2>/dev/null || sleep 1
kill -KILL $pids 2>/dev/null || true`

type slotMuxExecStream struct {
	proc         instance.InteractiveExecProcess
	writeTimeout time.Duration
	sessCancel   context.CancelFunc
	forceKillFn  func()
	writeMu      sync.Mutex
	closing      atomic.Bool
	closeOnce    sync.Once
	closeErr     error
}

func (s *slotMuxExecStream) Read(p []byte) (int, error) {
	return s.proc.Stdout().Read(p)
}

func (s *slotMuxExecStream) Write(p []byte) (int, error) {
	if s.closing.Load() {
		return 0, io.ErrClosedPipe
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closing.Load() {
		return 0, io.ErrClosedPipe
	}
	stdin := s.proc.Stdin()
	if stdin == nil {
		return 0, io.ErrClosedPipe
	}
	timeout := s.writeTimeout
	if timeout <= 0 {
		timeout = defaultMuxWriteTimeout
	}
	if dl, ok := stdin.(writeDeadliner); ok {
		_ = dl.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = dl.SetWriteDeadline(time.Time{}) }()
	}
	return stdin.Write(p)
}

func (s *slotMuxExecStream) Close() error {
	s.closeOnce.Do(func() {
		s.closing.Store(true)
		if s.sessCancel != nil {
			s.sessCancel()
		}
		s.closeErr = s.proc.Close()
		// Only spawn a /bin/sh process-tree sweep when clean stdin-EOF shutdown
		// failed to confirm shim exit, avoiding redundant execs on clean close.
		if s.closeErr != nil && s.forceKillFn != nil {
			s.forceKillFn()
		}
	})
	return s.closeErr
}

// OpenComposableSlotMux opens one persistent, non-TTY stdcopy-demultiplexed
// ContainerExecAttach transport to the read-only mounted sandbox-slot-shim
// inside a verified running Composable slot container (ADR 0066).
func (d *Driver) OpenComposableSlotMux(
	ctx context.Context,
	slotID, resourceKind string,
	slotGen uint64,
	socketPath string,
) (io.ReadWriteCloser, error) {
	return d.OpenComposableSlotMuxWithLimit(ctx, slotID, resourceKind, slotGen, socketPath, defaultPortMuxMaxConns)
}

// OpenComposableSlotMuxWithLimit opens one persistent, non-TTY stdcopy-
// demultiplexed ContainerExecAttach transport with an explicit maxStreams cap.
// The caller's ctx governs only the inspect + exec attach handshake; once
// attached, the shim's lifetime is decoupled from transient request contexts
// and bound strictly to the returned stream's Close().
func (d *Driver) OpenComposableSlotMuxWithLimit(
	ctx context.Context,
	slotID, resourceKind string,
	slotGen uint64,
	socketPath string,
	maxStreams int,
) (io.ReadWriteCloser, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return nil, err
	}
	if slotGen == 0 {
		return nil, fmt.Errorf("%w: positive slot_generation is required", instance.ErrInvalidSpec)
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return nil, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	normSocket, err := normalizeSlotMuxSocketPath(socketPath)
	if err != nil {
		return nil, err
	}
	if maxStreams <= 0 {
		maxStreams = defaultPortMuxMaxConns
	}
	if maxStreams > hardMaxPortMuxConns {
		maxStreams = hardMaxPortMuxConns
	}
	runner, ok := d.engine.(directInteractiveExecEngine)
	if !ok {
		return nil, ErrSlotMuxUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, err
	}
	if !info.running {
		return nil, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	genStr := strconv.FormatUint(slotGen, 10)
	if info.labels[LabelComposableSlotGen] != genStr {
		return nil, fmt.Errorf("%w: composable slot %q generation mismatch (got %q, want %q)",
			instance.ErrOwnershipMismatch, slotID, info.labels[LabelComposableSlotGen], genStr)
	}

	muxTag := randomMuxTag()
	cmd := []string{
		SlotShimContainerTargetPath,
		"uds-mux",
		"--socket", normSocket,
		"--slot-gen", genStr,
		"--max-streams", strconv.Itoa(maxStreams),
	}
	env := []string{"SANDBOX_MUX_TAG=" + muxTag}

	// Decouple post-attach shim lifetime from transient caller ctx while still
	// respecting caller cancellation during startDirectInteractiveExec.
	sessCtx, sessCancel := context.WithCancel(context.Background())
	stopDial := context.AfterFunc(ctx, sessCancel)
	proc, err := runner.startDirectInteractiveExec(sessCtx, info.id, "", cmd, env)
	if !stopDial() {
		if proc != nil {
			_ = proc.Close()
		}
		sessCancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, fmt.Errorf("start slot exec mux shim: %w", err)
		}
		return nil, context.Canceled
	}
	if err != nil {
		sessCancel()
		return nil, fmt.Errorf("start slot exec mux shim: %w", err)
	}
	// Drain stderr asynchronously so shim logs never block pipe writes or
	// pollute binary mux frames carried on stdout.
	go func() {
		if stderr := proc.Stderr(); stderr != nil {
			_, _ = io.Copy(io.Discard, stderr)
		}
	}()

	var forceKillFn func()
	if binExec, ok := d.engine.(binaryExecEngine); ok {
		containerID := info.id
		forceKillFn = func() {
			kCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _, _, _ = binExec.execBinary(kCtx, containerID, "", []string{
				"/bin/sh", "-c", muxForceKillScript, "--", muxTag,
			}, nil, 4096, 4096)
		}
	}

	return &slotMuxExecStream{
		proc:         proc,
		writeTimeout: defaultMuxWriteTimeout,
		sessCancel:   sessCancel,
		forceKillFn:  forceKillFn,
	}, nil
}

// previewForceKillScript sweeps any lingering preview port-mux shim carrying
// this session's unique SANDBOX_PREVIEW_TAG inside the target container.
const previewForceKillScript = `tag="SANDBOX_PREVIEW_TAG=$1"
self="$$"
pids=""
for f in /proc/[0-9]*/environ; do
  p="${f#/proc/}"
  p="${p%/environ}"
  [ "$p" = "$self" ] && continue
  if tr '\0' '\n' < "$f" 2>/dev/null | grep -Fxq "$tag"; then
    pids="$pids $p"
  fi
done
[ -z "$pids" ] && exit 0
kill -TERM $pids 2>/dev/null || true
sleep 0.1 2>/dev/null || sleep 1
kill -KILL $pids 2>/dev/null || true`

// OpenComposableSlotPortMux opens one on-demand, non-TTY stdcopy-demultiplexed
// ContainerExecAttach port-mux session into a verified running Composable slot
// (for example Alpine coding) to serve an active PreviewGrant (ADR 0066).
//
// Zero shim process runs when no PreviewGrant is active. Closing the returned
// stream immediately sends stdin EOF (exiting the shim) and runs a bounded
// SANDBOX_PREVIEW_TAG process sweep.
func (d *Driver) OpenComposableSlotPortMux(
	ctx context.Context,
	slotID, resourceKind string,
	slotGen uint64,
	allowPorts []int,
	maxConns int,
) (io.ReadWriteCloser, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return nil, err
	}
	if slotGen == 0 {
		return nil, fmt.Errorf("%w: positive slot_generation is required", instance.ErrInvalidSpec)
	}
	if len(allowPorts) == 0 {
		return nil, fmt.Errorf("%w: at least one allowed preview port is required", instance.ErrInvalidSpec)
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return nil, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	portTokens := make([]string, 0, len(allowPorts))
	seenPorts := make(map[int]struct{}, len(allowPorts))
	for _, p := range allowPorts {
		if IsReservedPreviewPort(p) {
			return nil, fmt.Errorf("%w: port %d is reserved and forbidden for preview", instance.ErrInvalidSpec, p)
		}
		if _, dup := seenPorts[p]; dup {
			continue
		}
		seenPorts[p] = struct{}{}
		portTokens = append(portTokens, strconv.Itoa(p))
	}
	if maxConns <= 0 {
		maxConns = defaultPortMuxMaxConns
	}
	if maxConns > hardMaxPortMuxConns {
		maxConns = hardMaxPortMuxConns
	}
	runner, ok := d.engine.(directInteractiveExecEngine)
	if !ok {
		return nil, ErrSlotMuxUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, err
	}
	if !info.running {
		return nil, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	genStr := strconv.FormatUint(slotGen, 10)
	if info.labels[LabelComposableSlotGen] != genStr {
		return nil, fmt.Errorf("%w: composable slot %q generation mismatch (got %q, want %q)",
			instance.ErrOwnershipMismatch, slotID, info.labels[LabelComposableSlotGen], genStr)
	}

	previewTag := randomMuxTag()
	cmd := []string{
		SlotShimContainerTargetPath,
		"port-mux",
		"--allow-ports", strings.Join(portTokens, ","),
		"--slot-gen", genStr,
		"--max-conns", strconv.Itoa(maxConns),
	}
	env := []string{"SANDBOX_PREVIEW_TAG=" + previewTag}
	sessCtx, sessCancel := context.WithCancel(context.Background())
	stopDial := context.AfterFunc(ctx, sessCancel)
	proc, err := runner.startDirectInteractiveExec(sessCtx, info.id, "", cmd, env)
	if !stopDial() {
		if proc != nil {
			_ = proc.Close()
		}
		sessCancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, fmt.Errorf("start slot preview port-mux shim: %w", err)
		}
		return nil, context.Canceled
	}
	if err != nil {
		sessCancel()
		return nil, fmt.Errorf("start slot preview port-mux shim: %w", err)
	}
	go func() {
		if stderr := proc.Stderr(); stderr != nil {
			_, _ = io.Copy(io.Discard, stderr)
		}
	}()

	var forceKillFn func()
	if binExec, ok := d.engine.(binaryExecEngine); ok {
		containerID := info.id
		forceKillFn = func() {
			kCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _, _, _ = binExec.execBinary(kCtx, containerID, "", []string{
				"/bin/sh", "-c", previewForceKillScript, "--", previewTag,
			}, nil, 4096, 4096)
		}
	}

	return &slotMuxExecStream{
		proc:         proc,
		writeTimeout: defaultMuxWriteTimeout,
		sessCancel:   sessCancel,
		forceKillFn:  forceKillFn,
	}, nil
}
