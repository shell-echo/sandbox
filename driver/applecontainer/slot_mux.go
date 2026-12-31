package applecontainer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	defaultPortMuxMaxConns = 64
	hardMaxPortMuxConns    = 256
)

var validMuxSocketPathPattern = regexp.MustCompile(`^/(tmp|run)/[A-Za-z0-9._/-]{1,128}$`)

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

type slotMuxExecStream struct {
	sub         InteractiveSubprocess
	sessCancel  context.CancelFunc
	forceKillFn func()
	writeMu     sync.Mutex
	closing     atomic.Bool
	closeOnce   sync.Once
	closeErr    error
}

func (s *slotMuxExecStream) Read(p []byte) (int, error) {
	return s.sub.Stdout().Read(p)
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
	stdin := s.sub.Stdin()
	if stdin == nil {
		return 0, io.ErrClosedPipe
	}
	return stdin.Write(p)
}

func (s *slotMuxExecStream) Close() error {
	s.closeOnce.Do(func() {
		s.closing.Store(true)
		if s.sessCancel != nil {
			s.sessCancel()
		}
		s.closeErr = s.sub.Close()
		if s.forceKillFn != nil {
			s.forceKillFn()
		}
	})
	return s.closeErr
}

// OpenComposableSlotMux opens one persistent, non-TTY exec-mux stream to
// `/run/sandbox-shim uds-mux` inside a verified running Composable slot microVM
// over `container exec -i`.
func (d *Driver) OpenComposableSlotMux(
	ctx context.Context,
	slotID, resourceKind string,
	slotGen uint64,
	socketPath string,
) (io.ReadWriteCloser, error) {
	return d.OpenComposableSlotMuxWithLimit(ctx, slotID, resourceKind, slotGen, socketPath, defaultPortMuxMaxConns)
}

// OpenComposableSlotMuxWithLimit opens one persistent, non-TTY exec-mux stream
// with an explicit maxStreams cap. The caller's ctx governs only the inspect +
// exec attach handshake; once opened, the shim's lifetime is bound strictly to
// the returned stream's Close().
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
	rec, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, err
	}
	if !rec.Running {
		return nil, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	genStr := strconv.FormatUint(slotGen, 10)
	if rec.Labels[LabelComposableSlotGen] != genStr {
		return nil, fmt.Errorf("%w: composable slot %q generation mismatch (got %q, want %q)",
			instance.ErrOwnershipMismatch, slotID, rec.Labels[LabelComposableSlotGen], genStr)
	}

	muxTag := randomMuxTag()
	argv := []string{
		SlotShimContainerTargetPath,
		"uds-mux",
		"--socket", normSocket,
		"--slot-gen", genStr,
		"--max-streams", strconv.Itoa(maxStreams),
	}
	cliArgs := buildExecCLIArgs(execCLIOptions{
		Interactive: true,
		Env:         []string{"SANDBOX_MUX_TAG=" + muxTag},
		TargetID:    rec.Name,
		Argv:        argv,
	})
	return d.openMuxStream(ctx, rec.Name, cliArgs, muxForceKillScript, muxTag, "uds-mux")
}

// OpenComposableSlotPortMux opens one on-demand, non-TTY port-mux session into
// a verified running Composable slot microVM to serve an active PreviewGrant.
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
	rec, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, err
	}
	if !rec.Running {
		return nil, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	genStr := strconv.FormatUint(slotGen, 10)
	if rec.Labels[LabelComposableSlotGen] != genStr {
		return nil, fmt.Errorf("%w: composable slot %q generation mismatch (got %q, want %q)",
			instance.ErrOwnershipMismatch, slotID, rec.Labels[LabelComposableSlotGen], genStr)
	}

	previewTag := randomMuxTag()
	argv := []string{
		SlotShimContainerTargetPath,
		"port-mux",
		"--allow-ports", strings.Join(portTokens, ","),
		"--slot-gen", genStr,
		"--max-conns", strconv.Itoa(maxConns),
	}
	cliArgs := buildExecCLIArgs(execCLIOptions{
		Interactive: true,
		Env:         []string{"SANDBOX_PREVIEW_TAG=" + previewTag},
		TargetID:    rec.Name,
		Argv:        argv,
	})
	return d.openMuxStream(ctx, rec.Name, cliArgs, previewForceKillScript, previewTag, "port-mux")
}

func (d *Driver) openMuxStream(
	ctx context.Context,
	targetName string,
	cliArgs []string,
	killScript, tag, mode string,
) (io.ReadWriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sessCtx, sessCancel := context.WithCancel(context.Background())
	stopDial := context.AfterFunc(ctx, sessCancel)
	sub, err := startInteractiveViaRunner(sessCtx, d.cli.runner, cliArgs...)
	if !stopDial() {
		if sub != nil {
			_ = sub.Close()
		}
		sessCancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, fmt.Errorf("start slot %s shim: %w", mode, err)
		}
		return nil, context.Canceled
	}
	if err != nil {
		sessCancel()
		return nil, fmt.Errorf("start slot %s shim: %w", mode, err)
	}
	// Drain stderr asynchronously so shim diagnostics never block or pollute
	// binary mux frames carried over stdout.
	go func() {
		if stderr := sub.Stderr(); stderr != nil {
			_, _ = io.Copy(io.Discard, stderr)
		}
	}()

	forceKillFn := func() {
		kCtx, cancel := context.WithTimeout(context.Background(), execForceKillTimeout)
		defer cancel()
		args := buildExecCLIArgs(execCLIOptions{
			Interactive: false,
			TargetID:    targetName,
			Argv:        []string{"/bin/sh", "-c", killScript, "--", tag},
		})
		_, _ = d.cli.runner.Run(kCtx, nil, io.Discard, io.Discard, args...)
	}

	return &slotMuxExecStream{
		sub:         sub,
		sessCancel:  sessCancel,
		forceKillFn: forceKillFn,
	}, nil
}
