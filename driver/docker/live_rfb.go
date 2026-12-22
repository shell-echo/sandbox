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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

const (
	defaultRFBPort         = 5900
	minRFBPort             = 5900
	maxRFBPort             = 5999
	defaultRFBWriteTimeout = 2 * time.Second
)

// ErrSlotRFBUnsupported indicates the active Docker engine does not support
// interactive exec streams required for zero-port RFB bridging.
var ErrSlotRFBUnsupported = errors.New("slot RFB live streaming is not supported by the active runtime")

// SlotRFBOptions configures a zero-port bidirectional RFB bridge to the running
// slot's local TigerVNC (Xvnc) listener.
type SlotRFBOptions struct {
	Display string
	Port    int
	Socket  string
}

var validRFBSocketPathPattern = regexp.MustCompile(`^/(tmp|run)/[A-Za-z0-9._/-]{1,128}$`)

func normalizeSlotRFBOptions(opts SlotRFBOptions) (SlotRFBOptions, error) {
	out := opts
	out.Display = strings.TrimSpace(out.Display)
	if out.Display == "" {
		out.Display = ":99"
	} else if !validX11DisplayPattern.MatchString(out.Display) {
		return SlotRFBOptions{}, fmt.Errorf("%w: invalid X11 display %q", instance.ErrInvalidSpec, out.Display)
	}

	out.Socket = strings.TrimSpace(out.Socket)
	if out.Socket != "" {
		clean := path.Clean(out.Socket)
		if clean != out.Socket || strings.Contains(out.Socket, "..") || !validRFBSocketPathPattern.MatchString(out.Socket) {
			return SlotRFBOptions{}, fmt.Errorf("%w: invalid RFB unix socket path %q", instance.ErrInvalidSpec, out.Socket)
		}
		return out, nil
	}

	if out.Port == 0 {
		out.Port = defaultRFBPort
	}
	if out.Port < minRFBPort || out.Port > maxRFBPort {
		return SlotRFBOptions{}, fmt.Errorf("%w: RFB port %d out of allowed range (%d..%d)",
			instance.ErrInvalidSpec, out.Port, minRFBPort, maxRFBPort)
	}
	return out, nil
}

func randomRFBTag() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("rfb-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}

// rfbForceKillScript sweeps any lingering socat forwarder carrying this
// stream's unique SANDBOX_RFB_TAG inside the target container.
const rfbForceKillScript = `tag="SANDBOX_RFB_TAG=$1"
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

type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

type slotRFBExecStream struct {
	proc         instance.InteractiveExecProcess
	writeTimeout time.Duration
	forceKillFn  func()
	writeMu      sync.Mutex
	closing      atomic.Bool
	closeOnce    sync.Once
	closeErr     error
}

func (s *slotRFBExecStream) Read(p []byte) (int, error) {
	return s.proc.Stdout().Read(p)
}

func (s *slotRFBExecStream) Write(p []byte) (int, error) {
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
		timeout = defaultRFBWriteTimeout
	}
	if dl, ok := stdin.(writeDeadliner); ok {
		_ = dl.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = dl.SetWriteDeadline(time.Time{}) }()
	}
	return stdin.Write(p)
}

// SetWriteDeadline optionally bounds subsequent Write calls (used by the RFB
// gateway when flushing synthetic key/button releases during control handover).
func (s *slotRFBExecStream) SetWriteDeadline(t time.Time) error {
	stdin := s.proc.Stdin()
	if dl, ok := stdin.(writeDeadliner); ok {
		return dl.SetWriteDeadline(t)
	}
	return nil
}

func (s *slotRFBExecStream) Close() error {
	s.closeOnce.Do(func() {
		s.closing.Store(true)
		s.closeErr = s.proc.Close()
		if s.forceKillFn != nil {
			s.forceKillFn()
		}
	})
	return s.closeErr
}

// OpenComposableSlotRFB opens a zero-port bidirectional RFB stream directly to
// the running slot's container-local Xvnc listener (TCP4:127.0.0.1:<port> or
// validated UDS) using fixed-argv socat over Docker ExecAttach. Closing the
// returned stream immediately terminates the forwarder and sweeps any lingering
// process matching this stream's unique SANDBOX_RFB_TAG.
func (d *Driver) OpenComposableSlotRFB(
	ctx context.Context,
	slotID, resourceKind string,
	opts SlotRFBOptions,
) (io.ReadWriteCloser, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return nil, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return nil, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	norm, err := normalizeSlotRFBOptions(opts)
	if err != nil {
		return nil, err
	}
	runner, ok := d.engine.(directInteractiveExecEngine)
	if !ok {
		return nil, ErrSlotRFBUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, err
	}
	if !info.running {
		return nil, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}

	target := fmt.Sprintf("TCP4:127.0.0.1:%d", norm.Port)
	if norm.Socket != "" {
		target = "UNIX-CONNECT:" + norm.Socket
	}
	rfbTag := randomRFBTag()
	// Run socat directly with fixed argv (zero shell interpolation) so
	// closing the host attach pipe sends immediate stdin EOF and exits socat.
	cmd := []string{"/usr/bin/socat", "STDIO", target}
	env := []string{
		"DISPLAY=" + norm.Display,
		"SANDBOX_RFB_TAG=" + rfbTag,
	}
	proc, err := runner.startDirectInteractiveExec(ctx, info.id, "", cmd, env)
	if err != nil {
		return nil, fmt.Errorf("start slot RFB bridge: %w", err)
	}
	// Drain stderr asynchronously so socat diagnostics never block pipe writes.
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
				"/bin/sh", "-c", rfbForceKillScript, "--", rfbTag,
			}, nil, 4096, 4096)
		}
	}

	return &slotRFBExecStream{
		proc:         proc,
		writeTimeout: defaultRFBWriteTimeout,
		forceKillFn:  forceKillFn,
	}, nil
}
