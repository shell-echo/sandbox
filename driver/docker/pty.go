package docker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

const (
	defaultPTYCols         = uint(80)
	defaultPTYRows         = uint(24)
	minPTYCols             = uint(20)
	maxPTYCols             = uint(500)
	minPTYRows             = uint(5)
	maxPTYRows             = uint(200)
	defaultPTYWriteTimeout = 2 * time.Second
)

// ErrSlotPTYUnsupported indicates the active Docker engine implementation does
// not support interactive TTY exec streams.
var ErrSlotPTYUnsupported = errors.New("slot interactive PTY is not supported by the active runtime")

// SlotPTYOptions configures an interactive TTY shell inside a running slot.
type SlotPTYOptions struct {
	Command []string
	Cwd     string
	Env     []string
	Cols    uint
	Rows    uint
}

// SlotPTYProcess represents a live container PTY stream attached to a running
// composable slot.
type SlotPTYProcess interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(ctx context.Context, cols, rows uint) error
	Close() error
}

type ptyExecEngine interface {
	openPTY(ctx context.Context, containerID, user string, opts SlotPTYOptions) (SlotPTYProcess, error)
}

func normalizeSlotPTYOptions(opts SlotPTYOptions) (SlotPTYOptions, error) {
	out := opts
	if len(out.Command) == 0 {
		out.Command = []string{"/bin/sh"}
	} else {
		cmdCopy := make([]string, len(out.Command))
		for i, part := range out.Command {
			if strings.ContainsRune(part, 0) || (i == 0 && strings.TrimSpace(part) == "") {
				return SlotPTYOptions{}, fmt.Errorf("%w: invalid PTY command", instance.ErrInvalidSpec)
			}
			cmdCopy[i] = part
		}
		out.Command = cmdCopy
	}
	if out.Cols == 0 {
		out.Cols = defaultPTYCols
	}
	if out.Rows == 0 {
		out.Rows = defaultPTYRows
	}
	if out.Cols < minPTYCols || out.Cols > maxPTYCols || out.Rows < minPTYRows || out.Rows > maxPTYRows {
		return SlotPTYOptions{}, fmt.Errorf("%w: PTY size %dx%d out of bounds (%d..%d x %d..%d)",
			instance.ErrInvalidSpec, out.Cols, out.Rows, minPTYCols, maxPTYCols, minPTYRows, maxPTYRows)
	}
	hasTerm := false
	envCopy := make([]string, 0, len(out.Env)+1)
	for _, kv := range out.Env {
		if strings.ContainsRune(kv, 0) || !strings.Contains(kv, "=") {
			return SlotPTYOptions{}, fmt.Errorf("%w: invalid PTY env entry", instance.ErrInvalidSpec)
		}
		if strings.HasPrefix(kv, "TERM=") {
			hasTerm = true
		}
		envCopy = append(envCopy, kv)
	}
	if !hasTerm {
		envCopy = append(envCopy, "TERM=xterm-256color")
	}
	out.Env = envCopy
	if strings.ContainsRune(out.Cwd, 0) {
		return SlotPTYOptions{}, fmt.Errorf("%w: invalid PTY working directory", instance.ErrInvalidSpec)
	}
	return out, nil
}

// OpenComposableSlotPTY opens a real interactive Linux PTY directly inside the
// running, owned composable slot container (never launching a second container
// and always running under the slot's configured non-root workload UID:GID).
func (d *Driver) OpenComposableSlotPTY(ctx context.Context, slotID, resourceKind string, opts SlotPTYOptions) (SlotPTYProcess, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return nil, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return nil, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	norm, err := normalizeSlotPTYOptions(opts)
	if err != nil {
		return nil, err
	}
	runner, ok := d.engine.(ptyExecEngine)
	if !ok {
		return nil, ErrSlotPTYUnsupported
	}
	info, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return nil, err
	}
	if !info.running {
		return nil, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	return runner.openPTY(ctx, info.id, "", norm)
}

type dockerPTYProcess struct {
	execID       string
	ptyTag       string
	attached     client.ExecAttachResult
	writeTimeout time.Duration
	resizeFn     func(ctx context.Context, execID string, cols, rows uint) error
	waitStopped  func(execID string, maxWait time.Duration) error
	forceKillFn  func(ptyTag string)
	stopWatch    func() bool
	writeMu      sync.Mutex
	closing      atomic.Bool
	closeOnce    sync.Once
	closeErr     error
}

func (p *dockerPTYProcess) Read(b []byte) (int, error) {
	return p.attached.Reader.Read(b)
}

func (p *dockerPTYProcess) Write(b []byte) (int, error) {
	if p.closing.Load() {
		return 0, io.ErrClosedPipe
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.closing.Load() || p.attached.Conn == nil {
		return 0, io.ErrClosedPipe
	}
	timeout := p.writeTimeout
	if timeout <= 0 {
		timeout = defaultPTYWriteTimeout
	}
	_ = p.attached.Conn.SetWriteDeadline(time.Now().Add(timeout))
	n, err := p.attached.Conn.Write(b)
	_ = p.attached.Conn.SetWriteDeadline(time.Time{})
	return n, err
}

func (p *dockerPTYProcess) Resize(ctx context.Context, cols, rows uint) error {
	if cols < minPTYCols || cols > maxPTYCols || rows < minPTYRows || rows > maxPTYRows {
		return fmt.Errorf("%w: PTY size %dx%d out of bounds", instance.ErrInvalidSpec, cols, rows)
	}
	if p.resizeFn == nil {
		return ErrSlotPTYUnsupported
	}
	return p.resizeFn(ctx, p.execID, cols, rows)
}

func (p *dockerPTYProcess) Close() error {
	p.closeOnce.Do(func() {
		p.closing.Store(true)
		if p.stopWatch != nil {
			p.stopWatch()
		}
		// Fast path: nudge an idle shell with Ctrl-C + Ctrl-D (EOT) only when
		// no concurrent Write is blocked on the attach connection; otherwise
		// fall straight through to closing the hijacked connection so Close()
		// immediately interrupts any wedged Write without deadlocking.
		if p.attached.Conn != nil && p.writeMu.TryLock() {
			_ = p.attached.Conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			_, _ = p.attached.Conn.Write([]byte{0x03, 0x04})
			p.writeMu.Unlock()
		}
		_ = p.attached.CloseWrite()
		p.attached.Close()
		if p.waitStopped != nil && p.execID != "" {
			// Fast path: give the shell a brief window to exit cleanly on EOT/HUP.
			_ = p.waitStopped(p.execID, 150*time.Millisecond)
		}
		// Always sweep any remaining processes carrying this PTY's unique
		// SANDBOX_PTY_TAG (including orphaned foreground/background children
		// such as `sleep 60` that can outlive `/bin/sh` after HUP/EOF). When no
		// matching process exists the helper exits immediately without sleeping.
		if p.forceKillFn != nil && p.ptyTag != "" {
			p.forceKillFn(p.ptyTag)
		}
		if p.waitStopped != nil && p.execID != "" {
			p.closeErr = p.waitStopped(p.execID, 1500*time.Millisecond)
		}
	})
	return p.closeErr
}

func randomPTYTag() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("pty-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}

// ptyForceKillScript terminates every process inside the container whose
// /proc/<pid>/environ contains SANDBOX_PTY_TAG=<tag> (excluding our own kill
// helper), sending HUP/TERM first and KILL fallback so revoked PTY sessions
// leave zero lingering processes even when running foreground commands.
const ptyForceKillScript = `tag="SANDBOX_PTY_TAG=$1"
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
kill -HUP $pids 2>/dev/null || true
kill -TERM $pids 2>/dev/null || true
sleep 0.1 2>/dev/null || sleep 1
kill -KILL $pids 2>/dev/null || true
for _ in 1 2 3 4 5; do
  alive=""
  for p in $pids; do
    kill -0 "$p" 2>/dev/null && alive=1
  done
  [ -z "$alive" ] && exit 0
  sleep 0.05 2>/dev/null || break
done`

func (e *mobyEngine) openPTY(ctx context.Context, containerID, user string, opts SlotPTYOptions) (SlotPTYProcess, error) {
	size := client.ConsoleSize{Height: opts.Rows, Width: opts.Cols}
	ptyTag := randomPTYTag()
	env := make([]string, 0, len(opts.Env)+1)
	env = append(env, opts.Env...)
	env = append(env, "SANDBOX_PTY_TAG="+ptyTag)

	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		TTY:          true,
		ConsoleSize:  size,
		User:         user,
		WorkingDir:   opts.Cwd,
		Env:          env,
		Cmd:          opts.Command,
	})
	if err != nil {
		return nil, fmt.Errorf("create docker PTY exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{
		TTY:         true,
		ConsoleSize: size,
	})
	if err != nil {
		return nil, fmt.Errorf("attach docker PTY exec: %w", err)
	}
	proc := &dockerPTYProcess{
		execID:   created.ID,
		ptyTag:   ptyTag,
		attached: attached,
		resizeFn: func(rCtx context.Context, execID string, cols, rows uint) error {
			_, rErr := e.client.ExecResize(rCtx, execID, client.ExecResizeOptions{
				Height: rows,
				Width:  cols,
			})
			return rErr
		},
		waitStopped: e.waitExecStopped,
		forceKillFn: func(tag string) {
			kCtx, kCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer kCancel()
			_, _, _, _ = e.execBinary(kCtx, containerID, user, []string{"/bin/sh", "-c", ptyForceKillScript, "--", tag}, nil, 4096, 4096)
		},
	}
	proc.stopWatch = context.AfterFunc(ctx, func() {
		_ = proc.Close()
	})
	return proc, nil
}
