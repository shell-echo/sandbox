package execbroker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// oomAdjustWrapperScript raises oom_score_adj best-effort on Linux containers
// and exec-replaces the wrapper shell in-place with /bin/sh -c "$1" so the
// subprocess preserves its process group leader PID (pgid == child.Pid) and
// exit status (including 128+signal).
const oomAdjustWrapperScript = `[ -w /proc/self/oom_score_adj ] && printf 100 > /proc/self/oom_score_adj 2>/dev/null || true
exec /bin/sh -c "$1"`

// ServerConfig configures an in-container exec-broker RPC server.
type ServerConfig struct {
	MaxConcurrent int
	CancelGrace   time.Duration
	Shell         string
}

func (c ServerConfig) normalized() ServerConfig {
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = DefaultMaxConcurrent
	}
	if c.MaxConcurrent > HardMaxConcurrent {
		c.MaxConcurrent = HardMaxConcurrent
	}
	if c.CancelGrace <= 0 {
		c.CancelGrace = DefaultCancelGrace
	}
	if strings.TrimSpace(c.Shell) == "" {
		c.Shell = "/bin/sh"
	}
	return c
}

type activeCommand struct {
	cancel   context.CancelFunc
	canceled *atomic.Bool
}

// Server serves multiplexed exec / exec_stream / cancel / ping RPC requests
// over an io.ReadWriteCloser (typically stdin/stdout of sandbox-exec-broker).
type Server struct {
	rw  io.ReadWriteCloser
	cfg ServerConfig

	writeMu sync.Mutex

	mu     sync.Mutex
	active map[uint32]activeCommand

	sem chan struct{}
	wg  sync.WaitGroup
}

// NewServer constructs a new exec-broker Server attached to rw.
func NewServer(rw io.ReadWriteCloser, cfg ServerConfig) *Server {
	norm := cfg.normalized()
	return &Server{
		rw:     rw,
		cfg:    norm,
		active: make(map[uint32]activeCommand),
		sem:    make(chan struct{}, norm.MaxConcurrent),
	}
}

// Serve reads and dispatches RPC frames until rw reaches EOF/error or ctx is
// canceled. On exit, all running subprocess groups are terminated and reaped
// before Serve returns.
func (s *Server) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	serveCtx, serveCancel := context.WithCancel(ctx)
	defer func() {
		serveCancel()
		s.cancelAll()
		s.wg.Wait()
	}()

	stopClose := context.AfterFunc(serveCtx, func() {
		_ = s.rw.Close()
	})
	defer stopClose()

	reader := bufio.NewReaderSize(s.rw, 32<<10)
	for {
		frame, err := ReadFrame(reader)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || serveCtx.Err() != nil {
				return serveCtx.Err()
			}
			return err
		}
		if err := s.dispatch(serveCtx, frame); err != nil {
			if serveCtx.Err() != nil {
				return serveCtx.Err()
			}
			return err
		}
	}
}

func (s *Server) writeFrame(f Frame) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return WriteFrame(s.rw, f)
}

func (s *Server) sendError(reqID uint32, code, msg string) {
	f, err := marshalJSONFrame(FrameError, reqID, ErrorPayload{
		Code:    code,
		Message: msg,
	})
	if err != nil {
		return
	}
	_ = s.writeFrame(f)
}

func (s *Server) dispatch(serveCtx context.Context, frame Frame) error {
	switch frame.Type {
	case FramePing:
		return s.writeFrame(Frame{
			Type:  FramePong,
			ReqID: frame.ReqID,
		})
	case FrameCancel:
		s.cancelRequest(frame.ReqID)
		return nil
	case FrameExec, FrameExecStream:
		var req ExecRequest
		if err := json.Unmarshal(frame.Payload, &req); err != nil {
			s.sendError(frame.ReqID, "invalid_request", "malformed exec request payload")
			return nil
		}
		if err := req.Validate(); err != nil {
			s.sendError(frame.ReqID, "invalid_request", err.Error())
			return nil
		}
		select {
		case s.sem <- struct{}{}:
		default:
			s.sendError(frame.ReqID, "too_many_inflight", ErrTooManyInflight.Error())
			return nil
		}
		streaming := frame.Type == FrameExecStream
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			s.handleExec(serveCtx, frame.ReqID, req, streaming)
		}()
		return nil
	default:
		s.sendError(frame.ReqID, "unsupported_frame", fmt.Sprintf("unsupported frame type %d", frame.Type))
		return nil
	}
}

func (s *Server) registerActive(reqID uint32, entry activeCommand) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.active[reqID]; exists {
		return false
	}
	s.active[reqID] = entry
	return true
}

func (s *Server) unregisterActive(reqID uint32) {
	s.mu.Lock()
	delete(s.active, reqID)
	s.mu.Unlock()
}

func (s *Server) cancelRequest(reqID uint32) {
	s.mu.Lock()
	entry, ok := s.active[reqID]
	s.mu.Unlock()
	if ok {
		entry.canceled.Store(true)
		entry.cancel()
	}
}

func (s *Server) cancelAll() {
	s.mu.Lock()
	entries := make([]activeCommand, 0, len(s.active))
	for _, entry := range s.active {
		entries = append(entries, entry)
	}
	s.mu.Unlock()
	for _, entry := range entries {
		entry.canceled.Store(true)
		entry.cancel()
	}
}

func (s *Server) handleExec(serveCtx context.Context, reqID uint32, req ExecRequest, streaming bool) {
	var (
		execCtx context.Context
		cancel  context.CancelFunc
	)
	if req.TimeoutMillis > 0 {
		execCtx, cancel = context.WithTimeout(serveCtx, time.Duration(req.TimeoutMillis)*time.Millisecond)
	} else {
		execCtx, cancel = context.WithCancel(serveCtx)
	}
	var explicitCancel atomic.Bool
	if !s.registerActive(reqID, activeCommand{cancel: cancel, canceled: &explicitCancel}) {
		cancel()
		s.sendError(reqID, "duplicate_req_id", "request ID already in flight")
		return
	}
	defer func() {
		s.unregisterActive(reqID)
		cancel()
	}()

	cmd := exec.Command(s.cfg.Shell, "-c", oomAdjustWrapperScript, "--", req.Command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Never inherit the broker's stdin RPC stream; Go maps nil Stdin to /dev/null.
	cmd.Stdin = nil
	if req.Cwd != "" {
		cmd.Dir = req.Cwd
	}
	cmd.Env = mergeEnv(os.Environ(), req.Env)
	// Prevent Wait() from blocking indefinitely if a detached grandchild escaped
	// the process group and inherited a pipe FD.
	cmd.WaitDelay = 500 * time.Millisecond

	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputBytes
	}
	if maxOut > HardMaxOutputBytes {
		maxOut = HardMaxOutputBytes
	}
	if !streaming && maxOut > maxNonStreamCaptureBytes {
		maxOut = maxNonStreamCaptureBytes
	}

	var (
		stdoutBuf *boundedCapture
		stderrBuf *boundedCapture
	)
	if streaming {
		cmd.Stdout = &streamChunkWriter{
			send: func(chunk []byte) error {
				return s.writeFrame(Frame{
					Type:    FrameStdout,
					ReqID:   reqID,
					Payload: chunk,
				})
			},
		}
		cmd.Stderr = &streamChunkWriter{
			send: func(chunk []byte) error {
				return s.writeFrame(Frame{
					Type:    FrameStderr,
					ReqID:   reqID,
					Payload: chunk,
				})
			},
		}
	} else {
		stdoutBuf = &boundedCapture{max: maxOut}
		stderrBuf = &boundedCapture{max: maxOut}
		cmd.Stdout = stdoutBuf
		cmd.Stderr = stderrBuf
	}

	if err := cmd.Start(); err != nil {
		s.sendError(reqID, "start_failed", fmt.Sprintf("start command: %v", err))
		return
	}

	pgid := cmd.Process.Pid
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-execCtx.Done():
		// Avoid signaling a process group if cmd.Wait() already reaped the child.
		select {
		case waitErr = <-waitCh:
		default:
			// Terminate the entire subprocess group cleanly (SIGTERM -> grace -> SIGKILL).
			_ = signalProcessGroup(pgid, syscall.SIGTERM)
			timer := time.NewTimer(s.cfg.CancelGrace)
			select {
			case waitErr = <-waitCh:
				timer.Stop()
			case <-timer.C:
				_ = signalProcessGroup(pgid, syscall.SIGKILL)
				waitErr = <-waitCh
			}
		}
	}

	resp := ExecResponse{
		ExitCode: exitCodeFromWaitErr(waitErr),
	}
	if !streaming {
		resp.Stdout = append([]byte(nil), stdoutBuf.buf.Bytes()...)
		resp.Stderr = append([]byte(nil), stderrBuf.buf.Bytes()...)
		resp.StdoutTruncated = stdoutBuf.truncated
		resp.StderrTruncated = stderrBuf.truncated
	}
	switch {
	case errors.Is(execCtx.Err(), context.DeadlineExceeded) && !explicitCancel.Load():
		resp.TimedOut = true
	case explicitCancel.Load() || errors.Is(execCtx.Err(), context.Canceled):
		resp.Canceled = true
	}

	// Keep buffered ExecResponse within MaxFramePayloadBytes if a caller asked
	// for a large capture cap; streaming mode has no such ceiling.
	frame, err := marshalJSONFrame(FrameExecResult, reqID, resp)
	if err != nil {
		// Trim buffered outputs proportionally if JSON overhead pushed over frame limit.
		if !streaming {
			maxRaw := (MaxFramePayloadBytes - 1024) / 3 // base64 expands ~4/3x inside JSON
			if len(resp.Stdout) > maxRaw {
				resp.Stdout = resp.Stdout[:maxRaw]
				resp.StdoutTruncated = true
			}
			if len(resp.Stderr) > maxRaw {
				resp.Stderr = resp.Stderr[:maxRaw]
				resp.StderrTruncated = true
			}
			frame, err = marshalJSONFrame(FrameExecResult, reqID, resp)
		}
		if err != nil {
			s.sendError(reqID, "encode_result", err.Error())
			return
		}
	}
	_ = s.writeFrame(frame)
}

func exitCodeFromWaitErr(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				return 128 + int(status.Signal())
			}
			return status.ExitStatus()
		}
		return exitErr.ExitCode()
	}
	return -1
}

// mergeEnv overlays override entries onto base, replacing existing keys while
// preserving deterministic order.
func mergeEnv(base, override []string) []string {
	if len(override) == 0 {
		return append([]string(nil), base...)
	}
	overrideKeys := make(map[string]struct{}, len(override))
	for _, kv := range override {
		if k, _, ok := strings.Cut(kv, "="); ok && k != "" {
			overrideKeys[k] = struct{}{}
		}
	}
	out := make([]string, 0, len(base)+len(override))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, replaced := overrideKeys[k]; replaced {
				continue
			}
		}
		out = append(out, kv)
	}
	out = append(out, override...)
	return out
}

// maxNonStreamCaptureBytes bounds buffered non-streaming capture per stream so
// peak RAM matches the single-frame MaxFramePayloadBytes wire ceiling (base64
// expands raw bytes by ~4/3x inside JSON; reserve 2 KiB for frame metadata).
const maxNonStreamCaptureBytes = (MaxFramePayloadBytes - 2048) * 3 / 4

func isSafeProcessGroupTarget(pgid, selfPID, selfPGID int) bool {
	if pgid <= 0 {
		return false
	}
	if pgid == selfPID {
		return false
	}
	if selfPGID > 0 && pgid == selfPGID {
		return false
	}
	return true
}

func signalProcessGroup(pgid int, sig syscall.Signal) error {
	if !isSafeProcessGroupTarget(pgid, os.Getpid(), syscall.Getpgrp()) {
		return nil
	}
	return syscall.Kill(-pgid, sig)
}

type boundedCapture struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (b *boundedCapture) Write(p []byte) (int, error) {
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
			b.truncated = true
		} else {
			_, _ = b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

type streamChunkWriter struct {
	send func([]byte) error
}

func (w *streamChunkWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		n := len(p)
		if n > StreamChunkBytes {
			n = StreamChunkBytes
		}
		chunk := make([]byte, n)
		copy(chunk, p[:n])
		if err := w.send(chunk); err != nil {
			return total - len(p), err
		}
		p = p[n:]
	}
	return total, nil
}
