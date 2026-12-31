package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/driver/internal/posixio"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/execbroker"
)

const (
	sandboxExecTagEnvKey     = posixio.SandboxExecTagEnvKey
	execForceKillTimeout     = 2 * time.Second
	defaultExecBrokerIdleTTL = 2 * time.Minute
	execBrokerPingTimeout    = 2 * time.Second

	// Thin aliases over driver/internal/posixio so all Docker helpers share the
	// single audited process-hygiene kernel across runtimes.
	execOOMAdjustWrapperScript = posixio.ExecOOMAdjustWrapperScript
	execForceKillScript        = posixio.ExecForceKillScript
	binaryExecWatchdogScript   = posixio.BinaryExecWatchdogScript
)

func randomExecTag() string {
	return posixio.RandomExecTag()
}

func appendExecTagEnv(base []string, tag string) []string {
	return posixio.AppendExecTagEnv(base, tag)
}

type execEngine interface {
	exec(ctx context.Context, containerID string, user string, req instance.ExecRequest) (instance.ExecResult, error)
}

type streamExecEngine interface {
	execStream(ctx context.Context, containerID string, user string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error)
}

type interactiveExecEngine interface {
	startInteractiveExec(ctx context.Context, containerID string, user string, req instance.ExecRequest) (instance.InteractiveExecProcess, error)
}

type binaryExecEngine interface {
	execBinary(ctx context.Context, containerID, user string, cmd, env []string, maxStdoutBytes, maxStderrBytes int) ([]byte, []byte, int, error)
}

type directInteractiveExecEngine interface {
	startDirectInteractiveExec(ctx context.Context, containerID, user string, cmd, env []string) (instance.InteractiveExecProcess, error)
}

type execTagReaperEngine interface {
	forceKillExecTag(containerID, user, tag string)
}

type strictLimitBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *strictLimitBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.max {
		return 0, ErrFrameTooLarge
	}
	return b.buf.Write(p)
}

// --- Optional zero-intrusion per-container exec-broker pool ---

type brokerExecStream struct {
	proc        instance.InteractiveExecProcess
	sessCancel  context.CancelFunc
	forceKillFn func()
	writeMu     sync.Mutex
	closing     atomic.Bool
	closeOnce   sync.Once
	closeErr    error
}

func (s *brokerExecStream) Read(p []byte) (int, error) {
	return s.proc.Stdout().Read(p)
}

func (s *brokerExecStream) Write(p []byte) (int, error) {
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
	return stdin.Write(p)
}

func (s *brokerExecStream) Close() error {
	s.closeOnce.Do(func() {
		s.closing.Store(true)
		if s.sessCancel != nil {
			s.sessCancel()
		}
		s.closeErr = s.proc.Close()
		if s.closeErr != nil && s.forceKillFn != nil {
			s.forceKillFn()
		}
	})
	return s.closeErr
}

type brokerSession struct {
	client    *execbroker.Client
	inFlight  int
	idleTimer *time.Timer
}

func (s *brokerSession) close() {
	if s == nil {
		return
	}
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	if s.client != nil {
		_ = s.client.Close()
	}
}

type execBrokerPool struct {
	idleTTL time.Duration

	mu        sync.Mutex
	closed    bool
	sessions  map[string]*brokerSession
	launching map[string]chan struct{}
}

func newExecBrokerPool(idleTTL time.Duration) *execBrokerPool {
	if idleTTL <= 0 {
		idleTTL = defaultExecBrokerIdleTTL
	}
	return &execBrokerPool{
		idleTTL:   idleTTL,
		sessions:  make(map[string]*brokerSession),
		launching: make(map[string]chan struct{}),
	}
}

func brokerPoolKey(containerID, user string) string {
	return containerID + "\x00" + user
}

func (p *execBrokerPool) acquire(
	ctx context.Context,
	key string,
	launch func(context.Context) (*execbroker.Client, error),
) (*brokerSession, bool) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, false
		}
		if sess := p.sessions[key]; sess != nil {
			if sess.client.Alive() {
				if sess.idleTimer != nil {
					sess.idleTimer.Stop()
					sess.idleTimer = nil
				}
				sess.inFlight++
				p.mu.Unlock()
				return sess, true
			}
			delete(p.sessions, key)
			p.mu.Unlock()
			sess.close()
			continue
		}
		if waitCh := p.launching[key]; waitCh != nil {
			p.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, false
			}
		}
		waitCh := make(chan struct{})
		p.launching[key] = waitCh
		p.mu.Unlock()

		cli, err := launch(ctx)

		p.mu.Lock()
		delete(p.launching, key)
		close(waitCh)
		if err != nil || cli == nil {
			p.mu.Unlock()
			return nil, false
		}
		if p.closed {
			p.mu.Unlock()
			_ = cli.Close()
			return nil, false
		}
		sess := &brokerSession{
			client:   cli,
			inFlight: 1,
		}
		p.sessions[key] = sess
		p.mu.Unlock()
		return sess, true
	}
}

func (p *execBrokerPool) release(key string, sess *brokerSession) {
	p.mu.Lock()
	if sess.inFlight > 0 {
		sess.inFlight--
	}
	if !p.closed && p.sessions[key] == sess {
		if !sess.client.Alive() {
			delete(p.sessions, key)
			p.mu.Unlock()
			sess.close()
			return
		}
		if sess.inFlight == 0 && p.idleTTL > 0 {
			if sess.idleTimer != nil {
				sess.idleTimer.Stop()
			}
			sess.idleTimer = time.AfterFunc(p.idleTTL, func() {
				p.evictIfIdle(key, sess)
			})
		}
	}
	p.mu.Unlock()
}

func (p *execBrokerPool) evictIfIdle(key string, sess *brokerSession) {
	p.mu.Lock()
	if p.sessions[key] == sess && sess.inFlight == 0 {
		delete(p.sessions, key)
		sess.idleTimer = nil
		p.mu.Unlock()
		sess.close()
		return
	}
	p.mu.Unlock()
}

func (p *execBrokerPool) evictSession(key string, sess *brokerSession) {
	p.mu.Lock()
	if p.sessions[key] == sess {
		delete(p.sessions, key)
		if sess.idleTimer != nil {
			sess.idleTimer.Stop()
			sess.idleTimer = nil
		}
	}
	p.mu.Unlock()
	sess.close()
}

func (p *execBrokerPool) evictContainer(containerID string) {
	if containerID == "" {
		return
	}
	prefix := containerID + "\x00"
	p.mu.Lock()
	var evicted []*brokerSession
	for k, sess := range p.sessions {
		if strings.HasPrefix(k, prefix) {
			delete(p.sessions, k)
			if sess.idleTimer != nil {
				sess.idleTimer.Stop()
				sess.idleTimer = nil
			}
			evicted = append(evicted, sess)
		}
	}
	p.mu.Unlock()
	for _, sess := range evicted {
		sess.close()
	}
}

func (p *execBrokerPool) close() {
	p.mu.Lock()
	p.closed = true
	evicted := make([]*brokerSession, 0, len(p.sessions))
	for k, sess := range p.sessions {
		delete(p.sessions, k)
		if sess.idleTimer != nil {
			sess.idleTimer.Stop()
			sess.idleTimer = nil
		}
		evicted = append(evicted, sess)
	}
	p.mu.Unlock()
	for _, sess := range evicted {
		sess.close()
	}
}

func hasExecBrokerMount(mounts []containerMount) bool {
	for _, m := range mounts {
		if m.destination == ExecBrokerContainerTargetPath && m.kind == instance.WorkspaceMountBind && !m.rw {
			return true
		}
	}
	return false
}

func (d *Driver) launchExecBrokerClient(ctx context.Context, containerID, user string) (*execbroker.Client, error) {
	directRunner, ok := d.engine.(directInteractiveExecEngine)
	if !ok {
		return nil, errors.New("engine does not support direct interactive exec")
	}
	brokerTag := randomExecTag()
	cmd := []string{ExecBrokerContainerTargetPath}
	env := []string{sandboxExecTagEnvKey + "=" + brokerTag}

	sessCtx, sessCancel := context.WithCancel(context.Background())
	stopDial := context.AfterFunc(ctx, sessCancel)
	proc, err := directRunner.startDirectInteractiveExec(sessCtx, containerID, user, cmd, env)
	if !stopDial() {
		if proc != nil {
			_ = proc.Close()
		}
		sessCancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	if err != nil {
		sessCancel()
		return nil, err
	}
	// Drain broker stderr so diagnostic messages never stall pipe writes or
	// corrupt length-prefixed binary frames on stdout.
	go func() {
		if stderr := proc.Stderr(); stderr != nil {
			_, _ = io.Copy(io.Discard, stderr)
		}
	}()

	var forceKillFn func()
	if reaper, ok := d.engine.(execTagReaperEngine); ok {
		forceKillFn = func() {
			reaper.forceKillExecTag(containerID, user, brokerTag)
		}
	}

	stream := &brokerExecStream{
		proc:        proc,
		sessCancel:  sessCancel,
		forceKillFn: forceKillFn,
	}
	cli := execbroker.NewClient(stream)
	pingCtx, cancel := context.WithTimeout(ctx, execBrokerPingTimeout)
	err = cli.Ping(pingCtx)
	cancel()
	if err != nil {
		_ = cli.Close()
		return nil, err
	}
	return cli, nil
}

func (d *Driver) tryExecViaBroker(
	ctx context.Context,
	info containerInfo,
	user string,
	req instance.ExecRequest,
) (instance.ExecResult, error, bool) {
	if d.brokerPool == nil || !hasExecBrokerMount(info.mounts) {
		return instance.ExecResult{}, nil, false
	}
	key := brokerPoolKey(info.id, user)
	sess, ok := d.brokerPool.acquire(ctx, key, func(launchCtx context.Context) (*execbroker.Client, error) {
		return d.launchExecBrokerClient(launchCtx, info.id, user)
	})
	if !ok {
		if ctx.Err() != nil {
			return instance.ExecResult{}, ctx.Err(), true
		}
		return instance.ExecResult{}, nil, false
	}

	tag := randomExecTag()
	resp, err := sess.client.Exec(ctx, execbroker.ExecRequest{
		Command:        req.Command,
		Cwd:            req.Cwd,
		Env:            appendExecTagEnv(req.SortedEnv(), tag),
		MaxOutputBytes: instance.MaxExecOutputBytes,
	})
	if err != nil {
		if ctx.Err() != nil {
			alive := sess.client.Alive()
			d.brokerPool.release(key, sess)
			if !alive {
				if reaper, ok := d.engine.(execTagReaperEngine); ok {
					reaper.forceKillExecTag(info.id, user, tag)
				}
			}
			return instance.ExecResult{}, ctx.Err(), true
		}
		if errors.Is(err, execbroker.ErrClosed) {
			d.brokerPool.evictSession(key, sess)
			if reaper, ok := d.engine.(execTagReaperEngine); ok {
				reaper.forceKillExecTag(info.id, user, tag)
			}
			return instance.ExecResult{}, nil, false
		}
		d.brokerPool.release(key, sess)
		return instance.ExecResult{}, err, true
	}
	d.brokerPool.release(key, sess)
	return instance.ExecResult{
		Stdout:   string(resp.Stdout),
		Stderr:   string(resp.Stderr),
		ExitCode: resp.ExitCode,
	}, nil, true
}

type trackingWriter struct {
	dst     io.Writer
	emitted *atomic.Bool
}

func (w *trackingWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		w.emitted.Store(true)
	}
	return w.dst.Write(p)
}

func (d *Driver) tryExecStreamViaBroker(
	ctx context.Context,
	info containerInfo,
	user string,
	req instance.ExecRequest,
	stdout, stderr io.Writer,
) (int, error, bool) {
	if d.brokerPool == nil || !hasExecBrokerMount(info.mounts) {
		return 0, nil, false
	}
	key := brokerPoolKey(info.id, user)
	sess, ok := d.brokerPool.acquire(ctx, key, func(launchCtx context.Context) (*execbroker.Client, error) {
		return d.launchExecBrokerClient(launchCtx, info.id, user)
	})
	if !ok {
		if ctx.Err() != nil {
			return 0, ctx.Err(), true
		}
		return 0, nil, false
	}

	tag := randomExecTag()
	var emitted atomic.Bool
	resp, err := sess.client.ExecStream(
		ctx,
		execbroker.ExecRequest{
			Command: req.Command,
			Cwd:     req.Cwd,
			Env:     appendExecTagEnv(req.SortedEnv(), tag),
		},
		&trackingWriter{dst: stdout, emitted: &emitted},
		&trackingWriter{dst: stderr, emitted: &emitted},
	)
	if err != nil {
		if ctx.Err() != nil {
			alive := sess.client.Alive()
			d.brokerPool.release(key, sess)
			if !alive {
				if reaper, ok := d.engine.(execTagReaperEngine); ok {
					reaper.forceKillExecTag(info.id, user, tag)
				}
			}
			return 0, ctx.Err(), true
		}
		if errors.Is(err, execbroker.ErrClosed) {
			d.brokerPool.evictSession(key, sess)
			if reaper, ok := d.engine.(execTagReaperEngine); ok {
				reaper.forceKillExecTag(info.id, user, tag)
			}
			if !emitted.Load() {
				// Broken pipe before any output was emitted -> fall back cleanly
				// to standard docker exec.
				return 0, nil, false
			}
			return 0, err, true
		}
		d.brokerPool.release(key, sess)
		return 0, err, true
	}
	d.brokerPool.release(key, sess)
	return resp.ExitCode, nil, true
}

// Exec runs a bounded command inside a managed, running Docker container.
func (d *Driver) Exec(ctx context.Context, id string, req instance.ExecRequest) (instance.ExecResult, error) {
	if err := instance.ValidateID(id); err != nil {
		return instance.ExecResult{}, err
	}
	if err := req.Validate(); err != nil {
		return instance.ExecResult{}, err
	}
	runner, hasExec := d.engine.(execEngine)
	if !hasExec && d.brokerPool == nil {
		return instance.ExecResult{}, instance.ErrExecUnsupported
	}
	info, err := d.inspectOwned(ctx, id)
	if err != nil {
		return instance.ExecResult{}, err
	}
	if !info.running {
		return instance.ExecResult{}, fmt.Errorf("%w: docker container %q is not running", instance.ErrInvalidTransition, id)
	}
	if res, brokerErr, handled := d.tryExecViaBroker(ctx, info, d.options.User, req); handled {
		return res, brokerErr
	}
	if !hasExec {
		return instance.ExecResult{}, instance.ErrExecUnsupported
	}
	return runner.exec(ctx, info.id, d.options.User, req)
}

// ExecStream runs a bounded command inside a managed, running Docker container
// and streams demultiplexed stdout and stderr chunks directly to the supplied
// writers in real time.
func (d *Driver) ExecStream(ctx context.Context, id string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	if err := instance.ValidateID(id); err != nil {
		return 0, err
	}
	if err := req.Validate(); err != nil {
		return 0, err
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	runner, hasStream := d.engine.(streamExecEngine)
	if hasStream || d.brokerPool != nil {
		info, err := d.inspectOwned(ctx, id)
		if err != nil {
			return 0, err
		}
		if !info.running {
			return 0, fmt.Errorf("%w: docker container %q is not running", instance.ErrInvalidTransition, id)
		}
		if code, brokerErr, handled := d.tryExecStreamViaBroker(ctx, info, d.options.User, req, stdout, stderr); handled {
			return code, brokerErr
		}
		if hasStream {
			return runner.execStream(ctx, info.id, d.options.User, req, stdout, stderr)
		}
	}
	res, err := d.Exec(ctx, id, req)
	if err != nil {
		return 0, err
	}
	if res.Stdout != "" {
		_, _ = io.WriteString(stdout, res.Stdout)
	}
	if res.Stderr != "" {
		_, _ = io.WriteString(stderr, res.Stderr)
	}
	return res.ExitCode, nil
}

// StartInteractiveExec attaches a bidirectional stdin/stdout/stderr command
// inside a managed, running Docker container (used by stateful code interpreter
// kernels).
func (d *Driver) StartInteractiveExec(ctx context.Context, id string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	if err := instance.ValidateID(id); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	runner, ok := d.engine.(interactiveExecEngine)
	if !ok {
		return nil, instance.ErrCodeInterpreterUnsupported
	}
	info, err := d.inspectOwned(ctx, id)
	if err != nil {
		return nil, err
	}
	if !info.running {
		return nil, fmt.Errorf("%w: docker container %q is not running", instance.ErrInvalidTransition, id)
	}
	return runner.startInteractiveExec(ctx, info.id, d.options.User, req)
}

func (e *mobyEngine) exec(ctx context.Context, containerID, user string, req instance.ExecRequest) (instance.ExecResult, error) {
	stdout := posixio.NewBoundedBuffer(instance.MaxExecOutputBytes)
	stderr := posixio.NewBoundedBuffer(instance.MaxExecOutputBytes)
	exitCode, err := e.execStream(ctx, containerID, user, req, stdout, stderr)
	if err != nil {
		return instance.ExecResult{}, err
	}
	return instance.ExecResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
	}, nil
}

func (e *mobyEngine) execStream(ctx context.Context, containerID, user string, req instance.ExecRequest, stdout, stderr io.Writer) (int, error) {
	tag := randomExecTag()
	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdout: true,
		AttachStderr: true,
		User:         user,
		WorkingDir:   req.Cwd,
		Env:          appendExecTagEnv(req.SortedEnv(), tag),
		Cmd:          []string{"/bin/sh", "-c", execOOMAdjustWrapperScript, "--", req.Command},
	})
	if err != nil {
		return 0, fmt.Errorf("create docker exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		if ctx.Err() != nil {
			e.forceKillExecTag(containerID, user, tag)
		}
		return 0, fmt.Errorf("attach docker exec: %w", err)
	}
	defer attached.Close()

	copyDone := make(chan error, 1)
	go func() {
		_, copyErr := stdcopy.StdCopy(stdout, stderr, attached.Reader)
		copyDone <- copyErr
	}()

	select {
	case <-ctx.Done():
		attached.Close()
		// Bound drain wait so a wedged Docker daemon/attach stream never
		// blocks forceKillExecTag from reaping the container process tree.
		select {
		case <-copyDone:
		case <-time.After(500 * time.Millisecond):
		}
		e.forceKillExecTag(containerID, user, tag)
		_ = e.waitExecStopped(created.ID, 500*time.Millisecond)
		return 0, ctx.Err()
	case copyErr := <-copyDone:
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			return 0, fmt.Errorf("read docker exec output: %w", copyErr)
		}
	}

	inspectRes, err := e.client.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
	if err != nil {
		return 0, fmt.Errorf("inspect docker exec: %w", err)
	}
	return inspectRes.ExitCode, nil
}

func (e *mobyEngine) forceKillExecTag(containerID, user, tag string) {
	if containerID == "" || tag == "" {
		return
	}
	killCtx, cancel := context.WithTimeout(context.Background(), execForceKillTimeout)
	defer cancel()
	created, err := e.client.ExecCreate(killCtx, containerID, client.ExecCreateOptions{
		User: user,
		Cmd:  []string{"/bin/sh", "-c", execForceKillScript, "--", tag},
	})
	if err != nil {
		return
	}
	if _, err := e.client.ExecStart(killCtx, created.ID, client.ExecStartOptions{Detach: false}); err != nil {
		return
	}
	_ = e.waitExecStopped(created.ID, 500*time.Millisecond)
}

type dockerInteractiveExec struct {
	execID      string
	attached    client.ExecAttachResult
	stdoutR     *io.PipeReader
	stderrR     *io.PipeReader
	copyDone    chan struct{}
	forceKill   func()
	waitStopped func(execID string, maxWait time.Duration) error
	watchMu     sync.Mutex
	stopWatch   func() bool
	closeOnce   sync.Once
	closeErr    error
}

func (p *dockerInteractiveExec) bindContext(ctx context.Context) {
	p.watchMu.Lock()
	p.stopWatch = context.AfterFunc(ctx, func() {
		_ = p.Close()
	})
	p.watchMu.Unlock()
}

func (p *dockerInteractiveExec) Stdin() io.WriteCloser { return p.attached.Conn }
func (p *dockerInteractiveExec) Stdout() io.Reader     { return p.stdoutR }
func (p *dockerInteractiveExec) Stderr() io.Reader     { return p.stderrR }

func (p *dockerInteractiveExec) Close() error {
	p.closeOnce.Do(func() {
		p.watchMu.Lock()
		stop := p.stopWatch
		p.watchMu.Unlock()
		if stop != nil {
			stop()
		}
		// Explicitly half-close stdin before closing the attach connection so
		// container helpers such as socat observe immediate EOF and exit cleanly.
		_ = p.attached.CloseWrite()
		p.attached.Close()
		_ = p.stdoutR.Close()
		_ = p.stderrR.Close()
		if p.copyDone != nil {
			select {
			case <-p.copyDone:
			case <-time.After(500 * time.Millisecond):
			}
		}
		if p.forceKill != nil {
			p.forceKill()
		}
		if p.waitStopped != nil && p.execID != "" {
			p.closeErr = p.waitStopped(p.execID, 1500*time.Millisecond)
		}
	})
	return p.closeErr
}

func (e *mobyEngine) startInteractiveExec(ctx context.Context, containerID, user string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	tag := randomExecTag()
	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		User:         user,
		WorkingDir:   req.Cwd,
		Env:          appendExecTagEnv(req.SortedEnv(), tag),
		Cmd:          []string{"/bin/sh", "-c", req.Command},
	})
	if err != nil {
		return nil, fmt.Errorf("create interactive docker exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		if ctx.Err() != nil {
			e.forceKillExecTag(containerID, user, tag)
		}
		return nil, fmt.Errorf("attach interactive docker exec: %w", err)
	}

	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	copyDone := make(chan struct{})
	proc := &dockerInteractiveExec{
		execID:      created.ID,
		attached:    attached,
		stdoutR:     stdoutR,
		stderrR:     stderrR,
		copyDone:    copyDone,
		forceKill:   func() { e.forceKillExecTag(containerID, user, tag) },
		waitStopped: e.waitExecStopped,
	}
	proc.bindContext(ctx)

	go func() {
		defer close(copyDone)
		_, copyErr := stdcopy.StdCopy(stdoutW, stderrW, attached.Reader)
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			_ = stdoutW.CloseWithError(copyErr)
			_ = stderrW.CloseWithError(copyErr)
		} else {
			_ = stdoutW.Close()
			_ = stderrW.Close()
		}
	}()

	return proc, nil
}

func (e *mobyEngine) waitExecStopped(execID string, maxWait time.Duration) error {
	if execID == "" || maxWait <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), maxWait)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		inspectRes, err := e.client.ExecInspect(ctx, execID, client.ExecInspectOptions{})
		if err != nil {
			if cerrdefs.IsNotFound(err) {
				return nil
			}
			lastErr = err
		} else if !inspectRes.Running {
			return nil
		}
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("verify docker exec stopped: %w", lastErr)
			}
			return errors.New("docker exec process did not terminate within cleanup grace window")
		case <-ticker.C:
		}
	}
}

func (e *mobyEngine) execBinary(
	ctx context.Context,
	containerID, user string,
	cmd, env []string,
	maxStdoutBytes, maxStderrBytes int,
) ([]byte, []byte, int, error) {
	if len(cmd) == 0 {
		return nil, nil, 0, errors.New("binary exec command is required")
	}
	timeoutSec := int(HardFrameCaptureTimeout / time.Second)
	if deadline, ok := ctx.Deadline(); ok {
		rem := time.Until(deadline)
		sec := int((rem + time.Second - 1) / time.Second)
		if sec < 1 {
			sec = 1
		}
		if sec < timeoutSec {
			timeoutSec = sec
		}
	}
	wrappedCmd := make([]string, 0, 5+len(cmd))
	wrappedCmd = append(wrappedCmd, "/bin/sh", "-c", binaryExecWatchdogScript, "--", strconv.Itoa(timeoutSec))
	wrappedCmd = append(wrappedCmd, cmd...)

	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		TTY:          false,
		User:         user,
		Env:          append([]string(nil), env...),
		Cmd:          wrappedCmd,
	})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("create docker binary exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("attach docker binary exec: %w", err)
	}
	defer attached.Close()

	stdout := &strictLimitBuffer{max: maxStdoutBytes}
	stderr := posixio.NewBoundedBuffer(maxStderrBytes)

	copyDone := make(chan error, 1)
	go func() {
		_, copyErr := stdcopy.StdCopy(stdout, stderr, attached.Reader)
		copyDone <- copyErr
	}()

	select {
	case <-ctx.Done():
		// Deliver immediate stdin EOF so the watchdog terminates the helper,
		// then close attach, drain copyDone, and verify exec exit status.
		_ = attached.CloseWrite()
		attached.Close()
		<-copyDone
		if stopErr := e.waitExecStopped(created.ID, 1500*time.Millisecond); stopErr != nil {
			return nil, stderr.Bytes(), 0, errors.Join(ctx.Err(), stopErr)
		}
		return nil, stderr.Bytes(), 0, ctx.Err()
	case copyErr := <-copyDone:
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			if errors.Is(copyErr, ErrFrameTooLarge) {
				_ = attached.CloseWrite()
				attached.Close()
				if stopErr := e.waitExecStopped(created.ID, 1500*time.Millisecond); stopErr != nil {
					return nil, stderr.Bytes(), 0, errors.Join(ErrFrameTooLarge, stopErr)
				}
				return nil, stderr.Bytes(), 0, ErrFrameTooLarge
			}
			_ = attached.CloseWrite()
			attached.Close()
			_ = e.waitExecStopped(created.ID, 1500*time.Millisecond)
			return nil, stderr.Bytes(), 0, fmt.Errorf("read docker binary exec output: %w", copyErr)
		}
	}

	inspectRes, err := e.client.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
	if err != nil {
		return nil, stderr.Bytes(), 0, fmt.Errorf("inspect docker binary exec: %w", err)
	}
	return stdout.buf.Bytes(), stderr.Bytes(), inspectRes.ExitCode, nil
}

func (e *mobyEngine) startDirectInteractiveExec(
	ctx context.Context,
	containerID, user string,
	cmd, env []string,
) (instance.InteractiveExecProcess, error) {
	if len(cmd) == 0 {
		return nil, errors.New("direct interactive exec command is required")
	}
	created, err := e.client.ExecCreate(ctx, containerID, client.ExecCreateOptions{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		TTY:          false,
		User:         user,
		Env:          append([]string(nil), env...),
		Cmd:          append([]string(nil), cmd...),
	})
	if err != nil {
		return nil, fmt.Errorf("create direct interactive docker exec: %w", err)
	}
	attached, err := e.client.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return nil, fmt.Errorf("attach direct interactive docker exec: %w", err)
	}

	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	copyDone := make(chan struct{})
	proc := &dockerInteractiveExec{
		execID:      created.ID,
		attached:    attached,
		stdoutR:     stdoutR,
		stderrR:     stderrR,
		copyDone:    copyDone,
		waitStopped: e.waitExecStopped,
	}
	proc.bindContext(ctx)

	go func() {
		defer close(copyDone)
		_, copyErr := stdcopy.StdCopy(stdoutW, stderrW, attached.Reader)
		if copyErr != nil && !errors.Is(copyErr, io.EOF) {
			_ = stdoutW.CloseWithError(copyErr)
			_ = stderrW.CloseWithError(copyErr)
		} else {
			_ = stdoutW.Close()
			_ = stderrW.Close()
		}
	}()

	return proc, nil
}

var _ execTagReaperEngine = (*mobyEngine)(nil)
