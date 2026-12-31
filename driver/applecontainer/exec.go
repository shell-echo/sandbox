package applecontainer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/driver/internal/posixio"
	"github.com/shell-echo/sandbox/instance"
)

const execForceKillTimeout = 2 * time.Second

// Exec runs a bounded command inside a managed, running Apple Container microVM.
func (d *Driver) Exec(ctx context.Context, id string, req instance.ExecRequest) (instance.ExecResult, error) {
	stdout := posixio.NewBoundedBuffer(instance.MaxExecOutputBytes)
	stderr := posixio.NewBoundedBuffer(instance.MaxExecOutputBytes)
	exitCode, err := d.ExecStream(ctx, id, req, stdout, stderr)
	if err != nil {
		return instance.ExecResult{}, err
	}
	return instance.ExecResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
	}, nil
}

// ExecStream runs a bounded command inside a managed, running Apple Container
// microVM and streams stdout and stderr chunks directly to the supplied writers.
// On cancellation or timeout, it executes a follow-up SANDBOX_EXEC_TAG reap
// sweep inside the guest microVM so forked grandchildren never linger.
func (d *Driver) ExecStream(
	ctx context.Context,
	id string,
	req instance.ExecRequest,
	stdout, stderr io.Writer,
) (int, error) {
	if err := instance.ValidateID(id); err != nil {
		return 0, err
	}
	if err := req.Validate(); err != nil {
		return 0, err
	}
	rec, err := d.inspectOwned(ctx, id)
	if err != nil {
		return 0, err
	}
	if !rec.Running {
		return 0, fmt.Errorf("%w: apple container %q is not running", instance.ErrInvalidTransition, id)
	}
	return d.execStreamTarget(ctx, rec.Name, d.cfg.User, req, stdout, stderr)
}

func (d *Driver) execStreamTarget(
	ctx context.Context,
	targetName, user string,
	req instance.ExecRequest,
	stdout, stderr io.Writer,
) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	tag := posixio.RandomExecTag()
	env := posixio.AppendExecTagEnv(req.SortedEnv(), tag)
	argv := []string{"/bin/sh", "-c", posixio.ExecOOMAdjustWrapperScript, "--", req.Command}
	cliArgs := buildExecCLIArgs(execCLIOptions{
		Interactive: false,
		User:        user,
		WorkDir:     req.Cwd,
		Env:         env,
		TargetID:    targetName,
		Argv:        argv,
	})

	exitCode, err := d.cli.runner.Run(ctx, nil, stdout, stderr, cliArgs...)
	if ctx.Err() != nil {
		d.forceKillExecTag(targetName, user, tag)
		return 0, ctx.Err()
	}
	if err != nil {
		return 0, err
	}
	return exitCode, nil
}

// ExecBinaryIO implements posixio.BinaryIORunner over `container exec -i`,
// enabling zero-duplication file and archive transfers through driver/internal/posixio.
func (d *Driver) ExecBinaryIO(
	ctx context.Context,
	targetID, user string,
	argv, env []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) (int, error) {
	if len(argv) == 0 {
		return 0, errors.New("binary IO exec command is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	tag := posixio.RandomExecTag()
	taggedEnv := posixio.AppendExecTagEnv(env, tag)
	cliArgs := buildExecCLIArgs(execCLIOptions{
		Interactive: stdin != nil,
		User:        user,
		Env:         taggedEnv,
		TargetID:    targetID,
		Argv:        argv,
	})

	// Cancel the CLI subprocess immediately if stdout rejects further bytes
	// (e.g. instance.ErrFileTooLarge from strictFileWriter) so oversized guest
	// streams never wedge until deadline.
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	guardedOut := &cancelOnWriteErrWriter{
		dst:    stdout,
		cancel: runCancel,
	}

	exitCode, runErr := d.cli.runner.Run(runCtx, stdin, guardedOut, stderr, cliArgs...)
	writeErr := guardedOut.firstErr()
	if writeErr != nil {
		d.forceKillExecTag(targetID, user, tag)
		return 0, writeErr
	}
	if ctx.Err() != nil {
		d.forceKillExecTag(targetID, user, tag)
		return 0, ctx.Err()
	}
	if runErr != nil {
		return 0, runErr
	}
	return exitCode, nil
}

// StartInteractiveExec attaches a bidirectional stdin/stdout/stderr command
// inside a managed, running Apple Container microVM.
func (d *Driver) StartInteractiveExec(ctx context.Context, id string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	if err := instance.ValidateID(id); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	rec, err := d.inspectOwned(ctx, id)
	if err != nil {
		return nil, err
	}
	if !rec.Running {
		return nil, fmt.Errorf("%w: apple container %q is not running", instance.ErrInvalidTransition, id)
	}
	return d.startInteractiveTarget(ctx, rec.Name, d.cfg.User, req)
}

func (d *Driver) startInteractiveTarget(
	ctx context.Context,
	targetName, user string,
	req instance.ExecRequest,
) (instance.InteractiveExecProcess, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tag := posixio.RandomExecTag()
	env := posixio.AppendExecTagEnv(req.SortedEnv(), tag)
	argv := []string{"/bin/sh", "-c", req.Command}
	cliArgs := buildExecCLIArgs(execCLIOptions{
		Interactive: true,
		User:        user,
		WorkDir:     req.Cwd,
		Env:         env,
		TargetID:    targetName,
		Argv:        argv,
	})
	sub, err := startInteractiveViaRunner(ctx, d.cli.runner, cliArgs...)
	if err != nil {
		if ctx.Err() != nil {
			d.forceKillExecTag(targetName, user, tag)
		}
		return nil, err
	}
	proc := &appleInteractiveExec{
		sub:       sub,
		forceKill: func() { d.forceKillExecTag(targetName, user, tag) },
	}
	proc.bindContext(ctx)
	return proc, nil
}

func (d *Driver) forceKillExecTag(targetName, user, tag string) {
	if targetName == "" || tag == "" {
		return
	}
	killCtx, cancel := context.WithTimeout(context.Background(), execForceKillTimeout)
	defer cancel()
	args := buildExecCLIArgs(execCLIOptions{
		Interactive: false,
		User:        user,
		TargetID:    targetName,
		Argv:        []string{"/bin/sh", "-c", posixio.ExecForceKillScript, "--", tag},
	})
	_, _ = d.cli.runner.Run(killCtx, nil, io.Discard, io.Discard, args...)
}

type execCLIOptions struct {
	Interactive bool
	User        string
	WorkDir     string
	Env         []string
	TargetID    string
	Argv        []string
}

func buildExecCLIArgs(opts execCLIOptions) []string {
	args := make([]string, 0, 8+len(opts.Env)*2+len(opts.Argv))
	args = append(args, "exec")
	if opts.Interactive {
		args = append(args, "-i")
	}
	for _, kv := range opts.Env {
		args = append(args, "-e", kv)
	}
	if opts.WorkDir != "" {
		args = append(args, "-w", opts.WorkDir)
	}
	if opts.User != "" {
		args = append(args, "-u", opts.User)
	}
	args = append(args, opts.TargetID)
	args = append(args, opts.Argv...)
	return args
}

type cancelOnWriteErrWriter struct {
	dst    io.Writer
	cancel context.CancelFunc
	mu     sync.Mutex
	err    error
}

func (w *cancelOnWriteErrWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if err != nil {
		w.mu.Lock()
		if w.err == nil {
			w.err = err
		}
		w.mu.Unlock()
		w.cancel()
	}
	return n, err
}

func (w *cancelOnWriteErrWriter) firstErr() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

type appleInteractiveExec struct {
	sub       InteractiveSubprocess
	forceKill func()
	watchMu   sync.Mutex
	stopWatch func() bool
	closeOnce sync.Once
	closeErr  error
}

func (p *appleInteractiveExec) bindContext(ctx context.Context) {
	p.watchMu.Lock()
	p.stopWatch = context.AfterFunc(ctx, func() {
		_ = p.Close()
	})
	p.watchMu.Unlock()
}

func (p *appleInteractiveExec) Stdin() io.WriteCloser { return p.sub.Stdin() }
func (p *appleInteractiveExec) Stdout() io.Reader     { return p.sub.Stdout() }
func (p *appleInteractiveExec) Stderr() io.Reader     { return p.sub.Stderr() }

func (p *appleInteractiveExec) Close() error {
	p.closeOnce.Do(func() {
		p.watchMu.Lock()
		stop := p.stopWatch
		p.watchMu.Unlock()
		if stop != nil {
			stop()
		}
		p.closeErr = p.sub.Close()
		if p.forceKill != nil {
			p.forceKill()
		}
	})
	return p.closeErr
}

var (
	_ instance.ExecDriver            = (*Driver)(nil)
	_ instance.StreamExecDriver      = (*Driver)(nil)
	_ instance.InteractiveExecDriver = (*Driver)(nil)
	_ posixio.BinaryIORunner         = (*Driver)(nil)
)
