package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podrpc "github.com/shell-echo/sandbox/podruntime/rpc"
)

func runWorker(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	var (
		bootstrapSocket  = fs.String("bootstrap-socket", "/run/sandbox/bootstrap.sock", "supervisor one-time UDS path")
		bootGen          = fs.String("boot-generation", os.Getenv("SANDBOX_BOOT_GENERATION"), "boot generation identifier")
		tokenFlag        = fs.String("bootstrap-token", "", "one-time UDS bootstrap token (prefer --bootstrap-token-file)")
		tokenFile        = fs.String("bootstrap-token-file", "", "file containing one-time UDS bootstrap token")
		shellPath        = fs.String("shell", "/bin/bash", "non-interactive shell path")
		scriptDir        = fs.String("script-dir", "/tmp/sandbox-scripts", "directory for 0600 staged scripts")
		stateDir         = fs.String("state-dir", "", "optional worker-local exec state directory")
		maxTimeout       = fs.Duration("max-timeout", podexec.DefaultMaxTimeout, "maximum allowed command timeout")
		syncCleanupGrace = fs.Duration("sync-cleanup-grace", podexec.DefaultSyncCleanupGrace, "bounded sync cleanup grace before returning CleanupPending")
		cleanupDeadline  = fs.Duration("cleanup-deadline", podexec.DefaultCleanupDeadline, "total deadline for process cleanup verification")
		requirePID1      = fs.Bool("require-pid1-sweeper", false, "fail closed unless running as PID 1 in a Linux PID namespace")
		bootstrapTimeout = fs.Duration("bootstrap-timeout", 30*time.Second, "deadline waiting for supervisor bootstrap socket")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	if err := podexec.HardenWorkerProcess(); err != nil {
		return fmt.Errorf("harden worker process: %w", err)
	}

	token, err := readSecretValue(*tokenFlag, *tokenFile, "SANDBOX_BOOTSTRAP_TOKEN")
	if err != nil || token == "" {
		return fmt.Errorf("bootstrap token is required: %v", err)
	}
	if *bootGen == "" {
		return fmt.Errorf("boot-generation is required")
	}

	var sweeper podexec.Sweeper
	if runtime.GOOS == "linux" && os.Getpid() == 1 {
		sweeper = &podexec.PIDNamespaceSweeper{}
	}
	runner, err := podexec.NewRunner(podexec.Config{
		ShellPath:                   *shellPath,
		ScriptDir:                   *scriptDir,
		StateDir:                    *stateDir,
		BootGeneration:              *bootGen,
		MaxTimeout:                  *maxTimeout,
		SyncCleanupGrace:            *syncCleanupGrace,
		CleanupDeadline:             *cleanupDeadline,
		RequireIsolatedPIDNamespace: *requirePID1,
		Sweeper:                     sweeper,
	})
	if err != nil {
		return err
	}

	dialCtx, cancelDial := context.WithTimeout(ctx, *bootstrapTimeout)
	defer cancelDial()
	conn, err := dialWithRetry(dialCtx, *bootstrapSocket, *bootGen, token)
	if err != nil {
		return fmt.Errorf("dial supervisor bootstrap socket: %w", err)
	}
	defer conn.Close()

	return podrpc.Serve(ctx, conn, runner)
}

func dialWithRetry(ctx context.Context, socketPath, bootGen, token string) (net.Conn, error) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	var lastErr error
	for {
		conn, err := podboot.DialOnce(ctx, socketPath, bootGen, token)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return nil, fmt.Errorf("%w (last dial error: %v)", ctx.Err(), lastErr)
			}
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
