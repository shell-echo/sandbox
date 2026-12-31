// Command sandbox-exec-broker is a tiny, zero-privilege, statically buildable
// in-container exec RPC daemon served over stdin/stdout (zero TCP ports,
// non-root safe) launched lazily via a single persistent non-TTY ExecAttach
// stream per container.
//
// Build static Linux binary:
//
//	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sandbox-exec-broker ./cmd/sandbox-exec-broker
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/internal/execbroker"
)

const brokerVersion = "1"

type stdioRWC struct {
	in  *os.File
	out *os.File
}

func (s *stdioRWC) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s *stdioRWC) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s *stdioRWC) Close() error {
	_ = s.in.Close()
	return s.out.Close()
}

func run(ctx context.Context, rw io.ReadWriteCloser, args []string, versionOut io.Writer) error {
	fs := flag.NewFlagSet("sandbox-exec-broker", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	maxConcurrent := fs.Int("max-concurrent", execbroker.DefaultMaxConcurrent, "maximum concurrent subprocesses")
	cancelGrace := fs.Duration("cancel-grace", execbroker.DefaultCancelGrace, "grace period between SIGTERM and SIGKILL")
	showVersion := fs.Bool("version", false, "print protocol version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if *showVersion {
		if versionOut != nil {
			_, _ = fmt.Fprintf(versionOut, "sandbox-exec-broker protocol/%s\n", brokerVersion)
		}
		return nil
	}
	if *maxConcurrent <= 0 || *maxConcurrent > execbroker.HardMaxConcurrent {
		return fmt.Errorf("--max-concurrent must be between 1 and %d", execbroker.HardMaxConcurrent)
	}
	if *cancelGrace <= 0 || *cancelGrace > 10*time.Second {
		return fmt.Errorf("--cancel-grace must be between 1ms and 10s")
	}
	srv := execbroker.NewServer(rw, execbroker.ServerConfig{
		MaxConcurrent: *maxConcurrent,
		CancelGrace:   *cancelGrace,
	})
	return srv.Serve(ctx)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	rw := &stdioRWC{in: os.Stdin, out: os.Stdout}
	if err := run(ctx, rw, os.Args[1:], os.Stdout); err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "sandbox-exec-broker: %v\n", err)
		os.Exit(1)
	}
}
