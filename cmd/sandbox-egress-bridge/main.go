// Command sandbox-egress-bridge is a tiny, zero-privilege loopback TCP -> UDS
// forwarder intended to run inside NetworkMode="none" Local Composable slot
// containers. It binds a loopback proxy port (default 127.0.0.1:18080) and
// transparently forwards connections to the slot's host-enforced egress UDS
// (/run/sandbox-egress/egress.sock) so standard tools (curl, pip, python
// urllib/requests, node, Chromium) work transparently via HTTP_PROXY/HTTPS_PROXY.
//
// Build a static Linux binary for container mounting with:
//
//	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sandbox-egress-bridge ./cmd/sandbox-egress-bridge
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/shell-echo/sandbox/internal/composable/egress"
)

func main() {
	defaultSocket := os.Getenv("SANDBOX_EGRESS_SOCKET")
	if defaultSocket == "" {
		defaultSocket = egress.ContainerEgressSocket
	}
	listenAddr := flag.String("listen", fmt.Sprintf("127.0.0.1:%d", egress.DefaultBridgePort), "loopback TCP listen address")
	socketPath := flag.String("socket", defaultSocket, "target egress Unix Domain Socket path")
	execMode := flag.Bool("exec", false, "bind loopback bridge first, then run trailing command arguments and exit with its status")
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bridge, err := egress.StartLoopbackBridge(ctx, *listenAddr, *socketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sandbox-egress-bridge: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = bridge.Close() }()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	if !*execMode {
		<-sigCh
		cancel()
		return
	}

	args := flag.Args()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "sandbox-egress-bridge: --exec requires a command after --")
		os.Exit(64)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "sandbox-egress-bridge: start %q: %v\n", args[0], err)
		os.Exit(127)
	}

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-doneCh:
	case sig := <-sigCh:
		if cmd.Process != nil {
			_ = cmd.Process.Signal(sig)
		}
		waitErr = <-doneCh
	}
	cancel()
	_ = bridge.Close()
	if waitErr == nil {
		os.Exit(0)
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		os.Exit(exitErr.ExitCode())
	}
	os.Exit(1)
}
