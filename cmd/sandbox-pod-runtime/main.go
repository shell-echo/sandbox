// Command sandbox-pod-runtime is the general-purpose, single-binary multi-mode
// runtime for isolated multi-container sandbox Pods:
//   - supervisor: control-plane HTTP listener (Ed25519 mutual auth + replay
//     defense, separated /livez /restore-ready /readyz probes, strict workspace
//     file inspection, optional generational workspace store) communicating
//     with the worker over a single one-time UDS bootstrap connection.
//   - worker: hardened (PR_SET_DUMPABLE=0) non-interactive execution engine
//     running in an isolated PID namespace (using PIDNamespaceSweeper when PID 1
//     on Linux) with zero listening sockets.
//   - browser: lazy single-flight browser supervisor behind a strictly confined
//     /cdp/* reverse proxy (403 on all other paths).
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sandbox-pod-runtime <supervisor|worker|browser> [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "supervisor":
		err = runSupervisor(ctx, os.Args[2:])
	case "worker":
		err = runWorker(ctx, os.Args[2:])
	case "browser":
		err = runBrowser(ctx, os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q (expected supervisor, worker, or browser)\n", os.Args[1])
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sandbox-pod-runtime %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}
