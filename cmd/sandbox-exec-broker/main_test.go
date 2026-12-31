package main

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/execbroker"
)

func TestRunVersionAndFlagValidation(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), nil, []string{"--version"}, &out); err != nil {
		t.Fatalf("run --version: %v", err)
	}
	if !strings.Contains(out.String(), "sandbox-exec-broker") {
		t.Fatalf("unexpected --version output: %q", out.String())
	}

	for _, badArgs := range [][]string{
		{"--max-concurrent", "0"},
		{"--max-concurrent", "9999"},
		{"--cancel-grace", "0s"},
		{"--cancel-grace", "30s"},
		{"--unknown-flag"},
		{"extra-positional"},
	} {
		if err := run(context.Background(), nil, badArgs, &out); err == nil {
			t.Errorf("run(%v) succeeded, want error", badArgs)
		}
	}
}

func TestRunServesBrokerOverPipeAndExitsCleanlyOnEOF(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, serverConn, []string{"--max-concurrent", "4", "--cancel-grace", "100ms"}, nil)
	}()

	cli := execbroker.NewClient(clientConn)
	if err := cli.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	res, err := cli.Exec(context.Background(), execbroker.ExecRequest{
		Command: `printf 'hello-%s' "$WHO"`,
		Env:     []string{"WHO=broker"},
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 || string(res.Stdout) != "hello-broker" {
		t.Fatalf("Exec = %+v, want exit=0 stdout=hello-broker", res)
	}

	var stdout bytes.Buffer
	sRes, err := cli.ExecStream(context.Background(), execbroker.ExecRequest{
		Command: `printf 'streamed'`,
	}, &stdout, nil)
	if err != nil || sRes.ExitCode != 0 || stdout.String() != "streamed" {
		t.Fatalf("ExecStream = (%+v, %q, %v)", sRes, stdout.String(), err)
	}

	// Closing client side delivers EOF -> run() exits cleanly with nil error.
	_ = cli.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned error on EOF: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run did not exit after client EOF")
	}
}
