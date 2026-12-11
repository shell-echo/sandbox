package workloadpki

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/restrictedunix"
)

func TestServePreservesAcceptFailureWhenCanceledDuringDrain(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "pki-accept-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	addr := &net.UnixAddr{Name: filepath.Join(dir, "pki.sock"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()

	server := &Server{listener: listener, tracker: restrictedunix.NewTracker(),
		stop: make(chan struct{}), reapInterval: time.Hour}
	if !server.tracker.Add(accepted) {
		t.Fatal("could not hold an outstanding connection")
	}
	finish := sync.OnceFunc(func() { server.tracker.Done(accepted) })
	defer finish()
	if err := listener.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	select {
	case <-server.stop:
		// Accept has failed. Keep the tracked connection alive until TERM
		// cancellation has arrived so the two events are ordered.
	case <-ctx.Done():
		t.Fatal("listener did not begin draining")
	}
	cancel()
	finish()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Serve error = %v, want %v", err, ErrUnavailable)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("listener drain did not finish")
	}
}
