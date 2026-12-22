package docker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/shell-echo/sandbox/instance"
)

type fakeRFBInteractiveProc struct {
	mu       sync.Mutex
	inBuf    bytes.Buffer
	outBuf   *bytes.Reader
	closed   bool
	closeCnt int
}

func (f *fakeRFBInteractiveProc) Stdin() io.WriteCloser {
	return &fakeRFBWriteCloser{proc: f}
}

func (f *fakeRFBInteractiveProc) Stdout() io.Reader { return f.outBuf }
func (f *fakeRFBInteractiveProc) Stderr() io.Reader { return bytes.NewReader(nil) }
func (f *fakeRFBInteractiveProc) Close() error {
	f.mu.Lock()
	f.closed = true
	f.closeCnt++
	f.mu.Unlock()
	return nil
}

type fakeRFBWriteCloser struct {
	proc *fakeRFBInteractiveProc
}

func (w *fakeRFBWriteCloser) Write(p []byte) (int, error) {
	w.proc.mu.Lock()
	defer w.proc.mu.Unlock()
	if w.proc.closed {
		return 0, io.ErrClosedPipe
	}
	return w.proc.inBuf.Write(p)
}

func (w *fakeRFBWriteCloser) Close() error { return nil }

type fakeRFBEngine struct {
	*fakeEngine
	mu          sync.Mutex
	lastCmd     []string
	lastEnv     []string
	killCmds    [][]string
	activeProc  *fakeRFBInteractiveProc
	startErr    error
	stdoutBytes []byte
}

func (e *fakeRFBEngine) startDirectInteractiveExec(_ context.Context, _, _ string, cmd, env []string) (instance.InteractiveExecProcess, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastCmd = append([]string(nil), cmd...)
	e.lastEnv = append([]string(nil), env...)
	if e.startErr != nil {
		return nil, e.startErr
	}
	p := &fakeRFBInteractiveProc{outBuf: bytes.NewReader(e.stdoutBytes)}
	e.activeProc = p
	return p, nil
}

func (e *fakeRFBEngine) execBinary(_ context.Context, _, _ string, cmd, _ []string, _, _ int) ([]byte, []byte, int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.killCmds = append(e.killCmds, append([]string(nil), cmd...))
	return nil, nil, 0, nil
}

func newRFBTestDriver(t *testing.T, eng *fakeRFBEngine) *Driver {
	t.Helper()
	drv, err := newDriver(eng, Options{
		Image:                   "sandbox/full:local",
		PullPolicy:              PullNever,
		MemoryBytes:             256 << 20,
		NanoCPUs:                1_000_000_000,
		PidsLimit:               128,
		OperationTimeoutSeconds: 10,
		PullTimeoutSeconds:      10,
		StopTimeoutSeconds:      5,
		User:                    "1000:1000",
		Command:                 []string{"/bin/sh", "-c", "sleep 60"},
		Namespace:               "ns-rfb",
		ControllerID:            "ctrl-rfb",
	})
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	if err := drv.CreateComposableSlot(context.Background(), SlotCreatePlan{
		SlotID:         "slot-rfb-1",
		SlotGeneration: 1,
		CapabilityID:   "desktop",
		SpecDigest:     "sha256:rfb",
		Image:          "sandbox/full:local",
		Command:        []string{"/usr/local/bin/sandbox-full-entrypoint"},
		Env:            []string{"SANDBOX_ACCESS_MODE=control"},
		User:           "1000:1000",
		MemoryBytes:    256 << 20,
		NanoCPUs:       1_000_000_000,
		PidsLimit:      128,
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}
	return drv
}

func TestNormalizeSlotRFBOptions(t *testing.T) {
	norm, err := normalizeSlotRFBOptions(SlotRFBOptions{})
	if err != nil || norm.Port != 5900 || norm.Display != ":99" {
		t.Fatalf("default normalize = (%+v, %v)", norm, err)
	}

	if _, err := normalizeSlotRFBOptions(SlotRFBOptions{Port: 22}); err == nil {
		t.Fatal("expected out-of-range RFB port to fail")
	}
	if _, err := normalizeSlotRFBOptions(SlotRFBOptions{Port: 6000}); err == nil {
		t.Fatal("expected out-of-range RFB port 6000 to fail")
	}
	if _, err := normalizeSlotRFBOptions(SlotRFBOptions{Socket: "/etc/passwd"}); err == nil {
		t.Fatal("expected non-tmp/run socket path to fail")
	}
	if _, err := normalizeSlotRFBOptions(SlotRFBOptions{Socket: "/tmp/../etc/shadow"}); err == nil {
		t.Fatal("expected path traversal socket to fail")
	}
	if _, err := normalizeSlotRFBOptions(SlotRFBOptions{Socket: "/tmp/rfb.sock,fork"}); err == nil {
		t.Fatal("expected socat metacharacter comma in socket path to fail")
	}
	udsNorm, err := normalizeSlotRFBOptions(SlotRFBOptions{Socket: "/tmp/.X11-unix/rfb.sock"})
	if err != nil || udsNorm.Socket != "/tmp/.X11-unix/rfb.sock" {
		t.Fatalf("valid UDS normalize = (%+v, %v)", udsNorm, err)
	}
}

func TestOpenComposableSlotRFBTCPAndCleanup(t *testing.T) {
	eng := &fakeRFBEngine{
		fakeEngine:  newFakeEngine(),
		stdoutBytes: []byte("RFB 003.008\n"),
	}
	drv := newRFBTestDriver(t, eng)

	stream, err := drv.OpenComposableSlotRFB(context.Background(), "slot-rfb-1", ResourceKindComposableSlot, SlotRFBOptions{})
	if err != nil {
		t.Fatalf("OpenComposableSlotRFB: %v", err)
	}

	wantCmd := []string{"/usr/bin/socat", "STDIO", "TCP4:127.0.0.1:5900"}
	if !slices.Equal(eng.lastCmd, wantCmd) {
		t.Fatalf("socat cmd = %v, want %v", eng.lastCmd, wantCmd)
	}
	var rfbTag string
	for _, kv := range eng.lastEnv {
		if strings.HasPrefix(kv, "SANDBOX_RFB_TAG=") {
			rfbTag = strings.TrimPrefix(kv, "SANDBOX_RFB_TAG=")
		}
	}
	if len(rfbTag) < 16 {
		t.Fatalf("missing SANDBOX_RFB_TAG in env: %v", eng.lastEnv)
	}

	buf := make([]byte, 12)
	if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != "RFB 003.008\n" {
		t.Fatalf("Read RFB banner = (%q, %v)", string(buf), err)
	}
	if _, err := stream.Write([]byte("RFB 003.008\n")); err != nil {
		t.Fatalf("Write RFB banner: %v", err)
	}
	if got := eng.activeProc.inBuf.String(); got != "RFB 003.008\n" {
		t.Fatalf("written bytes = %q, want banner", got)
	}

	// Idempotent Close must invoke process Close once and run tag-scoped sweep once.
	if err := stream.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if eng.activeProc.closeCnt != 1 {
		t.Fatalf("proc.Close count = %d, want 1", eng.activeProc.closeCnt)
	}
	if len(eng.killCmds) != 1 || eng.killCmds[0][len(eng.killCmds[0])-1] != rfbTag {
		t.Fatalf("unexpected force-kill sweep commands: %v", eng.killCmds)
	}
	if _, err := stream.Write([]byte("after-close")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after Close = %v, want io.ErrClosedPipe", err)
	}
}

func TestOpenComposableSlotRFBUDS(t *testing.T) {
	eng := &fakeRFBEngine{
		fakeEngine:  newFakeEngine(),
		stdoutBytes: []byte("RFB 003.008\n"),
	}
	drv := newRFBTestDriver(t, eng)

	stream, err := drv.OpenComposableSlotRFB(context.Background(), "slot-rfb-1", ResourceKindComposableSlot, SlotRFBOptions{
		Socket: "/tmp/.X11-unix/rfb.sock",
	})
	if err != nil {
		t.Fatalf("OpenComposableSlotRFB(UDS): %v", err)
	}
	defer func() { _ = stream.Close() }()

	wantCmd := []string{"/usr/bin/socat", "STDIO", "UNIX-CONNECT:/tmp/.X11-unix/rfb.sock"}
	if !slices.Equal(eng.lastCmd, wantCmd) {
		t.Fatalf("socat UDS cmd = %v, want %v", eng.lastCmd, wantCmd)
	}
}
