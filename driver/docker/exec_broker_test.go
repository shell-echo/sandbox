package docker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/execbroker"
)

type reapingFakeBrokerEngine struct {
	*fakeBrokerEngine
	reapMu     sync.Mutex
	brokerTags map[string]struct{}
	reapedTags []string
}

func (e *reapingFakeBrokerEngine) startDirectInteractiveExec(ctx context.Context, containerID, user string, cmd, env []string) (instance.InteractiveExecProcess, error) {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, sandboxExecTagEnvKey+"="); ok && v != "" {
			e.reapMu.Lock()
			if e.brokerTags == nil {
				e.brokerTags = make(map[string]struct{})
			}
			e.brokerTags[v] = struct{}{}
			e.reapMu.Unlock()
		}
	}
	return e.fakeBrokerEngine.startDirectInteractiveExec(ctx, containerID, user, cmd, env)
}

func (e *reapingFakeBrokerEngine) forceKillExecTag(_, _, tag string) {
	e.reapMu.Lock()
	e.reapedTags = append(e.reapedTags, tag)
	e.reapMu.Unlock()
}

func (e *reapingFakeBrokerEngine) snapshotReapedPerCommandTags() []string {
	e.reapMu.Lock()
	defer e.reapMu.Unlock()
	out := make([]string, 0, len(e.reapedTags))
	for _, tag := range e.reapedTags {
		if _, isBroker := e.brokerTags[tag]; !isBroker && tag != "" {
			out = append(out, tag)
		}
	}
	return out
}

func TestExecBrokerBrokenPipeReapsPerCommandTagBeforeFallback(t *testing.T) {
	elfPath := writeMinimalTestELF(t)
	eng := &reapingFakeBrokerEngine{
		fakeBrokerEngine: &fakeBrokerEngine{fakeEngine: newFakeEngine()},
	}
	drv, err := newDriver(eng, testOptions(), WithExecBrokerBinary(elfPath), WithExecBrokerIdleTTL(5*time.Second))
	if err != nil {
		t.Fatalf("newDriver: %v", err)
	}
	defer func() { _ = drv.Close() }()

	ctx := context.Background()
	if err := drv.Create(ctx, "inst-reap", instance.Spec{Name: "sh", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if err := drv.Start(ctx, "inst-reap"); err != nil {
		t.Fatal(err)
	}

	// 1. Prime persistent broker session.
	if res, err := drv.Exec(ctx, "inst-reap", instance.ExecRequest{Command: "printf ready"}); err != nil || res.Stdout != "ready" {
		t.Fatalf("prime Exec = (%+v, %v)", res, err)
	}

	// 2. Break broker pipe mid-Exec (before command finishes) -> must reap per-command
	// SANDBOX_EXEC_TAG and transparently fall back to standard docker exec.
	go func() {
		time.Sleep(40 * time.Millisecond)
		eng.killAllServerConns()
	}()
	eng.failLaunch.Store(true)
	res, err := drv.Exec(ctx, "inst-reap", instance.ExecRequest{Command: "sleep 5"})
	if err != nil || res.Stdout != "fallback:sleep 5" {
		t.Fatalf("broken-pipe Exec fallback = (%+v, %v)", res, err)
	}
	tagsAfterExec := eng.snapshotReapedPerCommandTags()
	if len(tagsAfterExec) != 1 {
		t.Fatalf("expected 1 per-command tag reaped on Exec broken pipe, got %v", tagsAfterExec)
	}

	// 3. Re-enable broker, prime again, then break pipe mid-ExecStream before output.
	eng.failLaunch.Store(false)
	if res, err := drv.Exec(ctx, "inst-reap", instance.ExecRequest{Command: "printf ready2"}); err != nil || res.Stdout != "ready2" {
		t.Fatalf("re-prime Exec = (%+v, %v)", res, err)
	}
	go func() {
		time.Sleep(40 * time.Millisecond)
		eng.killAllServerConns()
	}()
	eng.failLaunch.Store(true)
	var out bytes.Buffer
	code, err := drv.ExecStream(ctx, "inst-reap", instance.ExecRequest{Command: "sleep 5"}, &out, io.Discard)
	if err != nil || code != 0 || out.String() != "fallback-stream:sleep 5" {
		t.Fatalf("broken-pipe ExecStream fallback = (%d, %q, %v)", code, out.String(), err)
	}
	tagsAfterStream := eng.snapshotReapedPerCommandTags()
	if len(tagsAfterStream) != 2 || tagsAfterStream[1] == tagsAfterStream[0] {
		t.Fatalf("expected distinct per-command tag reaped on ExecStream broken pipe, got %v", tagsAfterStream)
	}

	// 4. Verify broken pipe mid-stream AFTER output was emitted returns ErrClosed
	// AND still reaps the per-command tag!
	eng.failLaunch.Store(false)
	if res, err := drv.Exec(ctx, "inst-reap", instance.ExecRequest{Command: "printf ready3"}); err != nil || res.Stdout != "ready3" {
		t.Fatalf("re-prime 3 Exec = (%+v, %v)", res, err)
	}
	var partialBuf bytes.Buffer
	emittedCh := make(chan struct{}, 1)
	notifyWriter := &callbackWriter{
		dst: &partialBuf,
		onWrite: func() {
			select {
			case emittedCh <- struct{}{}:
			default:
			}
		},
	}
	go func() {
		<-emittedCh
		eng.killAllServerConns()
	}()
	_, streamErr := drv.ExecStream(ctx, "inst-reap", instance.ExecRequest{Command: "printf partial; sleep 5"}, notifyWriter, io.Discard)
	if !errors.Is(streamErr, execbroker.ErrClosed) {
		t.Fatalf("expected ErrClosed after partial stream broken pipe, got %v", streamErr)
	}
	tagsAfterPartial := eng.snapshotReapedPerCommandTags()
	if len(tagsAfterPartial) != 3 || tagsAfterPartial[2] == tagsAfterPartial[1] {
		t.Fatalf("expected distinct per-command tag reaped on partial ExecStream broken pipe, got %v", tagsAfterPartial)
	}
}

func TestVerifyConfiguredOCIRuntimeSanitizesInspectPlatformInfoError(t *testing.T) {
	drvAuto := &Driver{
		engine:           errPlatformEngine{},
		options:          Options{OCIRuntime: "runsc"},
		dockerHostSource: DockerHostSourceAutoSocket,
	}
	if err := drvAuto.verifyConfiguredOCIRuntime(context.Background()); err == nil || strings.Contains(err.Error(), "/Users/secret") {
		t.Fatalf("expected sanitized auto_socket error without $HOME path, got %v", err)
	}
}

type callbackWriter struct {
	dst     io.Writer
	onWrite func()
}

func (w *callbackWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 && w.onWrite != nil {
		w.onWrite()
	}
	return n, err
}

type errPlatformEngine struct {
	*fakeEngine
}

func (errPlatformEngine) inspectPlatformInfo(context.Context) (PlatformInfo, error) {
	return PlatformInfo{}, errors.New("dial unix /Users/secret/.docker/run/docker.sock: connect: connection refused")
}

// Keep unused net import guard out; net is referenced via net.Pipe in driver_test.go.
var _ = net.ErrClosed
