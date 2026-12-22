package instance_test

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
)

type localOSInteractiveProcess struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	stderr    io.ReadCloser
	closeOnce sync.Once
}

func (p *localOSInteractiveProcess) Stdin() io.WriteCloser { return p.stdin }
func (p *localOSInteractiveProcess) Stdout() io.Reader     { return p.stdout }
func (p *localOSInteractiveProcess) Stderr() io.Reader     { return p.stderr }

func (p *localOSInteractiveProcess) Close() error {
	p.closeOnce.Do(func() {
		_ = p.stdin.Close()
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		_ = p.cmd.Wait()
		_ = p.stdout.Close()
		_ = p.stderr.Close()
	})
	return nil
}

type localInteractiveDriver struct {
	mu         sync.Mutex
	states     map[string]instance.RuntimeState
	specs      map[string]instance.Spec
	started    int
	extraFiles func() []*os.File
}

func newLocalInteractiveDriver() *localInteractiveDriver {
	return &localInteractiveDriver{
		states: make(map[string]instance.RuntimeState),
		specs:  make(map[string]instance.Spec),
	}
}

func (d *localInteractiveDriver) Create(_ context.Context, id string, spec instance.Spec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.states[id] = instance.RuntimeStopped
	d.specs[id] = spec
	return nil
}

func (d *localInteractiveDriver) Inspect(_ context.Context, id string) (instance.RuntimeObservation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, ok := d.states[id]
	if !ok {
		return instance.RuntimeObservation{}, instance.ErrNotFound
	}
	return instance.RuntimeObservation{State: st}, nil
}

func (d *localInteractiveDriver) List(_ context.Context) ([]instance.RuntimeResource, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]instance.RuntimeResource, 0, len(d.states))
	for id, spec := range d.specs {
		out = append(out, instance.RuntimeResource{ID: id, Spec: spec, CreatedAt: time.Now().UTC()})
	}
	return out, nil
}

func (d *localInteractiveDriver) Start(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.states[id] = instance.RuntimeRunning
	return nil
}

func (d *localInteractiveDriver) Stop(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.states[id] = instance.RuntimeStopped
	return nil
}

func (d *localInteractiveDriver) Remove(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.states, id)
	delete(d.specs, id)
	return nil
}

func (d *localInteractiveDriver) StartInteractiveExec(ctx context.Context, id string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	d.mu.Lock()
	st := d.states[id]
	d.started++
	d.mu.Unlock()
	if st != instance.RuntimeRunning {
		return nil, instance.ErrInvalidTransition
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", req.Command)
	if req.Cwd != "" {
		cmd.Dir = req.Cwd
	}
	if len(req.Env) > 0 {
		cmd.Env = append(cmd.Environ(), req.SortedEnv()...)
	}
	if d.extraFiles != nil {
		cmd.ExtraFiles = d.extraFiles()
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &localOSInteractiveProcess{
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
	}, nil
}

func TestCodeInterpreterStatefulLifecycleRichOutputTimeoutAndReset(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed on host")
	}

	drv := newLocalInteractiveDriver()
	svc, err := instance.NewService(memory.NewRepository(), drv)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	codeSvc, ok := svc.(instance.CodeInterpreterService)
	if !ok {
		t.Fatalf("service does not implement CodeInterpreterService")
	}

	ctx := context.Background()
	inst, err := svc.Create(ctx, instance.Spec{Name: "py-demo", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// 1. Create stateful context with custom env
	cInfo, err := codeSvc.CreateCodeContext(ctx, inst.ID, instance.CodeContextSpec{
		Language: "python",
		Env:      map[string]string{"SANDBOX_CI_TAG": "alpha-9"},
	})
	if err != nil {
		t.Fatalf("CreateCodeContext: %v", err)
	}
	if cInfo.Language != "python" || cInfo.RuntimeVersion == "" {
		t.Fatalf("unexpected context info: %+v", cInfo)
	}
	defer func() { _ = codeSvc.DeleteCodeContext(ctx, inst.ID, cInfo.ContextID) }()

	listed, err := codeSvc.ListCodeContexts(ctx, inst.ID)
	if err != nil || len(listed) != 1 || listed[0].ContextID != cInfo.ContextID {
		t.Fatalf("ListCodeContexts = (%+v, %v)", listed, err)
	}

	// 2. Define persistent state + verify env + raw fd 1/2 capture without corrupting protocol
	res1, err := codeSvc.ExecuteCode(ctx, inst.ID, cInfo.ContextID, instance.CodeExecuteRequest{
		Code: `
import os, sys
x = 40
print("py-stdout", os.environ.get("SANDBOX_CI_TAG"))
os.write(1, b"raw-fd1\n")
print("py-stderr", file=sys.stderr)
x + 2
`,
	})
	if err != nil {
		t.Fatalf("ExecuteCode cell 1: %v", err)
	}
	if res1.Error != nil {
		t.Fatalf("unexpected cell 1 error: %+v", res1.Error)
	}
	if res1.Result != "42" || res1.ExecutionCount != 1 {
		t.Fatalf("cell 1 result=%q count=%d, want 42 / 1", res1.Result, res1.ExecutionCount)
	}
	if !strings.Contains(res1.Stdout, "py-stdout alpha-9") || !strings.Contains(res1.Stdout, "raw-fd1") {
		t.Fatalf("cell 1 stdout missing expected output: %q", res1.Stdout)
	}
	if !strings.Contains(res1.Stderr, "py-stderr") {
		t.Fatalf("cell 1 stderr missing expected output: %q", res1.Stderr)
	}

	// 3. Verify variable x and _ persisted across cells + rich display outputs
	res2, err := codeSvc.ExecuteCode(ctx, inst.ID, cInfo.ContextID, instance.CodeExecuteRequest{
		Code: `
class Widget:
    def _repr_html_(self):
        return "<b>hello</b>"
    def _repr_png_(self):
        return b"\x89PNG\r\n"

display({"k": x + _})
Widget()
`,
	})
	if err != nil {
		t.Fatalf("ExecuteCode cell 2: %v", err)
	}
	if res2.Error != nil {
		t.Fatalf("unexpected cell 2 error: %+v", res2.Error)
	}
	if len(res2.DisplayData) < 3 {
		t.Fatalf("expected >= 3 display items, got %+v", res2.DisplayData)
	}
	foundHTML, foundPNG := false, false
	for _, item := range res2.DisplayData {
		if item.MimeType == "text/html" && item.Data == "<b>hello</b>" {
			foundHTML = true
		}
		if item.MimeType == "image/png" && item.Encoding == "base64" {
			decoded, decErr := base64.StdEncoding.DecodeString(item.Data)
			if decErr == nil && string(decoded) == "\x89PNG\r\n" {
				foundPNG = true
			}
		}
	}
	if !foundHTML || !foundPNG {
		t.Fatalf("missing expected rich display outputs: %+v", res2.DisplayData)
	}

	// 3b. Total display byte budget prevents exceeding Go frame ceiling, and
	// invalid non-base64 string from _repr_png_() is rejected cleanly.
	res2b, err := codeSvc.ExecuteCode(ctx, inst.ID, cInfo.ContextID, instance.CodeExecuteRequest{
		Code: `
import base64
class BadPNG:
    def _repr_png_(self):
        return "not-valid-base64!!!"
class GoodB64PNG:
    def _repr_png_(self):
        return base64.b64encode(b"\x89PNG\r\nok").decode("ascii")
class BigPNG:
    def _repr_png_(self):
        return b"X" * (450 * 1024)

display(BadPNG(), GoodB64PNG())
for _ in range(8):
    display(BigPNG())
"still-alive"
`,
	})
	if err != nil {
		t.Fatalf("ExecuteCode cell 2b (display bounds): %v", err)
	}
	if res2b.Error != nil || res2b.Result != "'still-alive'" || res2b.KernelRestarted {
		t.Fatalf("unexpected cell 2b result: %+v", res2b)
	}
	totalDispBytes := 0
	foundValidB64 := false
	for _, item := range res2b.DisplayData {
		totalDispBytes += len(item.Data)
		if item.MimeType == "image/png" && item.Data == base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\nok")) {
			foundValidB64 = true
		}
		if item.Data == "not-valid-base64!!!" {
			t.Fatalf("invalid non-base64 _repr_png_ string should have been rejected")
		}
	}
	if !foundValidB64 {
		t.Fatalf("expected valid base64 _repr_png_ string to be preserved")
	}
	if totalDispBytes > instance.MaxCodeTotalDisplayBytes {
		t.Fatalf("total display bytes %d exceeded MaxCodeTotalDisplayBytes %d", totalDispBytes, instance.MaxCodeTotalDisplayBytes)
	}

	// 4. Structured exception does NOT crash the kernel; state remains intact
	res3, err := codeSvc.ExecuteCode(ctx, inst.ID, cInfo.ContextID, instance.CodeExecuteRequest{
		Code: `1 / 0`,
	})
	if err != nil {
		t.Fatalf("ExecuteCode cell 3: %v", err)
	}
	if res3.Error == nil || res3.Error.Name != "ZeroDivisionError" {
		t.Fatalf("expected ZeroDivisionError, got %+v", res3.Error)
	}

	// 5. Timeout interrupts infinite loop cleanly while preserving kernel state
	res4, err := codeSvc.ExecuteCode(ctx, inst.ID, cInfo.ContextID, instance.CodeExecuteRequest{
		Code:           `while True: pass`,
		TimeoutSeconds: 1,
	})
	if err != nil {
		t.Fatalf("ExecuteCode cell 4 (timeout): %v", err)
	}
	if !res4.TimedOut || res4.Error == nil || res4.Error.Name != "TimeoutError" {
		t.Fatalf("expected TimeoutError timed_out=true, got %+v", res4)
	}

	res5, err := codeSvc.ExecuteCode(ctx, inst.ID, cInfo.ContextID, instance.CodeExecuteRequest{
		Code: `x`,
	})
	if err != nil {
		t.Fatalf("ExecuteCode cell 5 after timeout: %v", err)
	}
	if res5.Result != "40" || res5.Error != nil {
		t.Fatalf("state lost after soft timeout: %+v", res5)
	}

	// 6. Reset clears in-memory state and resets execution count
	resetInfo, err := codeSvc.ResetCodeContext(ctx, inst.ID, cInfo.ContextID)
	if err != nil {
		t.Fatalf("ResetCodeContext: %v", err)
	}
	if resetInfo.ExecutionCount != 0 {
		t.Fatalf("expected execution_count=0 after reset, got %d", resetInfo.ExecutionCount)
	}
	res6, err := codeSvc.ExecuteCode(ctx, inst.ID, cInfo.ContextID, instance.CodeExecuteRequest{
		Code: `x`,
	})
	if err != nil {
		t.Fatalf("ExecuteCode after reset: %v", err)
	}
	if res6.Error == nil || res6.Error.Name != "NameError" {
		t.Fatalf("expected NameError after reset, got %+v", res6)
	}

	// 7. Stop automatically tears down all contexts for the instance
	if _, err := svc.Stop(ctx, inst.ID); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	listedAfterStop, err := codeSvc.ListCodeContexts(ctx, inst.ID)
	if err != nil {
		t.Fatalf("ListCodeContexts after stop: %v", err)
	}
	if len(listedAfterStop) != 0 {
		t.Fatalf("expected 0 contexts after Stop, got %d", len(listedAfterStop))
	}
}

func TestCodeInterpreterUnsupportedDriverReturnsTypedError(t *testing.T) {
	drv := fake.NewDriver()
	svc, err := instance.NewService(memory.NewRepository(), drv)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	codeSvc := svc.(instance.CodeInterpreterService)
	ctx := context.Background()
	inst, err := svc.Create(ctx, instance.Spec{Name: "no-ci", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}
	_, err = codeSvc.CreateCodeContext(ctx, inst.ID, instance.CodeContextSpec{})
	if !errors.Is(err, instance.ErrCodeInterpreterUnsupported) {
		t.Fatalf("expected ErrCodeInterpreterUnsupported, got %v", err)
	}
}

func TestCodeInterpreterInheritedFDIsolation(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed on test host")
	}
	secretFile, err := os.CreateTemp(t.TempDir(), "host-secret-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if _, err := secretFile.WriteString("TOP-SECRET-HOST-FD-LEAK"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	if _, err := secretFile.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	defer secretFile.Close()

	drv := newLocalInteractiveDriver()
	drv.extraFiles = func() []*os.File { return []*os.File{secretFile} }

	svc, err := instance.NewService(memory.NewRepository(), drv)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	codeSvc := svc.(instance.CodeInterpreterService)
	ctx := context.Background()
	inst, err := svc.Create(ctx, instance.Spec{Name: "ci-fd-iso", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Start(ctx, inst.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _, _ = svc.Stop(context.Background(), inst.ID) })

	cInfo, err := codeSvc.CreateCodeContext(ctx, inst.ID, instance.CodeContextSpec{Language: "python"})
	if err != nil {
		t.Fatalf("CreateCodeContext: %v", err)
	}

	// ExtraFiles[0] is inherited as fd 3; kernel bootstrap must close it before
	// user code runs, and child subprocesses must not inherit kernel protocol FDs.
	res, err := codeSvc.ExecuteCode(ctx, inst.ID, cInfo.ContextID, instance.CodeExecuteRequest{
		Code: `
import os, subprocess, sys
leaked = False
for fd in range(3, 16):
    try:
        data = os.pread(fd, 64, 0)
        if b"TOP-SECRET-HOST-FD-LEAK" in data:
            leaked = True
    except OSError:
        pass
child = subprocess.run(
    [sys.executable, "-c", "import os; open_fds=[]\nfor fd in range(3,16):\n try: os.fstat(fd); open_fds.append(fd)\n except OSError: pass\nprint(open_fds)"],
    capture_output=True, text=True, check=True, close_fds=False
)
(leaked, child.stdout.strip())
`,
	})
	if err != nil {
		t.Fatalf("ExecuteCode: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("unexpected python error: %+v", res.Error)
	}
	if res.Result != "(False, '[]')" {
		t.Fatalf("expected zero leaked FDs and zero inherited protocol FDs in child, got %q", res.Result)
	}
}
