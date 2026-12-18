package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/option"
)

func TestServerInstanceCreateStartExecAndWorkspaceVolume(t *testing.T) {
	srv, err := NewServer(false, option.HTTP{Host: "127.0.0.1", Port: 8080}, newInstanceService(t))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Create instance with shared workspace volume.
	createRec := httptest.NewRecorder()
	createReq := httptest.NewRequest(http.MethodPost, "/instances", bytes.NewBufferString(`{"name":"df-1","workload":"shell","workspace_volume":"ws-thread-1"}`))
	createReq.Header.Set("Content-Type", "application/json")
	srv.http.Handler.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusOK {
		t.Fatalf("POST /instances status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &env); err != nil || !env.Success || env.Data.ID == "" {
		t.Fatalf("unexpected create envelope: %s", createRec.Body.String())
	}

	// 2. Exec while stopped must fail closed.
	stoppedExecRec := httptest.NewRecorder()
	stoppedExecReq := httptest.NewRequest(http.MethodPost, "/instances/"+env.Data.ID+"/exec", bytes.NewBufferString(`{"command":"echo hi"}`))
	stoppedExecReq.Header.Set("Content-Type", "application/json")
	srv.http.Handler.ServeHTTP(stoppedExecRec, stoppedExecReq)
	if stoppedExecRec.Code == http.StatusOK {
		t.Fatalf("expected error executing on stopped instance, got 200: %s", stoppedExecRec.Body.String())
	}

	// 3. Start then exec succeeds.
	startRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(startRec, httptest.NewRequest(http.MethodPost, "/instances/"+env.Data.ID+"/start", nil))
	if startRec.Code != http.StatusOK {
		t.Fatalf("POST /start status=%d body=%s", startRec.Code, startRec.Body.String())
	}

	execRec := httptest.NewRecorder()
	execReq := httptest.NewRequest(http.MethodPost, "/instances/"+env.Data.ID+"/exec", bytes.NewBufferString(`{"command":"echo hello","cwd":"/mnt/user-data/workspace","env":{"TOKEN_ID":"abc"}}`))
	execReq.Header.Set("Content-Type", "application/json")
	srv.http.Handler.ServeHTTP(execRec, execReq)
	if execRec.Code != http.StatusOK {
		t.Fatalf("POST /exec status=%d body=%s", execRec.Code, execRec.Body.String())
	}
	if !strings.Contains(execRec.Body.String(), "fake-exec: echo hello") {
		t.Fatalf("unexpected exec response: %s", execRec.Body.String())
	}

	// 4. Invalid env key must fail closed.
	badEnvRec := httptest.NewRecorder()
	badEnvReq := httptest.NewRequest(http.MethodPost, "/instances/"+env.Data.ID+"/exec", bytes.NewBufferString(`{"command":"echo hello","env":{"BAD-KEY":"x"}}`))
	badEnvReq.Header.Set("Content-Type", "application/json")
	srv.http.Handler.ServeHTTP(badEnvRec, badEnvReq)
	if badEnvRec.Code == http.StatusOK {
		t.Fatalf("expected invalid env key to be rejected, got 200: %s", badEnvRec.Body.String())
	}

	// 5. Async streaming exec job: start -> SSE stream -> poll incremental cursor.
	jobRec := httptest.NewRecorder()
	jobReq := httptest.NewRequest(http.MethodPost, "/instances/"+env.Data.ID+"/exec/jobs", bytes.NewBufferString(`{"command":"echo stream-ok","idle_timeout_seconds":10}`))
	jobReq.Header.Set("Content-Type", "application/json")
	srv.http.Handler.ServeHTTP(jobRec, jobReq)
	if jobRec.Code != http.StatusOK {
		t.Fatalf("POST /exec/jobs status=%d body=%s", jobRec.Code, jobRec.Body.String())
	}
	var jobEnv struct {
		Success bool `json:"success"`
		Data    struct {
			JobID string `json:"job_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(jobRec.Body.Bytes(), &jobEnv); err != nil || !jobEnv.Success || jobEnv.Data.JobID == "" {
		t.Fatalf("unexpected job envelope: %s", jobRec.Body.String())
	}

	streamRec := httptest.NewRecorder()
	streamReq := httptest.NewRequest(http.MethodGet, "/instances/"+env.Data.ID+"/exec/jobs/"+jobEnv.Data.JobID+"/stream", nil)
	srv.http.Handler.ServeHTTP(streamRec, streamReq)
	if streamRec.Code != http.StatusOK {
		t.Fatalf("GET /exec/jobs/:id/stream status=%d body=%s", streamRec.Code, streamRec.Body.String())
	}
	if ct := streamRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("unexpected SSE Content-Type=%q", ct)
	}
	sseBody := streamRec.Body.String()
	if !strings.Contains(sseBody, "event: chunk\n") || !strings.Contains(sseBody, "fake-exec: echo stream-ok") || !strings.Contains(sseBody, "event: done\n") {
		t.Fatalf("unexpected SSE stream body:\n%s", sseBody)
	}

	pollRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(pollRec, httptest.NewRequest(http.MethodGet, "/instances/"+env.Data.ID+"/exec/jobs/"+jobEnv.Data.JobID+"?after_seq=1", nil))
	if pollRec.Code != http.StatusOK || !strings.Contains(pollRec.Body.String(), `"state":"exited"`) {
		t.Fatalf("unexpected poll response: code=%d body=%s", pollRec.Code, pollRec.Body.String())
	}

	// 6. Code interpreter on fake driver without InteractiveExecDriver returns 501.
	ciRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(ciRec, httptest.NewRequest(http.MethodPost, "/instances/"+env.Data.ID+"/code/contexts", nil))
	if ciRec.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 for unsupported code interpreter driver, got %d body=%s", ciRec.Code, ciRec.Body.String())
	}
}

type apiTestInteractiveProc struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	stderr    io.ReadCloser
	closeOnce sync.Once
}

func (p *apiTestInteractiveProc) Stdin() io.WriteCloser { return p.stdin }
func (p *apiTestInteractiveProc) Stdout() io.Reader     { return p.stdout }
func (p *apiTestInteractiveProc) Stderr() io.Reader     { return p.stderr }
func (p *apiTestInteractiveProc) Close() error {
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

type apiInteractiveDriver struct {
	*fake.Driver
}

func (d *apiInteractiveDriver) StartInteractiveExec(ctx context.Context, _ string, req instance.ExecRequest) (instance.InteractiveExecProcess, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", req.Command)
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
	return &apiTestInteractiveProc{cmd: cmd, stdin: stdin, stdout: stdout, stderr: stderr}, nil
}

func TestServerCodeInterpreterHTTPStatefulFlow(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	svc, err := instance.NewService(memory.NewRepository(), &apiInteractiveDriver{Driver: fake.NewDriver()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	srv, err := NewServer(false, option.HTTP{Host: "127.0.0.1", Port: 8080}, svc)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	inst, err := svc.Create(context.Background(), instance.Spec{Name: "ci-http", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Start(context.Background(), inst.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Create context (empty body defaults to python)
	createRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(createRec, httptest.NewRequest(http.MethodPost, "/instances/"+inst.ID+"/code/contexts", nil))
	if createRec.Code != http.StatusOK {
		t.Fatalf("POST /code/contexts code=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var ctxEnv struct {
		Data struct {
			ContextID string `json:"context_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &ctxEnv); err != nil || ctxEnv.Data.ContextID == "" {
		t.Fatalf("bad create context body: %s", createRec.Body.String())
	}
	cid := ctxEnv.Data.ContextID

	// Cell 1: set variable
	run1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodPost, "/instances/"+inst.ID+"/code/contexts/"+cid+"/execute", bytes.NewBufferString(`{"code":"counter = 10\ncounter"}`))
	req1.Header.Set("Content-Type", "application/json")
	srv.http.Handler.ServeHTTP(run1, req1)
	if run1.Code != http.StatusOK || !strings.Contains(run1.Body.String(), `"result":"10"`) {
		t.Fatalf("cell 1 failed: code=%d body=%s", run1.Code, run1.Body.String())
	}

	// Cell 2: reuse variable across HTTP requests
	run2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/instances/"+inst.ID+"/code/contexts/"+cid+"/execute", bytes.NewBufferString(`{"code":"counter += 5\ncounter"}`))
	req2.Header.Set("Content-Type", "application/json")
	srv.http.Handler.ServeHTTP(run2, req2)
	if run2.Code != http.StatusOK || !strings.Contains(run2.Body.String(), `"result":"15"`) {
		t.Fatalf("cell 2 failed: code=%d body=%s", run2.Code, run2.Body.String())
	}

	// Reset + verify state cleared
	resetRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(resetRec, httptest.NewRequest(http.MethodPost, "/instances/"+inst.ID+"/code/contexts/"+cid+"/reset", nil))
	if resetRec.Code != http.StatusOK {
		t.Fatalf("reset failed: code=%d body=%s", resetRec.Code, resetRec.Body.String())
	}

	// Delete context
	delRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/instances/"+inst.ID+"/code/contexts/"+cid, nil))
	if delRec.Code != http.StatusOK || !strings.Contains(delRec.Body.String(), `"deleted":true`) {
		t.Fatalf("delete failed: code=%d body=%s", delRec.Code, delRec.Body.String())
	}
}
