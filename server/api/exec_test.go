package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
}
