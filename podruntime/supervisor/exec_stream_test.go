package supervisor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podrpc "github.com/shell-echo/sandbox/podruntime/rpc"
)

func TestSupervisorExecStartPollWakeupAndCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	callerPub, callerPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)

	dir := t.TempDir()
	sup, err := NewServer(Config{
		InstanceID:     "inst-stream",
		PodUID:         "uid-stream",
		BootGeneration: "boot-stream",
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		WorkspaceDir:   filepath.Join(dir, "workspace"),
		StagingDir:     filepath.Join(dir, "staging"),
		StateDir:       filepath.Join(dir, "state"),
		InitialReady:   true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer sup.Close()

	runner, err := podexec.NewRunner(podexec.Config{
		ScriptDir:      filepath.Join(dir, "scripts"),
		StateDir:       filepath.Join(dir, "worker-state"),
		BootGeneration: "boot-stream",
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	supConn, wrkConn := net.Pipe()
	t.Cleanup(func() {
		_ = supConn.Close()
		_ = wrkConn.Close()
	})
	sup.AttachWorker(supConn)
	go func() { _ = podrpc.Serve(ctx, wrkConn, runner) }()

	sendSigned := func(method, target string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		req.Header.Set(podboot.HeaderPodUID, "uid-stream")
		nonce, err := podboot.SignRequest(req, body, "inst-stream", "boot-stream", callerPriv, time.Now().UTC())
		if err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		rec := httptest.NewRecorder()
		sup.Handler().ServeHTTP(rec, req)
		if err := podboot.VerifyResponse(rec.Result(), rec.Body.Bytes(), nonce, "inst-stream", "boot-stream", serverPub); err != nil {
			t.Fatalf("VerifyResponse(%s %s): %v", method, target, err)
		}
		return rec
	}

	// 1. Start streaming command emitting both stdout and stderr incrementally.
	startBody, _ := json.Marshal(map[string]any{
		"operation_id": "op-stream-1",
		"command":      `printf "alpha\n"; printf "warn\n" >&2; sleep 0.05; printf "beta\n"`,
		"timeout_ms":   5000,
	})
	startRec := sendSigned(http.MethodPost, "/v1/exec/start", startBody)
	if startRec.Code != http.StatusAccepted {
		t.Fatalf("POST /v1/exec/start = %d %s", startRec.Code, startRec.Body.String())
	}

	// Poll until Done, verifying condition-channel wakeup delivers chunks quickly.
	var (
		afterSeq uint64
		stdout   strings.Builder
		stderr   strings.Builder
		finalRes *podexec.Result
	)
	for i := 0; i < 30; i++ {
		pollRec := sendSigned(http.MethodGet, "/v1/exec/poll?operation_id=op-stream-1&after_seq="+strconv.FormatUint(afterSeq, 10)+"&wait_ms=2000", nil)
		if pollRec.Code != http.StatusOK {
			t.Fatalf("GET /v1/exec/poll = %d %s", pollRec.Code, pollRec.Body.String())
		}
		var poll ExecPollResponse
		if err := json.Unmarshal(pollRec.Body.Bytes(), &poll); err != nil {
			t.Fatalf("decode poll: %v", err)
		}
		for _, ch := range poll.Chunks {
			if ch.Seq <= afterSeq {
				t.Fatalf("non-monotonic chunk seq %d <= %d", ch.Seq, afterSeq)
			}
			afterSeq = ch.Seq
			if ch.Stream == "stderr" {
				stderr.Write(ch.Data)
			} else {
				stdout.Write(ch.Data)
			}
		}
		if poll.Done {
			finalRes = poll.Result
			break
		}
	}
	if finalRes == nil || finalRes.Status != podexec.StatusCompleted || finalRes.ExitCode == nil || *finalRes.ExitCode != 0 {
		t.Fatalf("unexpected final streaming result: %+v", finalRes)
	}
	if stdout.String() != "alpha\nbeta\n" || stderr.String() != "warn\n" {
		t.Fatalf("streamed output mismatch: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// 2. Start long-running command, wait for first output, then Cancel via /v1/exec/cancel.
	cancelStartBody, _ := json.Marshal(map[string]any{
		"operation_id": "op-stream-cancel",
		"command":      `printf "started\n"; sleep 10`,
		"timeout_ms":   15000,
	})
	if rec := sendSigned(http.MethodPost, "/v1/exec/start", cancelStartBody); rec.Code != http.StatusAccepted {
		t.Fatalf("start cancel op = %d %s", rec.Code, rec.Body.String())
	}
	// Wait until first chunk ("started\n") arrives.
	p1Rec := sendSigned(http.MethodGet, "/v1/exec/poll?operation_id=op-stream-cancel&after_seq=0&wait_ms=2000", nil)
	if p1Rec.Code != http.StatusOK {
		t.Fatalf("poll cancel op = %d", p1Rec.Code)
	}
	var p1 ExecPollResponse
	_ = json.Unmarshal(p1Rec.Body.Bytes(), &p1)
	if len(p1.Chunks) == 0 || !strings.Contains(string(p1.Chunks[0].Data), "started") {
		t.Fatalf("expected initial 'started' chunk before cancel, got %+v", p1)
	}

	if rec := sendSigned(http.MethodPost, "/v1/exec/cancel", []byte(`{"operation_id":"op-stream-cancel"}`)); rec.Code != http.StatusOK {
		t.Fatalf("cancel op = %d %s", rec.Code, rec.Body.String())
	}

	var cancelRes *podexec.Result
	for i := 0; i < 20; i++ {
		rec := sendSigned(http.MethodGet, "/v1/exec/poll?operation_id=op-stream-cancel&after_seq="+strconv.FormatUint(p1.NextSeq, 10)+"&wait_ms=2000", nil)
		var pr ExecPollResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &pr)
		if pr.Done {
			cancelRes = pr.Result
			break
		}
	}
	if cancelRes == nil || cancelRes.Status != podexec.StatusCancelled {
		t.Fatalf("expected StatusCancelled after /v1/exec/cancel, got %+v", cancelRes)
	}
}
