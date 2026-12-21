package docker

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/client"
)

func TestMobyEngineOpenPTYStreamsAndResizes(t *testing.T) {
	var createReq struct {
		TTY         bool     `json:"Tty"`
		AttachStdin bool     `json:"AttachStdin"`
		Cmd         []string `json:"Cmd"`
		WorkingDir  string   `json:"WorkingDir"`
		Env         []string `json:"Env"`
	}
	var resizeHit atomic.Bool
	var closed atomic.Bool
	var sweepHit atomic.Bool
	var execCreates atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/containers/cid-pty/exec":
			n := execCreates.Add(1)
			if n == 1 {
				if err := json.NewDecoder(r.Body).Decode(&createReq); err != nil {
					t.Errorf("decode create: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"Id":"exec-pty-1"}`))
				return
			}
			var sweepReq struct {
				Cmd []string `json:"Cmd"`
			}
			if err := json.NewDecoder(r.Body).Decode(&sweepReq); err != nil {
				t.Errorf("decode sweep create: %v", err)
			}
			if len(sweepReq.Cmd) >= 5 && sweepReq.Cmd[0] == "/bin/sh" && sweepReq.Cmd[1] == "-c" && sweepReq.Cmd[3] == "--" && sweepReq.Cmd[4] != "" {
				sweepHit.Store(true)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"exec-pty-sweep"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/exec/exec-pty-sweep/start":
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("no hijack")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack sweep: %v", err)
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			_ = rw.Flush()
			_ = conn.Close()
		case r.Method == http.MethodGet && r.URL.Path == "/v1.55/exec/exec-pty-sweep/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ID":"exec-pty-sweep","Running":false,"ExitCode":0}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/exec/exec-pty-1/start":
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("no hijack")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			_, _ = rw.WriteString("pty-prompt$ ")
			_ = rw.Flush()
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			if n > 0 {
				_, _ = conn.Write([]byte("echo:" + string(buf[:n])))
			}
			closed.Store(true)
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/exec/exec-pty-1/resize":
			if r.URL.Query().Get("h") == "40" && r.URL.Query().Get("w") == "120" {
				resizeHit.Store(true)
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/v1.55/exec/exec-pty-1/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ID":"exec-pty-1","Running":false,"ExitCode":0}`))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tcpHost := strings.Replace(srv.URL, "http://", "tcp://", 1)
	apiClient, err := client.New(client.WithHost(tcpHost), client.WithAPIVersion("1.55"))
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	eng := &mobyEngine{client: apiClient}
	norm, err := normalizeSlotPTYOptions(SlotPTYOptions{Cwd: "/mnt/user-data/workspace"})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	proc, err := eng.openPTY(context.Background(), "cid-pty", "", norm)
	if err != nil {
		t.Fatalf("openPTY: %v", err)
	}
	defer func() { _ = proc.Close() }()

	if !createReq.TTY || !createReq.AttachStdin || createReq.WorkingDir != "/mnt/user-data/workspace" {
		t.Fatalf("unexpected createReq: %+v", createReq)
	}
	buf := make([]byte, 64)
	n, err := proc.Read(buf)
	if err != nil || string(buf[:n]) != "pty-prompt$ " {
		t.Fatalf("initial read = %q err=%v", string(buf[:n]), err)
	}
	if err := proc.Resize(context.Background(), 120, 40); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	if !resizeHit.Load() {
		t.Fatal("expected ExecResize HTTP call with w=120 h=40")
	}
	if _, err := proc.Write([]byte("ls\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	n, err = proc.Read(buf)
	if err != nil || string(buf[:n]) != "echo:ls\n" {
		t.Fatalf("echo read = %q err=%v", string(buf[:n]), err)
	}
	if err := proc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !closed.Load() {
		t.Fatal("expected server side hijack connection to observe close")
	}
	if !sweepHit.Load() {
		t.Fatal("expected Close() to run SANDBOX_PTY_TAG orphan sweep")
	}
}

func TestDockerPTYProcess_WriteTimeoutAndCloseUnblocksWedgedWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	// 1. Bounded write timeout prevents wedged container stdin from blocking forever.
	proc := &dockerPTYProcess{
		attached:     client.ExecAttachResult{HijackedResponse: client.HijackedResponse{Conn: c1}},
		writeTimeout: 80 * time.Millisecond,
	}
	start := time.Now()
	if _, err := proc.Write([]byte("blocked-stdin")); err == nil {
		t.Fatal("expected timeout error when PTY peer never reads")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("blocked PTY Write took %v, expected <= 1s", elapsed)
	}
	_ = proc.Close()

	// 2. Close() must immediately interrupt an in-flight blocked Write without deadlocking.
	c3, c4 := net.Pipe()
	defer c4.Close()
	proc2 := &dockerPTYProcess{
		attached:     client.ExecAttachResult{HijackedResponse: client.HijackedResponse{Conn: c3}},
		writeTimeout: 5 * time.Second,
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := proc2.Write([]byte("stuck"))
		writeDone <- err
	}()
	time.Sleep(30 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		_ = proc2.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Fatal("Close() deadlocked while Write() was blocked")
	}
	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected blocked Write() to fail after Close()")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked Write() did not unblock after Close()")
	}
}
