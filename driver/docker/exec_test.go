package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

func encodeDockerStreamFrame(stream stdcopy.StdType, payload []byte) []byte {
	var header [8]byte
	header[0] = byte(stream)
	binary.BigEndian.PutUint32(header[4:], uint32(len(payload)))
	return append(header[:], payload...)
}

func TestMobyEngineExecForwardsSortedEnvAndCapturesOutput(t *testing.T) {
	var captured struct {
		User       string   `json:"User"`
		WorkingDir string   `json:"WorkingDir"`
		Env        []string `json:"Env"`
		Cmd        []string `json:"Cmd"`
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/containers/cid-1/exec":
			if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
				t.Errorf("decode exec create: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"exec-1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/exec/exec-1/start":
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("response writer does not support hijacking")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			defer conn.Close()
			var body bytes.Buffer
			body.Write(encodeDockerStreamFrame(stdcopy.Stdout, []byte("out-line\n")))
			body.Write(encodeDockerStreamFrame(stdcopy.Stderr, []byte("err-line\n")))
			_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			_, _ = rw.Write(body.Bytes())
			_ = rw.Flush()
			if tcpConn, ok := conn.(*net.TCPConn); ok {
				_ = tcpConn.CloseWrite()
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1.55/exec/exec-1/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ID":"exec-1","Running":false,"ExitCode":7}`))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tcpHost := strings.Replace(server.URL, "http://", "tcp://", 1)
	apiClient, err := client.New(client.WithHost(tcpHost), client.WithAPIVersion("1.55"))
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	engine := &mobyEngine{client: apiClient}
	res, err := engine.exec(context.Background(), "cid-1", "1000:1000", instance.ExecRequest{
		Command: "echo $A",
		Cwd:     "/mnt/user-data/workspace",
		Env:     map[string]string{"B": "two", "A": "one"},
	})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if captured.User != "1000:1000" || captured.WorkingDir != "/mnt/user-data/workspace" {
		t.Fatalf("captured exec options = %+v", captured)
	}
	if len(captured.Env) != 3 || !slices.Equal(captured.Env[:2], []string{"A=one", "B=two"}) || !strings.HasPrefix(captured.Env[2], "SANDBOX_EXEC_TAG=") {
		t.Fatalf("captured Env = %v, want [A=one B=two SANDBOX_EXEC_TAG=<hex>]", captured.Env)
	}
	if res.Stdout != "out-line\n" || res.Stderr != "err-line\n" || res.ExitCode != 7 {
		t.Fatalf("exec result = %+v", res)
	}
}

func TestMobyEngineExecStreamCancelTriggersForceKillSweep(t *testing.T) {
	var (
		mu            sync.Mutex
		execCount     int
		injectedTag   string
		killCmd       []string
		killStarted   bool
		attachedReady = make(chan struct{})
		blockStream   = make(chan struct{})
	)
	defer close(blockStream)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/containers/cid-cancel/exec":
			var req struct {
				Env []string `json:"Env"`
				Cmd []string `json:"Cmd"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode exec create: %v", err)
			}
			mu.Lock()
			execCount++
			cur := execCount
			if cur == 1 {
				for _, kv := range req.Env {
					if v, ok := strings.CutPrefix(kv, "SANDBOX_EXEC_TAG="); ok {
						injectedTag = v
					}
				}
			} else {
				killCmd = append([]string(nil), req.Cmd...)
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if cur == 1 {
				_, _ = w.Write([]byte(`{"Id":"exec-main"}`))
			} else {
				_, _ = w.Write([]byte(`{"Id":"exec-kill"}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/exec/exec-main/start":
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			_, _ = rw.Write(encodeDockerStreamFrame(stdcopy.Stdout, []byte("started\n")))
			_ = rw.Flush()
			<-blockStream
		case r.Method == http.MethodPost && r.URL.Path == "/v1.55/exec/exec-kill/start":
			mu.Lock()
			killStarted = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && (r.URL.Path == "/v1.55/exec/exec-main/json" || r.URL.Path == "/v1.55/exec/exec-kill/json"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ID":"exec","Running":false,"ExitCode":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tcpHost := strings.Replace(server.URL, "http://", "tcp://", 1)
	apiClient, err := client.New(client.WithHost(tcpHost), client.WithAPIVersion("1.55"))
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	engine := &mobyEngine{client: apiClient}
	ctx, cancel := context.WithCancel(context.Background())
	var cancelOnce sync.Once
	stdout := writerFunc(func(p []byte) (int, error) {
		cancelOnce.Do(func() {
			close(attachedReady)
			cancel()
		})
		return len(p), nil
	})
	_, err = engine.execStream(ctx, "cid-cancel", "1000:1000", instance.ExecRequest{Command: "sleep 60"}, stdout, io.Discard)
	<-attachedReady
	if err == nil {
		t.Fatalf("expected context cancellation error")
	}
	mu.Lock()
	defer mu.Unlock()
	if injectedTag == "" {
		t.Fatalf("expected SANDBOX_EXEC_TAG to be injected")
	}
	if !killStarted || len(killCmd) < 5 || killCmd[len(killCmd)-1] != injectedTag {
		t.Fatalf("expected forceKillExecTag sweep with tag %q, got started=%v cmd=%v", injectedTag, killStarted, killCmd)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
