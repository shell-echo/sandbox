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
	if !slices.Equal(captured.Env, []string{"A=one", "B=two"}) {
		t.Fatalf("captured Env = %v, want [A=one B=two]", captured.Env)
	}
	if res.Stdout != "out-line\n" || res.Stderr != "err-line\n" || res.ExitCode != 7 {
		t.Fatalf("exec result = %+v", res)
	}
}
