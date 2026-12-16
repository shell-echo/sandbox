package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPServerInitializeListAndToolCall(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"status":"ok"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/instances":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/instances":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body["workspace_volume"] != "df-ws-0123456789abcdef" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":"inst-1","name":"demo","workload":"shell","state":"stopped"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "secret-tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_health","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_list","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"name":"demo","workload":"shell","workspace_volume":"df-ws-0123456789abcdef"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.serveStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("serveStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("got %d responses, want 5:\n%s", len(lines), out.String())
	}
	var resp rpcResponse
	if err := json.Unmarshal([]byte(lines[2]), &resp); err != nil || resp.Error != nil {
		t.Fatalf("health response error: %v %+v", err, resp)
	}
	if !strings.Contains(lines[2], `\"status\":\"ok\"`) {
		t.Fatalf("health response missing status ok: %s", lines[2])
	}
	if !strings.Contains(lines[4], `\"id\":\"inst-1\"`) {
		t.Fatalf("create response missing inst-1: %s", lines[4])
	}
}
