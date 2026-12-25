package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMCPToolAnnotationsAndHarnessTools(t *testing.T) {
	var sawLookupCallID, sawChangesBaseline string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/instances/inst-1/exec/jobs":
			sawLookupCallID = r.URL.Query().Get("client_call_id")
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"job-1","client_call_id":"call-99","state":"exited"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/composable/workspaces/ws-1/changes":
			sawChangesBaseline = r.URL.Query().Get("baseline_snapshot_id")
			_, _ = w.Write([]byte(`{"success":true,"data":{"workspace_id":"ws-1","total_files":2,"diff":{"added":["a.py"],"modified":[],"deleted":[]}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/exec":
			_, _ = w.Write([]byte(`{"success":true,"data":{"result":{"stdout":"ok","stderr":"","exit_code":0}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	tools := srv.listTools(context.Background())
	byName := make(map[string]toolDefinition, len(tools))
	for _, td := range tools {
		if td.Annotations == nil {
			t.Fatalf("tool %q missing MCP annotations", td.Name)
		}
		byName[td.Name] = td
	}
	if byName["sandbox_workspace_file_read"].Annotations.ReadOnlyHint {
		t.Fatalf("sandbox_workspace_file_read must be readOnlyHint=false (underlying /exec may auto-attach a slot)")
	}
	if !byName["sandbox_workspace_file_read"].Annotations.IdempotentHint {
		t.Fatalf("sandbox_workspace_file_read must be idempotentHint=true")
	}
	if !byName["sandbox_network_policies_list"].Annotations.ReadOnlyHint {
		t.Fatalf("sandbox_network_policies_list must be readOnlyHint=true")
	}
	if !byName["sandbox_workspace_changes"].Annotations.ReadOnlyHint {
		t.Fatalf("sandbox_workspace_changes must be readOnlyHint=true")
	}
	if !byName["sandbox_workspace_file_write"].Annotations.DestructiveHint {
		t.Fatalf("sandbox_workspace_file_write must be destructiveHint=true")
	}
	if !byName["sandbox_exec_lookup"].Annotations.ReadOnlyHint {
		t.Fatalf("sandbox_exec_lookup must be readOnlyHint=true")
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_exec_lookup","arguments":{"id":"inst-1","client_call_id":"call-99"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_workspace_changes","arguments":{"workspace_id":"ws-1","baseline_snapshot_id":"snap-1"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_workspace_file_read","arguments":{"workspace_id":"ws-1","path":"../../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_workspace_file_read","arguments":{"workspace_id":"ws-1","path":"src/main.go","start_line":1,"end_line":20}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.serveStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("serveStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d responses, want 4:\n%s", len(lines), out.String())
	}
	if sawLookupCallID != "call-99" {
		t.Fatalf("expected lookup client_call_id=call-99, got %q", sawLookupCallID)
	}
	if sawChangesBaseline != "snap-1" {
		t.Fatalf("expected baseline_snapshot_id=snap-1, got %q", sawChangesBaseline)
	}
	if !strings.Contains(lines[2], `"isError":true`) {
		t.Fatalf("expected path traversal rejection on file_read, got %s", lines[2])
	}
	if strings.Contains(lines[3], `"isError":true`) {
		t.Fatalf("expected valid file_read to succeed, got %s", lines[3])
	}
}

func TestMCPOutputTruncationAndCancellationNotification(t *testing.T) {
	truncated := formatBoundedMCPText(strings.Repeat("x", 10000), 1024)
	if len(truncated) > 1024 || !strings.Contains(truncated, "truncated") {
		t.Fatalf("expected bounded truncation <=1024 with notice, got len=%d", len(truncated))
	}

	reqStarted := make(chan struct{})
	reqCancelled := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(reqStarted)
		select {
		case <-r.Context().Done():
			close(reqCancelled)
		case <-time.After(5 * time.Second):
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	pr, pw := io.Pipe()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- srv.serveStdio(context.Background(), pr, &out)
	}()

	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"sandbox_health","arguments":{}}}`+"\n")
	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("backend request did not start")
	}
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":77}}`+"\n")
	select {
	case <-reqCancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected notifications/cancelled to cancel in-flight backend HTTP request")
	}
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("serveStdio: %v", err)
	}
	if !strings.Contains(out.String(), "request cancelled") {
		t.Fatalf("expected cancelled tool response, got %s", out.String())
	}
}
