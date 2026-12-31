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
	// When /composable/capabilities returns 404, composable tools MUST stay hidden (fail closed).
	if strings.Contains(lines[1], "sandbox_slot_attach") {
		t.Fatalf("composable tools must not be exposed when discovery fails: %s", lines[1])
	}
}

func TestMCPServerDiscoversComposableCapabilitiesAndDispatchesParameterizedTools(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-comp" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"},{"id":"vscode","adapter":"web-vscode"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces":
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":"ws-1","state":"ready","slots":[{"capability":"coding","slot_id":"slot-1","state":"ready"}]}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/slots":
			_, _ = w.Write([]byte(`{"success":true,"data":{"capability":"vscode","slot_id":"slot-2","state":"ready","web_accessible":true}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/composable/workspaces/ws-1/slots/vscode":
			_, _ = w.Write([]byte(`{"success":true,"data":{"workspace_id":"ws-1","capability":"vscode"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok-comp", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_workspace_create","arguments":{"id":"ws-1","capabilities":["coding"]}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_slot_attach","arguments":{"workspace_id":"ws-1","capability":"vscode"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_slot_detach","arguments":{"workspace_id":"ws-1","capability":"vscode"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.serveStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("serveStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d responses, want 4", len(lines))
	}
	if !strings.Contains(lines[0], "sandbox_slot_attach") || !strings.Contains(lines[0], `"vscode"`) || strings.Contains(lines[0], `"jupyter"`) {
		t.Fatalf("tools/list did not constrain schema to discovered capabilities: %s", lines[0])
	}
	if strings.Contains(lines[0], "grant") {
		t.Fatalf("MCP must not expose grant-issuing credentials tool: %s", lines[0])
	}
	if !strings.Contains(lines[2], `\"slot_id\":\"slot-2\"`) {
		t.Fatalf("attach response unexpected: %s", lines[2])
	}
	if !strings.Contains(lines[3], `\"capability\":\"vscode\"`) {
		t.Fatalf("detach response unexpected: %s", lines[3])
	}

	// P1-13 / P1-F: Explicitly calling sandbox_slot_attach OR sandbox_slot_detach for
	// a disabled capability MUST fail closed!
	for _, toolName := range []string{"sandbox_slot_attach", "sandbox_slot_detach"} {
		var blockedOut bytes.Buffer
		blockedReq := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"` + toolName + `","arguments":{"workspace_id":"ws-1","capability":"jupyter"}}}` + "\n"
		if err := srv.serveStdio(context.Background(), strings.NewReader(blockedReq), &blockedOut); err != nil {
			t.Fatalf("serveStdio blocked %s: %v", toolName, err)
		}
		if !strings.Contains(blockedOut.String(), `"isError":true`) || !strings.Contains(blockedOut.String(), "not enabled") {
			t.Fatalf("expected call-time gate to reject disabled jupyter on %s: %s", toolName, blockedOut.String())
		}
	}

	// P1-14 / P1-F: SANDBOX_URL with userinfo or query string MUST be rejected
	// WITHOUT echoing the sensitive URL in the returned error message.
	if _, err := newServer("http://user:supersecret@127.0.0.1:8080", "tok", nil); err == nil || strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("expected redacted userinfo SANDBOX_URL error, got %v", err)
	}
	if _, err := newServer("http://127.0.0.1:8080?token=leak123", "tok", nil); err == nil || strings.Contains(err.Error(), "leak123") {
		t.Fatalf("expected redacted query SANDBOX_URL error, got %v", err)
	}

	// P1-F / P1-05: Raw HTML error bodies AND arbitrary JSON message/nested code
	// fields MUST NOT leak backend secrets or diagnostics.
	if got := sanitizeBackendError(http.StatusInternalServerError, "<html>internal stack trace secret</html>"); strings.Contains(got, "secret") {
		t.Fatalf("expected raw HTML error body redacted, got %q", got)
	}
	if got := sanitizeBackendError(http.StatusBadRequest, `{"code":{"nested":"secret-obj"},"message":"/etc/shadow leak"}`); strings.Contains(got, "secret-obj") || strings.Contains(got, "/etc/shadow") {
		t.Fatalf("P1-05: expected structured backend message and nested code redacted, got %q", got)
	}
	if got := sanitizeBackendError(http.StatusForbidden, `{"code":"forbidden","message":"sensitive internal token xyz"}`); strings.Contains(got, "xyz") || !strings.Contains(got, "forbidden") {
		t.Fatalf("P1-05: expected allow-listed code mapped to fixed message without backend text, got %q", got)
	}
}

func TestMCPServerHardeningPathValidationRedirectAndAccessMode(t *testing.T) {
	var sawRedirected bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			http.Redirect(w, r, "/redirected", http.StatusFound)
		case r.URL.Path == "/redirected":
			sawRedirected = true
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/composable/capabilities":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"},{"id":"vscode","adapter":"web-vscode"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/slots":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if body["access_mode"] == "view" && body["expected_generation"] == float64(2) {
				_, _ = w.Write([]byte(`{"success":true,"data":{"capability":"vscode","slot_id":"slot-v","state":"ready","access_mode":"view"}}`))
				return
			}
			// Simulate server ignoring requested mode (control instead of view)
			_, _ = w.Write([]byte(`{"success":true,"data":{"capability":"vscode","slot_id":"slot-c","state":"ready","access_mode":"control"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	// 1. Redirects must NOT be followed and 3xx must fail closed.
	msg, isErr := srv.dispatchTool(context.Background(), "sandbox_health", json.RawMessage(`{}`))
	if !isErr || sawRedirected || !strings.Contains(msg, "HTTP 302") {
		t.Fatalf("expected 302 redirect fail-closed without following, got isErr=%v sawRedirected=%v msg=%q", isErr, sawRedirected, msg)
	}

	// 2. Path traversal / bad characters in id and workspace_id must be rejected locally.
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"sandbox_inspect", `{"id":"../admin"}`},
		{"sandbox_exec", `{"id":"..","command":"id"}`},
		{"sandbox_slot_attach", `{"workspace_id":"ws/../../x","capability":"vscode"}`},
		{"sandbox_slot_detach", `{"workspace_id":"ws%2f1","capability":"vscode"}`},
	} {
		msg, isErr := srv.dispatchTool(context.Background(), tc.tool, json.RawMessage(tc.args))
		if !isErr || !strings.Contains(msg, "invalid") {
			t.Fatalf("%s(%s): expected invalid path segment error, got isErr=%v msg=%q", tc.tool, tc.args, isErr, msg)
		}
	}

	// 3. sandbox_slot_attach supports access_mode + expected_generation and confirms server access_mode.
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_slot_attach", json.RawMessage(`{"workspace_id":"ws-1","capability":"vscode","access_mode":"view","expected_generation":2}`))
	if isErr || !strings.Contains(msg, `"access_mode":"view"`) {
		t.Fatalf("expected confirmed view attach, got isErr=%v msg=%q", isErr, msg)
	}
	// Mismatched server access_mode must fail closed.
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_slot_attach", json.RawMessage(`{"workspace_id":"ws-1","capability":"vscode","access_mode":"view","expected_generation":1}`))
	if !isErr || !strings.Contains(msg, "expected \"view\"") {
		t.Fatalf("expected mismatched access_mode failure, got isErr=%v msg=%q", isErr, msg)
	}

	// Explicit 0, null, or negative expected_generation must fail closed instead of being silently dropped.
	for _, badArgs := range []string{
		`{"workspace_id":"ws-1","capability":"vscode","expected_generation":0}`,
		`{"workspace_id":"ws-1","capability":"vscode","expected_generation":null}`,
		`{"workspace_id":"ws-1","capability":"vscode","expected_generation":-2}`,
	} {
		msg, isErr = srv.dispatchTool(context.Background(), "sandbox_slot_attach", json.RawMessage(badArgs))
		if !isErr || !strings.Contains(msg, "expected_generation") {
			t.Fatalf("expected expected_generation rejection for %s, got isErr=%v msg=%q", badArgs, isErr, msg)
		}
	}
}

func TestMCPServerAsyncExecJobTools(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/instances/inst-1/exec/jobs":
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"job-1","instance_id":"inst-1","state":"running"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/instances/inst-1/exec/jobs/job-1" && r.URL.RawQuery == "after_seq=2":
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"job-1","instance_id":"inst-1","state":"exited","exit_code":0,"next_seq":3}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/instances/inst-1/exec/jobs/job-1/cancel":
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"job-1","instance_id":"inst-1","state":"cancelled"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	msg, isErr := srv.dispatchTool(context.Background(), "sandbox_exec_start", json.RawMessage(`{"id":"inst-1","command":"echo hi","idle_timeout_seconds":10}`))
	if isErr || !strings.Contains(msg, `"job_id":"job-1"`) {
		t.Fatalf("sandbox_exec_start failed: isErr=%v msg=%q", isErr, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_exec_poll", json.RawMessage(`{"id":"inst-1","job_id":"job-1","after_seq":2}`))
	if isErr || !strings.Contains(msg, `"state":"exited"`) {
		t.Fatalf("sandbox_exec_poll failed: isErr=%v msg=%q", isErr, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_exec_cancel", json.RawMessage(`{"id":"inst-1","job_id":"job-1"}`))
	if isErr || !strings.Contains(msg, `"state":"cancelled"`) {
		t.Fatalf("sandbox_exec_cancel failed: isErr=%v msg=%q", isErr, msg)
	}
	// Reject path traversal on job_id and negative after_seq.
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_exec_poll", json.RawMessage(`{"id":"inst-1","job_id":"../bad"}`))
	if !isErr || !strings.Contains(msg, "invalid job_id") {
		t.Fatalf("expected invalid job_id error, got isErr=%v msg=%q", isErr, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_exec_poll", json.RawMessage(`{"id":"inst-1","job_id":"job-1","after_seq":-1}`))
	if !isErr || !strings.Contains(msg, "after_seq") {
		t.Fatalf("expected invalid after_seq error, got isErr=%v msg=%q", isErr, msg)
	}
}

func TestMCPServerSnapshotTools(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/snapshots":
			_, _ = w.Write([]byte(`{"success":true,"data":{"snapshot_id":"snap-1","workspace_id":"ws-1","sha256":"sha256:abc"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/composable/workspaces/ws-1/snapshots":
			_, _ = w.Write([]byte(`{"success":true,"data":[{"snapshot_id":"snap-1","workspace_id":"ws-1"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-2/snapshots/snap-1/restore":
			_, _ = w.Write([]byte(`{"success":true,"data":{"snapshot_id":"snap-1","workspace_id":"ws-1"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/composable/snapshots/snap-1":
			_, _ = w.Write([]byte(`{"success":true,"data":{"snapshot_id":"snap-1","deleted":true}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_snapshot_create", json.RawMessage(`{"workspace_id":"ws-1","name":"v1","expected_generation":1}`)); isErr || !strings.Contains(msg, `"snapshot_id":"snap-1"`) {
		t.Fatalf("sandbox_snapshot_create failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_snapshot_list", json.RawMessage(`{"workspace_id":"ws-1"}`)); isErr || !strings.Contains(msg, `"snap-1"`) {
		t.Fatalf("sandbox_snapshot_list failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_snapshot_restore", json.RawMessage(`{"workspace_id":"ws-2","snapshot_id":"snap-1","expected_generation":1}`)); isErr || !strings.Contains(msg, `"snap-1"`) {
		t.Fatalf("sandbox_snapshot_restore failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_snapshot_delete", json.RawMessage(`{"snapshot_id":"snap-1"}`)); isErr || !strings.Contains(msg, `"deleted":true`) {
		t.Fatalf("sandbox_snapshot_delete failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_snapshot_create", json.RawMessage(`{"workspace_id":"ws-1","expected_generation":0}`)); !isErr || !strings.Contains(msg, "expected_generation") {
		t.Fatalf("expected expected_generation rejection, got isErr=%v msg=%q", isErr, msg)
	}
}

func TestMCPServerCodeInterpreterTools(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/instances/inst-1/code/contexts":
			_, _ = w.Write([]byte(`{"success":true,"data":{"context_id":"ctx_1234","instance_id":"inst-1","language":"python"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/instances/inst-1/code/contexts/ctx_1234/execute":
			_, _ = w.Write([]byte(`{"success":true,"data":{"context_id":"ctx_1234","execution_count":1,"result":"42","stdout":"","stderr":""}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/instances/inst-1/code/contexts/ctx_1234/reset":
			_, _ = w.Write([]byte(`{"success":true,"data":{"context_id":"ctx_1234","execution_count":0}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/instances/inst-1/code/contexts/ctx_1234":
			_, _ = w.Write([]byte(`{"success":true,"data":{"context_id":"ctx_1234","deleted":true}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	msg, isErr := srv.dispatchTool(context.Background(), "sandbox_code_context_create", json.RawMessage(`{"id":"inst-1"}`))
	if isErr || !strings.Contains(msg, `"context_id":"ctx_1234"`) {
		t.Fatalf("sandbox_code_context_create failed: isErr=%v msg=%q", isErr, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_code_run", json.RawMessage(`{"id":"inst-1","context_id":"ctx_1234","code":"40+2"}`))
	if isErr || !strings.Contains(msg, `"result":"42"`) {
		t.Fatalf("sandbox_code_run failed: isErr=%v msg=%q", isErr, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_code_context_reset", json.RawMessage(`{"id":"inst-1","context_id":"ctx_1234"}`))
	if isErr || !strings.Contains(msg, `"execution_count":0`) {
		t.Fatalf("sandbox_code_context_reset failed: isErr=%v msg=%q", isErr, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_code_context_delete", json.RawMessage(`{"id":"inst-1","context_id":"ctx_1234"}`))
	if isErr || !strings.Contains(msg, `"deleted":true`) {
		t.Fatalf("sandbox_code_context_delete failed: isErr=%v msg=%q", isErr, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_code_run", json.RawMessage(`{"id":"inst-1","context_id":"../bad","code":"1"}`))
	if !isErr || !strings.Contains(msg, "invalid context_id") {
		t.Fatalf("expected invalid context_id error, got isErr=%v msg=%q", isErr, msg)
	}
}

func TestMCPServerPlugAndPlayTools(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"},{"id":"browser","adapter":"cdp"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/capabilities/browser/ensure":
			_, _ = w.Write([]byte(`{"success":true,"data":{"workspace_id":"ws-1","requested_capability":"browser","provided_by":"browser","reused":false}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/exec":
			_, _ = w.Write([]byte(`{"success":true,"data":{"workspace_id":"ws-1","capability":"coding","provided_by":"coding","auto_attached":true,"result":{"stdout":"hello\n","stderr":"","exit_code":0}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/code/contexts":
			_, _ = w.Write([]byte(`{"success":true,"data":{"context_id":"ctx_ws1","workspace_id":"ws-1","capability":"coding","provided_by":"coding","auto_attached":true}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/code/contexts/ctx_ws1/execute":
			_, _ = w.Write([]byte(`{"success":true,"data":{"context_id":"ctx_ws1","workspace_id":"ws-1","execution_count":1,"result":"42","stdout":"","stderr":""}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/code/contexts/ctx_ws1/reset":
			_, _ = w.Write([]byte(`{"success":true,"data":{"context_id":"ctx_ws1","workspace_id":"ws-1","execution_count":0}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/composable/workspaces/ws-1/code/contexts/ctx_ws1":
			_, _ = w.Write([]byte(`{"success":true,"data":{"context_id":"ctx_ws1","deleted":true}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_capability_ensure", json.RawMessage(`{"workspace_id":"ws-1","capability":"browser"}`)); isErr || !strings.Contains(msg, `"provided_by":"browser"`) {
		t.Fatalf("sandbox_capability_ensure failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_exec", json.RawMessage(`{"workspace_id":"ws-1","command":"echo hello"}`)); isErr || !strings.Contains(msg, `"auto_attached":true`) {
		t.Fatalf("sandbox_workspace_exec failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_code_context_create", json.RawMessage(`{"workspace_id":"ws-1"}`)); isErr || !strings.Contains(msg, `"context_id":"ctx_ws1"`) {
		t.Fatalf("sandbox_workspace_code_context_create failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_code_run", json.RawMessage(`{"workspace_id":"ws-1","context_id":"ctx_ws1","code":"40+2"}`)); isErr || !strings.Contains(msg, `"result":"42"`) {
		t.Fatalf("sandbox_workspace_code_run failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_code_context_reset", json.RawMessage(`{"workspace_id":"ws-1","context_id":"ctx_ws1"}`)); isErr || !strings.Contains(msg, `"execution_count":0`) {
		t.Fatalf("sandbox_workspace_code_context_reset failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_code_context_delete", json.RawMessage(`{"workspace_id":"ws-1","context_id":"ctx_ws1"}`)); isErr || !strings.Contains(msg, `"deleted":true`) {
		t.Fatalf("sandbox_workspace_code_context_delete failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_capability_ensure", json.RawMessage(`{"workspace_id":"ws-1","capability":"vscode"}`)); !isErr || !strings.Contains(msg, "not enabled") {
		t.Fatalf("expected disabled capability rejection, got isErr=%v msg=%q", isErr, msg)
	}
}

func TestMCPServer_ResponseBodyLimitStrictArgsAndNetworkPolicies(t *testing.T) {
	exact4MiB := strings.Repeat("a", maxHTTPBodyBytes)
	over4MiB := strings.Repeat("b", maxHTTPBodyBytes+1)
	var lastWSCreateBody string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			_, _ = w.Write([]byte(exact4MiB))
		case r.Method == http.MethodGet && r.URL.Path == "/instances":
			_, _ = w.Write([]byte(over4MiB))
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/composable/network-policies":
			_, _ = w.Write([]byte(`{"success":true,"data":[{"ref":"dev-web","allowed_hosts":["docs.python.org"],"allowed_ports":[443],"allow_redirects":false}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/composable/workspaces/ws-net/egress/events":
			_, _ = w.Write([]byte(`{"success":true,"data":{"workspace_id":"ws-net","events":[{"policy_ref":"dev-web","host":"evil.example.com","decision":"deny","reason":"policy_host_or_port_denied"}],"dropped_allow":0,"dropped_critical":0,"total_recorded":1}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces":
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			lastWSCreateBody = buf.String()
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":"ws-net","network_policy_ref":"dev-web"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	// 1. Exact 4 MiB response succeeds (truncated cleanly to default 64 KiB MCP output budget); 4 MiB + 1 fails closed.
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_health", json.RawMessage(`{}`)); isErr || len(msg) > defaultMaxMCPOutputBytes || !strings.Contains(msg, "truncated") {
		t.Fatalf("exact 4 MiB response should succeed with bounded truncation: isErr=%v len=%d", isErr, len(msg))
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_list", json.RawMessage(`{}`)); !isErr || !strings.Contains(msg, "exceeded 4 MiB limit") {
		t.Fatalf("4 MiB + 1 response must fail closed, got isErr=%v msg=%q", isErr, msg)
	}

	// 2. Strict JSON decoding rejects unknown fields across tools and tools/call params.
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"sandbox_health", `{"extra":1}`},
		{"sandbox_create", `{"name":"demo","workload":"shell","privileged":true}`},
		{"sandbox_exec", `{"id":"inst-1","command":"id","unknown":true}`},
		{"sandbox_workspace_create", `{"id":"ws-1","capabilities":["coding"],"extra":"nope"}`},
	} {
		if msg, isErr := srv.dispatchTool(context.Background(), tc.tool, json.RawMessage(tc.args)); !isErr || !strings.Contains(msg, "invalid arguments") {
			t.Fatalf("tool %s with unknown field %s must fail closed, got isErr=%v msg=%q", tc.tool, tc.args, isErr, msg)
		}
	}
	badParamsResp := srv.handleRequest(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`99`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"sandbox_health","arguments":{},"unexpected":1}`),
	})
	if badParamsResp == nil || badParamsResp.Error == nil || badParamsResp.Error.Code != -32602 {
		t.Fatalf("tools/call with unknown param field must return -32602, got %+v", badParamsResp)
	}

	// 3. Network policy discovery and workspace network_policy_ref forwarding work cleanly.
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_network_policies_list", json.RawMessage(`{}`)); isErr || !strings.Contains(msg, `"ref":"dev-web"`) {
		t.Fatalf("sandbox_network_policies_list failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_create", json.RawMessage(`{"id":"ws-net","capabilities":["coding"],"network_policy_ref":"dev-web"}`)); isErr || !strings.Contains(msg, `"network_policy_ref":"dev-web"`) || !strings.Contains(lastWSCreateBody, `"network_policy_ref":"dev-web"`) {
		t.Fatalf("sandbox_workspace_create with network_policy_ref failed: isErr=%v msg=%q sent=%q", isErr, msg, lastWSCreateBody)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_egress_events", json.RawMessage(`{"workspace_id":"ws-net","limit":10}`)); isErr || !strings.Contains(msg, `"reason":"policy_host_or_port_denied"`) {
		t.Fatalf("sandbox_workspace_egress_events failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_egress_events", json.RawMessage(`{"workspace_id":"ws-net","limit":999}`)); !isErr || !strings.Contains(msg, "invalid limit") {
		t.Fatalf("sandbox_workspace_egress_events oversized limit should fail closed, got isErr=%v msg=%q", isErr, msg)
	}
}

func TestMCPSlotDetachRejectsInvalidExpectedGeneration(t *testing.T) {
	deleteCalled := false
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"}]}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/composable/workspaces/"):
			deleteCalled = true
			if r.Header.Get("If-Match") != `"3"` {
				w.WriteHeader(http.StatusPreconditionRequired)
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"data":{"detached":true}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	for _, badArgs := range []string{
		`{"workspace_id":"ws-1","capability":"coding","expected_generation":0}`,
		`{"workspace_id":"ws-1","capability":"coding","expected_generation":null}`,
		`{"workspace_id":"ws-1","capability":"coding","expected_generation":-1}`,
		`{"workspace_id":"ws-1","capability":"coding","expected_generation":"3"}`,
	} {
		msg, isErr := srv.dispatchTool(context.Background(), "sandbox_slot_detach", json.RawMessage(badArgs))
		if !isErr || !strings.Contains(msg, "invalid expected_generation") {
			t.Fatalf("expected invalid expected_generation error for %s, got isErr=%v msg=%q", badArgs, isErr, msg)
		}
		if deleteCalled {
			t.Fatalf("backend DELETE must NOT be called for invalid args %s", badArgs)
		}
	}

	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_slot_detach", json.RawMessage(`{"workspace_id":"ws-1","capability":"coding","expected_generation":3}`)); isErr {
		t.Fatalf("valid expected_generation=3 should succeed, got %q", msg)
	}
	if !deleteCalled {
		t.Fatal("expected valid expected_generation=3 to invoke backend DELETE with If-Match")
	}
}

func TestMCPProtocolVersionNegotiationPingAndToolCatalog(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/composable/capabilities" {
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec","source":"builtin"}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	// Default & 2025-03-26 initialize advertise listChanged=true.
	resp2025 := srv.handleRequest(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  "initialize",
		Params:  json.RawMessage(`{"protocolVersion":"2025-03-26","clientInfo":{"name":"test"}}`),
	})
	raw2025, _ := json.Marshal(resp2025)
	if !strings.Contains(string(raw2025), `"protocolVersion":"2025-03-26"`) || !strings.Contains(string(raw2025), `"listChanged":true`) {
		t.Fatalf("unexpected 2025-03-26 initialize response: %s", raw2025)
	}

	// Legacy 2024-11-05 client negotiates 2024-11-05 cleanly.
	respLegacy := srv.handleRequest(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`2`),
		Method:  "initialize",
		Params:  json.RawMessage(`{"protocolVersion":"2024-11-05"}`),
	})
	rawLegacy, _ := json.Marshal(respLegacy)
	if !strings.Contains(string(rawLegacy), `"protocolVersion":"2024-11-05"`) || !strings.Contains(string(rawLegacy), `"listChanged":true`) {
		t.Fatalf("unexpected 2024-11-05 initialize response: %s", rawLegacy)
	}

	// Ping returns empty result object.
	pingResp := srv.handleRequest(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`3`),
		Method:  "ping",
	})
	if pingResp == nil || pingResp.Error != nil {
		t.Fatalf("ping failed: %+v", pingResp)
	}

	// Verify all new tools appear in tools/list with annotations.
	tools := srv.listTools(context.Background())
	have := make(map[string]bool, len(tools))
	for _, td := range tools {
		if td.Annotations == nil {
			t.Fatalf("tool %q missing annotations", td.Name)
		}
		have[td.Name] = true
	}
	for _, want := range []string{
		"sandbox_file_read",
		"sandbox_file_write",
		"sandbox_file_delete",
		"sandbox_workspace_file_read",
		"sandbox_workspace_file_write",
		"sandbox_workspace_file_delete",
		"sandbox_workspace_exec_start",
		"sandbox_workspace_exec_poll",
		"sandbox_workspace_exec_cancel",
		"sandbox_capabilities_reload",
	} {
		if !have[want] {
			t.Fatalf("tools/list missing expected tool %q", want)
		}
	}

	// File error codes sanitize cleanly without leaking backend messages.
	if got := sanitizeBackendError(http.StatusForbidden, `{"code":"instance.file_symlink_blocked","message":"/host/secret/path"}`); !strings.Contains(got, "instance.file_symlink_blocked") || strings.Contains(got, "/host/secret/path") {
		t.Fatalf("unexpected sanitized file error: %q", got)
	}
}
