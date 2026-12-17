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
