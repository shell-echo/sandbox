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

func TestMCPNativeWorkspaceAndInstanceFileTools(t *testing.T) {
	var (
		execCalled       bool
		lastPutCT        string
		lastPutQuery     string
		lastPutBytes     []byte
		lastDeleteQuery  string
		lastInstPutQuery string
		lastInstPutBytes []byte
		lastInstDelQuery string
		binaryPayload    = []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe}
		largeTextPayload = strings.Repeat("alpine-no-python3\n", 2000) // > 32 KiB, > 20 KiB legacy limit!
	)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"}]}`))

		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/exec":
			execCalled = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"result":{"stdout":"legacy-exec","stderr":"","exit_code":0}}}`))

		case r.Method == http.MethodGet && r.URL.Path == "/composable/workspaces/ws-1/files":
			p := r.URL.Query().Get("path")
			switch p {
			case "/mnt/user-data/src/app.txt":
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("X-Sandbox-File-Size", "24")
				w.Header().Set("X-Sandbox-File-Sha256", "sha256-app")
				w.Header().Set("X-Sandbox-Workspace-Generation", "4")
				_, _ = w.Write([]byte("line1\nline2\nline3\nline4\n"))
			case "/mnt/projected/custom/DOC.md":
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("X-Sandbox-File-Sha256", "sha256-proj")
				_, _ = w.Write([]byte("# Custom Bundle\n"))
			case "/mnt/user-data/img.png":
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(binaryPayload)
			case "/mnt/user-data/missing.txt":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"success":false,"code":"instance.file_not_found","message":"secret host path /var/lib/docker"}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}

		case r.Method == http.MethodPut && r.URL.Path == "/composable/workspaces/ws-1/files":
			lastPutCT = r.Header.Get("Content-Type")
			lastPutQuery = r.URL.RawQuery
			lastPutBytes, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"path":"` + r.URL.Query().Get("path") + `","size_bytes":` + strings.TrimSpace(string([]byte("12"))) + `}}`))

		case r.Method == http.MethodDelete && r.URL.Path == "/composable/workspaces/ws-1/files":
			lastDeleteQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"path":"` + r.URL.Query().Get("path") + `","deleted":true}}`))

		case r.Method == http.MethodGet && r.URL.Path == "/instances/inst-1/files":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Sandbox-File-Sha256", "sha256-inst")
			if r.URL.Query().Get("path") == "/mnt/projected/pub/README.md" {
				_, _ = w.Write([]byte("projected-doc\nline-two\n"))
				return
			}
			_, _ = w.Write([]byte("inst-a\ninst-b\ninst-c\n"))

		case r.Method == http.MethodPut && r.URL.Path == "/instances/inst-1/files":
			if r.Header.Get("Content-Type") != "application/octet-stream" {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			lastInstPutQuery = r.URL.RawQuery
			lastInstPutBytes, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"path":"` + r.URL.Query().Get("path") + `","appended":true}}`))

		case r.Method == http.MethodDelete && r.URL.Path == "/instances/inst-1/files":
			lastInstDelQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"path":"` + r.URL.Query().Get("path") + `","deleted":true}}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	// 1. Workspace native read (relative path + line slicing + headers).
	msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_file_read", []byte(`{"workspace_id":"ws-1","path":"src/app.txt","start_line":2,"end_line":3,"expected_generation":4}`))
	if isErr || !strings.Contains(msg, `"content":"line2\nline3"`) || !strings.Contains(msg, `"sha256":"sha256-app"`) || !strings.Contains(msg, `"workspace_generation":4`) {
		t.Fatalf("native workspace read failed: isErr=%v msg=%q", isErr, msg)
	}

	// 2. Workspace native read on /mnt/projected!
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_workspace_file_read", []byte(`{"workspace_id":"ws-1","path":"/mnt/projected/custom/DOC.md"}`))
	if isErr || !strings.Contains(msg, "# Custom Bundle") || !strings.Contains(msg, `"path":"/mnt/projected/custom/DOC.md"`) {
		t.Fatalf("native workspace /mnt/projected read failed: isErr=%v msg=%q", isErr, msg)
	}

	// 3. Binary file automatically encodes as base64 without corrupting UTF-8.
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_workspace_file_read", []byte(`{"workspace_id":"ws-1","path":"/mnt/user-data/img.png"}`))
	if isErr || !strings.Contains(msg, `"encoding":"base64"`) {
		t.Fatalf("binary workspace read failed: isErr=%v msg=%q", isErr, msg)
	}

	// 4. Structured 404 (instance.file_not_found) MUST NOT fall back to /exec and MUST NOT leak host path!
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_workspace_file_read", []byte(`{"workspace_id":"ws-1","path":"missing.txt"}`))
	if !isErr || !strings.Contains(msg, "instance.file_not_found") || strings.Contains(msg, "/var/lib/docker") {
		t.Fatalf("structured 404 mismatch: isErr=%v msg=%q", isErr, msg)
	}
	if execCalled {
		t.Fatal("structured 404 instance.file_not_found must NOT trigger legacy /exec fallback")
	}

	// 5. Workspace native write > 20 KiB (works on bare alpine without python3) + application/octet-stream!
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_workspace_file_write", []byte(`{"workspace_id":"ws-1","path":"/mnt/projected/custom/run.sh","content":"`+strings.ReplaceAll(largeTextPayload, "\n", `\n`)+`","mode":"0755","append":true,"expected_generation":4}`))
	if isErr {
		t.Fatalf("native workspace write failed: msg=%q", msg)
	}
	if lastPutCT != "application/octet-stream" || string(lastPutBytes) != largeTextPayload || !strings.Contains(lastPutQuery, "mode=0755") || !strings.Contains(lastPutQuery, "append=true") || !strings.Contains(lastPutQuery, "expected_generation=4") {
		t.Fatalf("native PUT unexpected: ct=%q len=%d query=%q", lastPutCT, len(lastPutBytes), lastPutQuery)
	}
	if execCalled {
		t.Fatal("native PUT /files must NOT invoke /exec")
	}

	// 6. Workspace native write supports empty content ("") and base64 binary content.
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_workspace_file_write", []byte(`{"workspace_id":"ws-1","path":"empty.txt","content":""}`))
	if isErr || len(lastPutBytes) != 0 {
		t.Fatalf("empty file write failed: isErr=%v len=%d msg=%q", isErr, len(lastPutBytes), msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_workspace_file_write", []byte(`{"workspace_id":"ws-1","path":"bin.dat","content":"iVBORwD//g==","encoding":"base64"}`))
	if isErr || !bytes.Equal(lastPutBytes, binaryPayload) {
		t.Fatalf("base64 binary write failed: isErr=%v got=%x want=%x msg=%q", isErr, lastPutBytes, binaryPayload, msg)
	}

	// 7. Workspace native delete.
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_workspace_file_delete", []byte(`{"workspace_id":"ws-1","path":"/mnt/user-data/bin.dat","ignore_missing":true,"expected_generation":4}`))
	if isErr || !strings.Contains(lastDeleteQuery, "ignore_missing=true") || !strings.Contains(lastDeleteQuery, "expected_generation=4") {
		t.Fatalf("workspace file delete failed: isErr=%v query=%q msg=%q", isErr, lastDeleteQuery, msg)
	}

	// 8. Instance-level sandbox_file_read / write / delete (/instances/:id/files).
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_file_read", []byte(`{"id":"inst-1","path":"/mnt/projected/pub/README.md","start_line":2,"end_line":2}`))
	if isErr || !strings.Contains(msg, `"content":"line-two"`) || !strings.Contains(msg, `"sha256":"sha256-inst"`) {
		t.Fatalf("sandbox_file_read failed: isErr=%v msg=%q", isErr, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_file_write", []byte(`{"id":"inst-1","path":"notes.txt","content":"hello","append":true,"mode":"0600"}`))
	if isErr || string(lastInstPutBytes) != "hello" || !strings.Contains(lastInstPutQuery, "path=%2Fmnt%2Fuser-data%2Fnotes.txt") || !strings.Contains(lastInstPutQuery, "mode=0600") {
		t.Fatalf("sandbox_file_write failed: isErr=%v query=%q bytes=%q msg=%q", isErr, lastInstPutQuery, lastInstPutBytes, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_file_delete", []byte(`{"id":"inst-1","path":"notes.txt","ignore_missing":true}`))
	if isErr || !strings.Contains(lastInstDelQuery, "path=%2Fmnt%2Fuser-data%2Fnotes.txt") || !strings.Contains(lastInstDelQuery, "ignore_missing=true") {
		t.Fatalf("sandbox_file_delete failed: isErr=%v query=%q msg=%q", isErr, lastInstDelQuery, msg)
	}

	// 9. Path traversal & out-of-root paths rejected on all file tools.
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"sandbox_file_read", `{"id":"inst-1","path":"/etc/passwd"}`},
		{"sandbox_file_write", `{"id":"inst-1","path":"/mnt/user-data/../escape","content":"x"}`},
		{"sandbox_file_delete", `{"id":"inst-1","path":"/mnt/projected"}`},
		{"sandbox_workspace_file_delete", `{"workspace_id":"ws-1","path":"/mnt/user-data/dir/"}`},
	} {
		if msg, isErr := srv.dispatchTool(context.Background(), tc.tool, []byte(tc.args)); !isErr || !strings.Contains(msg, "invalid path") {
			t.Fatalf("%s(%s): expected invalid path error, got isErr=%v msg=%q", tc.tool, tc.args, isErr, msg)
		}
	}
}

func TestMCPWorkspaceFileLegacyFallbackOnlyOnMissingRouteOrUnsupported(t *testing.T) {
	for _, fallbackStatus := range []int{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented} {
		execCount := 0
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"}]}`))
			case r.URL.Path == "/composable/workspaces/ws-1/files":
				w.WriteHeader(fallbackStatus)
				if fallbackStatus == http.StatusNotFound {
					_, _ = w.Write([]byte("404 page not found"))
				}
			case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/exec":
				execCount++
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true,"data":{"result":{"stdout":"fallback-ok","stderr":"","exit_code":0}}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))

		srv, err := newServer(backend.URL, "tok", backend.Client())
		if err != nil {
			backend.Close()
			t.Fatalf("newServer: %v", err)
		}

		// /mnt/user-data read & write fall back cleanly to legacy /exec.
		if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_file_read", []byte(`{"workspace_id":"ws-1","path":"hello.txt"}`)); isErr || !strings.Contains(msg, "fallback-ok") {
			backend.Close()
			t.Fatalf("status %d read fallback failed: isErr=%v msg=%q", fallbackStatus, isErr, msg)
		}
		if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_file_write", []byte(`{"workspace_id":"ws-1","path":"hello.txt","content":"hi"}`)); isErr || !strings.Contains(msg, "fallback-ok") {
			backend.Close()
			t.Fatalf("status %d write fallback failed: isErr=%v msg=%q", fallbackStatus, isErr, msg)
		}
		if execCount != 2 {
			backend.Close()
			t.Fatalf("status %d: expected 2 legacy /exec calls, got %d", fallbackStatus, execCount)
		}
		// /mnt/projected MUST NOT run legacy /mnt/user-data fallback script.
		if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_file_read", []byte(`{"workspace_id":"ws-1","path":"/mnt/projected/a/DOC.md"}`)); !isErr || !strings.Contains(msg, "/mnt/projected") {
			backend.Close()
			t.Fatalf("status %d /mnt/projected fallback should fail clearly, got isErr=%v msg=%q", fallbackStatus, isErr, msg)
		}
		backend.Close()
	}
}

func TestMCPWorkspaceAsyncExecJobTools(t *testing.T) {
	var sawStartBody string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/exec/jobs":
			raw, _ := io.ReadAll(r.Body)
			sawStartBody = string(raw)
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"wsjob-1","workspace_id":"ws-1","state":"running"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/composable/workspaces/ws-1/exec/jobs/wsjob-1" && r.URL.RawQuery == "after_seq=5":
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"wsjob-1","workspace_id":"ws-1","state":"exited","exit_code":0,"next_seq":6}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/composable/workspaces/ws-1/exec/jobs/wsjob-1/cancel":
			_, _ = w.Write([]byte(`{"success":true,"data":{"job_id":"wsjob-1","workspace_id":"ws-1","state":"cancelled"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_exec_start", []byte(`{"workspace_id":"ws-1","command":"echo hi","capability":"coding","cwd":"/mnt/user-data","timeout_seconds":30,"idle_timeout_seconds":10,"client_call_id":"call-ws-1","expected_generation":2}`))
	if isErr || !strings.Contains(msg, `"job_id":"wsjob-1"`) || !strings.Contains(sawStartBody, `"client_call_id":"call-ws-1"`) || !strings.Contains(sawStartBody, `"expected_generation":2`) {
		t.Fatalf("sandbox_workspace_exec_start failed: isErr=%v msg=%q body=%q", isErr, msg, sawStartBody)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_workspace_exec_poll", []byte(`{"workspace_id":"ws-1","job_id":"wsjob-1","after_seq":5}`))
	if isErr || !strings.Contains(msg, `"state":"exited"`) {
		t.Fatalf("sandbox_workspace_exec_poll failed: isErr=%v msg=%q", isErr, msg)
	}
	msg, isErr = srv.dispatchTool(context.Background(), "sandbox_workspace_exec_cancel", []byte(`{"workspace_id":"ws-1","job_id":"wsjob-1"}`))
	if isErr || !strings.Contains(msg, `"state":"cancelled"`) {
		t.Fatalf("sandbox_workspace_exec_cancel failed: isErr=%v msg=%q", isErr, msg)
	}

	// Disabled capability, path traversal job_id, negative after_seq, invalid expected_generation must fail closed.
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"sandbox_workspace_exec_start", `{"workspace_id":"ws-1","command":"id","capability":"vscode"}`},
		{"sandbox_workspace_exec_start", `{"workspace_id":"ws-1","command":"id","expected_generation":0}`},
		{"sandbox_workspace_exec_poll", `{"workspace_id":"ws-1","job_id":"../escape"}`},
		{"sandbox_workspace_exec_poll", `{"workspace_id":"ws-1","job_id":"wsjob-1","after_seq":-1}`},
		{"sandbox_workspace_exec_cancel", `{"workspace_id":"../bad","job_id":"wsjob-1"}`},
	} {
		if msg, isErr := srv.dispatchTool(context.Background(), tc.tool, []byte(tc.args)); !isErr {
			t.Fatalf("%s(%s): expected error, got %q", tc.tool, tc.args, msg)
		}
	}
}

func TestMCPCustomProjectedMountPath(t *testing.T) {
	// CLI flag & environment variable parsing + validation.
	cfgDefault, err := parseCLIConfig(nil, func(string) string { return "" })
	if err != nil || cfgDefault.ProjectedMountPath != "/mnt/projected" {
		t.Fatalf("default ProjectedMountPath = (%q, %v), want /mnt/projected", cfgDefault.ProjectedMountPath, err)
	}
	cfgEnv, err := parseCLIConfig(nil, func(k string) string {
		if k == "SANDBOX_PROJECTED_MOUNT_PATH" {
			return "/mnt/bundles"
		}
		return ""
	})
	if err != nil || cfgEnv.ProjectedMountPath != "/mnt/bundles" {
		t.Fatalf("env ProjectedMountPath = (%q, %v), want /mnt/bundles", cfgEnv.ProjectedMountPath, err)
	}
	cfgFlag, err := parseCLIConfig([]string{"--projected-mount-path", "/mnt/assets"}, func(k string) string {
		if k == "SANDBOX_PROJECTED_MOUNT_PATH" {
			return "/mnt/bundles"
		}
		return ""
	})
	if err != nil || cfgFlag.ProjectedMountPath != "/mnt/assets" {
		t.Fatalf("flag precedence ProjectedMountPath = (%q, %v), want /mnt/assets", cfgFlag.ProjectedMountPath, err)
	}
	for _, bad := range []string{"/mnt/user-data", "/mnt/a/b", "/etc/assets", "/mnt/Upper", "/mnt/assets/"} {
		if _, err := parseCLIConfig([]string{"--projected-mount-path", bad}, func(string) string { return "" }); err == nil {
			t.Fatalf("expected error for invalid --projected-mount-path %q", bad)
		}
	}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/instances/inst-1/files":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("custom-asset\n"))
		case r.Method == http.MethodGet && r.URL.Path == "/composable/workspaces/ws-1/files":
			w.WriteHeader(http.StatusNotImplemented)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	if err := srv.SetProjectedMountPath("/mnt/assets"); err != nil {
		t.Fatalf("SetProjectedMountPath: %v", err)
	}

	// Tool descriptions reflect configured projected mount path.
	var sawAssetDesc bool
	for _, td := range srv.listTools(context.Background()) {
		if td.Name == "sandbox_file_read" {
			if !strings.Contains(td.Description, "/mnt/assets") || strings.Contains(td.Description, "/mnt/projected") {
				t.Fatalf("sandbox_file_read description = %q, want /mnt/assets", td.Description)
			}
			sawAssetDesc = true
		}
	}
	if !sawAssetDesc {
		t.Fatal("sandbox_file_read tool not found")
	}

	// Configured custom projected mount path is accepted; default /mnt/projected is rejected.
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_file_read", []byte(`{"id":"inst-1","path":"/mnt/assets/pack/info.txt"}`)); isErr || !strings.Contains(msg, "custom-asset") {
		t.Fatalf("custom projected mount read failed: isErr=%v msg=%q", isErr, msg)
	}
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_file_read", []byte(`{"id":"inst-1","path":"/mnt/projected/pack/info.txt"}`)); !isErr || !strings.Contains(msg, "/mnt/assets") {
		t.Fatalf("default path should be rejected when custom projected mount is active: isErr=%v msg=%q", isErr, msg)
	}
	// Legacy fallback error also names the configured projected mount path.
	if msg, isErr := srv.dispatchTool(context.Background(), "sandbox_workspace_file_read", []byte(`{"workspace_id":"ws-1","path":"/mnt/assets/pack/info.txt"}`)); !isErr || !strings.Contains(msg, "/mnt/assets") {
		t.Fatalf("legacy fallback for custom projected mount should fail clearly: isErr=%v msg=%q", isErr, msg)
	}
}
