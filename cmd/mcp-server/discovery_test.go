package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

func TestComputeCapabilitiesFingerprintDeterminismAndSensitivity(t *testing.T) {
	baseA := []discoveredCapability{
		{
			ID:                   "coding",
			Adapter:              "exec",
			Source:               "builtin",
			Description:          "Shell & code execution",
			Tags:                 []string{"shell", "dev"},
			SupportedAccessModes: []string{"control", "view"},
			Enabled:              boolPtr(true),
		},
		{
			ID:          "browser",
			Adapter:     "cdp",
			Source:      "plugin",
			Description: "Headless Chromium",
			Enabled:     nil, // nil defaults to enabled=true
		},
	}
	// Reordered capabilities and tag/access_mode slices must yield identical fingerprint.
	baseB := []discoveredCapability{
		{
			ID:          "browser",
			Adapter:     "cdp",
			Source:      "plugin",
			Description: "Headless Chromium",
			Enabled:     boolPtr(true),
		},
		{
			ID:                   "coding",
			Adapter:              "exec",
			Source:               "builtin",
			Description:          "Shell & code execution",
			Tags:                 []string{"dev", "shell", "dev"},
			SupportedAccessModes: []string{"view", "control"},
		},
	}

	fpA := computeCapabilitiesFingerprint(baseA)
	fpB := computeCapabilitiesFingerprint(baseB)
	if fpA == "" || fpA != fpB {
		t.Fatalf("expected deterministic identical fingerprints, got %q vs %q", fpA, fpB)
	}

	// Changing adapter, source, description, enabled flag, or IDs MUST change fingerprint.
	variants := []struct {
		name string
		caps []discoveredCapability
	}{
		{
			name: "changed adapter",
			caps: []discoveredCapability{
				baseA[0],
				{ID: "browser", Adapter: "web-vnc", Source: "plugin", Description: "Headless Chromium"},
			},
		},
		{
			name: "changed source",
			caps: []discoveredCapability{
				baseA[0],
				{ID: "browser", Adapter: "cdp", Source: "builtin", Description: "Headless Chromium"},
			},
		},
		{
			name: "changed description",
			caps: []discoveredCapability{
				baseA[0],
				{ID: "browser", Adapter: "cdp", Source: "plugin", Description: "Updated Chromium plugin"},
			},
		},
		{
			name: "changed enabled flag",
			caps: []discoveredCapability{
				baseA[0],
				{ID: "browser", Adapter: "cdp", Source: "plugin", Description: "Headless Chromium", Enabled: boolPtr(false)},
			},
		},
		{
			name: "added plugin",
			caps: append(append([]discoveredCapability(nil), baseA...), discoveredCapability{
				ID:          "sql-inspector",
				Adapter:     "exec",
				Source:      "plugin",
				Description: "SQL helper plugin",
			}),
		},
	}

	for _, tc := range variants {
		if fp := computeCapabilitiesFingerprint(tc.caps); fp == fpA {
			t.Fatalf("variant %q produced unchanged fingerprint %q", tc.name, fp)
		}
	}
}

func TestDiscoveryBackgroundPollerEmitsStdioListChangedAndIgnoresTransientErrors(t *testing.T) {
	var (
		mu       sync.Mutex
		status   = http.StatusOK
		capsBody = `{"success":true,"data":[{"id":"coding","adapter":"exec","source":"builtin","description":"Base shell"}]}`
	)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities" {
			mu.Lock()
			st := status
			body := capsBody
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer backend.Close()

	srv, err := newServer(backend.URL, "tok", backend.Client())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv.SetPollInterval(20 * time.Millisecond)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.serveStdio(ctx, inR, outW)
		_ = outW.Close()
	}()

	lines := make(chan string, 32)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	// 1. Initial tools/list sees only "coding".
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`+"\n")
	select {
	case line := <-lines:
		if !strings.Contains(line, `"coding"`) || strings.Contains(line, `"custom-v1"`) {
			t.Fatalf("unexpected initial tools/list: %s", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial tools/list")
	}

	// 2. Simulate transient 503 error — must NOT emit spurious list_changed.
	mu.Lock()
	status = http.StatusServiceUnavailable
	capsBody = `{"code":"system.error"}`
	mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	select {
	case unexpected := <-lines:
		t.Fatalf("transient 503 must not trigger list_changed, got: %s", unexpected)
	default:
	}

	// 3. Simulate SIGHUP plugin hot-load adding external sandbox.capability/v1 plugin + disabled capability.
	mu.Lock()
	status = http.StatusOK
	capsBody = `{"success":true,"data":[{"id":"coding","adapter":"exec","source":"builtin","description":"Base shell"},{"id":"custom-v1","adapter":"exec","source":"plugin","description":"Hot-loaded plugin"},{"id":"disabled-cap","adapter":"exec","source":"plugin","enabled":false}]}`
	mu.Unlock()

	select {
	case notifLine := <-lines:
		var notif rpcNotification
		if err := json.Unmarshal([]byte(notifLine), &notif); err != nil {
			t.Fatalf("invalid notification JSON %q: %v", notifLine, err)
		}
		if notif.JSONRPC != "2.0" || notif.Method != "notifications/tools/list_changed" {
			t.Fatalf("unexpected notification: %+v", notif)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for notifications/tools/list_changed over stdio")
	}

	// 4. Subsequent tools/list reflects hot-loaded custom-v1 plugin and excludes enabled:false disabled-cap!
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`+"\n")
	select {
	case line := <-lines:
		if !strings.Contains(line, `"custom-v1"`) || !strings.Contains(line, "Hot-loaded plugin") {
			t.Fatalf("refreshed tools/list missing hot-loaded plugin: %s", line)
		}
		if strings.Contains(line, `"disabled-cap"`) {
			t.Fatalf("enabled:false capability must not be exposed in tools/list: %s", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for refreshed tools/list")
	}

	_ = inW.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("serveStdio: %v", err)
	}
}

func TestDiscoveryImmediatePostMutationTriggers(t *testing.T) {
	mutations := []struct {
		name         string
		tool         string
		args         string
		mutateMethod string
		mutatePath   string
		mutateResp   string
	}{
		{
			name:         "reload",
			tool:         "sandbox_capabilities_reload",
			args:         `{}`,
			mutateMethod: http.MethodPost,
			mutatePath:   "/composable/capabilities/reload",
			mutateResp:   `{"success":true,"data":{"reloaded":true}}`,
		},
		{
			name:         "create",
			tool:         "sandbox_workspace_create",
			args:         `{"id":"ws-1","capabilities":["coding"]}`,
			mutateMethod: http.MethodPost,
			mutatePath:   "/composable/workspaces",
			mutateResp:   `{"success":true,"data":{"id":"ws-1","state":"ready"}}`,
		},
		{
			name:         "attach",
			tool:         "sandbox_slot_attach",
			args:         `{"workspace_id":"ws-1","capability":"coding"}`,
			mutateMethod: http.MethodPost,
			mutatePath:   "/composable/workspaces/ws-1/slots",
			mutateResp:   `{"success":true,"data":{"capability":"coding","slot_id":"s-1"}}`,
		},
		{
			name:         "detach",
			tool:         "sandbox_slot_detach",
			args:         `{"workspace_id":"ws-1","capability":"coding"}`,
			mutateMethod: http.MethodDelete,
			mutatePath:   "/composable/workspaces/ws-1/slots/coding",
			mutateResp:   `{"success":true,"data":{"detached":true}}`,
		},
		{
			name:         "ensure",
			tool:         "sandbox_capability_ensure",
			args:         `{"workspace_id":"ws-1","capability":"coding"}`,
			mutateMethod: http.MethodPost,
			mutatePath:   "/composable/workspaces/ws-1/capabilities/coding/ensure",
			mutateResp:   `{"success":true,"data":{"workspace_id":"ws-1","provided_by":"coding"}}`,
		},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu      sync.Mutex
				mutated bool
			)
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet && r.URL.Path == "/composable/capabilities" {
					mu.Lock()
					m := mutated
					mu.Unlock()
					if !m {
						_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec","source":"builtin"}]}`))
					} else {
						_, _ = w.Write([]byte(`{"success":true,"data":[{"id":"coding","adapter":"exec","source":"builtin"},{"id":"hot-plugin","adapter":"exec","source":"plugin"}]}`))
					}
					return
				}
				if r.Method == tc.mutateMethod && r.URL.Path == tc.mutatePath {
					mu.Lock()
					mutated = true
					mu.Unlock()
					_, _ = w.Write([]byte(tc.mutateResp))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer backend.Close()

			// PollInterval stays 0 to prove post-mutation trigger fires immediately without polling!
			srv, err := newServer(backend.URL, "tok", backend.Client())
			if err != nil {
				t.Fatalf("newServer: %v", err)
			}

			input := strings.Join([]string{
				`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
				`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + tc.tool + `","arguments":` + tc.args + `}}`,
			}, "\n") + "\n"

			var out bytes.Buffer
			if err := srv.serveStdio(context.Background(), strings.NewReader(input), &out); err != nil {
				t.Fatalf("serveStdio: %v", err)
			}
			if !strings.Contains(out.String(), `"method":"notifications/tools/list_changed"`) {
				t.Fatalf("expected immediate post-mutation notifications/tools/list_changed for %s, output:\n%s", tc.name, out.String())
			}
		})
	}
}
