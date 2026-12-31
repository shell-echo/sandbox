// Command mcp-server exposes sandbox lifecycle controls as a standard
// Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio or Streamable HTTP.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	mcpProtocolVersion       = "2025-03-26"
	mcpLegacyProtocolVersion = "2024-11-05"
	maxMCPRequestBytes       = 1 << 20
	maxHTTPBodyBytes         = 4 << 20
	defaultBackendTimeout    = 30 * time.Second
	defaultExecHTTPTimeout   = 45 * time.Second
	maxExecTimeoutSeconds    = 300
)

var errBackendResponseTooLarge = errors.New("backend response exceeded 4 MiB limit")

func decodeStrictArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("arguments must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDefinition struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	InputSchema map[string]any   `json:"inputSchema"`
	Annotations *toolAnnotations `json:"annotations,omitempty"`
}

type inflightCancel struct {
	cancel context.CancelFunc
}

type server struct {
	baseURL            string
	token              string
	client             *http.Client
	maxOutputBytes     int
	projectedMountPath string

	inflightMu sync.Mutex
	inflight   map[string]*inflightCancel

	capMu        sync.RWMutex
	capSnap      capabilitySnapshot
	pollInterval time.Duration

	hub *notificationHub
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func newServer(baseURL, token string, client *http.Client) (*server, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("invalid SANDBOX_URL: must be an http(s) origin without credentials, query, or fragment")
	}
	trimmedToken := strings.TrimSpace(token)
	if trimmedToken != "" && parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) && os.Getenv("SANDBOX_ALLOW_INSECURE_HTTP") != "1" {
		return nil, errors.New("refusing to send SANDBOX_TOKEN over non-loopback plaintext http:// (use https:// or set SANDBOX_ALLOW_INSECURE_HTTP=1)")
	}
	if client == nil {
		client = &http.Client{}
	} else {
		cloned := *client
		client = &cloned
	}
	if client.CheckRedirect == nil {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	maxOut := defaultMaxMCPOutputBytes
	if rawMax := strings.TrimSpace(os.Getenv("SANDBOX_MCP_MAX_OUTPUT_BYTES")); rawMax != "" {
		if parsedMax, pErr := strconv.Atoi(rawMax); pErr == nil && parsedMax > 0 {
			maxOut = min(parsedMax, hardMaxMCPOutputBytes)
		}
	}
	projectedPath, err := validateProjectedMountPath(os.Getenv("SANDBOX_PROJECTED_MOUNT_PATH"))
	if err != nil {
		return nil, fmt.Errorf("invalid SANDBOX_PROJECTED_MOUNT_PATH: %w", err)
	}
	return &server{
		baseURL:            baseURL,
		token:              trimmedToken,
		client:             client,
		maxOutputBytes:     maxOut,
		projectedMountPath: projectedPath,
		inflight:           make(map[string]*inflightCancel),
		hub:                newNotificationHub(),
	}, nil
}

func validatePathSegment(raw, field string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 128 || v == "." || v == ".." {
		return "", fmt.Errorf("invalid %s: must be a non-empty identifier without path traversal", field)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return "", fmt.Errorf("invalid %s: contains disallowed character", field)
		}
	}
	return v, nil
}

func (s *server) tools() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "sandbox_health",
			Description: "Check sandbox server health.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		},
		{
			Name:        "sandbox_list",
			Description: "List sandbox instances.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		},
		{
			Name:        "sandbox_create",
			Description: "Create a new sandbox instance.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name", "workload"},
				"properties": map[string]any{
					"name":             map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "description": "Sandbox instance name"},
					"workload":         map[string]any{"type": "string", "enum": []string{"shell"}, "description": "Workload type (shell)"},
					"workspace_volume": map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "Optional logical persistent workspace volume name mounted at /mnt/user-data"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_inspect",
			Description: "Inspect an existing sandbox instance by ID.",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{"id"},
				"properties":           map[string]any{"id": map[string]any{"type": "string"}},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_start",
			Description: "Start a stopped sandbox instance by ID.",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{"id"},
				"properties":           map[string]any{"id": map[string]any{"type": "string"}},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_stop",
			Description: "Stop a running sandbox instance by ID.",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{"id"},
				"properties":           map[string]any{"id": map[string]any{"type": "string"}},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_exec",
			Description: "Execute a bounded shell command inside a running sandbox instance.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "command"},
				"properties": map[string]any{
					"id":              map[string]any{"type": "string"},
					"command":         map[string]any{"type": "string"},
					"cwd":             map[string]any{"type": "string"},
					"timeout_seconds": map[string]any{"type": "integer"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_exec_start",
			Description: "Start an asynchronous streamable shell command job inside a running sandbox instance.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "command"},
				"properties": map[string]any{
					"id":                   map[string]any{"type": "string"},
					"command":              map[string]any{"type": "string"},
					"cwd":                  map[string]any{"type": "string"},
					"timeout_seconds":      map[string]any{"type": "integer", "minimum": 1, "maximum": 300},
					"idle_timeout_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": 300},
					"client_call_id":       map[string]any{"type": "string", "maxLength": 128, "description": "Optional durable harness idempotency key for crash-recovery reconciliation"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_exec_lookup",
			Description: "Look up an existing async exec job by its durable harness client_call_id idempotency key.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "client_call_id"},
				"properties": map[string]any{
					"id":             map[string]any{"type": "string"},
					"client_call_id": map[string]any{"type": "string", "maxLength": 128},
					"after_seq":      map[string]any{"type": "integer", "minimum": 0},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_exec_poll",
			Description: "Poll incremental stdout/stderr chunks and state of an async exec job.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "job_id"},
				"properties": map[string]any{
					"id":        map[string]any{"type": "string"},
					"job_id":    map[string]any{"type": "string"},
					"after_seq": map[string]any{"type": "integer", "minimum": 0},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_exec_cancel",
			Description: "Cancel a running asynchronous exec job.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "job_id"},
				"properties": map[string]any{
					"id":     map[string]any{"type": "string"},
					"job_id": map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_code_context_create",
			Description: "Create a persistent stateful Python code interpreter context inside a running sandbox instance.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id":       map[string]any{"type": "string"},
					"language": map[string]any{"type": "string", "enum": []string{"python"}},
					"cwd":      map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_code_run",
			Description: "Execute Python code inside a persistent stateful code interpreter context, preserving variables and imports across calls.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "context_id", "code"},
				"properties": map[string]any{
					"id":              map[string]any{"type": "string"},
					"context_id":      map[string]any{"type": "string"},
					"code":            map[string]any{"type": "string"},
					"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 300},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_code_context_reset",
			Description: "Restart a stateful code interpreter kernel and clear its in-memory variables.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "context_id"},
				"properties": map[string]any{
					"id":         map[string]any{"type": "string"},
					"context_id": map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_code_context_delete",
			Description: "Terminate and delete a stateful code interpreter context.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "context_id"},
				"properties": map[string]any{
					"id":         map[string]any{"type": "string"},
					"context_id": map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_remove",
			Description: "Remove a sandbox instance by ID.",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{"id"},
				"properties":           map[string]any{"id": map[string]any{"type": "string"}},
				"additionalProperties": false,
			},
		},
	}
}

func (s *server) allInstanceTools() []toolDefinition {
	tools := s.tools()
	tools = append(tools, s.harnessInstanceTools()...)
	return tools
}

type backendResponse struct {
	Status  int
	Headers http.Header
	Body    []byte
}

func (s *server) callBackend(ctx context.Context, method, path string, body []byte) (int, string, error) {
	return s.callBackendWithTimeout(ctx, defaultBackendTimeout, method, path, body)
}

func (s *server) callBackendWithHeaders(ctx context.Context, method, path string, body []byte, extraHeaders map[string]string) (int, string, error) {
	return s.callBackendWithTimeoutAndHeaders(ctx, defaultBackendTimeout, method, path, body, extraHeaders)
}

func (s *server) callBackendWithTimeout(ctx context.Context, timeout time.Duration, method, path string, body []byte) (int, string, error) {
	return s.callBackendWithTimeoutAndHeaders(ctx, timeout, method, path, body, nil)
}

func (s *server) callBackendWithTimeoutAndHeaders(ctx context.Context, timeout time.Duration, method, path string, body []byte, extraHeaders map[string]string) (int, string, error) {
	contentType := ""
	if len(body) > 0 {
		contentType = "application/json"
	}
	resp, err := s.callBackendRaw(ctx, timeout, method, path, contentType, body, extraHeaders)
	return resp.Status, string(resp.Body), err
}

func (s *server) callBackendRaw(ctx context.Context, timeout time.Duration, method, path, contentType string, body []byte, extraHeaders map[string]string) (backendResponse, error) {
	if timeout <= 0 {
		timeout = defaultBackendTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, s.baseURL+path, r)
	if err != nil {
		return backendResponse{}, err
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if contentType != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", contentType)
	}
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return backendResponse{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes+1))
	if err != nil {
		return backendResponse{Status: resp.StatusCode, Headers: resp.Header.Clone()}, err
	}
	if int64(len(raw)) > maxHTTPBodyBytes {
		return backendResponse{Status: resp.StatusCode, Headers: resp.Header.Clone()}, errBackendResponseTooLarge
	}
	return backendResponse{Status: resp.StatusCode, Headers: resp.Header.Clone(), Body: raw}, nil
}

func (s *server) discoverComposableCapabilities(ctx context.Context) ([]string, bool) {
	_, enabled, avail, _, err := s.refreshCapabilities(ctx)
	if err != nil || !avail {
		return nil, false
	}
	return enabled, true
}

func containsString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func (s *server) composableTools(enabledCaps []string) []toolDefinition {
	snap := s.currentCapabilitySnapshot()
	capItemSchema := map[string]any{
		"type":        "string",
		"enum":        enabledCaps,
		"description": capabilitySchemaDescription(snap.capabilities),
	}
	return []toolDefinition{
		{
			Name:        "sandbox_capabilities_list",
			Description: "List composable capabilities enabled and authorized for the current caller.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		},
		{
			Name:        "sandbox_capabilities_reload",
			Description: "Hot-reload composable capability plugins on the sandbox server and immediately refresh discovered MCP tools.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		},
		{
			Name:        "sandbox_network_policies_list",
			Description: "List operator-predefined outbound network policies available for composable workspaces.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		},
		{
			Name:        "sandbox_workspace_egress_events",
			Description: "Inspect recent sanitized outbound egress allow/deny/quota events for a composable workspace.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id"},
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "description": "Workspace identifier"},
					"limit":        map[string]any{"type": "integer", "minimum": 1, "maximum": 64, "description": "Maximum number of recent events to return (default 64)"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_create",
			Description: "Create a composable workspace with one or more enabled capabilities.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "capabilities"},
				"properties": map[string]any{
					"id":                 map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "description": "Workspace identifier"},
					"capabilities":       map[string]any{"type": "array", "minItems": 1, "items": capItemSchema, "description": "Initial enabled capabilities to attach"},
					"network_policy_ref": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "description": "Optional operator-predefined outbound network policy reference"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_inspect",
			Description: "Inspect an existing composable workspace and its attached slots.",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{"id"},
				"properties":           map[string]any{"id": map[string]any{"type": "string"}},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_slot_attach",
			Description: "Attach an enabled capability slot to an existing composable workspace.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "capability"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"capability":          capItemSchema,
					"access_mode":         map[string]any{"type": "string", "enum": []string{"view", "control"}, "description": "Optional slot access mode ('view' or 'control')"},
					"expected_generation": map[string]any{"type": "integer", "minimum": 1, "description": "Optional optimistic concurrency workspace generation"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_capability_ensure",
			Description: "Idempotently ensure a capability is plugged into a running workspace (reusing an existing direct or composite slot, or hot-attaching on demand over the shared workspace).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "capability"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"capability":          capItemSchema,
					"access_mode":         map[string]any{"type": "string", "enum": []string{"view", "control"}},
					"expected_generation": map[string]any{"type": "integer", "minimum": 1},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_exec",
			Description: "Execute a shell command inside a composable workspace, automatically plugging in the required capability (default 'coding') if not yet attached.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "command"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"command":             map[string]any{"type": "string"},
					"capability":          capItemSchema,
					"cwd":                 map[string]any{"type": "string"},
					"timeout_seconds":     map[string]any{"type": "integer", "minimum": 1, "maximum": 300},
					"expected_generation": map[string]any{"type": "integer", "minimum": 1},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_code_context_create",
			Description: "Start a persistent sub-5ms stateful Python code interpreter context inside a composable workspace (auto-attaching the target capability slot on demand).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"capability":          capItemSchema,
					"language":            map[string]any{"type": "string", "enum": []string{"python"}},
					"cwd":                 map[string]any{"type": "string"},
					"expected_generation": map[string]any{"type": "integer", "minimum": 1},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_code_run",
			Description: "Execute Python code inside a composable workspace's persistent stateful Python kernel, retaining variables and imports across calls.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "context_id", "code"},
				"properties": map[string]any{
					"workspace_id":    map[string]any{"type": "string"},
					"context_id":      map[string]any{"type": "string"},
					"code":            map[string]any{"type": "string"},
					"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 300},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_code_context_reset",
			Description: "Restart a workspace's persistent Python kernel and clear its in-memory variables.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "context_id"},
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string"},
					"context_id":   map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_code_context_delete",
			Description: "Terminate and delete a workspace's stateful Python code interpreter context.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "context_id"},
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string"},
					"context_id":   map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_slot_detach",
			Description: "Detach and destroy a capability slot from a composable workspace.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "capability"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"capability":          capItemSchema,
					"expected_generation": map[string]any{"type": "integer", "minimum": 1, "description": "Optional optimistic concurrency workspace generation sent via If-Match"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_snapshot_create",
			Description: "Create an immutable SHA-256-verified checkpoint snapshot of a composable workspace.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"name":                map[string]any{"type": "string", "maxLength": 64},
					"description":         map[string]any{"type": "string", "maxLength": 256},
					"expected_generation": map[string]any{"type": "integer", "minimum": 1},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_snapshot_list",
			Description: "List workspace snapshots owned by the caller tenant (optionally filtered by workspace_id).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_snapshot_restore",
			Description: "Restore a same-tenant snapshot into a target composable workspace (rollback or cross-workspace clone).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "snapshot_id"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"snapshot_id":         map[string]any{"type": "string"},
					"expected_generation": map[string]any{"type": "integer", "minimum": 1},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_snapshot_delete",
			Description: "Permanently delete a tenant-owned workspace snapshot.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"snapshot_id"},
				"properties": map[string]any{
					"snapshot_id": map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
	}
}

func (s *server) listTools(ctx context.Context) []toolDefinition {
	tools := s.allInstanceTools()
	if caps, ok := s.discoverComposableCapabilities(ctx); ok {
		snap := s.currentCapabilitySnapshot()
		capItemSchema := map[string]any{
			"type":        "string",
			"enum":        caps,
			"description": capabilitySchemaDescription(snap.capabilities),
		}
		tools = append(tools, s.composableTools(caps)...)
		tools = append(tools, s.harnessComposableTools(capItemSchema)...)
	}
	return applyToolAnnotations(tools)
}

func negotiateMCPProtocolVersion(params json.RawMessage) string {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 {
		return mcpProtocolVersion
	}
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(trimmed, &p); err == nil {
		if strings.TrimSpace(p.ProtocolVersion) == mcpLegacyProtocolVersion {
			return mcpLegacyProtocolVersion
		}
	}
	return mcpProtocolVersion
}

func (s *server) handleRequest(ctx context.Context, req rpcRequest) *rpcResponse {
	if req.Method == "notifications/initialized" {
		return nil
	}
	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": negotiateMCPProtocolVersion(req.Params),
				"capabilities": map[string]any{
					"tools": map[string]any{
						"listChanged": true,
					},
				},
				"serverInfo": map[string]any{"name": "sandbox-mcp", "version": "1.0.0"},
			},
		}
	case "ping":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.listTools(ctx)},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := decodeStrictArgs(req.Params, &params); err != nil {
			return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		text, isErr := s.dispatchTool(ctx, params.Name, params.Arguments)
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}
	default:
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}}
	}
}

func (s *server) dispatchTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, bool) {
	rejectExtraArgs := func() error {
		var empty struct{}
		if err := decodeStrictArgs(rawArgs, &empty); err != nil {
			return fmt.Errorf("invalid arguments: unexpected or malformed fields")
		}
		return nil
	}
	extractID := func() (string, error) {
		var a struct {
			ID string `json:"id"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %v", err)
		}
		if strings.TrimSpace(a.ID) == "" {
			return "", fmt.Errorf("missing required string argument: id")
		}
		safeID, err := validatePathSegment(a.ID, "id")
		if err != nil {
			return "", err
		}
		return url.PathEscape(safeID), nil
	}

	var (
		status              int
		body                string
		formattedText       string
		useFormatted        bool
		mutatesCapabilities bool
		err                 error
	)
	switch name {
	case "sandbox_health":
		if argErr := rejectExtraArgs(); argErr != nil {
			return argErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, "/health", nil)
	case "sandbox_list":
		if argErr := rejectExtraArgs(); argErr != nil {
			return argErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, "/instances", nil)
	case "sandbox_create":
		var a struct {
			Name            string `json:"name"`
			Workload        string `json:"workload"`
			WorkspaceVolume string `json:"workspace_volume,omitempty"`
		}
		if argErr := decodeStrictArgs(rawArgs, &a); argErr != nil {
			return fmt.Sprintf("invalid arguments: %v", argErr), true
		}
		if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.Workload) == "" {
			return "missing required arguments: name and workload", true
		}
		reqMap := map[string]any{
			"name":     a.Name,
			"workload": a.Workload,
		}
		if a.WorkspaceVolume != "" {
			reqMap["workspace_volume"] = a.WorkspaceVolume
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/instances", payload)
	case "sandbox_inspect":
		id, idErr := extractID()
		if idErr != nil {
			return idErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, "/instances/"+id, nil)
	case "sandbox_start":
		id, idErr := extractID()
		if idErr != nil {
			return idErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodPost, "/instances/"+id+"/start", nil)
	case "sandbox_stop":
		id, idErr := extractID()
		if idErr != nil {
			return idErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodPost, "/instances/"+id+"/stop", nil)
	case "sandbox_exec":
		var a struct {
			ID             string `json:"id"`
			Command        string `json:"command"`
			Cwd            string `json:"cwd,omitempty"`
			TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.Command) == "" {
			return "missing required arguments: id and command", true
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return idErr.Error(), true
		}
		reqTimeout := defaultBackendTimeout
		if a.TimeoutSeconds > 0 {
			clamped := a.TimeoutSeconds
			if clamped > maxExecTimeoutSeconds {
				clamped = maxExecTimeoutSeconds
			}
			if candidate := time.Duration(clamped)*time.Second + 15*time.Second; candidate > reqTimeout {
				reqTimeout = candidate
			}
		}
		payload, _ := json.Marshal(map[string]any{
			"command":         a.Command,
			"cwd":             a.Cwd,
			"timeout_seconds": a.TimeoutSeconds,
		})
		status, body, err = s.callBackendWithTimeout(ctx, reqTimeout, http.MethodPost, "/instances/"+url.PathEscape(safeID)+"/exec", payload)
	case "sandbox_exec_start":
		var a struct {
			ID                 string `json:"id"`
			Command            string `json:"command"`
			Cwd                string `json:"cwd,omitempty"`
			TimeoutSeconds     int    `json:"timeout_seconds,omitempty"`
			IdleTimeoutSeconds int    `json:"idle_timeout_seconds,omitempty"`
			ClientCallID       string `json:"client_call_id,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.Command) == "" {
			return "missing required arguments: id and command", true
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return idErr.Error(), true
		}
		reqMap := map[string]any{"command": a.Command}
		if a.Cwd != "" {
			reqMap["cwd"] = a.Cwd
		}
		if a.TimeoutSeconds != 0 {
			reqMap["timeout_seconds"] = a.TimeoutSeconds
		}
		if a.IdleTimeoutSeconds != 0 {
			reqMap["idle_timeout_seconds"] = a.IdleTimeoutSeconds
		}
		if strings.TrimSpace(a.ClientCallID) != "" {
			reqMap["client_call_id"] = strings.TrimSpace(a.ClientCallID)
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/instances/"+url.PathEscape(safeID)+"/exec/jobs", payload)
	case "sandbox_exec_poll":
		var a struct {
			ID       string `json:"id"`
			JobID    string `json:"job_id"`
			AfterSeq int64  `json:"after_seq,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.JobID) == "" {
			return "missing required arguments: id and job_id", true
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return idErr.Error(), true
		}
		safeJobID, jErr := validatePathSegment(a.JobID, "job_id")
		if jErr != nil {
			return jErr.Error(), true
		}
		if a.AfterSeq < 0 {
			return "invalid after_seq: must be >= 0", true
		}
		path := "/instances/" + url.PathEscape(safeID) + "/exec/jobs/" + url.PathEscape(safeJobID)
		if a.AfterSeq > 0 {
			path += fmt.Sprintf("?after_seq=%d", a.AfterSeq)
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, path, nil)
	case "sandbox_exec_cancel":
		var a struct {
			ID    string `json:"id"`
			JobID string `json:"job_id"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.JobID) == "" {
			return "missing required arguments: id and job_id", true
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return idErr.Error(), true
		}
		safeJobID, jErr := validatePathSegment(a.JobID, "job_id")
		if jErr != nil {
			return jErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodPost, "/instances/"+url.PathEscape(safeID)+"/exec/jobs/"+url.PathEscape(safeJobID)+"/cancel", nil)
	case "sandbox_code_context_create":
		var a struct {
			ID       string `json:"id"`
			Language string `json:"language,omitempty"`
			Cwd      string `json:"cwd,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.ID) == "" {
			return "missing required argument: id", true
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return idErr.Error(), true
		}
		reqMap := map[string]any{}
		if strings.TrimSpace(a.Language) != "" {
			reqMap["language"] = strings.TrimSpace(a.Language)
		}
		if a.Cwd != "" {
			reqMap["cwd"] = a.Cwd
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/instances/"+url.PathEscape(safeID)+"/code/contexts", payload)
	case "sandbox_code_run":
		var a struct {
			ID             string `json:"id"`
			ContextID      string `json:"context_id"`
			Code           string `json:"code"`
			TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.ContextID) == "" || strings.TrimSpace(a.Code) == "" {
			return "missing required arguments: id, context_id, and code", true
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return idErr.Error(), true
		}
		safeCtxID, cErr := validatePathSegment(a.ContextID, "context_id")
		if cErr != nil {
			return cErr.Error(), true
		}
		if a.TimeoutSeconds < 0 {
			return "invalid timeout_seconds: must be >= 0", true
		}
		reqTimeout := defaultExecHTTPTimeout
		if a.TimeoutSeconds > 0 {
			clamped := min(a.TimeoutSeconds, maxExecTimeoutSeconds)
			if candidate := time.Duration(clamped)*time.Second + 15*time.Second; candidate > reqTimeout {
				reqTimeout = candidate
			}
		}
		reqMap := map[string]any{"code": a.Code}
		if a.TimeoutSeconds > 0 {
			reqMap["timeout_seconds"] = a.TimeoutSeconds
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackendWithTimeout(ctx, reqTimeout, http.MethodPost, "/instances/"+url.PathEscape(safeID)+"/code/contexts/"+url.PathEscape(safeCtxID)+"/execute", payload)
	case "sandbox_code_context_reset":
		var a struct {
			ID        string `json:"id"`
			ContextID string `json:"context_id"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.ContextID) == "" {
			return "missing required arguments: id and context_id", true
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return idErr.Error(), true
		}
		safeCtxID, cErr := validatePathSegment(a.ContextID, "context_id")
		if cErr != nil {
			return cErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodPost, "/instances/"+url.PathEscape(safeID)+"/code/contexts/"+url.PathEscape(safeCtxID)+"/reset", nil)
	case "sandbox_code_context_delete":
		var a struct {
			ID        string `json:"id"`
			ContextID string `json:"context_id"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.ContextID) == "" {
			return "missing required arguments: id and context_id", true
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return idErr.Error(), true
		}
		safeCtxID, cErr := validatePathSegment(a.ContextID, "context_id")
		if cErr != nil {
			return cErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodDelete, "/instances/"+url.PathEscape(safeID)+"/code/contexts/"+url.PathEscape(safeCtxID), nil)
	case "sandbox_remove":
		id, idErr := extractID()
		if idErr != nil {
			return idErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodDelete, "/instances/"+id, nil)
	case "sandbox_capabilities_list":
		if argErr := rejectExtraArgs(); argErr != nil {
			return argErr.Error(), true
		}
		caps, ok := s.discoverComposableCapabilities(ctx)
		if !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		payload, _ := json.Marshal(map[string]any{"capabilities": caps})
		return string(payload), false
	case "sandbox_capabilities_reload":
		if argErr := rejectExtraArgs(); argErr != nil {
			return argErr.Error(), true
		}
		if _, ok := s.discoverComposableCapabilities(ctx); !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		mutatesCapabilities = true
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/capabilities/reload", nil)
	case "sandbox_network_policies_list":
		if argErr := rejectExtraArgs(); argErr != nil {
			return argErr.Error(), true
		}
		if _, ok := s.discoverComposableCapabilities(ctx); !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, "/composable/network-policies", nil)
	case "sandbox_workspace_egress_events":
		if _, ok := s.discoverComposableCapabilities(ctx); !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		var a struct {
			WorkspaceID string `json:"workspace_id"`
			Limit       int    `json:"limit,omitempty"`
		}
		if argErr := decodeStrictArgs(rawArgs, &a); argErr != nil {
			return fmt.Sprintf("invalid arguments: %v", argErr), true
		}
		safeWS, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		if a.Limit < 0 || a.Limit > 64 {
			return "invalid limit: must be between 1 and 64", true
		}
		endpoint := "/composable/workspaces/" + safeWS + "/egress/events"
		if a.Limit > 0 {
			endpoint += fmt.Sprintf("?limit=%d", a.Limit)
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, endpoint, nil)
	case "sandbox_workspace_create":
		enabledCaps, ok := s.discoverComposableCapabilities(ctx)
		if !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		var a struct {
			ID               string   `json:"id"`
			Capabilities     []string `json:"capabilities"`
			NetworkPolicyRef string   `json:"network_policy_ref,omitempty"`
		}
		if argErr := decodeStrictArgs(rawArgs, &a); argErr != nil {
			return fmt.Sprintf("invalid arguments: %v", argErr), true
		}
		if strings.TrimSpace(a.ID) == "" || len(a.Capabilities) == 0 {
			return "missing required arguments: id and capabilities", true
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return idErr.Error(), true
		}
		trimmedCaps := make([]string, 0, len(a.Capabilities))
		for _, reqCap := range a.Capabilities {
			capID := strings.TrimSpace(reqCap)
			if !containsString(enabledCaps, capID) {
				return fmt.Sprintf("capability %q is not enabled or authorized", reqCap), true
			}
			trimmedCaps = append(trimmedCaps, capID)
		}
		reqMap := map[string]any{
			"id":           safeID,
			"capabilities": trimmedCaps,
		}
		if ref := strings.TrimSpace(a.NetworkPolicyRef); ref != "" {
			safeRef, refErr := validatePathSegment(ref, "network_policy_ref")
			if refErr != nil {
				return refErr.Error(), true
			}
			reqMap["network_policy_ref"] = safeRef
		}
		payload, _ := json.Marshal(reqMap)
		mutatesCapabilities = true
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces", payload)
	case "sandbox_workspace_inspect":
		if _, ok := s.discoverComposableCapabilities(ctx); !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		id, idErr := extractID()
		if idErr != nil {
			return idErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, "/composable/workspaces/"+id, nil)
	case "sandbox_slot_attach":
		enabledCaps, ok := s.discoverComposableCapabilities(ctx)
		if !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Capability         string          `json:"capability"`
			AccessMode         string          `json:"access_mode,omitempty"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.Capability) == "" {
			return "missing required arguments: workspace_id and capability", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		capID := strings.TrimSpace(a.Capability)
		if !containsString(enabledCaps, capID) {
			return fmt.Sprintf("capability %q is not enabled or authorized", capID), true
		}
		reqBody := map[string]any{"capability": capID}
		mode := strings.TrimSpace(a.AccessMode)
		if mode != "" {
			if mode != "view" && mode != "control" {
				return fmt.Sprintf("invalid access_mode %q: must be 'view' or 'control'", mode), true
			}
			reqBody["access_mode"] = mode
		}
		if rawGen := bytes.TrimSpace(a.ExpectedGeneration); len(rawGen) > 0 {
			if bytes.Equal(rawGen, []byte("null")) {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			var gen int64
			if err := json.Unmarshal(rawGen, &gen); err != nil || gen < 1 {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			reqBody["expected_generation"] = gen
		}
		payload, _ := json.Marshal(reqBody)
		mutatesCapabilities = true
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/slots", payload)
		if err == nil && status >= 200 && status < 300 && mode != "" {
			var env struct {
				Data struct {
					AccessMode string `json:"access_mode"`
				} `json:"data"`
			}
			if uerr := json.Unmarshal([]byte(body), &env); uerr != nil || strings.TrimSpace(env.Data.AccessMode) != mode {
				return fmt.Sprintf("backend confirmed access_mode %q, expected %q", strings.TrimSpace(env.Data.AccessMode), mode), true
			}
		}
	case "sandbox_slot_detach":
		enabledCaps, ok := s.discoverComposableCapabilities(ctx)
		if !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Capability         string          `json:"capability"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.Capability) == "" {
			return "missing required arguments: workspace_id and capability", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		capID := strings.TrimSpace(a.Capability)
		if !containsString(enabledCaps, capID) {
			return fmt.Sprintf("capability %q is not enabled or authorized", capID), true
		}
		var hdrs map[string]string
		if rawGen := bytes.TrimSpace(a.ExpectedGeneration); len(rawGen) > 0 {
			if bytes.Equal(rawGen, []byte("null")) {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			var gen uint64
			if err := json.Unmarshal(rawGen, &gen); err != nil || gen < 1 {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			hdrs = map[string]string{"If-Match": fmt.Sprintf("\"%d\"", gen)}
		}
		mutatesCapabilities = true
		status, body, err = s.callBackendWithHeaders(ctx, http.MethodDelete, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/slots/"+url.PathEscape(capID), nil, hdrs)
	case "sandbox_snapshot_create":
		if _, ok := s.discoverComposableCapabilities(ctx); !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Name               string          `json:"name,omitempty"`
			Description        string          `json:"description,omitempty"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" {
			return "missing required argument: workspace_id", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		reqMap := map[string]any{}
		if strings.TrimSpace(a.Name) != "" {
			reqMap["name"] = strings.TrimSpace(a.Name)
		}
		if strings.TrimSpace(a.Description) != "" {
			reqMap["description"] = strings.TrimSpace(a.Description)
		}
		if rawGen := bytes.TrimSpace(a.ExpectedGeneration); len(rawGen) > 0 {
			if bytes.Equal(rawGen, []byte("null")) {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			var gen int64
			if err := json.Unmarshal(rawGen, &gen); err != nil || gen < 1 {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			reqMap["expected_generation"] = gen
		}
		var payload []byte
		if len(reqMap) > 0 {
			payload, _ = json.Marshal(reqMap)
		}
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/snapshots", payload)
	case "sandbox_snapshot_list":
		if _, ok := s.discoverComposableCapabilities(ctx); !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		var a struct {
			WorkspaceID string `json:"workspace_id,omitempty"`
		}
		if len(bytes.TrimSpace(rawArgs)) > 0 {
			if err := decodeStrictArgs(rawArgs, &a); err != nil {
				return fmt.Sprintf("invalid arguments: %v", err), true
			}
		}
		path := "/composable/snapshots"
		if strings.TrimSpace(a.WorkspaceID) != "" {
			safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
			if wsErr != nil {
				return wsErr.Error(), true
			}
			path = "/composable/workspaces/" + url.PathEscape(safeWSID) + "/snapshots"
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, path, nil)
	case "sandbox_snapshot_restore":
		if _, ok := s.discoverComposableCapabilities(ctx); !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			SnapshotID         string          `json:"snapshot_id"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.SnapshotID) == "" {
			return "missing required arguments: workspace_id and snapshot_id", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		safeSnapID, snapErr := validatePathSegment(a.SnapshotID, "snapshot_id")
		if snapErr != nil {
			return snapErr.Error(), true
		}
		var payload []byte
		if rawGen := bytes.TrimSpace(a.ExpectedGeneration); len(rawGen) > 0 {
			if bytes.Equal(rawGen, []byte("null")) {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			var gen int64
			if err := json.Unmarshal(rawGen, &gen); err != nil || gen < 1 {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			payload, _ = json.Marshal(map[string]any{"expected_generation": gen})
		}
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/snapshots/"+url.PathEscape(safeSnapID)+"/restore", payload)
	case "sandbox_snapshot_delete":
		if _, ok := s.discoverComposableCapabilities(ctx); !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		var a struct {
			SnapshotID string `json:"snapshot_id"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.SnapshotID) == "" {
			return "missing required argument: snapshot_id", true
		}
		safeSnapID, snapErr := validatePathSegment(a.SnapshotID, "snapshot_id")
		if snapErr != nil {
			return snapErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodDelete, "/composable/snapshots/"+url.PathEscape(safeSnapID), nil)
	case "sandbox_capability_ensure":
		enabledCaps, ok := s.discoverComposableCapabilities(ctx)
		if !ok {
			return "composable capabilities are unavailable or unauthorized", true
		}
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Capability         string          `json:"capability"`
			AccessMode         string          `json:"access_mode,omitempty"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.Capability) == "" {
			return "missing required arguments: workspace_id and capability", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		capID := strings.TrimSpace(a.Capability)
		if !containsString(enabledCaps, capID) {
			return fmt.Sprintf("capability %q is not enabled or authorized", capID), true
		}
		reqMap := map[string]any{}
		if mode := strings.TrimSpace(a.AccessMode); mode != "" {
			if mode != "view" && mode != "control" {
				return fmt.Sprintf("invalid access_mode %q", mode), true
			}
			reqMap["access_mode"] = mode
		}
		if rawGen := bytes.TrimSpace(a.ExpectedGeneration); len(rawGen) > 0 {
			if bytes.Equal(rawGen, []byte("null")) {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			var gen int64
			if err := json.Unmarshal(rawGen, &gen); err != nil || gen < 1 {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			reqMap["expected_generation"] = gen
		}
		var payload []byte
		if len(reqMap) > 0 {
			payload, _ = json.Marshal(reqMap)
		}
		mutatesCapabilities = true
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/capabilities/"+url.PathEscape(capID)+"/ensure", payload)
	case "sandbox_workspace_exec":
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Command            string          `json:"command"`
			Capability         string          `json:"capability,omitempty"`
			Cwd                string          `json:"cwd,omitempty"`
			TimeoutSeconds     int             `json:"timeout_seconds,omitempty"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.Command) == "" {
			return "missing required arguments: workspace_id and command", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		if a.TimeoutSeconds < 0 {
			return "invalid timeout_seconds: must be >= 0", true
		}
		reqMap := map[string]any{"command": a.Command}
		if capID := strings.TrimSpace(a.Capability); capID != "" {
			enabledCaps, ok := s.discoverComposableCapabilities(ctx)
			if !ok {
				return "composable capabilities are unavailable or unauthorized", true
			}
			if !containsString(enabledCaps, capID) {
				return fmt.Sprintf("capability %q is not enabled or authorized", capID), true
			}
			reqMap["capability"] = capID
		}
		if a.Cwd != "" {
			reqMap["cwd"] = a.Cwd
		}
		reqTimeout := defaultExecHTTPTimeout
		if a.TimeoutSeconds > 0 {
			clamped := min(a.TimeoutSeconds, maxExecTimeoutSeconds)
			reqMap["timeout_seconds"] = clamped
			if candidate := time.Duration(clamped)*time.Second + 15*time.Second; candidate > reqTimeout {
				reqTimeout = candidate
			}
		}
		if rawGen := bytes.TrimSpace(a.ExpectedGeneration); len(rawGen) > 0 {
			if bytes.Equal(rawGen, []byte("null")) {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			var gen int64
			if err := json.Unmarshal(rawGen, &gen); err != nil || gen < 1 {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			reqMap["expected_generation"] = gen
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackendWithTimeout(ctx, reqTimeout, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/exec", payload)
	case "sandbox_workspace_code_context_create":
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Capability         string          `json:"capability,omitempty"`
			Language           string          `json:"language,omitempty"`
			Cwd                string          `json:"cwd,omitempty"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" {
			return "missing required argument: workspace_id", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		reqMap := map[string]any{}
		if capID := strings.TrimSpace(a.Capability); capID != "" {
			enabledCaps, ok := s.discoverComposableCapabilities(ctx)
			if !ok {
				return "composable capabilities are unavailable or unauthorized", true
			}
			if !containsString(enabledCaps, capID) {
				return fmt.Sprintf("capability %q is not enabled or authorized", capID), true
			}
			reqMap["capability"] = capID
		}
		if lang := strings.TrimSpace(a.Language); lang != "" {
			reqMap["language"] = lang
		}
		if a.Cwd != "" {
			reqMap["cwd"] = a.Cwd
		}
		if rawGen := bytes.TrimSpace(a.ExpectedGeneration); len(rawGen) > 0 {
			if bytes.Equal(rawGen, []byte("null")) {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			var gen int64
			if err := json.Unmarshal(rawGen, &gen); err != nil || gen < 1 {
				return "invalid expected_generation: must be an integer >= 1", true
			}
			reqMap["expected_generation"] = gen
		}
		var payload []byte
		if len(reqMap) > 0 {
			payload, _ = json.Marshal(reqMap)
		}
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/code/contexts", payload)
	case "sandbox_workspace_code_run":
		var a struct {
			WorkspaceID    string `json:"workspace_id"`
			ContextID      string `json:"context_id"`
			Code           string `json:"code"`
			TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.ContextID) == "" || strings.TrimSpace(a.Code) == "" {
			return "missing required arguments: workspace_id, context_id, and code", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		safeCtxID, cErr := validatePathSegment(a.ContextID, "context_id")
		if cErr != nil {
			return cErr.Error(), true
		}
		if a.TimeoutSeconds < 0 {
			return "invalid timeout_seconds: must be >= 0", true
		}
		reqTimeout := defaultExecHTTPTimeout
		reqMap := map[string]any{"code": a.Code}
		if a.TimeoutSeconds > 0 {
			clamped := min(a.TimeoutSeconds, maxExecTimeoutSeconds)
			reqMap["timeout_seconds"] = clamped
			if candidate := time.Duration(clamped)*time.Second + 15*time.Second; candidate > reqTimeout {
				reqTimeout = candidate
			}
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackendWithTimeout(ctx, reqTimeout, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/code/contexts/"+url.PathEscape(safeCtxID)+"/execute", payload)
	case "sandbox_workspace_code_context_reset":
		var a struct {
			WorkspaceID string `json:"workspace_id"`
			ContextID   string `json:"context_id"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.ContextID) == "" {
			return "missing required arguments: workspace_id and context_id", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		safeCtxID, cErr := validatePathSegment(a.ContextID, "context_id")
		if cErr != nil {
			return cErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/code/contexts/"+url.PathEscape(safeCtxID)+"/reset", nil)
	case "sandbox_workspace_code_context_delete":
		var a struct {
			WorkspaceID string `json:"workspace_id"`
			ContextID   string `json:"context_id"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return fmt.Sprintf("invalid arguments: %v", err), true
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.ContextID) == "" {
			return "missing required arguments: workspace_id and context_id", true
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return wsErr.Error(), true
		}
		safeCtxID, cErr := validatePathSegment(a.ContextID, "context_id")
		if cErr != nil {
			return cErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodDelete, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/code/contexts/"+url.PathEscape(safeCtxID), nil)
	default:
		if handled, hStatus, hBody, hFormatted, hUseFormatted, hMsg, hIsErr, hErr := s.callHarnessTool(ctx, name, rawArgs); handled {
			if hIsErr {
				return hMsg, true
			}
			status, body, formattedText, useFormatted, err = hStatus, hBody, hFormatted, hUseFormatted, hErr
		} else {
			return fmt.Sprintf("unknown tool %q", name), true
		}
	}
	if err != nil {
		if errors.Is(err, errBackendResponseTooLarge) {
			return errBackendResponseTooLarge.Error(), true
		}
		if errors.Is(err, context.Canceled) {
			return "request cancelled", true
		}
		return "backend request failed", true
	}
	if status >= 300 {
		return sanitizeBackendError(status, body), true
	}
	if mutatesCapabilities {
		s.triggerPostMutationRefresh(ctx)
	}
	if useFormatted {
		return formatBoundedMCPText(formattedText, s.maxOutputBytes), false
	}
	return formatBoundedMCPText(fmt.Sprintf("HTTP %d\n%s", status, body), s.maxOutputBytes), false
}

// sanitizeBackendError maps backend HTTP error responses strictly through an
// allow-listed scalar error code and HTTP status table so arbitrary upstream
// error messages, stack traces, paths, or credentials can never leak (P1-F, P1-05).
func sanitizeBackendError(status int, body string) string {
	var env struct {
		Code json.RawMessage `json:"code"`
	}
	if err := json.Unmarshal([]byte(body), &env); err == nil && len(env.Code) > 0 {
		var strCode string
		if json.Unmarshal(env.Code, &strCode) == nil {
			if msg, ok := allowedMCPErrorCodeMessage(strCode); ok {
				return fmt.Sprintf("HTTP %d (%s): %s", status, strCode, msg)
			}
		}
		var intCode int
		if json.Unmarshal(env.Code, &intCode) == nil {
			if msg, ok := allowedMCPIntCodeMessage(intCode); ok {
				return fmt.Sprintf("HTTP %d (%d): %s", status, intCode, msg)
			}
		}
	}
	switch status {
	case http.StatusBadRequest:
		return "HTTP 400: invalid request"
	case http.StatusUnauthorized:
		return "HTTP 401: unauthorized"
	case http.StatusForbidden:
		return "HTTP 403: forbidden"
	case http.StatusNotFound:
		return "HTTP 404: resource not found"
	case http.StatusConflict:
		return "HTTP 409: resource conflict or stale generation"
	case http.StatusRequestEntityTooLarge:
		return "HTTP 413: request payload too large"
	case http.StatusServiceUnavailable:
		return "HTTP 503: service unavailable"
	default:
		return fmt.Sprintf("HTTP %d: backend request rejected", status)
	}
}

func allowedMCPErrorCodeMessage(code string) (string, bool) {
	switch code {
	case "unauthorized":
		return "authentication required", true
	case "forbidden":
		return "insufficient scope or permission", true
	case "gateway_unavailable":
		return "web gateway unavailable", true
	case "capability_disabled":
		return "capability is disabled", true
	case "not_found", "instance.not_found":
		return "resource not found", true
	case "conflict":
		return "resource conflict", true
	case "instance.file_not_found":
		return "file not found", true
	case "instance.file_is_directory":
		return "path is a directory", true
	case "instance.file_permission_denied":
		return "file permission denied", true
	case "instance.file_symlink_blocked":
		return "symlink traversal blocked", true
	case "instance.invalid_spec":
		return "invalid request specification", true
	case "instance.already_exists":
		return "resource already exists", true
	case "instance.workspace_busy":
		return "workspace conflict or stale generation", true
	case "instance.unsupported":
		return "operation not supported by backend runtime", true
	case "system.payload_too_large":
		return "payload too large", true
	case "system.unsupported_media_type":
		return "unsupported media type", true
	default:
		return "", false
	}
}

func allowedMCPIntCodeMessage(code int) (string, bool) {
	switch code {
	case 40001:
		return "invalid request specification", true
	case 40401:
		return "resource not found", true
	case 40901:
		return "resource conflict or busy", true
	case 41301:
		return "payload too large", true
	default:
		return "", false
	}
}

func normalizeRPCID(raw json.RawMessage) string {
	return string(bytes.TrimSpace(raw))
}

func (s *server) cancelInflight(rawID json.RawMessage) {
	key := normalizeRPCID(rawID)
	if key == "" {
		return
	}
	s.inflightMu.Lock()
	entry, ok := s.inflight[key]
	s.inflightMu.Unlock()
	if ok && entry != nil && entry.cancel != nil {
		entry.cancel()
	}
}

func (s *server) serveStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64<<10), maxMCPRequestBytes)

	var outMu sync.Mutex
	enc := json.NewEncoder(out)
	writeJSON := func(v any) error {
		outMu.Lock()
		defer outMu.Unlock()
		return enc.Encode(v)
	}

	sub := s.subscribeNotifications()
	var notifyWG sync.WaitGroup
	notifyWG.Add(1)
	go func() {
		defer notifyWG.Done()
		for notif := range sub.C() {
			if err := writeJSON(notif); err != nil {
				return
			}
		}
	}()

	stopPoller := s.startCapabilityPoller(ctx)
	defer func() {
		stopPoller()
		sub.Unsubscribe()
		notifyWG.Wait()
	}()

	type workItem struct {
		req      rpcRequest
		reqCtx   context.Context
		cancel   context.CancelFunc
		key      string
		entry    *inflightCancel
		parseErr bool
	}
	workCh := make(chan workItem, 64)
	scanErrCh := make(chan error, 1)

	go func() {
		defer close(workCh)
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var req rpcRequest
			if err := json.Unmarshal(line, &req); err != nil {
				workCh <- workItem{parseErr: true}
				continue
			}
			if req.Method == "notifications/cancelled" {
				var params struct {
					RequestID json.RawMessage `json:"requestId"`
				}
				if json.Unmarshal(req.Params, &params) == nil {
					s.cancelInflight(params.RequestID)
				}
				continue
			}
			// M-17b: Register cancellation context BEFORE enqueueing into workCh so
			// notifications/cancelled cancels even queued requests immediately.
			reqCtx, cancel := context.WithCancel(ctx)
			key := normalizeRPCID(req.ID)
			entry := &inflightCancel{cancel: cancel}
			if key != "" {
				s.inflightMu.Lock()
				s.inflight[key] = entry
				s.inflightMu.Unlock()
			}
			workCh <- workItem{req: req, reqCtx: reqCtx, cancel: cancel, key: key, entry: entry}
		}
		scanErrCh <- scanner.Err()
	}()

	for item := range workCh {
		if item.parseErr {
			_ = writeJSON(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
			continue
		}
		var resp *rpcResponse
		if item.reqCtx.Err() == nil {
			resp = s.handleRequest(item.reqCtx, item.req)
		}
		if item.key != "" {
			s.inflightMu.Lock()
			if s.inflight[item.key] == item.entry {
				delete(s.inflight, item.key)
			}
			s.inflightMu.Unlock()
		}
		item.cancel()
		if resp != nil {
			if err := writeJSON(resp); err != nil {
				return err
			}
		}
	}
	return <-scanErrCh
}

type cliConfig struct {
	Transport          string
	BaseURL            string
	Token              string
	PollInterval       time.Duration
	ProjectedMountPath string
	HTTP               streamableHTTPConfig
}

func parseCLIConfig(args []string, getenv func(string) string) (cliConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	fs := flag.NewFlagSet("mcp-server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		transport          string
		listenAddr         string
		authTokenFile      string
		allowedOriginsRaw  string
		tlsCertFile        string
		tlsKeyFile         string
		allowInsecureHTTP  bool
		pollInterval       time.Duration
		projectedMountPath string
	)
	fs.StringVar(&transport, "transport", "stdio", "MCP transport: stdio or streamable-http")
	fs.StringVar(&listenAddr, "listen", defaultHTTPListenAddr, "Listen address for streamable-http transport")
	fs.StringVar(&authTokenFile, "auth-token-file", "", "Path to mode-0600 Bearer auth token file for streamable-http")
	fs.StringVar(&allowedOriginsRaw, "allowed-origins", "", "Comma-separated strict Origin allowlist for streamable-http CORS")
	fs.StringVar(&tlsCertFile, "tls-cert-file", "", "Path to TLS certificate PEM file for streamable-http")
	fs.StringVar(&tlsKeyFile, "tls-key-file", "", "Path to TLS private key PEM file for streamable-http")
	fs.BoolVar(&allowInsecureHTTP, "allow-insecure-http", false, "Allow plaintext HTTP on non-loopback streamable-http listener (dev only)")
	fs.DurationVar(&pollInterval, "poll-interval", defaultPollInterval, "Interval for background /composable/capabilities discovery polling (0 disables)")
	fs.StringVar(&projectedMountPath, "projected-mount-path", "", "Container projected mount path allowed for native /files tools (default /mnt/projected; env SANDBOX_PROJECTED_MOUNT_PATH)")

	if err := fs.Parse(args); err != nil {
		return cliConfig{}, err
	}
	if fs.NArg() > 0 {
		return cliConfig{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	transport = strings.ToLower(strings.TrimSpace(transport))
	if transport != "stdio" && transport != "streamable-http" {
		return cliConfig{}, fmt.Errorf("invalid --transport %q: must be 'stdio' or 'streamable-http'", transport)
	}
	if pollInterval < 0 {
		return cliConfig{}, errors.New("invalid --poll-interval: must be >= 0")
	}

	rawProjected := strings.TrimSpace(projectedMountPath)
	if rawProjected == "" {
		rawProjected = strings.TrimSpace(getenv("SANDBOX_PROJECTED_MOUNT_PATH"))
	}
	normProjected, err := validateProjectedMountPath(rawProjected)
	if err != nil {
		return cliConfig{}, fmt.Errorf("invalid --projected-mount-path: %w", err)
	}

	baseURL := strings.TrimSpace(getenv("SANDBOX_URL"))
	if baseURL == "" {
		baseURL = "http://127.0.0.1:8080"
	}

	var allowedOrigins []string
	if strings.TrimSpace(allowedOriginsRaw) != "" {
		for _, part := range strings.Split(allowedOriginsRaw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				allowedOrigins = append(allowedOrigins, p)
			}
		}
	}

	cfg := cliConfig{
		Transport:          transport,
		BaseURL:            baseURL,
		Token:              getenv("SANDBOX_TOKEN"),
		PollInterval:       pollInterval,
		ProjectedMountPath: normProjected,
		HTTP: streamableHTTPConfig{
			ListenAddr:        strings.TrimSpace(listenAddr),
			AuthTokenFile:     strings.TrimSpace(authTokenFile),
			AllowedOrigins:    allowedOrigins,
			TLSCertFile:       strings.TrimSpace(tlsCertFile),
			TLSKeyFile:        strings.TrimSpace(tlsKeyFile),
			AllowInsecureHTTP: allowInsecureHTTP,
			PollInterval:      pollInterval,
		},
	}
	if transport == "streamable-http" {
		if err := validateStreamableHTTPConfig(&cfg.HTTP); err != nil {
			return cliConfig{}, err
		}
	}
	return cfg, nil
}

func main() {
	cfg, err := parseCLIConfig(os.Args[1:], os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv, err := newServer(cfg.BaseURL, cfg.Token, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := srv.SetProjectedMountPath(cfg.ProjectedMountPath); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv.SetPollInterval(cfg.PollInterval)

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	switch cfg.Transport {
	case "stdio":
		if err := srv.serveStdio(ctx, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "streamable-http":
		if err := srv.serveStreamableHTTP(ctx, cfg.HTTP); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
