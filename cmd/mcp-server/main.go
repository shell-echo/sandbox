// Command mcp-server exposes sandbox lifecycle controls as a standard
// Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	mcpProtocolVersion = "2024-11-05"
	maxMCPRequestBytes = 1 << 20
	maxHTTPBodyBytes   = 1 << 20
)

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
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type server struct {
	baseURL string
	token   string
	client  *http.Client
}

func newServer(baseURL, token string, client *http.Client) (*server, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid SANDBOX_URL %q", baseURL)
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &server{baseURL: baseURL, token: strings.TrimSpace(token), client: client}, nil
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

func (s *server) callBackend(ctx context.Context, method, path string, body []byte) (int, string, error) {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.baseURL+path, r)
	if err != nil {
		return 0, "", err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(raw), nil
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
				"protocolVersion": mcpProtocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "sandbox-mcp", "version": "1.0.0"},
			},
		}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.tools()},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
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
	extractID := func() (string, error) {
		var a struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || strings.TrimSpace(a.ID) == "" {
			return "", fmt.Errorf("missing required string argument: id")
		}
		return url.PathEscape(strings.TrimSpace(a.ID)), nil
	}

	var (
		status int
		body   string
		err    error
	)
	switch name {
	case "sandbox_health":
		status, body, err = s.callBackend(ctx, http.MethodGet, "/health", nil)
	case "sandbox_list":
		status, body, err = s.callBackend(ctx, http.MethodGet, "/instances", nil)
	case "sandbox_create":
		payload := rawArgs
		if len(bytes.TrimSpace(payload)) == 0 {
			payload = []byte("{}")
		}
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
		if err := json.Unmarshal(rawArgs, &a); err != nil || strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.Command) == "" {
			return "missing required arguments: id and command", true
		}
		payload, _ := json.Marshal(map[string]any{
			"command":         a.Command,
			"cwd":             a.Cwd,
			"timeout_seconds": a.TimeoutSeconds,
		})
		status, body, err = s.callBackend(ctx, http.MethodPost, "/instances/"+url.PathEscape(strings.TrimSpace(a.ID))+"/exec", payload)
	case "sandbox_remove":
		id, idErr := extractID()
		if idErr != nil {
			return idErr.Error(), true
		}
		status, body, err = s.callBackend(ctx, http.MethodDelete, "/instances/"+id, nil)
	default:
		return fmt.Sprintf("unknown tool %q", name), true
	}
	if err != nil {
		return fmt.Sprintf("backend request failed: %v", err), true
	}
	return fmt.Sprintf("HTTP %d\n%s", status, body), status >= 400
}

func (s *server) serveStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64<<10), maxMCPRequestBytes)
	enc := json.NewEncoder(out)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
			continue
		}
		if resp := s.handleRequest(ctx, req); resp != nil {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

func main() {
	baseURL := os.Getenv("SANDBOX_URL")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:8080"
	}
	srv, err := newServer(baseURL, os.Getenv("SANDBOX_TOKEN"), nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := srv.serveStdio(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
