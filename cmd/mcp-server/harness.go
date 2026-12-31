package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	defaultMaxMCPOutputBytes  = 64 << 10  // 64 KiB context-safe output cap
	hardMaxMCPOutputBytes     = 256 << 10 // 256 KiB absolute cap
	maxFileWriteBytes         = 20 << 10  // 20 KiB raw (~27 KiB base64, fits safely under legacy 32 KiB /exec limit)
	maxNativeFileBytes        = 1 << 20   // 1 MiB native /files text/binary transfer cap
	maxFileReadLines          = 2000
	maxGrepMatches            = 200
	maxSandboxFilePathBytes   = 4096
	defaultProjectedMountPath = "/mnt/projected"
)

// toolAnnotations implements the standard MCP ToolAnnotations metadata so
// durable Agent Harnesses can make safe replay and read-only approval decisions.
type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

func annotationsForTool(name string) *toolAnnotations {
	switch name {
	case "sandbox_health", "sandbox_list", "sandbox_inspect", "sandbox_exec_poll", "sandbox_exec_lookup",
		"sandbox_capabilities_list", "sandbox_network_policies_list", "sandbox_workspace_inspect", "sandbox_snapshot_list",
		"sandbox_workspace_changes", "sandbox_file_read", "sandbox_workspace_exec_poll":
		return &toolAnnotations{ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false}
	case "sandbox_capability_ensure", "sandbox_capabilities_reload", "sandbox_start", "sandbox_stop",
		"sandbox_workspace_file_read", "sandbox_workspace_file_grep":
		return &toolAnnotations{ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false}
	case "sandbox_create", "sandbox_workspace_create", "sandbox_slot_attach",
		"sandbox_code_context_create", "sandbox_workspace_code_context_create",
		"sandbox_snapshot_create", "sandbox_exec_cancel", "sandbox_workspace_exec_cancel":
		return &toolAnnotations{ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false}
	case "sandbox_workspace_file_write", "sandbox_workspace_file_delete",
		"sandbox_file_write", "sandbox_file_delete":
		return &toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true, OpenWorldHint: false}
	case "sandbox_exec", "sandbox_exec_start", "sandbox_workspace_exec", "sandbox_workspace_exec_start",
		"sandbox_code_run", "sandbox_workspace_code_run":
		return &toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true}
	case "sandbox_remove", "sandbox_slot_detach", "sandbox_snapshot_restore", "sandbox_snapshot_delete",
		"sandbox_code_context_reset", "sandbox_code_context_delete",
		"sandbox_workspace_code_context_reset", "sandbox_workspace_code_context_delete":
		return &toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: false}
	default:
		return &toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: false}
	}
}

func applyToolAnnotations(tools []toolDefinition) []toolDefinition {
	out := make([]toolDefinition, len(tools))
	for i, t := range tools {
		if t.Annotations == nil {
			t.Annotations = annotationsForTool(t.Name)
		}
		out[i] = t
	}
	return out
}

func truncateUTF8Prefix(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		if maxBytes <= 0 {
			return ""
		}
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

func truncateUTF8Suffix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := len(s) - maxBytes
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// formatBoundedMCPText enforces a context-window-safe output budget, keeping a
// valid UTF-8 head + tail slice and structured truncation notice so noisy
// command logs never blow up an Agent Harness context window (ADR 0058).
func formatBoundedMCPText(text string, maxBytes int) string {
	if maxBytes <= 0 {
		return text
	}
	if maxBytes > hardMaxMCPOutputBytes {
		maxBytes = hardMaxMCPOutputBytes
	}
	if len(text) <= maxBytes {
		return text
	}
	const noticeReserve = 256
	if maxBytes <= noticeReserve {
		return truncateUTF8Prefix(text, maxBytes)
	}
	budget := maxBytes - noticeReserve
	head := truncateUTF8Prefix(text, budget/3)
	tail := truncateUTF8Suffix(text, budget-len(head))
	omitted := len(text) - len(head) - len(tail)
	return fmt.Sprintf("%s\n\n...[truncated %d bytes; total=%d bytes, limit=%d bytes — re-run with narrower output or redirect to /mnt/user-data/.sandbox-logs/]...\n\n%s",
		head, omitted, len(text), maxBytes, tail)
}

func validateWorkspaceRelPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || len(p) > 512 || strings.ContainsRune(p, 0) || strings.ContainsAny(p, "\r\n") {
		return "", fmt.Errorf("invalid path: must be a clean relative path under /mnt/user-data")
	}
	if strings.HasPrefix(p, "/") {
		if !strings.HasPrefix(p, "/mnt/user-data/") && p != "/mnt/user-data" {
			return "", fmt.Errorf("invalid path: absolute paths must reside under /mnt/user-data")
		}
		p = strings.TrimPrefix(p, "/mnt/user-data")
		p = strings.TrimPrefix(p, "/")
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == "" {
		return ".", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("invalid path: path traversal is forbidden")
	}
	return cleaned, nil
}

// validateProjectedMountPath validates an optional single-segment mount target
// under /mnt/<name> distinct from /mnt/user-data. Empty input returns
// defaultProjectedMountPath ("/mnt/projected").
func validateProjectedMountPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultProjectedMountPath, nil
	}
	if strings.ContainsAny(trimmed, "\x00\r\n") || !strings.HasPrefix(trimmed, "/mnt/") || strings.HasSuffix(trimmed, "/") {
		return "", fmt.Errorf("projected mount path must be a clean /mnt/<name> path")
	}
	seg := strings.TrimPrefix(trimmed, "/mnt/")
	if seg == "" || strings.Contains(seg, "/") || seg == "user-data" || len(seg) > 32 {
		return "", fmt.Errorf("projected mount path %q must be a single segment under /mnt/ distinct from /mnt/user-data", trimmed)
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		isLowerNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isLowerNum {
				return "", fmt.Errorf("projected mount path %q segment must start with lowercase letter or digit", trimmed)
			}
			continue
		}
		if !isLowerNum && c != '.' && c != '_' && c != '-' {
			return "", fmt.Errorf("projected mount path %q segment contains invalid character", trimmed)
		}
	}
	return "/mnt/" + seg, nil
}

func (s *server) SetProjectedMountPath(raw string) error {
	norm, err := validateProjectedMountPath(raw)
	if err != nil {
		return err
	}
	s.projectedMountPath = norm
	return nil
}

func (s *server) effectiveProjectedMountPath() string {
	if s != nil && s.projectedMountPath != "" {
		return s.projectedMountPath
	}
	return defaultProjectedMountPath
}

// normalizeSandboxFilePath accepts either a relative path under /mnt/user-data
// or an absolute path strictly under /mnt/user-data/ or the configured
// projected mount path (default /mnt/projected). It rejects NUL/CR/LF, raw
// ".." segments, trailing slashes, and bare root dirs.
func (s *server) normalizeSandboxFilePath(raw string) (absPath string, workspaceRel string, underUserData bool, err error) {
	proj := s.effectiveProjectedMountPath()
	p := strings.TrimSpace(raw)
	if p == "" || len(p) > maxSandboxFilePathBytes || strings.ContainsAny(p, "\x00\r\n") {
		return "", "", false, fmt.Errorf("invalid path: must reference a file under /mnt/user-data or %s", proj)
	}
	if strings.HasSuffix(p, "/") {
		return "", "", false, fmt.Errorf("invalid path: file path must not end with '/'")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", "", false, fmt.Errorf("invalid path: path traversal is forbidden")
		}
	}
	if strings.HasPrefix(p, "/") {
		cleaned := path.Clean(p)
		switch {
		case strings.HasPrefix(cleaned, "/mnt/user-data/"):
			rel := strings.TrimPrefix(cleaned, "/mnt/user-data/")
			return cleaned, rel, true, nil
		case strings.HasPrefix(cleaned, proj+"/"):
			return cleaned, "", false, nil
		default:
			return "", "", false, fmt.Errorf("invalid path: must reference a file under /mnt/user-data or %s", proj)
		}
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == "" || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", "", false, fmt.Errorf("invalid path: must reference a file under /mnt/user-data or %s", proj)
	}
	return "/mnt/user-data/" + cleaned, cleaned, true, nil
}

func validateOptionalFileMode(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	v, err := strconv.ParseUint(trimmed, 8, 32)
	if err != nil || v == 0 || v > 0o777 {
		return "", fmt.Errorf("invalid mode: must be an octal permission between 0001 and 0777")
	}
	return fmt.Sprintf("0%03o", v), nil
}

func parseOptionalExpectedGeneration(raw json.RawMessage) (uint64, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, false, nil
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return 0, false, fmt.Errorf("invalid expected_generation: must be an integer >= 1")
	}
	var gen uint64
	if err := json.Unmarshal(trimmed, &gen); err != nil || gen < 1 {
		return 0, false, fmt.Errorf("invalid expected_generation: must be an integer >= 1")
	}
	return gen, true, nil
}

// shouldFallbackToLegacyFileExec returns true ONLY when a backend lacks the
// native /files route (404 without a structured application error code, 405,
// or 501). Structured 404 errors like "instance.file_not_found" or
// "instance.not_found" MUST NOT trigger a fallback to /exec.
func shouldFallbackToLegacyFileExec(status int, body []byte) bool {
	switch status {
	case http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return true
	case http.StatusNotFound:
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return true
		}
		var env struct {
			Code json.RawMessage `json:"code"`
		}
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return true
		}
		rawCode := bytes.TrimSpace(env.Code)
		return len(rawCode) == 0 || bytes.Equal(rawCode, []byte("null")) || bytes.Equal(rawCode, []byte(`""`))
	default:
		return false
	}
}

func decodeFileWritePayload(content string, encoding string) ([]byte, error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	switch enc {
	case "", "utf-8", "utf8":
		raw := []byte(content)
		if len(raw) > maxNativeFileBytes {
			return nil, fmt.Errorf("content exceeds %d bytes limit", maxNativeFileBytes)
		}
		return raw, nil
	case "base64":
		raw, err := base64.StdEncoding.DecodeString(content)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 content")
		}
		if len(raw) > maxNativeFileBytes {
			return nil, fmt.Errorf("decoded content exceeds %d bytes limit", maxNativeFileBytes)
		}
		return raw, nil
	default:
		return nil, fmt.Errorf("invalid encoding %q: must be 'utf-8' or 'base64'", encoding)
	}
}

func splitTextLines(text string) []string {
	if text == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(text, "\n")
	if trimmed == "" {
		return []string{""}
	}
	return strings.Split(trimmed, "\n")
}

func formatNativeFileReadResponse(absPath string, resp backendResponse, requestedEncoding string, startLine, endLine int) (string, bool) {
	enc := strings.ToLower(strings.TrimSpace(requestedEncoding))
	switch enc {
	case "", "utf-8", "utf8":
		enc = "utf-8"
	case "base64":
		if startLine > 0 || endLine > 0 {
			return "start_line and end_line cannot be used with base64 encoding", true
		}
	default:
		return fmt.Sprintf("invalid encoding %q: must be 'utf-8' or 'base64'", requestedEncoding), true
	}

	out := map[string]any{
		"path":       absPath,
		"size_bytes": int64(len(resp.Body)),
	}
	if hdrSize := strings.TrimSpace(resp.Headers.Get("X-Sandbox-File-Size")); hdrSize != "" {
		if parsed, err := strconv.ParseInt(hdrSize, 10, 64); err == nil && parsed >= 0 {
			out["size_bytes"] = parsed
		}
	}
	if sha := strings.TrimSpace(resp.Headers.Get("X-Sandbox-File-Sha256")); sha != "" {
		out["sha256"] = sha
	}
	if genHdr := strings.TrimSpace(resp.Headers.Get("X-Sandbox-Workspace-Generation")); genHdr != "" {
		if parsed, err := strconv.ParseUint(genHdr, 10, 64); err == nil && parsed > 0 {
			out["workspace_generation"] = parsed
		}
	}

	if enc == "base64" || !utf8.Valid(resp.Body) {
		out["encoding"] = "base64"
		out["content"] = base64.StdEncoding.EncodeToString(resp.Body)
	} else {
		text := string(resp.Body)
		out["encoding"] = "utf-8"
		lines := splitTextLines(text)
		out["total_lines"] = len(lines)
		if startLine > 0 || endLine > 0 {
			sLine := startLine
			if sLine <= 0 {
				sLine = 1
			}
			eLine := endLine
			if eLine <= 0 || eLine < sLine {
				eLine = sLine + 200 - 1
			}
			if eLine-sLine+1 > maxFileReadLines {
				eLine = sLine + maxFileReadLines - 1
			}
			out["start_line"] = sLine
			out["end_line"] = eLine
			if sLine > len(lines) {
				out["content"] = ""
			} else {
				actualEnd := min(eLine, len(lines))
				out["content"] = strings.Join(lines[sLine-1:actualEnd], "\n")
			}
		} else {
			out["content"] = text
		}
	}

	encoded, _ := json.Marshal(out)
	return fmt.Sprintf("HTTP %d\n%s", resp.Status, encoded), false
}

func (s *server) harnessInstanceTools() []toolDefinition {
	proj := s.effectiveProjectedMountPath()
	pathDesc := fmt.Sprintf("File path under /mnt/user-data (relative or absolute) or %s", proj)
	return []toolDefinition{
		{
			Name:        "sandbox_file_read",
			Description: fmt.Sprintf("Read a file inside /mnt/user-data or %s of a sandbox instance using the native /files endpoint (supports text/line ranges or base64 binary up to 1 MiB).", proj),
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "path"},
				"properties": map[string]any{
					"id":         map[string]any{"type": "string", "description": "Sandbox instance identifier"},
					"path":       map[string]any{"type": "string", "description": pathDesc},
					"start_line": map[string]any{"type": "integer", "minimum": 1},
					"end_line":   map[string]any{"type": "integer", "minimum": 1},
					"encoding":   map[string]any{"type": "string", "enum": []string{"utf-8", "base64"}},
					"max_bytes":  map[string]any{"type": "integer", "minimum": 1, "maximum": maxNativeFileBytes},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_file_write",
			Description: fmt.Sprintf("Atomically write UTF-8 text or base64 binary content (up to 1 MiB) to a file under /mnt/user-data or %s of a sandbox instance via the native /files endpoint.", proj),
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "path", "content"},
				"properties": map[string]any{
					"id":       map[string]any{"type": "string", "description": "Sandbox instance identifier"},
					"path":     map[string]any{"type": "string", "description": pathDesc},
					"content":  map[string]any{"type": "string", "description": "UTF-8 text or base64-encoded bytes (max 1 MiB)"},
					"encoding": map[string]any{"type": "string", "enum": []string{"utf-8", "base64"}},
					"append":   map[string]any{"type": "boolean"},
					"mode":     map[string]any{"type": "string", "description": "Optional octal file permission (0001..0777)"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_file_delete",
			Description: fmt.Sprintf("Delete a regular file under /mnt/user-data or %s of a sandbox instance via the native /files endpoint.", proj),
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "path"},
				"properties": map[string]any{
					"id":             map[string]any{"type": "string", "description": "Sandbox instance identifier"},
					"path":           map[string]any{"type": "string", "description": pathDesc},
					"ignore_missing": map[string]any{"type": "boolean"},
				},
				"additionalProperties": false,
			},
		},
	}
}

func (s *server) harnessComposableTools(capItemSchema map[string]any) []toolDefinition {
	proj := s.effectiveProjectedMountPath()
	wsPathDesc := fmt.Sprintf("Relative path under /mnt/user-data, or absolute path under /mnt/user-data or %s", proj)
	return []toolDefinition{
		{
			Name:        "sandbox_workspace_changes",
			Description: "Inspect files in a composable workspace and optionally compute added/modified/deleted diff against a baseline snapshot.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id"},
				"properties": map[string]any{
					"workspace_id":         map[string]any{"type": "string"},
					"baseline_snapshot_id": map[string]any{"type": "string", "description": "Optional same-tenant snapshot_id to diff against"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_file_read",
			Description: fmt.Sprintf("Read a file inside /mnt/user-data or %s of a composable workspace using native /files (supports text/line ranges or base64 binary up to 1 MiB, with legacy /exec fallback on older servers).", proj),
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "path"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"path":                map[string]any{"type": "string", "description": wsPathDesc},
					"start_line":          map[string]any{"type": "integer", "minimum": 1},
					"end_line":            map[string]any{"type": "integer", "minimum": 1},
					"encoding":            map[string]any{"type": "string", "enum": []string{"utf-8", "base64"}},
					"max_bytes":           map[string]any{"type": "integer", "minimum": 1, "maximum": maxNativeFileBytes},
					"capability":          capItemSchema,
					"expected_generation": map[string]any{"type": "integer", "minimum": 1},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_file_grep",
			Description: "Search for a fixed string pattern inside /mnt/user-data of a composable workspace (read-only, bounded results).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "pattern"},
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string"},
					"pattern":      map[string]any{"type": "string", "minLength": 1, "maxLength": 256},
					"path":         map[string]any{"type": "string", "description": "Optional relative subdirectory under /mnt/user-data"},
					"max_matches":  map[string]any{"type": "integer", "minimum": 1, "maximum": maxGrepMatches},
					"capability":   capItemSchema,
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_file_write",
			Description: fmt.Sprintf("Atomically write UTF-8 text or base64 binary content (up to 1 MiB) to a file under /mnt/user-data or %s of a composable workspace via native /files (with legacy /exec fallback on older servers).", proj),
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "path", "content"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"path":                map[string]any{"type": "string", "description": wsPathDesc},
					"content":             map[string]any{"type": "string", "description": "UTF-8 text or base64-encoded bytes (max 1 MiB)"},
					"encoding":            map[string]any{"type": "string", "enum": []string{"utf-8", "base64"}},
					"append":              map[string]any{"type": "boolean"},
					"mode":                map[string]any{"type": "string", "description": "Optional octal file permission (0001..0777)"},
					"capability":          capItemSchema,
					"expected_generation": map[string]any{"type": "integer", "minimum": 1},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_file_delete",
			Description: fmt.Sprintf("Delete a regular file under /mnt/user-data or %s of a composable workspace via native /files.", proj),
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "path"},
				"properties": map[string]any{
					"workspace_id":        map[string]any{"type": "string"},
					"path":                map[string]any{"type": "string", "description": wsPathDesc},
					"ignore_missing":      map[string]any{"type": "boolean"},
					"capability":          capItemSchema,
					"expected_generation": map[string]any{"type": "integer", "minimum": 1},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_exec_start",
			Description: "Start an asynchronous streamable shell command job inside a composable workspace (auto-attaching the target capability if needed).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "command"},
				"properties": map[string]any{
					"workspace_id":         map[string]any{"type": "string"},
					"command":              map[string]any{"type": "string"},
					"capability":           capItemSchema,
					"cwd":                  map[string]any{"type": "string"},
					"timeout_seconds":      map[string]any{"type": "integer", "minimum": 1, "maximum": 300},
					"idle_timeout_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": 300},
					"client_call_id":       map[string]any{"type": "string", "maxLength": 128, "description": "Optional durable harness idempotency key for crash-recovery reconciliation"},
					"expected_generation":  map[string]any{"type": "integer", "minimum": 1},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_exec_poll",
			Description: "Poll incremental stdout/stderr chunks and state of an async exec job inside a composable workspace.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "job_id"},
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string"},
					"job_id":       map[string]any{"type": "string"},
					"after_seq":    map[string]any{"type": "integer", "minimum": 0},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sandbox_workspace_exec_cancel",
			Description: "Cancel a running asynchronous exec job inside a composable workspace.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "job_id"},
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string"},
					"job_id":       map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
		},
	}
}

func (s *server) validateOptionalCapabilityArg(ctx context.Context, rawCap string) (string, string, bool) {
	capID := strings.TrimSpace(rawCap)
	if capID == "" {
		return "", "", false
	}
	enabledCaps, ok := s.discoverComposableCapabilities(ctx)
	if !ok {
		return "", "composable capabilities are unavailable or unauthorized", true
	}
	if !containsString(enabledCaps, capID) {
		return "", fmt.Sprintf("capability %q is not enabled or authorized", capID), true
	}
	return capID, "", false
}

func (s *server) callHarnessTool(ctx context.Context, name string, rawArgs json.RawMessage) (handled bool, status int, body string, formattedText string, useFormatted bool, errMsg string, isErr bool, err error) {
	switch name {
	case "sandbox_exec_lookup":
		var a struct {
			ID           string `json:"id"`
			ClientCallID string `json:"client_call_id"`
			AfterSeq     int64  `json:"after_seq,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.ClientCallID) == "" {
			return true, 0, "", "", false, "missing required arguments: id and client_call_id", true, nil
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return true, 0, "", "", false, idErr.Error(), true, nil
		}
		if a.AfterSeq < 0 {
			return true, 0, "", "", false, "invalid after_seq: must be >= 0", true, nil
		}
		q := url.Values{}
		q.Set("client_call_id", strings.TrimSpace(a.ClientCallID))
		if a.AfterSeq > 0 {
			q.Set("after_seq", strconv.FormatInt(a.AfterSeq, 10))
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, "/instances/"+url.PathEscape(safeID)+"/exec/jobs?"+q.Encode(), nil)
		return true, status, body, "", false, "", false, err

	case "sandbox_file_read":
		var a struct {
			ID        string `json:"id"`
			Path      string `json:"path"`
			StartLine int    `json:"start_line,omitempty"`
			EndLine   int    `json:"end_line,omitempty"`
			Encoding  string `json:"encoding,omitempty"`
			MaxBytes  int64  `json:"max_bytes,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return true, 0, "", "", false, idErr.Error(), true, nil
		}
		absPath, _, _, pErr := s.normalizeSandboxFilePath(a.Path)
		if pErr != nil {
			return true, 0, "", "", false, pErr.Error(), true, nil
		}
		if a.StartLine < 0 || a.EndLine < 0 {
			return true, 0, "", "", false, "invalid line range: start_line and end_line must be >= 1", true, nil
		}
		if a.MaxBytes < 0 || a.MaxBytes > maxNativeFileBytes {
			return true, 0, "", "", false, fmt.Sprintf("invalid max_bytes: must be between 1 and %d", maxNativeFileBytes), true, nil
		}
		maxB := a.MaxBytes
		if maxB == 0 {
			maxB = maxNativeFileBytes
		}
		q := url.Values{}
		q.Set("path", absPath)
		q.Set("max_bytes", strconv.FormatInt(maxB, 10))
		resp, callErr := s.callBackendRaw(ctx, defaultBackendTimeout, http.MethodGet, "/instances/"+url.PathEscape(safeID)+"/files?"+q.Encode(), "", nil, nil)
		if callErr != nil {
			return true, resp.Status, string(resp.Body), "", false, "", false, callErr
		}
		if resp.Status >= 300 {
			return true, resp.Status, string(resp.Body), "", false, "", false, nil
		}
		txt, fmtErr := formatNativeFileReadResponse(absPath, resp, a.Encoding, a.StartLine, a.EndLine)
		if fmtErr {
			return true, 0, "", "", false, txt, true, nil
		}
		return true, resp.Status, "", txt, true, "", false, nil

	case "sandbox_file_write":
		var a struct {
			ID       string  `json:"id"`
			Path     string  `json:"path"`
			Content  *string `json:"content"`
			Encoding string  `json:"encoding,omitempty"`
			Append   bool    `json:"append,omitempty"`
			Mode     string  `json:"mode,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		if a.Content == nil {
			return true, 0, "", "", false, "missing required argument: content", true, nil
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return true, 0, "", "", false, idErr.Error(), true, nil
		}
		absPath, _, _, pErr := s.normalizeSandboxFilePath(a.Path)
		if pErr != nil {
			return true, 0, "", "", false, pErr.Error(), true, nil
		}
		modeStr, mErr := validateOptionalFileMode(a.Mode)
		if mErr != nil {
			return true, 0, "", "", false, mErr.Error(), true, nil
		}
		rawBytes, decErr := decodeFileWritePayload(*a.Content, a.Encoding)
		if decErr != nil {
			return true, 0, "", "", false, decErr.Error(), true, nil
		}
		q := url.Values{}
		q.Set("path", absPath)
		if a.Append {
			q.Set("append", "true")
		}
		if modeStr != "" {
			q.Set("mode", modeStr)
		}
		resp, callErr := s.callBackendRaw(ctx, defaultBackendTimeout, http.MethodPut, "/instances/"+url.PathEscape(safeID)+"/files?"+q.Encode(), "application/octet-stream", rawBytes, nil)
		return true, resp.Status, string(resp.Body), "", false, "", false, callErr

	case "sandbox_file_delete":
		var a struct {
			ID            string `json:"id"`
			Path          string `json:"path"`
			IgnoreMissing bool   `json:"ignore_missing,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return true, 0, "", "", false, idErr.Error(), true, nil
		}
		absPath, _, _, pErr := s.normalizeSandboxFilePath(a.Path)
		if pErr != nil {
			return true, 0, "", "", false, pErr.Error(), true, nil
		}
		q := url.Values{}
		q.Set("path", absPath)
		if a.IgnoreMissing {
			q.Set("ignore_missing", "true")
		}
		status, body, err = s.callBackend(ctx, http.MethodDelete, "/instances/"+url.PathEscape(safeID)+"/files?"+q.Encode(), nil)
		return true, status, body, "", false, "", false, err

	case "sandbox_workspace_changes":
		var a struct {
			WorkspaceID        string `json:"workspace_id"`
			BaselineSnapshotID string `json:"baseline_snapshot_id,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", "", false, wsErr.Error(), true, nil
		}
		endpoint := "/composable/workspaces/" + url.PathEscape(safeWSID) + "/changes"
		if strings.TrimSpace(a.BaselineSnapshotID) != "" {
			safeSnap, sErr := validatePathSegment(a.BaselineSnapshotID, "baseline_snapshot_id")
			if sErr != nil {
				return true, 0, "", "", false, sErr.Error(), true, nil
			}
			endpoint += "?baseline_snapshot_id=" + url.QueryEscape(safeSnap)
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, endpoint, nil)
		return true, status, body, "", false, "", false, err

	case "sandbox_workspace_file_read":
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Path               string          `json:"path"`
			StartLine          int             `json:"start_line,omitempty"`
			EndLine            int             `json:"end_line,omitempty"`
			Encoding           string          `json:"encoding,omitempty"`
			MaxBytes           int64           `json:"max_bytes,omitempty"`
			Capability         string          `json:"capability,omitempty"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", "", false, wsErr.Error(), true, nil
		}
		absPath, rel, underUserData, pErr := s.normalizeSandboxFilePath(a.Path)
		if pErr != nil {
			return true, 0, "", "", false, pErr.Error(), true, nil
		}
		if a.StartLine < 0 || a.EndLine < 0 {
			return true, 0, "", "", false, "invalid line range: start_line and end_line must be >= 1", true, nil
		}
		if a.MaxBytes < 0 || a.MaxBytes > maxNativeFileBytes {
			return true, 0, "", "", false, fmt.Sprintf("invalid max_bytes: must be between 1 and %d", maxNativeFileBytes), true, nil
		}
		capID, capErrMsg, capIsErr := s.validateOptionalCapabilityArg(ctx, a.Capability)
		if capIsErr {
			return true, 0, "", "", false, capErrMsg, true, nil
		}
		gen, hasGen, genErr := parseOptionalExpectedGeneration(a.ExpectedGeneration)
		if genErr != nil {
			return true, 0, "", "", false, genErr.Error(), true, nil
		}

		maxB := a.MaxBytes
		if maxB == 0 {
			maxB = maxNativeFileBytes
		}
		q := url.Values{}
		q.Set("path", absPath)
		q.Set("max_bytes", strconv.FormatInt(maxB, 10))
		if capID != "" {
			q.Set("capability", capID)
		}
		if hasGen {
			q.Set("expected_generation", strconv.FormatUint(gen, 10))
		}
		resp, callErr := s.callBackendRaw(ctx, defaultBackendTimeout, http.MethodGet, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/files?"+q.Encode(), "", nil, nil)
		if callErr != nil {
			return true, resp.Status, string(resp.Body), "", false, "", false, callErr
		}
		if resp.Status >= 200 && resp.Status < 300 {
			txt, fmtErr := formatNativeFileReadResponse(absPath, resp, a.Encoding, a.StartLine, a.EndLine)
			if fmtErr {
				return true, 0, "", "", false, txt, true, nil
			}
			return true, resp.Status, "", txt, true, "", false, nil
		}
		if !shouldFallbackToLegacyFileExec(resp.Status, resp.Body) {
			return true, resp.Status, string(resp.Body), "", false, "", false, nil
		}
		if !underUserData {
			return true, 0, "", "", false, fmt.Sprintf("native /files endpoint unavailable on backend; %s paths require native file transfer", s.effectiveProjectedMountPath()), true, nil
		}
		if strings.EqualFold(strings.TrimSpace(a.Encoding), "base64") {
			return true, 0, "", "", false, "native /files endpoint unavailable on backend; base64 binary reads require native file transfer", true, nil
		}
		// Automatic legacy /exec fallback for older servers without /files route.
		startLine := a.StartLine
		if startLine <= 0 {
			startLine = 1
		}
		endLine := a.EndLine
		if endLine <= 0 || endLine < startLine {
			endLine = startLine + 200 - 1
		}
		if endLine-startLine+1 > maxFileReadLines {
			endLine = startLine + maxFileReadLines - 1
		}
		b64Path := base64.StdEncoding.EncodeToString([]byte(rel))
		cmd := fmt.Sprintf(`set -e; p=$(printf '%%s' '%s' | base64 -d); root=$(realpath /mnt/user-data); target=$(realpath "/mnt/user-data/$p"); case "$target" in "$root"/*) ;; *) echo "symlink escape blocked" >&2; exit 2 ;; esac; sed -n '%d,%dp' "$target"`, b64Path, startLine, endLine)
		reqMap := map[string]any{"command": cmd, "cwd": "/mnt/user-data", "timeout_seconds": 15}
		if capID != "" {
			reqMap["capability"] = capID
		}
		if hasGen {
			reqMap["expected_generation"] = gen
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/exec", payload)
		return true, status, body, "", false, "", false, err

	case "sandbox_workspace_file_grep":
		var a struct {
			WorkspaceID string `json:"workspace_id"`
			Pattern     string `json:"pattern"`
			Path        string `json:"path,omitempty"`
			MaxMatches  int    `json:"max_matches,omitempty"`
			Capability  string `json:"capability,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", "", false, wsErr.Error(), true, nil
		}
		if a.Pattern == "" || len(a.Pattern) > 256 || strings.ContainsRune(a.Pattern, 0) {
			return true, 0, "", "", false, "invalid pattern: must be 1..256 bytes without NUL", true, nil
		}
		rel := "."
		if strings.TrimSpace(a.Path) != "" {
			var pErr error
			rel, pErr = validateWorkspaceRelPath(a.Path)
			if pErr != nil {
				return true, 0, "", "", false, pErr.Error(), true, nil
			}
		}
		capID, capErrMsg, capIsErr := s.validateOptionalCapabilityArg(ctx, a.Capability)
		if capIsErr {
			return true, 0, "", "", false, capErrMsg, true, nil
		}
		maxM := a.MaxMatches
		if maxM <= 0 || maxM > maxGrepMatches {
			maxM = 50
		}
		b64Pat := base64.StdEncoding.EncodeToString([]byte(a.Pattern))
		b64Path := base64.StdEncoding.EncodeToString([]byte(rel))
		cmd := fmt.Sprintf(`set -e; pat=$(printf '%%s' '%s' | base64 -d); p=$(printf '%%s' '%s' | base64 -d); root=$(realpath /mnt/user-data); target=$(realpath "/mnt/user-data/$p"); case "$target" in "$root"|"$root"/*) ;; *) echo "symlink escape blocked" >&2; exit 2 ;; esac; grep -rnF -m %d -- "$pat" "$target" | head -n %d`, b64Pat, b64Path, maxM, maxM)
		reqMap := map[string]any{"command": cmd, "cwd": "/mnt/user-data", "timeout_seconds": 20}
		if capID != "" {
			reqMap["capability"] = capID
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/exec", payload)
		return true, status, body, "", false, "", false, err

	case "sandbox_workspace_file_write":
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Path               string          `json:"path"`
			Content            *string         `json:"content"`
			Encoding           string          `json:"encoding,omitempty"`
			Append             bool            `json:"append,omitempty"`
			Mode               string          `json:"mode,omitempty"`
			Capability         string          `json:"capability,omitempty"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		if a.Content == nil {
			return true, 0, "", "", false, "missing required argument: content", true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", "", false, wsErr.Error(), true, nil
		}
		absPath, rel, underUserData, pErr := s.normalizeSandboxFilePath(a.Path)
		if pErr != nil {
			return true, 0, "", "", false, pErr.Error(), true, nil
		}
		modeStr, mErr := validateOptionalFileMode(a.Mode)
		if mErr != nil {
			return true, 0, "", "", false, mErr.Error(), true, nil
		}
		rawBytes, decErr := decodeFileWritePayload(*a.Content, a.Encoding)
		if decErr != nil {
			return true, 0, "", "", false, decErr.Error(), true, nil
		}
		capID, capErrMsg, capIsErr := s.validateOptionalCapabilityArg(ctx, a.Capability)
		if capIsErr {
			return true, 0, "", "", false, capErrMsg, true, nil
		}
		gen, hasGen, genErr := parseOptionalExpectedGeneration(a.ExpectedGeneration)
		if genErr != nil {
			return true, 0, "", "", false, genErr.Error(), true, nil
		}

		q := url.Values{}
		q.Set("path", absPath)
		if a.Append {
			q.Set("append", "true")
		}
		if modeStr != "" {
			q.Set("mode", modeStr)
		}
		if capID != "" {
			q.Set("capability", capID)
		}
		if hasGen {
			q.Set("expected_generation", strconv.FormatUint(gen, 10))
		}
		resp, callErr := s.callBackendRaw(ctx, defaultBackendTimeout, http.MethodPut, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/files?"+q.Encode(), "application/octet-stream", rawBytes, nil)
		if callErr != nil {
			return true, resp.Status, string(resp.Body), "", false, "", false, callErr
		}
		if resp.Status < 300 || !shouldFallbackToLegacyFileExec(resp.Status, resp.Body) {
			return true, resp.Status, string(resp.Body), "", false, "", false, nil
		}
		if !underUserData {
			return true, 0, "", "", false, fmt.Sprintf("native /files endpoint unavailable on backend; %s paths require native file transfer", s.effectiveProjectedMountPath()), true, nil
		}
		if a.Append || modeStr != "" {
			return true, 0, "", "", false, "native /files endpoint unavailable on backend; append and mode options require native file transfer", true, nil
		}
		if len(rawBytes) > maxFileWriteBytes {
			return true, 0, "", "", false, fmt.Sprintf("native /files endpoint unavailable on backend; content exceeds %d bytes legacy fallback limit", maxFileWriteBytes), true, nil
		}
		// Automatic legacy /exec fallback for older servers without /files route.
		b64Path := base64.StdEncoding.EncodeToString([]byte(rel))
		b64Content := base64.StdEncoding.EncodeToString(rawBytes)
		cmd := fmt.Sprintf(`set -ef; command -v python3 >/dev/null 2>&1 || { echo "python3 required for atomic O_NOFOLLOW write" >&2; exit 2; }; p=$(printf '%%s' '%s' | base64 -d); SBX_REL="$p" SBX_B64='%s' python3 -c 'import base64,os,secrets,stat,sys
rel=os.environ["SBX_REL"]
data=base64.b64decode(os.environ["SBX_B64"])
parts=[s for s in rel.split("/") if s and s!="."]
if not parts or any(s==".." for s in parts): sys.exit(2)
dfd=os.open("/mnt/user-data",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
 for seg in parts[:-1]:
  try: os.mkdir(seg,0o755,dir_fd=dfd)
  except FileExistsError: pass
  nfd=os.open(seg,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=dfd)
  os.close(dfd); dfd=nfd
 leaf=parts[-1]
 try:
  st=os.lstat(leaf,dir_fd=dfd)
  if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode): sys.exit(2)
 except FileNotFoundError: pass
 tmp=".sbxtmp."+secrets.token_hex(8)
 fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644,dir_fd=dfd)
 try:
  with os.fdopen(fd,"wb") as f:
   f.write(data); f.flush(); os.fsync(f.fileno())
  os.replace(tmp,leaf,src_dir_fd=dfd,dst_dir_fd=dfd)
 except Exception:
  try: os.unlink(tmp,dir_fd=dfd)
  except OSError: pass
  raise
finally:
 os.close(dfd)'`, b64Path, b64Content)
		reqMap := map[string]any{"command": cmd, "cwd": "/mnt/user-data", "timeout_seconds": 15}
		if capID != "" {
			reqMap["capability"] = capID
		}
		if hasGen {
			reqMap["expected_generation"] = gen
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/exec", payload)
		return true, status, body, "", false, "", false, err

	case "sandbox_workspace_file_delete":
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Path               string          `json:"path"`
			IgnoreMissing      bool            `json:"ignore_missing,omitempty"`
			Capability         string          `json:"capability,omitempty"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", "", false, wsErr.Error(), true, nil
		}
		absPath, _, _, pErr := s.normalizeSandboxFilePath(a.Path)
		if pErr != nil {
			return true, 0, "", "", false, pErr.Error(), true, nil
		}
		capID, capErrMsg, capIsErr := s.validateOptionalCapabilityArg(ctx, a.Capability)
		if capIsErr {
			return true, 0, "", "", false, capErrMsg, true, nil
		}
		gen, hasGen, genErr := parseOptionalExpectedGeneration(a.ExpectedGeneration)
		if genErr != nil {
			return true, 0, "", "", false, genErr.Error(), true, nil
		}
		q := url.Values{}
		q.Set("path", absPath)
		if a.IgnoreMissing {
			q.Set("ignore_missing", "true")
		}
		if capID != "" {
			q.Set("capability", capID)
		}
		if hasGen {
			q.Set("expected_generation", strconv.FormatUint(gen, 10))
		}
		status, body, err = s.callBackend(ctx, http.MethodDelete, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/files?"+q.Encode(), nil)
		return true, status, body, "", false, "", false, err

	case "sandbox_workspace_exec_start":
		var a struct {
			WorkspaceID        string          `json:"workspace_id"`
			Command            string          `json:"command"`
			Capability         string          `json:"capability,omitempty"`
			Cwd                string          `json:"cwd,omitempty"`
			TimeoutSeconds     int             `json:"timeout_seconds,omitempty"`
			IdleTimeoutSeconds int             `json:"idle_timeout_seconds,omitempty"`
			ClientCallID       string          `json:"client_call_id,omitempty"`
			ExpectedGeneration json.RawMessage `json:"expected_generation,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.Command) == "" {
			return true, 0, "", "", false, "missing required arguments: workspace_id and command", true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", "", false, wsErr.Error(), true, nil
		}
		if a.TimeoutSeconds < 0 {
			return true, 0, "", "", false, "invalid timeout_seconds: must be >= 0", true, nil
		}
		if a.IdleTimeoutSeconds < 0 {
			return true, 0, "", "", false, "invalid idle_timeout_seconds: must be >= 0", true, nil
		}
		capID, capErrMsg, capIsErr := s.validateOptionalCapabilityArg(ctx, a.Capability)
		if capIsErr {
			return true, 0, "", "", false, capErrMsg, true, nil
		}
		gen, hasGen, genErr := parseOptionalExpectedGeneration(a.ExpectedGeneration)
		if genErr != nil {
			return true, 0, "", "", false, genErr.Error(), true, nil
		}
		reqMap := map[string]any{"command": a.Command}
		if capID != "" {
			reqMap["capability"] = capID
		}
		if a.Cwd != "" {
			reqMap["cwd"] = a.Cwd
		}
		if a.TimeoutSeconds > 0 {
			reqMap["timeout_seconds"] = min(a.TimeoutSeconds, maxExecTimeoutSeconds)
		}
		if a.IdleTimeoutSeconds > 0 {
			reqMap["idle_timeout_seconds"] = min(a.IdleTimeoutSeconds, maxExecTimeoutSeconds)
		}
		if callID := strings.TrimSpace(a.ClientCallID); callID != "" {
			reqMap["client_call_id"] = callID
		}
		if hasGen {
			reqMap["expected_generation"] = gen
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/exec/jobs", payload)
		return true, status, body, "", false, "", false, err

	case "sandbox_workspace_exec_poll":
		var a struct {
			WorkspaceID string `json:"workspace_id"`
			JobID       string `json:"job_id"`
			AfterSeq    int64  `json:"after_seq,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.JobID) == "" {
			return true, 0, "", "", false, "missing required arguments: workspace_id and job_id", true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", "", false, wsErr.Error(), true, nil
		}
		safeJobID, jErr := validatePathSegment(a.JobID, "job_id")
		if jErr != nil {
			return true, 0, "", "", false, jErr.Error(), true, nil
		}
		if a.AfterSeq < 0 {
			return true, 0, "", "", false, "invalid after_seq: must be >= 0", true, nil
		}
		endpoint := "/composable/workspaces/" + url.PathEscape(safeWSID) + "/exec/jobs/" + url.PathEscape(safeJobID)
		if a.AfterSeq > 0 {
			endpoint += fmt.Sprintf("?after_seq=%d", a.AfterSeq)
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, endpoint, nil)
		return true, status, body, "", false, "", false, err

	case "sandbox_workspace_exec_cancel":
		var a struct {
			WorkspaceID string `json:"workspace_id"`
			JobID       string `json:"job_id"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", "", false, fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		if strings.TrimSpace(a.WorkspaceID) == "" || strings.TrimSpace(a.JobID) == "" {
			return true, 0, "", "", false, "missing required arguments: workspace_id and job_id", true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", "", false, wsErr.Error(), true, nil
		}
		safeJobID, jErr := validatePathSegment(a.JobID, "job_id")
		if jErr != nil {
			return true, 0, "", "", false, jErr.Error(), true, nil
		}
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/exec/jobs/"+url.PathEscape(safeJobID)+"/cancel", nil)
		return true, status, body, "", false, "", false, err

	default:
		return false, 0, "", "", false, "", false, nil
	}
}
