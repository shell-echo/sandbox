package main

import (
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
	defaultMaxMCPOutputBytes = 64 << 10  // 64 KiB context-safe output cap
	hardMaxMCPOutputBytes    = 256 << 10 // 256 KiB absolute cap
	maxFileWriteBytes        = 20 << 10  // 20 KiB raw (~27 KiB base64, fits safely under 32 KiB /exec limit)
	maxFileReadLines         = 2000
	maxGrepMatches           = 200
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
		"sandbox_workspace_changes":
		return &toolAnnotations{ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false}
	case "sandbox_capability_ensure", "sandbox_start", "sandbox_stop",
		"sandbox_workspace_file_read", "sandbox_workspace_file_grep":
		return &toolAnnotations{ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false}
	case "sandbox_create", "sandbox_workspace_create", "sandbox_slot_attach",
		"sandbox_code_context_create", "sandbox_workspace_code_context_create",
		"sandbox_snapshot_create", "sandbox_exec_cancel":
		return &toolAnnotations{ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false}
	case "sandbox_workspace_file_write":
		return &toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true, OpenWorldHint: false}
	case "sandbox_exec", "sandbox_exec_start", "sandbox_workspace_exec",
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

func (s *server) harnessComposableTools(capItemSchema map[string]any) []toolDefinition {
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
			Description: "Read a bounded line range of a file inside /mnt/user-data of a composable workspace (read-only).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "path"},
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string"},
					"path":         map[string]any{"type": "string", "description": "Relative path under /mnt/user-data"},
					"start_line":   map[string]any{"type": "integer", "minimum": 1},
					"end_line":     map[string]any{"type": "integer", "minimum": 1},
					"capability":   capItemSchema,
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
			Description: "Atomically write UTF-8 text content to a file inside /mnt/user-data of a composable workspace.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"workspace_id", "path", "content"},
				"properties": map[string]any{
					"workspace_id": map[string]any{"type": "string"},
					"path":         map[string]any{"type": "string", "description": "Relative file path under /mnt/user-data"},
					"content":      map[string]any{"type": "string", "description": "UTF-8 file content (max 20 KiB)"},
					"capability":   capItemSchema,
				},
				"additionalProperties": false,
			},
		},
	}
}

func (s *server) callHarnessTool(ctx context.Context, name string, rawArgs json.RawMessage) (handled bool, status int, body string, errMsg string, isErr bool, err error) {
	switch name {
	case "sandbox_exec_lookup":
		var a struct {
			ID           string `json:"id"`
			ClientCallID string `json:"client_call_id"`
			AfterSeq     int64  `json:"after_seq,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		if strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.ClientCallID) == "" {
			return true, 0, "", "missing required arguments: id and client_call_id", true, nil
		}
		safeID, idErr := validatePathSegment(a.ID, "id")
		if idErr != nil {
			return true, 0, "", idErr.Error(), true, nil
		}
		if a.AfterSeq < 0 {
			return true, 0, "", "invalid after_seq: must be >= 0", true, nil
		}
		q := url.Values{}
		q.Set("client_call_id", strings.TrimSpace(a.ClientCallID))
		if a.AfterSeq > 0 {
			q.Set("after_seq", strconv.FormatInt(a.AfterSeq, 10))
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, "/instances/"+url.PathEscape(safeID)+"/exec/jobs?"+q.Encode(), nil)
		return true, status, body, "", false, err

	case "sandbox_workspace_changes":
		var a struct {
			WorkspaceID        string `json:"workspace_id"`
			BaselineSnapshotID string `json:"baseline_snapshot_id,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", wsErr.Error(), true, nil
		}
		endpoint := "/composable/workspaces/" + url.PathEscape(safeWSID) + "/changes"
		if strings.TrimSpace(a.BaselineSnapshotID) != "" {
			safeSnap, sErr := validatePathSegment(a.BaselineSnapshotID, "baseline_snapshot_id")
			if sErr != nil {
				return true, 0, "", sErr.Error(), true, nil
			}
			endpoint += "?baseline_snapshot_id=" + url.QueryEscape(safeSnap)
		}
		status, body, err = s.callBackend(ctx, http.MethodGet, endpoint, nil)
		return true, status, body, "", false, err

	case "sandbox_workspace_file_read":
		var a struct {
			WorkspaceID string `json:"workspace_id"`
			Path        string `json:"path"`
			StartLine   int    `json:"start_line,omitempty"`
			EndLine     int    `json:"end_line,omitempty"`
			Capability  string `json:"capability,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", wsErr.Error(), true, nil
		}
		rel, pErr := validateWorkspaceRelPath(a.Path)
		if pErr != nil || rel == "." {
			return true, 0, "", "invalid path: must reference a file under /mnt/user-data", true, nil
		}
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
		// Resolve realpath inside container and verify strict containment under /mnt/user-data
		// so symlinks inside the workspace can never escape to host/container files.
		b64Path := base64.StdEncoding.EncodeToString([]byte(rel))
		cmd := fmt.Sprintf(`set -e; p=$(printf '%%s' '%s' | base64 -d); root=$(realpath /mnt/user-data); target=$(realpath "/mnt/user-data/$p"); case "$target" in "$root"/*) ;; *) echo "symlink escape blocked" >&2; exit 2 ;; esac; sed -n '%d,%dp' "$target"`, b64Path, startLine, endLine)
		reqMap := map[string]any{"command": cmd, "cwd": "/mnt/user-data", "timeout_seconds": 15}
		if strings.TrimSpace(a.Capability) != "" {
			reqMap["capability"] = strings.TrimSpace(a.Capability)
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/exec", payload)
		return true, status, body, "", false, err

	case "sandbox_workspace_file_grep":
		var a struct {
			WorkspaceID string `json:"workspace_id"`
			Pattern     string `json:"pattern"`
			Path        string `json:"path,omitempty"`
			MaxMatches  int    `json:"max_matches,omitempty"`
			Capability  string `json:"capability,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", wsErr.Error(), true, nil
		}
		if a.Pattern == "" || len(a.Pattern) > 256 || strings.ContainsRune(a.Pattern, 0) {
			return true, 0, "", "invalid pattern: must be 1..256 bytes without NUL", true, nil
		}
		rel := "."
		if strings.TrimSpace(a.Path) != "" {
			var pErr error
			rel, pErr = validateWorkspaceRelPath(a.Path)
			if pErr != nil {
				return true, 0, "", pErr.Error(), true, nil
			}
		}
		maxM := a.MaxMatches
		if maxM <= 0 || maxM > maxGrepMatches {
			maxM = 50
		}
		b64Pat := base64.StdEncoding.EncodeToString([]byte(a.Pattern))
		b64Path := base64.StdEncoding.EncodeToString([]byte(rel))
		cmd := fmt.Sprintf(`set -e; pat=$(printf '%%s' '%s' | base64 -d); p=$(printf '%%s' '%s' | base64 -d); root=$(realpath /mnt/user-data); target=$(realpath "/mnt/user-data/$p"); case "$target" in "$root"|"$root"/*) ;; *) echo "symlink escape blocked" >&2; exit 2 ;; esac; grep -rnF -m %d -- "$pat" "$target" | head -n %d`, b64Pat, b64Path, maxM, maxM)
		reqMap := map[string]any{"command": cmd, "cwd": "/mnt/user-data", "timeout_seconds": 20}
		if strings.TrimSpace(a.Capability) != "" {
			reqMap["capability"] = strings.TrimSpace(a.Capability)
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/exec", payload)
		return true, status, body, "", false, err

	case "sandbox_workspace_file_write":
		var a struct {
			WorkspaceID string `json:"workspace_id"`
			Path        string `json:"path"`
			Content     string `json:"content"`
			Capability  string `json:"capability,omitempty"`
		}
		if dErr := decodeStrictArgs(rawArgs, &a); dErr != nil {
			return true, 0, "", fmt.Sprintf("invalid arguments: %v", dErr), true, nil
		}
		safeWSID, wsErr := validatePathSegment(a.WorkspaceID, "workspace_id")
		if wsErr != nil {
			return true, 0, "", wsErr.Error(), true, nil
		}
		rel, pErr := validateWorkspaceRelPath(a.Path)
		if pErr != nil || rel == "." {
			return true, 0, "", "invalid path: must reference a file under /mnt/user-data", true, nil
		}
		if len(a.Content) > maxFileWriteBytes {
			return true, 0, "", fmt.Sprintf("content exceeds %d bytes limit", maxFileWriteBytes), true, nil
		}
		b64Path := base64.StdEncoding.EncodeToString([]byte(rel))
		b64Content := base64.StdEncoding.EncodeToString([]byte(a.Content))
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
		if strings.TrimSpace(a.Capability) != "" {
			reqMap["capability"] = strings.TrimSpace(a.Capability)
		}
		payload, _ := json.Marshal(reqMap)
		status, body, err = s.callBackend(ctx, http.MethodPost, "/composable/workspaces/"+url.PathEscape(safeWSID)+"/exec", payload)
		return true, status, body, "", false, err

	default:
		return false, 0, "", "", false, nil
	}
}
