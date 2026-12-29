package k8sruntime

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"

	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	podclient "github.com/shell-echo/sandbox/podruntime/client"
)

const (
	defaultViewListLimit = 500
	hardMaxViewListLimit = 2000
	defaultViewReadBytes = 512 << 10 // 512 KiB per read request
	hardMaxViewReadBytes = 4 << 20   // 4 MiB max read chunk
)

// ViewSessionTarget identifies the verified dev-rw host Pod targeted by a
// stateless read-only external view request (e.g. vscode(view)).
type ViewSessionTarget struct {
	TenantID    string
	WorkspaceID string
	HostSlotID  string
	HostSlotGen uint64
}

// ViewSessionResolver authenticates an incoming HTTP request and resolves the
// authorized read-only ViewSessionTarget.
type ViewSessionResolver func(r *http.Request) (ViewSessionTarget, error)

// ViewFilesHandler is the stateless external read-only BFF for vscode(view) /
// file browsing on Kubernetes (ADR 0066 Pillar #4):
//   - Spawns ZERO extra containers inside the Pod.
//   - Enforces strict GET/HEAD-only read surface (rejecting POST/PUT/PATCH/DELETE).
//   - Calls supervisor /v1/files/* over Pod-UID-pinned mutual Ed25519 + TLS RPC.
type ViewFilesHandler struct {
	executor *k8sdriver.RuntimePodExecutor
	resolve  ViewSessionResolver
}

// NewViewFilesHandler constructs a validated stateless read-only ViewFilesHandler.
func NewViewFilesHandler(executor *k8sdriver.RuntimePodExecutor, resolve ViewSessionResolver) (*ViewFilesHandler, error) {
	if executor == nil || resolve == nil {
		return nil, errors.New("view files handler requires executor and session resolver")
	}
	return &ViewFilesHandler{
		executor: executor,
		resolve:  resolve,
	}, nil
}

func (h *ViewFilesHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "read-only view forbids state mutation", http.StatusMethodNotAllowed)
		return
	}

	switch r.URL.Path {
	case "/files/list", "/files/search", "/files/content":
	default:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	target, err := h.resolve(r)
	if err != nil {
		http.Error(w, "unauthorized view session", http.StatusForbidden)
		return
	}

	cli, _, err := h.executor.ClientForSlot(r.Context(), target.TenantID, target.WorkspaceID, target.HostSlotID, target.HostSlotGen)
	if err != nil {
		http.Error(w, "workspace host unavailable", http.StatusServiceUnavailable)
		return
	}

	switch r.URL.Path {
	case "/files/list":
		h.handleList(r.Context(), w, r, cli)
	case "/files/search":
		h.handleSearch(r.Context(), w, r, cli)
	case "/files/content":
		h.handleContent(r.Context(), w, r, cli)
	}
}

func (h *ViewFilesHandler) handleList(ctx context.Context, w http.ResponseWriter, r *http.Request, cli *podclient.Client) {
	basePath := strings.TrimSpace(r.URL.Query().Get("path"))
	glob := strings.TrimSpace(r.URL.Query().Get("glob"))
	includeHidden := r.URL.Query().Get("hidden") == "true"
	limit := defaultViewListLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > hardMaxViewListLimit {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = n
	}
	files, err := cli.FindFiles(ctx, basePath, glob, includeHidden, limit)
	if err != nil {
		http.Error(w, "list files failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"files": files})
}

func (h *ViewFilesHandler) handleSearch(ctx context.Context, w http.ResponseWriter, r *http.Request, cli *podclient.Client) {
	basePath := strings.TrimSpace(r.URL.Query().Get("path"))
	pattern := strings.TrimSpace(r.URL.Query().Get("pattern"))
	if pattern == "" {
		http.Error(w, "pattern query parameter is required", http.StatusBadRequest)
		return
	}
	includeHidden := r.URL.Query().Get("hidden") == "true"
	limit := defaultViewListLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > hardMaxViewListLimit {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = n
	}
	hits, err := cli.SearchFiles(ctx, basePath, pattern, includeHidden, limit)
	if err != nil {
		http.Error(w, "search files failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"hits": hits})
}

func (h *ViewFilesHandler) handleContent(ctx context.Context, w http.ResponseWriter, r *http.Request, cli *podclient.Client) {
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if relPath == "" {
		http.Error(w, "path query parameter is required", http.StatusBadRequest)
		return
	}
	var start int64
	if raw := strings.TrimSpace(r.URL.Query().Get("start")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			http.Error(w, "invalid start offset", http.StatusBadRequest)
			return
		}
		start = n
	}
	var end int64
	if start > math.MaxInt64-(defaultViewReadBytes-1) {
		end = math.MaxInt64
	} else {
		end = start + defaultViewReadBytes - 1
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("end")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < start || (n-start) >= hardMaxViewReadBytes {
			http.Error(w, "invalid end offset", http.StatusBadRequest)
			return
		}
		end = n
	}
	data, total, err := cli.ReadFileRange(ctx, relPath, start, end)
	if err != nil {
		http.Error(w, "read file failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-File-Total-Bytes", strconv.FormatInt(total, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}
