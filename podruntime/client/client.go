// Package client provides a general-purpose, mutually authenticated Ed25519
// HTTP client for podruntime/supervisor, including non-replaying execution
// lookup, atomic file operations, glob/regex search, resumable Range streaming,
// dynamic user extension management, and cross-node incremental workspace sync.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podext "github.com/shell-echo/sandbox/podruntime/extensions"
	podfiles "github.com/shell-echo/sandbox/podruntime/files"
	podws "github.com/shell-echo/sandbox/podruntime/workspace"
)

const (
	DefaultChunkSize = 2 << 20 // 2 MiB per signed Range/chunk frame
	MaxChunkSize     = 8 << 20
)

var (
	ErrUnauthenticatedResponse = errors.New("supervisor response lacked a valid Ed25519 signature")
	ErrShortStreamRead         = errors.New("stream ended before declared total size")
)

// APIError captures a structured, authenticated error response from supervisor.
type APIError struct {
	StatusCode int
	Code       string `json:"code"`
	Message    string `json:"message"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("sandbox supervisor HTTP %d (%s): %s", e.StatusCode, e.Code, e.Message)
}

type Config struct {
	BaseURL        string
	InstanceID     string
	PodUID         string
	BootGeneration string
	CallerPrivKey  ed25519.PrivateKey
	ServerPubKey   ed25519.PublicKey
	HTTPClient     *http.Client
	ChunkSize      int64
}

type Client struct {
	baseURL        string
	instanceID     string
	podUID         string
	bootGeneration string
	callerPrivKey  ed25519.PrivateKey
	serverPubKey   ed25519.PublicKey
	httpClient     *http.Client
	chunkSize      int64
}

func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" || cfg.InstanceID == "" || cfg.BootGeneration == "" {
		return nil, errors.New("base_url, instance_id, and boot_generation are required")
	}
	if len(cfg.CallerPrivKey) != ed25519.PrivateKeySize || len(cfg.ServerPubKey) != ed25519.PublicKeySize {
		return nil, errors.New("valid caller private key and server public key are required")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		// Keep client timeout >= default command timeout so long execs are not
		// prematurely aborted by a short default HTTP client timeout.
		// C-02: Disable redirects and environment proxies to prevent SSRF/redirect
		// leakage of signed commands or workspace data.
		tr := &http.Transport{
			Proxy: nil,
		}
		hc = &http.Client{
			Timeout:   360 * time.Second,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	chunk := cfg.ChunkSize
	if chunk <= 0 {
		chunk = DefaultChunkSize
	}
	if chunk > MaxChunkSize {
		return nil, fmt.Errorf("chunk_size %d exceeds maximum %d bytes", chunk, MaxChunkSize)
	}
	return &Client{
		baseURL:        strings.TrimRight(cfg.BaseURL, "/"),
		instanceID:     cfg.InstanceID,
		podUID:         cfg.PodUID,
		bootGeneration: cfg.BootGeneration,
		callerPrivKey:  cfg.CallerPrivKey,
		serverPubKey:   cfg.ServerPubKey,
		httpClient:     hc,
		chunkSize:      chunk,
	}, nil
}

func (c *Client) doSigned(ctx context.Context, method, pathWithQuery string, contentType string, body []byte, extraHeaders map[string]string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+pathWithQuery, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.podUID != "" {
		req.Header.Set(podboot.HeaderPodUID, c.podUID)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	nonce, err := podboot.SignRequest(req, body, c.instanceID, c.bootGeneration, c.callerPrivKey, time.Now())
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, nil, err
	}

	hasSig := resp.Header.Get(podboot.HeaderRespSignature) != ""
	if hasSig {
		if c.podUID != "" && resp.Header.Get(podboot.HeaderPodUID) != c.podUID {
			return nil, nil, fmt.Errorf("%w: response pod_uid mismatch", ErrUnauthenticatedResponse)
		}
		if err := podboot.VerifyResponse(resp, respBody, nonce, c.instanceID, c.bootGeneration, c.serverPubKey); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrUnauthenticatedResponse, err)
		}
	} else {
		// Pre-auth middleware failures (401/413/429) legitimately occur before
		// reaching signed business handlers; all other unsigned responses are
		// rejected as unauthenticated transport/proxy failures.
		if resp.StatusCode < 400 || (resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusRequestEntityTooLarge && resp.StatusCode != http.StatusTooManyRequests) {
			return nil, nil, fmt.Errorf("%w (status=%d)", ErrUnauthenticatedResponse, resp.StatusCode)
		}
		return resp, respBody, &APIError{
			StatusCode: resp.StatusCode,
			Code:       "auth_rejected",
			Message:    http.StatusText(resp.StatusCode),
		}
	}

	if resp.StatusCode >= 400 {
		apiErr := &APIError{StatusCode: resp.StatusCode}
		if err := json.Unmarshal(respBody, apiErr); err != nil || apiErr.Code == "" {
			apiErr.Code = http.StatusText(resp.StatusCode)
			apiErr.Message = "request rejected"
		}
		return resp, respBody, apiErr
	}
	return resp, respBody, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var raw []byte
	if reqBody != nil {
		var err error
		raw, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}
	_, respBody, err := c.doSigned(ctx, method, path, "application/json", raw, nil)
	if err != nil {
		return err
	}
	if out != nil {
		return json.Unmarshal(respBody, out)
	}
	return nil
}

func (c *Client) SetState(ctx context.Context, state podboot.PodState) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/state", map[string]podboot.PodState{"state": state}, nil)
}

// VerifyPeerIdentity performs a zero-body mutually authenticated Ed25519
// handshake pinned to c.podUID, c.instanceID, c.bootGeneration, and
// c.serverPubKey so callers can prove peer identity BEFORE transmitting any
// sensitive command, environment variable, or file payload (C-02).
func (c *Client) VerifyPeerIdentity(ctx context.Context) error {
	_, _, err := c.doSigned(ctx, http.MethodGet, "/v1/workspace/state", "", nil, nil)
	return err
}

// ProbeRestoreReady checks the supervisor's /restore-ready endpoint (C-01).
func (c *Client) ProbeRestoreReady(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/restore-ready", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("supervisor /restore-ready returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) Exec(ctx context.Context, req podexec.Request) (podexec.Result, error) {
	var res podexec.Result
	err := c.doJSON(ctx, http.MethodPost, "/v1/exec", map[string]any{
		"operation_id":         req.OperationID,
		"command":              req.Command,
		"work_dir":             req.WorkDir,
		"timeout_ms":           req.Timeout.Milliseconds(),
		"no_output_timeout_ms": req.NoOutputTimeout.Milliseconds(),
		"env":                  req.Env,
	}, &res)
	return res, err
}

func (c *Client) Cancel(ctx context.Context, operationID string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/exec/cancel", map[string]string{"operation_id": operationID}, nil)
}

func (c *Client) Lookup(ctx context.Context, operationID string) (podexec.Result, error) {
	var res podexec.Result
	err := c.doJSON(ctx, http.MethodGet, "/v1/exec/lookup?operation_id="+url.QueryEscape(operationID), nil, &res)
	return res, err
}

func (c *Client) ConfigureEpoch(ctx context.Context, wsID string, epoch, baseWorkRev, observedUploadsRev int64, enableWrites bool) (podws.CoordinatorState, error) {
	var st podws.CoordinatorState
	err := c.doJSON(ctx, http.MethodPost, "/v1/workspace/epoch", map[string]any{
		"workspace_id":         wsID,
		"epoch":                epoch,
		"base_work_rev":        baseWorkRev,
		"observed_uploads_rev": observedUploadsRev,
		"enable_writes":        enableWrites,
	}, &st)
	return st, err
}

func (c *Client) ApplyReceipt(ctx context.Context, receipt podws.CommitReceipt) (podws.CoordinatorState, error) {
	var st podws.CoordinatorState
	err := c.doJSON(ctx, http.MethodPost, "/v1/workspace/receipt", receipt, &st)
	return st, err
}

func (c *Client) WorkspaceState(ctx context.Context) (podws.CoordinatorState, error) {
	var st podws.CoordinatorState
	err := c.doJSON(ctx, http.MethodGet, "/v1/workspace/state", nil, &st)
	return st, err
}

func (c *Client) WriteFileAtomic(ctx context.Context, relPath string, mode uint32, appendMode bool, data []byte) error {
	q := url.Values{}
	q.Set("path", relPath)
	if mode != 0 {
		q.Set("mode", strconv.FormatUint(uint64(mode), 8))
	}
	if appendMode {
		q.Set("append", "true")
	}
	extra := map[string]string{}
	if !appendMode {
		sum := sha256.Sum256(data)
		extra["X-Expected-SHA256"] = hex.EncodeToString(sum[:])
	}
	_, _, err := c.doSigned(ctx, http.MethodPut, "/v1/files/write?"+q.Encode(), "application/octet-stream", data, extra)
	return err
}

func (c *Client) DeleteFile(ctx context.Context, relPath string) error {
	q := url.Values{}
	q.Set("path", relPath)
	_, _, err := c.doSigned(ctx, http.MethodDelete, "/v1/files/delete?"+q.Encode(), "", nil, nil)
	return err
}

func (c *Client) FindFiles(ctx context.Context, basePath, glob string, includeHidden bool, limit int) ([]string, error) {
	var out struct {
		Paths []string `json:"paths"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/files/find", map[string]any{
		"path":           basePath,
		"glob":           glob,
		"include_hidden": includeHidden,
		"limit":          limit,
	}, &out)
	return out.Paths, err
}

func (c *Client) SearchFiles(ctx context.Context, basePath, pattern string, includeHidden bool, limit int) ([]podfiles.SearchHit, error) {
	var out struct {
		Hits []podfiles.SearchHit `json:"hits"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/files/search", map[string]any{
		"path":           basePath,
		"pattern":        pattern,
		"include_hidden": includeHidden,
		"limit":          limit,
	}, &out)
	return out.Hits, err
}

func (c *Client) InstallExtension(ctx context.Context, req podext.InstallRequest) (podext.BundleInfo, error) {
	var info podext.BundleInfo
	err := c.doJSON(ctx, http.MethodPost, "/v1/extensions/install", req, &info)
	return info, err
}

func (c *Client) ListExtensions(ctx context.Context) ([]podext.BundleInfo, error) {
	var out struct {
		Extensions []podext.BundleInfo `json:"extensions"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/extensions", nil, &out)
	return out.Extensions, err
}

func (c *Client) RemoveExtension(ctx context.Context, name string) error {
	_, _, err := c.doSigned(ctx, http.MethodDelete, "/v1/extensions/remove?name="+url.QueryEscape(name), "", nil, nil)
	return err
}

// CallCustomExtension invokes a developer-registered authenticated extension
// handler mounted at /v1/ext/<extName>/<subPath>.
func (c *Client) CallCustomExtension(ctx context.Context, method, extName, subPath string, reqBody any, out any) error {
	p := "/v1/ext/" + url.PathEscape(extName) + "/" + strings.TrimPrefix(subPath, "/")
	return c.doJSON(ctx, method, p, reqBody, out)
}

// ReadFileRange downloads one verified byte range from supervisor.
func (c *Client) ReadFileRange(ctx context.Context, relPath string, start, end int64) ([]byte, int64, error) {
	q := url.Values{}
	q.Set("path", relPath)
	headers := map[string]string{}
	if start >= 0 && end >= start {
		headers["Range"] = fmt.Sprintf("bytes=%d-%d", start, end)
	}
	resp, body, err := c.doSigned(ctx, http.MethodGet, "/v1/files/stream?"+q.Encode(), "", nil, headers)
	if err != nil {
		return nil, 0, err
	}
	totalSize, err := strconv.ParseInt(resp.Header.Get("X-Total-Size"), 10, 64)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid X-Total-Size header: %w", err)
	}
	if wantSHA := resp.Header.Get("X-Chunk-SHA256"); wantSHA != "" {
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != wantSHA {
			return nil, 0, errors.New("downloaded chunk sha256 mismatch")
		}
	}
	return body, totalSize, nil
}

// DownloadFileToWriter streams a file of arbitrary size using verified Range
// chunks, failing closed if the source shrinks mid-stream.
func (c *Client) DownloadFileToWriter(ctx context.Context, relPath string, w io.Writer) (int64, string, error) {
	h := sha256.New()
	var (
		offset        int64
		expectedTotal int64 = -1
	)
	for {
		chunk, totalSize, err := c.ReadFileRange(ctx, relPath, offset, offset+c.chunkSize-1)
		if err != nil {
			return offset, "", err
		}
		if expectedTotal < 0 {
			expectedTotal = totalSize
		} else if totalSize != expectedTotal {
			return offset, "", fmt.Errorf("%w: total size changed from %d to %d", ErrShortStreamRead, expectedTotal, totalSize)
		}
		if len(chunk) > 0 {
			n, wErr := w.Write(chunk)
			if wErr != nil {
				return offset, "", wErr
			}
			if n != len(chunk) {
				return offset, "", io.ErrShortWrite
			}
			_, _ = h.Write(chunk)
			offset += int64(n)
		}
		if offset >= expectedTotal {
			break
		}
		if len(chunk) == 0 {
			return offset, "", fmt.Errorf("%w: zero bytes read at offset %d/%d", ErrShortStreamRead, offset, expectedTotal)
		}
	}
	return offset, hex.EncodeToString(h.Sum(nil)), nil
}

type ExportManifestResponse struct {
	Mode               string         `json:"mode"`
	Epoch              int64          `json:"epoch"`
	SealedSeq          uint64         `json:"sealed_seq"`
	Manifest           podws.Manifest `json:"manifest"`
	SkippedUnsupported []string       `json:"skipped_unsupported,omitempty"`
	DeferredUnstable   []string       `json:"deferred_unstable,omitempty"`
}

func (c *Client) ExportManifest(ctx context.Context, mode, wsID string, excludeDirs []string, enforceCaseFold, allowSkipUnsupported bool) (ExportManifestResponse, error) {
	var res ExportManifestResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/workspace/export/manifest", map[string]any{
		"mode":                   mode,
		"workspace_id":           wsID,
		"exclude_dirs":           excludeDirs,
		"enforce_case_fold":      enforceCaseFold,
		"allow_skip_unsupported": allowSkipUnsupported,
	}, &res)
	return res, err
}

func (c *Client) UploadImportChunk(ctx context.Context, uploadID, relPath string, offset int64, data []byte) error {
	q := url.Values{}
	q.Set("upload_id", uploadID)
	q.Set("path", relPath)
	q.Set("offset", strconv.FormatInt(offset, 10))
	sum := sha256.Sum256(data)
	_, _, err := c.doSigned(ctx, http.MethodPut, "/v1/workspace/import/chunk?"+q.Encode(), "application/octet-stream", data, map[string]string{
		"X-Chunk-SHA256": hex.EncodeToString(sum[:]),
	})
	return err
}

func (c *Client) ImportProgress(ctx context.Context, uploadID string) (podws.UploadSessionInfo, error) {
	var info podws.UploadSessionInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/workspace/import/progress?upload_id="+url.QueryEscape(uploadID), nil, &info)
	return info, err
}

func (c *Client) AbortImport(ctx context.Context, uploadID string) error {
	_, _, err := c.doSigned(ctx, http.MethodDelete, "/v1/workspace/import/abort?upload_id="+url.QueryEscape(uploadID), "", nil, nil)
	return err
}

type ImportCommitRequest struct {
	UploadID               string                `json:"upload_id"`
	WorkspaceID            string                `json:"workspace_id"`
	Epoch                  int64                 `json:"epoch"`
	WorkRev                int64                 `json:"work_rev"`
	ObservedUploadsRev     int64                 `json:"observed_uploads_rev"`
	ExpectedBaselineSHA256 string                `json:"expected_baseline_sha256,omitempty"`
	ExcludeDirs            []string              `json:"exclude_dirs,omitempty"`
	DeleteBeforeUpsert     []string              `json:"delete_before_upsert,omitempty"`
	Upserts                []podws.ManifestEntry `json:"upserts"`
	Deletes                []string              `json:"deletes,omitempty"`
	MarkReady              bool                  `json:"mark_ready,omitempty"`
}

func (c *Client) CommitImport(ctx context.Context, req ImportCommitRequest) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/workspace/import/commit", req, nil)
}

type SyncOptions struct {
	UploadID             string
	WorkspaceID          string
	Epoch                int64
	WorkRev              int64
	ObservedUploadsRev   int64
	ExcludeDirs          []string
	EnforceCaseFold      bool
	AllowSkipUnsupported bool
	MarkReady            bool
}

type SyncStats struct {
	SealedSeq             uint64
	SourceManifestSHA256  string
	FilesTransferred      int
	BytesTransferred      int64
	ChunksSkippedResumed  int
	FilesSkippedUnchanged int
	FilesDeleted          int
}

// SyncWorkspaceCrossNode performs an incremental, resumable, chunk-verified
// cross-node synchronization from src supervisor to dst supervisor.
//   - Skips unchanged files matching (path, type, size, mode, sha256).
//   - Queries existing upload session progress on dst to resume interrupted
//     chunked uploads without re-uploading already verified byte ranges.
//   - Enforces destination baseline CAS and file<->dir DeleteBeforeUpsert ordering.
func SyncWorkspaceCrossNode(ctx context.Context, src, dst *Client, opts SyncOptions) (SyncStats, error) {
	srcExp, err := src.ExportManifest(ctx, "strict_quiescent", opts.WorkspaceID, opts.ExcludeDirs, opts.EnforceCaseFold, opts.AllowSkipUnsupported)
	if err != nil {
		return SyncStats{}, fmt.Errorf("export source manifest: %w", err)
	}
	dstExp, err := dst.ExportManifest(ctx, "strict_quiescent", opts.WorkspaceID, opts.ExcludeDirs, opts.EnforceCaseFold, opts.AllowSkipUnsupported)
	if err != nil {
		return SyncStats{}, fmt.Errorf("export destination manifest: %w", err)
	}

	diff := podws.DiffManifests(dstExp.Manifest, srcExp.Manifest)
	stats := SyncStats{
		SealedSeq:             srcExp.SealedSeq,
		SourceManifestSHA256:  srcExp.Manifest.ManifestSHA256,
		FilesSkippedUnchanged: len(diff.Unchanged),
		FilesDeleted:          len(diff.Deletes),
	}

	// Query existing resumable progress on destination (if retrying an interrupted upload_id).
	uploadedChunks := make(map[string]map[int64]podws.ChunkProgress)
	if prog, pErr := dst.ImportProgress(ctx, opts.UploadID); pErr == nil {
		for rel, list := range prog.Files {
			byOff := make(map[int64]podws.ChunkProgress, len(list))
			for _, cp := range list {
				byOff[cp.Offset] = cp
			}
			uploadedChunks[rel] = byOff
		}
	}

	chunkSize := src.chunkSize
	if dst.chunkSize < chunkSize {
		chunkSize = dst.chunkSize
	}

	for _, entry := range diff.Upserts {
		if entry.Type != podws.EntryFile {
			continue
		}
		if entry.Size == 0 {
			stats.FilesTransferred++
			continue
		}
		var offset int64
		for offset < entry.Size {
			end := offset + chunkSize - 1
			if end >= entry.Size {
				end = entry.Size - 1
			}
			wantLen := end - offset + 1
			if prev, already := uploadedChunks[entry.Path][offset]; already && prev.Length == wantLen {
				offset += wantLen
				stats.ChunksSkippedResumed++
				continue
			}
			chunk, totalSize, err := src.ReadFileRange(ctx, entry.Path, offset, end)
			if err != nil {
				return stats, fmt.Errorf("read %q offset %d: %w", entry.Path, offset, err)
			}
			if totalSize != entry.Size || int64(len(chunk)) != wantLen {
				return stats, fmt.Errorf("%w: %q size/chunk mismatch during sync", ErrShortStreamRead, entry.Path)
			}
			if err := dst.UploadImportChunk(ctx, opts.UploadID, entry.Path, offset, chunk); err != nil {
				return stats, fmt.Errorf("upload %q offset %d: %w", entry.Path, offset, err)
			}
			offset += int64(len(chunk))
			stats.BytesTransferred += int64(len(chunk))
		}
		stats.FilesTransferred++
	}

	if err := dst.CommitImport(ctx, ImportCommitRequest{
		UploadID:               opts.UploadID,
		WorkspaceID:            opts.WorkspaceID,
		Epoch:                  opts.Epoch,
		WorkRev:                opts.WorkRev,
		ObservedUploadsRev:     opts.ObservedUploadsRev,
		ExpectedBaselineSHA256: dstExp.Manifest.ManifestSHA256,
		ExcludeDirs:            opts.ExcludeDirs,
		DeleteBeforeUpsert:     diff.DeleteBeforeUpsert,
		Upserts:                diff.Upserts,
		Deletes:                diff.Deletes,
		MarkReady:              opts.MarkReady,
	}); err != nil {
		return stats, fmt.Errorf("commit import on destination: %w", err)
	}
	return stats, nil
}
