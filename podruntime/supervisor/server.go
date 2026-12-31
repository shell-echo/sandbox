// Package supervisor implements the reusable, embeddable in-pod control-plane
// server coordinating:
//   - Separated /livez, /restore-ready, /readyz probes
//   - Mutual Ed25519 request verification and response signing
//   - Worker execution via one-time UDS RPC with supervisor-private durable
//     tombstone/receipt evidence and HTTP-disconnect-safe writer leases
//   - FD-confined workspace file R/W/delete/find/search
//   - Monotonic workspace coordinator + resumable upload sessions + generational store
//   - Dynamic read-only user extension bundles (/v1/extensions/*) and custom Go
//     HTTP extension handlers (/v1/ext/<name>/*)
package supervisor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	guestfiles "github.com/shell-echo/sandbox/guestagent/files"
	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podexec "github.com/shell-echo/sandbox/podruntime/exec"
	podext "github.com/shell-echo/sandbox/podruntime/extensions"
	podfiles "github.com/shell-echo/sandbox/podruntime/files"
	podrpc "github.com/shell-echo/sandbox/podruntime/rpc"
	podws "github.com/shell-echo/sandbox/podruntime/workspace"
)

const (
	DefaultMaxJSONBytes  = 4 << 20
	DefaultMaxChunkBytes = 8 << 20
)

var validExtPrefixPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// Config configures a reusable Supervisor server.
type Config struct {
	InstanceID       string
	PodUID           string
	BootGeneration   string
	CallerPubKey     ed25519.PublicKey
	ServerPrivKey    ed25519.PrivateKey
	WorkspaceDir     string
	ProjectedDir     string // optional confined directory for projected read-only auxiliary bundles
	StoreDir         string
	StagingDir       string
	StateDir         string // supervisor-private volume for authoritative tombstones/receipts
	ExtensionsDir    string // optional directory for dynamic read-only user extension bundles
	InitialReady     bool
	MaxJSONBytes     int64
	MaxChunkBytes    int64
	MaxReplayEntries int
}

type privateLedgerState struct {
	BootGeneration string                    `json:"boot_generation"`
	InFlightOps    map[string]string         `json:"in_flight_ops,omitempty"`
	Receipts       map[string]podexec.Result `json:"receipts"`
	Tombstones     map[string]int64          `json:"tombstones"`
}

// Server is the embeddable in-pod control-plane supervisor.
type Server struct {
	cfg            Config
	probes         *podboot.ProbeController
	auth           *podboot.Authenticator
	coord          *podws.Coordinator
	transfers      *podws.TransferManager
	store          *podws.GenerationalStore
	fileStore      *podfiles.Store
	projectedStore *podfiles.Store
	fileStager     *fileStageManager
	execStreams    *execStreamTracker
	extensions     *podext.Manager

	// Supervisor-private durable execution evidence (isolated from worker).
	ledgerMu    sync.Mutex
	inFlightOps map[string]string // operation_id -> request_digest while actively executing
	receipts    map[string]podexec.Result
	tombstones  map[string]int64

	// Reference-counted guestfiles.Service swapper preventing Close-during-read races.
	filesMu sync.RWMutex
	files   *guestfiles.Service

	workerMu sync.RWMutex
	worker   *podrpc.Client

	stateMu sync.RWMutex

	extMu       sync.RWMutex
	extHandlers map[string]http.Handler

	srvCtx    context.Context
	srvCancel context.CancelFunc
}

func NewServer(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.InstanceID) == "" || strings.TrimSpace(cfg.BootGeneration) == "" {
		return nil, errors.New("instance_id and boot_generation are required")
	}
	if strings.TrimSpace(cfg.WorkspaceDir) == "" {
		return nil, errors.New("workspace_dir is required")
	}
	if cfg.MaxJSONBytes <= 0 {
		cfg.MaxJSONBytes = DefaultMaxJSONBytes
	}
	if cfg.MaxChunkBytes <= 0 {
		cfg.MaxChunkBytes = DefaultMaxChunkBytes
	}
	auth, err := podboot.NewAuthenticator(podboot.AuthConfig{
		InstanceID:       cfg.InstanceID,
		PodUID:           cfg.PodUID,
		BootGeneration:   cfg.BootGeneration,
		CallerPubKey:     cfg.CallerPubKey,
		ServerPrivKey:    cfg.ServerPrivKey,
		MaxReplayEntries: cfg.MaxReplayEntries,
	})
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.WorkspaceDir, 0o750); err != nil {
		return nil, fmt.Errorf("create workspace dir: %w", err)
	}
	fileSvc, err := guestfiles.NewWithOptions(cfg.WorkspaceDir, guestfiles.Options{
		MaxDigestFileBytes: 256 << 20,
		RejectHardlinks:    true,
		StrictMode:         true,
	})
	if err != nil {
		return nil, fmt.Errorf("init guest files service: %w", err)
	}
	fStore, err := podfiles.NewStore(cfg.WorkspaceDir, cfg.MaxChunkBytes)
	if err != nil {
		_ = fileSvc.Close()
		return nil, fmt.Errorf("init confined file store: %w", err)
	}
	var projectedStore *podfiles.Store
	if strings.TrimSpace(cfg.ProjectedDir) != "" {
		projectedStore, err = podfiles.NewStore(cfg.ProjectedDir, cfg.MaxChunkBytes)
		if err != nil {
			_ = fileSvc.Close()
			return nil, fmt.Errorf("init confined projected store: %w", err)
		}
	}
	var store *podws.GenerationalStore
	if strings.TrimSpace(cfg.StoreDir) != "" {
		store, err = podws.NewGenerationalStore(cfg.StoreDir)
		if err != nil {
			_ = fileSvc.Close()
			return nil, fmt.Errorf("init generational store: %w", err)
		}
	}
	stagingDir := strings.TrimSpace(cfg.StagingDir)
	if stagingDir == "" {
		stagingDir, err = os.MkdirTemp("", "sandbox-supervisor-staging-*")
		if err != nil {
			_ = fileSvc.Close()
			return nil, fmt.Errorf("create staging dir: %w", err)
		}
	}
	transfers, err := podws.NewTransferManager(stagingDir, podws.DefaultUploadSessionTTL)
	if err != nil {
		_ = fileSvc.Close()
		return nil, fmt.Errorf("init transfer manager: %w", err)
	}
	fileStager, err := newFileStageManager(filepath.Join(stagingDir, "file-transfer"))
	if err != nil {
		_ = fileSvc.Close()
		return nil, fmt.Errorf("init file stage manager: %w", err)
	}
	var extMgr *podext.Manager
	if strings.TrimSpace(cfg.ExtensionsDir) != "" {
		extMgr, err = podext.NewManager(cfg.ExtensionsDir)
		if err != nil {
			_ = fileSvc.Close()
			return nil, fmt.Errorf("init extensions manager: %w", err)
		}
	}
	if strings.TrimSpace(cfg.StateDir) != "" {
		if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
			_ = fileSvc.Close()
			return nil, fmt.Errorf("create supervisor state dir: %w", err)
		}
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:            cfg,
		probes:         podboot.NewProbeController(cfg.BootGeneration),
		auth:           auth,
		coord:          podws.NewCoordinator(cfg.InitialReady),
		transfers:      transfers,
		store:          store,
		fileStore:      fStore,
		projectedStore: projectedStore,
		fileStager:     fileStager,
		execStreams:    newExecStreamTracker(),
		extensions:     extMgr,
		inFlightOps:    make(map[string]string),
		receipts:       make(map[string]podexec.Result),
		tombstones:     make(map[string]int64),
		files:          fileSvc,
		extHandlers:    make(map[string]http.Handler),
		srvCtx:         srvCtx,
		srvCancel:      srvCancel,
	}
	if err := s.loadPrivateLedger(); err != nil {
		_ = fileSvc.Close()
		srvCancel()
		return nil, err
	}
	return s, nil
}

// RegisterExtensionHandler registers a custom authenticated HTTP handler under
// /v1/ext/<name>/ so downstream developers can add specialized endpoints
// inheriting Ed25519 mutual authentication & replay protection without
// modifying core runtime code.
func (s *Server) RegisterExtensionHandler(name string, h http.Handler) error {
	if !validExtPrefixPattern.MatchString(name) || h == nil {
		return errors.New("valid extension name and non-nil handler are required")
	}
	s.extMu.Lock()
	defer s.extMu.Unlock()
	if _, exists := s.extHandlers[name]; exists {
		return fmt.Errorf("extension handler %q already registered", name)
	}
	s.extHandlers[name] = h
	return nil
}

// AttachWorker binds the accepted one-time UDS connection from the worker.
func (s *Server) AttachWorker(conn net.Conn) *podrpc.Client {
	client := podrpc.NewClient(conn)
	s.workerMu.Lock()
	old := s.worker
	s.worker = client
	s.workerMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	if s.cfg.InitialReady {
		s.setPodState(podboot.StateReady)
	} else {
		s.setPodState(podboot.StateRestoreReady)
	}
	return client
}

func (s *Server) Worker() *podrpc.Client {
	s.workerMu.RLock()
	defer s.workerMu.RUnlock()
	return s.worker
}

func (s *Server) Probes() *podboot.ProbeController { return s.probes }

func (s *Server) Close() error {
	s.srvCancel()
	if s.execStreams != nil {
		s.execStreams.Close()
	}
	if s.fileStager != nil {
		s.fileStager.Close()
	}
	s.workerMu.Lock()
	w := s.worker
	s.worker = nil
	s.workerMu.Unlock()
	if w != nil {
		_ = w.Close()
	}
	s.filesMu.Lock()
	f := s.files
	s.files = nil
	s.filesMu.Unlock()
	if f != nil {
		return f.Close()
	}
	return nil
}

func (s *Server) withFiles(fn func(*guestfiles.Service) error) error {
	s.filesMu.RLock()
	defer s.filesMu.RUnlock()
	if s.files == nil {
		return guestfiles.ErrNotFound
	}
	return fn(s.files)
}

func (s *Server) reopenFilesLocked() error {
	reopened, err := guestfiles.NewWithOptions(s.cfg.WorkspaceDir, guestfiles.Options{
		MaxDigestFileBytes: 256 << 20,
		RejectHardlinks:    true,
		StrictMode:         true,
	})
	if err != nil {
		return err
	}
	old := s.files
	s.files = reopened
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (s *Server) Handler() http.Handler {
	root := http.NewServeMux()
	probeHandler := s.probes.Handler()
	root.Handle("GET /livez", probeHandler)
	root.Handle("GET /restore-ready", probeHandler)
	root.Handle("GET /readyz", probeHandler)

	api := http.NewServeMux()
	api.HandleFunc("POST /v1/state", s.handleSetState)
	api.HandleFunc("POST /v1/exec", s.handleExec)
	api.HandleFunc("POST /v1/exec/start", s.handleExecStart)
	api.HandleFunc("GET /v1/exec/poll", s.handleExecPoll)
	api.HandleFunc("POST /v1/exec/cancel", s.handleCancel)
	api.HandleFunc("GET /v1/exec/lookup", s.handleLookup)
	api.HandleFunc("GET /v1/worker/status", s.handleWorkerStatus)

	// Confined workspace & projected file/archive endpoints.
	api.HandleFunc("POST /v1/files/list", s.handleFilesList)
	api.HandleFunc("POST /v1/files/stat", s.handleFilesStat)
	api.HandleFunc("POST /v1/files/snapshot", s.handleFilesSnapshot)
	api.HandleFunc("GET /v1/files/stream", s.handleFilesStream)
	api.HandleFunc("PUT /v1/files/write", s.handleFilesWrite)
	api.HandleFunc("DELETE /v1/files/delete", s.handleFilesDelete)
	api.HandleFunc("PUT /v1/files/archive", s.handleFilesArchiveExtract)
	api.HandleFunc("GET /v1/files/archive", s.handleFilesArchivePack)
	api.HandleFunc("PUT /v1/files/stage/chunk", s.handleFilesStageChunk)
	api.HandleFunc("POST /v1/files/stage/commit-write", s.handleFilesStageCommitWrite)
	api.HandleFunc("POST /v1/files/stage/commit-extract", s.handleFilesStageCommitExtract)
	api.HandleFunc("GET /v1/files/stage/pack-chunk", s.handleFilesStagePackChunk)
	api.HandleFunc("POST /v1/files/find", s.handleFilesFind)
	api.HandleFunc("POST /v1/files/search", s.handleFilesSearch)

	// Workspace coordination, generational storage, and resumable cross-node sync.
	api.HandleFunc("POST /v1/workspace/epoch", s.handleWorkspaceEpoch)
	api.HandleFunc("POST /v1/workspace/receipt", s.handleWorkspaceReceipt)
	api.HandleFunc("GET /v1/workspace/state", s.handleWorkspaceState)
	api.HandleFunc("POST /v1/workspace/export/manifest", s.handleWorkspaceExportManifest)
	api.HandleFunc("PUT /v1/workspace/import/chunk", s.handleWorkspaceImportChunk)
	api.HandleFunc("GET /v1/workspace/import/progress", s.handleWorkspaceImportProgress)
	api.HandleFunc("DELETE /v1/workspace/import/abort", s.handleWorkspaceImportAbort)
	api.HandleFunc("POST /v1/workspace/import/commit", s.handleWorkspaceImportCommit)
	api.HandleFunc("POST /v1/workspace/commit", s.handleWorkspaceCommit)
	api.HandleFunc("POST /v1/workspace/materialize", s.handleWorkspaceMaterialize)

	// Dynamic user capability/extension bundles and custom Go extension routes.
	api.HandleFunc("POST /v1/extensions/install", s.handleExtensionInstall)
	api.HandleFunc("GET /v1/extensions", s.handleExtensionList)
	api.HandleFunc("DELETE /v1/extensions/remove", s.handleExtensionRemove)
	api.HandleFunc("/v1/ext/", s.handleCustomExtension)

	root.Handle("/v1/", s.auth.Wrap(api))
	return root
}

func (s *Server) decodeStrictJSON(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxJSONBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > s.cfg.MaxJSONBytes {
		return errors.New("json body exceeds maximum size")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, code int, errCode, message string) {
	writeJSON(w, code, map[string]string{
		"code":    errCode,
		"message": message,
	})
}

func (s *Server) setPodState(st podboot.PodState) {
	s.stateMu.Lock()
	s.coord.SetWritesEnabled(st == podboot.StateReady)
	s.probes.SetState(st)
	s.stateMu.Unlock()
}

func (s *Server) handleSetState(w http.ResponseWriter, r *http.Request) {
	var body struct {
		State podboot.PodState `json:"state"`
	}
	if err := s.decodeStrictJSON(r, &body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload")
		return
	}
	switch body.State {
	case podboot.StateReady:
		s.stateMu.Lock()
		if !s.coord.WorkerHealthy() {
			s.stateMu.Unlock()
			writeAPIError(w, http.StatusConflict, "worker_unhealthy", "cannot mark ready while worker cleanup is pending or quarantined")
			return
		}
		s.coord.SetWritesEnabled(true)
		s.probes.SetState(body.State)
		s.stateMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]string{"state": string(body.State)})
	case podboot.StateInitializing, podboot.StateRestoreReady, podboot.StateHydrating,
		podboot.StateDraining, podboot.StateQuarantined:
		s.setPodState(body.State)
		writeJSON(w, http.StatusOK, map[string]string{"state": string(body.State)})
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid_state", "unsupported pod state")
	}
}

func (s *Server) requireReadyState(w http.ResponseWriter) bool {
	s.stateMu.RLock()
	ready := s.probes.State() == podboot.StateReady
	s.stateMu.RUnlock()
	if !ready {
		writeAPIError(w, http.StatusConflict, "pod_not_ready", "pod must be in ready state for workload execution or regular file mutations")
		return false
	}
	return true
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	if !s.requireReadyState(w) {
		return
	}
	worker := s.Worker()
	if worker == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "worker_unavailable", "worker is not attached")
		return
	}
	var body struct {
		OperationID       string   `json:"operation_id"`
		Command           string   `json:"command"`
		WorkDir           string   `json:"work_dir,omitempty"`
		TimeoutMS         int64    `json:"timeout_ms,omitempty"`
		NoOutputTimeoutMS int64    `json:"no_output_timeout_ms,omitempty"`
		Env               []string `json:"env,omitempty"`
	}
	if err := s.decodeStrictJSON(r, &body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload")
		return
	}
	if body.TimeoutMS < 0 || body.TimeoutMS > int64(podexec.DefaultMaxTimeout/time.Millisecond) ||
		body.NoOutputTimeoutMS < 0 || body.NoOutputTimeoutMS > int64(podexec.DefaultMaxTimeout/time.Millisecond) {
		writeAPIError(w, http.StatusBadRequest, "invalid_timeout", "timeout_ms out of allowed bounds")
		return
	}

	effTimeout := time.Duration(body.TimeoutMS) * time.Millisecond
	if effTimeout <= 0 {
		effTimeout = podexec.DefaultTimeout
	}
	validatedEnv, envErr := podexec.ValidateEnv(body.Env)
	if envErr != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid execution environment")
		return
	}
	req := podexec.Request{
		OperationID:     body.OperationID,
		Command:         body.Command,
		WorkDir:         body.WorkDir,
		Timeout:         effTimeout,
		NoOutputTimeout: time.Duration(body.NoOutputTimeoutMS) * time.Millisecond,
		Env:             validatedEnv,
	}

	// Check supervisor-private authoritative ledger, in-flight tracker, and
	// tombstones first (isolated from worker). Never fabricate NotStarted=true
	// for an operation that is already in-flight (P0-10).
	digest := podexec.RequestDigest(req)
	s.ledgerMu.Lock()
	if prev, ok := s.receipts[req.OperationID]; ok {
		s.ledgerMu.Unlock()
		if prev.RequestDigest != "" && prev.RequestDigest != digest {
			writeAPIError(w, http.StatusConflict, "payload_mismatch", "operation_id bound to a different request")
			return
		}
		writeJSON(w, http.StatusOK, prev)
		return
	}
	if activeDigest, running := s.inFlightOps[req.OperationID]; running {
		s.ledgerMu.Unlock()
		if activeDigest != digest {
			writeAPIError(w, http.StatusConflict, "payload_mismatch", "operation_id bound to a different in-flight request")
			return
		}
		writeAPIError(w, http.StatusConflict, "in_flight", "operation is already running; query lookup for status")
		return
	}
	if _, cancelled := s.tombstones[req.OperationID]; cancelled {
		now := time.Now().UTC()
		res := podexec.Result{
			OperationID:    req.OperationID,
			BootGeneration: s.cfg.BootGeneration,
			RequestDigest:  digest,
			Status:         podexec.StatusCancelled,
			NotStarted:     true,
			CleanupState:   podexec.CleanupNotNeeded,
			StartedAt:      now,
			FinishedAt:     now,
		}
		s.receipts[req.OperationID] = res
		pErr := s.persistPrivateLedgerLocked()
		s.ledgerMu.Unlock()
		if pErr != nil {
			writeAPIError(w, http.StatusInternalServerError, "state_persist_failed", "failed persisting cancelled receipt")
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	s.inFlightOps[req.OperationID] = digest
	admitPersistErr := s.persistPrivateLedgerLocked()
	s.ledgerMu.Unlock()
	if admitPersistErr != nil {
		s.ledgerMu.Lock()
		delete(s.inFlightOps, req.OperationID)
		s.ledgerMu.Unlock()
		writeAPIError(w, http.StatusInternalServerError, "state_persist_failed", "failed persisting execution admission intent")
		return
	}

	lease, err := s.coord.AcquireExecLease()
	if err != nil {
		s.ledgerMu.Lock()
		delete(s.inFlightOps, req.OperationID)
		_ = s.persistPrivateLedgerLocked()
		s.ledgerMu.Unlock()
		writeCoordError(w, err)
		return
	}

	// Execute worker RPC under server context (independent of HTTP request ctx!)
	// so HTTP disconnect NEVER releases the workspace write lease while worker
	// is still running (fixes P0-07).
	type callOutcome struct {
		resp podrpc.Response
		err  error
	}
	doneCh := make(chan callOutcome, 1)
	go func() {
		resp, callErr := worker.Call(s.srvCtx, podrpc.Request{Op: "exec", ExecReq: &req})
		mutated := callErr == nil
		var persistErr error
		if callErr != nil {
			if errors.Is(callErr, podexec.ErrQuarantined) {
				s.coord.SetWorkerHealth(false, true, "worker quarantined")
				s.probes.SetState(podboot.StateQuarantined)
			}
			commLost := !errors.Is(callErr, podexec.ErrInvalidRequest) && !errors.Is(callErr, podexec.ErrPayloadMismatch) && !errors.Is(callErr, podexec.ErrBusy) && !errors.Is(callErr, podexec.ErrQuarantined)
			s.ledgerMu.Lock()
			delete(s.inFlightOps, req.OperationID)
			if commLost {
				mutated = true
				s.coord.SetWorkerHealth(false, true, "worker communication lost during exec")
				s.probes.SetState(podboot.StateQuarantined)
				// Record outcome_unknown permanently so a later cancel/retry can NEVER fabricate NotStarted=true!
				s.receipts[req.OperationID] = podexec.Result{
					OperationID:    req.OperationID,
					BootGeneration: s.cfg.BootGeneration,
					RequestDigest:  digest,
					Status:         podexec.StatusOutcomeUnknown,
					CleanupState:   podexec.CleanupFailed,
				}
			}
			_ = s.persistPrivateLedgerLocked()
			s.ledgerMu.Unlock()
		} else if resp.Result != nil {
			s.ledgerMu.Lock()
			delete(s.inFlightOps, req.OperationID)
			s.receipts[req.OperationID] = *resp.Result
			persistErr = s.persistPrivateLedgerLocked()
			s.ledgerMu.Unlock()

			switch resp.Result.CleanupState {
			case podexec.CleanupFailed:
				s.coord.SetWorkerHealth(false, true, "worker cleanup failed")
				s.probes.SetState(podboot.StateQuarantined)
			case podexec.CleanupPending:
				s.coord.SetWorkerHealth(true, false, "worker cleanup pending")
				s.probes.SetState(podboot.StateRestoreReady)
				go s.reconcilePendingCleanup(worker, req.OperationID)
			}
		}
		if persistErr != nil && callErr == nil {
			callErr = fmt.Errorf("%w: %v", podexec.ErrStatePersist, persistErr)
		}
		lease.Release(mutated)
		doneCh <- callOutcome{resp: resp, err: callErr}
	}()

	select {
	case out := <-doneCh:
		if out.err != nil {
			switch {
			case errors.Is(out.err, podexec.ErrInvalidRequest):
				writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid execution request")
			case errors.Is(out.err, podexec.ErrPayloadMismatch):
				writeAPIError(w, http.StatusConflict, "payload_mismatch", "operation_id bound to a different request")
			case errors.Is(out.err, podexec.ErrBusy):
				writeAPIError(w, http.StatusConflict, "busy", "execution domain is busy")
			case errors.Is(out.err, podexec.ErrQuarantined):
				writeAPIError(w, http.StatusServiceUnavailable, "quarantined", "execution domain is quarantined")
			default:
				writeAPIError(w, http.StatusBadGateway, "worker_error", "worker execution failed")
			}
			return
		}
		writeJSON(w, http.StatusOK, out.resp.Result)
	case <-r.Context().Done():
		// Caller disconnected; background goroutine keeps holding WriteLease until worker finishes.
		return
	}
}

func (s *Server) reconcilePendingCleanup(worker *podrpc.Client, opID string) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case <-s.srvCtx.Done():
			return
		case <-deadline.C:
			s.coord.SetWorkerHealth(false, true, "cleanup reconciliation timed out")
			s.probes.SetState(podboot.StateQuarantined)
			return
		case <-ticker.C:
			stCtx, cancel := context.WithTimeout(s.srvCtx, 2*time.Second)
			stResp, err := worker.Call(stCtx, podrpc.Request{Op: "status"})
			cancel()
			if err != nil || stResp.Status == nil {
				s.coord.SetWorkerHealth(false, true, "worker status unreachable during cleanup reconciliation")
				s.probes.SetState(podboot.StateQuarantined)
				return
			}
			if !stResp.Status.CleanupPending {
				s.coord.SetWorkerHealth(false, stResp.Status.Quarantined, stResp.Status.QuarantineWhy)
				if stResp.Status.Quarantined {
					s.probes.SetState(podboot.StateQuarantined)
				}
				// Refresh final ledger receipt from worker into supervisor private store.
				lCtx, lCancel := context.WithTimeout(s.srvCtx, 2*time.Second)
				if lResp, lErr := worker.Call(lCtx, podrpc.Request{Op: "lookup", OperationID: opID}); lErr == nil && lResp.Result != nil {
					s.ledgerMu.Lock()
					s.receipts[opID] = *lResp.Result
					pErr := s.persistPrivateLedgerLocked()
					s.ledgerMu.Unlock()
					if pErr != nil {
						s.coord.SetWorkerHealth(false, true, "failed persisting reconciled cleanup receipt")
						s.probes.SetState(podboot.StateQuarantined)
					}
				}
				lCancel()
				return
			}
		}
	}
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	worker := s.Worker()
	if worker == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "worker_unavailable", "worker is not attached")
		return
	}
	var body struct {
		OperationID string `json:"operation_id"`
	}
	if err := s.decodeStrictJSON(r, &body); err != nil || strings.TrimSpace(body.OperationID) == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "operation_id is required")
		return
	}
	// Persist cancel tombstone in supervisor private store FIRST.
	s.ledgerMu.Lock()
	s.tombstones[body.OperationID] = time.Now().UnixNano()
	pErr := s.persistPrivateLedgerLocked()
	s.ledgerMu.Unlock()
	if pErr != nil {
		writeAPIError(w, http.StatusInternalServerError, "state_persist_failed", "failed persisting cancel tombstone")
		return
	}

	if _, err := worker.Call(r.Context(), podrpc.Request{Op: "cancel", OperationID: body.OperationID}); err != nil {
		writeAPIError(w, http.StatusBadGateway, "worker_error", "worker cancel call failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"operation_id": body.OperationID, "status": "cancelled"})
}

func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	opID := strings.TrimSpace(r.URL.Query().Get("operation_id"))
	if opID == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "operation_id query param is required")
		return
	}
	s.ledgerMu.Lock()
	if rec, ok := s.receipts[opID]; ok && rec.CleanupState != podexec.CleanupPending {
		s.ledgerMu.Unlock()
		writeJSON(w, http.StatusOK, rec)
		return
	}
	s.ledgerMu.Unlock()

	worker := s.Worker()
	if worker == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "worker_unavailable", "worker is not attached")
		return
	}
	resp, err := worker.Call(r.Context(), podrpc.Request{Op: "lookup", OperationID: opID})
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "worker_error", "worker lookup failed")
		return
	}
	writeJSON(w, http.StatusOK, resp.Result)
}

func (s *Server) handleWorkerStatus(w http.ResponseWriter, r *http.Request) {
	worker := s.Worker()
	if worker == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "worker_unavailable", "worker is not attached")
		return
	}
	resp, err := worker.Call(r.Context(), podrpc.Request{Op: "status"})
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "worker_error", "worker status failed")
		return
	}
	writeJSON(w, http.StatusOK, resp.Status)
}

func (s *Server) handleFilesList(w http.ResponseWriter, r *http.Request) {
	var req guestfiles.ListRequest
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid list request")
		return
	}
	var res guestfiles.ListResponse
	err := s.withFiles(func(svc *guestfiles.Service) error {
		var lErr error
		res, lErr = svc.List(r.Context(), req)
		return lErr
	})
	if err != nil {
		writeGuestFileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFilesStat(w http.ResponseWriter, r *http.Request) {
	var req guestfiles.StatRequest
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid stat request")
		return
	}
	var res guestfiles.Entry
	err := s.withFiles(func(svc *guestfiles.Service) error {
		var sErr error
		res, sErr = svc.Stat(r.Context(), req.Path)
		return sErr
	})
	if err != nil {
		writeGuestFileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFilesSnapshot(w http.ResponseWriter, r *http.Request) {
	var req guestfiles.SnapshotRequest
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid snapshot request")
		return
	}
	var items []guestfiles.Entry
	err := s.withFiles(func(svc *guestfiles.Service) error {
		var sErr error
		items, sErr = svc.Snapshot(r.Context(), req.Path)
		return sErr
	})
	if err != nil {
		writeGuestFileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, guestfiles.SnapshotResponse{Entries: items})
}

func (s *Server) handleFilesStream(w http.ResponseWriter, r *http.Request) {
	store, _, ok := s.resolveFileStore(w, r.URL.Query().Get("root"))
	if !ok {
		return
	}
	rel := r.URL.Query().Get("path")
	var maxBytes int64
	if rawMax := strings.TrimSpace(r.URL.Query().Get("max_bytes")); rawMax != "" {
		parsed, pErr := strconv.ParseInt(rawMax, 10, 64)
		if pErr != nil || parsed <= 0 {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "max_bytes must be a positive integer")
			return
		}
		maxBytes = parsed
	}
	hasRange := false
	start := int64(0)
	end := int64(-1)
	if rng := strings.TrimSpace(r.Header.Get("Range")); rng != "" {
		if !strings.HasPrefix(rng, "bytes=") {
			writeAPIError(w, http.StatusRequestedRangeNotSatisfiable, "invalid_range", "unsupported range unit")
			return
		}
		parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
		if len(parts) != 2 {
			writeAPIError(w, http.StatusRequestedRangeNotSatisfiable, "invalid_range", "malformed byte range")
			return
		}
		var pErr error
		start, pErr = strconv.ParseInt(parts[0], 10, 64)
		if pErr != nil {
			writeAPIError(w, http.StatusRequestedRangeNotSatisfiable, "invalid_range", "invalid range start")
			return
		}
		if parts[1] != "" {
			end, pErr = strconv.ParseInt(parts[1], 10, 64)
			if pErr != nil {
				writeAPIError(w, http.StatusRequestedRangeNotSatisfiable, "invalid_range", "invalid range end")
				return
			}
		}
		hasRange = true
	}

	res, err := store.ReadRange(rel, hasRange, start, end)
	if err != nil {
		writePodFileError(w, err)
		return
	}
	if maxBytes > 0 && res.TotalSize > maxBytes {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "file_too_large", "file exceeds max_bytes limit")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Total-Size", strconv.FormatInt(res.TotalSize, 10))
	w.Header().Set("X-Chunk-SHA256", res.ChunkSHA)
	if res.Partial {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", res.Start, res.End, res.TotalSize))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_, _ = w.Write(res.Data)
}

func (s *Server) handleFilesWrite(w http.ResponseWriter, r *http.Request) {
	store, isWorkspace, ok := s.resolveFileStore(w, r.URL.Query().Get("root"))
	if !ok {
		return
	}
	if isWorkspace {
		if !s.requireReadyState(w) {
			return
		}
	} else if !s.requireProjectedWriteState(w) {
		return
	}
	rel := r.URL.Query().Get("path")
	appendMode := r.URL.Query().Get("append") == "true"
	var modePtr *os.FileMode
	if rawMode := strings.TrimSpace(r.URL.Query().Get("mode")); rawMode != "" {
		parsed, pErr := strconv.ParseUint(rawMode, 8, 32)
		if pErr != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_mode", "invalid octal file mode")
			return
		}
		m := os.FileMode(parsed & 0o777)
		modePtr = &m
	}
	expectedSHA := strings.TrimSpace(r.Header.Get("X-Expected-SHA256"))

	var lease *podws.WriteLease
	if isWorkspace {
		var err error
		lease, err = s.coord.AcquireFileWriteLease()
		if err != nil {
			writeCoordError(w, err)
			return
		}
	}
	mutated := false
	defer func() {
		if lease != nil {
			lease.Release(mutated)
		}
	}()

	size, actualSHA, err := store.WriteAtomic(r.Context(), rel, modePtr, appendMode, expectedSHA, r.Body)
	if err != nil {
		if errors.Is(err, podfiles.ErrPostMutationSync) {
			// File was already replaced on disk; mark workspace dirty (P0-N04).
			mutated = true
		}
		writePodFileError(w, err)
		return
	}
	mutated = true
	writeJSON(w, http.StatusOK, map[string]any{
		"path":   rel,
		"size":   size,
		"sha256": actualSHA,
	})
}

func (s *Server) handleFilesDelete(w http.ResponseWriter, r *http.Request) {
	store, isWorkspace, ok := s.resolveFileStore(w, r.URL.Query().Get("root"))
	if !ok {
		return
	}
	if isWorkspace {
		if !s.requireReadyState(w) {
			return
		}
	} else if !s.requireProjectedWriteState(w) {
		return
	}
	rel := r.URL.Query().Get("path")
	regularOnly := r.URL.Query().Get("regular_only") == "true"
	ignoreMissing := r.URL.Query().Get("ignore_missing") == "true"

	var lease *podws.WriteLease
	if isWorkspace {
		var err error
		lease, err = s.coord.AcquireFileWriteLease()
		if err != nil {
			writeCoordError(w, err)
			return
		}
	}
	mutated := false
	defer func() {
		if lease != nil {
			lease.Release(mutated)
		}
	}()

	removed, err := store.DeleteWithOptions(rel, podfiles.DeleteOptions{
		RegularOnly:   regularOnly,
		IgnoreMissing: ignoreMissing,
	})
	if err != nil {
		if errors.Is(err, podfiles.ErrPostMutationSync) {
			mutated = true
		}
		writePodFileError(w, err)
		return
	}
	mutated = removed
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted": rel,
		"removed": removed,
	})
}

func (s *Server) handleFilesFind(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path          string `json:"path,omitempty"`
		Glob          string `json:"glob,omitempty"`
		IncludeHidden bool   `json:"include_hidden,omitempty"`
		Limit         int    `json:"limit,omitempty"`
	}
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid find request")
		return
	}
	matches, err := s.fileStore.Find(r.Context(), req.Path, req.Glob, req.IncludeHidden, req.Limit)
	if err != nil {
		writePodFileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"paths": matches})
}

func (s *Server) handleFilesSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path          string `json:"path,omitempty"`
		Pattern       string `json:"pattern"`
		IncludeHidden bool   `json:"include_hidden,omitempty"`
		Limit         int    `json:"limit,omitempty"`
	}
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid search request")
		return
	}
	hits, err := s.fileStore.Search(r.Context(), req.Path, req.Pattern, req.IncludeHidden, req.Limit)
	if err != nil {
		writePodFileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

func (s *Server) handleWorkspaceEpoch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WorkspaceID        string `json:"workspace_id"`
		Epoch              int64  `json:"epoch"`
		BaseWorkRev        int64  `json:"base_work_rev"`
		ObservedUploadsRev int64  `json:"observed_uploads_rev"`
		EnableWrites       *bool  `json:"enable_writes,omitempty"`
	}
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid epoch request")
		return
	}
	enable := true
	if req.EnableWrites != nil {
		enable = *req.EnableWrites
	}
	st, err := s.coord.ConfigureEpoch(req.WorkspaceID, req.Epoch, req.BaseWorkRev, req.ObservedUploadsRev, enable)
	if err != nil {
		writeCoordError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleWorkspaceReceipt(w http.ResponseWriter, r *http.Request) {
	var receipt podws.CommitReceipt
	if err := s.decodeStrictJSON(r, &receipt); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid receipt payload")
		return
	}
	st, err := s.coord.ApplyReceipt(receipt)
	if err != nil {
		writeCoordError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleWorkspaceState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.coord.State())
}

func (s *Server) handleWorkspaceExportManifest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode                 string   `json:"mode"`
		WorkspaceID          string   `json:"workspace_id,omitempty"`
		ExcludeDirs          []string `json:"exclude_dirs,omitempty"`
		EnforceCaseFold      bool     `json:"enforce_case_fold,omitempty"`
		AllowSkipUnsupported bool     `json:"allow_skip_unsupported,omitempty"`
	}
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid export manifest request")
		return
	}
	if req.Mode == "" {
		req.Mode = "strict_quiescent"
	}
	var (
		sealedSeq uint64
		epoch     int64
		strict    bool
	)
	switch req.Mode {
	case "strict_quiescent":
		var err error
		sealedSeq, epoch, err = s.coord.BeginStrictSeal()
		if err != nil {
			writeCoordError(w, err)
			return
		}
		strict = true
	case "best_effort_periodic":
		st := s.coord.State()
		sealedSeq = st.LocalChangeSeq
		epoch = st.Epoch
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid_mode", "mode must be strict_quiescent or best_effort_periodic")
		return
	}

	wsID := req.WorkspaceID
	if wsID == "" {
		wsID = s.coord.State().WorkspaceID
	}
	scan, err := podws.ScanDirectoryManifest(r.Context(), s.cfg.WorkspaceDir, wsID, podws.DirScanOptions{
		ExcludeDirs:          req.ExcludeDirs,
		EnforceCaseFold:      req.EnforceCaseFold,
		AllowSkipUnsupported: req.AllowSkipUnsupported,
		BestEffortUnstable:   !strict,
	})
	if strict {
		if err == nil {
			s.coord.EndStrictSeal(sealedSeq, scan.Manifest.ManifestSHA256)
		} else {
			s.coord.EndStrictSeal(sealedSeq, "")
		}
	}
	if err != nil {
		if errors.Is(err, podws.ErrConcurrentModification) {
			writeAPIError(w, http.StatusConflict, "concurrent_modification", "workspace file modified during scan")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "scan_failed", "workspace scan failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":                req.Mode,
		"epoch":               epoch,
		"sealed_seq":          sealedSeq,
		"manifest":            scan.Manifest,
		"skipped_unsupported": scan.SkippedUnsupported,
		"deferred_unstable":   scan.DeferredUnstable,
	})
}

func (s *Server) handleWorkspaceImportChunk(w http.ResponseWriter, r *http.Request) {
	uploadID := strings.TrimSpace(r.URL.Query().Get("upload_id"))
	rel := r.URL.Query().Get("path")
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || offset < 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_offset", "non-negative offset is required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxChunkBytes+1))
	if err != nil || int64(len(body)) > s.cfg.MaxChunkBytes {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "chunk_too_large", "chunk exceeds max allowed size")
		return
	}
	n, err := s.transfers.WriteChunk(uploadID, rel, offset, body, strings.TrimSpace(r.Header.Get("X-Chunk-SHA256")))
	if err != nil {
		if errors.Is(err, podws.ErrSessionState) || errors.Is(err, podws.ErrIntegrity) {
			writeAPIError(w, http.StatusConflict, "chunk_rejected", "chunk rejected by upload session")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "invalid_chunk", "invalid upload chunk")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"upload_id":     uploadID,
		"path":          rel,
		"offset":        offset,
		"bytes_written": n,
	})
}

func (s *Server) handleWorkspaceImportProgress(w http.ResponseWriter, r *http.Request) {
	uploadID := strings.TrimSpace(r.URL.Query().Get("upload_id"))
	info, ok := s.transfers.Progress(uploadID)
	if !ok {
		writeAPIError(w, http.StatusNotFound, "session_not_found", "upload session not found")
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleWorkspaceImportAbort(w http.ResponseWriter, r *http.Request) {
	uploadID := strings.TrimSpace(r.URL.Query().Get("upload_id"))
	if err := s.transfers.Abort(uploadID); err != nil {
		writeAPIError(w, http.StatusConflict, "session_busy", "cannot abort active or committed upload session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"aborted": uploadID})
}

func (s *Server) handleWorkspaceImportCommit(w http.ResponseWriter, r *http.Request) {
	var req struct {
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
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid import commit request")
		return
	}
	commitCanonical, _ := json.Marshal(req)
	csum := sha256.Sum256(commitCanonical)
	commitDigest := hex.EncodeToString(csum[:])

	stageRoot, alreadyCommitted, prevResp, err := s.transfers.SealForCommit(req.UploadID, commitDigest)
	if err != nil {
		if errors.Is(err, podws.ErrIntegrity) {
			writeAPIError(w, http.StatusConflict, "payload_mismatch", "upload_id already committed with different payload")
			return
		}
		writeAPIError(w, http.StatusConflict, "session_conflict", "upload session cannot be sealed")
		return
	}
	if alreadyCommitted {
		writeJSON(w, http.StatusOK, prevResp)
		return
	}

	// Acquire unique MaterializeLease AND validate monotonic epoch BEFORE touching
	// any file in WorkspaceDir (fixes P0-N01 & P0-N02).
	matLease, err := s.coord.AcquireMaterializeLease(req.Epoch, true)
	if err != nil {
		s.transfers.ReopenAfterFailure(req.UploadID)
		writeCoordError(w, err)
		return
	}
	defer matLease.Release()

	// Optional CAS baseline check using identical ExcludeDirs as export (P1-N11).
	if req.ExpectedBaselineSHA256 != "" {
		curScan, sErr := podws.ScanDirectoryManifest(r.Context(), s.cfg.WorkspaceDir, req.WorkspaceID, podws.DirScanOptions{
			ExcludeDirs:          req.ExcludeDirs,
			AllowSkipUnsupported: true,
		})
		if sErr != nil || curScan.Manifest.ManifestSHA256 != req.ExpectedBaselineSHA256 {
			s.transfers.ReopenAfterFailure(req.UploadID)
			writeAPIError(w, http.StatusConflict, "baseline_mismatch", "destination workspace changed since diff")
			return
		}
	}

	for _, p := range req.DeleteBeforeUpsert {
		if _, err := podws.NormalizeRelativePath(p); err != nil {
			s.transfers.ReopenAfterFailure(req.UploadID)
			writeAPIError(w, http.StatusBadRequest, "unsafe_path", "invalid pre-delete path")
			return
		}
	}
	for _, p := range req.Deletes {
		if _, err := podws.NormalizeRelativePath(p); err != nil {
			s.transfers.ReopenAfterFailure(req.UploadID)
			writeAPIError(w, http.StatusBadRequest, "unsafe_path", "invalid delete path")
			return
		}
	}
	for _, e := range req.Upserts {
		if _, err := podws.NormalizeRelativePath(e.Path); err != nil {
			s.transfers.ReopenAfterFailure(req.UploadID)
			writeAPIError(w, http.StatusBadRequest, "unsafe_path", "invalid upsert path")
			return
		}
	}

	// Pre-verify EVERY staged file exists and matches declared size + SHA-256
	// BEFORE performing ANY destructive pre-delete or mutation on WorkspaceDir!
	verifyBuf := make([]byte, 64<<10)
	for _, entry := range req.Upserts {
		if entry.Type == podws.EntryDir || (entry.Size == 0 && entry.SHA256 == podws.EmptyFileSHA256) {
			continue
		}
		stagedPath := filepath.Join(stageRoot, "files", filepath.FromSlash(entry.Path))
		if vErr := podws.VerifyAndCopyStagedFile(stagedPath, entry.Size, entry.SHA256, io.Discard, verifyBuf); vErr != nil {
			s.transfers.ReopenAfterFailure(req.UploadID)
			writeAPIError(w, http.StatusConflict, "integrity_failed", "staged file missing or digest mismatch before apply")
			return
		}
	}

	s.setPodState(podboot.StateHydrating)
	mutatedLive := false
	failAfterMutation := func(code int, errCode, msg string) {
		s.setPodState(podboot.StateRestoreReady)
		s.transfers.ReopenAfterFailure(req.UploadID)
		if mutatedLive {
			matLease.ReleaseDirty()
		}
		writeAPIError(w, code, errCode, msg)
	}

	for _, p := range req.DeleteBeforeUpsert {
		if err := s.fileStore.Delete(p); err != nil && !errors.Is(err, podfiles.ErrNotFound) {
			failAfterMutation(http.StatusConflict, "predelete_failed", "failed clearing conflicting path")
			return
		}
		mutatedLive = true
	}

	for _, entry := range req.Upserts {
		if entry.Type == podws.EntryDir {
			if err := s.fileStore.MkdirConfined(entry.Path); err != nil {
				failAfterMutation(http.StatusInternalServerError, "apply_dir_failed", "failed creating directory")
				return
			}
			mutatedLive = true
			continue
		}
		var modePtr *os.FileMode
		if entry.Mode != 0 {
			m := os.FileMode(entry.Mode & 0o777)
			modePtr = &m
		}
		if entry.Size == 0 && entry.SHA256 == podws.EmptyFileSHA256 {
			if _, _, err := s.fileStore.WriteAtomic(r.Context(), entry.Path, modePtr, false, podws.EmptyFileSHA256, strings.NewReader("")); err != nil {
				failAfterMutation(http.StatusInternalServerError, "apply_file_failed", "failed writing empty file")
				return
			}
			mutatedLive = true
			continue
		}
		stagedPath := filepath.Join(stageRoot, "files", filepath.FromSlash(entry.Path))
		sf, err := os.Open(stagedPath)
		if err != nil {
			failAfterMutation(http.StatusConflict, "staged_missing", "required staged file missing")
			return
		}
		size, actualSHA, wErr := s.fileStore.WriteAtomic(r.Context(), entry.Path, modePtr, false, entry.SHA256, sf)
		_ = sf.Close()
		if wErr != nil || size != entry.Size || actualSHA != entry.SHA256 {
			failAfterMutation(http.StatusConflict, "integrity_failed", "staged file failed verification")
			return
		}
		mutatedLive = true
	}

	for _, del := range req.Deletes {
		if err := s.fileStore.Delete(del); err != nil && !errors.Is(err, podfiles.ErrNotFound) {
			failAfterMutation(http.StatusConflict, "delete_failed", "failed deleting obsolete path")
			return
		}
		mutatedLive = true
	}

	s.filesMu.Lock()
	reopenErr := s.reopenFilesLocked()
	s.filesMu.Unlock()
	if reopenErr != nil {
		writeAPIError(w, http.StatusInternalServerError, "reopen_failed", "failed reopening workspace")
		return
	}

	// Atomically commit new epoch, write permission, AND probe state under
	// s.stateMu so no concurrent SetState/Exec/FileWrite can interleave (H-09, #15).
	s.stateMu.Lock()
	st, epochErr := matLease.CommitEpoch(req.WorkspaceID, req.Epoch, req.WorkRev, req.ObservedUploadsRev, req.MarkReady)
	if epochErr != nil {
		s.coord.SetWritesEnabled(false)
		s.probes.SetState(podboot.StateRestoreReady)
		s.stateMu.Unlock()
		s.transfers.ReopenAfterFailure(req.UploadID)
		writeCoordError(w, epochErr)
		return
	}
	if req.MarkReady {
		s.probes.SetState(podboot.StateReady)
	} else {
		s.probes.SetState(podboot.StateRestoreReady)
	}
	s.stateMu.Unlock()
	respObj := map[string]any{
		"status":        "imported",
		"upserts_count": len(req.Upserts),
		"deletes_count": len(req.Deletes),
		"state":         st,
	}
	s.transfers.MarkCommitted(req.UploadID, respObj)
	writeJSON(w, http.StatusOK, respObj)
}

func (s *Server) handleWorkspaceCommit(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeAPIError(w, http.StatusNotImplemented, "store_disabled", "generational store is not configured")
		return
	}
	var req struct {
		WorkspaceID          string   `json:"workspace_id"`
		CommitID             string   `json:"commit_id"`
		OperationID          string   `json:"operation_id"`
		ParentCommitID       string   `json:"parent_commit_id,omitempty"`
		ObservedUploadsRev   int64    `json:"observed_uploads_rev,omitempty"`
		ExcludeDirs          []string `json:"exclude_dirs,omitempty"`
		EnforceCaseFold      bool     `json:"enforce_case_fold,omitempty"`
		AllowSkipUnsupported bool     `json:"allow_skip_unsupported,omitempty"`
	}
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid commit request")
		return
	}
	sealedSeq, _, err := s.coord.BeginStrictSeal()
	if err != nil {
		writeCoordError(w, err)
		return
	}
	manifest, err := s.store.WriteGenerationFromDir(
		r.Context(),
		req.WorkspaceID,
		req.CommitID,
		req.OperationID,
		req.ParentCommitID,
		req.ObservedUploadsRev,
		s.cfg.WorkspaceDir,
		podws.DirScanOptions{
			ExcludeDirs:          req.ExcludeDirs,
			EnforceCaseFold:      req.EnforceCaseFold,
			AllowSkipUnsupported: req.AllowSkipUnsupported,
		},
	)
	if err != nil {
		s.coord.EndStrictSeal(sealedSeq, "")
		writeAPIError(w, http.StatusBadRequest, "commit_failed", "workspace generation commit failed")
		return
	}
	s.coord.EndStrictSeal(sealedSeq, manifest.ManifestSHA256)
	writeJSON(w, http.StatusOK, manifest)
}

func (s *Server) handleWorkspaceMaterialize(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeAPIError(w, http.StatusNotImplemented, "store_disabled", "generational store is not configured")
		return
	}
	var req struct {
		WorkspaceID string `json:"workspace_id"`
		CommitID    string `json:"commit_id"`
	}
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid materialize request")
		return
	}
	matLease, err := s.coord.AcquireMaterializeLease(0, false)
	if err != nil {
		writeCoordError(w, err)
		return
	}
	defer matLease.Release()

	s.setPodState(podboot.StateHydrating)
	if err := s.store.Materialize(r.Context(), req.WorkspaceID, req.CommitID, s.cfg.WorkspaceDir); err != nil {
		s.setPodState(podboot.StateRestoreReady)
		writeAPIError(w, http.StatusBadRequest, "materialize_failed", "workspace materialize failed")
		return
	}
	s.filesMu.Lock()
	reopenErr := s.reopenFilesLocked()
	s.filesMu.Unlock()
	if reopenErr != nil {
		s.setPodState(podboot.StateRestoreReady)
		writeAPIError(w, http.StatusInternalServerError, "reopen_failed", "failed reopening materialized workspace")
		return
	}
	s.setPodState(podboot.StateReady)
	writeJSON(w, http.StatusOK, map[string]string{"status": "materialized", "commit_id": req.CommitID})
}

func (s *Server) handleExtensionInstall(w http.ResponseWriter, r *http.Request) {
	if s.extensions == nil {
		writeAPIError(w, http.StatusNotImplemented, "extensions_disabled", "extensions directory is not configured")
		return
	}
	var req podext.InstallRequest
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid extension bundle payload")
		return
	}
	info, err := s.extensions.Install(req)
	if err != nil {
		if errors.Is(err, podext.ErrDigestMismatch) {
			writeAPIError(w, http.StatusConflict, "digest_mismatch", "extension bundle digest mismatch")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "invalid_bundle", "extension bundle validation failed")
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleExtensionList(w http.ResponseWriter, _ *http.Request) {
	if s.extensions == nil {
		writeAPIError(w, http.StatusNotImplemented, "extensions_disabled", "extensions directory is not configured")
		return
	}
	list, err := s.extensions.List()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "list_failed", "failed listing extensions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"extensions": list})
}

func (s *Server) handleExtensionRemove(w http.ResponseWriter, r *http.Request) {
	if s.extensions == nil {
		writeAPIError(w, http.StatusNotImplemented, "extensions_disabled", "extensions directory is not configured")
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if err := s.extensions.Remove(name); err != nil {
		if errors.Is(err, podext.ErrBundleNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", "extension bundle not found")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "invalid_bundle", "invalid extension name")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"removed": name})
}

func (s *Server) handleCustomExtension(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/ext/")
	name, sub, _ := strings.Cut(rest, "/")
	s.extMu.RLock()
	h, ok := s.extHandlers[name]
	s.extMu.RUnlock()
	if !ok {
		writeAPIError(w, http.StatusNotFound, "extension_not_found", "no custom extension handler registered")
		return
	}
	clone := r.Clone(r.Context())
	clone.URL.Path = "/" + sub
	h.ServeHTTP(w, clone)
}

func (s *Server) privateLedgerPath() string {
	return filepath.Join(s.cfg.StateDir, "supervisor-exec-ledger.json")
}

func (s *Server) loadPrivateLedger() error {
	if strings.TrimSpace(s.cfg.StateDir) == "" {
		return nil
	}
	raw, err := os.ReadFile(s.privateLedgerPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st privateLedgerState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if st.Tombstones != nil {
		s.tombstones = st.Tombstones
	}
	if st.BootGeneration == s.cfg.BootGeneration && st.Receipts != nil {
		s.receipts = st.Receipts
	}
	// Any operation that was in-flight before crash becomes outcome_unknown so retries never re-execute or fabricate NotStarted.
	for opID, digest := range st.InFlightOps {
		if _, exists := s.receipts[opID]; !exists {
			s.receipts[opID] = podexec.Result{
				OperationID:    opID,
				BootGeneration: s.cfg.BootGeneration,
				RequestDigest:  digest,
				Status:         podexec.StatusOutcomeUnknown,
				CleanupState:   podexec.CleanupFailed,
			}
		}
	}
	return nil
}

func (s *Server) persistPrivateLedgerLocked() error {
	if strings.TrimSpace(s.cfg.StateDir) == "" {
		return nil
	}
	raw, err := json.Marshal(privateLedgerState{
		BootGeneration: s.cfg.BootGeneration,
		InFlightOps:    s.inFlightOps,
		Receipts:       s.receipts,
		Tombstones:     s.tombstones,
	})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.cfg.StateDir, ".ledger-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, s.privateLedgerPath()); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if dfd, err := unix.Open(s.cfg.StateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err == nil {
		syncErr := unix.Fsync(dfd)
		_ = unix.Close(dfd)
		return syncErr
	}
	return nil
}

func writeCoordError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, podws.ErrWritersActive):
		writeAPIError(w, http.StatusConflict, "writers_active", "workspace has active writers")
	case errors.Is(err, podws.ErrWorkspaceBusy):
		writeAPIError(w, http.StatusConflict, "workspace_busy", "workspace is sealing or materializing")
	case errors.Is(err, podws.ErrWritesDisabled):
		writeAPIError(w, http.StatusForbidden, "writes_disabled", "workspace writes are disabled")
	case errors.Is(err, podws.ErrEpochMismatch):
		writeAPIError(w, http.StatusConflict, "epoch_mismatch", "receipt epoch does not match active epoch")
	case errors.Is(err, podws.ErrEpochRegression):
		writeAPIError(w, http.StatusConflict, "epoch_regression", "epoch cannot regress")
	case errors.Is(err, podws.ErrReceiptInvalid):
		writeAPIError(w, http.StatusConflict, "receipt_invalid", "receipt does not match sealed checkpoint")
	case errors.Is(err, podws.ErrWorkerUnhealthy):
		writeAPIError(w, http.StatusServiceUnavailable, "worker_unhealthy", "worker cleanup is pending or quarantined")
	default:
		writeAPIError(w, http.StatusBadRequest, "workspace_error", "workspace coordination rejected request")
	}
}

func writeGuestFileError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, guestfiles.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "path not found")
	case errors.Is(err, guestfiles.ErrUnsafePath),
		errors.Is(err, guestfiles.ErrHardlink), errors.Is(err, guestfiles.ErrSpecial):
		writeAPIError(w, http.StatusBadRequest, "unsafe_path", "path rejected by security policy")
	case errors.Is(err, guestfiles.ErrPermission):
		writeAPIError(w, http.StatusForbidden, "permission_denied", "permission denied")
	case errors.Is(err, guestfiles.ErrBounds):
		writeAPIError(w, http.StatusRequestEntityTooLarge, "bounds_exceeded", "file or directory limit exceeded")
	case errors.Is(err, guestfiles.ErrConcurrentModification):
		writeAPIError(w, http.StatusConflict, "concurrent_modification", "file changed during read")
	default:
		writeAPIError(w, http.StatusInternalServerError, "file_error", "file operation failed")
	}
}

func writePodFileError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, podfiles.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "path not found")
	case errors.Is(err, podfiles.ErrIsDirectory):
		writeAPIError(w, http.StatusConflict, "is_directory", "path is a directory")
	case errors.Is(err, podfiles.ErrSymlink):
		writeAPIError(w, http.StatusBadRequest, "symlink_blocked", "symlink traversal rejected by security policy")
	case errors.Is(err, podfiles.ErrUnsafePath):
		writeAPIError(w, http.StatusBadRequest, "unsafe_path", "path rejected by security policy")
	case errors.Is(err, podfiles.ErrInvalidArchive):
		writeAPIError(w, http.StatusBadRequest, "invalid_archive", "invalid tar archive")
	case errors.Is(err, podfiles.ErrTooLarge):
		writeAPIError(w, http.StatusRequestEntityTooLarge, "file_too_large", "file or archive exceeds size limit")
	case errors.Is(err, podfiles.ErrPermission):
		writeAPIError(w, http.StatusForbidden, "permission_denied", "permission denied")
	case errors.Is(err, podfiles.ErrInvalidRange):
		writeAPIError(w, http.StatusRequestedRangeNotSatisfiable, "invalid_range", "invalid byte range")
	case errors.Is(err, podfiles.ErrChunkTooLarge):
		writeAPIError(w, http.StatusRequestEntityTooLarge, "chunk_too_large", "requested range exceeds chunk size; use Range")
	case errors.Is(err, podfiles.ErrConcurrentTruncate):
		writeAPIError(w, http.StatusConflict, "concurrent_modification", "file changed during read")
	case errors.Is(err, podfiles.ErrDigestMismatch):
		writeAPIError(w, http.StatusConflict, "sha256_mismatch", "content digest mismatch")
	case errors.Is(err, podfiles.ErrInvalidSearchPattern):
		writeAPIError(w, http.StatusBadRequest, "invalid_pattern", "invalid search or glob pattern")
	default:
		writeAPIError(w, http.StatusInternalServerError, "file_error", "file operation failed")
	}
}
