package supervisor

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podfiles "github.com/shell-echo/sandbox/podruntime/files"
	podws "github.com/shell-echo/sandbox/podruntime/workspace"
)

const (
	// SingleShotMaxPayloadBytes bounds single-shot signed file/archive HTTP
	// transfers so supervisor stays well inside bootstrap's 16 MiB body cap
	// and its 256 MiB container RAM limit.
	SingleShotMaxPayloadBytes int64 = 4 << 20
	MaxStageChunkBytes        int64 = 4 << 20
	MaxStagedFileBytes        int64 = 64 << 20
	// Allow up to 64 MiB expanded + tar header/padding overhead for staged archives.
	MaxStagedArchiveBytes      int64 = 64<<20 + int64(podfiles.MaxArchiveFiles+16)*2048
	maxConcurrentStageSessions       = 16
	maxTotalStagedDiskBytes    int64 = 256 << 20
	stageSessionTTL                  = 5 * time.Minute
)

var validStageIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type uploadStageSession struct {
	id        string
	filePath  string
	size      int64
	updatedAt time.Time
	sealed    bool
}

type packStageSession struct {
	id          string
	filePath    string
	totalSize   int64
	sha256      string
	filesPacked int
	bytesPacked int64
	updatedAt   time.Time
}

type fileStageManager struct {
	dir string

	mu      sync.Mutex
	uploads map[string]*uploadStageSession
	packs   map[string]*packStageSession
}

func newFileStageManager(dir string) (*fileStageManager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &fileStageManager{
		dir:     dir,
		uploads: make(map[string]*uploadStageSession),
		packs:   make(map[string]*packStageSession),
	}, nil
}

func (m *fileStageManager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	for id, u := range m.uploads {
		_ = os.Remove(u.filePath)
		delete(m.uploads, id)
	}
	for id, p := range m.packs {
		_ = os.Remove(p.filePath)
		delete(m.packs, id)
	}
	m.mu.Unlock()
}

func (m *fileStageManager) evictExpiredLocked(now time.Time) {
	for id, u := range m.uploads {
		if !u.sealed && now.Sub(u.updatedAt) > stageSessionTTL {
			_ = os.Remove(u.filePath)
			delete(m.uploads, id)
		}
	}
	for id, p := range m.packs {
		if now.Sub(p.updatedAt) > stageSessionTTL {
			_ = os.Remove(p.filePath)
			delete(m.packs, id)
		}
	}
}

func (m *fileStageManager) totalDiskBytesLocked() int64 {
	var total int64
	for _, u := range m.uploads {
		total += u.size
	}
	for _, p := range m.packs {
		total += p.totalSize
	}
	return total
}

func (m *fileStageManager) writeUploadChunk(stageID string, offset int64, data []byte) (int64, error) {
	if !validStageIDPattern.MatchString(stageID) {
		return 0, errors.New("invalid stage_id")
	}
	if offset < 0 || int64(len(data)) > MaxStageChunkBytes {
		return 0, errors.New("invalid chunk offset or size")
	}
	end := offset + int64(len(data))
	if end > MaxStagedArchiveBytes {
		return 0, podfiles.ErrTooLarge
	}

	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictExpiredLocked(now)

	sess, exists := m.uploads[stageID]
	if !exists {
		if offset != 0 {
			return 0, errors.New("first staged chunk must start at offset 0")
		}
		if len(m.uploads)+len(m.packs) >= maxConcurrentStageSessions {
			return 0, errors.New("too many concurrent staging sessions")
		}
		if m.totalDiskBytesLocked()+int64(len(data)) > maxTotalStagedDiskBytes {
			return 0, podfiles.ErrTooLarge
		}
		fp := filepath.Join(m.dir, "up-"+stageID+".bin")
		f, err := os.OpenFile(fp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, err
		}
		if len(data) > 0 {
			if _, wErr := f.Write(data); wErr != nil {
				_ = f.Close()
				_ = os.Remove(fp)
				return 0, wErr
			}
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(fp)
			return 0, err
		}
		sess = &uploadStageSession{
			id:        stageID,
			filePath:  fp,
			size:      int64(len(data)),
			updatedAt: now,
		}
		m.uploads[stageID] = sess
		return sess.size, nil
	}

	if sess.sealed {
		return 0, errors.New("stage session already sealed for commit")
	}
	if offset != sess.size {
		return 0, fmt.Errorf("non-contiguous chunk offset %d (expected %d)", offset, sess.size)
	}
	if m.totalDiskBytesLocked()+int64(len(data)) > maxTotalStagedDiskBytes {
		return 0, podfiles.ErrTooLarge
	}
	f, err := os.OpenFile(sess.filePath, os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	if len(data) > 0 {
		if _, wErr := f.WriteAt(data, offset); wErr != nil {
			_ = f.Close()
			return 0, wErr
		}
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	sess.size = end
	sess.updatedAt = now
	return sess.size, nil
}

func (m *fileStageManager) takeUploadForCommit(stageID string) (filePath string, size int64, cleanup func(), ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, exists := m.uploads[stageID]
	if !exists || sess.sealed {
		return "", 0, nil, false
	}
	sess.sealed = true
	fp := sess.filePath
	sz := sess.size
	cleanup = func() {
		m.mu.Lock()
		delete(m.uploads, stageID)
		m.mu.Unlock()
		_ = os.Remove(fp)
	}
	return fp, sz, cleanup, true
}

func (m *fileStageManager) createPackTempFile() (*os.File, error) {
	f, err := os.CreateTemp(m.dir, "pk-tmp-*.tar")
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		return nil, err
	}
	return f, nil
}

func (m *fileStageManager) registerPack(filePath string, totalSize int64, shaHex string, filesPacked int, bytesPacked int64) (string, error) {
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictExpiredLocked(now)
	if len(m.uploads)+len(m.packs) >= maxConcurrentStageSessions {
		return "", errors.New("too many concurrent staging sessions")
	}
	if m.totalDiskBytesLocked()+totalSize > maxTotalStagedDiskBytes {
		return "", podfiles.ErrTooLarge
	}
	var raw [12]byte
	_, _ = rand.Read(raw[:])
	stageID := "pk-" + hex.EncodeToString(raw[:])
	m.packs[stageID] = &packStageSession{
		id:          stageID,
		filePath:    filePath,
		totalSize:   totalSize,
		sha256:      shaHex,
		filesPacked: filesPacked,
		bytesPacked: bytesPacked,
		updatedAt:   now,
	}
	return stageID, nil
}

func (m *fileStageManager) readPackChunk(stageID string, offset, length int64, forceDone bool) (data []byte, sess packStageSession, err error) {
	if !validStageIDPattern.MatchString(stageID) {
		return nil, packStageSession{}, podfiles.ErrUnsafePath
	}
	if offset < 0 || length <= 0 || length > MaxStageChunkBytes {
		return nil, packStageSession{}, podfiles.ErrInvalidRange
	}

	now := time.Now().UTC()
	m.mu.Lock()
	m.evictExpiredLocked(now)
	entry, ok := m.packs[stageID]
	if !ok {
		m.mu.Unlock()
		return nil, packStageSession{}, podfiles.ErrNotFound
	}
	entry.updatedAt = now
	snap := *entry
	m.mu.Unlock()

	if offset > snap.totalSize || (snap.totalSize > 0 && offset == snap.totalSize) {
		return nil, packStageSession{}, podfiles.ErrInvalidRange
	}
	want := length
	if offset+want > snap.totalSize {
		want = snap.totalSize - offset
	}
	f, err := os.Open(snap.filePath)
	if err != nil {
		return nil, packStageSession{}, err
	}
	buf := make([]byte, want)
	if want > 0 {
		n, rErr := f.ReadAt(buf, offset)
		_ = f.Close()
		if int64(n) != want || (rErr != nil && !errors.Is(rErr, io.EOF)) {
			return nil, packStageSession{}, errors.New("short read from staged pack file")
		}
	} else {
		_ = f.Close()
	}

	if forceDone || offset+want >= snap.totalSize {
		m.mu.Lock()
		if cur, still := m.packs[stageID]; still && cur.filePath == snap.filePath {
			delete(m.packs, stageID)
			_ = os.Remove(cur.filePath)
		}
		m.mu.Unlock()
	}
	return buf, snap, nil
}

func (s *Server) resolveFileStore(w http.ResponseWriter, rawRoot string) (store *podfiles.Store, isWorkspace bool, ok bool) {
	switch strings.TrimSpace(rawRoot) {
	case "", "workspace":
		return s.fileStore, true, true
	case "projected":
		if s.projectedStore == nil {
			writeAPIError(w, http.StatusNotImplemented, "projected_disabled", "projected mount directory is not configured")
			return nil, false, false
		}
		return s.projectedStore, false, true
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid_root", "root must be workspace or projected")
		return nil, false, false
	}
}

func (s *Server) requireProjectedWriteState(w http.ResponseWriter) bool {
	s.stateMu.RLock()
	st := s.probes.State()
	s.stateMu.RUnlock()
	if st == podboot.StateReady || st == podboot.StateRestoreReady {
		return true
	}
	writeAPIError(w, http.StatusConflict, "pod_not_ready", "pod state does not permit projected mount mutation")
	return false
}

func computeFileSHA256(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func parseReplaceQuery(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, p)
	}
	return out
}

func (s *Server) handleFilesArchiveExtract(w http.ResponseWriter, r *http.Request) {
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

	destRel := r.URL.Query().Get("dest")
	replaceList := parseReplaceQuery(r.URL.Query().Get("replace"))
	readOnly := r.URL.Query().Get("read_only") == "true"

	body, err := io.ReadAll(io.LimitReader(r.Body, SingleShotMaxPayloadBytes+1))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "failed reading archive body")
		return
	}
	if int64(len(body)) > SingleShotMaxPayloadBytes {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "chunk_too_large", "single-shot archive exceeds 4 MiB; use chunked staging")
		return
	}
	if expectedSHA := strings.TrimSpace(r.Header.Get("X-Expected-SHA256")); expectedSHA != "" {
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != expectedSHA {
			writeAPIError(w, http.StatusConflict, "sha256_mismatch", "archive sha256 mismatch")
			return
		}
	}

	var lease *podws.WriteLease
	if isWorkspace {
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

	res, err := store.ExtractArchive(r.Context(), podfiles.ArchiveExtractOptions{
		DestRel:  destRel,
		Replace:  replaceList,
		ReadOnly: readOnly,
	}, bytes.NewReader(body))
	if err != nil {
		if errors.Is(err, podfiles.ErrPostMutationSync) {
			mutated = true
		}
		writePodFileError(w, err)
		return
	}
	mutated = true
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFilesArchivePack(w http.ResponseWriter, r *http.Request) {
	store, _, ok := s.resolveFileStore(w, r.URL.Query().Get("root"))
	if !ok {
		return
	}
	pathRel := r.URL.Query().Get("path")
	var maxBytes int64
	if raw := strings.TrimSpace(r.URL.Query().Get("max_bytes")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "max_bytes must be a positive integer")
			return
		}
		maxBytes = n
	}
	var maxFiles int
	if raw := strings.TrimSpace(r.URL.Query().Get("max_files")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "max_files must be a positive integer")
			return
		}
		maxFiles = n
	}

	tmpFile, err := s.fileStager.createPackTempFile()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "stage_error", "failed creating archive pack buffer")
		return
	}
	tmpPath := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	res, err := store.PackArchive(r.Context(), podfiles.ArchivePackOptions{
		PathRel:  pathRel,
		MaxBytes: maxBytes,
		MaxFiles: maxFiles,
	}, io.MultiWriter(tmpFile, hasher))
	if err != nil {
		_ = tmpFile.Close()
		writePodFileError(w, err)
		return
	}
	info, sErr := tmpFile.Stat()
	if sErr != nil {
		_ = tmpFile.Close()
		writeAPIError(w, http.StatusInternalServerError, "pack_error", "failed stating packed archive")
		return
	}
	tarSize := info.Size()
	tarSHA := hex.EncodeToString(hasher.Sum(nil))

	if tarSize <= SingleShotMaxPayloadBytes {
		if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
			_ = tmpFile.Close()
			writeAPIError(w, http.StatusInternalServerError, "pack_error", "failed rewinding packed archive")
			return
		}
		rawTar, rErr := io.ReadAll(io.LimitReader(tmpFile, SingleShotMaxPayloadBytes+1))
		_ = tmpFile.Close()
		if rErr != nil {
			writeAPIError(w, http.StatusInternalServerError, "pack_error", "failed reading packed archive")
			return
		}
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("X-Total-Size", strconv.FormatInt(tarSize, 10))
		w.Header().Set("X-Chunk-SHA256", tarSHA)
		w.Header().Set("X-Files-Packed", strconv.Itoa(res.FilesPacked))
		w.Header().Set("X-Bytes-Packed", strconv.FormatInt(res.BytesPacked, 10))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawTar)
		return
	}

	if err := tmpFile.Close(); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "pack_error", "failed closing staged pack archive")
		return
	}
	stageID, err := s.fileStager.registerPack(tmpPath, tarSize, tarSHA, res.FilesPacked, res.BytesPacked)
	if err != nil {
		writePodFileError(w, err)
		return
	}
	keepTmp = true
	writeJSON(w, http.StatusAccepted, map[string]any{
		"staged":       true,
		"stage_id":     stageID,
		"total_bytes":  tarSize,
		"files_packed": res.FilesPacked,
		"bytes_packed": res.BytesPacked,
		"sha256":       tarSHA,
	})
}

func (s *Server) handleFilesStageChunk(w http.ResponseWriter, r *http.Request) {
	stageID := strings.TrimSpace(r.URL.Query().Get("stage_id"))
	offset, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("offset")), 10, 64)
	if err != nil || offset < 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_offset", "non-negative offset is required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxStageChunkBytes+1))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "failed reading staged chunk")
		return
	}
	if int64(len(body)) > MaxStageChunkBytes {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "chunk_too_large", "staged chunk exceeds 4 MiB ceiling")
		return
	}
	if wantSHA := strings.TrimSpace(r.Header.Get("X-Chunk-SHA256")); wantSHA != "" {
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != wantSHA {
			writeAPIError(w, http.StatusConflict, "sha256_mismatch", "staged chunk sha256 mismatch")
			return
		}
	}

	totalStaged, err := s.fileStager.writeUploadChunk(stageID, offset, body)
	if err != nil {
		if errors.Is(err, podfiles.ErrTooLarge) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "file_too_large", "staged transfer exceeds maximum size")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "stage_chunk_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stage_id":      stageID,
		"offset":        offset,
		"bytes_written": len(body),
		"total_staged":  totalStaged,
	})
}

func (s *Server) handleFilesStageCommitWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		StageID        string `json:"stage_id"`
		Root           string `json:"root,omitempty"`
		Path           string `json:"path"`
		Mode           string `json:"mode,omitempty"`
		Append         bool   `json:"append,omitempty"`
		ExpectedSize   int64  `json:"expected_size"`
		ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	}
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid commit-write request")
		return
	}
	store, isWorkspace, ok := s.resolveFileStore(w, req.Root)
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
	if req.ExpectedSize < 0 || req.ExpectedSize > MaxStagedFileBytes {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "file_too_large", "staged file exceeds 64 MiB limit")
		return
	}
	var modePtr *os.FileMode
	if rawMode := strings.TrimSpace(req.Mode); rawMode != "" {
		parsed, pErr := strconv.ParseUint(rawMode, 8, 32)
		if pErr != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_mode", "invalid octal file mode")
			return
		}
		m := os.FileMode(parsed & 0o777)
		modePtr = &m
	}

	stagedPath, stagedSize, cleanup, found := s.fileStager.takeUploadForCommit(strings.TrimSpace(req.StageID))
	if !found {
		writeAPIError(w, http.StatusNotFound, "stage_not_found", "staged upload session not found")
		return
	}
	defer cleanup()

	if stagedSize != req.ExpectedSize {
		writeAPIError(w, http.StatusConflict, "size_mismatch", "staged size does not match expected_size")
		return
	}
	if stagedSize > MaxStagedFileBytes {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "file_too_large", "staged file exceeds 64 MiB limit")
		return
	}

	expectedSHA := strings.TrimSpace(req.ExpectedSHA256)
	writeExpectedSHA := expectedSHA
	if req.Append && expectedSHA != "" {
		// In append mode, ExpectedSHA256 verifies the staged appended payload
		// itself; WriteAtomic hashes existing+appended bytes.
		_, stagedSHA, err := computeFileSHA256(stagedPath)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "stage_error", "failed verifying staged file")
			return
		}
		if stagedSHA != expectedSHA {
			writeAPIError(w, http.StatusConflict, "sha256_mismatch", "staged payload sha256 mismatch")
			return
		}
		writeExpectedSHA = ""
	}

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

	f, err := os.Open(stagedPath)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "stage_error", "failed opening staged file")
		return
	}
	defer f.Close()

	size, actualSHA, err := store.WriteAtomic(r.Context(), req.Path, modePtr, req.Append, writeExpectedSHA, f)
	if err != nil {
		if errors.Is(err, podfiles.ErrPostMutationSync) {
			mutated = true
		}
		writePodFileError(w, err)
		return
	}
	mutated = true
	writeJSON(w, http.StatusOK, map[string]any{
		"path":   req.Path,
		"size":   size,
		"sha256": actualSHA,
	})
}

func (s *Server) handleFilesStageCommitExtract(w http.ResponseWriter, r *http.Request) {
	var req struct {
		StageID        string   `json:"stage_id"`
		Root           string   `json:"root,omitempty"`
		Dest           string   `json:"dest,omitempty"`
		Replace        []string `json:"replace,omitempty"`
		ReadOnly       bool     `json:"read_only,omitempty"`
		ExpectedSize   int64    `json:"expected_size"`
		ExpectedSHA256 string   `json:"expected_sha256,omitempty"`
	}
	if err := s.decodeStrictJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid commit-extract request")
		return
	}
	store, isWorkspace, ok := s.resolveFileStore(w, req.Root)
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

	stagedPath, stagedSize, cleanup, found := s.fileStager.takeUploadForCommit(strings.TrimSpace(req.StageID))
	if !found {
		writeAPIError(w, http.StatusNotFound, "stage_not_found", "staged upload session not found")
		return
	}
	defer cleanup()

	if req.ExpectedSize >= 0 && stagedSize != req.ExpectedSize {
		writeAPIError(w, http.StatusConflict, "size_mismatch", "staged archive size does not match expected_size")
		return
	}
	if expectedSHA := strings.TrimSpace(req.ExpectedSHA256); expectedSHA != "" {
		_, actualSHA, err := computeFileSHA256(stagedPath)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "stage_error", "failed verifying staged archive")
			return
		}
		if actualSHA != expectedSHA {
			writeAPIError(w, http.StatusConflict, "sha256_mismatch", "staged archive sha256 mismatch")
			return
		}
	}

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

	f, err := os.Open(stagedPath)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "stage_error", "failed opening staged archive")
		return
	}
	defer f.Close()

	res, err := store.ExtractArchive(r.Context(), podfiles.ArchiveExtractOptions{
		DestRel:  req.Dest,
		Replace:  req.Replace,
		ReadOnly: req.ReadOnly,
	}, f)
	if err != nil {
		if errors.Is(err, podfiles.ErrPostMutationSync) {
			mutated = true
		}
		writePodFileError(w, err)
		return
	}
	mutated = true
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFilesStagePackChunk(w http.ResponseWriter, r *http.Request) {
	stageID := strings.TrimSpace(r.URL.Query().Get("stage_id"))
	offset, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("offset")), 10, 64)
	if err != nil || offset < 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_offset", "non-negative offset is required")
		return
	}
	length := SingleShotMaxPayloadBytes
	if rawLen := strings.TrimSpace(r.URL.Query().Get("length")); rawLen != "" {
		parsed, pErr := strconv.ParseInt(rawLen, 10, 64)
		if pErr != nil || parsed <= 0 || parsed > MaxStageChunkBytes {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "length must be between 1 and 4 MiB")
			return
		}
		length = parsed
	}
	forceDone := r.URL.Query().Get("done") == "true"

	chunk, sess, err := s.fileStager.readPackChunk(stageID, offset, length, forceDone)
	if err != nil {
		writePodFileError(w, err)
		return
	}
	sum := sha256.Sum256(chunk)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Total-Size", strconv.FormatInt(sess.totalSize, 10))
	w.Header().Set("X-Chunk-SHA256", hex.EncodeToString(sum[:]))
	w.Header().Set("X-Files-Packed", strconv.Itoa(sess.filesPacked))
	w.Header().Set("X-Bytes-Packed", strconv.FormatInt(sess.bytesPacked, 10))
	if len(chunk) > 0 {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, offset+int64(len(chunk))-1, sess.totalSize))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_, _ = w.Write(chunk)
}
