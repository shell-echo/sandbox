package workspace

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type SessionState string

const (
	SessionOpen      SessionState = "open"
	SessionSealing   SessionState = "sealing"
	SessionCommitted SessionState = "committed"
	SessionAborted   SessionState = "aborted"

	DefaultUploadSessionTTL = 30 * time.Minute
	DefaultMaxUploadBytes   = int64(8) << 30
)

type ChunkProgress struct {
	Offset int64  `json:"offset"`
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
}

type UploadSessionInfo struct {
	UploadID   string                     `json:"upload_id"`
	State      SessionState               `json:"state"`
	CreatedAt  time.Time                  `json:"created_at"`
	UpdatedAt  time.Time                  `json:"updated_at"`
	Files      map[string][]ChunkProgress `json:"files"`
	CommitResp map[string]any             `json:"commit_resp,omitempty"`
}

type uploadSession struct {
	id           string
	state        SessionState
	stageRoot    string
	createdAt    time.Time
	updatedAt    time.Time
	inFlight     int
	totalBytes   int64
	pendingBytes int64
	pending      map[string]map[int64]int64         // relPath -> offset -> reserved length currently being written
	files        map[string]map[int64]ChunkProgress // relPath -> offset -> verified chunk
	commitDigest string
	commitResp   map[string]any
}

func rangesOverlap(offA, lenA, offB, lenB int64) bool {
	endA := offA + lenA
	endB := offB + lenB
	return offA < endB && offB < endA
}

// TransferManager coordinates resumable, session-locked staged chunk uploads
// (OPEN -> SEALING -> COMMITTED/ABORTED) using unique non-reusable session
// directories, offset reservation, payload-bound idempotency, and TTL cleanup.
type TransferManager struct {
	stagingRoot string
	ttl         time.Duration
	maxBytes    int64

	mu       sync.Mutex
	sessions map[string]*uploadSession
}

func NewTransferManager(stagingRoot string, ttl time.Duration) (*TransferManager, error) {
	if stagingRoot == "" {
		return nil, errors.New("transfer staging root is required")
	}
	if err := os.MkdirAll(stagingRoot, 0o750); err != nil {
		return nil, err
	}
	if ttl <= 0 {
		ttl = DefaultUploadSessionTTL
	}
	return &TransferManager{
		stagingRoot: stagingRoot,
		ttl:         ttl,
		maxBytes:    DefaultMaxUploadBytes,
		sessions:    make(map[string]*uploadSession),
	}, nil
}

func newSessionStageDir(root, uploadID string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return filepath.Join(root, uploadID+"-"+hex.EncodeToString(b[:]))
}

// WriteChunk writes one verified chunk into an OPEN upload session, reserving
// the offset under lock to prevent concurrent conflicting writes to the same range.
func (m *TransferManager) WriteChunk(uploadID, relPath string, offset int64, data []byte, expectedChunkSHA string) (int, error) {
	if err := validateWorkspaceID(uploadID); err != nil {
		return 0, fmt.Errorf("invalid upload_id: %w", err)
	}
	clean, err := NormalizeRelativePath(relPath)
	if err != nil {
		return 0, err
	}
	if offset < 0 || offset+int64(len(data)) > m.maxBytes {
		return 0, fmt.Errorf("%w: chunk offset/size out of bounds", ErrIntegrity)
	}
	sum := sha256.Sum256(data)
	actualSHA := hex.EncodeToString(sum[:])
	if expectedChunkSHA != "" && actualSHA != expectedChunkSHA {
		return 0, fmt.Errorf("%w: chunk sha256 mismatch", ErrIntegrity)
	}

	m.mu.Lock()
	m.gcExpiredLocked(time.Now().UTC())
	sess, ok := m.sessions[uploadID]
	if !ok {
		sess = &uploadSession{
			id:        uploadID,
			state:     SessionOpen,
			stageRoot: newSessionStageDir(m.stagingRoot, uploadID),
			createdAt: time.Now().UTC(),
			updatedAt: time.Now().UTC(),
			pending:   make(map[string]map[int64]int64),
			files:     make(map[string]map[int64]ChunkProgress),
		}
		m.sessions[uploadID] = sess
	}
	if sess.state != SessionOpen {
		m.mu.Unlock()
		return 0, fmt.Errorf("%w: session %s is %s", ErrSessionState, uploadID, sess.state)
	}
	chunkLen := int64(len(data))
	if prev, exists := sess.files[clean][offset]; exists {
		if prev.Length == chunkLen && prev.SHA256 == actualSHA {
			sess.updatedAt = time.Now().UTC()
			m.mu.Unlock()
			return len(data), nil
		}
		m.mu.Unlock()
		return 0, fmt.Errorf("%w: conflicting chunk at offset %d", ErrIntegrity, offset)
	}
	for prevOff, prev := range sess.files[clean] {
		if rangesOverlap(offset, chunkLen, prevOff, prev.Length) {
			m.mu.Unlock()
			return 0, fmt.Errorf("%w: overlapping chunk range [%d,%d) conflicts with [%d,%d)", ErrIntegrity, offset, offset+chunkLen, prevOff, prevOff+prev.Length)
		}
	}
	for pendOff, pendLen := range sess.pending[clean] {
		if pendOff == offset || rangesOverlap(offset, chunkLen, pendOff, pendLen) {
			m.mu.Unlock()
			return 0, fmt.Errorf("%w: concurrent write already active for overlapping range at offset %d", ErrSessionState, offset)
		}
	}
	if sess.totalBytes+sess.pendingBytes+chunkLen > m.maxBytes {
		m.mu.Unlock()
		return 0, fmt.Errorf("%w: session total bytes exceeds limit", ErrIntegrity)
	}
	if sess.pending[clean] == nil {
		sess.pending[clean] = make(map[int64]int64)
	}
	sess.pending[clean][offset] = chunkLen
	sess.pendingBytes += chunkLen
	sess.inFlight++
	stageRoot := sess.stageRoot
	m.mu.Unlock()

	settled := false
	defer func() {
		if settled {
			return
		}
		m.mu.Lock()
		if reserved, ok := sess.pending[clean][offset]; ok {
			delete(sess.pending[clean], offset)
			sess.pendingBytes -= reserved
			if sess.pendingBytes < 0 {
				sess.pendingBytes = 0
			}
		}
		if sess.inFlight > 0 {
			sess.inFlight--
		}
		m.mu.Unlock()
	}()

	destPath := filepath.Join(stageRoot, "files", filepath.FromSlash(clean))
	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return 0, err
	}
	n, wErr := f.WriteAt(data, offset)
	syncErr := f.Sync()
	closeErr := f.Close()
	if wErr != nil || syncErr != nil || closeErr != nil {
		return n, fmt.Errorf("write staging chunk: %v %v %v", wErr, syncErr, closeErr)
	}

	m.mu.Lock()
	if reserved, ok := sess.pending[clean][offset]; ok {
		delete(sess.pending[clean], offset)
		sess.pendingBytes -= reserved
		if sess.pendingBytes < 0 {
			sess.pendingBytes = 0
		}
	}
	if sess.inFlight > 0 {
		sess.inFlight--
	}
	if sess.files[clean] == nil {
		sess.files[clean] = make(map[int64]ChunkProgress)
	}
	sess.files[clean][offset] = ChunkProgress{
		Offset: offset,
		Length: chunkLen,
		SHA256: actualSHA,
	}
	sess.totalBytes += chunkLen
	sess.updatedAt = time.Now().UTC()
	settled = true
	m.mu.Unlock()
	return n, nil
}

func (m *TransferManager) Progress(uploadID string) (UploadSessionInfo, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[uploadID]
	if !ok {
		return UploadSessionInfo{}, false
	}
	filesOut := make(map[string][]ChunkProgress, len(sess.files))
	for p, offsets := range sess.files {
		list := make([]ChunkProgress, 0, len(offsets))
		for _, cp := range offsets {
			list = append(list, cp)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Offset < list[j].Offset })
		filesOut[p] = list
	}
	return UploadSessionInfo{
		UploadID:   sess.id,
		State:      sess.state,
		CreatedAt:  sess.createdAt,
		UpdatedAt:  sess.updatedAt,
		Files:      filesOut,
		CommitResp: sess.commitResp,
	}, true
}

// SealForCommit transitions an OPEN session to SEALING and binds commitDigest.
// Re-committing an already-committed session returns alreadyCommitted=true ONLY
// when commitDigest matches; mismatched payloads fail closed with ErrIntegrity.
func (m *TransferManager) SealForCommit(uploadID, commitDigest string) (stageRoot string, alreadyCommitted bool, prevResp map[string]any, err error) {
	if err := validateWorkspaceID(uploadID); err != nil {
		return "", false, nil, fmt.Errorf("invalid upload_id: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[uploadID]
	if !ok {
		sess = &uploadSession{
			id:        uploadID,
			state:     SessionOpen,
			stageRoot: newSessionStageDir(m.stagingRoot, uploadID),
			createdAt: time.Now().UTC(),
			updatedAt: time.Now().UTC(),
			pending:   make(map[string]map[int64]int64),
			files:     make(map[string]map[int64]ChunkProgress),
		}
		m.sessions[uploadID] = sess
	}
	if sess.state == SessionCommitted {
		if sess.commitDigest != commitDigest {
			return "", false, nil, fmt.Errorf("%w: upload_id %q already committed with different payload", ErrIntegrity, uploadID)
		}
		return "", true, sess.commitResp, nil
	}
	if sess.state != SessionOpen || sess.inFlight > 0 {
		return "", false, nil, fmt.Errorf("%w: session %s state=%s in_flight=%d", ErrSessionState, uploadID, sess.state, sess.inFlight)
	}
	sess.state = SessionSealing
	sess.commitDigest = commitDigest
	sess.updatedAt = time.Now().UTC()
	return sess.stageRoot, false, nil, nil
}

func (m *TransferManager) MarkCommitted(uploadID string, resp map[string]any) {
	m.mu.Lock()
	sess, ok := m.sessions[uploadID]
	var stageRoot string
	if ok {
		sess.state = SessionCommitted
		sess.commitResp = resp
		sess.updatedAt = time.Now().UTC()
		stageRoot = sess.stageRoot
	}
	m.mu.Unlock()
	if stageRoot != "" {
		_ = os.RemoveAll(stageRoot)
	}
}

func (m *TransferManager) ReopenAfterFailure(uploadID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess, ok := m.sessions[uploadID]; ok && sess.state == SessionSealing {
		sess.state = SessionOpen
		sess.commitDigest = ""
		sess.updatedAt = time.Now().UTC()
	}
}

// Abort cancels an OPEN idle session and removes its unique staging directory.
// Refuses to abort a session that is actively sealing, committed, or has in-flight writes.
func (m *TransferManager) Abort(uploadID string) error {
	m.mu.Lock()
	sess, ok := m.sessions[uploadID]
	if !ok {
		m.mu.Unlock()
		return nil
	}
	if sess.state == SessionSealing || sess.state == SessionCommitted || sess.inFlight > 0 {
		m.mu.Unlock()
		return fmt.Errorf("%w: cannot abort session %s (state=%s in_flight=%d)", ErrSessionState, uploadID, sess.state, sess.inFlight)
	}
	sess.state = SessionAborted
	stageRoot := sess.stageRoot
	delete(m.sessions, uploadID)
	m.mu.Unlock()
	if stageRoot != "" {
		_ = os.RemoveAll(stageRoot)
	}
	return nil
}

func VerifyAndCopyStagedFile(stagedPath string, expectedSize int64, expectedSHA string, dst io.Writer, buf []byte) error {
	f, err := os.Open(stagedPath)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(dst, h), f, buf)
	if err != nil {
		return err
	}
	if n != expectedSize {
		return fmt.Errorf("%w: staged size mismatch (%d != %d)", ErrIntegrity, n, expectedSize)
	}
	if hex.EncodeToString(h.Sum(nil)) != expectedSHA {
		return fmt.Errorf("%w: staged sha256 mismatch", ErrIntegrity)
	}
	return nil
}

func (m *TransferManager) gcExpiredLocked(now time.Time) {
	for id, sess := range m.sessions {
		if sess.inFlight > 0 || sess.state == SessionSealing {
			continue
		}
		if now.Sub(sess.updatedAt) > m.ttl {
			_ = os.RemoveAll(sess.stageRoot)
			delete(m.sessions, id)
		}
	}
}
