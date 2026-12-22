package recording

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/recordingwebm"
)

const (
	indexFileName    = "index.json"
	lockFileName     = ".lock"
	manifestFileName = "manifest.json"
	videoFileName    = "video.webm"
	deletedMarker    = ".deleted"
	storeFormatVer   = 1
)

// ErrStoreClosed is returned when a closed RecordingStore rejects further writes.
var ErrStoreClosed = errors.New("recording store is closed")

// VideoReadSeekCloser provides bounded-memory random-access streaming over a
// finalized Seekable WebM artifact (local file or remote object range).
type VideoReadSeekCloser interface {
	io.ReadSeekCloser
	Size() int64
	ETag() string
	MimeType() string
	ModTime() time.Time
}

// RecordingStore abstracts durable metadata, idempotency, fencing/lease tokens,
// segmented frame persistence, immutable video publication, and erasure.
// Solo single-host deployments use LocalStore; multi-tenant Kubernetes
// deployments can implement this interface over private object storage +
// shared metadata/lease storage without changing the recording state machine
// or HTTP surface.
type RecordingStore interface {
	// LookupIdempotency performs a read-only check for an existing idempotency
	// entry. Returns (rec, true, nil) on exact parameter match, ErrIdempotencyConflict
	// on parameter mismatch, or (zero, false, nil) if the key is unseen.
	LookupIdempotency(ctx context.Context, tenantID, workspaceID, capID, idempotencyKey, requestHash string) (Record, bool, error)

	// CreateRecord persists a new recording record or returns an existing record
	// if idempotencyKey matches requestHash. Returns ErrIdempotencyConflict if
	// idempotencyKey was already used with different requestHash.
	CreateRecord(ctx context.Context, rec Record, idempotencyKey, requestHash string) (Record, bool, error)

	// GetRecord returns the record for recordingID if owned by tenantID.
	// Returns ErrRecordingNotFound for unknown or cross-tenant IDs.
	GetRecord(ctx context.Context, tenantID, recordingID string) (Record, error)

	// ListAllRecords returns all persisted records for startup recovery and retention sweeping.
	ListAllRecords(ctx context.Context) ([]Record, error)

	// ListWorkspaceRecords returns a cursor-paginated list of recordings for
	// (tenantID, workspaceID). Never leaks records belonging to other tenants.
	ListWorkspaceRecords(ctx context.Context, tenantID, workspaceID string, limit int, cursor string) (ListResult, error)

	// HasDeletionTombstone reports whether a durable deletion tombstone exists
	// on disk for recordingID (used by Recover to prioritize deletion over stale index state).
	HasDeletionTombstone(ctx context.Context, recordingID string) (bool, error)

	// AcquireLease bumps the monotonic fencing token and assigns lease ownership
	// if the recording is in a non-terminal, non-deleted state.
	AcquireLease(ctx context.Context, recordingID, ownerID string, ttl time.Duration) (Record, error)

	// UpdateState mutates a recording record only if fencingToken still matches
	// and the recording has not entered deleting/deleted.
	UpdateState(ctx context.Context, recordingID string, fencingToken uint64, mutate func(*Record) error) (Record, error)

	// CommitSegment atomically writes one keyframe-aligned binary segment and
	// updates the recording manifest + progress, guarded by fencingToken.
	CommitSegment(ctx context.Context, recordingID string, fencingToken uint64, seg SegmentMeta, data []byte, progress Progress, mediaStart MediaStart) (Record, error)

	// ListSegments returns all manifest-recorded segments for recordingID in sequence order
	// (without silently skipping missing files so callers detect gaps).
	ListSegments(ctx context.Context, recordingID string) ([]SegmentMeta, error)

	// OpenSegment opens one committed segment for streaming O(1)-RAM reads.
	OpenSegment(ctx context.Context, recordingID string, seg SegmentMeta) (io.ReadCloser, error)

	// PublishVideo runs assemble to build a Seekable WebM into a staging target,
	// verifies container integrity (SeekHead/Duration/Cues/keyframes), and
	// atomically publishes it as StateReady ONLY if fencingToken still holds
	// and the recording was not concurrently deleted.
	PublishVideo(
		ctx context.Context,
		recordingID string,
		fencingToken uint64,
		assemble func(w io.WriteSeeker) (recordingwebm.SeekableStats, bool, StopReason, error),
	) (Record, error)

	// OpenVideo authorizes tenantID, verifies StateReady && Playable && !deleted,
	// and returns a streaming VideoReadSeekCloser (never loading the file into RAM).
	OpenVideo(ctx context.Context, tenantID, recordingID string) (VideoReadSeekCloser, Record, error)

	// MarkDeleting immediately revokes read access, bumps/invalidates the
	// fencing token, writes a durable deletion tombstone, and transitions any
	// non-deleted record to StateDeleting. Returns ErrRecordingNotFound for
	// unknown or cross-tenant IDs.
	MarkDeleting(ctx context.Context, tenantID, recordingID string) (Record, error)

	// PurgeRecordingData removes all finalized video files, segments, manifests,
	// and temporary files for recordingID and commits StateDeleted ONLY after
	// physical removal, directory sync, and index persistence all succeed.
	PurgeRecordingData(ctx context.Context, recordingID string) (Record, error)

	// DiskUsage returns current committed bytes (segments + videos) for tenantID
	// and globally across all tenants.
	DiskUsage(ctx context.Context, tenantID string) (tenantBytes int64, globalBytes int64, err error)

	// Close releases underlying file locks/resources and rejects all subsequent writes.
	Close() error
}

type idempotencyEntry struct {
	TenantID    string    `json:"tenant_id"`
	WorkspaceID string    `json:"workspace_id"`
	Capability  string    `json:"capability"`
	Key         string    `json:"key"`
	RequestHash string    `json:"request_hash"`
	RecordingID string    `json:"recording_id"`
	CreatedAt   time.Time `json:"created_at"`
}

type persistedIndex struct {
	Version     int                         `json:"version"`
	Records     map[string]Record           `json:"records"`
	Idempotency map[string]idempotencyEntry `json:"idempotency"`
}

type persistedManifest struct {
	Version     int           `json:"version"`
	RecordingID string        `json:"recording_id"`
	Segments    []SegmentMeta `json:"segments"`
	UpdatedAt   time.Time     `json:"updated_at"`
}

// LocalStore is the zero-dependency Solo single-host RecordingStore backed by
// private mode-0700 directories, root-confined symlink-safe os.Root I/O, atomic
// tmp->fsync->rename writes, flock exclusion, and durable deletion tombstones.
const (
	maxIndexFileBytes         = 32 << 20
	deletedRecordRetention    = 24 * time.Hour
	maxRetainedDeletedRecords = 4096
)

type LocalStore struct {
	rootDir  string
	dataDir  string
	lockFile *os.File
	clock    func() time.Time

	mu              sync.Mutex
	opWG            sync.WaitGroup
	records         map[string]Record
	idempotency     map[string]idempotencyEntry
	orphanDiskBytes int64
	closed          bool
}

// OpenLocalStore opens (or initializes) a LocalStore rooted at rootDir.
func OpenLocalStore(rootDir string) (*LocalStore, error) {
	cleaned := filepath.Clean(strings.TrimSpace(rootDir))
	if cleaned == "" || !filepath.IsAbs(cleaned) || cleaned == "/" {
		return nil, errors.New("recording storage directory must be a clean non-root absolute path")
	}
	if err := ensurePrivateDir(cleaned); err != nil {
		return nil, err
	}
	dataDir := filepath.Join(cleaned, "data")
	if err := ensurePrivateDir(dataDir); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(cleaned, lockFileName)
	if info, err := os.Lstat(lockPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("recording store lock file must not be a symlink")
	}
	lockFile, err := acquireStoreLock(lockPath)
	if err != nil {
		return nil, err
	}

	s := &LocalStore{
		rootDir:     cleaned,
		dataDir:     dataDir,
		lockFile:    lockFile,
		clock:       func() time.Time { return time.Now().UTC() },
		records:     make(map[string]Record),
		idempotency: make(map[string]idempotencyEntry),
	}
	if err := s.loadIndex(); err != nil {
		_ = releaseStoreLock(lockFile)
		return nil, err
	}
	if err := s.reconcileOnStartup(); err != nil {
		_ = releaseStoreLock(lockFile)
		return nil, err
	}
	return s, nil
}

func (s *LocalStore) beginStoreOp() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.opWG.Add(1)
	return true
}

func (s *LocalStore) endStoreOp() {
	s.opWG.Done()
}

// Close marks the store closed (rejecting all further writes), waits for all
// admitted in-flight filesystem operations to complete, and ONLY THEN releases
// the inter-process flock on the local recording store (P1-06).
func (s *LocalStore) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	s.opWG.Wait()
	return releaseStoreLock(s.lockFile)
}

func (s *LocalStore) loadIndex() error {
	root, err := os.OpenRoot(s.rootDir)
	if err != nil {
		return fmt.Errorf("open recording root: %w", err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(indexFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat recording index: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("recording index must be a regular non-symlink file")
	}
	f, err := root.Open(indexFileName)
	if err != nil {
		return fmt.Errorf("open recording index: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 32<<20))
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("read recording index: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var idx persistedIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return fmt.Errorf("decode recording index: %w", err)
	}
	if idx.Records != nil {
		s.records = idx.Records
	}
	if idx.Idempotency != nil {
		s.idempotency = idx.Idempotency
	}
	return nil
}

func (s *LocalStore) compactIndexLocked(now time.Time, aggressive bool) {
	// Collect deleted records sorted oldest-first.
	type delEntry struct {
		id string
		ts time.Time
	}
	var deleted []delEntry
	for id, rec := range s.records {
		if rec.State == StateDeleted {
			deleted = append(deleted, delEntry{id: id, ts: rec.UpdatedAt})
		}
	}
	slices.SortFunc(deleted, func(a, b delEntry) int {
		if a.ts.Before(b.ts) {
			return -1
		}
		if a.ts.After(b.ts) {
			return 1
		}
		return strings.Compare(a.id, b.id)
	})

	evict := make(map[string]struct{})
	for idx, d := range deleted {
		overCap := len(deleted)-idx > maxRetainedDeletedRecords
		expired := !d.ts.IsZero() && now.Sub(d.ts) >= deletedRecordRetention
		if expired || overCap || (aggressive && idx < max(1, len(deleted)/2)) {
			evict[d.id] = struct{}{}
		}
	}
	for id := range evict {
		delete(s.records, id)
		// Best-effort cleanup of the empty tombstone directory once evicted from index.
		if dir, err := s.recordingDir(id); err == nil {
			_ = os.RemoveAll(dir)
		}
	}
	// Prune idempotency entries pointing to evicted or missing records.
	for ck, entry := range s.idempotency {
		if _, ok := s.records[entry.RecordingID]; !ok {
			delete(s.idempotency, ck)
		}
	}
}

func (s *LocalStore) persistIndexLocked() error {
	if s.closed {
		return ErrStoreClosed
	}
	now := s.clock()
	s.compactIndexLocked(now, false)
	idx := persistedIndex{
		Version:     storeFormatVer,
		Records:     s.records,
		Idempotency: s.idempotency,
	}
	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	if len(raw) > maxIndexFileBytes {
		s.compactIndexLocked(now, true)
		idx.Records = s.records
		idx.Idempotency = s.idempotency
		raw, err = json.Marshal(idx)
		if err != nil {
			return err
		}
		if len(raw) > maxIndexFileBytes {
			return fmt.Errorf("%w: recording index exceeds %d byte safety ceiling", ErrDiskQuotaExceeded, maxIndexFileBytes)
		}
	}
	return atomicWriteFile(filepath.Join(s.rootDir, indexFileName), raw, 0o600)
}

// reconcileOnStartup cleans stray staging files and leftover ready segments,
// and re-syncs index disk accounting against actual on-disk regular files (P1-03).
func (s *LocalStore) reconcileOnStartup() error {
	entries, err := os.ReadDir(s.dataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("scan recording data directory: %w", err)
	}
	var orphanBytes int64
	dirty := false
	for _, entry := range entries {
		recID := entry.Name()
		root, dir, oErr := s.openRecordingRoot(recID)
		if oErr != nil {
			continue
		}
		rec, indexed := s.records[recID]
		subEntries, rErr := os.ReadDir(dir)
		if rErr != nil {
			_ = root.Close()
			continue
		}
		var segBytes, vidBytes, otherBytes int64
		for _, se := range subEntries {
			name := se.Name()
			if name == deletedMarker {
				continue
			}
			// Always clean stray staging temp files from crashed commits/finalizes.
			if strings.HasPrefix(name, ".tmp-") || strings.Contains(name, ".tmp.") {
				_ = root.Remove(name)
				continue
			}
			// For already-ready recordings, reclaim any leftover segment/manifest files.
			if indexed && rec.State == StateReady && name != videoFileName {
				if remErr := root.Remove(name); remErr == nil || errors.Is(remErr, os.ErrNotExist) {
					continue
				}
			}
			info, lErr := root.Lstat(name)
			if lErr != nil || !info.Mode().IsRegular() {
				continue
			}
			if name == videoFileName {
				vidBytes += info.Size()
			} else if isSafeSegmentFileName(name) {
				segBytes += info.Size()
			} else {
				otherBytes += info.Size()
			}
		}
		_ = syncDir(dir)
		_ = root.Close()

		if indexed && rec.State != StateDeleted {
			actualSeg := segBytes + otherBytes
			if rec.SegmentBytes != actualSeg || rec.VideoBytes != vidBytes {
				rec.SegmentBytes = actualSeg
				rec.VideoBytes = vidBytes
				s.records[recID] = rec
				dirty = true
			}
		} else if !indexed {
			orphanBytes += segBytes + vidBytes + otherBytes
		}
	}
	s.orphanDiskBytes = orphanBytes
	if dirty {
		return s.persistIndexLocked()
	}
	return nil
}

func idempotencyCompositeKey(tenantID, workspaceID, capID, key string) string {
	return tenantID + "\x00" + workspaceID + "\x00" + capID + "\x00" + key
}

func (s *LocalStore) recordingDir(recordingID string) (string, error) {
	if err := ValidateRecordingID(recordingID); err != nil {
		return "", err
	}
	dir := filepath.Join(s.dataDir, recordingID)
	rel, err := filepath.Rel(s.dataDir, dir)
	if err != nil || rel == "." || strings.Contains(rel, string(filepath.Separator)) || strings.HasPrefix(rel, "..") {
		return "", ErrInvalidRequest
	}
	return dir, nil
}

// openRecordingRoot opens a symlink-confined os.Root for recordingID's directory.
func (s *LocalStore) openRecordingRoot(recordingID string) (*os.Root, string, error) {
	dir, err := s.recordingDir(recordingID)
	if err != nil {
		return nil, "", err
	}
	// Verify rootDir, dataDir, and recording dir are all real non-symlink directories.
	for _, d := range []string{s.rootDir, s.dataDir, dir} {
		info, statErr := os.Lstat(d)
		if statErr != nil {
			return nil, "", statErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, "", fmt.Errorf("recording storage path %q is not a real directory", filepath.Base(d))
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", err
	}
	return root, dir, nil
}

func (s *LocalStore) LookupIdempotency(ctx context.Context, tenantID, workspaceID, capID, idempotencyKey, requestHash string) (Record, bool, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, false, err
	}
	if idempotencyKey == "" {
		return Record{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Record{}, false, ErrStoreClosed
	}
	ck := idempotencyCompositeKey(tenantID, workspaceID, capID, idempotencyKey)
	existing, ok := s.idempotency[ck]
	if !ok {
		return Record{}, false, nil
	}
	if existing.RequestHash != requestHash {
		return Record{}, false, ErrIdempotencyConflict
	}
	rec, exists := s.records[existing.RecordingID]
	if !exists {
		return Record{}, false, ErrIdempotencyConflict
	}
	return cloneRecord(rec), true, nil
}

func (s *LocalStore) CreateRecord(ctx context.Context, rec Record, idempotencyKey, requestHash string) (Record, bool, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, false, err
	}
	if err := ValidateRecordingID(rec.RecordingID); err != nil {
		return Record{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Record{}, false, ErrStoreClosed
	}

	if idempotencyKey != "" {
		ck := idempotencyCompositeKey(rec.TenantID, rec.WorkspaceID, string(rec.Capability), idempotencyKey)
		if existing, ok := s.idempotency[ck]; ok {
			if existing.RequestHash != requestHash {
				return Record{}, false, ErrIdempotencyConflict
			}
			if prev, exists := s.records[existing.RecordingID]; exists {
				return cloneRecord(prev), true, nil
			}
			return Record{}, false, ErrIdempotencyConflict
		}
	}

	dir, err := s.recordingDir(rec.RecordingID)
	if err != nil {
		return Record{}, false, err
	}
	if err := ensurePrivateDir(dir); err != nil {
		return Record{}, false, err
	}

	now := s.clock()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	if rec.Version == 0 {
		rec.Version = 1
	}
	if rec.FencingToken == 0 {
		rec.FencingToken = 1
	}

	s.records[rec.RecordingID] = cloneRecord(rec)
	if idempotencyKey != "" {
		ck := idempotencyCompositeKey(rec.TenantID, rec.WorkspaceID, string(rec.Capability), idempotencyKey)
		s.idempotency[ck] = idempotencyEntry{
			TenantID:    rec.TenantID,
			WorkspaceID: rec.WorkspaceID,
			Capability:  string(rec.Capability),
			Key:         idempotencyKey,
			RequestHash: requestHash,
			RecordingID: rec.RecordingID,
			CreatedAt:   now,
		}
	}
	if err := s.persistIndexLocked(); err != nil {
		delete(s.records, rec.RecordingID)
		if idempotencyKey != "" {
			delete(s.idempotency, idempotencyCompositeKey(rec.TenantID, rec.WorkspaceID, string(rec.Capability), idempotencyKey))
		}
		return Record{}, false, err
	}
	return cloneRecord(rec), false, nil
}

func (s *LocalStore) GetRecord(ctx context.Context, tenantID, recordingID string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if err := ValidateRecordingID(recordingID); err != nil {
		return Record{}, ErrRecordingNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[recordingID]
	if !ok || rec.TenantID != tenantID {
		return Record{}, ErrRecordingNotFound
	}
	return cloneRecord(rec), nil
}

func (s *LocalStore) ListAllRecords(ctx context.Context) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, 0, len(s.records))
	for _, rec := range s.records {
		out = append(out, cloneRecord(rec))
	}
	return out, nil
}

func (s *LocalStore) ListWorkspaceRecords(ctx context.Context, tenantID, workspaceID string, limit int, cursor string) (ListResult, error) {
	if err := ctx.Err(); err != nil {
		return ListResult{}, err
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	var cursorNano int64
	var cursorID string
	hasCursor := false
	if cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			return ListResult{}, fmt.Errorf("%w: malformed pagination cursor", ErrInvalidRequest)
		}
		parts := strings.SplitN(string(raw), "|", 2)
		if len(parts) != 2 {
			return ListResult{}, fmt.Errorf("%w: malformed pagination cursor", ErrInvalidRequest)
		}
		n, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || parts[1] == "" {
			return ListResult{}, fmt.Errorf("%w: malformed pagination cursor", ErrInvalidRequest)
		}
		cursorNano = n
		cursorID = parts[1]
		hasCursor = true
	}

	s.mu.Lock()
	matched := make([]Record, 0)
	for _, rec := range s.records {
		if rec.TenantID != tenantID || rec.WorkspaceID != workspaceID {
			continue
		}
		matched = append(matched, cloneRecord(rec))
	}
	s.mu.Unlock()

	// Deterministic newest-first ordering: (CreatedAt DESC, RecordingID DESC).
	slices.SortFunc(matched, func(a, b Record) int {
		at, bt := a.CreatedAt.UnixNano(), b.CreatedAt.UnixNano()
		if at != bt {
			if at > bt {
				return -1
			}
			return 1
		}
		return strings.Compare(b.RecordingID, a.RecordingID)
	})

	start := 0
	if hasCursor {
		start = len(matched)
		for i, rec := range matched {
			rn := rec.CreatedAt.UnixNano()
			if rn < cursorNano || (rn == cursorNano && rec.RecordingID < cursorID) {
				start = i
				break
			}
		}
	}

	remaining := matched[start:]
	nextCursor := ""
	if len(remaining) > limit {
		page := remaining[:limit]
		last := page[len(page)-1]
		nextCursor = base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%d|%s", last.CreatedAt.UnixNano(), last.RecordingID)))
		remaining = page
	}
	if remaining == nil {
		remaining = []Record{}
	}
	return ListResult{
		Recordings: remaining,
		NextCursor: nextCursor,
	}, nil
}

func (s *LocalStore) HasDeletionTombstone(ctx context.Context, recordingID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasTombstoneLocked(recordingID)
}

func (s *LocalStore) AcquireLease(ctx context.Context, recordingID, ownerID string, ttl time.Duration) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Record{}, ErrStoreClosed
	}
	rec, ok := s.records[recordingID]
	if !ok {
		return Record{}, ErrRecordingNotFound
	}
	tomb, tErr := s.hasTombstoneLocked(recordingID)
	if tErr != nil {
		return Record{}, fmt.Errorf("verify deletion tombstone: %w", tErr)
	}
	if rec.State == StateDeleting || rec.State == StateDeleted || tomb {
		return Record{}, ErrRecordingDeleted
	}
	if rec.State == StateReady || rec.State == StateFailed {
		return cloneRecord(rec), nil
	}
	now := s.clock()
	next := cloneRecord(rec)
	next.FencingToken++
	next.Version++
	next.LeaseOwner = ownerID
	next.LeaseExpiresAt = now.Add(ttl)
	next.UpdatedAt = now
	s.records[recordingID] = cloneRecord(next)
	if err := s.persistIndexLocked(); err != nil {
		s.records[recordingID] = rec
		return Record{}, err
	}
	return cloneRecord(next), nil
}

func (s *LocalStore) UpdateState(ctx context.Context, recordingID string, fencingToken uint64, mutate func(*Record) error) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Record{}, ErrStoreClosed
	}
	rec, ok := s.records[recordingID]
	if !ok {
		return Record{}, ErrRecordingNotFound
	}
	tomb, tErr := s.hasTombstoneLocked(recordingID)
	if tErr != nil {
		return Record{}, fmt.Errorf("verify deletion tombstone: %w", tErr)
	}
	if rec.State == StateDeleting || rec.State == StateDeleted || tomb {
		return Record{}, ErrRecordingDeleted
	}
	if rec.FencingToken != fencingToken {
		return Record{}, ErrLeaseLost
	}
	next := cloneRecord(rec)
	if mutate != nil {
		if err := mutate(&next); err != nil {
			return Record{}, err
		}
	}
	next.Version++
	next.UpdatedAt = s.clock()
	s.records[recordingID] = cloneRecord(next)
	if err := s.persistIndexLocked(); err != nil {
		s.records[recordingID] = rec
		return Record{}, err
	}
	return cloneRecord(next), nil
}

func (s *LocalStore) CommitSegment(
	ctx context.Context,
	recordingID string,
	fencingToken uint64,
	seg SegmentMeta,
	data []byte,
	progress Progress,
	mediaStart MediaStart,
) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if !s.beginStoreOp() {
		return Record{}, ErrStoreClosed
	}
	defer s.endStoreOp()
	if seg.FileName == "" {
		seg.FileName = fmt.Sprintf("seg-%06d.sbxr", seg.Sequence)
	}
	if !isSafeSegmentFileName(seg.FileName) {
		return Record{}, ErrInvalidRequest
	}

	// Pre-check fencing before disk write.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return Record{}, ErrStoreClosed
	}
	rec, ok := s.records[recordingID]
	if !ok {
		s.mu.Unlock()
		return Record{}, ErrRecordingNotFound
	}
	tomb, tErr := s.hasTombstoneLocked(recordingID)
	if tErr != nil {
		s.mu.Unlock()
		return Record{}, fmt.Errorf("verify deletion tombstone: %w", tErr)
	}
	if rec.State == StateDeleting || rec.State == StateDeleted || tomb {
		s.mu.Unlock()
		return Record{}, ErrRecordingDeleted
	}
	if rec.FencingToken != fencingToken {
		s.mu.Unlock()
		return Record{}, ErrLeaseLost
	}
	s.mu.Unlock()

	root, dir, err := s.openRecordingRoot(recordingID)
	if err != nil {
		return Record{}, fmt.Errorf("open recording dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	// Write exclusively to a unique token-scoped temp file outside the lock so
	// a superseded worker NEVER overwrites or deletes a committed segment file!
	tmpName := fmt.Sprintf(".%s.tmp.%d.%s", seg.FileName, fencingToken, randomHex(4))
	if err := writeRootTempFile(root, tmpName, data, 0o600); err != nil {
		return Record{}, fmt.Errorf("write staging segment: %w", err)
	}
	cleanupTmp := func() { _ = root.Remove(tmpName) }

	// Re-verify store open + fencing + non-deleted under lock BEFORE rename & commit!
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		cleanupTmp()
		return Record{}, ErrStoreClosed
	}
	rec, ok = s.records[recordingID]
	if !ok {
		cleanupTmp()
		return Record{}, ErrRecordingNotFound
	}
	tomb, tErr = s.hasTombstoneLocked(recordingID)
	if tErr != nil {
		cleanupTmp()
		return Record{}, fmt.Errorf("verify deletion tombstone: %w", tErr)
	}
	if rec.State == StateDeleting || rec.State == StateDeleted || tomb {
		cleanupTmp()
		return Record{}, ErrRecordingDeleted
	}
	if rec.FencingToken != fencingToken {
		cleanupTmp()
		return Record{}, ErrLeaseLost
	}

	manifest, mErr := s.readManifestLocked(root, recordingID)
	if mErr != nil && !errors.Is(mErr, os.ErrNotExist) {
		cleanupTmp()
		return Record{}, fmt.Errorf("read recording manifest: %w", mErr)
	}

	if err := os.Rename(filepath.Join(dir, tmpName), filepath.Join(dir, seg.FileName)); err != nil {
		cleanupTmp()
		return Record{}, fmt.Errorf("commit recording segment: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return Record{}, fmt.Errorf("sync segment directory: %w", err)
	}

	replaced := false
	for i := range manifest.Segments {
		if manifest.Segments[i].Sequence == seg.Sequence {
			manifest.Segments[i] = seg
			replaced = true
			break
		}
	}
	if !replaced {
		manifest.Segments = append(manifest.Segments, seg)
	}
	slices.SortFunc(manifest.Segments, func(a, b SegmentMeta) int { return a.Sequence - b.Sequence })
	manifest.UpdatedAt = s.clock()
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return Record{}, err
	}
	if err := atomicWriteFile(filepath.Join(dir, manifestFileName), manifestBytes, 0o600); err != nil {
		return Record{}, fmt.Errorf("persist recording manifest: %w", err)
	}

	var totalSegBytes int64
	for _, sm := range manifest.Segments {
		totalSegBytes += sm.SizeBytes
	}
	next := cloneRecord(rec)
	if next.State == StateStarting {
		next.State = StateRecording
	}
	next.MediaStart = mediaStart
	next.Progress = progress
	next.Progress.SegmentsCommitted = len(manifest.Segments)
	next.Progress.BytesWritten = totalSegBytes
	next.SegmentBytes = totalSegBytes
	next.Version++
	next.UpdatedAt = s.clock()
	s.records[recordingID] = cloneRecord(next)
	if err := s.persistIndexLocked(); err != nil {
		s.records[recordingID] = rec
		return Record{}, err
	}
	return cloneRecord(next), nil
}

func (s *LocalStore) ListSegments(ctx context.Context, recordingID string) ([]SegmentMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, _, err := s.openRecordingRoot(recordingID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = root.Close() }()

	s.mu.Lock()
	manifest, err := s.readManifestLocked(root, recordingID)
	s.mu.Unlock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]SegmentMeta, len(manifest.Segments))
	copy(out, manifest.Segments)
	slices.SortFunc(out, func(a, b SegmentMeta) int { return a.Sequence - b.Sequence })
	return out, nil
}

func (s *LocalStore) OpenSegment(ctx context.Context, recordingID string, seg SegmentMeta) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isSafeSegmentFileName(seg.FileName) {
		return nil, ErrInvalidRequest
	}
	root, _, err := s.openRecordingRoot(recordingID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(seg.FileName)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, ErrCorruptSegment
	}
	return root.Open(seg.FileName)
}

func (s *LocalStore) PublishVideo(
	ctx context.Context,
	recordingID string,
	fencingToken uint64,
	assemble func(w io.WriteSeeker) (recordingwebm.SeekableStats, bool, StopReason, error),
) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if !s.beginStoreOp() {
		return Record{}, ErrStoreClosed
	}
	defer s.endStoreOp()

	// Pre-check fencing before heavy assembly work.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return Record{}, ErrStoreClosed
	}
	rec, ok := s.records[recordingID]
	if !ok {
		s.mu.Unlock()
		return Record{}, ErrRecordingNotFound
	}
	tomb, tErr := s.hasTombstoneLocked(recordingID)
	if tErr != nil {
		s.mu.Unlock()
		return Record{}, fmt.Errorf("verify deletion tombstone: %w", tErr)
	}
	if rec.State == StateDeleting || rec.State == StateDeleted || tomb {
		s.mu.Unlock()
		return Record{}, ErrRecordingDeleted
	}
	if rec.FencingToken != fencingToken {
		s.mu.Unlock()
		return Record{}, ErrLeaseLost
	}
	s.mu.Unlock()

	root, dir, err := s.openRecordingRoot(recordingID)
	if err != nil {
		return Record{}, fmt.Errorf("open recording dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	tmpName := fmt.Sprintf(".%s.tmp.%d.%s", videoFileName, fencingToken, randomHex(4))
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return Record{}, fmt.Errorf("create staging webm file: %w", err)
	}
	cleanupTmp := func() {
		_ = f.Close()
		_ = root.Remove(tmpName)
	}

	stats, complete, stopReason, err := assemble(f)
	if err != nil {
		cleanupTmp()
		return Record{}, err
	}
	if err := f.Sync(); err != nil {
		cleanupTmp()
		return Record{}, fmt.Errorf("fsync staging webm: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		cleanupTmp()
		return Record{}, fmt.Errorf("stat staging webm: %w", err)
	}

	// Verify Seekable WebM structure (SeekHead, Info.Duration, Tracks V_VP8, Cues, keyframes)
	// and exact duration consistency BEFORE publishing as ready!
	ver, err := recordingwebm.VerifySeekableWebM(f, info.Size())
	if err != nil {
		cleanupTmp()
		return Record{}, fmt.Errorf("verify finalized webm: %w", err)
	}
	if ver.DurationMS != stats.DurationMS {
		cleanupTmp()
		return Record{}, fmt.Errorf("verify finalized webm: verified duration %dms != muxed duration %dms", ver.DurationMS, stats.DurationMS)
	}

	// Compute streaming SHA-256 strong ETag with bounded 32 KiB buffer.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cleanupTmp()
		return Record{}, err
	}
	hasher := sha256.New()
	if _, err := io.CopyBuffer(hasher, f, make([]byte, 32<<10)); err != nil {
		cleanupTmp()
		return Record{}, err
	}
	etag := `"` + hex.EncodeToString(hasher.Sum(nil)) + `"`
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return Record{}, err
	}

	// Critical fencing gate: re-verify store open + fencing + non-deleted under lock
	// BEFORE atomic rename into final video.webm!
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = root.Remove(tmpName)
		return Record{}, ErrStoreClosed
	}
	rec, ok = s.records[recordingID]
	if !ok {
		s.mu.Unlock()
		_ = root.Remove(tmpName)
		return Record{}, ErrRecordingNotFound
	}
	tomb, tErr = s.hasTombstoneLocked(recordingID)
	if tErr != nil {
		s.mu.Unlock()
		_ = root.Remove(tmpName)
		return Record{}, fmt.Errorf("verify deletion tombstone: %w", tErr)
	}
	if rec.State == StateDeleting || rec.State == StateDeleted || tomb {
		s.mu.Unlock()
		_ = root.Remove(tmpName)
		return Record{}, ErrRecordingDeleted
	}
	if rec.FencingToken != fencingToken {
		s.mu.Unlock()
		_ = root.Remove(tmpName)
		return Record{}, ErrLeaseLost
	}

	if err := os.Rename(filepath.Join(dir, tmpName), filepath.Join(dir, videoFileName)); err != nil {
		s.mu.Unlock()
		_ = root.Remove(tmpName)
		return Record{}, fmt.Errorf("publish finalized webm: %w", err)
	}
	if err := syncDir(dir); err != nil {
		s.mu.Unlock()
		return Record{}, fmt.Errorf("sync video directory: %w", err)
	}

	now := s.clock()
	next := cloneRecord(rec)
	next.State = StateReady
	next.Playable = true
	next.Complete = complete
	next.StopReason = stopReason
	next.FinalizedAt = &now
	next.ExpiresAt = now.Add(time.Duration(next.RetentionSeconds) * time.Second)
	next.ETag = etag
	next.VideoBytes = ver.SizeBytes
	// Keep SegmentBytes billed until cleanupSegmentsOnly confirms removal (P1-03).
	if ver.DurationMS > next.Progress.MediaTimeMS {
		next.Progress.MediaTimeMS = ver.DurationMS
	}
	next.Progress.BytesWritten = ver.SizeBytes
	next.Progress.FramesWritten = uint64(stats.FramesWritten)
	next.Media = &MediaInfo{
		MimeType:          "video/webm",
		Codec:             "vp8",
		Width:             ver.Width,
		Height:            ver.Height,
		DurationMS:        ver.DurationMS,
		SizeBytes:         ver.SizeBytes,
		Seekable:          true,
		KeyframeIntervalM: next.KeyframeIntervalSeconds * 1000,
	}
	next.Version++
	next.UpdatedAt = now
	s.records[recordingID] = cloneRecord(next)
	if err := s.persistIndexLocked(); err != nil {
		s.records[recordingID] = rec
		s.mu.Unlock()
		return Record{}, err
	}
	s.mu.Unlock()

	// Reclaim segment disk space now that the immutable WebM is durably committed,
	// and zero SegmentBytes in the index ONLY if cleanup actually succeeded (P1-03).
	if err := cleanupSegmentsOnly(root, dir); err == nil {
		s.mu.Lock()
		if cur, exists := s.records[recordingID]; exists && cur.State == StateReady && cur.SegmentBytes != 0 && !s.closed {
			cur.SegmentBytes = 0
			s.records[recordingID] = cur
			_ = s.persistIndexLocked()
		}
		s.mu.Unlock()
	}
	return cloneRecord(next), nil
}

type localVideoReader struct {
	file     *os.File
	size     int64
	etag     string
	mimeType string
	modTime  time.Time
}

func (r *localVideoReader) Read(p []byte) (int, error) { return r.file.Read(p) }
func (r *localVideoReader) Seek(off int64, whence int) (int64, error) {
	return r.file.Seek(off, whence)
}
func (r *localVideoReader) Close() error       { return r.file.Close() }
func (r *localVideoReader) Size() int64        { return r.size }
func (r *localVideoReader) ETag() string       { return r.etag }
func (r *localVideoReader) MimeType() string   { return r.mimeType }
func (r *localVideoReader) ModTime() time.Time { return r.modTime }

func (s *LocalStore) OpenVideo(ctx context.Context, tenantID, recordingID string) (VideoReadSeekCloser, Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, Record{}, err
	}
	if err := ValidateRecordingID(recordingID); err != nil {
		return nil, Record{}, ErrRecordingNotFound
	}
	s.mu.Lock()
	rec, ok := s.records[recordingID]
	if !ok || rec.TenantID != tenantID {
		s.mu.Unlock()
		return nil, Record{}, ErrRecordingNotFound
	}
	tomb, tErr := s.hasTombstoneLocked(recordingID)
	if tErr != nil || tomb || rec.State == StateDeleting || rec.State == StateDeleted {
		s.mu.Unlock()
		return nil, Record{}, ErrRecordingNotFound
	}
	if rec.State != StateReady || !rec.Playable || rec.Media == nil {
		s.mu.Unlock()
		return nil, cloneRecord(rec), ErrRecordingNotReady
	}
	if !rec.ExpiresAt.IsZero() && !s.clock().Before(rec.ExpiresAt) {
		s.mu.Unlock()
		return nil, Record{}, ErrRecordingNotFound
	}
	recCopy := cloneRecord(rec)
	s.mu.Unlock()

	root, _, err := s.openRecordingRoot(recordingID)
	if err != nil {
		return nil, Record{}, ErrRecordingNotFound
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(videoFileName)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, Record{}, ErrRecordingNotFound
	}
	f, err := root.Open(videoFileName)
	if err != nil {
		return nil, Record{}, ErrRecordingNotFound
	}
	return &localVideoReader{
		file:     f,
		size:     info.Size(),
		etag:     recCopy.ETag,
		mimeType: recCopy.Media.MimeType,
		modTime:  info.ModTime().UTC(),
	}, recCopy, nil
}

func (s *LocalStore) MarkDeleting(ctx context.Context, tenantID, recordingID string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	dir, err := s.recordingDir(recordingID)
	if err != nil {
		return Record{}, ErrRecordingNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Record{}, ErrStoreClosed
	}
	rec, ok := s.records[recordingID]
	if !ok || rec.TenantID != tenantID {
		return Record{}, ErrRecordingNotFound
	}
	if rec.State == StateDeleted {
		return cloneRecord(rec), nil
	}

	// Ensure private non-symlink directory and write durable 0-byte deletion
	// tombstone BEFORE transitioning or purging, and bump FencingToken so every
	// active worker/finalizer is immediately fenced.
	if err := ensurePrivateDir(dir); err != nil {
		return Record{}, fmt.Errorf("verify recording dir before delete: %w", err)
	}
	if err := atomicWriteFile(filepath.Join(dir, deletedMarker), nil, 0o600); err != nil {
		return Record{}, fmt.Errorf("write recording deletion tombstone: %w", err)
	}

	next := cloneRecord(rec)
	next.State = StateDeleting
	next.Playable = false
	next.FencingToken++
	next.LeaseOwner = ""
	next.LeaseExpiresAt = time.Time{}
	next.Version++
	next.UpdatedAt = s.clock()
	s.records[recordingID] = cloneRecord(next)
	if err := s.persistIndexLocked(); err != nil {
		s.records[recordingID] = rec
		return Record{}, err
	}
	return cloneRecord(next), nil
}

func (s *LocalStore) PurgeRecordingData(ctx context.Context, recordingID string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if !s.beginStoreOp() {
		return Record{}, ErrStoreClosed
	}
	defer s.endStoreOp()

	// Verify directory confinement and remove every artifact except .deleted tombstone.
	// Any real I/O or removal error fails closed (keeping StateDeleting & disk accounting
	// intact so Recover / retry can complete erasure).
	root, dir, openErr := s.openRecordingRoot(recordingID)
	if openErr != nil {
		if !errors.Is(openErr, os.ErrNotExist) {
			return Record{}, fmt.Errorf("open recording directory for purge: %w", openErr)
		}
	} else {
		defer func() { _ = root.Close() }()
		entries, readErr := os.ReadDir(dir)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return Record{}, fmt.Errorf("read recording directory for purge: %w", readErr)
		}
		for _, entry := range entries {
			name := entry.Name()
			if name == deletedMarker {
				continue
			}
			if remErr := root.Remove(name); remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
				// Fallback for unexpected nested directory inside recording dir (never follow symlinks).
				if info, lErr := root.Lstat(name); lErr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
					if r2 := os.RemoveAll(filepath.Join(dir, name)); r2 != nil && !errors.Is(r2, os.ErrNotExist) {
						return Record{}, fmt.Errorf("purge nested recording entry %q: %w", name, r2)
					}
				} else {
					return Record{}, fmt.Errorf("purge recording entry %q: %w", name, remErr)
				}
			}
		}
		if err := syncDir(dir); err != nil {
			return Record{}, fmt.Errorf("sync purged recording directory: %w", err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Record{}, ErrStoreClosed
	}
	rec, ok := s.records[recordingID]
	if !ok {
		return Record{}, ErrRecordingNotFound
	}
	next := cloneRecord(rec)
	next.State = StateDeleted
	next.Playable = false
	next.Media = nil
	next.ETag = ""
	next.SegmentBytes = 0
	next.VideoBytes = 0
	next.Progress.BytesWritten = 0
	next.FencingToken++
	next.LeaseOwner = ""
	next.LeaseExpiresAt = time.Time{}
	next.Version++
	next.UpdatedAt = s.clock()
	s.records[recordingID] = cloneRecord(next)
	if err := s.persistIndexLocked(); err != nil {
		s.records[recordingID] = rec
		return Record{}, err
	}
	return cloneRecord(next), nil
}

func (s *LocalStore) DiskUsage(ctx context.Context, tenantID string) (int64, int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var tenantBytes, globalBytes int64
	globalBytes = s.orphanDiskBytes
	for _, rec := range s.records {
		if rec.State == StateDeleted {
			continue
		}
		used := rec.SegmentBytes + rec.VideoBytes
		if used < 0 {
			used = 0
		}
		globalBytes += used
		if rec.TenantID == tenantID {
			tenantBytes += used
		}
	}
	return tenantBytes, globalBytes, nil
}

func (s *LocalStore) hasTombstoneLocked(recordingID string) (bool, error) {
	root, _, err := s.openRecordingRoot(recordingID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer func() { _ = root.Close() }()
	_, err = root.Lstat(deletedMarker)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func (s *LocalStore) readManifestLocked(root *os.Root, recordingID string) (persistedManifest, error) {
	info, err := root.Lstat(manifestFileName)
	if err != nil {
		return persistedManifest{Version: storeFormatVer, RecordingID: recordingID}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return persistedManifest{}, ErrCorruptSegment
	}
	f, err := root.Open(manifestFileName)
	if err != nil {
		return persistedManifest{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8<<20))
	_ = f.Close()
	if err != nil {
		return persistedManifest{}, err
	}
	var m persistedManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return persistedManifest{}, err
	}
	if m.Version != 0 && m.Version != storeFormatVer {
		return persistedManifest{}, fmt.Errorf("%w: unsupported manifest version %d", ErrCorruptSegment, m.Version)
	}
	if m.RecordingID != "" && m.RecordingID != recordingID {
		return persistedManifest{}, fmt.Errorf("%w: manifest recording_id mismatch", ErrCorruptSegment)
	}
	m.Version = storeFormatVer
	m.RecordingID = recordingID
	return m, nil
}

func writeRootTempFile(root *os.Root, name string, data []byte, perm os.FileMode) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(name)
	}
	if err := f.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if len(data) > 0 {
		if _, err := f.Write(data); err != nil {
			cleanup()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(name)
		return err
	}
	return nil
}

func cleanupSegmentsOnly(root *os.Root, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var firstErr error
	for _, e := range entries {
		name := e.Name()
		if name == videoFileName || name == deletedMarker {
			continue
		}
		if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	if err := syncDir(dir); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func isSafeSegmentFileName(name string) bool {
	if len(name) < 5 || len(name) > 64 {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	return strings.HasPrefix(name, "seg-") && strings.HasSuffix(name, ".sbxr")
}

func ensurePrivateDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("recording directory %q must be a real non-symlink directory", filepath.Base(dir))
		}
		return os.Chmod(dir, 0o700)
	}
	return os.MkdirAll(dir, 0o700)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if len(data) > 0 {
		if _, err := tmp.Write(data); err != nil {
			cleanup()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	return errors.Join(syncErr, closeErr)
}

func cloneRecord(r Record) Record {
	cp := r
	if r.MediaStart.StartedAt != nil {
		t := *r.MediaStart.StartedAt
		cp.MediaStart.StartedAt = &t
	}
	if r.FinalizedAt != nil {
		t := *r.FinalizedAt
		cp.FinalizedAt = &t
	}
	if r.Media != nil {
		m := *r.Media
		cp.Media = &m
	}
	return cp
}
