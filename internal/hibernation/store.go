package hibernation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/internal/multitenant"
)

const (
	persistedHibernationFormatVersion = 1
	maxPersistedHibernationBytes      = 16 << 20 // 16 MiB strict ceiling
)

var (
	// ErrStoreCorrupted indicates the persisted hibernation state failed
	// integrity, permission, ownership, link, symlink, or schema validation.
	ErrStoreCorrupted = errors.New("hibernation state store corrupted or unsafe")
	// ErrInvalidConfig indicates an invalid configuration path or parameter.
	ErrInvalidConfig = errors.New("invalid hibernation configuration")
	// ErrGenerationOverflow indicates a generation or fence counter reached uint64 max.
	ErrGenerationOverflow = errors.New("hibernation generation or fence overflow")
)

// RecordLister is an optional StateStore extension used by startup crash
// recovery and sanitized aggregate summaries.
type RecordLister interface {
	List(ctx context.Context) ([]WorkspaceRecord, error)
}

// RecordDeleter is an optional StateStore extension used to remove hibernation
// metadata after verifiable compliance erasure completes.
type RecordDeleter interface {
	Delete(ctx context.Context, storagePrefix string) error
}

// HealthReporter is an optional StateStore extension exposing store durability health.
type HealthReporter interface {
	Healthy() bool
}

type persistedHibernationState struct {
	Version   int               `json:"version"`
	MaxFence  uint64            `json:"max_fence"`
	UpdatedAt time.Time         `json:"updated_at"`
	Records   []WorkspaceRecord `json:"records"`
}

// FileStateStore persists hibernation WorkspaceRecords atomically to a single
// mode-0600 JSON file guarded by an exclusive non-blocking cross-process flock,
// O_NOFOLLOW + uid/nlink verification, temp-file fsync, atomic rename, and
// checked parent-directory fsync (ADR 0062).
type FileStateStore struct {
	mu       sync.Mutex
	path     string
	lockPath string
	lockFile *os.File
	records  map[string]WorkspaceRecord
	maxFence uint64
	healthy  bool
	broken   bool
	closed   bool
}

// OpenFileStateStore validates path, acquires an exclusive cross-process lock
// on <path>.lock, loads and validates any existing persisted records, and
// returns a crash-safe FileStateStore.
func OpenFileStateStore(path string) (*FileStateStore, error) {
	clean := strings.TrimSpace(path)
	if clean == "" || clean != path || !filepath.IsAbs(clean) || filepath.Clean(clean) != clean || clean == "/" {
		return nil, fmt.Errorf("%w: hibernation state file must be a clean non-root absolute path", ErrInvalidConfig)
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create hibernation store directory: %w", err)
	}
	lockPath := clean + ".lock"
	lf, err := acquireExclusiveLockFile(lockPath)
	if err != nil {
		return nil, err
	}
	s := &FileStateStore{
		path:     clean,
		lockPath: lockPath,
		lockFile: lf,
		records:  make(map[string]WorkspaceRecord),
		healthy:  true,
	}
	if err := s.loadLocked(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func acquireExclusiveLockFile(lockPath string) (*os.File, error) {
	if linfo, err := os.Lstat(lockPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: lock file must be a regular non-symlink file", ErrStoreCorrupted)
		}
		if err := verifyFileOwnershipAndLinks(linfo); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: stat lock file: %v", ErrStoreCorrupted, err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: open lock file: %v", ErrStoreCorrupted, err)
	}
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: lock file failed regular/0600 verification", ErrStoreCorrupted)
	}
	if err := verifyFileOwnershipAndLinks(finfo); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: hibernation store lock already held by another writer: %v", ErrLockBusy, err)
	}
	return f, nil
}

func verifyFileOwnershipAndLinks(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if st.Nlink != 1 {
		return fmt.Errorf("%w: file must have exact link count 1 (nlink=%d)", ErrStoreCorrupted, st.Nlink)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: file owner uid=%d does not match effective uid=%d", ErrStoreCorrupted, st.Uid, os.Geteuid())
	}
	return nil
}

func (s *FileStateStore) verifyLockHandleLocked() error {
	if s.lockFile == nil {
		return fmt.Errorf("%w: hibernation lock handle missing", ErrStoreCorrupted)
	}
	finfo, err := s.lockFile.Stat()
	if err != nil {
		return fmt.Errorf("%w: fstat lock handle: %v", ErrStoreCorrupted, err)
	}
	linfo, err := os.Lstat(s.lockPath)
	if err != nil {
		return fmt.Errorf("%w: lstat lock file: %v", ErrStoreCorrupted, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 || !os.SameFile(linfo, finfo) {
		return fmt.Errorf("%w: lock file replaced or corrupted on disk", ErrStoreCorrupted)
	}
	return verifyFileOwnershipAndLinks(finfo)
}

func isValidState(st State) bool {
	switch st {
	case StateReady, StateHibernating, StateSnapshotVerified, StateHibernated, StateHydrating, StateHibernateFailed, StateRecoveryRequired:
		return true
	default:
		return false
	}
}

func validatePersistedRecord(rec WorkspaceRecord) error {
	expectedPrefix, err := multitenant.WorkspaceStoragePrefix(rec.TenantID, rec.WorkspaceID)
	if err != nil {
		return fmt.Errorf("invalid tenant/workspace identifiers: %w", err)
	}
	if rec.StoragePrefix != expectedPrefix {
		return fmt.Errorf("storage_prefix %q does not match %q", rec.StoragePrefix, expectedPrefix)
	}
	if rec.Generation == 0 {
		return errors.New("generation must be positive")
	}
	if !isValidState(rec.State) {
		return fmt.Errorf("invalid state %q", rec.State)
	}
	if rec.LastSnapshot != nil {
		if err := rec.LastSnapshot.Validate(expectedPrefix); err != nil {
			return fmt.Errorf("invalid last_snapshot: %w", err)
		}
	}
	if rec.ActiveSnapshot != nil {
		if err := rec.ActiveSnapshot.Validate(expectedPrefix); err != nil {
			return fmt.Errorf("invalid active_snapshot: %w", err)
		}
	}
	if rec.State == StateSnapshotVerified && rec.ActiveSnapshot == nil {
		return errors.New("SNAPSHOT_VERIFIED record missing active_snapshot")
	}
	for i, sp := range rec.SlotSpecs {
		if strings.TrimSpace(sp.CapabilityID) == "" {
			return fmt.Errorf("slot_specs[%d] missing capability_id", i)
		}
		if sp.AccessMode != "view" && sp.AccessMode != "control" {
			return fmt.Errorf("slot_specs[%d] invalid access_mode %q (must be view or control)", i, sp.AccessMode)
		}
	}
	return nil
}

func (s *FileStateStore) loadLocked() error {
	linfo, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("%w: stat hibernation file: %v", ErrStoreCorrupted, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return fmt.Errorf("%w: hibernation file must be a regular non-symlink file", ErrStoreCorrupted)
	}
	if linfo.Mode().Perm() != 0o600 {
		return fmt.Errorf("%w: hibernation file must have mode 0600, got %04o", ErrStoreCorrupted, linfo.Mode().Perm())
	}
	if err := verifyFileOwnershipAndLinks(linfo); err != nil {
		return err
	}

	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%w: open hibernation file: %v", ErrStoreCorrupted, err)
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%w: fstat hibernation file: %v", ErrStoreCorrupted, err)
	}
	if !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 || !os.SameFile(linfo, finfo) {
		return fmt.Errorf("%w: hibernation file failed post-open regular/0600/same-file verification", ErrStoreCorrupted)
	}
	if err := verifyFileOwnershipAndLinks(finfo); err != nil {
		return err
	}
	if finfo.Size() > maxPersistedHibernationBytes {
		return fmt.Errorf("%w: hibernation file exceeds %d byte ceiling", ErrStoreCorrupted, maxPersistedHibernationBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPersistedHibernationBytes+1))
	if err != nil {
		return fmt.Errorf("%w: read hibernation file: %v", ErrStoreCorrupted, err)
	}
	if len(raw) > maxPersistedHibernationBytes {
		return fmt.Errorf("%w: hibernation file exceeds %d byte ceiling", ErrStoreCorrupted, maxPersistedHibernationBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("%w: hibernation file is empty", ErrStoreCorrupted)
	}

	var st persistedHibernationState
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return fmt.Errorf("%w: decode hibernation JSON: %v", ErrStoreCorrupted, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: unexpected trailing data in hibernation file", ErrStoreCorrupted)
	}
	if st.Version != persistedHibernationFormatVersion {
		return fmt.Errorf("%w: unsupported hibernation file version %d", ErrStoreCorrupted, st.Version)
	}

	maxFence := st.MaxFence
	recs := make(map[string]WorkspaceRecord, len(st.Records))
	for i, r := range st.Records {
		if err := validatePersistedRecord(r); err != nil {
			return fmt.Errorf("%w: record[%d]: %v", ErrStoreCorrupted, i, err)
		}
		if _, dup := recs[r.StoragePrefix]; dup {
			return fmt.Errorf("%w: duplicate storage_prefix %q", ErrStoreCorrupted, r.StoragePrefix)
		}
		if r.LastFence > maxFence {
			maxFence = r.LastFence
		}
		recs[r.StoragePrefix] = cloneRecord(r)
	}
	s.records = recs
	s.maxFence = maxFence
	return nil
}

// MaxFence returns the highest monotonic lease fence token observed across all
// persisted transitions (used to seed single-host lease lockers on restart).
func (s *FileStateStore) MaxFence() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxFence
}

// Healthy reports whether the last durable persistence operation succeeded.
func (s *FileStateStore) Healthy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.healthy && !s.broken && !s.closed
}

func (s *FileStateStore) Get(ctx context.Context, storagePrefix string) (WorkspaceRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return WorkspaceRecord{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return WorkspaceRecord{}, false, fmt.Errorf("%w: store is closed", ErrStoreCorrupted)
	}
	rec, ok := s.records[storagePrefix]
	if !ok {
		return WorkspaceRecord{}, false, nil
	}
	return cloneRecord(rec), true, nil
}

func (s *FileStateStore) List(ctx context.Context) ([]WorkspaceRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, fmt.Errorf("%w: store is closed", ErrStoreCorrupted)
	}
	out := make([]WorkspaceRecord, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, cloneRecord(r))
	}
	slices.SortFunc(out, func(a, b WorkspaceRecord) int {
		return strings.Compare(a.StoragePrefix, b.StoragePrefix)
	})
	return out, nil
}

func (s *FileStateStore) PutIfAbsent(ctx context.Context, rec WorkspaceRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePersistedRecord(rec); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTransition, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.broken {
		return fmt.Errorf("%w: store is closed or faulted", ErrStoreCorrupted)
	}
	if _, exists := s.records[rec.StoragePrefix]; exists {
		return ErrStaleGeneration
	}
	nextRecords := cloneRecordMap(s.records)
	nextRecords[rec.StoragePrefix] = cloneRecord(rec)
	nextMaxFence := max(s.maxFence, rec.LastFence)
	renamed, err := s.persistLocked(nextRecords, nextMaxFence)
	if err != nil {
		if renamed {
			// M1: Rename succeeded before dir sync failed; preserve visible state and poison fail-closed.
			s.records = nextRecords
			s.maxFence = nextMaxFence
			s.broken = true
		}
		s.healthy = false
		return err
	}
	s.records = nextRecords
	s.maxFence = nextMaxFence
	s.healthy = true
	return nil
}

func (s *FileStateStore) CompareAndSwap(ctx context.Context, storagePrefix string, expectedGen, fence uint64, next WorkspaceRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.broken {
		return fmt.Errorf("%w: store is closed or faulted", ErrStoreCorrupted)
	}
	cur, ok := s.records[storagePrefix]
	if !ok {
		return ErrWorkspaceMissing
	}
	if fence == 0 || fence < cur.LastFence {
		return ErrFenceExpired
	}
	if cur.Generation != expectedGen {
		return ErrStaleGeneration
	}
	// M6: Enforce immutable record identity and strict monotonic generation progression.
	if next.StoragePrefix != storagePrefix || next.TenantID != cur.TenantID || next.WorkspaceID != cur.WorkspaceID {
		return fmt.Errorf("%w: CAS record identity mismatch", ErrInvalidTransition)
	}
	if next.Generation != cur.Generation+1 {
		return fmt.Errorf("%w: CAS generation must advance from %d to %d, got %d", ErrInvalidTransition, cur.Generation, cur.Generation+1, next.Generation)
	}
	next.LastFence = fence
	if err := validatePersistedRecord(next); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTransition, err)
	}
	nextRecords := cloneRecordMap(s.records)
	nextRecords[storagePrefix] = cloneRecord(next)
	nextMaxFence := max(s.maxFence, fence)
	renamed, err := s.persistLocked(nextRecords, nextMaxFence)
	if err != nil {
		if renamed {
			s.records = nextRecords
			s.maxFence = nextMaxFence
			s.broken = true
		}
		s.healthy = false
		return err
	}
	s.records = nextRecords
	s.maxFence = nextMaxFence
	s.healthy = true
	return nil
}

// Delete removes storagePrefix from durable state (e.g., after compliance erasure).
func (s *FileStateStore) Delete(ctx context.Context, storagePrefix string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.broken {
		return fmt.Errorf("%w: store is closed or faulted", ErrStoreCorrupted)
	}
	if _, ok := s.records[storagePrefix]; !ok {
		return nil
	}
	nextRecords := cloneRecordMap(s.records)
	delete(nextRecords, storagePrefix)
	renamed, err := s.persistLocked(nextRecords, s.maxFence)
	if err != nil {
		if renamed {
			s.records = nextRecords
			s.broken = true
		}
		s.healthy = false
		return err
	}
	s.records = nextRecords
	s.healthy = true
	return nil
}

func (s *FileStateStore) persistLocked(records map[string]WorkspaceRecord, maxFence uint64) (renamed bool, err error) {
	if err := s.verifyLockHandleLocked(); err != nil {
		s.broken = true
		return false, err
	}
	if linfo, err := os.Lstat(s.path); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return false, fmt.Errorf("%w: hibernation target path is not a regular non-symlink file", ErrStoreCorrupted)
		}
		if linfo.Mode().Perm() != 0o600 {
			return false, fmt.Errorf("%w: hibernation target path must have mode 0600, got %04o", ErrStoreCorrupted, linfo.Mode().Perm())
		}
		if err := verifyFileOwnershipAndLinks(linfo); err != nil {
			return false, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("stat hibernation target: %w", err)
	}

	list := make([]WorkspaceRecord, 0, len(records))
	for _, r := range records {
		list = append(list, cloneRecord(r))
	}
	slices.SortFunc(list, func(a, b WorkspaceRecord) int {
		return strings.Compare(a.StoragePrefix, b.StoragePrefix)
	})
	payload := persistedHibernationState{
		Version:   persistedHibernationFormatVersion,
		MaxFence:  maxFence,
		UpdatedAt: time.Now().UTC(),
		Records:   list,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Errorf("marshal hibernation state: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxPersistedHibernationBytes {
		return false, fmt.Errorf("%w: serialized hibernation state exceeds %d byte ceiling", ErrStoreCorrupted, maxPersistedHibernationBytes)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return false, fmt.Errorf("random tmp suffix: %w", err)
	}
	dir := filepath.Dir(s.path)
	tmpPath := filepath.Join(dir, "."+filepath.Base(s.path)+".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return false, fmt.Errorf("create hibernation tmp file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		return false, fmt.Errorf("write hibernation tmp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return false, fmt.Errorf("sync hibernation tmp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("close hibernation tmp file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return false, fmt.Errorf("atomic rename hibernation state: %w", err)
	}
	cleanupTmp = false

	df, dErr := os.Open(dir)
	if dErr != nil {
		return true, fmt.Errorf("open hibernation dir for sync: %w", dErr)
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil || closeErr != nil {
		return true, fmt.Errorf("sync hibernation dir: %w", errors.Join(syncErr, closeErr))
	}
	return true, nil
}

// Close releases the exclusive cross-process lock and closes the store.
func (s *FileStateStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.lockFile != nil {
		lf := s.lockFile
		s.lockFile = nil
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		return lf.Close()
	}
	return nil
}

func cloneRecordMap(src map[string]WorkspaceRecord) map[string]WorkspaceRecord {
	dst := make(map[string]WorkspaceRecord, len(src)+1)
	for k, v := range src {
		dst[k] = cloneRecord(v)
	}
	return dst
}
