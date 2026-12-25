package quota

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
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	persistedQuotaFormatVersion = 1
	maxPersistedQuotaBytes      = 16 << 20 // 16 MiB strict ceiling
)

var (
	// ErrRevisionConflict indicates an optimistic persistence write conflicted
	// with a newer revision committed by another writer or process, or another
	// process already holds the exclusive FileStore lock.
	ErrRevisionConflict = errors.New("quota store revision or writer lock conflict")
	// ErrStoreCorrupted indicates the persisted quota state failed integrity,
	// permission, ownership, hardlink, symlink, or schema validation.
	ErrStoreCorrupted = errors.New("quota store state corrupted or unsafe")
)

// PersistedState is the versioned, revision-fenced durable representation of a
// four-tier quota ledger.
type PersistedState struct {
	Version      int           `json:"version"`
	Revision     uint64        `json:"revision"`
	UpdatedAt    time.Time     `json:"updated_at"`
	Reservations []Reservation `json:"reservations"`
}

// Store is the focused persistence port for quota.Ledger. Solo deployments use
// FileStore (atomic mode-0600 JSON with exclusive flock), while Enterprise
// multi-node deployments plug in a transactional PostgreSQL/Valkey Store
// without changing Ledger.
type Store interface {
	Load(ctx context.Context) (PersistedState, error)
	Save(ctx context.Context, expectedRevision uint64, next PersistedState) error
	Close() error
}

// FileStore persists PersistedState atomically to a single mode-0600 file
// using an exclusive cross-process flock, O_NOFOLLOW + owner + nlink==1
// verification, temp-file fsync, atomic rename + directory fsync, and
// optimistic revision checking (H4, M4).
type FileStore struct {
	mu       sync.Mutex
	path     string
	lockFile *os.File
	revision uint64
	closed   bool
	broken   bool
}

// OpenFileStore validates path, acquires an exclusive non-blocking cross-process
// lock on <path>.lock, and returns a durable FileStore.
func OpenFileStore(path string) (*FileStore, error) {
	clean := strings.TrimSpace(path)
	if clean == "" || clean != path || !filepath.IsAbs(clean) || filepath.Clean(clean) != clean || clean == "/" {
		return nil, fmt.Errorf("%w: quota state file must be a clean non-root absolute path", ErrInvalidQuota)
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create quota store directory: %w", err)
	}
	lockPath := clean + ".lock"
	lf, err := acquireExclusiveLockFile(lockPath)
	if err != nil {
		return nil, err
	}
	return &FileStore{path: clean, lockFile: lf}, nil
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
		return nil, fmt.Errorf("%w: quota store lock already held by another writer: %v", ErrRevisionConflict, err)
	}
	return f, nil
}

func verifyFileOwnershipAndLinks(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if st.Nlink > 1 {
		return fmt.Errorf("%w: file must not have multiple hard links (nlink=%d)", ErrStoreCorrupted, st.Nlink)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: file owner uid=%d does not match effective uid=%d", ErrStoreCorrupted, st.Uid, os.Geteuid())
	}
	return nil
}

// Load reads and strictly validates persisted quota state from disk.
// A missing file returns an empty revision-0 PersistedState cleanly.
func (s *FileStore) Load(ctx context.Context) (PersistedState, error) {
	if err := ctx.Err(); err != nil {
		return PersistedState{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return PersistedState{}, fmt.Errorf("%w: store is closed", ErrStoreCorrupted)
	}
	if s.broken {
		return PersistedState{}, fmt.Errorf("%w: store is faulted; reopen required", ErrStoreCorrupted)
	}

	linfo, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.revision = 0
			return PersistedState{Version: persistedQuotaFormatVersion, Revision: 0}, nil
		}
		return PersistedState{}, fmt.Errorf("%w: stat quota file: %v", ErrStoreCorrupted, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return PersistedState{}, fmt.Errorf("%w: quota file must be a regular non-symlink file", ErrStoreCorrupted)
	}
	if linfo.Mode().Perm() != 0o600 {
		return PersistedState{}, fmt.Errorf("%w: quota file must have mode 0600, got %04o", ErrStoreCorrupted, linfo.Mode().Perm())
	}
	if err := verifyFileOwnershipAndLinks(linfo); err != nil {
		return PersistedState{}, err
	}

	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return PersistedState{}, fmt.Errorf("%w: open quota file: %v", ErrStoreCorrupted, err)
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return PersistedState{}, fmt.Errorf("%w: fstat quota file: %v", ErrStoreCorrupted, err)
	}
	if !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 || !os.SameFile(linfo, finfo) {
		return PersistedState{}, fmt.Errorf("%w: quota file failed post-open regular/0600/same-file verification", ErrStoreCorrupted)
	}
	if err := verifyFileOwnershipAndLinks(finfo); err != nil {
		return PersistedState{}, err
	}
	if finfo.Size() > maxPersistedQuotaBytes {
		return PersistedState{}, fmt.Errorf("%w: quota file exceeds %d byte ceiling", ErrStoreCorrupted, maxPersistedQuotaBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPersistedQuotaBytes+1))
	if err != nil {
		return PersistedState{}, fmt.Errorf("%w: read quota file: %v", ErrStoreCorrupted, err)
	}
	if len(raw) > maxPersistedQuotaBytes {
		return PersistedState{}, fmt.Errorf("%w: quota file exceeds %d byte ceiling", ErrStoreCorrupted, maxPersistedQuotaBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return PersistedState{}, fmt.Errorf("%w: quota file is empty", ErrStoreCorrupted)
	}

	var st PersistedState
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return PersistedState{}, fmt.Errorf("%w: decode quota JSON: %v", ErrStoreCorrupted, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return PersistedState{}, fmt.Errorf("%w: unexpected trailing data in quota file", ErrStoreCorrupted)
	}
	if st.Version != persistedQuotaFormatVersion {
		return PersistedState{}, fmt.Errorf("%w: unsupported quota file version %d", ErrStoreCorrupted, st.Version)
	}
	seenIDs := make(map[string]struct{}, len(st.Reservations))
	for i, r := range st.Reservations {
		if r.ReservationID == "" || r.TenantID == "" || r.PrincipalID == "" || r.WorkspaceID == "" {
			return PersistedState{}, fmt.Errorf("%w: reservation[%d] missing required identifiers", ErrStoreCorrupted, i)
		}
		if _, dup := seenIDs[r.ReservationID]; dup {
			return PersistedState{}, fmt.Errorf("%w: duplicate reservation_id %q", ErrStoreCorrupted, r.ReservationID)
		}
		seenIDs[r.ReservationID] = struct{}{}
		if err := r.Delta.validate(); err != nil {
			return PersistedState{}, fmt.Errorf("%w: reservation[%d]: %v", ErrStoreCorrupted, i, err)
		}
		if r.State != StateReserved && r.State != StateCommitted && r.State != StateReleased {
			return PersistedState{}, fmt.Errorf("%w: reservation[%d] invalid state %q", ErrStoreCorrupted, i, r.State)
		}
	}

	s.revision = st.Revision
	return st, nil
}

// Save atomically persists next when s.revision matches expectedRevision.
func (s *FileStore) Save(ctx context.Context, expectedRevision uint64, next PersistedState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("%w: store is closed", ErrStoreCorrupted)
	}
	if s.broken {
		return fmt.Errorf("%w: store is faulted; reopen required", ErrStoreCorrupted)
	}
	if s.revision != expectedRevision {
		return fmt.Errorf("%w: expected=%d actual=%d", ErrRevisionConflict, expectedRevision, s.revision)
	}
	if next.Revision != expectedRevision+1 {
		return fmt.Errorf("%w: next revision %d must equal expected+1 (%d)", ErrInvalidQuota, next.Revision, expectedRevision+1)
	}
	next.Version = persistedQuotaFormatVersion

	// Reject target symlink/hardlink/non-0600/foreign-owner before renaming over it (M4).
	if linfo, err := os.Lstat(s.path); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return fmt.Errorf("%w: quota target path is not a regular non-symlink file", ErrStoreCorrupted)
		}
		if linfo.Mode().Perm() != 0o600 {
			return fmt.Errorf("%w: quota target path must have mode 0600, got %04o", ErrStoreCorrupted, linfo.Mode().Perm())
		}
		if err := verifyFileOwnershipAndLinks(linfo); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat quota target: %w", err)
	}

	encoded, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("marshal quota state: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxPersistedQuotaBytes {
		return fmt.Errorf("%w: serialized quota state exceeds %d byte ceiling", ErrInvalidQuota, maxPersistedQuotaBytes)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("random tmp suffix: %w", err)
	}
	dir := filepath.Dir(s.path)
	tmpPath := filepath.Join(dir, "."+filepath.Base(s.path)+".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create quota tmp file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		return fmt.Errorf("write quota tmp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync quota tmp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close quota tmp file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("atomic rename quota state: %w", err)
	}
	cleanupTmp = false
	s.revision = next.Revision

	// Enforce directory sync error checking for power-loss durability (M4).
	// Because the file has already been atomically renamed on disk, any
	// post-rename directory sync failure must poison this FileStore instance
	// so callers fail closed until reopened.
	df, dErr := os.Open(dir)
	if dErr != nil {
		s.broken = true
		return fmt.Errorf("open quota dir for sync: %w", dErr)
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		s.broken = true
		return fmt.Errorf("sync quota dir: %w", syncErr)
	}
	if closeErr != nil {
		s.broken = true
		return fmt.Errorf("close quota dir: %w", closeErr)
	}

	return nil
}

// Close releases the exclusive cross-process lock and closes the FileStore.
func (s *FileStore) Close() error {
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
