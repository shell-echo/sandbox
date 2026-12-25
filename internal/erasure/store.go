package erasure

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
)

const (
	persistedErasureFormatVersion = 1
	maxPersistedErasureBytes      = 16 << 20 // 16 MiB strict ceiling for state records
	erasureReceiptWALMagic        = "sandbox-erasure-receipts/v1"
	maxErasureReceiptWALBytes     = 32 << 20 // 32 MiB strict ceiling on write & replay
)

var (
	// ErrStoreCorrupted indicates persisted erasure state or receipts failed
	// integrity, permission, ownership, link, symlink, or schema validation.
	ErrStoreCorrupted = errors.New("erasure store corrupted or unsafe")
	// ErrInvalidConfig indicates an invalid store path or configuration option.
	ErrInvalidConfig = errors.New("invalid erasure configuration")
	// ErrStoreLocked indicates another process already holds the exclusive store lock.
	ErrStoreLocked = errors.New("erasure store lock already held by another writer")
	// ErrKMSUnavailable indicates a workspace required KMS DEK shredding but no
	// KMSKeyShredder is configured.
	ErrKMSUnavailable = errors.New("KMS key shredder is required when kms_key_id is specified")
	// ErrReceiptInvalid indicates an erasure receipt failed cryptographic or
	// structural verification.
	ErrReceiptInvalid = errors.New("erasure receipt failed verification")
	// ErrStaleGeneration indicates compute termination was fenced against a
	// different workspace generation.
	ErrStaleGeneration = errors.New("workspace generation superseded; refusing cross-generation compute termination")
)

// RecordStore persists in-progress and recently completed erasure Records so
// crashes never lose progress or compliance receipts (ADR 0062).
type RecordStore interface {
	LoadAll(ctx context.Context) ([]Record, error)
	SaveAll(ctx context.Context, records []Record) error
	Healthy() bool
	Close() error
}

type persistedErasureState struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	Records   []Record  `json:"records"`
}

// FileRecordStore persists erasure Records atomically to a mode-0600 file
// guarded by an exclusive non-blocking cross-process flock, O_NOFOLLOW,
// owner/nlink verification, temp-file fsync, atomic rename, and checked
// parent-directory fsync.
type FileRecordStore struct {
	mu       sync.Mutex
	path     string
	lockPath string
	lockFile *os.File
	healthy  bool
	broken   bool
	closed   bool
}

// OpenFileRecordStore validates path, acquires <path>.lock exclusively, and
// returns a crash-safe FileRecordStore.
func OpenFileRecordStore(path string) (*FileRecordStore, error) {
	clean, err := validateCleanAbsPath(path, "erasure state file")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("create erasure store directory: %w", err)
	}
	if linfo, err := os.Lstat(clean); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: erasure file must be a regular non-symlink file", ErrStoreCorrupted)
		}
		if linfo.Mode().Perm() != 0o600 {
			return nil, fmt.Errorf("%w: erasure file must have mode 0600, got %04o", ErrStoreCorrupted, linfo.Mode().Perm())
		}
		if err := verifyFileOwnershipAndLinks(linfo); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: stat erasure file: %v", ErrStoreCorrupted, err)
	}
	lockPath := clean + ".lock"
	lf, err := acquireExclusiveLockFile(lockPath)
	if err != nil {
		return nil, err
	}
	return &FileRecordStore{
		path:     clean,
		lockPath: lockPath,
		lockFile: lf,
		healthy:  true,
	}, nil
}

func validateCleanAbsPath(path, label string) (string, error) {
	clean := strings.TrimSpace(path)
	if clean == "" || clean != path || !filepath.IsAbs(clean) || filepath.Clean(clean) != clean || clean == "/" {
		return "", fmt.Errorf("%w: %s must be a clean non-root absolute path", ErrInvalidConfig, label)
	}
	return clean, nil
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
		return nil, fmt.Errorf("%w: %v", ErrStoreLocked, err)
	}
	return f, nil
}

func releaseExclusiveLockFile(f *os.File) error {
	if f == nil {
		return nil
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return f.Close()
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

func verifyOpenHandleMatchesPath(f *os.File, path string) (os.FileInfo, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: file handle missing", ErrStoreCorrupted)
	}
	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: fstat handle: %v", ErrStoreCorrupted, err)
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: lstat path: %v", ErrStoreCorrupted, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: file replaced or permissions altered on disk", ErrStoreCorrupted)
	}
	if err := verifyFileOwnershipAndLinks(finfo); err != nil {
		return nil, err
	}
	return finfo, nil
}

func syncDirectory(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir for sync: %w", err)
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil || closeErr != nil {
		return fmt.Errorf("sync dir: %w", errors.Join(syncErr, closeErr))
	}
	return nil
}

func isValidState(st State) bool {
	switch st {
	case StateDeleting, StateComputeStopped, StateVolumesRemoved, StateSnapshotsPurged, StateKMSKeyShredded, StateErased:
		return true
	default:
		return false
	}
}

// ValidateReceiptForRecord verifies both cryptographic integrity of rcpt AND
// strict identity cross-binding against rec (TenantID, WorkspaceID,
// WorkspaceGeneration, StoragePrefix, deterministic ReceiptID, and KMS proof).
func ValidateReceiptForRecord(rec Record, rcpt Receipt) error {
	if err := VerifyReceipt(rcpt); err != nil {
		return err
	}
	if rcpt.TenantID != rec.Target.TenantID ||
		rcpt.WorkspaceID != rec.Target.WorkspaceID ||
		rcpt.WorkspaceGeneration != rec.Target.WorkspaceGeneration ||
		rcpt.StoragePrefix != rec.StoragePrefix {
		return fmt.Errorf("%w: receipt identity does not match erasure record", ErrReceiptInvalid)
	}
	expectedID := fmt.Sprintf("erase_%s_%d", shortHash(rec.StoragePrefix), rec.Target.WorkspaceGeneration)
	if rcpt.ReceiptID != expectedID {
		return fmt.Errorf("%w: receipt_id %q does not match expected %q", ErrReceiptInvalid, rcpt.ReceiptID, expectedID)
	}
	if strings.TrimSpace(rec.Target.KMSKeyID) != "" && !rcpt.KMSShredded {
		return fmt.Errorf("%w: receipt lacks kms_shredded proof for KMS-protected target", ErrReceiptInvalid)
	}
	return nil
}

func validatePersistedRecord(rec Record) error {
	prefix, err := rec.Target.Validate()
	if err != nil {
		return err
	}
	if rec.StoragePrefix != prefix {
		return fmt.Errorf("storage_prefix %q does not match %q", rec.StoragePrefix, prefix)
	}
	if !isValidState(rec.State) {
		return fmt.Errorf("invalid erasure state %q", rec.State)
	}
	if rec.VolumesRemoved < 0 || rec.SnapshotsRemoved < 0 {
		return errors.New("negative removed counts")
	}
	if rec.State == StateErased {
		if rec.Receipt == nil {
			return errors.New("ERASED record missing compliance receipt")
		}
		if err := ValidateReceiptForRecord(rec, *rec.Receipt); err != nil {
			return fmt.Errorf("invalid receipt on ERASED record: %w", err)
		}
		// H3: If original target required KMS shredding, ERASED record MUST carry positive shredding proof.
		if strings.TrimSpace(rec.Target.KMSKeyID) != "" && (!rec.KMSShredded || !rec.Receipt.KMSShredded) {
			return errors.New("ERASED record required KMS shredding but lacks positive kms_shredded proof")
		}
	} else if rec.Receipt != nil {
		if err := ValidateReceiptForRecord(rec, *rec.Receipt); err != nil {
			return fmt.Errorf("invalid receipt: %w", err)
		}
	}
	if rec.PendingReceipt != nil {
		if err := ValidateReceiptForRecord(rec, *rec.PendingReceipt); err != nil {
			return fmt.Errorf("invalid pending_receipt: %w", err)
		}
	}
	return nil
}

func (s *FileRecordStore) LoadAll(ctx context.Context) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, fmt.Errorf("%w: store is closed", ErrStoreCorrupted)
	}

	linfo, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: stat erasure file: %v", ErrStoreCorrupted, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: erasure file must be a regular non-symlink file", ErrStoreCorrupted)
	}
	if linfo.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("%w: erasure file must have mode 0600, got %04o", ErrStoreCorrupted, linfo.Mode().Perm())
	}
	if err := verifyFileOwnershipAndLinks(linfo); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open erasure file: %v", ErrStoreCorrupted, err)
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: fstat erasure file: %v", ErrStoreCorrupted, err)
	}
	if !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: erasure file failed regular/0600/same-file verification", ErrStoreCorrupted)
	}
	if err := verifyFileOwnershipAndLinks(finfo); err != nil {
		return nil, err
	}
	if finfo.Size() > maxPersistedErasureBytes {
		return nil, fmt.Errorf("%w: erasure file exceeds %d byte ceiling", ErrStoreCorrupted, maxPersistedErasureBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPersistedErasureBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read erasure file: %v", ErrStoreCorrupted, err)
	}
	if len(raw) > maxPersistedErasureBytes {
		return nil, fmt.Errorf("%w: erasure file exceeds %d byte ceiling", ErrStoreCorrupted, maxPersistedErasureBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: erasure file is empty", ErrStoreCorrupted)
	}

	var st persistedErasureState
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("%w: decode erasure JSON: %v", ErrStoreCorrupted, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing data in erasure file", ErrStoreCorrupted)
	}
	if st.Version != persistedErasureFormatVersion {
		return nil, fmt.Errorf("%w: unsupported erasure file version %d", ErrStoreCorrupted, st.Version)
	}

	seen := make(map[string]struct{}, len(st.Records))
	out := make([]Record, 0, len(st.Records))
	for i, r := range st.Records {
		if err := validatePersistedRecord(r); err != nil {
			return nil, fmt.Errorf("%w: record[%d]: %v", ErrStoreCorrupted, i, err)
		}
		k := recordKey(r.StoragePrefix, r.Target.WorkspaceGeneration)
		if _, dup := seen[k]; dup {
			return nil, fmt.Errorf("%w: duplicate erasure key %q", ErrStoreCorrupted, k)
		}
		seen[k] = struct{}{}
		out = append(out, cloneRecord(r))
	}
	return out, nil
}

func (s *FileRecordStore) SaveAll(ctx context.Context, records []Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.broken {
		return fmt.Errorf("%w: store is closed or faulted", ErrStoreCorrupted)
	}
	if _, err := verifyOpenHandleMatchesPath(s.lockFile, s.lockPath); err != nil {
		s.broken = true
		s.healthy = false
		return err
	}

	if linfo, err := os.Lstat(s.path); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			s.healthy = false
			return fmt.Errorf("%w: erasure target path is not a regular non-symlink file", ErrStoreCorrupted)
		}
		if linfo.Mode().Perm() != 0o600 {
			s.healthy = false
			return fmt.Errorf("%w: erasure target path must have mode 0600, got %04o", ErrStoreCorrupted, linfo.Mode().Perm())
		}
		if err := verifyFileOwnershipAndLinks(linfo); err != nil {
			s.healthy = false
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		s.healthy = false
		return fmt.Errorf("stat erasure target: %w", err)
	}

	sorted := make([]Record, 0, len(records))
	for _, r := range records {
		sorted = append(sorted, cloneRecord(r))
	}
	slices.SortFunc(sorted, func(a, b Record) int {
		return strings.Compare(
			recordKey(a.StoragePrefix, a.Target.WorkspaceGeneration),
			recordKey(b.StoragePrefix, b.Target.WorkspaceGeneration),
		)
	})

	encoded, err := json.Marshal(persistedErasureState{
		Version:   persistedErasureFormatVersion,
		UpdatedAt: time.Now().UTC(),
		Records:   sorted,
	})
	if err != nil {
		s.healthy = false
		return fmt.Errorf("marshal erasure state: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxPersistedErasureBytes {
		s.healthy = false
		return fmt.Errorf("%w: serialized erasure state exceeds %d byte ceiling", ErrStoreCorrupted, maxPersistedErasureBytes)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		s.healthy = false
		return err
	}
	dir := filepath.Dir(s.path)
	tmpPath := filepath.Join(dir, "."+filepath.Base(s.path)+".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		s.healthy = false
		return fmt.Errorf("create erasure tmp file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		s.healthy = false
		return fmt.Errorf("write erasure tmp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		s.healthy = false
		return fmt.Errorf("sync erasure tmp file: %w", err)
	}
	if err := f.Close(); err != nil {
		s.healthy = false
		return fmt.Errorf("close erasure tmp file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		s.healthy = false
		return fmt.Errorf("atomic rename erasure state: %w", err)
	}
	cleanupTmp = false

	if err := syncDirectory(dir); err != nil {
		// M1: Rename succeeded before dir sync failed; poison store fail-closed so stale state cannot overwrite.
		s.broken = true
		s.healthy = false
		return fmt.Errorf("sync erasure dir: %w", err)
	}
	s.healthy = true
	return nil
}

func (s *FileRecordStore) Healthy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.healthy && !s.broken && !s.closed
}

func (s *FileRecordStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	lf := s.lockFile
	s.lockFile = nil
	return releaseExclusiveLockFile(lf)
}

// --- Tamper-Evident Append-Only FileReceiptSink ---

type receiptWALEntry struct {
	Kind       string    `json:"kind"` // "header" | "receipt"
	Magic      string    `json:"magic,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
	Receipt    *Receipt  `json:"receipt,omitempty"`
}

// FileReceiptSink persists verified compliance Receipts to an append-only
// mode-0600 JSONL ledger guarded by a mandatory line-1 magic header, exclusive
// cross-process flock, O_NOFOLLOW, owner/nlink verification, and unified 32 MiB
// write/replay ceiling (ADR 0062).
type FileReceiptSink struct {
	mu       sync.Mutex
	path     string
	lockPath string
	lockFile *os.File
	file     *os.File
	fileSize int64
	byID     map[string]Receipt
	order    []string
	healthy  bool
	broken   bool
	closed   bool
}

// OpenFileReceiptSink opens or initializes an append-only compliance receipt
// ledger at path, verifying every replayed receipt's SHA-256 digest fail-closed.
// Distinguishes brand-new creation (initializing with header + parent dir fsync)
// from an unexpectedly empty existing file (rejected fail-closed, H12/M2).
func OpenFileReceiptSink(path string) (*FileReceiptSink, error) {
	clean, err := validateCleanAbsPath(path, "erasure receipts file")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("create erasure receipts directory: %w", err)
	}
	lockPath := clean + ".lock"
	lf, err := acquireExclusiveLockFile(lockPath)
	if err != nil {
		return nil, err
	}
	f, createdNew, err := openValidatedReceiptFile(clean)
	if err != nil {
		_ = releaseExclusiveLockFile(lf)
		return nil, err
	}
	sink := &FileReceiptSink{
		path:     clean,
		lockPath: lockPath,
		lockFile: lf,
		file:     f,
		byID:     make(map[string]Receipt),
		healthy:  true,
	}
	if err := sink.replayLocked(createdNew); err != nil {
		_ = sink.Close()
		return nil, err
	}
	return sink, nil
}

func openValidatedReceiptFile(path string) (*os.File, bool, error) {
	createdNew := false
	if linfo, err := os.Lstat(path); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return nil, false, fmt.Errorf("%w: receipt file must be a regular non-symlink file", ErrStoreCorrupted)
		}
		if linfo.Mode().Perm() != 0o600 {
			return nil, false, fmt.Errorf("%w: receipt file must have mode 0600, got %04o", ErrStoreCorrupted, linfo.Mode().Perm())
		}
		if err := verifyFileOwnershipAndLinks(linfo); err != nil {
			return nil, false, err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		createdNew = true
	} else {
		return nil, false, fmt.Errorf("%w: lstat receipt file: %v", ErrStoreCorrupted, err)
	}

	flags := os.O_RDWR | syscall.O_NOFOLLOW
	if createdNew {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("%w: open receipt file: %v", ErrStoreCorrupted, err)
	}
	if _, err := verifyOpenHandleMatchesPath(f, path); err != nil {
		_ = f.Close()
		return nil, false, err
	}
	return f, createdNew, nil
}

func decodeStrictReceiptLine(raw []byte) (receiptWALEntry, error) {
	var e receiptWALEntry
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return receiptWALEntry{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return receiptWALEntry{}, errors.New("unexpected trailing JSON token")
	}
	return e, nil
}

func (s *FileReceiptSink) replayLocked(createdNew bool) error {
	finfo, err := s.file.Stat()
	if err != nil {
		return fmt.Errorf("%w: stat receipt file: %v", ErrStoreCorrupted, err)
	}
	if finfo.Size() > maxErasureReceiptWALBytes {
		return fmt.Errorf("%w: receipt file exceeds %d byte ceiling", ErrStoreCorrupted, maxErasureReceiptWALBytes)
	}
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("%w: seek receipt file: %v", ErrStoreCorrupted, err)
	}
	raw, err := io.ReadAll(io.LimitReader(s.file, maxErasureReceiptWALBytes+1))
	if err != nil {
		return fmt.Errorf("%w: read receipt file: %v", ErrStoreCorrupted, err)
	}
	if len(raw) > maxErasureReceiptWALBytes {
		return fmt.Errorf("%w: receipt file exceeds %d byte ceiling", ErrStoreCorrupted, maxErasureReceiptWALBytes)
	}
	if len(raw) == 0 {
		// H12: Reject an unexpectedly truncated 0-byte existing receipt ledger!
		if !createdNew {
			return fmt.Errorf("%w: existing receipt ledger is empty (possible truncation)", ErrStoreCorrupted)
		}
		hdr, mErr := json.Marshal(receiptWALEntry{
			Kind:       "header",
			Magic:      erasureReceiptWALMagic,
			RecordedAt: time.Now().UTC(),
		})
		if mErr != nil {
			return mErr
		}
		hdr = append(hdr, '\n')
		if _, wErr := s.file.Write(hdr); wErr != nil {
			return fmt.Errorf("write receipt WAL header: %w", wErr)
		}
		if sErr := s.file.Sync(); sErr != nil {
			return fmt.Errorf("sync receipt WAL header: %w", sErr)
		}
		// M2: Sync parent directory after brand-new receipt ledger creation!
		if dErr := syncDirectory(filepath.Dir(s.path)); dErr != nil {
			return fmt.Errorf("sync receipt ledger dir: %w", dErr)
		}
		s.fileSize = int64(len(hdr))
		return nil
	}

	firstNL := bytes.IndexByte(raw, '\n')
	if firstNL <= 0 {
		return fmt.Errorf("%w: receipt file missing magic header line", ErrStoreCorrupted)
	}
	hdr, err := decodeStrictReceiptLine(bytes.TrimSpace(raw[:firstNL]))
	if err != nil || hdr.Kind != "header" || hdr.Magic != erasureReceiptWALMagic {
		return fmt.Errorf("%w: existing file is not a valid %s ledger", ErrStoreCorrupted, erasureReceiptWALMagic)
	}
	if raw[len(raw)-1] != '\n' {
		return fmt.Errorf("%w: unterminated trailing receipt line", ErrStoreCorrupted)
	}

	lines := bytes.Split(raw[firstNL+1:], []byte{'\n'})
	for idx, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		entry, err := decodeStrictReceiptLine(trimmed)
		if err != nil {
			return fmt.Errorf("%w: receipt line %d invalid JSON: %v", ErrStoreCorrupted, idx+2, err)
		}
		if entry.Kind != "receipt" || entry.Receipt == nil {
			return fmt.Errorf("%w: receipt line %d invalid kind %q", ErrStoreCorrupted, idx+2, entry.Kind)
		}
		r := *entry.Receipt
		if err := VerifyReceipt(r); err != nil {
			return fmt.Errorf("%w: receipt line %d tampered: %v", ErrStoreCorrupted, idx+2, err)
		}
		if prev, exists := s.byID[r.ReceiptID]; exists {
			if prev.DigestSHA256 != r.DigestSHA256 {
				return fmt.Errorf("%w: conflicting duplicate receipt_id %q", ErrStoreCorrupted, r.ReceiptID)
			}
			continue
		}
		s.byID[r.ReceiptID] = r
		s.order = append(s.order, r.ReceiptID)
	}
	if _, err := s.file.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("%w: seek receipt file end: %v", ErrStoreCorrupted, err)
	}
	s.fileSize = int64(len(raw))
	return nil
}

// RecordErasureReceipt validates and durably appends receipt to the ledger.
func (s *FileReceiptSink) RecordErasureReceipt(ctx context.Context, receipt Receipt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := VerifyReceipt(receipt); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("%w: receipt sink is closed", ErrStoreCorrupted)
	}
	if s.broken {
		return fmt.Errorf("%w: receipt ledger is faulted; reopen required", ErrStoreCorrupted)
	}
	// M4: Verify lock & ledger handles still match the live path inodes & expected size!
	if _, err := verifyOpenHandleMatchesPath(s.lockFile, s.lockPath); err != nil {
		s.broken = true
		s.healthy = false
		return err
	}
	finfo, err := verifyOpenHandleMatchesPath(s.file, s.path)
	if err != nil || finfo.Size() != s.fileSize {
		s.broken = true
		s.healthy = false
		if err != nil {
			return err
		}
		return fmt.Errorf("%w: receipt ledger size drifted on disk (expected=%d actual=%d)", ErrStoreCorrupted, s.fileSize, finfo.Size())
	}
	if prev, exists := s.byID[receipt.ReceiptID]; exists {
		if prev.DigestSHA256 == receipt.DigestSHA256 {
			return nil
		}
		return fmt.Errorf("%w: conflicting receipt for receipt_id %q", ErrStoreCorrupted, receipt.ReceiptID)
	}

	rCopy := receipt
	line, err := json.Marshal(receiptWALEntry{
		Kind:       "receipt",
		RecordedAt: time.Now().UTC(),
		Receipt:    &rCopy,
	})
	if err != nil {
		return fmt.Errorf("marshal erasure receipt: %w", err)
	}
	line = append(line, '\n')
	if s.fileSize+int64(len(line)) > maxErasureReceiptWALBytes {
		s.healthy = false
		return fmt.Errorf("%w: receipt ledger exceeds %d byte ceiling", ErrStoreCorrupted, maxErasureReceiptWALBytes)
	}

	origOffset := s.fileSize
	n, writeErr := s.file.Write(line)
	if writeErr != nil || n != len(line) {
		// M3: Attempt best-effort rollback AND unconditionally poison fail-closed on any write failure!
		_ = s.file.Truncate(origOffset)
		_ = s.file.Sync()
		s.broken = true
		s.healthy = false
		if writeErr != nil {
			return fmt.Errorf("write erasure receipt: %w", writeErr)
		}
		return io.ErrShortWrite
	}
	if err := s.file.Sync(); err != nil {
		s.broken = true
		s.healthy = false
		return fmt.Errorf("sync erasure receipt: %w", err)
	}
	s.fileSize += int64(len(line))
	s.byID[receipt.ReceiptID] = receipt
	s.order = append(s.order, receipt.ReceiptID)
	s.healthy = true
	return nil
}

// GetReceipt looks up a verified receipt by receiptID.
func (s *FileReceiptSink) GetReceipt(receiptID string) (Receipt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[receiptID]
	return r, ok
}

// ListReceipts returns all persisted receipts in append order.
func (s *FileReceiptSink) ListReceipts() []Receipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Receipt, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.byID[id])
	}
	return out
}

// Count returns the number of durable verified receipts recorded.
func (s *FileReceiptSink) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byID)
}

// Healthy reports whether the receipt ledger is intact and writable.
func (s *FileReceiptSink) Healthy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.healthy && !s.broken && !s.closed
}

// Close closes the receipt file and releases its exclusive flock.
func (s *FileReceiptSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var fErr error
	if s.file != nil {
		f := s.file
		s.file = nil
		fErr = f.Close()
	}
	lf := s.lockFile
	s.lockFile = nil
	lErr := releaseExclusiveLockFile(lf)
	return errors.Join(fErr, lErr)
}
