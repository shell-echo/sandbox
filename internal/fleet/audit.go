package fleet

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	DefaultAuditMaxEntries  = 512
	MaxAuditMaxEntries      = 4096
	genesisAuditHash        = "0000000000000000000000000000000000000000000000000000000000000000"
	maxAuditReplayLineBytes = 16 << 10
	maxAuditReplayLines     = 200000
	maxAuditCheckpointBytes = 4 << 10
)

var (
	// ErrAuditLedgerUnavailable is returned when a durable AuditLedger is closed,
	// has entered a faulted state after an indeterminate I/O error, or has
	// reached its persistence ceiling (H-01, M-04, M-05).
	ErrAuditLedgerUnavailable = errors.New("audit ledger is unavailable or faulted")
)

// AuditEntry is a strictly sanitized infrastructure operation or break-glass
// access ledger record. It never contains raw tokens, raw internal workspace
// or container IDs, host paths, or tenant content.
//
// Each recorded entry carries a monotonic Sequence and a tamper-evident
// SHA-256 hash chain (PrevHash -> EntryHash) verified across restarts (ADR 0064).
type AuditEntry struct {
	Sequence            uint64        `json:"sequence"`
	PrevHash            string        `json:"prev_hash"`
	EntryHash           string        `json:"entry_hash"`
	ReplicaID           string        `json:"replica_id,omitempty"`
	OpID                string        `json:"op_id"`
	Timestamp           time.Time     `json:"timestamp"`
	ActorSubject        string        `json:"actor_subject"`
	ApproverSubject     string        `json:"approver_subject,omitempty"`
	ApprovalDigest      string        `json:"approval_digest,omitempty"`
	Capability          string        `json:"capability"` // ops | frame_preview | live | takeover | playback
	Action              string        `json:"action"`
	ResourceRef         string        `json:"resource_ref,omitempty"`
	SlotRef             string        `json:"slot_ref,omitempty"`
	RecordingRef        string        `json:"recording_ref,omitempty"`
	SessionID           string        `json:"session_id,omitempty"`
	WorkspaceGeneration uint64        `json:"workspace_generation,omitempty"`
	SlotGeneration      uint64        `json:"slot_generation,omitempty"`
	Reason              string        `json:"reason,omitempty"`
	TicketID            string        `json:"ticket_id,omitempty"`
	Outcome             string        `json:"outcome"` // succeeded | conflict | denied | failed
	ErrorCategory       ErrorCategory `json:"error_category,omitempty"`
}

// AuditListResponse is returned by GET /api/v1/operations.
type AuditListResponse struct {
	Items     []AuditEntry `json:"items"`
	Total     int          `json:"total"`
	ChainHead string       `json:"chain_head,omitempty"`
}

type auditCheckpointDoc struct {
	Version   int    `json:"version"`
	Sequence  uint64 `json:"sequence"`
	ChainHead string `json:"chain_head"`
}

// AuditLedger maintains a bounded newest-first in-memory ring of sanitized
// Fleet operations, with optional fd-verified append-only mode-0600 JSONL
// persistence, SHA-256 hash chaining, atomic checkpoint sidecar (`.head`), and
// optional fsync durability (ADR 0064).
//
// Write-before-publish invariant (H-01): on-disk write + optional fsync MUST
// succeed BEFORE in-memory Sequence, ChainHead, or ring entries advance. Any
// indeterminate persistence error transitions the ledger into a faulted state
// (Healthy() == false) and rejects subsequent writes fail-closed.
type AuditLedger struct {
	mu         sync.Mutex
	maxEntries int
	replicaID  string
	clock      func() time.Time
	onError    func(category string)
	entries    []AuditEntry
	nextSeq    uint64
	lastHash   string

	ioMu           sync.Mutex
	filePath       string
	checkpointPath string
	file           *os.File
	syncWrites     bool
	closed         bool
	faulted        bool
	healthy        atomic.Bool
}

// AuditLedgerConfig configures an AuditLedger.
type AuditLedgerConfig struct {
	MaxEntries int
	ReplicaID  string // optional replica identifier for HA per-replica audit chains (ADR 0065)
	FilePath   string
	SyncWrites bool // calls f.Sync() and updates atomic .head checkpoint on every append (ADR 0064)
	Clock      func() time.Time
	OnError    func(category string)
}

func computeAuditEntryHash(entry AuditEntry) (string, error) {
	canonical := entry
	canonical.EntryHash = ""
	canonical.Timestamp = canonical.Timestamp.UTC()
	raw, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyAuditLogFile replays and verifies the full SHA-256 hash chain of an
// existing mode-0600 audit log file and (when present) verifies it matches the
// committed `.head` checkpoint sidecar, detecting both in-place tampering and
// silent tail truncation (H-02).
func VerifyAuditLogFile(path string) (uint64, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return 0, "", errors.New("audit log file path must be a clean non-root absolute path")
	}
	f, err := openPrivateAuditReadFile(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	seq, head, _, err := verifyAndReplayAuditReader(f, 0)
	if err != nil {
		return 0, "", err
	}
	if err := verifyAuditCheckpoint(path+".head", seq, head, false); err != nil {
		return 0, "", err
	}
	return seq, head, nil
}

// VerifyDurableAuditLogFile verifies both the SHA-256 hash chain and requires a
// matching `.head` checkpoint sidecar whenever the log contains entries (H-04).
func VerifyDurableAuditLogFile(path string) (uint64, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return 0, "", errors.New("audit log file path must be a clean non-root absolute path")
	}
	f, err := openPrivateAuditReadFile(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	seq, head, _, err := verifyAndReplayAuditReader(f, 0)
	if err != nil {
		return 0, "", err
	}
	if err := verifyAuditCheckpoint(path+".head", seq, head, seq > 0); err != nil {
		return 0, "", err
	}
	return seq, head, nil
}

func verifyAuditCheckpoint(cpPath string, gotSeq uint64, gotHead string, requireWhenPresent bool) error {
	info, err := os.Lstat(cpPath)
	if errors.Is(err, os.ErrNotExist) {
		if requireWhenPresent {
			return errors.New("audit checkpoint .head is missing for non-empty durable audit log")
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat audit checkpoint: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return errors.New("audit checkpoint must be a regular non-symlink mode-0600 file")
	}
	f, err := os.OpenFile(cpPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open audit checkpoint: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxAuditCheckpointBytes+1))
	if err != nil || len(raw) > maxAuditCheckpointBytes {
		return errors.New("audit checkpoint unreadable or oversized")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc auditCheckpointDoc
	if err := dec.Decode(&doc); err != nil {
		return errors.New("audit checkpoint JSON malformed")
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) || doc.Version != 1 {
		return errors.New("audit checkpoint schema invalid")
	}
	if gotSeq != doc.Sequence || gotHead != doc.ChainHead {
		return fmt.Errorf("audit log truncated or diverged from committed checkpoint (file seq=%d, checkpoint seq=%d)", gotSeq, doc.Sequence)
	}
	return nil
}

func writeAuditCheckpointAtomic(cpPath string, seq uint64, head string) error {
	doc := auditCheckpointDoc{
		Version:   1,
		Sequence:  seq,
		ChainHead: head,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(cpPath)
	tmp, err := os.CreateTemp(dir, ".fleet-audit-head-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if n, err := tmp.Write(raw); err != nil || n != len(raw) {
		return errors.New("short write on audit checkpoint")
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, cpPath); err != nil {
		return err
	}
	success = true
	df, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open audit checkpoint dir for sync: %w", err)
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil || closeErr != nil {
		return fmt.Errorf("sync audit checkpoint dir: %w", errors.Join(syncErr, closeErr))
	}
	return nil
}

// readBoundedLine reads one newline-terminated line while bounding allocation
// strictly to maxBytes BEFORE buffering the entire line (H-02).
func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return nil, false, errors.New("audit log entry exceeds maximum line size")
		}
		buf = append(buf, frag...)
		if err == nil {
			return buf, true, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return buf, false, io.EOF
		}
		return nil, false, err
	}
}

func verifyAndReplayAuditReader(r io.Reader, retainTail int) (uint64, string, []AuditEntry, error) {
	br := bufio.NewReaderSize(r, 16<<10)
	var (
		expectedSeq uint64 = 1
		prevHash           = genesisAuditHash
		tail        []AuditEntry
		lineCount   int
	)
	if retainTail > 0 {
		tail = make([]AuditEntry, 0, min(retainTail, 64))
	}
	for {
		line, hasNewline, err := readBoundedLine(br, maxAuditReplayLineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, "", nil, fmt.Errorf("read audit log: %w", err)
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if !hasNewline {
				return 0, "", nil, fmt.Errorf("unterminated partial audit log record at sequence %d", expectedSeq)
			}
			lineCount++
			if lineCount > maxAuditReplayLines {
				return 0, "", nil, errors.New("audit log exceeds maximum replay line ceiling")
			}
			var entry AuditEntry
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if uErr := dec.Decode(&entry); uErr != nil {
				return 0, "", nil, fmt.Errorf("corrupted audit log entry at sequence %d: %w", expectedSeq, uErr)
			}
			var trailing any
			if !errors.Is(dec.Decode(&trailing), io.EOF) {
				return 0, "", nil, fmt.Errorf("audit log entry at sequence %d contains trailing JSON tokens", expectedSeq)
			}
			if entry.Sequence != expectedSeq {
				return 0, "", nil, fmt.Errorf("audit log sequence mismatch: got %d, want %d", entry.Sequence, expectedSeq)
			}
			if entry.PrevHash != prevHash {
				return 0, "", nil, fmt.Errorf("audit log prev_hash broken at sequence %d", expectedSeq)
			}
			wantHash, hErr := computeAuditEntryHash(entry)
			if hErr != nil || entry.EntryHash == "" || entry.EntryHash != wantHash {
				return 0, "", nil, fmt.Errorf("audit log entry_hash tampered at sequence %d", expectedSeq)
			}
			prevHash = entry.EntryHash
			expectedSeq++
			if retainTail > 0 {
				if len(tail) >= retainTail {
					copy(tail, tail[1:])
					tail[len(tail)-1] = entry
				} else {
					tail = append(tail, entry)
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return expectedSeq - 1, prevHash, tail, nil
}

// NewAuditLedger constructs a bounded AuditLedger and, if FilePath is provided,
// verifies any existing hash chain and `.head` checkpoint, opens the file safely
// with O_NOFOLLOW + exclusive advisory flock, verifies exact mode 0600 regular-file
// identity, and retains the validated descriptor (H-01, H-02, H-03).
func NewAuditLedger(cfg AuditLedgerConfig) (*AuditLedger, error) {
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultAuditMaxEntries
	}
	if maxEntries > MaxAuditMaxEntries {
		maxEntries = MaxAuditMaxEntries
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	var (
		file       *os.File
		cpPath     string
		lastSeq    uint64
		lastHash   = genesisAuditHash
		initialLog []AuditEntry
	)
	if cfg.FilePath != "" {
		if !filepath.IsAbs(cfg.FilePath) || filepath.Clean(cfg.FilePath) != cfg.FilePath || cfg.FilePath == "/" {
			return nil, errors.New("audit log file path must be a clean non-root absolute path")
		}
		cpPath = cfg.FilePath + ".head"
		// H-03: Open O_NOFOLLOW|O_CREATE|O_RDWR|O_APPEND and acquire exclusive
		// advisory flock BEFORE replaying the chain and verifying `.head` so a
		// previous writer cannot append entries between verification and lock acquisition.
		var err error
		file, err = openPrivateAuditReadWriteFile(cfg.FilePath)
		if err != nil {
			return nil, err
		}
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = file.Close()
			return nil, errors.New("audit log file is exclusively locked by another process")
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, fmt.Errorf("seek audit log file: %w", err)
		}
		seq, head, tail, vErr := verifyAndReplayAuditReader(file, maxEntries)
		if vErr != nil {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, fmt.Errorf("verify existing audit log chain: %w", vErr)
		}
		// H-04: When SyncWrites is enabled on a non-empty audit log, require
		// the committed `.head` checkpoint sidecar to exist and match so tail
		// truncation paired with checkpoint deletion is rejected fail-closed!
		if cpErr := verifyAuditCheckpoint(cpPath, seq, head, cfg.SyncWrites && seq > 0); cpErr != nil {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			_ = file.Close()
			return nil, fmt.Errorf("verify existing audit log checkpoint: %w", cpErr)
		}
		lastSeq = seq
		lastHash = head
		initialLog = tail
	}
	if initialLog == nil {
		initialLog = make([]AuditEntry, 0, min(maxEntries, 64))
	}
	l := &AuditLedger{
		maxEntries:     maxEntries,
		replicaID:      strings.TrimSpace(cfg.ReplicaID),
		clock:          clock,
		onError:        cfg.OnError,
		entries:        initialLog,
		nextSeq:        lastSeq,
		lastHash:       lastHash,
		filePath:       cfg.FilePath,
		checkpointPath: cpPath,
		file:           file,
		syncWrites:     cfg.SyncWrites,
	}
	l.healthy.Store(true)
	return l, nil
}

func openPrivateAuditReadFile(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("audit log file must be a regular non-symlink file")
		}
		if info.Mode().Perm() != 0o600 {
			return nil, errors.New("audit log file must have exact mode 0600 permissions")
		}
	} else {
		return nil, fmt.Errorf("stat audit log file: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open private audit log for verification: %w", err)
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("fstat audit log file: %w", err)
	}
	if !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 {
		_ = f.Close()
		return nil, errors.New("audit log file must be a regular file with exact mode 0600")
	}
	linfo, err := os.Lstat(path)
	if err != nil || !os.SameFile(finfo, linfo) {
		_ = f.Close()
		return nil, errors.New("audit log file path changed during open")
	}
	return f, nil
}

// openPrivateAuditReadWriteFile opens path with O_NOFOLLOW|O_CREATE|O_RDWR|O_APPEND
// and verifies regular file type, exact 0600 permissions, and non-symlink
// identity against Lstat so callers can flock FIRST and replay under the lock (H-03).
func openPrivateAuditReadWriteFile(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("audit log file must be a regular non-symlink file")
		}
		if info.Mode().Perm() != 0o600 {
			return nil, errors.New("audit log file must have exact mode 0600 permissions")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat audit log file: %w", err)
	}

	flags := os.O_CREATE | os.O_RDWR | os.O_APPEND | syscall.O_NOFOLLOW
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open private audit log file: %w", err)
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("fstat audit log file: %w", err)
	}
	if !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 {
		_ = f.Close()
		return nil, errors.New("audit log file must be a regular file with exact mode 0600")
	}
	linfo, err := os.Lstat(path)
	if err != nil || !os.SameFile(finfo, linfo) {
		_ = f.Close()
		return nil, errors.New("audit log file path changed during open")
	}
	return f, nil
}

// IsSyncDurable reports whether the ledger was configured for fsync + atomic
// `.head` checkpoint durability. It checks immutable configuration (filePath
// and syncWrites) rather than the mutable file handle so Close() cannot cause
// in-flight requests to skip pre-execution durable audit checks (C-02).
func (l *AuditLedger) IsSyncDurable() bool {
	if l == nil {
		return false
	}
	return l.filePath != "" && l.syncWrites
}

// Healthy reports whether the audit ledger is open and has had no write failures.
func (l *AuditLedger) Healthy() bool {
	if l == nil {
		return false
	}
	return l.healthy.Load()
}

// ChainHead returns the latest committed SHA-256 hash-chain head.
func (l *AuditLedger) ChainHead() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastHash
}

// Close marks the ledger closed, releases its advisory flock, and closes any
// backing file handle cleanly (M-05).
func (l *AuditLedger) Close() error {
	if l == nil {
		return nil
	}
	l.ioMu.Lock()
	defer l.ioMu.Unlock()
	l.closed = true
	l.healthy.Store(false)
	if l.file == nil {
		return nil
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}

// RecordStrict persists entry durably BEFORE publishing it into in-memory state.
// On any persistence error, the ledger enters a faulted fail-closed state and
// returns ErrAuditLedgerUnavailable without advancing in-memory state (H-01, M-05).
func (l *AuditLedger) RecordStrict(entry AuditEntry) (AuditEntry, error) {
	if l == nil {
		return entry, nil
	}
	if entry.OpID == "" {
		entry.OpID = newAuditOpID()
	}
	if entry.ReplicaID == "" && l.replicaID != "" {
		entry.ReplicaID = l.replicaID
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = l.clock().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}
	if entry.Outcome == "" {
		entry.Outcome = "succeeded"
	}

	l.ioMu.Lock()
	defer l.ioMu.Unlock()

	if l.closed || l.faulted {
		return AuditEntry{}, ErrAuditLedgerUnavailable
	}

	l.mu.Lock()
	candidateSeq := l.nextSeq + 1
	prevHash := l.lastHash
	onErr := l.onError
	l.mu.Unlock()

	if l.file != nil && candidateSeq > maxAuditReplayLines {
		l.faulted = true
		l.healthy.Store(false)
		if onErr != nil {
			onErr("audit_log_capacity_exceeded")
		}
		return AuditEntry{}, fmt.Errorf("%w: persistence line ceiling reached", ErrAuditLedgerUnavailable)
	}

	entry.Sequence = candidateSeq
	entry.PrevHash = prevHash
	hash, hErr := computeAuditEntryHash(entry)
	if hErr != nil {
		return AuditEntry{}, hErr
	}
	entry.EntryHash = hash

	// Write-before-publish: persist full JSONL line + optional fsync + atomic
	// .head checkpoint BEFORE advancing in-memory chain head or ring buffer (H-01).
	if l.file != nil {
		line, mErr := json.Marshal(entry)
		if mErr != nil {
			return AuditEntry{}, mErr
		}
		if len(line)+1 > maxAuditReplayLineBytes {
			return AuditEntry{}, errors.New("audit entry exceeds maximum line size")
		}
		line = append(line, '\n')
		n, wErr := l.file.Write(line)
		if wErr != nil || n != len(line) {
			l.faulted = true
			l.healthy.Store(false)
			if onErr != nil {
				onErr("audit_log_write")
			}
			return AuditEntry{}, fmt.Errorf("%w: write failed", ErrAuditLedgerUnavailable)
		}
		if l.syncWrites {
			if sErr := l.file.Sync(); sErr != nil {
				l.faulted = true
				l.healthy.Store(false)
				if onErr != nil {
					onErr("audit_log_sync")
				}
				return AuditEntry{}, fmt.Errorf("%w: fsync failed", ErrAuditLedgerUnavailable)
			}
			if cpErr := writeAuditCheckpointAtomic(l.checkpointPath, entry.Sequence, entry.EntryHash); cpErr != nil {
				l.faulted = true
				l.healthy.Store(false)
				if onErr != nil {
					onErr("audit_log_checkpoint")
				}
				return AuditEntry{}, fmt.Errorf("%w: checkpoint update failed", ErrAuditLedgerUnavailable)
			}
		}
	}

	l.mu.Lock()
	l.nextSeq = entry.Sequence
	l.lastHash = entry.EntryHash
	if len(l.entries) >= l.maxEntries {
		copy(l.entries, l.entries[1:])
		l.entries[len(l.entries)-1] = entry
	} else {
		l.entries = append(l.entries, entry)
	}
	l.mu.Unlock()
	return entry, nil
}

// Record persists and publishes entry, returning the committed AuditEntry
// (or the uncommitted candidate if persistence failed; callers requiring strict
// error propagation should call RecordStrict).
func (l *AuditLedger) Record(entry AuditEntry) AuditEntry {
	committed, err := l.RecordStrict(entry)
	if err != nil {
		return entry
	}
	return committed
}

// List returns up to limit newest-first sanitized AuditEntry items.
func (l *AuditLedger) List(limit int) AuditListResponse {
	if l == nil {
		return AuditListResponse{Items: []AuditEntry{}, Total: 0}
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	total := len(l.entries)
	n := min(total, limit)
	out := make([]AuditEntry, 0, n)
	for i := total - 1; i >= total-n; i-- {
		out = append(out, l.entries[i])
	}
	return AuditListResponse{
		Items:     out,
		Total:     total,
		ChainHead: strings.TrimSpace(l.lastHash),
	}
}

func newAuditOpID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("op_%d", time.Now().UTC().UnixNano())
	}
	return "op_" + hex.EncodeToString(b[:])
}
