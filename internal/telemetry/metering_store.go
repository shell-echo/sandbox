package telemetry

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	usageWALMagic           = "sandbox-usage-wal/v1"
	maxUsageWALBytes        = 32 << 20 // 32 MiB hard ceiling on BOTH write & replay (H7)
	defaultMaxPendingEvents = 10000
	defaultMaxDedupeKeys    = 40000
	maxUsageReadAfterLimit  = 1000
)

// UsageMeterConfig configures a durable or in-memory UsageMeter (ADR 0061).
type UsageMeterConfig struct {
	MaxPendingEvents         int
	MaxDedupeKeys            int
	FilePath                 string
	AllowPartialTailRecovery bool
	Clock                    func() time.Time
}

// MeteredRecord is a monotonically sequenced infrastructure usage record.
type MeteredRecord struct {
	Seq        uint64     `json:"seq"`
	RecordedAt time.Time  `json:"recorded_at"`
	Event      UsageEvent `json:"event"`
}

// UsageMeterStats provides a tenant-free operational view of metering health.
type UsageMeterStats struct {
	PendingEvents      int
	LastSeq            uint64
	AckedSeq           uint64
	RetainedDedupeKeys int
	StoreHealthy       bool
}

type usageDedupeEntry struct {
	TenantID            string `json:"tenant_id"`
	WorkspaceID         string `json:"workspace_id"`
	WorkspaceGeneration uint64 `json:"workspace_generation"`
	IdempotencyKey      string `json:"idempotency_key"`
	Seq                 uint64 `json:"seq"`
}

type usageWALEntry struct {
	Kind       string             `json:"kind"` // "header" | "checkpoint" | "event"
	Magic      string             `json:"magic,omitempty"`
	Seq        uint64             `json:"seq,omitempty"`
	AckedSeq   uint64             `json:"acked_seq,omitempty"`
	RecordedAt time.Time          `json:"recorded_at"`
	Event      *UsageEvent        `json:"event,omitempty"`
	Dedupe     []usageDedupeEntry `json:"dedupe,omitempty"`
}

// OpenUsageMeter constructs a UsageMeter, optionally backed by a crash-safe
// mode-0600 JSONL WAL at cfg.FilePath with exclusive cross-process flock,
// magic-header validation (never truncating non-WAL files), O_NOFOLLOW,
// owner/nlink verification, and strict replay (H3, H4, H5, H6, H7, M4, L2).
func OpenUsageMeter(cfg UsageMeterConfig) (*UsageMeter, error) {
	maxPending := cfg.MaxPendingEvents
	if maxPending <= 0 {
		maxPending = defaultMaxPendingEvents
	}
	maxDedupe := cfg.MaxDedupeKeys
	if maxDedupe <= 0 {
		maxDedupe = max(maxPending*4, defaultMaxDedupeKeys)
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	m := &UsageMeter{
		maxSize:       maxPending,
		maxDedupeKeys: maxDedupe,
		clock:         clk,
		storeHealthy:  true,
		seen:          make(map[usageDedupeKey]uint64),
	}
	if strings.TrimSpace(cfg.FilePath) == "" {
		return m, nil
	}
	clean := strings.TrimSpace(cfg.FilePath)
	if clean != cfg.FilePath || !filepath.IsAbs(clean) || filepath.Clean(clean) != clean || clean == "/" {
		return nil, fmt.Errorf("%w: usage WAL file must be a clean non-root absolute path", ErrInvalidUsageEvent)
	}
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("create usage WAL directory: %w", err)
	}
	m.filePath = clean

	// H4: Exclusive cross-process lock prevents concurrent writers corrupting WAL.
	lf, err := acquireUsageWALLock(clean + ".lock")
	if err != nil {
		return nil, err
	}
	f, err := openValidatedWALFile(clean)
	if err != nil {
		releaseUsageWALLock(lf)
		return nil, err
	}
	if err := m.replayWALLocked(f, cfg.AllowPartialTailRecovery); err != nil {
		_ = f.Close()
		releaseUsageWALLock(lf)
		return nil, err
	}
	m.lockFile = lf
	m.file = f
	return m, nil
}

func acquireUsageWALLock(lockPath string) (*os.File, error) {
	if linfo, err := os.Lstat(lockPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: usage WAL lock must be a regular non-symlink file", ErrMeterStoreCorrupted)
		}
		if err := verifyWALOwnershipAndLinks(linfo); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: stat usage WAL lock: %v", ErrMeterStoreCorrupted, err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: open usage WAL lock: %v", ErrMeterStoreCorrupted, err)
	}
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: usage WAL lock failed regular/0600 verification", ErrMeterStoreCorrupted)
	}
	if err := verifyWALOwnershipAndLinks(finfo); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: usage WAL already locked by another writer: %v", ErrMeterStoreCorrupted, err)
	}
	return f, nil
}

func releaseUsageWALLock(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}

func verifyWALOwnershipAndLinks(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if st.Nlink > 1 {
		return fmt.Errorf("%w: usage WAL must not have multiple hard links (nlink=%d)", ErrMeterStoreCorrupted, st.Nlink)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: usage WAL owner uid=%d does not match effective uid=%d", ErrMeterStoreCorrupted, st.Uid, os.Geteuid())
	}
	return nil
}

func openValidatedWALFile(path string) (*os.File, error) {
	if linfo, err := os.Lstat(path); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: usage WAL path must be a regular non-symlink file", ErrMeterStoreCorrupted)
		}
		if linfo.Mode().Perm() != 0o600 {
			return nil, fmt.Errorf("%w: usage WAL file must have mode 0600, got %04o", ErrMeterStoreCorrupted, linfo.Mode().Perm())
		}
		if err := verifyWALOwnershipAndLinks(linfo); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: lstat usage WAL: %v", ErrMeterStoreCorrupted, err)
	}

	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: open usage WAL: %v", ErrMeterStoreCorrupted, err)
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: fstat usage WAL: %v", ErrMeterStoreCorrupted, err)
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: re-lstat usage WAL: %v", ErrMeterStoreCorrupted, err)
	}
	if !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: usage WAL failed regular/0600/same-file verification", ErrMeterStoreCorrupted)
	}
	if err := verifyWALOwnershipAndLinks(finfo); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func decodeStrictWALLine(raw []byte) (usageWALEntry, error) {
	var entry usageWALEntry
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entry); err != nil {
		return usageWALEntry{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return usageWALEntry{}, errors.New("unexpected trailing JSON token")
	}
	return entry, nil
}

func (m *UsageMeter) writeHeaderLineLocked(f *os.File) error {
	hdr, err := json.Marshal(usageWALEntry{
		Kind:       "header",
		Magic:      usageWALMagic,
		RecordedAt: m.clock().UTC(),
	})
	if err != nil {
		return err
	}
	hdr = append(hdr, '\n')
	if _, err := f.Write(hdr); err != nil {
		return fmt.Errorf("write WAL header: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync WAL header: %w", err)
	}
	if m.filePath != "" {
		df, dErr := os.Open(filepath.Dir(m.filePath))
		if dErr != nil {
			return fmt.Errorf("open WAL dir for header sync: %w", dErr)
		}
		syncErr := df.Sync()
		closeErr := df.Close()
		if syncErr != nil || closeErr != nil {
			return fmt.Errorf("sync WAL dir after header: %w", errors.Join(syncErr, closeErr))
		}
	}
	m.fileSize = int64(len(hdr))
	return nil
}

func (m *UsageMeter) verifyOpenWALIdentityLocked() error {
	if m.file == nil || m.filePath == "" {
		return nil
	}
	finfo, err := m.file.Stat()
	if err != nil {
		m.broken = true
		m.storeHealthy = false
		return fmt.Errorf("%w: fstat active WAL: %v", ErrMeterStoreCorrupted, err)
	}
	linfo, err := os.Lstat(m.filePath)
	if err != nil {
		m.broken = true
		m.storeHealthy = false
		return fmt.Errorf("%w: lstat active WAL: %v", ErrMeterStoreCorrupted, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() || finfo.Mode().Perm() != 0o600 || !os.SameFile(linfo, finfo) {
		m.broken = true
		m.storeHealthy = false
		return fmt.Errorf("%w: usage WAL replaced or altered on disk", ErrMeterStoreCorrupted)
	}
	if err := verifyWALOwnershipAndLinks(finfo); err != nil {
		m.broken = true
		m.storeHealthy = false
		return err
	}
	return nil
}

func (m *UsageMeter) replayWALLocked(f *os.File, allowPartialTail bool) error {
	finfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%w: stat WAL: %v", ErrMeterStoreCorrupted, err)
	}
	if finfo.Size() > maxUsageWALBytes {
		return fmt.Errorf("%w: usage WAL exceeds %d byte ceiling", ErrMeterStoreCorrupted, maxUsageWALBytes)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("%w: seek WAL: %v", ErrMeterStoreCorrupted, err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxUsageWALBytes+1))
	if err != nil {
		return fmt.Errorf("%w: read WAL: %v", ErrMeterStoreCorrupted, err)
	}
	if len(raw) > maxUsageWALBytes {
		return fmt.Errorf("%w: usage WAL exceeds %d byte ceiling", ErrMeterStoreCorrupted, maxUsageWALBytes)
	}

	if len(raw) == 0 {
		// Brand-new empty WAL: write mandatory magic header line (H3).
		return m.writeHeaderLineLocked(f)
	}

	// H3: Verify line 1 is a valid WAL magic header BEFORE EVER considering
	// truncating a partial tail! This guarantees non-WAL files (such as JSON
	// credentials files without trailing newlines) are NEVER truncated!
	firstNL := bytes.IndexByte(raw, '\n')
	if firstNL <= 0 {
		return fmt.Errorf("%w: existing file lacks valid WAL magic header line", ErrMeterStoreCorrupted)
	}
	hdrEntry, err := decodeStrictWALLine(bytes.TrimSpace(raw[:firstNL]))
	if err != nil || hdrEntry.Kind != "header" || hdrEntry.Magic != usageWALMagic {
		return fmt.Errorf("%w: existing file is not a valid %s WAL", ErrMeterStoreCorrupted, usageWALMagic)
	}

	validLen := len(raw)
	if raw[validLen-1] != '\n' {
		if !allowPartialTail {
			return fmt.Errorf("%w: unterminated trailing WAL record", ErrMeterStoreCorrupted)
		}
		lastNL := bytes.LastIndexByte(raw, '\n')
		if lastNL < firstNL {
			return fmt.Errorf("%w: WAL header line corrupted", ErrMeterStoreCorrupted)
		}
		validLen = lastNL + 1
		if err := f.Truncate(int64(validLen)); err != nil {
			return fmt.Errorf("%w: truncate partial WAL tail: %v", ErrMeterStoreCorrupted, err)
		}
		if err := f.Sync(); err != nil {
			return fmt.Errorf("%w: sync truncated WAL: %v", ErrMeterStoreCorrupted, err)
		}
	}

	lines := bytes.Split(raw[firstNL+1:validLen], []byte{'\n'})
	seenEvent := false
	seenCheckpoint := false
	for idx, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		entry, err := decodeStrictWALLine(trimmed)
		if err != nil {
			return fmt.Errorf("%w: WAL line %d invalid JSON: %v", ErrMeterStoreCorrupted, idx+2, err)
		}
		switch entry.Kind {
		case "checkpoint":
			// L2: Checkpoint may only appear once immediately after the header before events.
			if seenEvent || seenCheckpoint {
				return fmt.Errorf("%w: WAL line %d unexpected checkpoint position", ErrMeterStoreCorrupted, idx+2)
			}
			seenCheckpoint = true
			m.ackedSeq = entry.AckedSeq
			m.lastSeq = entry.AckedSeq
			for _, d := range entry.Dedupe {
				if d.Seq == 0 || d.Seq > entry.AckedSeq {
					return fmt.Errorf("%w: WAL line %d invalid dedupe seq %d for acked_seq %d", ErrMeterStoreCorrupted, idx+2, d.Seq, entry.AckedSeq)
				}
				k := usageDedupeKey{
					tenantID:            d.TenantID,
					workspaceID:         d.WorkspaceID,
					workspaceGeneration: d.WorkspaceGeneration,
					idempotencyKey:      d.IdempotencyKey,
				}
				if _, exists := m.seen[k]; exists {
					return fmt.Errorf("%w: WAL line %d duplicate checkpoint dedupe key", ErrMeterStoreCorrupted, idx+2)
				}
				m.seen[k] = d.Seq
				m.seenOrder = append(m.seenOrder, k)
			}
		case "event":
			seenEvent = true
			if entry.Event == nil || entry.Seq == 0 {
				return fmt.Errorf("%w: WAL line %d missing event or seq", ErrMeterStoreCorrupted, idx+2)
			}
			if err := entry.Event.Validate(); err != nil {
				return fmt.Errorf("%w: WAL line %d invalid event: %v", ErrMeterStoreCorrupted, idx+2, err)
			}
			if entry.Seq != m.lastSeq+1 {
				return fmt.Errorf("%w: WAL line %d non-consecutive seq %d (expected %d)", ErrMeterStoreCorrupted, idx+2, entry.Seq, m.lastSeq+1)
			}
			m.lastSeq = entry.Seq
			k := usageDedupeKey{
				tenantID:            entry.Event.TenantID,
				workspaceID:         entry.Event.WorkspaceID,
				workspaceGeneration: entry.Event.WorkspaceGeneration,
				idempotencyKey:      entry.Event.IdempotencyKey,
			}
			if _, exists := m.seen[k]; exists {
				return fmt.Errorf("%w: WAL line %d duplicate event idempotency key", ErrMeterStoreCorrupted, idx+2)
			}
			m.seen[k] = entry.Seq
			m.seenOrder = append(m.seenOrder, k)
			if entry.Seq > m.ackedSeq {
				m.records = append(m.records, MeteredRecord{
					Seq:        entry.Seq,
					RecordedAt: entry.RecordedAt,
					Event:      *entry.Event,
				})
			}
		default:
			return fmt.Errorf("%w: WAL line %d unknown kind %q", ErrMeterStoreCorrupted, idx+2, entry.Kind)
		}
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("%w: seek WAL end: %v", ErrMeterStoreCorrupted, err)
	}
	m.fileSize = int64(validLen)
	return nil
}

func (m *UsageMeter) appendWALEventLocked(rec MeteredRecord) error {
	if err := m.verifyOpenWALIdentityLocked(); err != nil {
		return err
	}
	evCopy := rec.Event
	line, err := json.Marshal(usageWALEntry{
		Kind:       "event",
		Seq:        rec.Seq,
		RecordedAt: rec.RecordedAt,
		Event:      &evCopy,
	})
	if err != nil {
		return fmt.Errorf("marshal usage WAL record: %w", err)
	}
	line = append(line, '\n')
	// H7: Enforce the exact same 32 MiB ceiling on write as on replay!
	if m.fileSize+int64(len(line)) > maxUsageWALBytes {
		return ErrMeterBufferFull
	}

	origOffset := m.fileSize
	n, writeErr := m.file.Write(line)
	if writeErr != nil || n != len(line) {
		// H6: Roll back partial write cleanly; if rollback fails, poison WAL fail-closed.
		if tErr := m.file.Truncate(origOffset); tErr != nil {
			m.broken = true
		} else if _, sErr := m.file.Seek(origOffset, io.SeekStart); sErr != nil {
			m.broken = true
		}
		if writeErr != nil {
			return fmt.Errorf("write usage WAL record: %w", writeErr)
		}
		return io.ErrShortWrite
	}
	if err := m.file.Sync(); err != nil {
		// H6: Sync failure leaves durability uncertain — poison WAL fail-closed!
		m.broken = true
		return fmt.Errorf("sync usage WAL record: %w", err)
	}
	m.fileSize += int64(len(line))
	return nil
}

// ReadAfter returns up to limit unacknowledged records with Seq > afterSeq
// in strictly increasing sequence order for downstream pull/export pipelines.
func (m *UsageMeter) ReadAfter(afterSeq uint64, limit int) (records []MeteredRecord, nextSeq uint64, hasMore bool) {
	if limit <= 0 || limit > maxUsageReadAfterLimit {
		limit = 200
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	nextSeq = afterSeq
	out := make([]MeteredRecord, 0, min(limit, len(m.records)))
	for _, rec := range m.records {
		if rec.Seq <= afterSeq {
			continue
		}
		if len(out) == limit {
			hasMore = true
			break
		}
		out = append(out, rec)
		nextSeq = rec.Seq
	}
	return out, nextSeq, hasMore
}

// AcknowledgeUpTo marks all records with Seq <= ackSeq as durably exported,
// frees their pending buffer slots, prunes excess acknowledged dedupe keys
// (retaining up to MaxDedupeKeys), and atomically compacts the WAL file.
func (m *UsageMeter) AcknowledgeUpTo(ackSeq uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("%w: usage meter is closed", ErrMeterStoreCorrupted)
	}
	if m.broken {
		return fmt.Errorf("%w: usage WAL is faulted; reopen required", ErrMeterStoreCorrupted)
	}
	if ackSeq > m.lastSeq {
		return fmt.Errorf("%w: acknowledge seq %d exceeds latest recorded seq %d", ErrInvalidUsageEvent, ackSeq, m.lastSeq)
	}
	if ackSeq <= m.ackedSeq {
		return nil
	}
	if m.file != nil {
		if err := m.verifyOpenWALIdentityLocked(); err != nil {
			return err
		}
	}

	remaining := make([]MeteredRecord, 0, len(m.records))
	for _, rec := range m.records {
		if rec.Seq > ackSeq {
			remaining = append(remaining, rec)
		}
	}

	nextSeen := make(map[usageDedupeKey]uint64, len(m.seen))
	for k, s := range m.seen {
		nextSeen[k] = s
	}
	nextOrder := make([]usageDedupeKey, 0, len(m.seenOrder))
	excess := len(m.seenOrder) - m.maxDedupeKeys
	for _, k := range m.seenOrder {
		seq := nextSeen[k]
		if excess > 0 && seq <= ackSeq {
			delete(nextSeen, k)
			excess--
			continue
		}
		nextOrder = append(nextOrder, k)
	}

	if m.file != nil {
		if err := m.compactWALLocked(ackSeq, remaining, nextOrder, nextSeen); err != nil {
			m.storeHealthy = false
			return err
		}
		m.storeHealthy = true
	}

	m.ackedSeq = ackSeq
	m.records = remaining
	m.seen = nextSeen
	m.seenOrder = nextOrder
	return nil
}

func (m *UsageMeter) compactWALLocked(ackSeq uint64, remaining []MeteredRecord, order []usageDedupeKey, seen map[usageDedupeKey]uint64) error {
	var buf bytes.Buffer
	hdrBytes, err := json.Marshal(usageWALEntry{
		Kind:       "header",
		Magic:      usageWALMagic,
		RecordedAt: m.clock().UTC(),
	})
	if err != nil {
		return fmt.Errorf("marshal usage WAL header: %w", err)
	}
	buf.Write(hdrBytes)
	buf.WriteByte('\n')

	dedupeList := make([]usageDedupeEntry, 0, len(order))
	for _, k := range order {
		seq := seen[k]
		if seq <= ackSeq {
			dedupeList = append(dedupeList, usageDedupeEntry{
				TenantID:            k.tenantID,
				WorkspaceID:         k.workspaceID,
				WorkspaceGeneration: k.workspaceGeneration,
				IdempotencyKey:      k.idempotencyKey,
				Seq:                 seq,
			})
		}
	}
	cpBytes, err := json.Marshal(usageWALEntry{
		Kind:       "checkpoint",
		AckedSeq:   ackSeq,
		RecordedAt: m.clock().UTC(),
		Dedupe:     dedupeList,
	})
	if err != nil {
		return fmt.Errorf("marshal usage WAL checkpoint: %w", err)
	}
	buf.Write(cpBytes)
	buf.WriteByte('\n')
	for _, rec := range remaining {
		evCopy := rec.Event
		evBytes, err := json.Marshal(usageWALEntry{
			Kind:       "event",
			Seq:        rec.Seq,
			RecordedAt: rec.RecordedAt,
			Event:      &evCopy,
		})
		if err != nil {
			return fmt.Errorf("marshal compacted WAL event: %w", err)
		}
		buf.Write(evBytes)
		buf.WriteByte('\n')
	}
	// H7: Enforce identical 32 MiB ceiling on compacted WAL.
	if int64(buf.Len()) > maxUsageWALBytes {
		return ErrMeterBufferFull
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	dir := filepath.Dir(m.filePath)
	tmpPath := filepath.Join(dir, "."+filepath.Base(m.filePath)+".tmp-"+hex.EncodeToString(rnd[:]))
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create compacted usage WAL tmp: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write compacted usage WAL: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync compacted usage WAL: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close compacted usage WAL: %w", err)
	}
	if err := os.Rename(tmpPath, m.filePath); err != nil {
		return fmt.Errorf("rename compacted usage WAL: %w", err)
	}
	cleanupTmp = false

	// H5: Old inode is now replaced on disk! Close old handle immediately so no
	// subsequent write can ever silently target the unlinked inode; if dir sync
	// or reopen fails, mark broken=true fail-closed.
	oldFile := m.file
	m.file = nil
	_ = oldFile.Close()

	df, dErr := os.Open(dir)
	if dErr != nil {
		m.broken = true
		return fmt.Errorf("open usage WAL dir for sync: %w", dErr)
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil || closeErr != nil {
		m.broken = true
		return fmt.Errorf("sync usage WAL dir: %w", errors.Join(syncErr, closeErr))
	}

	reopened, err := openValidatedWALFile(m.filePath)
	if err != nil {
		m.broken = true
		return err
	}
	if _, err := reopened.Seek(0, io.SeekEnd); err != nil {
		_ = reopened.Close()
		m.broken = true
		return err
	}
	m.file = reopened
	m.fileSize = int64(buf.Len())
	return nil
}

// Stats returns a sanitized, tenant-free operational view of UsageMeter health.
func (m *UsageMeter) Stats() UsageMeterStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	return UsageMeterStats{
		PendingEvents:      len(m.records),
		LastSeq:            m.lastSeq,
		AckedSeq:           m.ackedSeq,
		RetainedDedupeKeys: len(m.seen),
		StoreHealthy:       m.storeHealthy && !m.broken,
	}
}

// Close flushes, closes the WAL handle, and releases the exclusive lock.
func (m *UsageMeter) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	var fErr error
	if m.file != nil {
		f := m.file
		m.file = nil
		fErr = f.Close()
	}
	if m.lockFile != nil {
		lf := m.lockFile
		m.lockFile = nil
		releaseUsageWALLock(lf)
	}
	return fErr
}
