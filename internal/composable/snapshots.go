package composable

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"time"

	"github.com/shell-echo/sandbox/instance"
)

const (
	snapshotIndexVersion             = 1
	maxSnapshotsPerTenant            = 32
	maxSnapshotsGlobal               = 256
	defaultMaxSnapshotBytesPerTenant = int64(2 << 30) // 2 GiB cumulative per tenant
	defaultMaxSnapshotBytesGlobal    = int64(8 << 30) // 8 GiB cumulative global
	maxSnapshotIndexBytes            = 4 << 20
	maxInMemorySnapshotSize          = 16 << 20
	maxSnapshotDescBytes             = 256
)

var (
	ErrSnapshotUnsupported = errors.New("workspace snapshots are not supported by the active storage backend")
	ErrSnapshotMissing     = errors.New("workspace snapshot not found")
	ErrSnapshotCorrupted   = errors.New("workspace snapshot archive failed integrity verification")
)

// SnapshotArchiveStats describes one archived workspace tar stream.
type SnapshotArchiveStats struct {
	EntryCount    int
	ExpandedBytes int64
	ArchiveBytes  int64
	SHA256        string
}

// WorkspaceSnapshotter bridges composable WorkspaceSessions to the underlying
// storage backend's kernel-confined tar archive and restore operations.
type WorkspaceSnapshotter interface {
	ArchiveSession(ctx context.Context, sessionID string, dst io.Writer) (SnapshotArchiveStats, error)
	RestoreSession(ctx context.Context, sessionID string, src io.Reader) error
}

// WorkspaceSnapshot is an immutable point-in-time snapshot of a tenant workspace.
type WorkspaceSnapshot struct {
	SnapshotID          string    `json:"snapshot_id"`
	TenantID            string    `json:"tenant_id"`
	WorkspaceID         string    `json:"workspace_id"`
	WorkspaceGeneration uint64    `json:"workspace_generation"`
	Name                string    `json:"name,omitempty"`
	Description         string    `json:"description,omitempty"`
	SHA256              string    `json:"sha256"`
	ArchiveBytes        int64     `json:"archive_bytes"`
	ExpandedBytes       int64     `json:"expanded_bytes"`
	EntryCount          int       `json:"entry_count"`
	CreatedAt           time.Time `json:"created_at"`
}

type snapshotIndexFile struct {
	Version   int                 `json:"version"`
	Snapshots []WorkspaceSnapshot `json:"snapshots"`
}

// SnapshotStore persists immutable workspace snapshot metadata and tar archives
// either in a dedicated local directory (0700/0600, atomic rename + fsync) or
// in bounded memory when dir is empty (for unit tests).
type SnapshotStore struct {
	mu                sync.Mutex
	dir               string
	records           map[string]WorkspaceSnapshot
	memData           map[string][]byte
	maxBytesPerTenant int64
	maxBytesGlobal    int64
}

// OpenSnapshotStore opens or initializes a SnapshotStore rooted at dir.
// When dir is empty, an ephemeral in-memory store is returned.
func OpenSnapshotStore(dir string) (*SnapshotStore, error) {
	s := &SnapshotStore{
		records:           make(map[string]WorkspaceSnapshot),
		maxBytesPerTenant: defaultMaxSnapshotBytesPerTenant,
		maxBytesGlobal:    defaultMaxSnapshotBytesGlobal,
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		s.memData = make(map[string][]byte)
		return s, nil
	}
	cleanDir := filepath.Clean(dir)
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("create snapshot store dir: %w", err)
	}
	s.dir = cleanDir
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// SetByteQuotas overrides the cumulative per-tenant and global archive byte
// ceilings enforced by this SnapshotStore (positive values only).
func (s *SnapshotStore) SetByteQuotas(perTenant, global int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if perTenant > 0 {
		s.maxBytesPerTenant = perTenant
	}
	if global > 0 {
		s.maxBytesGlobal = global
	}
}

func (s *SnapshotStore) indexPath() string {
	return filepath.Join(s.dir, "index.json")
}

func (s *SnapshotStore) archivePath(rec WorkspaceSnapshot) string {
	sum := sha256.Sum256([]byte(rec.TenantID))
	tenantDir := hex.EncodeToString(sum[:8])
	return filepath.Join(s.dir, tenantDir, rec.SnapshotID+".tar")
}

func (s *SnapshotStore) load() error {
	f, err := os.Open(s.indexPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open snapshot index: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat snapshot index: %w", err)
	}
	if info.Size() > maxSnapshotIndexBytes {
		return fmt.Errorf("snapshot index exceeds %d bytes", maxSnapshotIndexBytes)
	}
	dec := json.NewDecoder(io.LimitReader(f, maxSnapshotIndexBytes+1))
	dec.DisallowUnknownFields()
	var idx snapshotIndexFile
	if err := dec.Decode(&idx); err != nil {
		return fmt.Errorf("decode snapshot index: %w", err)
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return errors.New("snapshot index contains trailing JSON data")
	}
	if idx.Version != snapshotIndexVersion {
		return fmt.Errorf("unsupported snapshot index version %d", idx.Version)
	}
	for _, rec := range idx.Snapshots {
		if rec.SnapshotID == "" || rec.TenantID == "" || rec.WorkspaceID == "" || rec.SHA256 == "" {
			return errors.New("invalid snapshot index record")
		}
		if err := instance.ValidateID(rec.SnapshotID); err != nil {
			return fmt.Errorf("invalid snapshot id in index: %w", err)
		}
		s.records[rec.SnapshotID] = rec
	}
	return nil
}

func (s *SnapshotStore) persistLocked() error {
	if s.dir == "" {
		return nil
	}
	list := make([]WorkspaceSnapshot, 0, len(s.records))
	for _, rec := range s.records {
		list = append(list, rec)
	}
	slices.SortFunc(list, func(a, b WorkspaceSnapshot) int {
		if !a.CreatedAt.Equal(b.CreatedAt) {
			if a.CreatedAt.Before(b.CreatedAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.SnapshotID, b.SnapshotID)
	})

	tmp, err := os.CreateTemp(s.dir, ".snapshot-index-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp snapshot index: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := json.NewEncoder(tmp).Encode(snapshotIndexFile{
		Version:   snapshotIndexVersion,
		Snapshots: list,
	}); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, s.indexPath()); err != nil {
		return err
	}
	if dirF, err := os.Open(s.dir); err == nil {
		_ = dirF.Sync()
		_ = dirF.Close()
	}
	return nil
}

func (s *SnapshotStore) remainingByteBudgetLocked(tenantID string) (tenantRem, globalRem int64) {
	var tenantBytes, globalBytes int64
	for _, rec := range s.records {
		globalBytes += rec.ArchiveBytes
		if rec.TenantID == tenantID {
			tenantBytes += rec.ArchiveBytes
		}
	}
	tenantRem = s.maxBytesPerTenant - tenantBytes
	globalRem = s.maxBytesGlobal - globalBytes
	return tenantRem, globalRem
}

func (s *SnapshotStore) checkCapacityLocked(tenantID string, additionalBytes int64) error {
	if len(s.records) >= maxSnapshotsGlobal {
		return fmt.Errorf("%w: global snapshot ceiling (%d) reached", ErrCapacityExceeded, maxSnapshotsGlobal)
	}
	tenantCount := 0
	var tenantBytes, globalBytes int64
	for _, rec := range s.records {
		globalBytes += rec.ArchiveBytes
		if rec.TenantID == tenantID {
			tenantCount++
			tenantBytes += rec.ArchiveBytes
		}
	}
	if tenantCount >= maxSnapshotsPerTenant {
		return fmt.Errorf("%w: tenant snapshot ceiling (%d) reached", ErrCapacityExceeded, maxSnapshotsPerTenant)
	}
	if additionalBytes < 0 {
		additionalBytes = 0
	}
	if s.maxBytesGlobal > 0 && globalBytes+additionalBytes > s.maxBytesGlobal {
		return fmt.Errorf("%w: global snapshot byte quota (%d bytes) exceeded", ErrCapacityExceeded, s.maxBytesGlobal)
	}
	if s.maxBytesPerTenant > 0 && tenantBytes+additionalBytes > s.maxBytesPerTenant {
		return fmt.Errorf("%w: tenant snapshot byte quota (%d bytes) exceeded", ErrCapacityExceeded, s.maxBytesPerTenant)
	}
	return nil
}

func validateSnapshotName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 64 {
		return fmt.Errorf("%w: snapshot name exceeds 64 characters", ErrInvalidWorkspace)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok || (i == 0 && (c == '.' || c == '-' || c == '_')) {
			return fmt.Errorf("%w: invalid snapshot name %q", ErrInvalidWorkspace, name)
		}
	}
	return nil
}

func randomSnapshotID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "snap-" + hex.EncodeToString(raw[:]), nil
}

// CreateSnapshotForTenant archives a ready workspace's persistent session into
// an immutable, SHA-256-verified snapshot owned strictly by tenantID.
func (m *Manager) CreateSnapshotForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	name, description string,
) (WorkspaceSnapshot, error) {
	if err := m.checkRecovered(); err != nil {
		return WorkspaceSnapshot{}, err
	}
	if m.snapshotter == nil || m.snapshots == nil {
		return WorkspaceSnapshot{}, ErrSnapshotUnsupported
	}
	if err := instance.ValidateID(workspaceID); err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	if strings.TrimSpace(tenantID) == "" {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: tenant_id is required", ErrInvalidWorkspace)
	}
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	if err := validateSnapshotName(name); err != nil {
		return WorkspaceSnapshot{}, err
	}
	if len(description) > maxSnapshotDescBytes || strings.ContainsRune(description, 0) {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: description exceeds %d bytes or contains NUL", ErrInvalidWorkspace, maxSnapshotDescBytes)
	}

	m.snapshots.mu.Lock()
	capErr := m.snapshots.checkCapacityLocked(tenantID, 0)
	tenantRem, globalRem := m.snapshots.remainingByteBudgetLocked(tenantID)
	m.snapshots.mu.Unlock()
	if capErr != nil {
		return WorkspaceSnapshot{}, capErr
	}
	maxStreamBytes := min(tenantRem, globalRem)
	if maxStreamBytes <= 0 {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: snapshot byte quota exhausted", ErrCapacityExceeded)
	}

	unlockSession := m.lockWorkspaceSession(WorkspaceStoreKey(tenantID, workspaceID))
	defer unlockSession()

	ws, ok := m.store.GetWorkspaceForTenant(tenantID, workspaceID)
	if !ok {
		return WorkspaceSnapshot{}, ErrWorkspaceMissing
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return WorkspaceSnapshot{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceReady {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: workspace %q is in state %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if ws.SessionID == "" {
		return WorkspaceSnapshot{}, ErrSnapshotUnsupported
	}

	snapID, err := randomSnapshotID()
	if err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("generate snapshot id: %w", err)
	}

	rec := WorkspaceSnapshot{
		SnapshotID:          snapID,
		TenantID:            tenantID,
		WorkspaceID:         workspaceID,
		WorkspaceGeneration: ws.Generation,
		Name:                name,
		Description:         description,
		CreatedAt:           m.clock().UTC(),
	}

	if m.snapshots.dir == "" {
		var buf bytes.Buffer
		lw := &limitedMemWriter{buf: &buf, max: maxInMemorySnapshotSize}
		stats, err := m.snapshotter.ArchiveSession(ctx, ws.SessionID, lw)
		if err != nil {
			return WorkspaceSnapshot{}, err
		}
		sum := sha256.Sum256(buf.Bytes())
		digest := "sha256:" + hex.EncodeToString(sum[:])
		if stats.SHA256 != "" && stats.SHA256 != digest {
			return WorkspaceSnapshot{}, fmt.Errorf("%w: archive digest mismatch", ErrSnapshotCorrupted)
		}
		rec.SHA256 = digest
		rec.ArchiveBytes = int64(buf.Len())
		rec.ExpandedBytes = stats.ExpandedBytes
		rec.EntryCount = stats.EntryCount

		m.snapshots.mu.Lock()
		defer m.snapshots.mu.Unlock()
		if err := m.snapshots.checkCapacityLocked(tenantID, rec.ArchiveBytes); err != nil {
			return WorkspaceSnapshot{}, err
		}
		m.snapshots.records[snapID] = rec
		m.snapshots.memData[snapID] = buf.Bytes()
		return rec, nil
	}

	targetPath := m.snapshots.archivePath(rec)
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("create tenant snapshot dir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".snap-*.tmp")
	if err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("create temp snapshot archive: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return WorkspaceSnapshot{}, err
	}

	hasher := sha256.New()
	cw := &countingMultiWriter{w: io.MultiWriter(tmp, hasher), max: maxStreamBytes}
	stats, err := m.snapshotter.ArchiveSession(ctx, ws.SessionID, cw)
	if err != nil {
		_ = tmp.Close()
		return WorkspaceSnapshot{}, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return WorkspaceSnapshot{}, err
	}
	if err := tmp.Close(); err != nil {
		return WorkspaceSnapshot{}, err
	}
	digest := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
	if stats.SHA256 != "" && stats.SHA256 != digest {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: archive digest mismatch", ErrSnapshotCorrupted)
	}

	rec.SHA256 = digest
	rec.ArchiveBytes = cw.n
	rec.ExpandedBytes = stats.ExpandedBytes
	rec.EntryCount = stats.EntryCount

	m.snapshots.mu.Lock()
	defer m.snapshots.mu.Unlock()
	if err := m.snapshots.checkCapacityLocked(tenantID, rec.ArchiveBytes); err != nil {
		return WorkspaceSnapshot{}, err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("commit snapshot archive: %w", err)
	}
	cleanupTmp = false
	m.snapshots.records[snapID] = rec
	if err := m.snapshots.persistLocked(); err != nil {
		delete(m.snapshots.records, snapID)
		_ = os.Remove(targetPath)
		return WorkspaceSnapshot{}, err
	}
	return rec, nil
}

// ListSnapshotsForTenant lists immutable snapshots owned by tenantID. When
// workspaceID is non-empty, results are filtered to snapshots taken from that workspace.
func (m *Manager) ListSnapshotsForTenant(tenantID, workspaceID string) ([]WorkspaceSnapshot, error) {
	if m.snapshotter == nil || m.snapshots == nil {
		return nil, ErrSnapshotUnsupported
	}
	if strings.TrimSpace(tenantID) == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidWorkspace)
	}
	if workspaceID != "" {
		if err := instance.ValidateID(workspaceID); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
		}
	}
	m.snapshots.mu.Lock()
	defer m.snapshots.mu.Unlock()
	out := make([]WorkspaceSnapshot, 0)
	for _, rec := range m.snapshots.records {
		if rec.TenantID != tenantID {
			continue
		}
		if workspaceID != "" && rec.WorkspaceID != workspaceID {
			continue
		}
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b WorkspaceSnapshot) int {
		if !a.CreatedAt.Equal(b.CreatedAt) {
			if a.CreatedAt.After(b.CreatedAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.SnapshotID, b.SnapshotID)
	})
	return out, nil
}

// RestoreSnapshotForTenant verifies the SHA-256 integrity of snapshotID (which
// must belong to tenantID) and atomically restores it into workspaceID. Because
// any same-tenant snapshot can be restored into any same-tenant ready workspace,
// this supports both in-place rollback and cross-workspace cloning/forking.
func (m *Manager) RestoreSnapshotForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	snapshotID string,
) (WorkspaceSnapshot, error) {
	if err := m.checkRecovered(); err != nil {
		return WorkspaceSnapshot{}, err
	}
	if m.snapshotter == nil || m.snapshots == nil {
		return WorkspaceSnapshot{}, ErrSnapshotUnsupported
	}
	if err := instance.ValidateID(workspaceID); err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	if err := instance.ValidateID(snapshotID); err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	if strings.TrimSpace(tenantID) == "" {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: tenant_id is required", ErrInvalidWorkspace)
	}

	unlockSession := m.lockWorkspaceSession(WorkspaceStoreKey(tenantID, workspaceID))
	defer unlockSession()

	ws, ok := m.store.GetWorkspaceForTenant(tenantID, workspaceID)
	if !ok {
		return WorkspaceSnapshot{}, ErrWorkspaceMissing
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return WorkspaceSnapshot{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceReady {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: workspace %q is in state %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if ws.SessionID == "" {
		return WorkspaceSnapshot{}, ErrSnapshotUnsupported
	}

	m.snapshots.mu.Lock()
	rec, exists := m.snapshots.records[snapshotID]
	var memCopy []byte
	if exists && rec.TenantID == tenantID && m.snapshots.dir == "" {
		raw := m.snapshots.memData[snapshotID]
		memCopy = append([]byte(nil), raw...)
	}
	m.snapshots.mu.Unlock()
	if !exists || rec.TenantID != tenantID {
		return WorkspaceSnapshot{}, ErrSnapshotMissing
	}

	if m.snapshots.dir == "" {
		sum := sha256.Sum256(memCopy)
		if "sha256:"+hex.EncodeToString(sum[:]) != rec.SHA256 {
			return WorkspaceSnapshot{}, ErrSnapshotCorrupted
		}
		if err := m.snapshotter.RestoreSession(ctx, ws.SessionID, bytes.NewReader(memCopy)); err != nil {
			return WorkspaceSnapshot{}, err
		}
		return rec, nil
	}

	archivePath := m.snapshots.archivePath(rec)
	// First pass: verify full SHA-256 digest before touching workspace state.
	fCheck, err := os.Open(archivePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return WorkspaceSnapshot{}, ErrSnapshotCorrupted
		}
		return WorkspaceSnapshot{}, fmt.Errorf("open snapshot archive: %w", err)
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, fCheck); err != nil {
		_ = fCheck.Close()
		return WorkspaceSnapshot{}, fmt.Errorf("verify snapshot archive: %w", err)
	}
	if "sha256:"+hex.EncodeToString(hasher.Sum(nil)) != rec.SHA256 {
		_ = fCheck.Close()
		return WorkspaceSnapshot{}, ErrSnapshotCorrupted
	}
	if _, err := fCheck.Seek(0, io.SeekStart); err != nil {
		_ = fCheck.Close()
		return WorkspaceSnapshot{}, err
	}
	defer fCheck.Close()

	if err := m.snapshotter.RestoreSession(ctx, ws.SessionID, fCheck); err != nil {
		return WorkspaceSnapshot{}, err
	}
	return rec, nil
}

// DeleteSnapshotForTenant permanently deletes a snapshot owned by tenantID.
func (m *Manager) DeleteSnapshotForTenant(ctx context.Context, tenantID, snapshotID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.snapshotter == nil || m.snapshots == nil {
		return ErrSnapshotUnsupported
	}
	if err := instance.ValidateID(snapshotID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	if strings.TrimSpace(tenantID) == "" {
		return fmt.Errorf("%w: tenant_id is required", ErrInvalidWorkspace)
	}
	m.snapshots.mu.Lock()
	defer m.snapshots.mu.Unlock()
	rec, exists := m.snapshots.records[snapshotID]
	if !exists || rec.TenantID != tenantID {
		return ErrSnapshotMissing
	}
	delete(m.snapshots.records, snapshotID)
	if m.snapshots.dir == "" {
		delete(m.snapshots.memData, snapshotID)
		return nil
	}
	if err := m.snapshots.persistLocked(); err != nil {
		m.snapshots.records[snapshotID] = rec
		return err
	}
	if err := os.Remove(m.snapshots.archivePath(rec)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove snapshot archive: %w", err)
	}
	return nil
}

type limitedMemWriter struct {
	buf *bytes.Buffer
	max int
}

func (w *limitedMemWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		return 0, fmt.Errorf("%w: in-memory snapshot exceeds %d bytes", ErrCapacityExceeded, w.max)
	}
	return w.buf.Write(p)
}

type countingMultiWriter struct {
	w   io.Writer
	n   int64
	max int64
}

func (c *countingMultiWriter) Write(p []byte) (int, error) {
	if c.max > 0 && c.n+int64(len(p)) > c.max {
		return 0, fmt.Errorf("%w: snapshot archive exceeds remaining byte quota (%d bytes)", ErrCapacityExceeded, c.max)
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
