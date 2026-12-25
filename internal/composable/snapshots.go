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
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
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
	ErrSnapshotProtected   = errors.New("workspace snapshot is pinned by active hibernation lifecycle")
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
	SnapshotID          string     `json:"snapshot_id"`
	TenantID            string     `json:"tenant_id"`
	WorkspaceID         string     `json:"workspace_id"`
	WorkspaceGeneration uint64     `json:"workspace_generation"`
	ParentSnapshotID    string     `json:"parent_snapshot_id,omitempty"`
	SourceWorkspaceID   string     `json:"source_workspace_id,omitempty"`
	Name                string     `json:"name,omitempty"`
	Description         string     `json:"description,omitempty"`
	SHA256              string     `json:"sha256"`
	ArchiveBytes        int64      `json:"archive_bytes"`
	ExpandedBytes       int64      `json:"expanded_bytes"`
	EntryCount          int        `json:"entry_count"`
	Encrypted           bool       `json:"encrypted,omitempty"`
	KeyDomain           string     `json:"key_domain,omitempty"`
	LifecyclePinned     bool       `json:"lifecycle_pinned,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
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
	ext := ".tar"
	if rec.Encrypted {
		ext = ".tar.enc"
	}
	return filepath.Join(s.dir, tenantDir, rec.SnapshotID+ext)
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
	if len(idx.Snapshots) > maxSnapshotsGlobal {
		return fmt.Errorf("snapshot index exceeds global limit (%d)", maxSnapshotsGlobal)
	}
	for _, rec := range idx.Snapshots {
		if rec.SnapshotID == "" || rec.TenantID == "" || rec.WorkspaceID == "" || !strings.HasPrefix(rec.SHA256, "sha256:") || len(rec.SHA256) != len("sha256:")+64 {
			return errors.New("invalid snapshot index record")
		}
		if rec.ArchiveBytes < 0 || rec.ExpandedBytes < 0 || rec.EntryCount < 0 {
			return errors.New("negative snapshot size or entry count in index")
		}
		if rec.Encrypted && strings.TrimSpace(rec.KeyDomain) == "" {
			return errors.New("encrypted snapshot missing key_domain in index")
		}
		if err := instance.ValidateID(rec.SnapshotID); err != nil {
			return fmt.Errorf("invalid snapshot id in index: %w", err)
		}
		if err := instance.ValidateID(rec.WorkspaceID); err != nil {
			return fmt.Errorf("invalid workspace id in index: %w", err)
		}
		if _, dup := s.records[rec.SnapshotID]; dup {
			return fmt.Errorf("duplicate snapshot id %q in index", rec.SnapshotID)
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
	dirF, err := os.Open(s.dir)
	if err != nil {
		return fmt.Errorf("open snapshot index dir for sync: %w", err)
	}
	syncErr := dirF.Sync()
	closeErr := dirF.Close()
	if syncErr != nil || closeErr != nil {
		return fmt.Errorf("sync snapshot index dir: %w", errors.Join(syncErr, closeErr))
	}
	return nil
}

func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir for sync: %w", err)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil || closeErr != nil {
		return fmt.Errorf("sync dir: %w", errors.Join(syncErr, closeErr))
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

func (s *SnapshotStore) purgeExpiredLocked(now time.Time) {
	var expired []WorkspaceSnapshot
	for _, rec := range s.records {
		// M8: Never expire snapshots pinned by active hibernation lifecycle.
		if rec.LifecyclePinned {
			continue
		}
		if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
			expired = append(expired, rec)
		}
	}
	if len(expired) == 0 {
		return
	}
	if s.dir == "" {
		for _, rec := range expired {
			delete(s.records, rec.SnapshotID)
			delete(s.memData, rec.SnapshotID)
		}
		return
	}
	syncedDirs := make(map[string]struct{})
	var removed []WorkspaceSnapshot
	for _, rec := range expired {
		archPath := s.archivePath(rec)
		if err := os.Remove(archPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			// Keep index entry so failed unlinks remain visible for retry & orphan verification.
			continue
		}
		syncedDirs[filepath.Dir(archPath)] = struct{}{}
		delete(s.records, rec.SnapshotID)
		removed = append(removed, rec)
	}
	for d := range syncedDirs {
		_ = syncDirectory(d)
	}
	if len(removed) > 0 {
		if err := s.persistLocked(); err != nil {
			for _, rec := range removed {
				s.records[rec.SnapshotID] = rec
			}
		}
	}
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
	return m.CreateSnapshotWithOptions(ctx, tenantID, workspaceID, expectedWSGen, CreateSnapshotOptions{
		Name:        name,
		Description: description,
	})
}

// CreateSnapshotWithOptions archives a workspace with full ADR 0058 security
// controls (slot quiescing, TTL, lineage, dedicated-key-domain encryption, and
// audit trail).
func (m *Manager) CreateSnapshotWithOptions(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	opts CreateSnapshotOptions,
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
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return WorkspaceSnapshot{}, err
	}
	defer releaseOp()
	name := strings.TrimSpace(opts.Name)
	description := strings.TrimSpace(opts.Description)
	if err := validateSnapshotName(name); err != nil {
		return WorkspaceSnapshot{}, err
	}
	if len(description) > maxSnapshotDescBytes || strings.ContainsRune(description, 0) {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: description exceeds %d bytes or contains NUL", ErrInvalidWorkspace, maxSnapshotDescBytes)
	}
	parentID := strings.TrimSpace(opts.ParentSnapshotID)
	if parentID != "" {
		if err := instance.ValidateID(parentID); err != nil {
			return WorkspaceSnapshot{}, fmt.Errorf("%w: invalid parent_snapshot_id: %v", ErrInvalidWorkspace, err)
		}
		m.snapshots.mu.Lock()
		parentRec, exists := m.snapshots.records[parentID]
		m.snapshots.mu.Unlock()
		if !exists || parentRec.TenantID != tenantID {
			return WorkspaceSnapshot{}, fmt.Errorf("%w: parent snapshot %q not found for tenant", ErrSnapshotMissing, parentID)
		}
	}

	m.snapshots.mu.Lock()
	m.snapshots.purgeExpiredLocked(m.clock().UTC())
	capErr := m.snapshots.checkCapacityLocked(tenantID, 0)
	tenantRem, globalRem := m.snapshots.remainingByteBudgetLocked(tenantID)
	m.snapshots.mu.Unlock()
	if capErr != nil {
		return WorkspaceSnapshot{}, capErr
	}
	maxStreamBytes := min(tenantRem, globalRem)
	// M9: Align archive creation limit with snapshot.DefaultLimits().MaxArchiveBytes
	// so creation and verification enforce one unified size ceiling.
	if hardMax := snapshot.DefaultLimits().MaxArchiveBytes; hardMax > 0 && maxStreamBytes > hardMax {
		maxStreamBytes = hardMax
	}
	if maxStreamBytes <= 0 {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: snapshot byte quota exhausted", ErrCapacityExceeded)
	}

	unlockSession := m.lockWorkspaceSession(WorkspaceStoreKey(tenantID, workspaceID))
	defer unlockSession()

	ws, ok := m.store.GetWorkspaceExact(tenantID, workspaceID)
	if !ok {
		return WorkspaceSnapshot{}, ErrWorkspaceMissing
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return WorkspaceSnapshot{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceReady {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: workspace %q is in state %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if m.snapshotPolicy.RequireQuiescedSlots && hasActiveSlots(ws) {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: workspace %q must detach active slots before snapshotting", ErrWorkspaceBusy, workspaceID)
	}
	if ws.SessionID == "" {
		return WorkspaceSnapshot{}, ErrSnapshotUnsupported
	}

	snapID, err := randomSnapshotID()
	if err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("generate snapshot id: %w", err)
	}

	now := m.clock().UTC()
	rec := WorkspaceSnapshot{
		SnapshotID:          snapID,
		TenantID:            tenantID,
		WorkspaceID:         workspaceID,
		WorkspaceGeneration: ws.Generation,
		ParentSnapshotID:    parentID,
		SourceWorkspaceID:   workspaceID,
		Name:                name,
		Description:         description,
		CreatedAt:           now,
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = m.snapshotPolicy.DefaultTTL
	}
	if ttl > 0 {
		exp := now.Add(ttl)
		rec.ExpiresAt = &exp
	}
	enc := m.snapshotPolicy.Encryptor
	if enc != nil {
		rec.Encrypted = true
		rec.KeyDomain = enc.KeyDomain()
	}

	if m.snapshots.dir == "" || enc != nil {
		var buf bytes.Buffer
		limit := int(min(maxStreamBytes, int64(maxInMemorySnapshotSize)))
		if enc != nil && m.snapshots.dir != "" && maxStreamBytes > int64(maxInMemorySnapshotSize) {
			limit = int(min(maxStreamBytes, 64<<20))
		}
		lw := &limitedMemWriter{buf: &buf, max: limit}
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
		rec.ExpandedBytes = stats.ExpandedBytes
		rec.EntryCount = stats.EntryCount

		payload := buf.Bytes()
		if enc != nil {
			sealed, err := enc.Seal(payload, snapshotAAD(rec))
			if err != nil {
				return WorkspaceSnapshot{}, fmt.Errorf("encrypt snapshot archive: %w", err)
			}
			payload = sealed
		}
		rec.ArchiveBytes = int64(len(payload))

		if m.snapshots.dir == "" {
			m.snapshots.mu.Lock()
			if err := m.snapshots.checkCapacityLocked(tenantID, rec.ArchiveBytes); err != nil {
				m.snapshots.mu.Unlock()
				return WorkspaceSnapshot{}, err
			}
			m.snapshots.records[snapID] = rec
			m.snapshots.memData[snapID] = payload
			m.snapshots.mu.Unlock()
			m.emitSnapshotAudit(SnapshotAuditEvent{
				Action:            SnapshotAuditCreate,
				TenantID:          tenantID,
				WorkspaceID:       workspaceID,
				SourceWorkspaceID: workspaceID,
				SnapshotID:        snapID,
				OldGeneration:     ws.Generation,
				NewGeneration:     ws.Generation,
				ActorID:           opts.ActorID,
				ActorType:         opts.ActorType,
				Timestamp:         now,
			})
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
		if _, err := tmp.Write(payload); err != nil {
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

		m.snapshots.mu.Lock()
		if err := m.snapshots.checkCapacityLocked(tenantID, rec.ArchiveBytes); err != nil {
			m.snapshots.mu.Unlock()
			return WorkspaceSnapshot{}, err
		}
		if err := os.Rename(tmpPath, targetPath); err != nil {
			m.snapshots.mu.Unlock()
			return WorkspaceSnapshot{}, fmt.Errorf("commit snapshot archive: %w", err)
		}
		cleanupTmp = false
		if err := syncDirectory(filepath.Dir(targetPath)); err != nil {
			_ = os.Remove(targetPath)
			m.snapshots.mu.Unlock()
			return WorkspaceSnapshot{}, fmt.Errorf("sync snapshot archive dir: %w", err)
		}
		m.snapshots.records[snapID] = rec
		if err := m.snapshots.persistLocked(); err != nil {
			delete(m.snapshots.records, snapID)
			_ = os.Remove(targetPath)
			m.snapshots.mu.Unlock()
			return WorkspaceSnapshot{}, err
		}
		m.snapshots.mu.Unlock()
		m.emitSnapshotAudit(SnapshotAuditEvent{
			Action:            SnapshotAuditCreate,
			TenantID:          tenantID,
			WorkspaceID:       workspaceID,
			SourceWorkspaceID: workspaceID,
			SnapshotID:        snapID,
			OldGeneration:     ws.Generation,
			NewGeneration:     ws.Generation,
			ActorID:           opts.ActorID,
			ActorType:         opts.ActorType,
			Timestamp:         now,
		})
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
	if err := m.snapshots.checkCapacityLocked(tenantID, rec.ArchiveBytes); err != nil {
		m.snapshots.mu.Unlock()
		return WorkspaceSnapshot{}, err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		m.snapshots.mu.Unlock()
		return WorkspaceSnapshot{}, fmt.Errorf("commit snapshot archive: %w", err)
	}
	cleanupTmp = false
	if err := syncDirectory(filepath.Dir(targetPath)); err != nil {
		_ = os.Remove(targetPath)
		m.snapshots.mu.Unlock()
		return WorkspaceSnapshot{}, fmt.Errorf("sync snapshot archive dir: %w", err)
	}
	m.snapshots.records[snapID] = rec
	if err := m.snapshots.persistLocked(); err != nil {
		delete(m.snapshots.records, snapID)
		_ = os.Remove(targetPath)
		m.snapshots.mu.Unlock()
		return WorkspaceSnapshot{}, err
	}
	m.snapshots.mu.Unlock()
	m.emitSnapshotAudit(SnapshotAuditEvent{
		Action:            SnapshotAuditCreate,
		TenantID:          tenantID,
		WorkspaceID:       workspaceID,
		SourceWorkspaceID: workspaceID,
		SnapshotID:        snapID,
		OldGeneration:     ws.Generation,
		NewGeneration:     ws.Generation,
		ActorID:           opts.ActorID,
		ActorType:         opts.ActorType,
		Timestamp:         now,
	})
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

func (m *Manager) readVerifiedSnapshotBytes(tenantID, snapshotID string) ([]byte, WorkspaceSnapshot, error) {
	m.snapshots.mu.Lock()
	rec, exists := m.snapshots.records[snapshotID]
	var memCopy []byte
	if exists && rec.TenantID == tenantID && m.snapshots.dir == "" {
		raw := m.snapshots.memData[snapshotID]
		memCopy = append([]byte(nil), raw...)
	}
	m.snapshots.mu.Unlock()
	if !exists || rec.TenantID != tenantID {
		return nil, WorkspaceSnapshot{}, ErrSnapshotMissing
	}
	if !rec.LifecyclePinned && rec.ExpiresAt != nil && !m.clock().UTC().Before(*rec.ExpiresAt) {
		return nil, WorkspaceSnapshot{}, ErrSnapshotExpired
	}

	// M9: Enforce the same archive size ceiling as creation (DefaultLimits.MaxArchiveBytes).
	maxAllowed := snapshot.DefaultLimits().MaxArchiveBytes
	if maxAllowed <= 0 {
		maxAllowed = 512 << 20
	}
	maxRead := maxAllowed + 4096 // room for encryption envelope overhead
	if rec.ArchiveBytes > 0 && rec.ArchiveBytes+4096 < maxRead {
		maxRead = rec.ArchiveBytes + 4096
	}

	var stored []byte
	if m.snapshots.dir == "" {
		stored = memCopy
	} else {
		archivePath := m.snapshots.archivePath(rec)
		f, err := os.Open(archivePath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, WorkspaceSnapshot{}, ErrSnapshotCorrupted
			}
			return nil, WorkspaceSnapshot{}, fmt.Errorf("read snapshot archive: %w", err)
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, maxRead+1))
		if err != nil {
			return nil, WorkspaceSnapshot{}, fmt.Errorf("read snapshot archive: %w", err)
		}
		if int64(len(raw)) > maxRead {
			return nil, WorkspaceSnapshot{}, fmt.Errorf("%w: snapshot archive on disk exceeds bounded size", ErrSnapshotCorrupted)
		}
		stored = raw
	}

	plain := stored
	if rec.Encrypted {
		if m.snapshotPolicy.Encryptor == nil || m.snapshotPolicy.Encryptor.KeyDomain() != rec.KeyDomain {
			return nil, WorkspaceSnapshot{}, fmt.Errorf("%w: snapshot key domain %q unavailable", ErrSnapshotCorrupted, rec.KeyDomain)
		}
		opened, err := m.snapshotPolicy.Encryptor.Open(stored, snapshotAAD(rec))
		if err != nil {
			return nil, WorkspaceSnapshot{}, err
		}
		plain = opened
	}
	sum := sha256.Sum256(plain)
	if "sha256:"+hex.EncodeToString(sum[:]) != rec.SHA256 {
		return nil, WorkspaceSnapshot{}, ErrSnapshotCorrupted
	}
	return plain, rec, nil
}

// SupportsSnapshots reports whether workspace snapshot archiving and restoring
// are configured on this Manager.
func (m *Manager) SupportsSnapshots() bool {
	return m != nil && m.snapshotter != nil && m.snapshots != nil
}

// VerifySnapshotForTenant verifies that snapshotID exists, belongs to tenantID,
// has not expired, decrypts (if encrypted), and matches its recorded SHA-256
// digest without returning raw workspace content (ADR 0062). Unencrypted disk
// archives are verified by streaming SHA-256 directly without full-buffer RAM load.
func (m *Manager) VerifySnapshotForTenant(tenantID, snapshotID string) (WorkspaceSnapshot, error) {
	if !m.SupportsSnapshots() {
		return WorkspaceSnapshot{}, ErrSnapshotUnsupported
	}
	if strings.TrimSpace(tenantID) == "" {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: tenant_id is required", ErrInvalidWorkspace)
	}
	if err := instance.ValidateID(snapshotID); err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	m.snapshots.mu.Lock()
	rec, exists := m.snapshots.records[snapshotID]
	diskDir := m.snapshots.dir
	m.snapshots.mu.Unlock()
	if !exists || rec.TenantID != tenantID {
		return WorkspaceSnapshot{}, ErrSnapshotMissing
	}
	if !rec.LifecyclePinned && rec.ExpiresAt != nil && !m.clock().UTC().Before(*rec.ExpiresAt) {
		return WorkspaceSnapshot{}, ErrSnapshotExpired
	}
	if diskDir != "" && !rec.Encrypted {
		maxAllowed := snapshot.DefaultLimits().MaxArchiveBytes
		if maxAllowed <= 0 {
			maxAllowed = 512 << 20
		}
		f, err := os.Open(m.snapshots.archivePath(rec))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return WorkspaceSnapshot{}, ErrSnapshotCorrupted
			}
			return WorkspaceSnapshot{}, fmt.Errorf("open snapshot archive for verify: %w", err)
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, maxAllowed+1))
		if err != nil {
			return WorkspaceSnapshot{}, fmt.Errorf("hash snapshot archive: %w", err)
		}
		if n > maxAllowed || (rec.ArchiveBytes > 0 && n != rec.ArchiveBytes) {
			return WorkspaceSnapshot{}, ErrSnapshotCorrupted
		}
		if "sha256:"+hex.EncodeToString(h.Sum(nil)) != rec.SHA256 {
			return WorkspaceSnapshot{}, ErrSnapshotCorrupted
		}
		return rec, nil
	}
	_, verified, err := m.readVerifiedSnapshotBytes(tenantID, snapshotID)
	if err != nil {
		return WorkspaceSnapshot{}, err
	}
	return verified, nil
}

// SetSnapshotLifecyclePin marks or unmarks snapshotID as protected by active
// hibernation lifecycle so ordinary delete and TTL expiry cannot remove it (M8).
func (m *Manager) SetSnapshotLifecyclePin(tenantID, snapshotID string, pinned bool) error {
	if !m.SupportsSnapshots() {
		return ErrSnapshotUnsupported
	}
	m.snapshots.mu.Lock()
	defer m.snapshots.mu.Unlock()
	rec, exists := m.snapshots.records[snapshotID]
	if !exists || rec.TenantID != tenantID {
		return ErrSnapshotMissing
	}
	if rec.LifecyclePinned == pinned {
		return nil
	}
	prev := rec
	rec.LifecyclePinned = pinned
	m.snapshots.records[snapshotID] = rec
	if err := m.snapshots.persistLocked(); err != nil {
		m.snapshots.records[snapshotID] = prev
		return err
	}
	return nil
}

// SnapshotStoreDir returns the backing snapshot directory when configured on disk.
func (m *Manager) SnapshotStoreDir() string {
	if m == nil || m.snapshots == nil {
		return ""
	}
	return m.snapshots.dir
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
	return m.RestoreSnapshotWithOptions(ctx, tenantID, workspaceID, expectedWSGen, snapshotID, RestoreSnapshotOptions{})
}

// RestoreSnapshotWithOptions restores a verified snapshot with full ADR 0058
// protections: rollback authorization, slot quiescing, expiry checks, envelope
// decryption, optional pre-clone credential scrubbing, monotonic workspace
// generation increment, active Python code context invalidation, and immutable
// audit trail emission.
func (m *Manager) RestoreSnapshotWithOptions(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	snapshotID string,
	opts RestoreSnapshotOptions,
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
	tenantID, releaseOp, err := m.enterWorkspaceOperation(ctx, tenantID, workspaceID)
	if err != nil {
		return WorkspaceSnapshot{}, err
	}
	defer releaseOp()

	unlockSession := m.lockWorkspaceSession(WorkspaceStoreKey(tenantID, workspaceID))
	defer unlockSession()

	ws, ok := m.store.GetWorkspaceExact(tenantID, workspaceID)
	if !ok {
		return WorkspaceSnapshot{}, ErrWorkspaceMissing
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return WorkspaceSnapshot{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceReady && ws.State != WorkspaceRestoring && ws.State != WorkspaceRestoreFailed {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: workspace %q is in state %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	if m.snapshotPolicy.RequireQuiescedSlots && hasActiveSlots(ws) {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: workspace %q must detach active slots before restoring snapshot", ErrWorkspaceBusy, workspaceID)
	}
	if ws.SessionID == "" {
		return WorkspaceSnapshot{}, ErrSnapshotUnsupported
	}

	plain, rec, err := m.readVerifiedSnapshotBytes(tenantID, snapshotID)
	if err != nil {
		return WorkspaceSnapshot{}, err
	}

	isClone := rec.WorkspaceID != workspaceID
	if !isClone && m.snapshotPolicy.ForbidAgentRollback && opts.ActorType == ActorAgent {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: autonomous agents cannot self-authorize workspace rollback", ErrRollbackUnauthorized)
	}

	restoreBytes := plain
	var scrubbedPaths []string
	// Policy ScrubCredentialsOnClone acts as a non-relaxable floor on cross-workspace clones.
	shouldScrub := isClone && m.snapshotPolicy.ScrubCredentialsOnClone
	if opts.ScrubCredentials != nil && *opts.ScrubCredentials {
		shouldScrub = true
	}
	if shouldScrub {
		var scrubbed bytes.Buffer
		report, scrubErr := snapshot.ScrubTarStream(ctx, bytes.NewReader(plain), &scrubbed, snapshot.DefaultLimits(), nil)
		if scrubErr != nil {
			return WorkspaceSnapshot{}, fmt.Errorf("scrub snapshot archive before clone: %w", scrubErr)
		}
		restoreBytes = scrubbed.Bytes()
		scrubbedPaths = report.RemovedPaths
	}

	if ws.Generation == math.MaxUint64 {
		return WorkspaceSnapshot{}, fmt.Errorf("%w: workspace generation overflow", ErrWorkspaceBusy)
	}
	oldGen := ws.Generation
	wsKey := WorkspaceStoreKey(tenantID, workspaceID)

	// Persist WorkspaceRestoring intent BEFORE mutating workspace files on disk
	// so a crash or post-restore persistence failure never silently serves
	// restored files under the stale pre-restore Generation/ETag.
	if err := m.store.TransactIfHealthy(ctx, func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
		cur, exists := wss[wsKey]
		if !exists || cur.Generation != oldGen {
			return ErrStaleGeneration
		}
		if cur.State != WorkspaceReady && cur.State != WorkspaceRestoring && cur.State != WorkspaceRestoreFailed {
			return fmt.Errorf("%w: workspace %q is in state %s", ErrWorkspaceBusy, workspaceID, cur.State)
		}
		if m.snapshotPolicy.RequireQuiescedSlots && hasActiveSlots(cur) {
			return fmt.Errorf("%w: workspace %q must detach active slots before restoring snapshot", ErrWorkspaceBusy, workspaceID)
		}
		cur.State = WorkspaceRestoring
		cur.UpdatedAt = m.clock().UTC()
		return nil
	}); err != nil {
		return WorkspaceSnapshot{}, err
	}

	if err := m.snapshotter.RestoreSession(ctx, ws.SessionID, bytes.NewReader(restoreBytes)); err != nil {
		// Transition out of active WorkspaceRestoring into quarantined
		// WorkspaceRestoreFailed so normal slot/exec paths stay fail-closed
		// AND process restart recovery preserves the workspace, while retry
		// restores, explicit DestroyWorkspace, and compliance Erasure work.
		_ = m.store.Transact(context.WithoutCancel(ctx), func(wss map[string]*PersistedWorkspace, _ map[string]uint64) error {
			if cur, exists := wss[wsKey]; exists && cur.Generation == oldGen && cur.State == WorkspaceRestoring {
				cur.State = WorkspaceRestoreFailed
				cur.UpdatedAt = m.clock().UTC()
			}
			return nil
		})
		return WorkspaceSnapshot{}, err
	}

	// Invalidate all active stateful Python kernels so in-memory variables and
	// open FDs never drift from the restored filesystem state.
	m.closeCodeContextsForWorkspace(tenantID, workspaceID)

	newGen := oldGen + 1
	if err := m.store.Transact(context.WithoutCancel(ctx), func(wss map[string]*PersistedWorkspace, nextGen map[string]uint64) error {
		cur, exists := wss[wsKey]
		if !exists || cur.Generation != oldGen {
			return ErrStaleGeneration
		}
		if cur.State != WorkspaceRestoring {
			return fmt.Errorf("%w: workspace %q left restoring state (%s)", ErrWorkspaceBusy, workspaceID, cur.State)
		}
		cur.State = WorkspaceReady
		cur.Generation = newGen
		// Keep same-ID recreation fenced even before the next store reload.
		nextGen[wsKey] = max(nextGen[wsKey], newGen)
		now := m.clock().UTC()
		cur.UpdatedAt = now
		for _, slot := range cur.Slots {
			if slot != nil {
				slot.WorkspaceGeneration = newGen
				slot.UpdatedAt = now
			}
		}
		return nil
	}); err != nil {
		return WorkspaceSnapshot{}, err
	}

	action := SnapshotAuditRestoreRollback
	if isClone {
		action = SnapshotAuditRestoreClone
	}
	m.emitSnapshotAudit(SnapshotAuditEvent{
		Action:            action,
		TenantID:          tenantID,
		WorkspaceID:       workspaceID,
		SourceWorkspaceID: rec.WorkspaceID,
		SnapshotID:        rec.SnapshotID,
		OldGeneration:     oldGen,
		NewGeneration:     newGen,
		ActorID:           opts.ActorID,
		ActorType:         opts.ActorType,
		ScrubbedPaths:     scrubbedPaths,
		Timestamp:         m.clock().UTC(),
	})

	rec.WorkspaceGeneration = newGen
	return rec, nil
}

// PurgeWorkspaceSnapshotsStrict removes physical archive files FIRST (with
// error checking and directory fsync) and then durably persists the updated
// snapshot index. When maxWSGen > 0, only snapshots with
// WorkspaceGeneration <= maxWSGen are removed so recreated newer generations
// are never touched (C2, H1, H4).
func (m *Manager) PurgeWorkspaceSnapshotsStrict(ctx context.Context, tenantID, workspaceID string, maxWSGen uint64) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if m.snapshots == nil || tenantID == "" || workspaceID == "" {
		return 0, nil
	}
	m.snapshots.mu.Lock()
	var targets []WorkspaceSnapshot
	for _, rec := range m.snapshots.records {
		if rec.TenantID != tenantID || rec.WorkspaceID != workspaceID {
			continue
		}
		if maxWSGen > 0 && rec.WorkspaceGeneration > maxWSGen {
			continue
		}
		targets = append(targets, rec)
	}
	if len(targets) == 0 {
		m.snapshots.mu.Unlock()
		return 0, nil
	}

	syncedDirs := make(map[string]struct{})
	var removed []WorkspaceSnapshot
	var errs []error
	for _, rec := range targets {
		if m.snapshots.dir != "" {
			archPath := m.snapshots.archivePath(rec)
			if err := os.Remove(archPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove snapshot archive %s: %w", rec.SnapshotID, err))
				continue
			}
			syncedDirs[filepath.Dir(archPath)] = struct{}{}
		}
		delete(m.snapshots.records, rec.SnapshotID)
		if m.snapshots.dir == "" {
			delete(m.snapshots.memData, rec.SnapshotID)
		}
		removed = append(removed, rec)
	}
	for d := range syncedDirs {
		if err := syncDirectory(d); err != nil {
			errs = append(errs, fmt.Errorf("sync snapshot archive dir after purge: %w", err))
		}
	}
	if len(removed) > 0 && m.snapshots.dir != "" {
		if err := m.snapshots.persistLocked(); err != nil {
			for _, rec := range removed {
				m.snapshots.records[rec.SnapshotID] = rec
			}
			m.snapshots.mu.Unlock()
			return 0, fmt.Errorf("persist snapshot index after purge: %w", err)
		}
	}
	m.snapshots.mu.Unlock()

	for _, rec := range removed {
		m.emitSnapshotAudit(SnapshotAuditEvent{
			Action:            SnapshotAuditCascadeDelete,
			TenantID:          tenantID,
			WorkspaceID:       workspaceID,
			SourceWorkspaceID: rec.WorkspaceID,
			SnapshotID:        rec.SnapshotID,
			ActorType:         ActorSystem,
			Timestamp:         m.clock().UTC(),
		})
	}
	if len(errs) > 0 {
		return len(removed), errors.Join(errs...)
	}
	return len(removed), nil
}

// CountResidualSnapshots counts remaining indexed snapshots (filtered by
// maxWSGen when > 0) AND inspects the tenant's physical archive directory to
// catch any unindexed orphan archive files left on disk.
func (m *Manager) CountResidualSnapshots(tenantID, workspaceID string, maxWSGen uint64) (int, error) {
	if m.snapshots == nil || tenantID == "" || workspaceID == "" {
		return 0, nil
	}
	m.snapshots.mu.Lock()
	defer m.snapshots.mu.Unlock()
	count := 0
	for _, rec := range m.snapshots.records {
		if rec.TenantID != tenantID || rec.WorkspaceID != workspaceID {
			continue
		}
		if maxWSGen > 0 && rec.WorkspaceGeneration > maxWSGen {
			continue
		}
		count++
	}
	if m.snapshots.dir != "" {
		sum := sha256.Sum256([]byte(tenantID))
		tenantDir := filepath.Join(m.snapshots.dir, hex.EncodeToString(sum[:8]))
		indexedBasenames := make(map[string]struct{})
		for _, rec := range m.snapshots.records {
			if rec.TenantID == tenantID {
				indexedBasenames[filepath.Base(m.snapshots.archivePath(rec))] = struct{}{}
			}
		}
		entries, err := os.ReadDir(tenantDir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return count, fmt.Errorf("scan tenant snapshot archive dir: %w", err)
			}
		} else {
			for _, entry := range entries {
				name := entry.Name()
				if _, indexed := indexedBasenames[name]; !indexed {
					// Fail closed on any unindexed archive, mismatched extension,
					// or crash-leftover .snap-*.tmp staging file in the tenant dir.
					count++
				}
			}
		}
	}
	return count, nil
}

// DeleteWorkspaceSnapshotsForTenant removes all snapshots created from
// workspaceID belonging to tenantID (used by cascade-delete on destroy).
func (m *Manager) DeleteWorkspaceSnapshotsForTenant(tenantID, workspaceID string) int {
	n, _ := m.PurgeWorkspaceSnapshotsStrict(context.Background(), tenantID, workspaceID, 0)
	return n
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
	rec, exists := m.snapshots.records[snapshotID]
	if !exists || rec.TenantID != tenantID {
		m.snapshots.mu.Unlock()
		return ErrSnapshotMissing
	}
	if rec.LifecyclePinned {
		m.snapshots.mu.Unlock()
		return ErrSnapshotProtected
	}
	if m.snapshots.dir == "" {
		delete(m.snapshots.records, snapshotID)
		delete(m.snapshots.memData, snapshotID)
		m.snapshots.mu.Unlock()
		m.emitSnapshotAudit(SnapshotAuditEvent{
			Action:            SnapshotAuditDelete,
			TenantID:          tenantID,
			WorkspaceID:       rec.WorkspaceID,
			SourceWorkspaceID: rec.WorkspaceID,
			SnapshotID:        rec.SnapshotID,
			Timestamp:         m.clock().UTC(),
		})
		return nil
	}
	// Remove archive file first so a failed removal never leaves an unindexed orphan file on disk.
	if err := os.Remove(m.snapshots.archivePath(rec)); err != nil && !errors.Is(err, os.ErrNotExist) {
		m.snapshots.mu.Unlock()
		return fmt.Errorf("remove snapshot archive: %w", err)
	}
	delete(m.snapshots.records, snapshotID)
	if err := m.snapshots.persistLocked(); err != nil {
		m.snapshots.records[snapshotID] = rec
		m.snapshots.mu.Unlock()
		return err
	}
	m.snapshots.mu.Unlock()
	m.emitSnapshotAudit(SnapshotAuditEvent{
		Action:            SnapshotAuditDelete,
		TenantID:          tenantID,
		WorkspaceID:       rec.WorkspaceID,
		SourceWorkspaceID: rec.WorkspaceID,
		SnapshotID:        rec.SnapshotID,
		Timestamp:         m.clock().UTC(),
	})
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
