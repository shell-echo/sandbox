package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// ObservedWorkspaceStorage is a strictly read-only, sanitized posture snapshot
// for one workspace or multi-slot session. It NEVER exposes host paths, S3
// bucket names, endpoints, credentials, raw manifest keys, or internal errors.
type ObservedWorkspaceStorage struct {
	BackendKind            BackendKind
	SyncState              SyncState
	DirtyPending           bool
	Generation             uint64
	ETagShort              string
	MultiSlotActiveMembers int
	LastFlushedAt          *time.Time
}

// StorageTelemetrySnapshot captures bounded, sanitized aggregate telemetry
// across the workspace storage manager and active backend without exposing host
// paths, S3 bucket names, endpoints, or credentials.
type StorageTelemetrySnapshot struct {
	BackendKind        BackendKind
	MultiSlotEnabled   bool
	ActiveSessions     int
	ActiveBindings     int
	ChunkCacheBytes    int64
	ChunkCacheMaxBytes int64
	PinnedArtifacts    int
	HydrateOps         int64
	FlushOps           int64
	FlushFailures      int64
	ConflictCount      int64
	QuarantinedCount   int64
}

// BackendTelemetryStats holds sanitized transfer and chunk-cache metrics
// reported by a backend implementing StorageTelemetryBackend.
type BackendTelemetryStats struct {
	ChunkCacheBytes    int64
	ChunkCacheMaxBytes int64
	PinnedArtifacts    int
	HydrateOps         int64
	FlushOps           int64
	FlushFailures      int64
	ConflictCount      int64
	QuarantinedCount   int64
}

// StorageTelemetryBackend is a focused optional capability interface
// implemented by backends (such as s3.Backend) that report bounded, sanitized
// cache and transfer telemetry.
type StorageTelemetryBackend interface {
	ObserveBackendTelemetry() BackendTelemetryStats
}

// ObserveWorkspaceStorage returns a strictly read-only, sanitized storage
// posture snapshot for the specified workspace or session without acquiring
// workspace transfer locks or performing network/disk I/O.
//
// Resolution order:
//  1. Active/persisted WorkspaceSession matched by sessionID (enforcing tenant
//     scope match when scope is provided).
//  2. Composable workspace derived from (m.namespace, scope=tenantID,
//     workspaceID=logicalWorkspaceID).
//  3. Standalone instance Binding (matched by instanceID) or physical
//     WorkspaceRecord (matched by derived 64-hex workspaceID or volume name).
func (m *Manager) ObserveWorkspaceStorage(ctx context.Context, scope, workspaceID, sessionID string) ObservedWorkspaceStorage {
	if m == nil || m.backend == nil {
		return ObservedWorkspaceStorage{}
	}
	base := ObservedWorkspaceStorage{
		BackendKind: m.backend.Kind(),
		SyncState:   SyncStateLocalOnly,
	}
	if ctx != nil && ctx.Err() != nil {
		return base
	}
	if m.registry == nil {
		return base
	}

	// 1. Direct session lookup when sessionID is provided.
	if sessionID != "" {
		if sess, ok := m.registry.GetSession(sessionID); ok {
			if scopeMatchesSession(scope, sess) {
				rec, _ := m.registry.GetWorkspace(sess.WorkspaceID)
				return observeFromSession(sess, rec)
			}
			// Never leak another tenant's session details.
			return base
		}
	}

	// 2. Composable workspace lookup using server-derived physical volume.
	if scope != "" && workspaceID != "" {
		physicalVol := DeriveComposableVolumeName(m.namespace, scope, workspaceID)
		wsID := DeriveWorkspaceID(m.namespace, physicalVol)
		if obs, ok := m.observeWorkspaceByID(wsID, scope); ok {
			return obs
		}
	}

	// 3. Standalone instance Binding or direct WorkspaceRecord lookup.
	if workspaceID != "" {
		if b, ok := m.registry.GetBinding(workspaceID); ok {
			if scope == "" || b.Namespace == scope {
				rec, _ := m.registry.GetWorkspace(b.WorkspaceID)
				return observeFromBinding(b, rec)
			}
			return base
		}
		if obs, ok := m.observeWorkspaceByID(workspaceID, scope); ok {
			return obs
		}
		if scope == "" || scope == m.namespace {
			derivedID := DeriveWorkspaceID(m.namespace, workspaceID)
			if obs, ok := m.observeWorkspaceByID(derivedID, scope); ok {
				return obs
			}
		}
	}

	return base
}

// ObserveStorageTelemetry returns a strictly read-only, sanitized aggregate
// telemetry snapshot across the workspace registry and active storage backend.
func (m *Manager) ObserveStorageTelemetry() StorageTelemetrySnapshot {
	if m == nil || m.backend == nil {
		return StorageTelemetrySnapshot{}
	}
	snap := StorageTelemetrySnapshot{
		BackendKind:      m.backend.Kind(),
		MultiSlotEnabled: m.SupportsMultiSlotSessions(),
	}

	var (
		regConflicts   int64
		regQuarantined int64
	)
	if m.registry != nil {
		for _, s := range m.registry.ListSessions() {
			if s.State != SessionReleased {
				snap.ActiveSessions++
			}
			switch {
			case s.SyncState == SyncStateConflict:
				regConflicts++
			case s.State == SessionQuarantined || s.SyncState == SyncStateQuarantined:
				regQuarantined++
			}
		}
		for _, b := range m.registry.ListBindings() {
			if b.State != BindingDetached {
				snap.ActiveBindings++
			}
			switch b.State {
			case BindingConflict:
				regConflicts++
			case BindingQuarantined:
				regQuarantined++
			}
		}
	}

	if tb, ok := m.backend.(StorageTelemetryBackend); ok {
		stats := tb.ObserveBackendTelemetry()
		snap.ChunkCacheBytes = max(int64(0), stats.ChunkCacheBytes)
		snap.ChunkCacheMaxBytes = max(int64(0), stats.ChunkCacheMaxBytes)
		snap.PinnedArtifacts = max(0, stats.PinnedArtifacts)
		snap.HydrateOps = max(int64(0), stats.HydrateOps)
		snap.FlushOps = max(int64(0), stats.FlushOps)
		snap.FlushFailures = max(int64(0), stats.FlushFailures)
		snap.ConflictCount = max(regConflicts, max(int64(0), stats.ConflictCount))
		snap.QuarantinedCount = max(regQuarantined, max(int64(0), stats.QuarantinedCount))
		return snap
	}

	snap.ConflictCount = regConflicts
	snap.QuarantinedCount = regQuarantined
	return snap
}

func (m *Manager) observeWorkspaceByID(wsID, scope string) (ObservedWorkspaceStorage, bool) {
	rec, ok := m.registry.GetWorkspace(wsID)
	if !ok {
		return ObservedWorkspaceStorage{}, false
	}
	if rec.ActiveSessionID != "" {
		if sess, ok := m.registry.GetSession(rec.ActiveSessionID); ok {
			if !scopeMatchesSession(scope, sess) {
				return ObservedWorkspaceStorage{}, false
			}
			return observeFromSession(sess, rec), true
		}
	}
	if rec.ActiveInstanceID != "" {
		if b, ok := m.registry.GetBinding(rec.ActiveInstanceID); ok {
			if scope != "" && b.Namespace != scope {
				return ObservedWorkspaceStorage{}, false
			}
			return observeFromBinding(b, rec), true
		}
	}
	syncState := SyncStateLocalOnly
	if rec.Backend == BackendS3 && rec.Initialized {
		syncState = SyncStateCommitted
	}
	return ObservedWorkspaceStorage{
		BackendKind: rec.Backend,
		SyncState:   syncState,
		Generation:  rec.Generation,
		ETagShort:   sanitizeETagShort(rec.LastETag),
	}, true
}

func scopeMatchesSession(scope string, sess WorkspaceSession) bool {
	if scope == "" {
		return true
	}
	return sess.TenantID == scope || sess.Namespace == scope
}

func observeFromSession(sess WorkspaceSession, rec WorkspaceRecord) ObservedWorkspaceStorage {
	activeMembers := 0
	for _, mem := range sess.Members {
		if mem != nil && mem.State != MemberRemoved {
			activeMembers++
		}
	}
	etag := sess.BaseETag
	if etag == "" {
		etag = rec.LastETag
	}
	var lastFlushed *time.Time
	if sess.LastFlushedAt != nil && !sess.LastFlushedAt.IsZero() {
		ts := sess.LastFlushedAt.UTC()
		lastFlushed = &ts
	}
	syncState := deriveSessionSyncState(sess)
	dirtyPending := sess.Backend == BackendS3 && (sess.WritePossible ||
		sess.PendingCommit != nil ||
		syncState == SyncStateCommitPending ||
		syncState == SyncStateSyncing ||
		syncState == SyncStateConflict)
	return ObservedWorkspaceStorage{
		BackendKind:            sess.Backend,
		SyncState:              syncState,
		DirtyPending:           dirtyPending,
		Generation:             sess.Generation,
		ETagShort:              sanitizeETagShort(etag),
		MultiSlotActiveMembers: activeMembers,
		LastFlushedAt:          lastFlushed,
	}
}

func deriveSessionSyncState(sess WorkspaceSession) SyncState {
	if IsValidSyncState(sess.SyncState) {
		return sess.SyncState
	}
	if sess.State == SessionQuarantined {
		return SyncStateQuarantined
	}
	if sess.State == SessionHydrating {
		return SyncStateSyncing
	}
	if sess.Backend == BackendS3 {
		if sess.PendingCommit != nil {
			return SyncStateCommitPending
		}
		if sess.MaterializationComplete {
			return SyncStateHydrated
		}
		return SyncStateSyncing
	}
	return SyncStateLocalOnly
}

func observeFromBinding(b Binding, rec WorkspaceRecord) ObservedWorkspaceStorage {
	etag := b.BaseETag
	if etag == "" {
		etag = rec.LastETag
	}
	syncState := mapBindingStateToSyncState(b)
	dirtyPending := b.Backend == BackendS3 && (b.WritePossible ||
		b.PendingCommit != nil ||
		b.State == BindingCommitPending ||
		b.State == BindingCommitting ||
		b.State == BindingConflict)
	var lastFlushed *time.Time
	if b.Backend == BackendS3 && b.State == BindingCommitted && !b.UpdatedAt.IsZero() {
		ts := b.UpdatedAt.UTC()
		lastFlushed = &ts
	}
	return ObservedWorkspaceStorage{
		BackendKind:   b.Backend,
		SyncState:     syncState,
		DirtyPending:  dirtyPending,
		Generation:    b.Generation,
		ETagShort:     sanitizeETagShort(etag),
		LastFlushedAt: lastFlushed,
	}
}

func mapBindingStateToSyncState(b Binding) SyncState {
	switch b.State {
	case BindingConflict:
		return SyncStateConflict
	case BindingFenced:
		return SyncStateFenced
	case BindingQuarantined, BindingRestoreFailed:
		return SyncStateQuarantined
	}
	if b.Backend != BackendS3 {
		return SyncStateLocalOnly
	}
	switch b.State {
	case BindingReserved, BindingHydrating, BindingCommitting:
		return SyncStateSyncing
	case BindingPrepared, BindingActive, BindingQuiesced, BindingOutcomeUnknown:
		return SyncStateHydrated
	case BindingCommitted, BindingDetached:
		return SyncStateCommitted
	case BindingCommitPending:
		return SyncStateCommitPending
	default:
		return SyncStateQuarantined
	}
}

// sanitizeETagShort converts any strong/quoted ETag into a strictly bounded,
// lowercase 12-hex-character identifier (or "" when empty). Standard hex ETags
// (including multipart "<hex>-N" and "sha256:<hex>") preserve their first 12
// lowercase hex characters; opaque non-hex ETags are SHA-256 hashed to 12 hex
// characters so raw remote headers or paths are never echoed verbatim.
func sanitizeETagShort(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "W/") || strings.HasPrefix(v, "w/") {
		v = strings.TrimSpace(v[2:])
	}
	v = strings.Trim(v, `"`)
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	lower := strings.ToLower(v)
	lower = strings.TrimPrefix(lower, "sha256:")
	hexCandidate := lower
	if idx := strings.IndexByte(lower, '-'); idx >= 12 {
		suffix := lower[idx+1:]
		if isAllDigits(suffix) {
			hexCandidate = lower[:idx]
		}
	}
	if len(hexCandidate) >= 12 && isAllLowerHex(hexCandidate) {
		return hexCandidate[:12]
	}
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:6])
}

func isAllLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
