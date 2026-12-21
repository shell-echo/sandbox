package product

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type erasureTestCatalogStore struct {
	mu      sync.Mutex
	records map[string]*RecordingRecord
}

func newErasureTestCatalogStore() *erasureTestCatalogStore {
	return &erasureTestCatalogStore{records: make(map[string]*RecordingRecord)}
}

func (s *erasureTestCatalogStore) key(tenantID, recordingID string) string {
	return tenantID + "\x00" + recordingID
}

func (s *erasureTestCatalogStore) PublishArtifact(context.Context, PublishArtifactCommand) (Artifact, error) {
	return Artifact{}, ErrCapabilityUnsupported
}
func (s *erasureTestCatalogStore) ListArtifacts(context.Context, string, ActorRef, string, string, int) (ArtifactPage, error) {
	return ArtifactPage{}, ErrCapabilityUnsupported
}
func (s *erasureTestCatalogStore) GetArtifact(context.Context, string, ActorRef, string) (Artifact, error) {
	return Artifact{}, ErrCapabilityUnsupported
}

func (s *erasureTestCatalogStore) StartRecording(_ context.Context, cmd StartRecordingCommand) (RecordingRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	rec := &RecordingRecord{
		Recording: Recording{
			ID:                 cmd.RecordingID,
			WorkspaceID:        cmd.WorkspaceID,
			SessionID:          cmd.Request.SessionID,
			Type:               cmd.Request.RecordingType,
			State:              "recording",
			StartedAt:          now,
			RetentionExpiresAt: now.Add(time.Duration(cmd.Request.RetentionSeconds) * time.Second),
		},
		TenantID:         cmd.TenantID,
		KeyReference:     cmd.KeyReference,
		ConsentReference: cmd.Request.ConsentReference,
	}
	s.records[s.key(cmd.TenantID, cmd.RecordingID)] = rec
	return *rec, nil
}

func (s *erasureTestCatalogStore) GetRecording(_ context.Context, tenantID string, _ ActorRef, recordingID string) (RecordingRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[s.key(tenantID, recordingID)]
	if !ok {
		return RecordingRecord{}, ErrNotFound
	}
	cp := *rec
	cp.Segments = append([]RecordingSegment(nil), rec.Segments...)
	return cp, nil
}

func (s *erasureTestCatalogStore) ListRecordings(_ context.Context, tenantID string, _ ActorRef, workspaceID, _ string, limit int) (RecordingPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var items []Recording
	for _, rec := range s.records {
		if rec.TenantID == tenantID && rec.WorkspaceID == workspaceID {
			items = append(items, rec.Recording)
			if len(items) >= limit {
				break
			}
		}
	}
	return RecordingPage{Items: items}, nil
}

func (s *erasureTestCatalogStore) AppendRecordingSegment(_ context.Context, tenantID, recordingID string, sequence int64, reference, digest, previous string, size int64, startedAt, completedAt time.Time) (RecordingRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[s.key(tenantID, recordingID)]
	if !ok {
		return RecordingRecord{}, ErrNotFound
	}
	if rec.State != "recording" || sequence != int64(len(rec.Segments)+1) {
		return RecordingRecord{}, ErrVersionConflict
	}
	rec.Segments = append(rec.Segments, RecordingSegment{
		Sequence:        sequence,
		ObjectReference: reference,
		Digest:          digest,
		PreviousDigest:  previous,
		SizeBytes:       size,
		StartedAt:       startedAt,
		CompletedAt:     completedAt,
	})
	rec.SizeBytes += size
	cp := *rec
	cp.Segments = append([]RecordingSegment(nil), rec.Segments...)
	return cp, nil
}

func (s *erasureTestCatalogStore) FinalizeRecording(_ context.Context, tenantID, recordingID, digest string, size int64, completedAt time.Time) (RecordingRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[s.key(tenantID, recordingID)]
	if !ok || rec.State != "recording" {
		return RecordingRecord{}, ErrControlStale
	}
	rec.State = "available"
	rec.Digest = digest
	rec.SizeBytes = size
	rec.CompletedAt = completedAt
	return *rec, nil
}

func (s *erasureTestCatalogStore) FailRecording(_ context.Context, tenantID string, _ ActorRef, recordingID string, completedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[s.key(tenantID, recordingID)]
	if !ok {
		return ErrNotFound
	}
	rec.State = "failed"
	rec.CompletedAt = completedAt
	return nil
}

func (s *erasureTestCatalogStore) LeaseExpiredRecordings(context.Context, int) ([]RecordingCleanup, error) {
	return nil, nil
}

func (s *erasureTestCatalogStore) MarkRecordingDeleted(_ context.Context, tenantID, recordingID string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[s.key(tenantID, recordingID)]
	if !ok || rec.State != "expired" {
		return ErrControlStale
	}
	rec.State = "deleted"
	rec.Segments = nil
	rec.SizeBytes = 0
	rec.Digest = ""
	return nil
}

func (s *erasureTestCatalogStore) BeginRecordingErasure(_ context.Context, cmd RecordingErasureCommand) (RecordingErasurePlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[s.key(cmd.TenantID, cmd.RecordingID)]
	if !ok {
		return RecordingErasurePlan{}, ErrNotFound
	}
	if rec.Type == "audit" {
		return RecordingErasurePlan{}, ErrForbidden
	}
	if rec.State == "deleted" {
		return RecordingErasurePlan{Recording: rec.Recording, KeyReference: rec.KeyReference, AlreadyDeleted: true}, nil
	}
	rec.State = "expired"
	return RecordingErasurePlan{Recording: rec.Recording, KeyReference: rec.KeyReference, AlreadyDeleted: false}, nil
}

func (s *erasureTestCatalogStore) CompleteRecordingErasure(_ context.Context, tenantID, recordingID string, _ time.Time) (Recording, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[s.key(tenantID, recordingID)]
	if !ok {
		return Recording{}, ErrNotFound
	}
	rec.State = "deleted"
	rec.Segments = nil
	rec.SizeBytes = 0
	rec.Digest = ""
	return rec.Recording, nil
}

func (s *erasureTestCatalogStore) ListWorkspaceActiveRecordings(_ context.Context, tenantID string, _ ActorRef, workspaceID string, limit int) ([]Recording, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Recording
	for _, rec := range s.records {
		if rec.TenantID == tenantID && rec.WorkspaceID == workspaceID && rec.State != "deleted" {
			out = append(out, rec.Recording)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *erasureTestCatalogStore) CountWorkspaceActiveRecordings(_ context.Context, tenantID string, _ ActorRef, workspaceID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, rec := range s.records {
		if rec.TenantID == tenantID && rec.WorkspaceID == workspaceID && rec.State != "deleted" {
			count++
		}
	}
	return count, nil
}

type erasureTestContentStore struct {
	mu        sync.Mutex
	fenced    map[string]bool
	segments  map[string]map[string][]byte
	fenceErr  error
	deleteErr error
}

func newErasureTestContentStore() *erasureTestContentStore {
	return &erasureTestContentStore{
		fenced:   make(map[string]bool),
		segments: make(map[string]map[string][]byte),
	}
}

func (c *erasureTestContentStore) key(tenantID, recordingID string) string {
	return tenantID + "\x00" + recordingID
}

func (c *erasureTestContentStore) CreateKeyReference(_ context.Context, tenantID, recordingID string) (string, error) {
	return "kref:" + tenantID + ":" + recordingID, nil
}

func (c *erasureTestContentStore) FenceRecording(_ context.Context, tenantID, recordingID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fenceErr != nil {
		return c.fenceErr
	}
	c.fenced[c.key(tenantID, recordingID)] = true
	return nil
}

func (c *erasureTestContentStore) PutSegment(_ context.Context, tenantID, recordingID, _ string, sequence int64, payload []byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := c.key(tenantID, recordingID)
	if c.fenced[k] {
		return "", ErrControlStale
	}
	if c.segments[k] == nil {
		c.segments[k] = make(map[string][]byte)
	}
	ref := fmt.Sprintf("recording:%s:%d", recordingID, sequence)
	c.segments[k][ref] = append([]byte(nil), payload...)
	return ref, nil
}

func (c *erasureTestContentStore) ReadSegment(_ context.Context, tenantID, recordingID, _ string, _ int64, reference string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := c.key(tenantID, recordingID)
	if c.fenced[k] {
		return nil, ErrControlStale
	}
	data, ok := c.segments[k][reference]
	if !ok {
		return nil, ErrStoreUnavailable
	}
	return append([]byte(nil), data...), nil
}

func (c *erasureTestContentStore) DeleteSegments(_ context.Context, tenantID, recordingID, _ string, refs []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := c.key(tenantID, recordingID)
	for _, r := range refs {
		delete(c.segments[k], r)
	}
	return nil
}

func (c *erasureTestContentStore) DeleteRecording(_ context.Context, tenantID, recordingID, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := c.key(tenantID, recordingID)
	c.fenced[k] = true
	if c.deleteErr != nil {
		return c.deleteErr
	}
	delete(c.segments, k)
	return nil
}

type seqIDGen struct {
	mu sync.Mutex
	n  int
}

func (g *seqIDGen) NewID(prefix string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	return fmt.Sprintf("%s_%d", prefix, g.n), nil
}

type noopRedactor struct{}

func (noopRedactor) Redact(_ context.Context, p []byte) ([]byte, error) { return p, nil }

func TestRecordingService_EraseFencingIdempotencyAndWorkspaceReconciliation(t *testing.T) {
	ctx := context.Background()
	store := newErasureTestCatalogStore()
	content := newErasureTestContentStore()
	svc, err := NewRecordingService(store, content, noopRedactor{}, &seqIDGen{}, func() time.Time {
		return time.Date(2026, 12, 21, 10, 5, 0, 0, time.UTC)
	})
	if err != nil {
		t.Fatalf("NewRecordingService: %v", err)
	}
	actor := ActorRef{Type: ActorHuman, ID: "user_1"}

	// 1. Start unsealed recording & append segment.
	rec1, err := svc.Start(ctx, "tenant_a", actor, "ws_1", StartRecordingRequest{
		SessionID: "sess_1", RecordingType: "media", ConsentReference: "consent_1", RetentionSeconds: 3600,
	})
	if err != nil {
		t.Fatalf("Start rec1: %v", err)
	}
	if _, err := svc.Append(ctx, "tenant_a", actor, rec1.ID, []byte("chunk-1")); err != nil {
		t.Fatalf("Append rec1: %v", err)
	}

	// 2. Simulate transient storage deletion failure: DB stays fenced ('expired'),
	// NOT falsely 'deleted', and late Append is rejected!
	content.deleteErr = errors.New("s3 temporary outage")
	if _, err := svc.Erase(ctx, "tenant_a", actor, rec1.ID); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("expected ErrStoreUnavailable on content delete failure, got %v", err)
	}
	midState, _ := store.GetRecording(ctx, "tenant_a", actor, rec1.ID)
	if midState.State != "expired" {
		t.Fatalf("expected fenced state 'expired' after transient delete failure, got %q", midState.State)
	}
	if _, err := svc.Append(ctx, "tenant_a", actor, rec1.ID, []byte("late-chunk")); !errors.Is(err, ErrControlStale) {
		t.Fatalf("expected ErrControlStale on late Append while fenced, got %v", err)
	}

	// 3. Retry Erase once storage recovers -> succeeds, purges segments, returns 'deleted'.
	content.deleteErr = nil
	erased, err := svc.Erase(ctx, "tenant_a", actor, rec1.ID)
	if err != nil {
		t.Fatalf("retry Erase: %v", err)
	}
	if erased.State != "deleted" || erased.SizeBytes != 0 || erased.Digest != "" {
		t.Fatalf("unexpected erased recording: %+v", erased)
	}
	if len(content.segments[content.key("tenant_a", rec1.ID)]) != 0 {
		t.Fatalf("expected zero segments remaining in content store")
	}

	// 4. Repeated Erase is 100% idempotent even if content store/KMS is unavailable later,
	// while still failing closed if local late-write fencing itself fails.
	content.deleteErr = errors.New("kms key rotated or unavailable")
	erasedAgain, err := svc.Erase(ctx, "tenant_a", actor, rec1.ID)
	if err != nil || erasedAgain.State != "deleted" {
		t.Fatalf("idempotent repeat Erase must succeed without re-calling DeleteRecording: rec=%+v err=%v", erasedAgain, err)
	}
	content.fenceErr = errors.New("tombstone disk read-only")
	if _, err := svc.Erase(ctx, "tenant_a", actor, rec1.ID); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("repeat Erase must fail closed when FenceRecording fails: got %v", err)
	}
	content.fenceErr = nil
	content.deleteErr = nil

	// 5. Workspace-level erasure reconciles both unsealed and finalized recordings
	// and reports exact RemainingCount (> 1 when bounded by limit).
	for i := 0; i < 3; i++ {
		rec, err := svc.Start(ctx, "tenant_a", actor, "ws_1", StartRecordingRequest{
			SessionID: fmt.Sprintf("sess_%d", i+2), RecordingType: "media", ConsentReference: "consent_2", RetentionSeconds: 3600,
		})
		if err != nil {
			t.Fatalf("Start rec %d: %v", i, err)
		}
		if _, err := svc.Append(ctx, "tenant_a", actor, rec.ID, []byte("chunk")); err != nil {
			t.Fatalf("Append rec %d: %v", i, err)
		}
		if i == 0 {
			if _, err := svc.Finalize(ctx, "tenant_a", actor, rec.ID); err != nil {
				t.Fatalf("Finalize rec %d: %v", i, err)
			}
		}
	}

	partialRes, err := svc.EraseWorkspaceRecordings(ctx, "tenant_a", actor, "ws_1", 1)
	if err != nil {
		t.Fatalf("EraseWorkspaceRecordings(limit=1): %v", err)
	}
	if len(partialRes.ErasedIDs) != 1 || partialRes.RemainingCount != 2 {
		t.Fatalf("expected 1 erased and exact RemainingCount=2, got %+v", partialRes)
	}

	wsRes, err := svc.EraseWorkspaceRecordings(ctx, "tenant_a", actor, "ws_1", 50)
	if err != nil {
		t.Fatalf("EraseWorkspaceRecordings(limit=50): %v", err)
	}
	if len(wsRes.ErasedIDs) != 2 || wsRes.RemainingCount != 0 {
		t.Fatalf("unexpected workspace erasure result: %+v", wsRes)
	}

	// 6. Content backend without RecordingErasureFencer MUST fail closed with ErrCapabilityUnsupported.
	type unfencedContent struct{ RecordingContentStore }
	unfencedSvc, err := NewRecordingService(store, unfencedContent{content}, noopRedactor{}, &seqIDGen{}, func() time.Time {
		return time.Date(2026, 12, 21, 10, 5, 0, 0, time.UTC)
	})
	if err != nil {
		t.Fatalf("NewRecordingService(unfenced): %v", err)
	}
	if _, err := unfencedSvc.Erase(ctx, "tenant_a", actor, rec1.ID); !errors.Is(err, ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported for non-fencing content backend, got %v", err)
	}
}
