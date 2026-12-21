package product

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	MaxCatalogPageSize             = 200
	MaxRecordingSegmentBytes       = 64 << 10
	MaxRecordingSegments           = 10000
	MaxRecordingBytes              = int64(256 << 20)
	recordingSegmentStreamPageSize = 128
)

type Artifact struct {
	ID, WorkspaceID, SlotKey, Name, MediaType, Digest, State string
	SizeBytes                                                int64
	CreatedBy                                                ActorRef
	CreatedAt                                                time.Time
}

type Recording struct {
	ID, WorkspaceID, SessionID, AgentRunID, Type, State, Digest string
	SizeBytes                                                   int64
	StartedAt, CompletedAt, RetentionExpiresAt                  time.Time
}

type ArtifactPage struct {
	Items      []Artifact
	NextCursor string
}

type RecordingPage struct {
	Items      []Recording
	NextCursor string
}

type PublishArtifactRequest struct {
	ExpectedWorkspaceVersion int64
	UploadTransferID         string
	SlotKey                  string
	Name                     string
	MediaType                string
}

type PublishArtifactCommand struct {
	TenantID, ArtifactID, WorkspaceID string
	Actor                             ActorRef
	AuditID                           string
	Request                           PublishArtifactRequest
}

type StartRecordingRequest struct {
	SessionID        string
	RecordingType    string
	ConsentReference string
	RetentionSeconds int64
}

type StartRecordingCommand struct {
	TenantID, RecordingID, WorkspaceID, KeyReference string
	Actor                                            ActorRef
	AuditID                                          string
	Request                                          StartRecordingRequest
}

type RecordingRecord struct {
	Recording
	TenantID, KeyReference, ConsentReference string
	Segments                                 []RecordingSegment
}

type RecordingSegment struct {
	Sequence                                int64
	ObjectReference, Digest, PreviousDigest string
	SizeBytes                               int64
	StartedAt, CompletedAt                  time.Time
}

type RecordingCleanup struct {
	TenantID, RecordingID, KeyReference string
	ObjectReferences                    []string
}

type CatalogStore interface {
	PublishArtifact(context.Context, PublishArtifactCommand) (Artifact, error)
	ListArtifacts(context.Context, string, ActorRef, string, string, int) (ArtifactPage, error)
	GetArtifact(context.Context, string, ActorRef, string) (Artifact, error)
	StartRecording(context.Context, StartRecordingCommand) (RecordingRecord, error)
	GetRecording(context.Context, string, ActorRef, string) (RecordingRecord, error)
	ListRecordings(context.Context, string, ActorRef, string, string, int) (RecordingPage, error)
	AppendRecordingSegment(context.Context, string, string, int64, string, string, string, int64, time.Time, time.Time) (RecordingRecord, error)
	FinalizeRecording(context.Context, string, string, string, int64, time.Time) (RecordingRecord, error)
	FailRecording(context.Context, string, ActorRef, string, time.Time) error
	LeaseExpiredRecordings(context.Context, int) ([]RecordingCleanup, error)
	MarkRecordingDeleted(context.Context, string, string, time.Time) error
}

type RecordingContentStore interface {
	CreateKeyReference(context.Context, string, string) (string, error)
	PutSegment(context.Context, string, string, string, int64, []byte) (string, error)
	ReadSegment(context.Context, string, string, string, int64, string) ([]byte, error)
	DeleteSegments(context.Context, string, string, string, []string) error
	DeleteRecording(context.Context, string, string, string) error
}

// RecordingErasureFencer is optionally implemented by RecordingContentStore
// backends to durably fence a recording against concurrent or late segment
// writes before and after content erasure.
type RecordingErasureFencer interface {
	FenceRecording(ctx context.Context, tenantID, recordingID string) error
}

// RecordingSegmentCreator is optionally implemented by RecordingContentStore
// backends to report whether a segment write freshly created the underlying
// object (created=true) versus matched an identical existing object
// (created=false).
type RecordingSegmentCreator interface {
	PutSegmentCreate(ctx context.Context, tenantID, recordingID, keyReference string, sequence int64, payload []byte) (reference string, created bool, err error)
}

// RecordingErasureCommand records an authorized caller's intent to permanently
// erase a recording and all associated segments.
type RecordingErasureCommand struct {
	TenantID       string
	RecordingID    string
	Actor          ActorRef
	RequestedAt    time.Time
	AuditID        string
	IdempotencyKey string
	Path           string
	RequestDigest  [32]byte
}

// RecordingErasureCompletionCommand records the finalized deletion of a
// recording together with audit metadata.
type RecordingErasureCompletionCommand struct {
	TenantID    string
	RecordingID string
	Actor       ActorRef
	DeletedAt   time.Time
	AuditID     string
}

// RecordingErasurePlan carries the fenced recording snapshot and key reference
// needed to purge encrypted storage content before marking the catalog deleted.
type RecordingErasurePlan struct {
	Recording      Recording
	KeyReference   string
	AlreadyDeleted bool
}

// WorkspaceRecordingErasureResult summarizes workspace-scoped recording erasure
// for upstream compliance reconciliation (preserving DB ON DELETE RESTRICT).
type WorkspaceRecordingErasureResult struct {
	WorkspaceID    string
	ErasedIDs      []string
	RemainingCount int
}

// RecordingErasureCatalogStore is a focused optional capability interface on
// CatalogStore providing atomic erasure fencing, segment-row purge on
// completion, and active workspace recording enumeration.
type RecordingErasureCatalogStore interface {
	BeginRecordingErasure(ctx context.Context, cmd RecordingErasureCommand) (RecordingErasurePlan, error)
	CompleteRecordingErasure(ctx context.Context, tenantID, recordingID string, deletedAt time.Time) (Recording, error)
	ListWorkspaceActiveRecordings(ctx context.Context, tenantID string, actor ActorRef, workspaceID string, limit int) ([]Recording, error)
	CountWorkspaceActiveRecordings(ctx context.Context, tenantID string, actor ActorRef, workspaceID string) (int, error)
}

// RecordingErasureAuditCatalogStore is a focused optional capability interface
// on CatalogStore that writes a completion audit event when permanent
// recording erasure finishes.
type RecordingErasureAuditCatalogStore interface {
	CompleteRecordingErasureAudited(ctx context.Context, cmd RecordingErasureCompletionCommand) (Recording, error)
}

type Redactor interface {
	Redact(context.Context, []byte) ([]byte, error)
}

type CatalogService struct {
	store CatalogStore
	ids   IDGenerator
}

func NewCatalogService(store CatalogStore, ids IDGenerator) (*CatalogService, error) {
	if nilInterface(store) || nilInterface(ids) {
		return nil, ErrInvalid
	}
	return &CatalogService{store: store, ids: ids}, nil
}

func (s *CatalogService) PublishArtifact(ctx context.Context, tenantID string, actor ActorRef, workspaceID string, request PublishArtifactRequest) (Artifact, error) {
	if s == nil || ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(workspaceID) || request.ExpectedWorkspaceVersion < 1 || !validIdentifier(request.UploadTransferID) || (request.SlotKey != "" && !validIdentifier(request.SlotKey)) || !validCatalogText(request.Name, 256) || !validCatalogText(request.MediaType, 256) {
		return Artifact{}, ErrInvalid
	}
	id, err := s.ids.NewID("art")
	if err != nil {
		return Artifact{}, ErrStoreUnavailable
	}
	auditID, err := s.ids.NewID("aud")
	if err != nil {
		return Artifact{}, ErrStoreUnavailable
	}
	return s.store.PublishArtifact(ctx, PublishArtifactCommand{TenantID: tenantID, ArtifactID: id, WorkspaceID: workspaceID, Actor: actor, AuditID: auditID, Request: request})
}

func (s *CatalogService) ListArtifacts(ctx context.Context, tenantID string, actor ActorRef, workspaceID, cursor string, limit int) (ArtifactPage, error) {
	if !validCatalogRead(ctx, tenantID, actor, workspaceID, cursor, limit) {
		return ArtifactPage{}, ErrInvalid
	}
	return s.store.ListArtifacts(ctx, tenantID, actor, workspaceID, cursor, limit)
}

func (s *CatalogService) GetArtifact(ctx context.Context, tenantID string, actor ActorRef, artifactID string) (Artifact, error) {
	if ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(artifactID) {
		return Artifact{}, ErrInvalid
	}
	return s.store.GetArtifact(ctx, tenantID, actor, artifactID)
}

func (s *CatalogService) ListRecordings(ctx context.Context, tenantID string, actor ActorRef, workspaceID, cursor string, limit int) (RecordingPage, error) {
	if !validCatalogRead(ctx, tenantID, actor, workspaceID, cursor, limit) {
		return RecordingPage{}, ErrInvalid
	}
	return s.store.ListRecordings(ctx, tenantID, actor, workspaceID, cursor, limit)
}

func (s *CatalogService) GetRecording(ctx context.Context, tenantID string, actor ActorRef, recordingID string) (Recording, error) {
	if ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(recordingID) {
		return Recording{}, ErrInvalid
	}
	record, err := s.store.GetRecording(ctx, tenantID, actor, recordingID)
	return record.Recording, err
}

type RecordingService struct {
	store    CatalogStore
	content  RecordingContentStore
	redactor Redactor
	ids      IDGenerator
	clock    func() time.Time
}

func NewRecordingService(store CatalogStore, content RecordingContentStore, redactor Redactor, ids IDGenerator, clock func() time.Time) (*RecordingService, error) {
	if nilInterface(store) || nilInterface(content) || nilInterface(redactor) || nilInterface(ids) {
		return nil, ErrInvalid
	}
	if clock == nil {
		clock = time.Now
	}
	return &RecordingService{store: store, content: content, redactor: redactor, ids: ids, clock: clock}, nil
}

func (s *RecordingService) Start(ctx context.Context, tenantID string, actor ActorRef, workspaceID string, request StartRecordingRequest) (Recording, error) {
	if s == nil || ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(workspaceID) || !validIdentifier(request.SessionID) || (request.RecordingType != "terminal" && request.RecordingType != "media") || !validIdentifier(request.ConsentReference) || request.RetentionSeconds < 60 || request.RetentionSeconds > 30*24*3600 {
		return Recording{}, ErrInvalid
	}
	recordingID, err := s.ids.NewID("rec")
	if err != nil {
		return Recording{}, ErrStoreUnavailable
	}
	keyReference, err := s.content.CreateKeyReference(ctx, tenantID, recordingID)
	if err != nil {
		return Recording{}, ErrStoreUnavailable
	}
	auditID, err := s.ids.NewID("aud")
	if err != nil {
		return Recording{}, ErrStoreUnavailable
	}
	record, err := s.store.StartRecording(ctx, StartRecordingCommand{TenantID: tenantID, RecordingID: recordingID, WorkspaceID: workspaceID, KeyReference: keyReference, Actor: actor, AuditID: auditID, Request: request})
	return record.Recording, err
}

func (s *RecordingService) Append(ctx context.Context, tenantID string, actor ActorRef, recordingID string, payload []byte) (Recording, error) {
	if s == nil || ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(recordingID) || len(payload) < 1 || len(payload) > MaxRecordingSegmentBytes {
		return Recording{}, ErrInvalid
	}
	record, err := s.store.GetRecording(ctx, tenantID, actor, recordingID)
	if err != nil {
		return Recording{}, err
	}
	if record.State != "recording" || len(record.Segments) >= MaxRecordingSegments || record.SizeBytes+int64(len(payload)) > MaxRecordingBytes {
		return Recording{}, ErrControlStale
	}
	redacted, err := s.redactor.Redact(ctx, append([]byte(nil), payload...))
	if err != nil || len(redacted) < 1 || len(redacted) > MaxRecordingSegmentBytes {
		return Recording{}, ErrStoreUnavailable
	}
	sequence := int64(len(record.Segments) + 1)
	previous := ""
	if len(record.Segments) > 0 {
		previous = record.Segments[len(record.Segments)-1].Digest
	}
	digest := chainedRecordingDigest(previous, redacted)
	var (
		reference string
		created   bool
	)
	if creator, ok := s.content.(RecordingSegmentCreator); ok {
		reference, created, err = creator.PutSegmentCreate(ctx, tenantID, recordingID, record.KeyReference, sequence, redacted)
	} else {
		reference, err = s.content.PutSegment(ctx, tenantID, recordingID, record.KeyReference, sequence, redacted)
		created = err == nil
	}
	if err != nil {
		if errors.Is(err, ErrControlStale) {
			return Recording{}, ErrControlStale
		}
		if errors.Is(err, ErrVersionConflict) {
			return Recording{}, ErrVersionConflict
		}
		return Recording{}, ErrStoreUnavailable
	}
	now := s.clock().UTC()
	updated, err := s.store.AppendRecordingSegment(ctx, tenantID, recordingID, sequence, reference, digest, previous, int64(len(redacted)), now, now)
	if err != nil {
		// Only delete the segment when this call freshly created it and the DB
		// authoritatively rejected the write without a version conflict or
		// uncertain commit outcome (never delete a segment committed by a
		// concurrent identical-payload writer or an unknown-outcome commit).
		if created && !errors.Is(err, ErrVersionConflict) && !errors.Is(err, ErrStoreOutcomeUnknown) {
			_ = s.content.DeleteSegments(context.WithoutCancel(ctx), tenantID, recordingID, record.KeyReference, []string{reference})
		}
		return Recording{}, err
	}
	return updated.Recording, nil
}

func (s *RecordingService) Finalize(ctx context.Context, tenantID string, actor ActorRef, recordingID string) (Recording, error) {
	record, err := s.store.GetRecording(ctx, tenantID, actor, recordingID)
	if err != nil {
		return Recording{}, err
	}
	if record.State == "available" {
		return record.Recording, nil
	}
	if record.State != "recording" || len(record.Segments) == 0 {
		return Recording{}, ErrControlStale
	}
	last := record.Segments[len(record.Segments)-1]
	updated, err := s.store.FinalizeRecording(ctx, tenantID, recordingID, last.Digest, record.SizeBytes, s.clock().UTC())
	return updated.Recording, err
}

func (s *RecordingService) Fail(ctx context.Context, tenantID string, actor ActorRef, recordingID string) error {
	if s == nil || ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(recordingID) {
		return ErrInvalid
	}
	return s.store.FailRecording(ctx, tenantID, actor, recordingID, s.clock().UTC())
}

// RecordingStreamingCatalogStore is an optional capability interface on
// CatalogStore that avoids loading all recording segment metadata rows into
// memory at once during conditional 304 checks and streaming WebM export.
type RecordingStreamingCatalogStore interface {
	GetRecordingSummary(ctx context.Context, tenantID string, actor ActorRef, recordingID string) (RecordingRecord, int, error)
	ListRecordingSegmentsAfter(ctx context.Context, tenantID, recordingID string, afterSequence int64, limit int) ([]RecordingSegment, error)
}

// RecordingStream holds one authorized recording summary so callers can inspect
// metadata (e.g. conditional 304 ETag checks) and then stream paginated segments
// without issuing a second GetRecordingSummary query or introducing a drift window.
type RecordingStream struct {
	service   *RecordingService
	streamSt  RecordingStreamingCatalogStore
	record    RecordingRecord
	segCount  int
	tenantID  string
	recording string
}

// Recording returns the authorized recording metadata snapshot.
func (rs *RecordingStream) Recording() Recording {
	if rs == nil {
		return Recording{}
	}
	return rs.record.Recording
}

// SegmentCount returns the authorized recording's segment count.
func (rs *RecordingStream) SegmentCount() int {
	if rs == nil {
		return 0
	}
	return rs.segCount
}

// Stream decrypts, verifies the chained digest of, and yields each recording
// segment sequentially to fn with O(1) metadata and content memory.
func (rs *RecordingStream) Stream(ctx context.Context, fn func([]byte) error) error {
	if rs == nil || rs.service == nil || ctx == nil || fn == nil {
		return ErrInvalid
	}
	if rs.record.State != "available" || rs.segCount == 0 {
		return ErrControlStale
	}
	if rs.record.SizeBytes > MaxRecordingBytes || rs.segCount > MaxRecordingSegments {
		return ErrStoreUnavailable
	}
	if rs.streamSt != nil {
		previous := ""
		var total int64
		var processed int
		var afterSequence int64
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			page, err := rs.streamSt.ListRecordingSegmentsAfter(ctx, rs.tenantID, rs.recording, afterSequence, recordingSegmentStreamPageSize)
			if err != nil {
				return err
			}
			if len(page) == 0 {
				break
			}
			for _, segment := range page {
				if err := ctx.Err(); err != nil {
					return err
				}
				if segment.Sequence <= afterSequence {
					return ErrStoreUnavailable
				}
				processed++
				if processed > MaxRecordingSegments {
					return ErrStoreUnavailable
				}
				payload, err := rs.service.content.ReadSegment(ctx, rs.tenantID, rs.recording, rs.record.KeyReference, segment.Sequence, segment.ObjectReference)
				if err != nil || int64(len(payload)) != segment.SizeBytes || segment.PreviousDigest != previous || chainedRecordingDigest(previous, payload) != segment.Digest {
					return ErrStoreUnavailable
				}
				total += int64(len(payload))
				if total > MaxRecordingBytes {
					return ErrStoreUnavailable
				}
				if err := fn(payload); err != nil {
					return err
				}
				previous = segment.Digest
				afterSequence = segment.Sequence
			}
			if len(page) < recordingSegmentStreamPageSize {
				break
			}
		}
		if processed != rs.segCount || previous != rs.record.Digest || total != rs.record.SizeBytes {
			return ErrStoreUnavailable
		}
		return nil
	}

	previous := ""
	var total int64
	for _, segment := range rs.record.Segments {
		if err := ctx.Err(); err != nil {
			return err
		}
		payload, err := rs.service.content.ReadSegment(ctx, rs.tenantID, rs.recording, rs.record.KeyReference, segment.Sequence, segment.ObjectReference)
		if err != nil || int64(len(payload)) != segment.SizeBytes || segment.PreviousDigest != previous || chainedRecordingDigest(previous, payload) != segment.Digest {
			return ErrStoreUnavailable
		}
		total += int64(len(payload))
		if total > MaxRecordingBytes {
			return ErrStoreUnavailable
		}
		if err := fn(payload); err != nil {
			return err
		}
		previous = segment.Digest
	}
	if previous != rs.record.Digest || total != rs.record.SizeBytes {
		return ErrStoreUnavailable
	}
	return nil
}

// OpenRecordingStream authorizes the actor and loads the recording summary once,
// returning a handle that supports both zero-decryption metadata inspection (304)
// and subsequent paginated segment streaming without a second summary query.
func (s *RecordingService) OpenRecordingStream(ctx context.Context, tenantID string, actor ActorRef, recordingID string) (*RecordingStream, error) {
	if s == nil || ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(recordingID) {
		return nil, ErrInvalid
	}
	if streamStore, ok := s.store.(RecordingStreamingCatalogStore); ok {
		record, count, err := streamStore.GetRecordingSummary(ctx, tenantID, actor, recordingID)
		if err != nil {
			return nil, err
		}
		return &RecordingStream{
			service:   s,
			streamSt:  streamStore,
			record:    record,
			segCount:  count,
			tenantID:  tenantID,
			recording: recordingID,
		}, nil
	}
	record, err := s.store.GetRecording(ctx, tenantID, actor, recordingID)
	if err != nil {
		return nil, err
	}
	return &RecordingStream{
		service:   s,
		record:    record,
		segCount:  len(record.Segments),
		tenantID:  tenantID,
		recording: recordingID,
	}, nil
}

// InspectRecording returns authorized recording metadata and segment count
// without reading or decrypting any segment content from object storage.
// When the underlying store implements RecordingStreamingCatalogStore, this
// also avoids loading segment metadata rows (O(1) memory).
func (s *RecordingService) InspectRecording(ctx context.Context, tenantID string, actor ActorRef, recordingID string) (Recording, int, error) {
	stream, err := s.OpenRecordingStream(ctx, tenantID, actor, recordingID)
	if err != nil {
		return Recording{}, 0, err
	}
	return stream.Recording(), stream.SegmentCount(), nil
}

// StreamSegments decrypts, verifies the chained digest of, and yields each
// recording segment sequentially to fn so callers process recordings with O(1)
// in-flight segment memory instead of buffering the entire recording. When the
// underlying store implements RecordingStreamingCatalogStore, segment metadata
// is also fetched in bounded pages (O(1) metadata memory).
func (s *RecordingService) StreamSegments(ctx context.Context, tenantID string, actor ActorRef, recordingID string, fn func([]byte) error) error {
	stream, err := s.OpenRecordingStream(ctx, tenantID, actor, recordingID)
	if err != nil {
		return err
	}
	return stream.Stream(ctx, fn)
}

func (s *RecordingService) Replay(ctx context.Context, tenantID string, actor ActorRef, recordingID string) ([][]byte, error) {
	var result [][]byte
	if err := s.StreamSegments(ctx, tenantID, actor, recordingID, func(payload []byte) error {
		result = append(result, payload)
		return nil
	}); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *RecordingService) CleanupExpired(ctx context.Context, limit int) (int, error) {
	if s == nil || ctx == nil || limit < 1 || limit > 100 {
		return 0, ErrInvalid
	}
	fencer, hasFencer := s.content.(RecordingErasureFencer)
	if !hasFencer {
		return 0, ErrCapabilityUnsupported
	}
	items, err := s.store.LeaseExpiredRecordings(ctx, limit)
	if err != nil {
		return 0, err
	}
	cleaned := 0
	for _, item := range items {
		if err := fencer.FenceRecording(ctx, item.TenantID, item.RecordingID); err != nil {
			return cleaned, ErrStoreUnavailable
		}
		if err := s.content.DeleteRecording(ctx, item.TenantID, item.RecordingID, item.KeyReference); err != nil {
			return cleaned, ErrStoreUnavailable
		}
		if err := s.store.MarkRecordingDeleted(ctx, item.TenantID, item.RecordingID, s.clock().UTC()); err != nil && !errors.Is(err, ErrControlStale) {
			return cleaned, err
		}
		cleaned++
	}
	return cleaned, nil
}

const recordingDeleteIdempotencyPath = "/api/v1/recordings/{recording_id}"

func recordingErasureDigest(recordingID string) ([32]byte, error) {
	encoded, err := json.Marshal(struct {
		Method      string `json:"method"`
		Path        string `json:"path"`
		RecordingID string `json:"recording_id"`
	}{
		Method:      "DELETE",
		Path:        recordingDeleteIdempotencyPath,
		RecordingID: recordingID,
	})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// Erase authorizes the caller, atomically fences the recording in the catalog
// and content store against late segment writes or replay, permanently deletes
// all encrypted segments and orphans, purges segment metadata rows, and marks
// the recording deleted. Repeated calls on an already-deleted recording are
// idempotent and return the deleted Recording.
func (s *RecordingService) Erase(ctx context.Context, tenantID string, actor ActorRef, recordingID string) (Recording, error) {
	return s.erase(ctx, tenantID, actor, recordingID, "")
}

// EraseWithIdempotency enforces the Product API Idempotency-Key contract for
// DELETE /api/v1/recordings/{recording_id}: reusing the same key for the same
// recording replays or resumes erasure, while reusing it for a different
// recording returns ErrIdempotencyConflict without modifying the target.
func (s *RecordingService) EraseWithIdempotency(ctx context.Context, tenantID string, actor ActorRef, recordingID, idempotencyKey string) (Recording, error) {
	if !validIdempotencyKey(idempotencyKey) {
		return Recording{}, ErrInvalid
	}
	return s.erase(ctx, tenantID, actor, recordingID, idempotencyKey)
}

func (s *RecordingService) erase(ctx context.Context, tenantID string, actor ActorRef, recordingID, idempotencyKey string) (Recording, error) {
	if s == nil || ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(recordingID) {
		return Recording{}, ErrInvalid
	}
	erasureStore, ok := s.store.(RecordingErasureCatalogStore)
	if !ok {
		return Recording{}, ErrCapabilityUnsupported
	}
	fencer, hasFencer := s.content.(RecordingErasureFencer)
	if !hasFencer {
		return Recording{}, ErrCapabilityUnsupported
	}
	auditID, err := s.ids.NewID("aud")
	if err != nil {
		return Recording{}, ErrStoreUnavailable
	}
	now := s.clock().UTC()
	cmd := RecordingErasureCommand{
		TenantID:    tenantID,
		RecordingID: recordingID,
		Actor:       actor,
		RequestedAt: now,
		AuditID:     auditID,
	}
	if idempotencyKey != "" {
		digest, digestErr := recordingErasureDigest(recordingID)
		if digestErr != nil {
			return Recording{}, ErrInvalid
		}
		cmd.IdempotencyKey = idempotencyKey
		cmd.Path = recordingDeleteIdempotencyPath
		cmd.RequestDigest = digest
	}
	plan, err := erasureStore.BeginRecordingErasure(ctx, cmd)
	if err != nil {
		return Recording{}, err
	}
	if plan.AlreadyDeleted {
		if err := fencer.FenceRecording(ctx, tenantID, recordingID); err != nil {
			return Recording{}, ErrStoreUnavailable
		}
		return plan.Recording, nil
	}
	if err := fencer.FenceRecording(ctx, tenantID, recordingID); err != nil {
		return Recording{}, ErrStoreUnavailable
	}
	if plan.KeyReference != "" {
		if err := s.content.DeleteRecording(ctx, tenantID, recordingID, plan.KeyReference); err != nil {
			return Recording{}, ErrStoreUnavailable
		}
	}
	deletedAt := s.clock().UTC()
	if auditedStore, ok := s.store.(RecordingErasureAuditCatalogStore); ok {
		completeAuditID, err := s.ids.NewID("aud")
		if err != nil {
			return Recording{}, ErrStoreUnavailable
		}
		return auditedStore.CompleteRecordingErasureAudited(ctx, RecordingErasureCompletionCommand{
			TenantID:    tenantID,
			RecordingID: recordingID,
			Actor:       actor,
			DeletedAt:   deletedAt,
			AuditID:     completeAuditID,
		})
	}
	return erasureStore.CompleteRecordingErasure(ctx, tenantID, recordingID, deletedAt)
}

// ListWorkspaceActiveRecordings lists non-deleted recordings belonging to
// workspaceID for compliance erasure reconciliation.
func (s *RecordingService) ListWorkspaceActiveRecordings(ctx context.Context, tenantID string, actor ActorRef, workspaceID string, limit int) ([]Recording, error) {
	if s == nil || ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(workspaceID) || limit < 1 || limit > MaxCatalogPageSize {
		return nil, ErrInvalid
	}
	erasureStore, ok := s.store.(RecordingErasureCatalogStore)
	if !ok {
		return nil, ErrCapabilityUnsupported
	}
	return erasureStore.ListWorkspaceActiveRecordings(ctx, tenantID, actor, workspaceID, limit)
}

// EraseWorkspaceRecordings erases up to limit active recordings on workspaceID
// through the fenced Erase pipeline and reports any remaining count so callers
// can reconcile full-tree erasure cleanly while preserving ON DELETE RESTRICT.
func (s *RecordingService) EraseWorkspaceRecordings(ctx context.Context, tenantID string, actor ActorRef, workspaceID string, limit int) (WorkspaceRecordingErasureResult, error) {
	if s == nil || ctx == nil || !validIdentifier(tenantID) || actor.Validate() != nil || !validIdentifier(workspaceID) || limit < 1 || limit > MaxCatalogPageSize {
		return WorkspaceRecordingErasureResult{}, ErrInvalid
	}
	erasureStore, ok := s.store.(RecordingErasureCatalogStore)
	if !ok {
		return WorkspaceRecordingErasureResult{}, ErrCapabilityUnsupported
	}
	active, err := erasureStore.ListWorkspaceActiveRecordings(ctx, tenantID, actor, workspaceID, limit)
	if err != nil {
		return WorkspaceRecordingErasureResult{}, err
	}
	res := WorkspaceRecordingErasureResult{
		WorkspaceID: workspaceID,
		ErasedIDs:   make([]string, 0, len(active)),
	}
	for _, item := range active {
		if _, err := s.Erase(ctx, tenantID, actor, item.ID); err != nil {
			return res, err
		}
		res.ErasedIDs = append(res.ErasedIDs, item.ID)
	}
	remainingCount, err := erasureStore.CountWorkspaceActiveRecordings(ctx, tenantID, actor, workspaceID)
	if err != nil {
		return res, err
	}
	res.RemainingCount = remainingCount
	return res, nil
}

type PatternRedactor struct{ patterns [][]byte }

func NewPatternRedactor(patterns []string) (*PatternRedactor, error) {
	if len(patterns) < 1 || len(patterns) > 32 {
		return nil, ErrInvalid
	}
	redactor := &PatternRedactor{patterns: make([][]byte, 0, len(patterns))}
	for _, pattern := range patterns {
		if len(pattern) < 4 || len(pattern) > 512 {
			return nil, ErrInvalid
		}
		redactor.patterns = append(redactor.patterns, []byte(pattern))
	}
	return redactor, nil
}

func (r *PatternRedactor) Redact(ctx context.Context, payload []byte) ([]byte, error) {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	result := append([]byte(nil), payload...)
	for _, pattern := range r.patterns {
		result = bytes.ReplaceAll(result, pattern, []byte("[REDACTED]"))
	}
	return result, nil
}

func chainedRecordingDigest(previous string, payload []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte(previous))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(payload)
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func validCatalogRead(ctx context.Context, tenantID string, actor ActorRef, workspaceID, cursor string, limit int) bool {
	return ctx != nil && ctx.Err() == nil && validIdentifier(tenantID) && actor.Validate() == nil && validIdentifier(workspaceID) && len(cursor) <= 1024 && limit >= 1 && limit <= MaxCatalogPageSize
}

func validCatalogText(value string, maximum int) bool {
	return value != "" && len(value) <= maximum && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n")
}
