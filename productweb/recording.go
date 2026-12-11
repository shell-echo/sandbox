package productweb

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/product"
)

const (
	maxRecordingRequestBodyBytes int64 = 16 << 10
	maxRecordingReplaySegments   int   = 1024
)

// ProductRecordingService is the narrow Product Recording port exposed by the
// authenticated Web BFF under /web/recordings/... It deliberately omits KMS
// key handles, raw storage paths, and tenant-internal metadata.
type ProductRecordingService interface {
	Start(context.Context, string, product.ActorRef, string, product.StartRecordingRequest) (product.Recording, error)
	Finalize(context.Context, string, product.ActorRef, string) (product.Recording, error)
	Replay(context.Context, string, product.ActorRef, string) ([][]byte, error)
}

type recordingStartRequestDTO struct {
	SessionID        string `json:"session_id"`
	RecordingType    string `json:"recording_type"`
	ConsentReference string `json:"consent_reference"`
	RetentionSeconds int64  `json:"retention_seconds"`
}

type recordingDTO struct {
	RecordingID        string     `json:"recording_id"`
	WorkspaceID        string     `json:"workspace_id"`
	SessionID          string     `json:"session_id"`
	RecordingType      string     `json:"recording_type"`
	State              string     `json:"state"`
	Digest             string     `json:"digest,omitempty"`
	SizeBytes          int64      `json:"size_bytes"`
	StartedAt          time.Time  `json:"started_at"`
	CompletedAt        *time.Time `json:"completed_at,omitempty"`
	RetentionExpiresAt *time.Time `json:"retention_expires_at,omitempty"`
}

type recordingReplayDTO struct {
	RecordingID  string   `json:"recording_id"`
	SegmentCount int      `json:"segment_count"`
	Segments     []string `json:"segments"`
}

func projectRecording(rec product.Recording) recordingDTO {
	out := recordingDTO{
		RecordingID:   rec.ID,
		WorkspaceID:   rec.WorkspaceID,
		SessionID:     rec.SessionID,
		RecordingType: rec.Type,
		State:         rec.State,
		Digest:        rec.Digest,
		SizeBytes:     rec.SizeBytes,
		StartedAt:     rec.StartedAt.UTC(),
	}
	if !rec.CompletedAt.IsZero() {
		t := rec.CompletedAt.UTC()
		out.CompletedAt = &t
	}
	if !rec.RetentionExpiresAt.IsZero() {
		t := rec.RetentionExpiresAt.UTC()
		out.RetentionExpiresAt = &t
	}
	return out
}

func (s *Server) recordingRoute(writer http.ResponseWriter, request *http.Request) {
	if s.recordings == nil {
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "recording service unavailable")
		return
	}
	tail := strings.TrimPrefix(request.URL.Path, "/web/recordings/")
	parts := strings.Split(tail, "/")
	switch {
	case request.Method == http.MethodPost && len(parts) == 3 && parts[0] == "workspaces" && parts[1] != "" && parts[2] == "start":
		_, session, ok := s.requireSession(writer, request)
		if !ok || !s.authorizeMutation(writer, request, session) {
			return
		}
		s.handleRecordingStart(writer, request, session, parts[1])
	case request.Method == http.MethodPost && len(parts) == 2 && parts[0] != "" && parts[1] == "finalize":
		_, session, ok := s.requireSession(writer, request)
		if !ok || !s.authorizeMutation(writer, request, session) {
			return
		}
		s.handleRecordingFinalize(writer, request, session, parts[0])
	case request.Method == http.MethodGet && len(parts) == 2 && parts[0] != "" && parts[1] == "replay":
		_, session, ok := s.requireSession(writer, request)
		if !ok || !s.safeFetch(writer, request) {
			return
		}
		s.handleRecordingReplay(writer, request, session, parts[0])
	default:
		writeWebError(writer, http.StatusNotFound, "WEB_NOT_FOUND", "resource not found")
	}
}

func (s *Server) handleRecordingStart(writer http.ResponseWriter, request *http.Request, session browserSession, workspaceID string) {
	var payload recordingStartRequestDTO
	if err := decodeStrictBoundedJSON(writer, request.Body, maxRecordingRequestBodyBytes, &payload); err != nil {
		writeWebError(writer, http.StatusBadRequest, "WEB_INVALID_REQUEST", "invalid recording start request")
		return
	}
	if strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.RecordingType) == "" ||
		strings.TrimSpace(payload.ConsentReference) == "" || payload.RetentionSeconds < 1 {
		writeWebError(writer, http.StatusBadRequest, "WEB_INVALID_REQUEST", "invalid recording start request")
		return
	}
	rec, err := s.recordings.Start(
		request.Context(),
		session.principal.TenantID,
		session.principal.Actor,
		workspaceID,
		product.StartRecordingRequest{
			SessionID:        payload.SessionID,
			RecordingType:    payload.RecordingType,
			ConsentReference: payload.ConsentReference,
			RetentionSeconds: payload.RetentionSeconds,
		},
	)
	if err != nil {
		writeDevelopmentError(writer, err)
		return
	}
	writeWebJSON(writer, http.StatusCreated, projectRecording(rec))
}

func (s *Server) handleRecordingFinalize(writer http.ResponseWriter, request *http.Request, session browserSession, recordingID string) {
	rec, err := s.recordings.Finalize(
		request.Context(),
		session.principal.TenantID,
		session.principal.Actor,
		recordingID,
	)
	if err != nil {
		writeDevelopmentError(writer, err)
		return
	}
	writeWebJSON(writer, http.StatusOK, projectRecording(rec))
}

func (s *Server) handleRecordingReplay(writer http.ResponseWriter, request *http.Request, session browserSession, recordingID string) {
	segments, err := s.recordings.Replay(
		request.Context(),
		session.principal.TenantID,
		session.principal.Actor,
		recordingID,
	)
	if err != nil {
		writeDevelopmentError(writer, err)
		return
	}
	if len(segments) > maxRecordingReplaySegments {
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "recording replay exceeds limit")
		return
	}
	encoded := make([]string, len(segments))
	for i, seg := range segments {
		encoded[i] = base64.StdEncoding.EncodeToString(seg)
	}
	writeWebJSON(writer, http.StatusOK, recordingReplayDTO{
		RecordingID:  recordingID,
		SegmentCount: len(encoded),
		Segments:     encoded,
	})
}

var _ ProductRecordingService = (*product.RecordingService)(nil)
