package productweb

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/recordingwebm"
	"github.com/shell-echo/sandbox/product"
	"github.com/shell-echo/sandbox/productapi"
)

const (
	maxRecordingRequestBodyBytes    int64 = 16 << 10
	maxRecordingReplaySegments      int   = 1024
	defaultMaxRecordingReplayBytes  int64 = 16 << 20
	maxAllowedRecordingReplayBytes  int64 = 64 << 20
	defaultMaxConcurrentReplays     int   = 4
	maxAllowedConcurrentReplays     int   = 32
	defaultMaxConcurrentWebMExports int   = 4
	maxAllowedConcurrentWebMExports int   = 32
)

var errReplayLimitExceeded = errors.New("recording replay exceeds limit")

// ProductRecordingService is the narrow Product Recording port exposed by the
// authenticated Web BFF under /web/recordings/... It deliberately omits KMS
// key handles, raw storage paths, and tenant-internal metadata.
type ProductRecordingService interface {
	Start(context.Context, string, product.ActorRef, string, product.StartRecordingRequest) (product.Recording, error)
	Finalize(context.Context, string, product.ActorRef, string) (product.Recording, error)
	Replay(context.Context, string, product.ActorRef, string) ([][]byte, error)
}

// ProductRecordingStreamService is an optional capability interface implemented
// by *product.RecordingService that enables metadata-first conditional 304
// checks and O(1)-memory segment-by-segment streaming export without buffering
// the full recording in memory.
type ProductRecordingStreamService interface {
	InspectRecording(context.Context, string, product.ActorRef, string) (product.Recording, int, error)
	StreamSegments(context.Context, string, product.ActorRef, string, func([]byte) error) error
}

// ProductRecordingStreamOpener is an optional capability interface implemented
// by *product.RecordingService that authorizes and loads recording metadata
// once for both conditional 304 checks and subsequent paginated streaming.
type ProductRecordingStreamOpener interface {
	OpenRecordingStream(context.Context, string, product.ActorRef, string) (*product.RecordingStream, error)
}

// ProductRecordingErasureService is an optional capability interface
// implemented by *product.RecordingService for idempotent, fenced erasure.
type ProductRecordingErasureService interface {
	Erase(context.Context, string, product.ActorRef, string) (product.Recording, error)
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
	case request.Method == http.MethodGet && len(parts) == 2 && parts[0] != "" && parts[1] == "video.webm":
		_, session, ok := s.requireSession(writer, request)
		if !ok || !s.safeFetch(writer, request) {
			return
		}
		s.handleRecordingWebM(writer, request, session, parts[0])
	case request.Method == http.MethodDelete && len(parts) == 1 && parts[0] != "":
		_, session, ok := s.requireSession(writer, request)
		if !ok || !s.authorizeMutation(writer, request, session) {
			return
		}
		s.handleRecordingDelete(writer, request, session, parts[0])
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

func (s *Server) handleRecordingDelete(writer http.ResponseWriter, request *http.Request, session browserSession, recordingID string) {
	if session.principal.Role != productapi.RoleOwner {
		writeWebError(writer, http.StatusForbidden, "WEB_FORBIDDEN", "action is forbidden")
		return
	}
	eraser, ok := s.recordings.(ProductRecordingErasureService)
	if !ok {
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "recording erasure unavailable")
		return
	}
	rec, err := eraser.Erase(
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
	select {
	case s.replaySem <- struct{}{}:
		defer func() { <-s.replaySem }()
	default:
		writer.Header().Set("Retry-After", "5")
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_BUSY", "too many concurrent recording replays; retry shortly")
		return
	}

	if opener, ok := s.recordings.(ProductRecordingStreamOpener); ok {
		stream, err := opener.OpenRecordingStream(
			request.Context(),
			session.principal.TenantID,
			session.principal.Actor,
			recordingID,
		)
		if err != nil {
			writeDevelopmentError(writer, err)
			return
		}
		s.serveReplayFromStream(writer, recordingID, stream.Recording(), stream.SegmentCount(), func(fn func([]byte) error) error {
			return stream.Stream(request.Context(), fn)
		})
		return
	}

	if streamer, ok := s.recordings.(ProductRecordingStreamService); ok {
		rec, segCount, err := streamer.InspectRecording(
			request.Context(),
			session.principal.TenantID,
			session.principal.Actor,
			recordingID,
		)
		if err != nil {
			writeDevelopmentError(writer, err)
			return
		}
		s.serveReplayFromStream(writer, recordingID, rec, segCount, func(fn func([]byte) error) error {
			return streamer.StreamSegments(
				request.Context(),
				session.principal.TenantID,
				session.principal.Actor,
				recordingID,
				fn,
			)
		})
		return
	}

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
	var totalBytes int64
	for _, seg := range segments {
		if totalBytes+int64(len(seg)) > s.maxRecordingReplayBytes {
			writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "recording replay exceeds limit")
			return
		}
		totalBytes += int64(len(seg))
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

func (s *Server) serveReplayFromStream(
	writer http.ResponseWriter,
	recordingID string,
	rec product.Recording,
	segCount int,
	streamFn func(func([]byte) error) error,
) {
	if rec.State != "available" || segCount == 0 {
		writeDevelopmentError(writer, product.ErrControlStale)
		return
	}
	if segCount > maxRecordingReplaySegments || rec.SizeBytes > s.maxRecordingReplayBytes {
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "recording replay exceeds limit")
		return
	}
	encoded := make([]string, 0, segCount)
	var totalBytes int64
	err := streamFn(func(seg []byte) error {
		if len(encoded) >= maxRecordingReplaySegments || totalBytes+int64(len(seg)) > s.maxRecordingReplayBytes {
			return errReplayLimitExceeded
		}
		totalBytes += int64(len(seg))
		encoded = append(encoded, base64.StdEncoding.EncodeToString(seg))
		return nil
	})
	if err != nil {
		if errors.Is(err, errReplayLimitExceeded) {
			writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "recording replay exceeds limit")
			return
		}
		writeDevelopmentError(writer, err)
		return
	}
	writeWebJSON(writer, http.StatusOK, recordingReplayDTO{
		RecordingID:  recordingID,
		SegmentCount: len(encoded),
		Segments:     encoded,
	})
}

func (s *Server) handleRecordingWebM(writer http.ResponseWriter, request *http.Request, session browserSession, recordingID string) {
	if !safeRecordingFilenameID(recordingID) {
		writeWebError(writer, http.StatusBadRequest, "WEB_INVALID_REQUEST", "invalid recording id")
		return
	}

	if opener, ok := s.recordings.(ProductRecordingStreamOpener); ok {
		s.handleRecordingWebMOpened(writer, request, session, recordingID, opener)
		return
	}

	if streamer, ok := s.recordings.(ProductRecordingStreamService); ok {
		s.handleRecordingWebMStreaming(writer, request, session, recordingID, streamer)
		return
	}

	select {
	case s.webmExportSem <- struct{}{}:
		defer func() { <-s.webmExportSem }()
	default:
		writer.Header().Set("Retry-After", "5")
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_BUSY", "too many concurrent video exports; retry shortly")
		return
	}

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
	if len(segments) > product.MaxRecordingSegments {
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "recording replay exceeds limit")
		return
	}

	etag := recordingWebMETag(session.principal.TenantID, recordingID, segments)
	if ifNoneMatchMatches(request.Header.Values("If-None-Match"), etag) {
		writeWebMNotModified(writer, etag)
		return
	}

	streamWriter := &lazyWebMResponseWriter{
		w:           writer,
		recordingID: recordingID,
		etag:        etag,
	}
	_, err = recordingwebm.RemuxSegments(request.Context(), segments, streamWriter, recordingwebm.Options{
		MaxOutputBytes: s.maxWebMExportBytes,
	})
	s.writeWebMExportError(writer, streamWriter, recordingID, err)
}

func (s *Server) handleRecordingWebMOpened(
	writer http.ResponseWriter,
	request *http.Request,
	session browserSession,
	recordingID string,
	opener ProductRecordingStreamOpener,
) {
	// Authorize tenant + actor and load recording summary ONCE for both 304
	// checks and subsequent paginated segment streaming.
	stream, err := opener.OpenRecordingStream(
		request.Context(),
		session.principal.TenantID,
		session.principal.Actor,
		recordingID,
	)
	if err != nil {
		writeDevelopmentError(writer, err)
		return
	}
	rec := stream.Recording()
	segCount := stream.SegmentCount()
	s.serveWebMFromSummary(writer, request, session, recordingID, rec, segCount, func(fn func([]byte) error) error {
		return stream.Stream(request.Context(), fn)
	})
}

func (s *Server) handleRecordingWebMStreaming(
	writer http.ResponseWriter,
	request *http.Request,
	session browserSession,
	recordingID string,
	streamer ProductRecordingStreamService,
) {
	rec, segCount, err := streamer.InspectRecording(
		request.Context(),
		session.principal.TenantID,
		session.principal.Actor,
		recordingID,
	)
	if err != nil {
		writeDevelopmentError(writer, err)
		return
	}
	s.serveWebMFromSummary(writer, request, session, recordingID, rec, segCount, func(fn func([]byte) error) error {
		return streamer.StreamSegments(
			request.Context(),
			session.principal.TenantID,
			session.principal.Actor,
			recordingID,
			fn,
		)
	})
}

func (s *Server) serveWebMFromSummary(
	writer http.ResponseWriter,
	request *http.Request,
	session browserSession,
	recordingID string,
	rec product.Recording,
	segCount int,
	streamFn func(func([]byte) error) error,
) {
	if rec.State != "available" || segCount == 0 {
		writeDevelopmentError(writer, product.ErrControlStale)
		return
	}
	if segCount > product.MaxRecordingSegments || rec.SizeBytes > product.MaxRecordingBytes {
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "recording exceeds export bounds")
		return
	}

	etag := recordingWebMMetadataETag(session.principal.TenantID, recordingID, rec.Digest)
	if ifNoneMatchMatches(request.Header.Values("If-None-Match"), etag) {
		writeWebMNotModified(writer, etag)
		return
	}

	select {
	case s.webmExportSem <- struct{}{}:
		defer func() { <-s.webmExportSem }()
	default:
		writer.Header().Set("Retry-After", "5")
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_BUSY", "too many concurrent video exports; retry shortly")
		return
	}

	streamWriter := &lazyWebMResponseWriter{
		w:           writer,
		recordingID: recordingID,
		etag:        etag,
	}
	muxer, err := recordingwebm.NewStreamMuxer(streamWriter, recordingwebm.Options{
		MaxOutputBytes: s.maxWebMExportBytes,
	})
	if err != nil {
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "video export failed")
		return
	}

	streamErr := streamFn(func(seg []byte) error {
		return muxer.WriteSegment(request.Context(), seg)
	})
	if streamErr != nil {
		s.writeWebMExportError(writer, streamWriter, recordingID, streamErr)
		return
	}
	_, finishErr := muxer.Finish()
	s.writeWebMExportError(writer, streamWriter, recordingID, finishErr)
}

// WebMExportAbortedCount returns the number of WebM exports aborted mid-stream
// after HTTP 200 headers were already committed.
func (s *Server) WebMExportAbortedCount() int64 {
	return s.webmExportAborted.Load()
}

func writeWebMNotModified(writer http.ResponseWriter, etag string) {
	h := writer.Header()
	h.Set("ETag", etag)
	h.Set("Cache-Control", "private, no-cache, must-revalidate")
	h.Set("Vary", "Cookie")
	writer.WriteHeader(http.StatusNotModified)
}

func (s *Server) writeWebMExportError(writer http.ResponseWriter, streamWriter *lazyWebMResponseWriter, recordingID string, err error) {
	if err == nil {
		return
	}
	if streamWriter.started {
		s.webmExportAborted.Add(1)
		reason := "stream_error"
		switch {
		case errors.Is(err, recordingwebm.ErrOutputLimitExceeded):
			reason = "output_limit_exceeded"
		case errors.Is(err, recordingwebm.ErrFrameLimitExceeded):
			reason = "frame_limit_exceeded"
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			reason = "context_canceled"
		}
		log.Printf("productweb webm_export_aborted recording_id=%s reason=%s", recordingID, reason)
		// Headers and partial WebM bytes were already committed; abort the HTTP
		// stream explicitly so HTTP/1.1 & HTTP/2 clients detect a truncated
		// transfer instead of treating it as a valid completed video file.
		panic(http.ErrAbortHandler)
	}
	switch {
	case errors.Is(err, recordingwebm.ErrNoVideoFrames):
		writeWebError(writer, http.StatusUnprocessableEntity, "WEB_RECORDING_NO_VIDEO", "recording contains no playable video frames")
	case errors.Is(err, recordingwebm.ErrOutputLimitExceeded), errors.Is(err, recordingwebm.ErrFrameLimitExceeded):
		writeWebError(writer, http.StatusRequestEntityTooLarge, "WEB_RECORDING_TOO_LARGE", "recording exceeds video export limit")
	case errors.Is(err, product.ErrNotFound), errors.Is(err, product.ErrForbidden), errors.Is(err, product.ErrControlStale), errors.Is(err, product.ErrInvalid):
		writeDevelopmentError(writer, err)
	default:
		writeWebError(writer, http.StatusServiceUnavailable, "WEB_RECORDING_UNAVAILABLE", "video export failed")
	}
}

// ifNoneMatchMatches implements RFC 9110 §13.1.2 weak ETag comparison across
// combined If-None-Match header lines, enforcing standalone wildcard "*",
// strict quoted opaque-tag boundaries and RFC 9110 §8.8.3 etagc character rules.
func ifNoneMatchMatches(headers []string, currentETag string) bool {
	target := strings.TrimPrefix(strings.Trim(currentETag, " \t"), "W/")
	if !isValidOpaqueTag(target) || len(headers) == 0 {
		return false
	}
	combined := strings.Join(headers, ", ")
	matched, valid := matchIfNoneMatchHeader(combined, target)
	return valid && matched
}

func isValidOpaqueTag(tag string) bool {
	if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return false
	}
	for i := 1; i < len(tag)-1; i++ {
		b := tag[i]
		// RFC 9110 §8.8.3: etagc = %x21 / %x23-7E / obs-text (%x80-FF)
		if b != 0x21 && !(b >= 0x23 && b <= 0x7E) && b < 0x80 {
			return false
		}
	}
	return true
}

func matchIfNoneMatchHeader(header, target string) (matched bool, valid bool) {
	rest := strings.Trim(header, " \t")
	if rest == "" {
		return false, false
	}
	if rest == "*" {
		return true, true
	}
	seenTag := false
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, " \t")
		if len(rest) == 0 {
			break
		}
		if rest[0] == ',' {
			rest = rest[1:]
			continue
		}
		if strings.HasPrefix(rest, "W/") {
			rest = rest[2:]
		}
		if len(rest) == 0 || rest[0] != '"' {
			return false, false
		}
		end := strings.IndexByte(rest[1:], '"')
		if end < 0 {
			return false, false
		}
		tag := rest[:end+2]
		if !isValidOpaqueTag(tag) {
			return false, false
		}
		rest = strings.TrimLeft(rest[end+2:], " \t")
		if len(rest) > 0 {
			if rest[0] != ',' {
				// Reject malformed trailing characters or adjacent tags missing a comma.
				return false, false
			}
			rest = rest[1:]
		}
		seenTag = true
		if tag == target {
			matched = true
		}
	}
	return matched, seenTag
}

type lazyWebMResponseWriter struct {
	w           http.ResponseWriter
	recordingID string
	etag        string
	started     bool
}

func (l *lazyWebMResponseWriter) Write(p []byte) (int, error) {
	if !l.started {
		l.started = true
		h := l.w.Header()
		h.Set("Content-Type", "video/webm")
		h.Set("Content-Disposition", `inline; filename="recording-`+l.recordingID+`.webm"`)
		// Require revalidation on every playback so mid-session authorization
		// revocation or logout is enforced immediately while retaining 304 bandwidth savings.
		h.Set("Cache-Control", "private, no-cache, must-revalidate")
		h.Set("Vary", "Cookie")
		h.Set("ETag", l.etag)
		l.w.WriteHeader(http.StatusOK)
	}
	return l.w.Write(p)
}

func recordingWebMMetadataETag(tenantID, recordingID, digest string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(recordingwebm.MuxerVersion))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(tenantID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(recordingID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(digest))
	return `"webm-` + recordingwebm.MuxerVersion + `-` + hex.EncodeToString(h.Sum(nil)[:16]) + `"`
}

func recordingWebMETag(tenantID, recordingID string, segments [][]byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(recordingwebm.MuxerVersion))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(tenantID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(recordingID))
	for _, seg := range segments {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(seg)
	}
	return `"webm-` + recordingwebm.MuxerVersion + `-` + hex.EncodeToString(h.Sum(nil)[:16]) + `"`
}

func safeRecordingFilenameID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return !strings.Contains(id, "..")
}

var _ ProductRecordingService = (*product.RecordingService)(nil)
var _ ProductRecordingStreamService = (*product.RecordingService)(nil)
var _ ProductRecordingStreamOpener = (*product.RecordingService)(nil)
