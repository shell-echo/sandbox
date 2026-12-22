package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/recording"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

// ComposableRecordingService is the minimal interface used by the Local
// Composable HTTP router to manage slot-level bypass recordings and stream
// finalized Seekable WebM artifacts via HTTP Range requests.
type ComposableRecordingService interface {
	StartRecording(ctx context.Context, tenantID, workspaceID string, capID composable.Capability, idempotencyKey string, req recording.CreateRequest) (recording.Record, bool, error)
	GetRecording(ctx context.Context, tenantID, recordingID string) (recording.Record, error)
	ListWorkspaceRecordings(ctx context.Context, tenantID, workspaceID string, limit int, cursor string) (recording.ListResult, error)
	SampleClock(ctx context.Context, tenantID, recordingID string) (recording.ClockSample, error)
	FinalizeRecording(ctx context.Context, tenantID, recordingID string) (recording.Record, bool, error)
	OpenVideo(ctx context.Context, tenantID, recordingID string) (recording.VideoReadSeekCloser, recording.Record, error)
	DeleteRecording(ctx context.Context, tenantID, recordingID string) (recording.Record, error)
	AcquireDownloadSlot(ctx context.Context, tenantID, recordingID string) (context.Context, func(), bool)
}

type createRecordingRequestDTO struct {
	Profile                     string  `json:"profile,omitempty"`
	Surface                     string  `json:"surface,omitempty"`
	Width                       int     `json:"width,omitempty"`
	Height                      int     `json:"height,omitempty"`
	FPS                         int     `json:"fps,omitempty"`
	BitrateKbps                 int     `json:"bitrate_kbps,omitempty"`
	KeyframeIntervalSeconds     int     `json:"keyframe_interval_seconds,omitempty"`
	MaxDurationSeconds          int     `json:"max_duration_seconds,omitempty"`
	MaxBytes                    int64   `json:"max_bytes,omitempty"`
	RetentionSeconds            int     `json:"retention_seconds,omitempty"`
	ExpectedWorkspaceGeneration *uint64 `json:"expected_workspace_generation,omitempty"`
	ExpectedGeneration          *uint64 `json:"expected_generation,omitempty"`
	ExpectedSlotGeneration      *uint64 `json:"expected_slot_generation,omitempty"`
}

type composableRecordingDTO struct {
	RecordingID         string               `json:"recording_id"`
	WorkspaceID         string               `json:"workspace_id"`
	WorkspaceGeneration uint64               `json:"workspace_generation"`
	Capability          string               `json:"capability"`
	SlotID              string               `json:"slot_id"`
	SlotGeneration      uint64               `json:"slot_generation"`
	Profile             string               `json:"profile"`
	Surface             string               `json:"surface"`
	State               string               `json:"state"`
	Playable            bool                 `json:"playable"`
	Complete            bool                 `json:"complete"`
	StopReason          string               `json:"stop_reason,omitempty"`
	MediaStart          recording.MediaStart `json:"media_start"`
	Progress            recording.Progress   `json:"progress"`
	Media               *recording.MediaInfo `json:"media,omitempty"`
	ETag                string               `json:"etag,omitempty"`
	CreatedAt           time.Time            `json:"created_at"`
	UpdatedAt           time.Time            `json:"updated_at"`
	FinalizedAt         *time.Time           `json:"finalized_at,omitempty"`
	ExpiresAt           time.Time            `json:"expires_at"`
}

type composableRecordingListDTO struct {
	Recordings []composableRecordingDTO `json:"recordings"`
	NextCursor string                   `json:"next_cursor,omitempty"`
}

func toRecordingDTO(r recording.Record) composableRecordingDTO {
	dto := composableRecordingDTO{
		RecordingID:         r.RecordingID,
		WorkspaceID:         r.WorkspaceID,
		WorkspaceGeneration: r.WorkspaceGeneration,
		Capability:          string(r.Capability),
		SlotID:              r.SlotID,
		SlotGeneration:      r.SlotGeneration,
		Profile:             r.Profile,
		Surface:             r.Surface,
		State:               string(r.State),
		Playable:            r.Playable,
		Complete:            r.Complete,
		StopReason:          string(r.StopReason),
		MediaStart:          r.MediaStart,
		Progress:            r.Progress,
		ETag:                r.ETag,
		CreatedAt:           r.CreatedAt,
		UpdatedAt:           r.UpdatedAt,
		ExpiresAt:           r.ExpiresAt,
	}
	if r.Media != nil {
		m := *r.Media
		dto.Media = &m
	}
	if r.FinalizedAt != nil {
		t := *r.FinalizedAt
		dto.FinalizedAt = &t
	}
	return dto
}

func writeAcceptedRecordingEnvelope(c *gonic.Context, location string, data any) {
	if location != "" {
		c.Header("Location", location)
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.JSON(http.StatusAccepted, middleware.ResponseJSON{
		Code:    "ok",
		Message: "accepted",
		Success: true,
		Data:    data,
		Time:    time.Now().UTC(),
	})
}

func (h composableHandler) createSlotRecording(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.recordings == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "recording_unavailable",
			"message": "composable slot recording is not enabled on this host",
		})
		return
	}

	var req createRecordingRequestDTO
	if err := decodeStrictComposableJSON(c, &req, true); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}

	var bodyWSGen *uint64
	if req.ExpectedWorkspaceGeneration != nil && req.ExpectedGeneration != nil && *req.ExpectedWorkspaceGeneration != *req.ExpectedGeneration {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("expected_workspace_generation conflicts with expected_generation")))
		return
	}
	if req.ExpectedWorkspaceGeneration != nil {
		if *req.ExpectedWorkspaceGeneration == 0 {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("expected_workspace_generation must be a positive integer")))
			return
		}
		bodyWSGen = req.ExpectedWorkspaceGeneration
	} else if req.ExpectedGeneration != nil {
		if *req.ExpectedGeneration == 0 {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("expected_generation must be a positive integer")))
			return
		}
		bodyWSGen = req.ExpectedGeneration
	}
	expectedWSGen, genErr := parseExpectedGeneration(c, bodyWSGen)
	if genErr != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(genErr))
		return
	}

	var expectedSlotGen uint64
	if req.ExpectedSlotGeneration != nil {
		if *req.ExpectedSlotGeneration == 0 {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("expected_slot_generation must be a positive integer")))
			return
		}
		expectedSlotGen = *req.ExpectedSlotGeneration
	}

	slotCap := composable.Capability(strings.TrimSpace(c.Param("slot")))
	if err := slotCap.Validate(); err != nil {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}

	idemValues := c.Request.Header.Values("Idempotency-Key")
	if len(idemValues) > 1 {
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("multiple Idempotency-Key headers are not allowed")))
		return
	}
	idemKey := ""
	if len(idemValues) == 1 {
		idemKey = idemValues[0]
		if idemKey != "" && strings.TrimSpace(idemKey) != idemKey {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("Idempotency-Key must not contain leading or trailing whitespace")))
			return
		}
	}
	rec, _, err := h.recordings.StartRecording(
		c.Request.Context(),
		principal.TenantID,
		strings.TrimSpace(c.Param("id")),
		slotCap,
		idemKey,
		recording.CreateRequest{
			Profile:                 req.Profile,
			Surface:                 req.Surface,
			Width:                   req.Width,
			Height:                  req.Height,
			FPS:                     req.FPS,
			BitrateKbps:             req.BitrateKbps,
			KeyframeIntervalSeconds: req.KeyframeIntervalSeconds,
			MaxDurationSeconds:      req.MaxDurationSeconds,
			MaxBytes:                req.MaxBytes,
			RetentionSeconds:        req.RetentionSeconds,
			ExpectedWorkspaceGen:    expectedWSGen,
			ExpectedSlotGen:         expectedSlotGen,
		},
	)
	if err != nil {
		writeRecordingError(c, err)
		return
	}

	loc := fmt.Sprintf("/composable/recordings/%s", rec.RecordingID)
	writeAcceptedRecordingEnvelope(c, loc, toRecordingDTO(rec))
}

func (h composableHandler) getRecording(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.recordings == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "recording_unavailable",
			"message": "composable slot recording is not enabled on this host",
		})
		return
	}
	rec, err := h.recordings.GetRecording(c.Request.Context(), principal.TenantID, strings.TrimSpace(c.Param("recording_id")))
	if err != nil {
		writeRecordingError(c, err)
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Resp(toRecordingDTO(rec))
}

func (h composableHandler) listWorkspaceRecordings(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.recordings == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "recording_unavailable",
			"message": "composable slot recording is not enabled on this host",
		})
		return
	}
	// Reject unknown query parameters fail-closed.
	for key := range c.Request.URL.Query() {
		if key != "limit" && key != "cursor" {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(fmt.Errorf("unknown query parameter %q", key)))
			return
		}
	}
	limit := 20
	if rawLimit := strings.TrimSpace(c.Query("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v < 1 || v > 100 {
			c.Resp(internal.ErrInstanceInvalidSpec.Wrap(errors.New("limit must be an integer between 1 and 100")))
			return
		}
		limit = v
	}
	cursor := strings.TrimSpace(c.Query("cursor"))

	res, err := h.recordings.ListWorkspaceRecordings(c.Request.Context(), principal.TenantID, strings.TrimSpace(c.Param("id")), limit, cursor)
	if err != nil {
		writeRecordingError(c, err)
		return
	}
	items := make([]composableRecordingDTO, 0, len(res.Recordings))
	for _, r := range res.Recordings {
		items = append(items, toRecordingDTO(r))
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Resp(composableRecordingListDTO{
		Recordings: items,
		NextCursor: res.NextCursor,
	})
}

func (h composableHandler) sampleRecordingClock(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.recordings == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "recording_unavailable",
			"message": "composable slot recording is not enabled on this host",
		})
		return
	}
	sample, err := h.recordings.SampleClock(c.Request.Context(), principal.TenantID, strings.TrimSpace(c.Param("recording_id")))
	if err != nil {
		writeRecordingError(c, err)
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Resp(sample)
}

func (h composableHandler) finalizeRecording(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.recordings == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "recording_unavailable",
			"message": "composable slot recording is not enabled on this host",
		})
		return
	}
	// Reject unexpected non-empty body fail-closed.
	var empty struct{}
	if err := decodeStrictComposableJSON(c, &empty, true); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Resp(internal.ErrPayloadTooLarge.New())
			return
		}
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
		return
	}

	rec, acceptedAsync, err := h.recordings.FinalizeRecording(c.Request.Context(), principal.TenantID, strings.TrimSpace(c.Param("recording_id")))
	if err != nil {
		writeRecordingError(c, err)
		return
	}
	dto := toRecordingDTO(rec)
	if acceptedAsync {
		writeAcceptedRecordingEnvelope(c, fmt.Sprintf("/composable/recordings/%s", rec.RecordingID), dto)
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Resp(dto)
}

func (h composableHandler) serveRecordingVideo(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.recordings == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "recording_unavailable",
			"message": "composable slot recording is not enabled on this host",
		})
		return
	}

	recID := strings.TrimSpace(c.Param("recording_id"))
	dlCtx, release, acquired := h.recordings.AcquireDownloadSlot(c.Request.Context(), principal.TenantID, recID)
	if !acquired {
		c.Header("Retry-After", "5")
		c.Header("Cache-Control", "private, no-store")
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "recording_download_busy",
			"message": "concurrent recording download limit reached; retry shortly",
		})
		return
	}
	defer release()

	vr, _, err := h.recordings.OpenVideo(dlCtx, principal.TenantID, recID)
	if err != nil {
		writeRecordingError(c, err)
		return
	}
	defer func() { _ = vr.Close() }()

	size := vr.Size()
	etag := vr.ETag()
	mimeType := vr.MimeType()
	if mimeType == "" {
		mimeType = composable.RecordingMimeTypeWebM
	}

	// Mandatory security & caching headers; never gzip video payloads.
	c.Header("Content-Type", mimeType)
	c.Header("Accept-Ranges", "bytes")
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Vary", "Authorization")
	if etag != "" {
		c.Header("ETag", etag)
	}

	// RFC 9110 §14.2: Range applies only to GET; HEAD returns full representation metadata (200 OK).
	if c.Request.Method == http.MethodHead {
		c.Header("Content-Length", strconv.FormatInt(size, 10))
		c.Status(http.StatusOK)
		return
	}

	rangeValues := c.Request.Header.Values("Range")
	if len(rangeValues) > 1 {
		c.Header("Content-Range", fmt.Sprintf("bytes */%d", size))
		c.Header("Content-Length", "0")
		c.AbortWithStatus(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	rangeHdr := ""
	if len(rangeValues) == 1 {
		rangeHdr = strings.TrimSpace(rangeValues[0])
	}
	if rangeHdr != "" {
		// RFC 9110 §13.1.5: evaluate If-Range using exact strong ETag comparison
		// (weak validators never match If-Range).
		ifRange := strings.TrimSpace(c.GetHeader("If-Range"))
		if ifRange != "" {
			if strings.HasPrefix(ifRange, "W/") || etag == "" || ifRange != etag {
				rangeHdr = ""
			}
		}
	}

	if rangeHdr == "" {
		c.Header("Content-Length", strconv.FormatInt(size, 10))
		c.Status(http.StatusOK)
		streamBoundedRange(c, dlCtx, vr, size)
		return
	}

	start, end, ignoreRange, okRange := parseSingleByteRange(rangeHdr, size)
	if ignoreRange {
		c.Header("Content-Length", strconv.FormatInt(size, 10))
		c.Status(http.StatusOK)
		streamBoundedRange(c, dlCtx, vr, size)
		return
	}
	if !okRange {
		c.Header("Content-Range", fmt.Sprintf("bytes */%d", size))
		c.Header("Content-Length", "0")
		c.AbortWithStatus(http.StatusRequestedRangeNotSatisfiable)
		return
	}

	length := end - start + 1
	if _, err := vr.Seek(start, io.SeekStart); err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.Header("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
	c.Header("Content-Length", strconv.FormatInt(length, 10))
	c.Status(http.StatusPartialContent)
	streamBoundedRange(c, dlCtx, vr, length)
}

func streamBoundedRange(c *gonic.Context, dlCtx context.Context, vr io.Reader, length int64) {
	if length <= 0 {
		return
	}
	rc := http.NewResponseController(c.Writer)
	buf := make([]byte, 32<<10)
	remaining := length
	for remaining > 0 {
		if dlCtx.Err() != nil {
			return
		}
		toRead := int64(len(buf))
		if remaining < toRead {
			toRead = remaining
		}
		n, readErr := vr.Read(buf[:toRead])
		if n > 0 {
			if dlCtx.Err() != nil {
				return
			}
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			written, writeErr := c.Writer.Write(buf[:n])
			remaining -= int64(written)
			if writeErr != nil || written != n {
				return
			}
		}
		if readErr != nil {
			return
		}
	}
}

func isASCIIUnsignedDigits(s string) bool {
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

// parseSingleByteRange parses a single RFC 9110 byte range header:
//   - bytes=0-
//   - bytes=a-b
//   - bytes=-n
//
// Non-"bytes=" units set ignoreRange=true (per RFC 9110 §14.2).
// Malformed, multi-range, or out-of-bounds byte ranges return ok=false (-> 416).
func parseSingleByteRange(header string, size int64) (start, end int64, ignoreRange bool, ok bool) {
	if len(header) < 6 || !strings.EqualFold(header[:6], "bytes=") {
		return 0, 0, true, false
	}
	if size <= 0 {
		return 0, 0, false, false
	}
	spec := strings.TrimSpace(header[6:])
	if spec == "" || strings.Contains(spec, ",") {
		return 0, 0, false, false
	}
	dash := strings.IndexByte(spec, '-')
	if dash < 0 || strings.IndexByte(spec[dash+1:], '-') >= 0 {
		return 0, 0, false, false
	}
	left := spec[:dash]
	right := spec[dash+1:]

	if left == "" {
		// Suffix-byte-range-spec: bytes=-n
		if !isASCIIUnsignedDigits(right) {
			return 0, 0, false, false
		}
		n, err := strconv.ParseInt(right, 10, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				// Valid decimal suffix larger than MaxInt64 clamps to full representation.
				return 0, size - 1, false, true
			}
			return 0, 0, false, false
		}
		if n <= 0 {
			return 0, 0, false, false
		}
		if n >= size {
			return 0, size - 1, false, true
		}
		return size - n, size - 1, false, true
	}

	if !isASCIIUnsignedDigits(left) {
		return 0, 0, false, false
	}
	s, err := strconv.ParseInt(left, 10, 64)
	if err != nil || s < 0 || s >= size {
		return 0, 0, false, false
	}
	if right == "" {
		// Open-ended range: bytes=a-
		return s, size - 1, false, true
	}
	if !isASCIIUnsignedDigits(right) {
		return 0, 0, false, false
	}
	e, err := strconv.ParseInt(right, 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			// RFC 9110 §14.1.2: last-pos beyond representation length clamps to size-1.
			return s, size - 1, false, true
		}
		return 0, 0, false, false
	}
	if e < s {
		return 0, 0, false, false
	}
	if e >= size {
		e = size - 1
	}
	return s, e, false, true
}

func (h composableHandler) deleteRecording(c *gonic.Context) {
	principal, ok := middleware.PrincipalFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, map[string]any{"code": "unauthorized", "message": "authentication required"})
		return
	}
	if h.recordings == nil {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, map[string]any{
			"code":    "recording_unavailable",
			"message": "composable slot recording is not enabled on this host",
		})
		return
	}
	rec, err := h.recordings.DeleteRecording(c.Request.Context(), principal.TenantID, strings.TrimSpace(c.Param("recording_id")))
	if err != nil {
		writeRecordingError(c, err)
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Resp(map[string]any{
		"recording_id": rec.RecordingID,
		"state":        string(rec.State),
		"deleted":      true,
	})
}

func writeRecordingError(c *gonic.Context, err error) {
	c.Header("Cache-Control", "private, no-store")
	switch {
	case errors.Is(err, recording.ErrRecordingNotFound), errors.Is(err, recording.ErrRecordingDeleted):
		c.AbortWithStatusJSON(http.StatusNotFound, map[string]any{
			"code":    "recording_not_found",
			"message": "recording not found",
		})
	case errors.Is(err, recording.ErrRecordingNotReady):
		c.AbortWithStatusJSON(http.StatusConflict, map[string]any{
			"code":    "recording_not_ready",
			"message": "recording video is not ready for playback",
		})
	case errors.Is(err, recording.ErrIdempotencyConflict):
		c.AbortWithStatusJSON(http.StatusConflict, map[string]any{
			"code":    "idempotency_conflict",
			"message": "Idempotency-Key was already used with different recording parameters",
		})
	case errors.Is(err, recording.ErrStaleGeneration):
		c.AbortWithStatusJSON(http.StatusConflict, map[string]any{
			"code":    "stale_generation",
			"message": "workspace or slot generation superseded",
		})
	case errors.Is(err, recording.ErrSlotUnavailable):
		c.AbortWithStatusJSON(http.StatusNotFound, map[string]any{
			"code":    "slot_not_found",
			"message": "target workspace or slot is not available",
		})
	case errors.Is(err, recording.ErrRecordingUnsupported):
		c.AbortWithStatusJSON(http.StatusUnprocessableEntity, map[string]any{
			"code":    "recording_unsupported",
			"message": "slot capability does not support continuous recording on this host",
		})
	case errors.Is(err, recording.ErrQuotaExceeded):
		c.Header("Retry-After", "5")
		c.AbortWithStatusJSON(http.StatusTooManyRequests, map[string]any{
			"code":    "recording_quota_exceeded",
			"message": "recording concurrency quota exceeded",
		})
	case errors.Is(err, recording.ErrDiskQuotaExceeded):
		c.AbortWithStatusJSON(http.StatusInsufficientStorage, map[string]any{
			"code":    "recording_disk_quota_exceeded",
			"message": "recording storage quota exceeded; delete completed recordings first",
		})
	case errors.Is(err, recording.ErrInvalidRequest):
		c.Resp(internal.ErrInstanceInvalidSpec.Wrap(err))
	default:
		c.Resp(internal.ErrSystem.Wrap(errors.New("recording operation failed")))
	}
}
