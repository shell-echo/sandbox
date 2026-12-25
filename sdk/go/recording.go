// Package sandboxsdk provides a zero-dependency Go client for the Local
// Composable slot recording & seekable WebM export API.
package sandboxsdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client talks to a sandbox Local Composable HTTP API endpoint.
type Client struct {
	Endpoint          string
	APIToken          string
	AllowInsecureHTTP bool
	HTTPClient        *http.Client
}

func isLoopbackEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

var defaultNoRedirectHTTPClient = &http.Client{
	Timeout: 60 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// NewClient constructs a zero-dependency Go client for endpoint and bearer token.
func NewClient(endpoint, apiToken string) *Client {
	return &Client{
		Endpoint: strings.TrimRight(strings.TrimSpace(endpoint), "/"),
		APIToken: strings.TrimSpace(apiToken),
		HTTPClient: &http.Client{
			Timeout: 60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// APIError represents a non-2xx response returned by the sandbox API.
type APIError struct {
	Status int
	Code   string
	Body   string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("sandbox api error (status=%d code=%s): %s", e.Status, e.Code, e.Body)
	}
	return fmt.Sprintf("sandbox api error (status=%d): %s", e.Status, e.Body)
}

// RecordingProfile mirrors ObservationFeatures.recording_profiles entries.
type RecordingProfile struct {
	ID                 string   `json:"id"`
	Surfaces           []string `json:"surfaces"`
	MimeType           string   `json:"mime_type"`
	Codec              string   `json:"codec"`
	Seekable           bool     `json:"seekable"`
	RangeRequests      bool     `json:"range_requests"`
	MaxWidth           int      `json:"max_width"`
	MaxHeight          int      `json:"max_height"`
	MaxFPS             int      `json:"max_fps"`
	MaxDurationSeconds int      `json:"max_duration_seconds"`
	MaxBytes           int64    `json:"max_bytes"`
}

// RecordingMediaStart anchors the monotonic media timeline.
type RecordingMediaStart struct {
	ClockID    string     `json:"clock_id"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FirstPTSMS uint64     `json:"first_pts_ms"`
}

// RecordingProgress reports live or final recording progress.
type RecordingProgress struct {
	MediaTimeMS       uint64 `json:"media_time_ms"`
	BytesWritten      int64  `json:"bytes_written"`
	DroppedFrames     uint64 `json:"dropped_frames"`
	FramesWritten     uint64 `json:"frames_written,omitempty"`
	SegmentsCommitted int    `json:"segments_committed,omitempty"`
}

// RecordingMediaInfo describes a finalized Seekable WebM artifact.
type RecordingMediaInfo struct {
	MimeType           string `json:"mime_type"`
	Codec              string `json:"codec"`
	Width              int    `json:"width"`
	Height             int    `json:"height"`
	DurationMS         uint64 `json:"duration_ms"`
	SizeBytes          int64  `json:"size_bytes"`
	Seekable           bool   `json:"seekable"`
	KeyframeIntervalMS int    `json:"keyframe_interval_ms"`
}

// Recording represents one Composable slot-level bypass recording.
type Recording struct {
	RecordingID         string              `json:"recording_id"`
	WorkspaceID         string              `json:"workspace_id"`
	WorkspaceGeneration uint64              `json:"workspace_generation"`
	Capability          string              `json:"capability"`
	SlotID              string              `json:"slot_id"`
	SlotGeneration      uint64              `json:"slot_generation"`
	Profile             string              `json:"profile"`
	Surface             string              `json:"surface"`
	State               string              `json:"state"`
	Playable            bool                `json:"playable"`
	Complete            bool                `json:"complete"`
	StopReason          string              `json:"stop_reason,omitempty"`
	MediaStart          RecordingMediaStart `json:"media_start"`
	Progress            RecordingProgress   `json:"progress"`
	Media               *RecordingMediaInfo `json:"media,omitempty"`
	ETag                string              `json:"etag,omitempty"`
	CreatedAt           time.Time           `json:"created_at"`
	UpdatedAt           time.Time           `json:"updated_at"`
	FinalizedAt         *time.Time          `json:"finalized_at,omitempty"`
	ExpiresAt           time.Time           `json:"expires_at"`
}

// RecordingList holds one cursor-paginated page of workspace recordings.
type RecordingList struct {
	Recordings []Recording `json:"recordings"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

// RecordingClockSample is returned by GET /composable/recordings/{id}/clock.
type RecordingClockSample struct {
	ClockID     string    `json:"clock_id"`
	MediaTimeMS uint64    `json:"media_time_ms"`
	State       string    `json:"state"`
	SampledAt   time.Time `json:"sampled_at"`
}

// RecordingDeleteResult confirms idempotent recording erasure.
type RecordingDeleteResult struct {
	RecordingID string `json:"recording_id"`
	State       string `json:"state"`
	Deleted     bool   `json:"deleted"`
}

// StartRecordingOptions configures POST /composable/workspaces/{id}/slots/{slot}/recordings.
type StartRecordingOptions struct {
	IdempotencyKey              string  `json:"-"`
	IfMatch                     string  `json:"-"`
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
	ExpectedSlotGeneration      *uint64 `json:"expected_slot_generation,omitempty"`
}

// VideoStreamResponse wraps a streaming GET or HEAD /video response.
type VideoStreamResponse struct {
	StatusCode    int
	ContentType   string
	ContentLength int64
	ETag          string
	ContentRange  string
	AcceptRanges  string
	Body          io.ReadCloser
}

// Close closes the underlying HTTP response body.
func (r *VideoStreamResponse) Close() error {
	if r == nil || r.Body == nil {
		return nil
	}
	return r.Body.Close()
}

type apiEnvelope[T any] struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Success bool   `json:"success"`
	Data    T      `json:"data"`
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return defaultNoRedirectHTTPClient
}

func validatePathSegment(v, name string) (string, error) {
	if v == "" || v == "." || v == ".." {
		return "", fmt.Errorf("invalid %s", name)
	}
	for i := 0; i < len(v); i++ {
		ch := v[i]
		if ch <= 0x1f || ch == 0x7f || ch == '/' || ch == '\\' || ch == '?' || ch == '#' {
			return "", fmt.Errorf("invalid %s", name)
		}
	}
	return v, nil
}

func validateHeaderValue(v, name string) error {
	for i := 0; i < len(v); i++ {
		if v[i] == '\r' || v[i] == '\n' || v[i] == 0 {
			return fmt.Errorf("invalid %s header value", name)
		}
	}
	return nil
}

func (c *Client) validateRequestTransport() error {
	if c.APIToken != "" && !c.AllowInsecureHTTP && !isLoopbackEndpoint(c.Endpoint) {
		return fmt.Errorf("refusing to send bearer token over non-loopback plaintext http endpoint %q", c.Endpoint)
	}
	return nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, headers map[string]string, dst any) error {
	if err := c.validateRequestTransport(); err != nil {
		return err
	}
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Endpoint+path, bodyReader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIToken)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errPayload struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &errPayload)
		return &APIError{Status: resp.StatusCode, Code: errPayload.Code, Body: string(raw)}
	}
	var envelope struct {
		Success *bool  `json:"success"`
		Code    string `json:"code"`
	}
	if json.Unmarshal(raw, &envelope) == nil && envelope.Success != nil && !*envelope.Success {
		return &APIError{Status: resp.StatusCode, Code: envelope.Code, Body: string(raw)}
	}
	if dst == nil {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

// StartSlotRecording starts an independent slot-level bypass recording.
func (c *Client) StartSlotRecording(ctx context.Context, workspaceID, slot string, opts StartRecordingOptions) (Recording, error) {
	wsID, err := validatePathSegment(workspaceID, "workspaceID")
	if err != nil {
		return Recording{}, err
	}
	slotID, err := validatePathSegment(slot, "slot")
	if err != nil {
		return Recording{}, err
	}
	hdrs := map[string]string{}
	if opts.IdempotencyKey != "" {
		if err := validateHeaderValue(opts.IdempotencyKey, "Idempotency-Key"); err != nil {
			return Recording{}, err
		}
		hdrs["Idempotency-Key"] = opts.IdempotencyKey
	}
	if opts.IfMatch != "" {
		if err := validateHeaderValue(opts.IfMatch, "If-Match"); err != nil {
			return Recording{}, err
		}
		hdrs["If-Match"] = opts.IfMatch
	}
	var env apiEnvelope[Recording]
	path := fmt.Sprintf("/composable/workspaces/%s/slots/%s/recordings", url.PathEscape(wsID), url.PathEscape(slotID))
	if err := c.doJSON(ctx, http.MethodPost, path, opts, hdrs, &env); err != nil {
		return Recording{}, err
	}
	return env.Data, nil
}

// GetRecording retrieves recording state, progress, and finalized media metadata.
func (c *Client) GetRecording(ctx context.Context, recordingID string) (Recording, error) {
	rid, err := validatePathSegment(recordingID, "recordingID")
	if err != nil {
		return Recording{}, err
	}
	var env apiEnvelope[Recording]
	path := fmt.Sprintf("/composable/recordings/%s", url.PathEscape(rid))
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &env); err != nil {
		return Recording{}, err
	}
	return env.Data, nil
}

// ListWorkspaceRecordings returns paginated tenant-scoped recordings for workspaceID.
func (c *Client) ListWorkspaceRecordings(ctx context.Context, workspaceID string, limit int, cursor string) (RecordingList, error) {
	wsID, err := validatePathSegment(workspaceID, "workspaceID")
	if err != nil {
		return RecordingList{}, err
	}
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	path := fmt.Sprintf("/composable/workspaces/%s/recordings", url.PathEscape(wsID))
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var env apiEnvelope[RecordingList]
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &env); err != nil {
		return RecordingList{}, err
	}
	return env.Data, nil
}

// SampleRecordingClock returns a same-source monotonic media clock sample.
func (c *Client) SampleRecordingClock(ctx context.Context, recordingID string) (RecordingClockSample, error) {
	rid, err := validatePathSegment(recordingID, "recordingID")
	if err != nil {
		return RecordingClockSample{}, err
	}
	var env apiEnvelope[RecordingClockSample]
	path := fmt.Sprintf("/composable/recordings/%s/clock", url.PathEscape(rid))
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &env); err != nil {
		return RecordingClockSample{}, err
	}
	return env.Data, nil
}

// FinalizeRecording idempotently seals a recording into a Seekable WebM file.
func (c *Client) FinalizeRecording(ctx context.Context, recordingID string) (Recording, error) {
	rid, err := validatePathSegment(recordingID, "recordingID")
	if err != nil {
		return Recording{}, err
	}
	var env apiEnvelope[Recording]
	path := fmt.Sprintf("/composable/recordings/%s/finalize", url.PathEscape(rid))
	if err := c.doJSON(ctx, http.MethodPost, path, nil, nil, &env); err != nil {
		return Recording{}, err
	}
	return env.Data, nil
}

// OpenRecordingVideo issues a streaming GET or HEAD request against
// /composable/recordings/{recordingID}/video with optional Range and If-Range.
// Callers must close the returned VideoStreamResponse.
func (c *Client) OpenRecordingVideo(ctx context.Context, method, recordingID, byteRange, ifRange string) (*VideoStreamResponse, error) {
	if err := c.validateRequestTransport(); err != nil {
		return nil, err
	}
	rid, err := validatePathSegment(recordingID, "recordingID")
	if err != nil {
		return nil, err
	}
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("unsupported video method %q (want GET or HEAD)", method)
	}
	if err := validateHeaderValue(byteRange, "Range"); err != nil {
		return nil, err
	}
	if err := validateHeaderValue(ifRange, "If-Range"); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/composable/recordings/%s/video", url.PathEscape(rid))
	req, err := http.NewRequestWithContext(ctx, method, c.Endpoint+path, nil)
	if err != nil {
		return nil, err
	}
	if c.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIToken)
	}
	if byteRange != "" {
		req.Header.Set("Range", byteRange)
	}
	if ifRange != "" {
		req.Header.Set("If-Range", ifRange)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		var errPayload struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &errPayload)
		return nil, &APIError{Status: resp.StatusCode, Code: errPayload.Code, Body: string(raw)}
	}
	cl, _ := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64)
	return &VideoStreamResponse{
		StatusCode:    resp.StatusCode,
		ContentType:   resp.Header.Get("Content-Type"),
		ContentLength: cl,
		ETag:          resp.Header.Get("ETag"),
		ContentRange:  resp.Header.Get("Content-Range"),
		AcceptRanges:  resp.Header.Get("Accept-Ranges"),
		Body:          resp.Body,
	}, nil
}

// DeleteRecording immediately revokes read access, aborts active capture, and
// purges stored segments/videos idempotently.
func (c *Client) DeleteRecording(ctx context.Context, recordingID string) (RecordingDeleteResult, error) {
	rid, err := validatePathSegment(recordingID, "recordingID")
	if err != nil {
		return RecordingDeleteResult{}, err
	}
	var env apiEnvelope[RecordingDeleteResult]
	path := fmt.Sprintf("/composable/recordings/%s", url.PathEscape(rid))
	if err := c.doJSON(ctx, http.MethodDelete, path, nil, nil, &env); err != nil {
		return RecordingDeleteResult{}, err
	}
	return env.Data, nil
}
