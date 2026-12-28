package httptransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/federation"
)

const (
	rangeChunkBytes           = 256 << 10 // 256 KiB bounded buffer per open recording stream
	maxRangeRequestsPerStream = 4096      // covers up to 1 GiB without unbounded amplification (M10)
)

// OpenRecordingVideo opens a bounded-memory, version-pinned HTTP 206 Range
// ReadSeeker against the remote peer so http.ServeContent can seek WebM files
// without buffering the recording on the Hub (ADR 0065 H1 / H4 / H5 / M08-M10).
func (c *HTTPPeerClient) OpenRecordingVideo(
	ctx context.Context,
	signDelegation func(ctx context.Context) (string, error),
	recHandle string,
	recVersion string,
	expectedSize int64,
	livenessCheck func(ctx context.Context) bool,
) (fleet.RecordingVideoStream, error) {
	if !c.enablePlayback {
		return fleet.RecordingVideoStream{}, fleet.ErrCapabilityDisabled
	}
	if !isSafePathSegment(recHandle) {
		return fleet.RecordingVideoStream{}, fleet.ErrNotFound
	}
	if signDelegation == nil {
		return fleet.RecordingVideoStream{}, federation.ErrDelegationInvalid
	}
	if livenessCheck != nil && !livenessCheck(ctx) {
		return fleet.RecordingVideoStream{}, fleet.ErrForbiddenAction
	}

	relPath := "/federation/v1/recordings/" + url.PathEscape(recHandle) + "/video"
	rs := &httpRangeReadSeeker{
		ctx:            ctx,
		client:         c,
		relPath:        relPath,
		signDelegation: signDelegation,
		etag:           formatETag(recVersion),
		totalSize:      expectedSize,
		livenessCheck:  livenessCheck,
		chunkSize:      rangeChunkBytes,
		maxRequests:    maxRangeRequestsPerStream,
	}

	// Probe initial chunk (or header) immediately so 404/412/403 surface before
	// returning a stream to the HTTP handler and exact size + ETag are locked.
	if err := rs.fetchChunk(0); err != nil {
		_ = rs.Close()
		return fleet.RecordingVideoStream{}, err
	}

	return fleet.RecordingVideoStream{
		Reader:      rs,
		Close:       rs.Close,
		ContentType: "video/webm",
		ModTime:     rs.modTime,
		SizeBytes:   rs.totalSize,
	}, nil
}

type httpRangeReadSeeker struct {
	mu             sync.Mutex
	ctx            context.Context
	client         *HTTPPeerClient
	relPath        string
	signDelegation func(ctx context.Context) (string, error)
	etag           string
	totalSize      int64
	modTime        time.Time
	offset         int64
	chunkStart     int64
	chunkBuf       []byte
	reqCount       int
	chunkSize      int64
	maxRequests    int
	livenessCheck  func(ctx context.Context) bool
	closed         bool
}

func (r *httpRangeReadSeeker) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	// M13: Check cancellation & peer/session liveness BEFORE serving even cached chunk bytes!
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.livenessCheck != nil && !r.livenessCheck(r.ctx) {
		return 0, fleet.ErrForbiddenAction
	}
	if len(p) == 0 {
		return 0, nil
	}
	if r.totalSize > 0 && r.offset >= r.totalSize {
		return 0, io.EOF
	}
	if r.offset < r.chunkStart || r.offset >= r.chunkStart+int64(len(r.chunkBuf)) {
		if err := r.fetchChunkLocked(r.offset); err != nil {
			return 0, err
		}
		if r.totalSize > 0 && r.offset >= r.totalSize {
			return 0, io.EOF
		}
	}
	rel := r.offset - r.chunkStart
	n := copy(p, r.chunkBuf[rel:])
	r.offset += int64(n)
	return n, nil
}

func (r *httpRangeReadSeeker) Seek(offset int64, whence int) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	var target int64
	switch whence {
	case io.SeekStart:
		target = offset
	case io.SeekCurrent:
		target = r.offset + offset
	case io.SeekEnd:
		target = r.totalSize + offset
	default:
		return 0, errors.New("invalid seek whence")
	}
	if target < 0 {
		return 0, errors.New("negative seek position")
	}
	r.offset = target
	return r.offset, nil
}

func (r *httpRangeReadSeeker) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	clear(r.chunkBuf)
	r.chunkBuf = nil
	return nil
}

func (r *httpRangeReadSeeker) fetchChunk(start int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fetchChunkLocked(start)
}

func (r *httpRangeReadSeeker) fetchChunkLocked(start int64) error {
	if r.livenessCheck != nil && !r.livenessCheck(r.ctx) {
		return fleet.ErrForbiddenAction
	}
	if r.reqCount >= r.maxRequests {
		return fleet.ErrRateLimited
	}
	if r.totalSize > 0 && start >= r.totalSize {
		r.chunkStart = start
		r.chunkBuf = nil
		return nil
	}

	end := start + r.chunkSize - 1
	if r.totalSize > 0 && end >= r.totalSize {
		end = r.totalSize - 1
	}

	delegation, err := r.signDelegation(r.ctx)
	if err != nil {
		return err
	}
	req, err := r.client.newRequest(r.ctx, http.MethodGet, r.relPath, delegation, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "video/webm")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	if r.etag != "" {
		req.Header.Set("If-Match", r.etag)
	}

	r.reqCount++
	resp, err := r.client.httpClient.Do(req)
	if err != nil {
		return mapTransportErr(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusPreconditionFailed {
		return federation.ErrRecordingVersion
	}
	if resp.StatusCode != http.StatusPartialContent {
		return mapHTTPStatusErr(resp)
	}

	// M08: Enforce strict video/webm MIME, identity encoding, and mandatory ETag.
	mediaType, _, mtErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mtErr != nil || mediaType != "video/webm" {
		return federation.ErrPeerProtocol
	}
	if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return federation.ErrPeerProtocol
	}
	respETag := strings.TrimSpace(resp.Header.Get("ETag"))
	if respETag == "" {
		return federation.ErrPeerProtocol
	}
	if r.etag == "" {
		r.etag = respETag
	} else if respETag != r.etag {
		return federation.ErrRecordingVersion
	}

	gotStart, gotEnd, gotTotal, err := parseContentRange(resp.Header.Get("Content-Range"))
	if err != nil {
		return federation.ErrPeerProtocol
	}
	if gotStart != start || gotEnd < gotStart || gotTotal <= 0 || gotEnd >= gotTotal {
		return federation.ErrPeerProtocol
	}
	if r.totalSize > 0 && gotTotal != r.totalSize {
		return federation.ErrRecordingVersion
	}
	// M09: Require exact requested range end (clamped to gotTotal-1) so peer
	// cannot return 1-byte chunks to exhaust request budget.
	wantEnd := end
	if wantEnd >= gotTotal {
		wantEnd = gotTotal - 1
	}
	if gotEnd != wantEnd {
		return federation.ErrPeerProtocol
	}
	expectedLen := gotEnd - gotStart + 1
	if expectedLen <= 0 || expectedLen > r.chunkSize {
		return federation.ErrPeerProtocol
	}

	buf, err := io.ReadAll(io.LimitReader(resp.Body, expectedLen+1))
	if err != nil {
		return federation.ErrPeerUnavailable
	}
	if int64(len(buf)) != expectedLen {
		return federation.ErrPeerProtocol
	}

	if r.modTime.IsZero() {
		if lm := strings.TrimSpace(resp.Header.Get("Last-Modified")); lm != "" {
			if parsed, err := http.ParseTime(lm); err == nil {
				r.modTime = parsed.UTC()
			}
		}
		if r.modTime.IsZero() {
			r.modTime = time.Now().UTC()
		}
	}
	r.totalSize = gotTotal
	r.chunkStart = gotStart
	r.chunkBuf = buf
	return nil
}

func formatETag(version string) string {
	v := strings.TrimSpace(version)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "\"") && strings.HasSuffix(v, "\"") {
		return v
	}
	return "\"" + v + "\""
}

func parseContentRange(header string) (start, end, total int64, err error) {
	header = strings.TrimSpace(header)
	if !strings.HasPrefix(header, "bytes ") {
		return 0, 0, 0, errors.New("missing bytes unit")
	}
	rest := strings.TrimPrefix(header, "bytes ")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return 0, 0, 0, errors.New("missing total size")
	}
	rangePart := rest[:slash]
	totalPart := rest[slash+1:]
	dash := strings.IndexByte(rangePart, '-')
	if dash <= 0 {
		return 0, 0, 0, errors.New("invalid byte range")
	}
	start, err = strconv.ParseInt(rangePart[:dash], 10, 64)
	if err != nil || start < 0 {
		return 0, 0, 0, errors.New("invalid range start")
	}
	end, err = strconv.ParseInt(rangePart[dash+1:], 10, 64)
	if err != nil || end < start {
		return 0, 0, 0, errors.New("invalid range end")
	}
	total, err = strconv.ParseInt(totalPart, 10, 64)
	if err != nil || total <= 0 {
		return 0, 0, 0, errors.New("invalid total size")
	}
	return start, end, total, nil
}
