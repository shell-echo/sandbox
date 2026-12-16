package s3client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// ObjectMeta describes metadata returned by HEAD, GET, or PUT operations.
type ObjectMeta struct {
	Size int64
	ETag string
}

// PutOptions configures headers for PutObject and PutObjectStream.
type PutOptions struct {
	ContentType string
	IfMatch     string
	IfNoneMatch string
}

// HeadObject checks whether key exists and returns its Content-Length and ETag.
// Missing objects return ErrNotFound.
func (c *Client) HeadObject(ctx context.Context, key string) (ObjectMeta, error) {
	req, err := c.newSignedRequest(ctx, http.MethodHead, key, nil, 0, emptySHA256Hex, nil)
	if err != nil {
		return ObjectMeta{}, err
	}
	resp, err := c.do(ctx, req)
	if err != nil {
		return ObjectMeta{}, err
	}
	defer drainAndClose(resp.Body)

	switch resp.StatusCode {
	case http.StatusOK:
		sz, err := parseContentLength(resp)
		if err != nil {
			return ObjectMeta{}, ErrUnavailable
		}
		return ObjectMeta{
			Size: sz,
			ETag: strings.TrimSpace(resp.Header.Get("ETag")),
		}, nil
	case http.StatusNotFound:
		return ObjectMeta{}, ErrNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		return ObjectMeta{}, ErrUnauthorized
	default:
		return ObjectMeta{}, ErrUnavailable
	}
}

// GetObjectBounded downloads key into memory enforcing a hard limit on bytes.
func (c *Client) GetObjectBounded(ctx context.Context, key string, limit int64) ([]byte, ObjectMeta, error) {
	if limit < 0 {
		return nil, ObjectMeta{}, ErrInvalidConfig
	}
	rc, meta, err := c.OpenObject(ctx, key)
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	defer rc.Close()

	if meta.Size >= 0 && meta.Size > limit {
		return nil, ObjectMeta{}, ErrQuotaExceeded
	}
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ObjectMeta{}, ctx.Err()
		}
		return nil, ObjectMeta{}, ErrUnavailable
	}
	if int64(len(data)) > limit {
		return nil, ObjectMeta{}, ErrQuotaExceeded
	}
	meta.Size = int64(len(data))
	return data, meta, nil
}

// GetObjectToWriter streams key into dst up to limit bytes, returning verified
// ObjectMeta and the lowercase SHA-256 hex digest computed over the full stream
// through EOF.
func (c *Client) GetObjectToWriter(ctx context.Context, key string, dst io.Writer, limit int64) (ObjectMeta, string, error) {
	if dst == nil || limit < 0 {
		return ObjectMeta{}, "", ErrInvalidConfig
	}
	rc, meta, err := c.OpenObject(ctx, key)
	if err != nil {
		return ObjectMeta{}, "", err
	}
	defer rc.Close()

	if meta.Size >= 0 && meta.Size > limit {
		return ObjectMeta{}, "", ErrQuotaExceeded
	}
	hasher := sha256.New()
	limited := io.LimitReader(rc, limit+1)
	written, err := io.Copy(io.MultiWriter(dst, hasher), limited)
	if err != nil {
		if ctx.Err() != nil {
			return ObjectMeta{}, "", ctx.Err()
		}
		return ObjectMeta{}, "", ErrUnavailable
	}
	if written > limit {
		return ObjectMeta{}, "", ErrQuotaExceeded
	}
	// Ensure the underlying stream actually reached EOF (no trailing unread bytes).
	var extra [1]byte
	if n, err := rc.Read(extra[:]); n > 0 {
		return ObjectMeta{}, "", ErrQuotaExceeded
	} else if err != nil && !errors.Is(err, io.EOF) {
		if ctx.Err() != nil {
			return ObjectMeta{}, "", ctx.Err()
		}
		return ObjectMeta{}, "", ErrUnavailable
	}
	if meta.Size >= 0 && written != meta.Size {
		return ObjectMeta{}, "", ErrUnavailable
	}
	meta.Size = written
	return meta, hex.EncodeToString(hasher.Sum(nil)), nil
}

// OpenObject opens key for streaming reads. The caller must close the returned
// ReadCloser. Missing objects return ErrNotFound.
func (c *Client) OpenObject(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	req, err := c.newSignedRequest(ctx, http.MethodGet, key, nil, 0, emptySHA256Hex, nil)
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	resp, err := c.do(ctx, req)
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		sz := resp.ContentLength
		if raw := resp.Header.Get("Content-Length"); raw != "" {
			if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed >= 0 {
				sz = parsed
			}
		}
		return resp.Body, ObjectMeta{
			Size: sz,
			ETag: strings.TrimSpace(resp.Header.Get("ETag")),
		}, nil
	case http.StatusNotFound:
		drainAndClose(resp.Body)
		return nil, ObjectMeta{}, ErrNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		drainAndClose(resp.Body)
		return nil, ObjectMeta{}, ErrUnauthorized
	default:
		drainAndClose(resp.Body)
		return nil, ObjectMeta{}, ErrUnavailable
	}
}

// PutObject uploads data to key with optional conditional headers.
func (c *Client) PutObject(ctx context.Context, key string, data []byte, opts PutOptions) (ObjectMeta, error) {
	if data == nil {
		data = []byte{}
	}
	payloadSHA := SHA256Hex(data)
	return c.PutObjectStream(ctx, key, bytes.NewReader(data), int64(len(data)), payloadSHA, opts)
}

// ValidateStrongETag checks that raw is a single strong HTTP entity tag
// suitable for exact conditional If-Match CAS (rejecting empty, wildcard "*",
// weak "W/..." tags, comma-separated lists, and control characters).
func ValidateStrongETag(raw string) error {
	etag := strings.TrimSpace(raw)
	if len(etag) < 2 || etag == "*" || strings.HasPrefix(etag, "W/") || strings.HasPrefix(etag, "w/") {
		return ErrInvalidConfig
	}
	if strings.ContainsAny(etag, ",\r\n\x00 \t") {
		return ErrInvalidConfig
	}
	// Accept standard quoted strong ETag ("...") or bare single hex/token ETag
	// without embedded quotes or whitespace.
	if strings.HasPrefix(etag, `"`) || strings.HasSuffix(etag, `"`) {
		if len(etag) < 3 || !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) {
			return ErrInvalidConfig
		}
		inner := etag[1 : len(etag)-1]
		if inner == "" || strings.Contains(inner, `"`) {
			return ErrInvalidConfig
		}
	}
	return nil
}

// PutObjectStream uploads a pre-hashed, exact-length stream to key without
// buffering the entire payload in memory. Callers are responsible for ensuring
// body yields exactly size bytes matching payloadSHA256.
func (c *Client) PutObjectStream(ctx context.Context, key string, body io.Reader, size int64, payloadSHA256 string, opts PutOptions) (ObjectMeta, error) {
	if size < 0 || !isValidSHA256Hex(payloadSHA256) {
		return ObjectMeta{}, ErrInvalidConfig
	}
	if size > 0 && body == nil {
		return ObjectMeta{}, ErrInvalidConfig
	}
	if opts.IfMatch != "" && opts.IfNoneMatch != "" {
		return ObjectMeta{}, ErrInvalidConfig
	}
	headers := map[string]string{}
	ct := strings.TrimSpace(opts.ContentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	if strings.ContainsAny(ct, "\r\n\x00") ||
		strings.ContainsAny(opts.IfMatch, "\r\n\x00") ||
		strings.ContainsAny(opts.IfNoneMatch, "\r\n\x00") {
		return ObjectMeta{}, ErrInvalidConfig
	}
	headers["Content-Type"] = ct
	conditional := false
	if opts.IfMatch != "" {
		if err := ValidateStrongETag(opts.IfMatch); err != nil {
			return ObjectMeta{}, ErrInvalidConfig
		}
		headers["If-Match"] = strings.TrimSpace(opts.IfMatch)
		conditional = true
	}
	if opts.IfNoneMatch != "" {
		if opts.IfNoneMatch != "*" {
			return ObjectMeta{}, ErrInvalidConfig
		}
		headers["If-None-Match"] = "*"
		conditional = true
	}

	var reader io.Reader
	if size > 0 {
		reader = io.LimitReader(body, size)
	}
	req, err := c.newSignedRequest(ctx, http.MethodPut, key, reader, size, payloadSHA256, headers)
	if err != nil {
		return ObjectMeta{}, err
	}
	resp, err := c.do(ctx, req)
	if err != nil {
		return ObjectMeta{}, err
	}
	defer drainAndClose(resp.Body)

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return ObjectMeta{
			Size: size,
			ETag: strings.TrimSpace(resp.Header.Get("ETag")),
		}, nil
	case http.StatusPreconditionFailed:
		return ObjectMeta{}, ErrPreconditionFailed
	case http.StatusConflict:
		if conditional {
			return ObjectMeta{}, ErrPreconditionFailed
		}
		return ObjectMeta{}, ErrUnavailable
	case http.StatusUnauthorized, http.StatusForbidden:
		return ObjectMeta{}, ErrUnauthorized
	default:
		return ObjectMeta{}, ErrUnavailable
	}
}

// DeleteObject removes key. HTTP 404 is treated as idempotent success.
func (c *Client) DeleteObject(ctx context.Context, key string) error {
	req, err := c.newSignedRequest(ctx, http.MethodDelete, key, nil, 0, emptySHA256Hex, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, req)
	if err != nil {
		return err
	}
	defer drainAndClose(resp.Body)

	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent, http.StatusNotFound:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrUnauthorized
	default:
		return ErrUnavailable
	}
}

func (c *Client) newSignedRequest(ctx context.Context, method, key string, body io.Reader, contentLength int64, payloadSHA256 string, headers map[string]string) (*http.Request, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	u, err := c.ObjectURL(key)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, ErrUnavailable
	}
	if method == http.MethodPut {
		req.ContentLength = contentLength
	}
	for k, v := range headers {
		// Prevent callers from injecting Host or x-amz-* headers.
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "host" || lk == "authorization" || strings.HasPrefix(lk, "x-amz-") {
			return nil, ErrInvalidConfig
		}
		req.Header.Set(k, v)
	}
	SignRequestV4(req, c.creds, c.region, payloadSHA256, c.now())
	return req, nil
}

func (c *Client) do(ctx context.Context, req *http.Request) (*http.Response, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	// Reject all 3xx redirects without following so SigV4 headers never leak.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		drainAndClose(resp.Body)
		return nil, ErrUnavailable
	}
	return resp, nil
}

func parseContentLength(resp *http.Response) (int64, error) {
	if raw := resp.Header.Get("Content-Length"); raw != "" {
		sz, err := strconv.ParseInt(raw, 10, 64)
		if err == nil && sz >= 0 {
			return sz, nil
		}
	}
	if resp.ContentLength >= 0 {
		return resp.ContentLength, nil
	}
	return 0, ErrUnavailable
}

func isValidSHA256Hex(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
	_ = body.Close()
}
