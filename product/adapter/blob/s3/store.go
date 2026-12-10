package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox-runtime/product"
)

var (
	bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionPattern = regexp.MustCompile(`^[a-z0-9-]{2,32}$`)
	prefixPattern = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,128}$`)
)

const (
	defaultRequestTimeout = 30 * time.Second
	emptySHA256Hex        = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// Config configures the production S3-compatible BlobStore adapter.
// Plaintext HTTP endpoints are rejected; TLS 1.3 is enforced on the transport.
type Config struct {
	Endpoint       string
	Bucket         string
	Region         string
	KeyPrefix      string
	AccessKeyID    string
	SecretKey      string
	TLSConfig      *tls.Config
	RequestTimeout time.Duration
	MaxObjectBytes int64
	Now            func() time.Time
}

// Store implements product.BlobStore and product.WorkspaceContentSource against
// an S3-compatible object store using path-style HTTPS requests with SigV4
// authentication and strict content-hash verification.
type Store struct {
	endpoint       *url.URL
	bucket         string
	region         string
	keyPrefix      string
	accessKeyID    string
	secretKey      string
	client         *http.Client
	maxObjectBytes int64
	now            func() time.Time

	stagingMu sync.Mutex
}

func New(cfg Config) (*Store, error) {
	parsed, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, product.ErrInvalid
	}
	if !bucketPattern.MatchString(cfg.Bucket) || !regionPattern.MatchString(cfg.Region) {
		return nil, product.ErrInvalid
	}
	prefix := strings.Trim(cfg.KeyPrefix, "/")
	if !prefixPattern.MatchString(prefix) || strings.Contains(prefix, "..") {
		return nil, product.ErrInvalid
	}
	if strings.TrimSpace(cfg.AccessKeyID) == "" || strings.TrimSpace(cfg.SecretKey) == "" ||
		strings.ContainsAny(cfg.AccessKeyID, "\r\n\x00") || strings.ContainsAny(cfg.SecretKey, "\r\n\x00") {
		return nil, product.ErrInvalid
	}
	maxBytes := cfg.MaxObjectBytes
	if maxBytes <= 0 {
		maxBytes = product.MaxTransferBytes
	}
	if maxBytes > product.MaxTransferBytes {
		return nil, product.ErrInvalid
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.InsecureSkipVerify {
		return nil, product.ErrInvalid
	}
	tlsCfg.MinVersion = tls.VersionTLS13

	transport := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// Never follow redirects so SigV4 credentials cannot leak off-origin.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Store{
		endpoint:       parsed,
		bucket:         cfg.Bucket,
		region:         cfg.Region,
		keyPrefix:      prefix,
		accessKeyID:    cfg.AccessKeyID,
		secretKey:      cfg.SecretKey,
		client:         client,
		maxObjectBytes: maxBytes,
		now:            nowFn,
	}, nil
}

func (s *Store) EnsureStaging(ctx context.Context, reference string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key, ok := s.stagingKey(reference)
	if !ok {
		return product.ErrInvalid
	}
	s.stagingMu.Lock()
	defer s.stagingMu.Unlock()

	exists, _, err := s.headObject(ctx, key)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	return s.putObject(ctx, key, nil)
}

func (s *Store) Append(ctx context.Context, reference string, offset int64, chunk []byte) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if offset < 0 || len(chunk) < 1 || len(chunk) > product.MaxChunkBytes {
		return 0, product.ErrInvalid
	}
	if offset+int64(len(chunk)) > s.maxObjectBytes {
		return 0, product.ErrQuotaExceeded
	}
	key, ok := s.stagingKey(reference)
	if !ok {
		return 0, product.ErrInvalid
	}
	s.stagingMu.Lock()
	defer s.stagingMu.Unlock()

	existing, err := s.getObjectBounded(ctx, key, s.maxObjectBytes)
	if err != nil {
		return 0, err
	}
	if int64(len(existing)) != offset {
		return 0, product.ErrVersionConflict
	}
	updated := make([]byte, len(existing)+len(chunk))
	copy(updated, existing)
	copy(updated[len(existing):], chunk)
	if err := s.putObject(ctx, key, updated); err != nil {
		return 0, err
	}
	return int64(len(updated)), nil
}

func (s *Store) Inspect(ctx context.Context, reference string) (int64, string, error) {
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	key, ok := s.referenceKey(reference)
	if !ok {
		return 0, "", product.ErrInvalid
	}
	data, err := s.getObjectBounded(ctx, key, s.maxObjectBytes)
	if err != nil {
		return 0, "", err
	}
	return int64(len(data)), "sha256:" + sha256Hex(data), nil
}

func (s *Store) Commit(ctx context.Context, stagingReference, digest string, size int64) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !validDigest(digest) || size < 0 || size > s.maxObjectBytes {
		return "", product.ErrInvalid
	}
	stagingKey, ok := s.stagingKey(stagingReference)
	if !ok {
		return "", product.ErrInvalid
	}
	finalReference := "blob:" + digest
	objectKey, ok := s.objectKey(finalReference)
	if !ok {
		return "", product.ErrInvalid
	}

	s.stagingMu.Lock()
	defer s.stagingMu.Unlock()

	data, err := s.getObjectBounded(ctx, stagingKey, s.maxObjectBytes)
	if err != nil {
		return "", product.ErrInvalid
	}
	if int64(len(data)) != size || "sha256:"+sha256Hex(data) != digest {
		return "", product.ErrInvalid
	}
	exists, existingSize, err := s.headObject(ctx, objectKey)
	if err != nil {
		return "", err
	}
	if exists {
		if existingSize != size {
			return "", product.ErrStoreUnavailable
		}
		existingData, err := s.getObjectBounded(ctx, objectKey, s.maxObjectBytes)
		if err != nil || int64(len(existingData)) != size || "sha256:"+sha256Hex(existingData) != digest {
			return "", product.ErrStoreUnavailable
		}
	} else {
		if err := s.putObject(ctx, objectKey, data); err != nil {
			return "", err
		}
	}
	if err := s.deleteObject(ctx, stagingKey); err != nil {
		return "", err
	}
	return finalReference, nil
}

func (s *Store) Read(ctx context.Context, reference string, offset int64, limit int) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if offset < 0 || limit < 1 || limit > product.MaxChunkBytes+1 {
		return nil, false, product.ErrInvalid
	}
	key, ok := s.objectKey(reference)
	if !ok {
		return nil, false, product.ErrInvalid
	}
	data, err := s.getObjectBounded(ctx, key, s.maxObjectBytes)
	if err != nil {
		return nil, false, err
	}
	if offset >= int64(len(data)) {
		return []byte{}, true, nil
	}
	end := offset + int64(limit)
	eof := false
	if end >= int64(len(data)) {
		end = int64(len(data))
		eof = true
	}
	out := make([]byte, end-offset)
	copy(out, data[offset:end])
	return out, eof, nil
}

// Open implements product.WorkspaceContentSource, streaming the verified
// content-addressed blob and failing closed if size or SHA-256 diverges.
func (s *Store) Open(ctx context.Context, tenantID, workspaceID, revisionID, digest string, size int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if tenantID == "" || workspaceID == "" || revisionID == "" || !validDigest(digest) || size < 0 || size > s.maxObjectBytes {
		return nil, product.ErrInvalid
	}
	key, ok := s.objectKey("blob:" + digest)
	if !ok {
		return nil, product.ErrInvalid
	}
	req, err := s.newSignedRequest(ctx, http.MethodGet, key, nil, emptySHA256Hex)
	if err != nil {
		return nil, product.ErrStoreUnavailable
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, product.ErrStoreUnavailable
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, product.ErrStoreUnavailable
	}
	if resp.ContentLength >= 0 && resp.ContentLength != size {
		_ = resp.Body.Close()
		return nil, product.ErrStoreUnavailable
	}
	return &verifiedReadCloser{
		body:           resp.Body,
		expectedSize:   size,
		expectedDigest: strings.TrimPrefix(digest, "sha256:"),
		hasher:         sha256.New(),
	}, nil
}

func (s *Store) Delete(ctx context.Context, reference string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key, ok := s.stagingKey(reference)
	if !ok {
		return product.ErrInvalid
	}
	s.stagingMu.Lock()
	defer s.stagingMu.Unlock()
	return s.deleteObject(ctx, key)
}

type verifiedReadCloser struct {
	body           io.ReadCloser
	expectedSize   int64
	expectedDigest string
	hasher         hash.Hash
	readBytes      int64
	verified       bool
}

func (v *verifiedReadCloser) Read(p []byte) (int, error) {
	n, err := v.body.Read(p)
	if n > 0 {
		v.readBytes += int64(n)
		if v.readBytes > v.expectedSize {
			return 0, product.ErrStoreUnavailable
		}
		_, _ = v.hasher.Write(p[:n])
	}
	if errors.Is(err, io.EOF) {
		if v.readBytes != v.expectedSize || hex.EncodeToString(v.hasher.Sum(nil)) != v.expectedDigest {
			return n, product.ErrStoreUnavailable
		}
		v.verified = true
		return n, io.EOF
	}
	if err != nil {
		return n, product.ErrStoreUnavailable
	}
	return n, nil
}

func (v *verifiedReadCloser) Close() error {
	return v.body.Close()
}

func (s *Store) stagingKey(reference string) (string, bool) {
	if !strings.HasPrefix(reference, "staging:xfer_") || len(reference) > 256 || strings.ContainsAny(reference, "/\\\x00") {
		return "", false
	}
	return s.withPrefix("staging/" + sha256Hex([]byte(reference)) + ".part"), true
}

func (s *Store) objectKey(reference string) (string, bool) {
	if !strings.HasPrefix(reference, "blob:sha256:") || len(reference) != len("blob:sha256:")+64 {
		return "", false
	}
	digest := strings.TrimPrefix(reference, "blob:sha256:")
	if _, err := hex.DecodeString(digest); err != nil {
		return "", false
	}
	return s.withPrefix("objects/" + digest + ".blob"), true
}

func (s *Store) referenceKey(reference string) (string, bool) {
	if key, ok := s.stagingKey(reference); ok {
		return key, true
	}
	return s.objectKey(reference)
}

func (s *Store) withPrefix(rel string) string {
	if s.keyPrefix == "" {
		return rel
	}
	return s.keyPrefix + "/" + rel
}

func (s *Store) objectURL(key string) string {
	u := *s.endpoint
	basePath := strings.TrimRight(u.Path, "/")
	u.Path = basePath + "/" + s.bucket + "/" + key
	return u.String()
}

func (s *Store) newSignedRequest(ctx context.Context, method, key string, body []byte, payloadSHA string) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.objectURL(key), reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = int64(len(body))
	}
	signRequestV4(req, s.accessKeyID, s.secretKey, s.region, payloadSHA, s.now())
	return req, nil
}

func (s *Store) headObject(ctx context.Context, key string) (bool, int64, error) {
	req, err := s.newSignedRequest(ctx, http.MethodHead, key, nil, emptySHA256Hex)
	if err != nil {
		return false, 0, product.ErrStoreUnavailable
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, 0, ctx.Err()
		}
		return false, 0, product.ErrStoreUnavailable
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch resp.StatusCode {
	case http.StatusOK:
		sz, err := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64)
		if err != nil || sz < 0 {
			sz = resp.ContentLength
		}
		if sz < 0 {
			return false, 0, product.ErrStoreUnavailable
		}
		return true, sz, nil
	case http.StatusNotFound:
		return false, 0, nil
	default:
		return false, 0, product.ErrStoreUnavailable
	}
}

func (s *Store) putObject(ctx context.Context, key string, data []byte) error {
	if data == nil {
		data = []byte{}
	}
	payloadSHA := sha256Hex(data)
	req, err := s.newSignedRequest(ctx, http.MethodPut, key, data, payloadSHA)
	if err != nil {
		return product.ErrStoreUnavailable
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return product.ErrStoreUnavailable
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		return product.ErrStoreUnavailable
	}
	return nil
}

func (s *Store) getObjectBounded(ctx context.Context, key string, limit int64) ([]byte, error) {
	req, err := s.newSignedRequest(ctx, http.MethodGet, key, nil, emptySHA256Hex)
	if err != nil {
		return nil, product.ErrStoreUnavailable
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, product.ErrStoreUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, product.ErrStoreUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, product.ErrStoreUnavailable
	}
	if int64(len(data)) > limit {
		return nil, product.ErrQuotaExceeded
	}
	return data, nil
}

func (s *Store) deleteObject(ctx context.Context, key string) error {
	req, err := s.newSignedRequest(ctx, http.MethodDelete, key, nil, emptySHA256Hex)
	if err != nil {
		return product.ErrStoreUnavailable
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return product.ErrStoreUnavailable
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return product.ErrStoreUnavailable
	}
	return nil
}

func validDigest(value string) bool {
	if len(value) != 71 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

var _ product.BlobStore = (*Store)(nil)
var _ product.WorkspaceContentSource = (*Store)(nil)
