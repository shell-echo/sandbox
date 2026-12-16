// Package s3 provides a bounded, TLS-authenticated, content-addressed
// S3-compatible object storage adapter implementing product.BlobStore and
// product.WorkspaceContentSource on top of internal/s3client. No credentials,
// raw endpoints, or backend diagnostics cross the adapter error boundary.
package s3

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/s3client"
	"github.com/shell-echo/sandbox/product"
)

// Config configures the production S3-compatible BlobStore adapter.
// Plaintext HTTP endpoints are rejected; TLS 1.3 is enforced on the transport.
type Config struct {
	Endpoint        string
	Bucket          string
	Region          string
	AddressingStyle s3client.AddressingStyle
	KeyPrefix       string
	AccessKeyID     string
	SecretKey       string
	SessionToken    string
	TLSConfig       *tls.Config
	RequestTimeout  time.Duration
	MaxObjectBytes  int64
	Now             func() time.Time
}

// Store implements product.BlobStore and product.WorkspaceContentSource against
// an S3-compatible object store using path-style (default) or virtual-hosted-style
// HTTPS requests with SigV4 authentication and strict content-hash verification.
type Store struct {
	client         *s3client.Client
	maxObjectBytes int64

	stagingMu sync.Mutex
}

func New(cfg Config) (*Store, error) {
	maxBytes := cfg.MaxObjectBytes
	if maxBytes <= 0 {
		maxBytes = product.MaxTransferBytes
	}
	if maxBytes > product.MaxTransferBytes {
		return nil, product.ErrInvalid
	}
	client, err := s3client.New(s3client.Config{
		Endpoint:        cfg.Endpoint,
		Bucket:          cfg.Bucket,
		Region:          cfg.Region,
		AddressingStyle: cfg.AddressingStyle,
		KeyPrefix:       cfg.KeyPrefix,
		Credentials: s3client.Credentials{
			AccessKeyID:  cfg.AccessKeyID,
			SecretKey:    cfg.SecretKey,
			SessionToken: cfg.SessionToken,
		},
		TLSConfig:      cfg.TLSConfig,
		RequestTimeout: cfg.RequestTimeout,
		Now:            cfg.Now,
	})
	if err != nil {
		return nil, product.ErrInvalid
	}
	return &Store{
		client:         client,
		maxObjectBytes: maxBytes,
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

	_, err := s.client.HeadObject(ctx, key)
	if err == nil {
		return nil
	}
	if !errors.Is(err, s3client.ErrNotFound) {
		return mapClientError(ctx, err)
	}
	_, err = s.client.PutObject(ctx, key, nil, s3client.PutOptions{})
	return mapClientError(ctx, err)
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

	existing, _, err := s.client.GetObjectBounded(ctx, key, s.maxObjectBytes)
	if err != nil {
		return 0, mapClientError(ctx, err)
	}
	if int64(len(existing)) != offset {
		return 0, product.ErrVersionConflict
	}
	updated := make([]byte, len(existing)+len(chunk))
	copy(updated, existing)
	copy(updated[len(existing):], chunk)
	if _, err := s.client.PutObject(ctx, key, updated, s3client.PutOptions{}); err != nil {
		return 0, mapClientError(ctx, err)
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
	data, _, err := s.client.GetObjectBounded(ctx, key, s.maxObjectBytes)
	if err != nil {
		return 0, "", mapClientError(ctx, err)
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

	data, _, err := s.client.GetObjectBounded(ctx, stagingKey, s.maxObjectBytes)
	if err != nil {
		return "", product.ErrInvalid
	}
	if int64(len(data)) != size || "sha256:"+sha256Hex(data) != digest {
		return "", product.ErrInvalid
	}
	meta, err := s.client.HeadObject(ctx, objectKey)
	if err != nil && !errors.Is(err, s3client.ErrNotFound) {
		return "", mapClientError(ctx, err)
	}
	if err == nil {
		if meta.Size != size {
			return "", product.ErrStoreUnavailable
		}
		existingData, _, err := s.client.GetObjectBounded(ctx, objectKey, s.maxObjectBytes)
		if err != nil || int64(len(existingData)) != size || "sha256:"+sha256Hex(existingData) != digest {
			return "", product.ErrStoreUnavailable
		}
	} else {
		if _, err := s.client.PutObject(ctx, objectKey, data, s3client.PutOptions{}); err != nil {
			return "", mapClientError(ctx, err)
		}
	}
	if err := s.client.DeleteObject(ctx, stagingKey); err != nil {
		return "", mapClientError(ctx, err)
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
	data, _, err := s.client.GetObjectBounded(ctx, key, s.maxObjectBytes)
	if err != nil {
		return nil, false, mapClientError(ctx, err)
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
	body, meta, err := s.client.OpenObject(ctx, key)
	if err != nil {
		return nil, mapClientError(ctx, err)
	}
	if meta.Size >= 0 && meta.Size != size {
		_ = body.Close()
		return nil, product.ErrStoreUnavailable
	}
	return &verifiedReadCloser{
		body:           body,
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
	return mapClientError(ctx, s.client.DeleteObject(ctx, key))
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
	return s.client.WithPrefix("staging/" + sha256Hex([]byte(reference)) + ".part"), true
}

func (s *Store) objectKey(reference string) (string, bool) {
	if !strings.HasPrefix(reference, "blob:sha256:") || len(reference) != len("blob:sha256:")+64 {
		return "", false
	}
	digest := strings.TrimPrefix(reference, "blob:sha256:")
	if _, err := hex.DecodeString(digest); err != nil {
		return "", false
	}
	return s.client.WithPrefix("objects/" + digest + ".blob"), true
}

func (s *Store) referenceKey(reference string) (string, bool) {
	if key, ok := s.stagingKey(reference); ok {
		return key, true
	}
	return s.objectKey(reference)
}

func mapClientError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch {
	case errors.Is(err, s3client.ErrQuotaExceeded):
		return product.ErrQuotaExceeded
	case errors.Is(err, s3client.ErrInvalidConfig), errors.Is(err, s3client.ErrInvalidKey):
		return product.ErrInvalid
	default:
		return product.ErrStoreUnavailable
	}
}

func sha256Hex(data []byte) string {
	return s3client.SHA256Hex(data)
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
