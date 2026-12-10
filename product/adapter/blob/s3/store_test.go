package s3

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/product"
)

type memoryS3Server struct {
	mu           sync.Mutex
	objects      map[string][]byte
	forceRedir   bool
	tamperKey    string
	requireTLS13 bool
	seenAuths    []string
}

func newMemoryS3Server(t *testing.T) (*httptest.Server, *memoryS3Server) {
	t.Helper()
	mem := &memoryS3Server{
		objects:      make(map[string][]byte),
		requireTLS13: true,
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(mem.handle))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, mem
}

func (m *memoryS3Server) handle(w http.ResponseWriter, r *http.Request) {
	if m.requireTLS13 && (r.TLS == nil || r.TLS.Version != tls.VersionTLS13) {
		http.Error(w, "tls 1.3 required", http.StatusUpgradeRequired)
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=") || r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
		http.Error(w, "missing sigv4", http.StatusForbidden)
		return
	}
	m.mu.Lock()
	m.seenAuths = append(m.seenAuths, auth)
	forceRedir := m.forceRedir
	m.mu.Unlock()

	if forceRedir {
		http.Redirect(w, r, "https://attacker.invalid/steal", http.StatusFound)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/")

	m.mu.Lock()
	defer m.mu.Unlock()
	switch r.Method {
	case http.MethodHead:
		data, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if sha256Hex(body) != r.Header.Get("X-Amz-Content-Sha256") {
			http.Error(w, "payload sha256 mismatch", http.StatusBadRequest)
			return
		}
		m.objects[key] = body
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		data, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		out := append([]byte(nil), data...)
		if m.tamperKey == key && len(out) > 0 {
			out[0] ^= 0xff
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	case http.MethodDelete:
		delete(m.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func testStore(t *testing.T, srv *httptest.Server, maxBytes int64) *Store {
	t.Helper()
	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.MinVersion = tls.VersionTLS13
	store, err := New(Config{
		Endpoint:       srv.URL,
		Bucket:         "sandbox-prod-blobs",
		Region:         "ap-southeast-1",
		KeyPrefix:      "phase6/v1",
		AccessKeyID:    "AKIA_TEST_KEY",
		SecretKey:      "SUPER_SECRET_NEVER_LEAK",
		TLSConfig:      tlsCfg,
		MaxObjectBytes: maxBytes,
		Now:            func() time.Time { return time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	return store
}

func TestNewRejectsUnsafeOrInvalidConfig(t *testing.T) {
	srv, _ := newMemoryS3Server(t)
	validTLS := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	base := Config{
		Endpoint:    srv.URL,
		Bucket:      "sandbox-prod-blobs",
		Region:      "ap-southeast-1",
		AccessKeyID: "AKIA_TEST",
		SecretKey:   "SECRET_TEST",
		TLSConfig:   validTLS,
	}
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"plaintext http", func(c *Config) { c.Endpoint = "http://127.0.0.1:9000" }},
		{"insecure skip verify", func(c *Config) { c.TLSConfig = &tls.Config{InsecureSkipVerify: true} }},
		{"invalid bucket", func(c *Config) { c.Bucket = "INVALID_BUCKET!" }},
		{"invalid region", func(c *Config) { c.Region = "bad region" }},
		{"traversal prefix", func(c *Config) { c.KeyPrefix = "a/../b" }},
		{"empty secret", func(c *Config) { c.SecretKey = "" }},
		{"oversized max bytes", func(c *Config) { c.MaxObjectBytes = product.MaxTransferBytes + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			if _, err := New(cfg); !errors.Is(err, product.ErrInvalid) {
				t.Fatalf("New() err = %v, want %v", err, product.ErrInvalid)
			}
		})
	}
}

func TestStoreFullLifecycleAndVerifiedStreamingOpen(t *testing.T) {
	srv, mem := newMemoryS3Server(t)
	store := testStore(t, srv, 1<<20)
	ctx := context.Background()

	stagingRef := "staging:xfer_0123456789abcdef"
	if err := store.EnsureStaging(ctx, stagingRef); err != nil {
		t.Fatalf("EnsureStaging: %v", err)
	}
	// Idempotent EnsureStaging
	if err := store.EnsureStaging(ctx, stagingRef); err != nil {
		t.Fatalf("EnsureStaging idempotent: %v", err)
	}

	part1 := []byte("hello-slice8-")
	part2 := []byte("s3-object-storage!")
	full := append(append([]byte(nil), part1...), part2...)
	wantDigest := "sha256:" + sha256Hex(full)

	off, err := store.Append(ctx, stagingRef, 0, part1)
	if err != nil || off != int64(len(part1)) {
		t.Fatalf("Append part1 = (%d, %v)", off, err)
	}
	// Wrong offset must fail with ErrVersionConflict.
	if _, err := store.Append(ctx, stagingRef, 0, part2); !errors.Is(err, product.ErrVersionConflict) {
		t.Fatalf("Append wrong offset err = %v, want %v", err, product.ErrVersionConflict)
	}
	off, err = store.Append(ctx, stagingRef, off, part2)
	if err != nil || off != int64(len(full)) {
		t.Fatalf("Append part2 = (%d, %v)", off, err)
	}

	sz, digest, err := store.Inspect(ctx, stagingRef)
	if err != nil || sz != int64(len(full)) || digest != wantDigest {
		t.Fatalf("Inspect = (%d, %s, %v)", sz, digest, err)
	}

	// Wrong digest or size on Commit must fail closed.
	if _, err := store.Commit(ctx, stagingRef, "sha256:"+strings.Repeat("0", 64), sz); !errors.Is(err, product.ErrInvalid) {
		t.Fatalf("Commit wrong digest err = %v, want %v", err, product.ErrInvalid)
	}
	if _, err := store.Commit(ctx, stagingRef, wantDigest, sz+1); !errors.Is(err, product.ErrInvalid) {
		t.Fatalf("Commit wrong size err = %v, want %v", err, product.ErrInvalid)
	}

	finalRef, err := store.Commit(ctx, stagingRef, wantDigest, sz)
	if err != nil || finalRef != "blob:"+wantDigest {
		t.Fatalf("Commit = (%q, %v)", finalRef, err)
	}

	// Paginated Read.
	chunk1, eof1, err := store.Read(ctx, finalRef, 0, 10)
	if err != nil || eof1 || !bytes.Equal(chunk1, full[:10]) {
		t.Fatalf("Read chunk1 = (%q, %v, %v)", chunk1, eof1, err)
	}
	chunk2, eof2, err := store.Read(ctx, finalRef, 10, 100)
	if err != nil || !eof2 || !bytes.Equal(chunk2, full[10:]) {
		t.Fatalf("Read chunk2 = (%q, %v, %v)", chunk2, eof2, err)
	}

	// WorkspaceContentSource verified streaming Open.
	rc, err := store.Open(ctx, "tenant-a", "ws-1", "rev-1", wantDigest, sz)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	streamed, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(streamed, full) {
		t.Fatalf("Open stream = (%q, %v)", streamed, err)
	}

	// Silent tampering in remote S3 must fail closed on Open EOF.
	objKey, _ := store.objectKey(finalRef)
	mem.mu.Lock()
	mem.tamperKey = "sandbox-prod-blobs/" + objKey
	mem.mu.Unlock()

	rcTamper, err := store.Open(ctx, "tenant-a", "ws-1", "rev-1", wantDigest, sz)
	if err != nil {
		t.Fatalf("Open tampered: %v", err)
	}
	_, readErr := io.ReadAll(rcTamper)
	_ = rcTamper.Close()
	if !errors.Is(readErr, product.ErrStoreUnavailable) {
		t.Fatalf("tampered Open read err = %v, want %v", readErr, product.ErrStoreUnavailable)
	}
}

func TestStoreQuotaRedirectCancellationAndNoSecretLeak(t *testing.T) {
	srv, mem := newMemoryS3Server(t)
	store := testStore(t, srv, 16)
	ctx := context.Background()

	stagingRef := "staging:xfer_quota_test"
	if err := store.EnsureStaging(ctx, stagingRef); err != nil {
		t.Fatal(err)
	}
	// Exceeding MaxObjectBytes must fail with ErrQuotaExceeded.
	if _, err := store.Append(ctx, stagingRef, 0, bytes.Repeat([]byte("x"), 17)); !errors.Is(err, product.ErrQuotaExceeded) {
		t.Fatalf("quota err = %v, want %v", err, product.ErrQuotaExceeded)
	}

	// Redirect from backend must NOT be followed and must fail closed without leaking secrets.
	mem.mu.Lock()
	mem.forceRedir = true
	mem.mu.Unlock()
	err := store.Delete(ctx, stagingRef)
	if !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("redirect err = %v, want %v", err, product.ErrStoreUnavailable)
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_NEVER_LEAK") || strings.Contains(err.Error(), "attacker.invalid") {
		t.Fatalf("error leaked secret or redirect target: %v", err)
	}

	// Cancelled context fails with context.Canceled.
	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.EnsureStaging(cCtx, stagingRef); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx err = %v, want context.Canceled", err)
	}
}
