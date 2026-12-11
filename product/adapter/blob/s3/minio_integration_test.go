//go:build integration

package s3

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/product"
)

func TestStoreRealS3TLSIntegrationLifecycle(t *testing.T) {
	endpoint := os.Getenv("SANDBOX_RUNTIME_S3_INTEGRATION_ENDPOINT")
	if endpoint == "" {
		t.Skip("set SANDBOX_RUNTIME_S3_INTEGRATION_ENDPOINT to run real S3/MinIO TLS integration test")
	}
	bucket := os.Getenv("SANDBOX_RUNTIME_S3_INTEGRATION_BUCKET")
	region := os.Getenv("SANDBOX_RUNTIME_S3_INTEGRATION_REGION")
	accessKey := os.Getenv("SANDBOX_RUNTIME_S3_INTEGRATION_ACCESS_KEY")
	secretKey := os.Getenv("SANDBOX_RUNTIME_S3_INTEGRATION_SECRET_KEY")
	caFile := os.Getenv("SANDBOX_RUNTIME_S3_INTEGRATION_CA_FILE")

	var tlsCfg *tls.Config
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			t.Fatalf("read CA file: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			t.Fatal("CA file contains no valid PEM certificates")
		}
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
	}

	store, err := New(Config{
		Endpoint:       endpoint,
		Bucket:         bucket,
		Region:         region,
		KeyPrefix:      "phase6-slice8-live",
		AccessKeyID:    accessKey,
		SecretKey:      secretKey,
		TLSConfig:      tlsCfg,
		RequestTimeout: 15 * time.Second,
		MaxObjectBytes: 4 << 20,
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	stagingRef := "staging:xfer_real_minio_live_1"
	if err := store.EnsureStaging(ctx, stagingRef); err != nil {
		t.Fatalf("EnsureStaging: %v", err)
	}
	part1 := []byte("real-minio-tls13-sigv4-")
	part2 := []byte("phase6-slice8-verified-payload!")
	full := append(append([]byte(nil), part1...), part2...)
	wantDigest := "sha256:" + sha256Hex(full)

	off, err := store.Append(ctx, stagingRef, 0, part1)
	if err != nil || off != int64(len(part1)) {
		t.Fatalf("Append part1 = (%d, %v)", off, err)
	}
	if _, err := store.Append(ctx, stagingRef, 0, part2); !errors.Is(err, product.ErrVersionConflict) {
		t.Fatalf("wrong offset err = %v, want ErrVersionConflict", err)
	}
	off, err = store.Append(ctx, stagingRef, off, part2)
	if err != nil || off != int64(len(full)) {
		t.Fatalf("Append part2 = (%d, %v)", off, err)
	}

	sz, digest, err := store.Inspect(ctx, stagingRef)
	if err != nil || sz != int64(len(full)) || digest != wantDigest {
		t.Fatalf("Inspect = (%d, %s, %v)", sz, digest, err)
	}

	finalRef, err := store.Commit(ctx, stagingRef, wantDigest, sz)
	if err != nil || finalRef != "blob:"+wantDigest {
		t.Fatalf("Commit = (%q, %v)", finalRef, err)
	}

	// Verify staging object was deleted after Commit.
	if _, _, err := store.Inspect(ctx, stagingRef); !errors.Is(err, product.ErrStoreUnavailable) {
		t.Fatalf("expected staging object deleted after Commit, got err=%v", err)
	}

	// Verify paginated Read.
	got1, eof1, err := store.Read(ctx, finalRef, 0, 12)
	if err != nil || eof1 || !bytes.Equal(got1, full[:12]) {
		t.Fatalf("Read part1 = (%q, %v, %v)", got1, eof1, err)
	}
	got2, eof2, err := store.Read(ctx, finalRef, 12, 128)
	if err != nil || !eof2 || !bytes.Equal(got2, full[12:]) {
		t.Fatalf("Read part2 = (%q, %v, %v)", got2, eof2, err)
	}

	// Verify WorkspaceContentSource streaming Open with SHA-256 verification.
	rc, err := store.Open(ctx, "tenant-a", "ws-1", "rev-1", wantDigest, sz)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	streamed, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(streamed, full) {
		t.Fatalf("Open stream = (%q, %v)", streamed, err)
	}
	t.Logf("verified real TLS 1.3 S3/MinIO lifecycle: %s (%d bytes)", finalRef, sz)
}
