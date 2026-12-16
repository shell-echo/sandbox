package cmd

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/s3client"
	"github.com/shell-echo/sandbox/internal/secretfile"
	"github.com/shell-echo/sandbox/product"
	blobs3 "github.com/shell-echo/sandbox/product/adapter/blob/s3"
)

const (
	maxProductObjectStorageCredentialsBytes int64 = 4 << 10
	maxProductObjectStorageCABytes          int64 = 256 << 10
)

type productObjectStorageCredentials struct {
	AccessKeyID  string `json:"access_key_id"`
	SecretKey    string `json:"secret_key"`
	SessionToken string `json:"session_token,omitempty"`
}

// buildProductProductionObjectStorage loads the private 0600 credentials file
// and optional CA bundle and constructs a TLS 1.3 + SigV4 S3 BlobStore.
// Returns (nil, nil) when object storage is disabled.
func buildProductProductionObjectStorage(cfg config.ProductObjectStorageConfig) (*blobs3.Store, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	rawCreds, err := secretfile.Read(cfg.CredentialsFile, maxProductObjectStorageCredentialsBytes)
	if err != nil {
		return nil, errors.New("load product object storage credentials: invalid or unreadable private file")
	}
	var creds productObjectStorageCredentials
	dec := json.NewDecoder(bytes.NewReader(rawCreds))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&creds); err != nil {
		return nil, errors.New("parse product object storage credentials: invalid JSON")
	}
	var trailing any
	if !errors.Is(dec.Decode(&trailing), io.EOF) {
		return nil, errors.New("parse product object storage credentials: unexpected trailing data")
	}
	if strings.TrimSpace(creds.AccessKeyID) == "" || strings.TrimSpace(creds.SecretKey) == "" {
		return nil, errors.New("parse product object storage credentials: access_key_id and secret_key are required")
	}
	var tlsCfg *tls.Config
	if cfg.CAFile != "" {
		caPEM, err := secretfile.Read(cfg.CAFile, maxProductObjectStorageCABytes)
		if err != nil {
			return nil, errors.New("load product object storage CA bundle: invalid or unreadable file")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("load product object storage CA bundle: no valid PEM certificates")
		}
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
	}
	timeout := time.Duration(cfg.RequestTimeoutSeconds) * time.Second
	store, err := blobs3.New(blobs3.Config{
		Endpoint:        cfg.Endpoint,
		Bucket:          cfg.Bucket,
		Region:          cfg.Region,
		AddressingStyle: s3client.AddressingStyle(cfg.AddressingStyle),
		KeyPrefix:       cfg.KeyPrefix,
		AccessKeyID:     creds.AccessKeyID,
		SecretKey:       creds.SecretKey,
		SessionToken:    creds.SessionToken,
		TLSConfig:       tlsCfg,
		RequestTimeout:  timeout,
		MaxObjectBytes:  cfg.MaxObjectBytes,
	})
	if err != nil {
		return nil, errors.New("construct product object storage adapter: invalid configuration")
	}
	return store, nil
}

// validateProductProductionCapabilities verifies that every explicitly requested
// production capability has its required backing runtime dependencies composed,
// failing closed if a required dependency is absent.
func validateProductProductionCapabilities(cfg *config.ProductProcessConfig, blobStore product.BlobStore) error {
	if cfg == nil {
		return errors.New("product configuration is required")
	}
	if (cfg.Capabilities.Files || cfg.Capabilities.Transfers || cfg.Capabilities.Recording) && blobStore == nil {
		return errors.New("requested production storage-backed capabilities require a composed object storage adapter")
	}
	var uncomposed []string
	if cfg.Capabilities.Files && cfg.SchemaVersion != config.ProductProductionSchemaV3 {
		uncomposed = append(uncomposed, "files(requires v3 guest hub)")
	}
	if cfg.Capabilities.Development {
		uncomposed = append(uncomposed, "development")
	}
	if cfg.Capabilities.Recording {
		uncomposed = append(uncomposed, "recording")
	}
	if len(uncomposed) == 0 {
		return nil
	}
	return fmt.Errorf("requested production capabilities [%s] are not yet fully composed in product serve; refusing partial startup",
		strings.Join(uncomposed, ", "))
}
