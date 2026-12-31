package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/s3client"
)

// WorkspaceStorageMode selects the persistence backend for Local /instances
// Docker workspaces mounted at /mnt/user-data.
type WorkspaceStorageMode string

const (
	WorkspaceStorageDockerVolume WorkspaceStorageMode = "docker_volume"
	WorkspaceStoragePOSIX        WorkspaceStorageMode = "posix"
	WorkspaceStorageS3           WorkspaceStorageMode = "s3"
)

const (
	DefaultWorkspaceS3KeyPrefix              = "local-workspaces/v1"
	DefaultWorkspaceS3RequestTimeoutSeconds  = 60
	DefaultWorkspaceS3HydrateTimeoutSeconds  = 300
	DefaultWorkspaceS3FlushTimeoutSeconds    = 300
	DefaultWorkspaceS3MaxArchiveBytes        = int64(512 << 20)
	DefaultWorkspaceS3MaxExpandedBytes       = int64(1 << 30)
	DefaultWorkspaceS3MaxFileBytes           = int64(256 << 20)
	DefaultWorkspaceS3MaxEntries             = 50_000
	DefaultWorkspaceS3MaxPathDepth           = 64
	DefaultWorkspaceS3MaxPathBytes           = 4096
	DefaultWorkspaceS3MaxConcurrentTransfers = 2

	hardMaxWorkspaceS3TimeoutSeconds    = 3600
	hardMaxWorkspaceS3ArchiveBytes      = int64(4 << 30)
	hardMaxWorkspaceS3ExpandedBytes     = int64(8 << 30)
	hardMaxWorkspaceS3Entries           = 500_000
	hardMaxWorkspaceS3PathDepth         = 128
	hardMaxWorkspaceS3PathBytes         = 4096
	hardMaxWorkspaceS3ConcurrentWorkers = 16

	minWorkspaceS3ChunkSize          = 4 << 10  // 4 KiB
	hardMaxWorkspaceS3ChunkSize      = 16 << 20 // 16 MiB
	hardMaxWorkspaceS3ChunkCache     = 64 << 30 // 64 GiB
	hardMaxWorkspaceS3ChunkCacheTTL  = 30 * 24 * time.Hour
	DefaultWorkspaceS3ChunkCacheTTL  = 24 * time.Hour
	DefaultWorkspaceS3ChunkSubPrefix = "chunks"
)

// WorkspaceStorageConfig configures Local /instances workspace persistence.
// All fields under this section are decoded strictly (unknown keys fail closed).
type WorkspaceStorageConfig struct {
	Mode      WorkspaceStorageMode        `mapstructure:"mode"`
	Namespace string                      `mapstructure:"namespace"`
	POSIX     WorkspacePOSIXStorageConfig `mapstructure:"posix"`
	S3        WorkspaceS3StorageConfig    `mapstructure:"s3"`
}

// WorkspacePOSIXStorageConfig configures the pre-mounted shared POSIX backend.
type WorkspacePOSIXStorageConfig struct {
	Root         string `mapstructure:"root"`
	RequireMount *bool  `mapstructure:"require_mount"`
	// StorageID optionally pins an operator-declared identity for the backing
	// filesystem (for example, a CFS/NAS/EFS filesystem ID) so switching mounts
	// at the same path fails closed as configuration drift.
	StorageID string `mapstructure:"storage_id"`
}

// EffectiveRequireMount reports whether POSIX root mount verification is enabled
// (defaults to true when unset).
func (c WorkspacePOSIXStorageConfig) EffectiveRequireMount() bool {
	if c.RequireMount == nil {
		return true
	}
	return *c.RequireMount
}

func (c WorkspacePOSIXStorageConfig) isZero() bool {
	return c.Root == "" && c.RequireMount == nil && c.StorageID == ""
}

// WorkspaceS3StorageConfig configures the S3 snapshot backend (local scratch +
// immutable snapshots + conditional HEAD CAS). Credentials are loaded strictly
// from a private mode-0600 file; inline secrets and insecure TLS overrides are
// not supported.
type WorkspaceS3StorageConfig struct {
	Endpoint               string   `mapstructure:"endpoint"`
	Bucket                 string   `mapstructure:"bucket"`
	Region                 string   `mapstructure:"region"`
	AddressingStyle        string   `mapstructure:"addressing_style"`
	KeyPrefix              string   `mapstructure:"key_prefix"`
	CredentialsFile        string   `mapstructure:"credentials_file"`
	CAFile                 string   `mapstructure:"ca_file"`
	AllowedHosts           []string `mapstructure:"allowed_hosts"`
	ScratchRoot            string   `mapstructure:"scratch_root"`
	RequestTimeoutSeconds  int      `mapstructure:"request_timeout_seconds"`
	HydrateTimeoutSeconds  int      `mapstructure:"hydrate_timeout_seconds"`
	FlushTimeoutSeconds    int      `mapstructure:"flush_timeout_seconds"`
	MaxArchiveBytes        int64    `mapstructure:"max_archive_bytes"`
	MaxExpandedBytes       int64    `mapstructure:"max_expanded_bytes"`
	MaxFileBytes           int64    `mapstructure:"max_file_bytes"`
	MaxEntries             int      `mapstructure:"max_entries"`
	MaxPathDepth           int      `mapstructure:"max_path_depth"`
	MaxPathBytes           int      `mapstructure:"max_path_bytes"`
	MaxConcurrentTransfers int      `mapstructure:"max_concurrent_transfers"`
	ChunkSize              int      `mapstructure:"chunk_size"`
	ChunkCacheMaxBytes     int64    `mapstructure:"chunk_cache_max_bytes"`
	ChunkCacheWatermarkPct int      `mapstructure:"chunk_cache_watermark_pct"`
	ChunkCacheTTL          string   `mapstructure:"chunk_cache_ttl"`
	ChunkSubPrefix         string   `mapstructure:"chunk_sub_prefix"`
	DisableMultiSlot       bool     `mapstructure:"disable_multi_slot"`
}

func (c WorkspaceS3StorageConfig) isZero() bool {
	return c.Endpoint == "" && c.Bucket == "" && c.Region == "" &&
		c.AddressingStyle == "" && c.KeyPrefix == "" && c.CredentialsFile == "" &&
		c.CAFile == "" && len(c.AllowedHosts) == 0 && c.ScratchRoot == "" &&
		c.RequestTimeoutSeconds == 0 && c.HydrateTimeoutSeconds == 0 &&
		c.FlushTimeoutSeconds == 0 && c.MaxArchiveBytes == 0 &&
		c.MaxExpandedBytes == 0 && c.MaxFileBytes == 0 &&
		c.MaxEntries == 0 && c.MaxPathDepth == 0 && c.MaxPathBytes == 0 &&
		c.MaxConcurrentTransfers == 0 && c.ChunkSize == 0 &&
		c.ChunkCacheMaxBytes == 0 && c.ChunkCacheWatermarkPct == 0 &&
		c.ChunkCacheTTL == "" && c.ChunkSubPrefix == "" && !c.DisableMultiSlot
}

// EffectiveChunkCacheTTL parses ChunkCacheTTL or returns the default 24h TTL.
func (c WorkspaceS3StorageConfig) EffectiveChunkCacheTTL() time.Duration {
	raw := strings.TrimSpace(c.ChunkCacheTTL)
	if raw == "" {
		return DefaultWorkspaceS3ChunkCacheTTL
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return DefaultWorkspaceS3ChunkCacheTTL
	}
	return d
}

// EffectiveChunkSubPrefix returns ChunkSubPrefix or the default "chunks".
func (c WorkspaceS3StorageConfig) EffectiveChunkSubPrefix() string {
	trimmed := strings.Trim(strings.TrimSpace(c.ChunkSubPrefix), "/")
	if trimmed == "" {
		return DefaultWorkspaceS3ChunkSubPrefix
	}
	return trimmed
}

// EffectiveKeyPrefix returns KeyPrefix or the default versioned prefix.
func (c WorkspaceS3StorageConfig) EffectiveKeyPrefix() string {
	if strings.TrimSpace(c.KeyPrefix) == "" {
		return DefaultWorkspaceS3KeyPrefix
	}
	return strings.Trim(c.KeyPrefix, "/")
}

// EffectiveRequestTimeoutSeconds returns the bounded per-request timeout.
func (c WorkspaceS3StorageConfig) EffectiveRequestTimeoutSeconds() int {
	if c.RequestTimeoutSeconds <= 0 {
		return DefaultWorkspaceS3RequestTimeoutSeconds
	}
	return c.RequestTimeoutSeconds
}

// EffectiveHydrateTimeoutSeconds returns the bounded hydrate operation budget.
func (c WorkspaceS3StorageConfig) EffectiveHydrateTimeoutSeconds() int {
	if c.HydrateTimeoutSeconds <= 0 {
		return DefaultWorkspaceS3HydrateTimeoutSeconds
	}
	return c.HydrateTimeoutSeconds
}

// EffectiveFlushTimeoutSeconds returns the bounded flush operation budget.
func (c WorkspaceS3StorageConfig) EffectiveFlushTimeoutSeconds() int {
	if c.FlushTimeoutSeconds <= 0 {
		return DefaultWorkspaceS3FlushTimeoutSeconds
	}
	return c.FlushTimeoutSeconds
}

// EffectiveMaxArchiveBytes returns the maximum snapshot archive size.
func (c WorkspaceS3StorageConfig) EffectiveMaxArchiveBytes() int64 {
	if c.MaxArchiveBytes <= 0 {
		return DefaultWorkspaceS3MaxArchiveBytes
	}
	return c.MaxArchiveBytes
}

// EffectiveMaxExpandedBytes returns the maximum expanded workspace size.
func (c WorkspaceS3StorageConfig) EffectiveMaxExpandedBytes() int64 {
	if c.MaxExpandedBytes <= 0 {
		return DefaultWorkspaceS3MaxExpandedBytes
	}
	return c.MaxExpandedBytes
}

// EffectiveMaxFileBytes returns the maximum individual file size.
func (c WorkspaceS3StorageConfig) EffectiveMaxFileBytes() int64 {
	if c.MaxFileBytes <= 0 {
		return DefaultWorkspaceS3MaxFileBytes
	}
	return c.MaxFileBytes
}

// EffectiveMaxEntries returns the maximum archive entry count.
func (c WorkspaceS3StorageConfig) EffectiveMaxEntries() int {
	if c.MaxEntries <= 0 {
		return DefaultWorkspaceS3MaxEntries
	}
	return c.MaxEntries
}

// EffectiveMaxPathDepth returns the maximum directory nesting depth.
func (c WorkspaceS3StorageConfig) EffectiveMaxPathDepth() int {
	if c.MaxPathDepth <= 0 {
		return DefaultWorkspaceS3MaxPathDepth
	}
	return c.MaxPathDepth
}

// EffectiveMaxPathBytes returns the maximum relative path length in bytes.
func (c WorkspaceS3StorageConfig) EffectiveMaxPathBytes() int {
	if c.MaxPathBytes <= 0 {
		return DefaultWorkspaceS3MaxPathBytes
	}
	return c.MaxPathBytes
}

// EffectiveMaxConcurrentTransfers returns the maximum concurrent node transfers.
func (c WorkspaceS3StorageConfig) EffectiveMaxConcurrentTransfers() int {
	if c.MaxConcurrentTransfers <= 0 {
		return DefaultWorkspaceS3MaxConcurrentTransfers
	}
	return c.MaxConcurrentTransfers
}

func defaultWorkspaceStorageConfig() WorkspaceStorageConfig {
	return WorkspaceStorageConfig{
		Mode: WorkspaceStorageDockerVolume,
	}
}

// EffectiveMode normalizes an empty mode to WorkspaceStorageDockerVolume.
func (c WorkspaceStorageConfig) EffectiveMode() WorkspaceStorageMode {
	if c.Mode == "" {
		return WorkspaceStorageDockerVolume
	}
	return c.Mode
}

// EffectiveNamespace returns Namespace if set, otherwise fallbackNamespace.
func (c WorkspaceStorageConfig) EffectiveNamespace(fallbackNamespace string) string {
	if strings.TrimSpace(c.Namespace) != "" {
		return c.Namespace
	}
	return fallbackNamespace
}

func (c *WorkspaceStorageConfig) validate(dockerNamespace string) error {
	mode := c.EffectiveMode()
	switch mode {
	case WorkspaceStorageDockerVolume, WorkspaceStoragePOSIX, WorkspaceStorageS3:
	default:
		return fmt.Errorf("runtime.docker.workspace_storage.mode %q invalid (%s|%s|%s)",
			c.Mode, WorkspaceStorageDockerVolume, WorkspaceStoragePOSIX, WorkspaceStorageS3)
	}

	if c.Namespace != "" {
		if !validWorkspaceNamespace(c.Namespace) {
			return errors.New("runtime.docker.workspace_storage.namespace must contain 1-63 letters, digits, dots, underscores, or hyphens")
		}
	} else if mode != WorkspaceStorageDockerVolume && !validWorkspaceNamespace(dockerNamespace) {
		return errors.New("runtime.docker.workspace_storage.namespace or runtime.docker.namespace must be a valid namespace")
	}

	switch mode {
	case WorkspaceStorageDockerVolume:
		if !c.POSIX.isZero() {
			return errors.New("runtime.docker.workspace_storage.posix fields require mode=\"posix\"")
		}
		if !c.S3.isZero() {
			return errors.New("runtime.docker.workspace_storage.s3 fields require mode=\"s3\"")
		}
		return nil

	case WorkspaceStoragePOSIX:
		if !c.S3.isZero() {
			return errors.New("runtime.docker.workspace_storage.s3 fields cannot be combined with mode=\"posix\"")
		}
		if err := validateAbsoluteCleanDir("runtime.docker.workspace_storage.posix.root", c.POSIX.Root); err != nil {
			return err
		}
		if c.POSIX.StorageID != "" && !validWorkspaceNamespace(c.POSIX.StorageID) {
			return errors.New("runtime.docker.workspace_storage.posix.storage_id must contain 1-63 safe characters")
		}
		return nil

	case WorkspaceStorageS3:
		if !c.POSIX.isZero() {
			return errors.New("runtime.docker.workspace_storage.posix fields cannot be combined with mode=\"s3\"")
		}
		return c.S3.validate()
	}
	return nil
}

func (c WorkspaceS3StorageConfig) validate() error {
	style, err := s3client.NormalizeAddressingStyle(s3client.AddressingStyle(c.AddressingStyle))
	if err != nil {
		return errors.New("runtime.docker.workspace_storage.s3.addressing_style must be path or virtual-hosted")
	}
	if _, err := s3client.ValidateEndpoint(c.Endpoint, c.Bucket, style); err != nil {
		return fmt.Errorf("runtime.docker.workspace_storage.s3 endpoint/bucket invalid: %w", err)
	}
	if err := s3client.ValidateRegion(c.Region); err != nil {
		return errors.New("runtime.docker.workspace_storage.s3.region is invalid")
	}
	if _, err := s3client.ValidateKeyPrefix(c.EffectiveKeyPrefix()); err != nil {
		return errors.New("runtime.docker.workspace_storage.s3.key_prefix is invalid")
	}
	if err := validateAbsoluteSecretPath("runtime.docker.workspace_storage.s3.credentials_file", c.CredentialsFile); err != nil {
		return err
	}
	if c.CAFile != "" {
		if err := validateAbsoluteSecretPath("runtime.docker.workspace_storage.s3.ca_file", c.CAFile); err != nil {
			return err
		}
	}
	if err := validateAbsoluteCleanDir("runtime.docker.workspace_storage.s3.scratch_root", c.ScratchRoot); err != nil {
		return err
	}
	if pathsOverlap(c.ScratchRoot, filepath.Dir(c.CredentialsFile)) && c.ScratchRoot == filepath.Dir(c.CredentialsFile) {
		return errors.New("runtime.docker.workspace_storage.s3.scratch_root must not match credentials_file directory")
	}
	if isPathInsideOrEqual(c.CredentialsFile, c.ScratchRoot) {
		return errors.New("runtime.docker.workspace_storage.s3.credentials_file must not reside inside scratch_root")
	}
	if c.CAFile != "" && isPathInsideOrEqual(c.CAFile, c.ScratchRoot) {
		return errors.New("runtime.docker.workspace_storage.s3.ca_file must not reside inside scratch_root")
	}
	for _, host := range c.AllowedHosts {
		trimmed := strings.TrimSpace(host)
		if trimmed == "" || strings.ContainsAny(trimmed, " /:\t\r\n") {
			return errors.New("runtime.docker.workspace_storage.s3.allowed_hosts contains invalid host entry")
		}
	}

	if err := validateBoundedInt("runtime.docker.workspace_storage.s3.request_timeout_seconds", c.RequestTimeoutSeconds, hardMaxWorkspaceS3TimeoutSeconds); err != nil {
		return err
	}
	if err := validateBoundedInt("runtime.docker.workspace_storage.s3.hydrate_timeout_seconds", c.HydrateTimeoutSeconds, hardMaxWorkspaceS3TimeoutSeconds); err != nil {
		return err
	}
	if err := validateBoundedInt("runtime.docker.workspace_storage.s3.flush_timeout_seconds", c.FlushTimeoutSeconds, hardMaxWorkspaceS3TimeoutSeconds); err != nil {
		return err
	}
	if err := validateBoundedInt64("runtime.docker.workspace_storage.s3.max_archive_bytes", c.MaxArchiveBytes, hardMaxWorkspaceS3ArchiveBytes); err != nil {
		return err
	}
	if err := validateBoundedInt64("runtime.docker.workspace_storage.s3.max_expanded_bytes", c.MaxExpandedBytes, hardMaxWorkspaceS3ExpandedBytes); err != nil {
		return err
	}
	if err := validateBoundedInt64("runtime.docker.workspace_storage.s3.max_file_bytes", c.MaxFileBytes, hardMaxWorkspaceS3ExpandedBytes); err != nil {
		return err
	}
	if c.EffectiveMaxFileBytes() > c.EffectiveMaxExpandedBytes() {
		return errors.New("runtime.docker.workspace_storage.s3.max_file_bytes must not exceed max_expanded_bytes")
	}
	if err := validateBoundedInt("runtime.docker.workspace_storage.s3.max_entries", c.MaxEntries, hardMaxWorkspaceS3Entries); err != nil {
		return err
	}
	if err := validateBoundedInt("runtime.docker.workspace_storage.s3.max_path_depth", c.MaxPathDepth, hardMaxWorkspaceS3PathDepth); err != nil {
		return err
	}
	if err := validateBoundedInt("runtime.docker.workspace_storage.s3.max_path_bytes", c.MaxPathBytes, hardMaxWorkspaceS3PathBytes); err != nil {
		return err
	}
	if err := validateBoundedInt("runtime.docker.workspace_storage.s3.max_concurrent_transfers", c.MaxConcurrentTransfers, hardMaxWorkspaceS3ConcurrentWorkers); err != nil {
		return err
	}
	if c.ChunkSize != 0 && (c.ChunkSize < minWorkspaceS3ChunkSize || c.ChunkSize > hardMaxWorkspaceS3ChunkSize) {
		return fmt.Errorf("runtime.docker.workspace_storage.s3.chunk_size must be 0 or between %d and %d", minWorkspaceS3ChunkSize, hardMaxWorkspaceS3ChunkSize)
	}
	if err := validateBoundedInt64("runtime.docker.workspace_storage.s3.chunk_cache_max_bytes", c.ChunkCacheMaxBytes, hardMaxWorkspaceS3ChunkCache); err != nil {
		return err
	}
	if err := validateBoundedInt("runtime.docker.workspace_storage.s3.chunk_cache_watermark_pct", c.ChunkCacheWatermarkPct, 100); err != nil {
		return err
	}
	if rawTTL := strings.TrimSpace(c.ChunkCacheTTL); rawTTL != "" {
		d, err := time.ParseDuration(rawTTL)
		if err != nil || d <= 0 || d > hardMaxWorkspaceS3ChunkCacheTTL {
			return fmt.Errorf("runtime.docker.workspace_storage.s3.chunk_cache_ttl %q must be a positive duration up to %s", c.ChunkCacheTTL, hardMaxWorkspaceS3ChunkCacheTTL)
		}
	}
	if strings.TrimSpace(c.ChunkSubPrefix) != "" {
		if _, err := s3client.ValidateKeyPrefix(c.EffectiveChunkSubPrefix()); err != nil {
			return errors.New("runtime.docker.workspace_storage.s3.chunk_sub_prefix is invalid")
		}
	}
	return nil
}

func validateBoundedInt(name string, value, maximum int) error {
	if value < 0 || value > maximum {
		return fmt.Errorf("%s must be between 0 and %d", name, maximum)
	}
	return nil
}

func validateBoundedInt64(name string, value, maximum int64) error {
	if value < 0 || value > maximum {
		return fmt.Errorf("%s must be between 0 and %d", name, maximum)
	}
	return nil
}

func validateAbsoluteCleanDir(name, value string) error {
	if err := validateAbsoluteSecretPath(name, value); err != nil {
		return err
	}
	if value == "/" {
		return fmt.Errorf("%s must not be filesystem root", name)
	}
	return nil
}

func validWorkspaceNamespace(value string) bool {
	if len(value) == 0 || len(value) > 63 {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func isPathInsideOrEqual(candidate, root string) bool {
	cleanCandidate := filepath.Clean(candidate)
	cleanRoot := filepath.Clean(root)
	if cleanCandidate == cleanRoot {
		return true
	}
	rel, err := filepath.Rel(cleanRoot, cleanCandidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func pathsOverlap(a, b string) bool {
	return isPathInsideOrEqual(a, b) || isPathInsideOrEqual(b, a)
}
