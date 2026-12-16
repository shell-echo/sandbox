// Package snapshot implements bidirectional, bounded, symlink-free uncompressed
// tar archiving and restoration for Local S3 workspaces using os.OpenRoot.
package snapshot

import (
	"errors"
	"time"
)

const (
	// FormatVersionV1 is the manifest and HEAD schema version.
	FormatVersionV1 uint32 = 1

	DefaultMaxArchiveBytes  int64 = 512 << 20
	DefaultMaxExpandedBytes int64 = 1 << 30
	DefaultMaxFileBytes     int64 = 256 << 20
	DefaultMaxEntries       int   = 50_000
	DefaultMaxPathDepth     int   = 64
	DefaultMaxPathBytes     int   = 4096
)

var (
	// ErrUnsupportedEntry indicates a symlink, hardlink, device, FIFO, socket,
	// or unconstrained tar extension was encountered.
	ErrUnsupportedEntry = errors.New("unsupported workspace entry type")

	// ErrUnsafeArchive indicates path traversal, duplicate entries, file/dir
	// conflicts, or malformed archive metadata.
	ErrUnsafeArchive = errors.New("unsafe workspace archive")

	// ErrLimitExceeded indicates a byte, file size, entry count, depth, or path
	// length limit was exceeded.
	ErrLimitExceeded = errors.New("workspace snapshot limit exceeded")
)

// Limits enforces hard resource bounds on both archiving and restoration.
type Limits struct {
	MaxArchiveBytes  int64
	MaxExpandedBytes int64
	MaxFileBytes     int64
	MaxEntries       int
	MaxPathDepth     int
	MaxPathBytes     int
}

// Normalized returns a copy of l with zero values populated by safe defaults.
func (l Limits) Normalized() Limits {
	if l.MaxArchiveBytes <= 0 {
		l.MaxArchiveBytes = DefaultMaxArchiveBytes
	}
	if l.MaxExpandedBytes <= 0 {
		l.MaxExpandedBytes = DefaultMaxExpandedBytes
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = DefaultMaxFileBytes
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = DefaultMaxEntries
	}
	if l.MaxPathDepth <= 0 {
		l.MaxPathDepth = DefaultMaxPathDepth
	}
	if l.MaxPathBytes <= 0 {
		l.MaxPathBytes = DefaultMaxPathBytes
	}
	return l
}

// ArchiveStats reports verified archive metrics computed from actual bytes read/written.
type ArchiveStats struct {
	ArchiveSHA256 string
	ArchiveBytes  int64
	ExpandedBytes int64
	EntryCount    int
}

// RestoreStats reports verified metrics after extracting an archive to a staging directory.
type RestoreStats struct {
	ExpandedBytes int64
	EntryCount    int
}

// Manifest is stored immutably at manifests/<commit-id>.json in object storage.
type Manifest struct {
	FormatVersion  uint32    `json:"format_version"`
	CommitID       string    `json:"commit_id"`
	ParentRevision string    `json:"parent_revision,omitempty"`
	Generation     uint64    `json:"generation"`
	Fence          uint64    `json:"fence"`
	ArchiveSHA256  string    `json:"archive_sha256"`
	ArchiveBytes   int64     `json:"archive_bytes"`
	ExpandedBytes  int64     `json:"expanded_bytes"`
	EntryCount     int       `json:"entry_count"`
	CreatedAt      time.Time `json:"created_at"`
}

// HeadPointer is updated atomically via S3 conditional PUT (If-Match / If-None-Match).
type HeadPointer struct {
	FormatVersion uint32    `json:"format_version"`
	CommitID      string    `json:"commit_id"`
	ManifestKey   string    `json:"manifest_key"`
	ArchiveSHA256 string    `json:"archive_sha256"`
	UpdatedAt     time.Time `json:"updated_at"`
}
