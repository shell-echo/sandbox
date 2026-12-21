package egressrelay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maxSecretBytes = 8192

// SecretSource supplies an immutable secret snapshot for one outbound relay request.
// Implementations must fail closed if the backing secret cannot be verified or read.
type SecretSource interface {
	// ID returns a stable, non-sensitive identifier included in PolicyDigest.
	// It must never contain secret material.
	ID() string
	// Load returns an immutable secret value for the current request.
	Load(ctx context.Context) (string, error)
}

// StaticSecretSource supplies a fixed in-memory secret (primarily for tests).
type StaticSecretSource struct {
	SourceID string
	Value    string
}

// ID returns the non-sensitive source identifier.
func (s *StaticSecretSource) ID() string {
	if s == nil {
		return ""
	}
	return s.SourceID
}

// Load validates and returns the static secret value.
func (s *StaticSecretSource) Load(_ context.Context) (string, error) {
	if s == nil {
		return "", fmt.Errorf("%w: nil secret source", ErrSecretUnavailable)
	}
	return sanitizeSecretBytes([]byte(s.Value))
}

// FileSecretSource loads a secret atomically from a private (mode 0600/0400)
// regular file on every request using O_NOFOLLOW + fstat to prevent symlink
// swaps, TOCTOU races, and stale credentials after atomic file rotation.
type FileSecretSource struct {
	path     string
	sourceID string
}

// NewFileSecretSource constructs a validated file-backed SecretSource.
// It verifies path is absolute and immediately performs one fail-closed load
// check so misconfigured permissions or missing files fail at startup.
func NewFileSecretSource(path string) (*FileSecretSource, error) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || !filepath.IsAbs(clean) || hasControlChars(clean) {
		return nil, fmt.Errorf("%w: secret_file must be a clean absolute path", ErrInvalidRelaySpec)
	}
	// Hash the path for the digest ID so host filesystem paths are not exposed
	// in policy digests or diagnostics.
	sum := sha256.Sum256([]byte("file:" + clean))
	src := &FileSecretSource{
		path:     clean,
		sourceID: "file:sha256:" + hex.EncodeToString(sum[:16]),
	}
	if _, err := src.Load(context.Background()); err != nil {
		return nil, err
	}
	return src, nil
}

// ID returns a stable path-hashed identifier (never exposing the raw host path or secret).
func (f *FileSecretSource) ID() string {
	if f == nil {
		return ""
	}
	return f.sourceID
}

// Load opens the secret file without following symlinks, validates regular-file
// status, strict 0600/0400 permissions, and size cap on the open file descriptor,
// and returns an immutable secret snapshot.
func (f *FileSecretSource) Load(ctx context.Context) (string, error) {
	if f == nil {
		return "", fmt.Errorf("%w: nil file secret source", ErrSecretUnavailable)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("%w: %v", ErrSecretUnavailable, err)
		}
	}
	fd, err := syscall.Open(f.path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("%w: open secret file: %v", ErrSecretUnavailable, err)
	}
	file := os.NewFile(uintptr(fd), f.path)
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("%w: stat secret file: %v", ErrSecretUnavailable, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: secret file must be a regular file", ErrSecretUnavailable)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%w: secret file permissions %#o must not grant group or other access", ErrSecretUnavailable, info.Mode().Perm())
	}
	if info.Size() <= 0 || info.Size() > maxSecretBytes {
		return "", fmt.Errorf("%w: secret file size %d out of range [1..%d]", ErrSecretUnavailable, info.Size(), maxSecretBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(file, maxSecretBytes+1))
	if err != nil {
		return "", fmt.Errorf("%w: read secret file: %v", ErrSecretUnavailable, err)
	}
	if len(raw) > maxSecretBytes {
		return "", fmt.Errorf("%w: secret exceeds %d bytes", ErrSecretUnavailable, maxSecretBytes)
	}
	return sanitizeSecretBytes(raw)
}

// sanitizeSecretBytes strips at most one trailing LF or CRLF and rejects empty
// values, embedded CR/LF/NUL, or ASCII control characters.
func sanitizeSecretBytes(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", fmt.Errorf("%w: empty secret value", ErrSecretUnavailable)
	}
	if len(raw) > maxSecretBytes {
		return "", fmt.Errorf("%w: secret exceeds %d bytes", ErrSecretUnavailable, maxSecretBytes)
	}
	// Strip at most one trailing newline (\r\n or \n) added by editors/secret mounts.
	if len(raw) >= 2 && raw[len(raw)-2] == '\r' && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-2]
	} else if raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	if len(raw) == 0 {
		return "", fmt.Errorf("%w: empty secret value after trailing newline", ErrSecretUnavailable)
	}
	for _, b := range raw {
		if b < 0x20 || b == 0x7f {
			return "", fmt.Errorf("%w: secret contains forbidden control byte", ErrSecretUnavailable)
		}
	}
	return string(raw), nil
}

// ErrSecretValidationFailed helper guard for callers checking secret errors.
func IsSecretError(err error) bool {
	return errors.Is(err, ErrSecretUnavailable)
}
