package chunkstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// DiskOrigin is a durable, concurrency-safe POSIX filesystem OriginBackend
// storing immutable chunks at <root>/<aa>/<bb>/<hex> with mode 0444 (st_nlink
// == 1) using temp-file + fsync + atomic rename + dir fsync barriers.
type DiskOrigin struct {
	root string
}

// NewDiskOrigin initializes a DiskOrigin rooted at an existing or newly
// created non-symlink directory.
func NewDiskOrigin(root string) (*DiskOrigin, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("disk origin root is required")
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("create disk origin root: %w", err)
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("stat disk origin root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("disk origin root must be a regular directory")
	}
	return &DiskOrigin{root: root}, nil
}

func (d *DiskOrigin) chunkPath(digest string) (string, string, error) {
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexPart) != 64 {
		return "", "", fmt.Errorf("%w: invalid sha256 digest %q", ErrChunkCorrupted, digest)
	}
	if _, err := hex.DecodeString(hexPart); err != nil {
		return "", "", fmt.Errorf("%w: non-hex sha256 digest %q", ErrChunkCorrupted, digest)
	}
	hexPart = strings.ToLower(hexPart)
	dir := filepath.Join(d.root, hexPart[:2], hexPart[2:4])
	return dir, filepath.Join(dir, hexPart), nil
}

func (d *DiskOrigin) PutChunk(ctx context.Context, digest string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if int64(len(data)) > maxChunkBytes {
		return fmt.Errorf("%w: chunk size %d exceeds limit %d", ErrChunkCorrupted, len(data), maxChunkBytes)
	}
	if err := verifyChunkDigest(digest, data); err != nil {
		return err
	}
	dir, target, err := d.chunkPath(digest)
	if err != nil {
		return err
	}
	// If an object already exists on disk, verify its integrity (st_nlink==1 and
	// SHA-256) before skipping write; corrupted objects are atomically replaced.
	if existing, gErr := d.GetChunk(ctx, digest); gErr == nil && len(existing) == len(data) {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create chunk shard dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".chunk-*")
	if err != nil {
		return fmt.Errorf("create chunk temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write chunk temp file: %w", err)
	}
	if err := tmp.Chmod(0o444); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod chunk temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync chunk temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close chunk temp file: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("publish immutable chunk: %w", err)
	}
	cleanup = false
	if err := fsyncDir(dir); err != nil {
		return fmt.Errorf("fsync chunk shard dir: %w", err)
	}
	return nil
}

func (d *DiskOrigin) GetChunk(ctx context.Context, digest string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_, target, err := d.chunkPath(digest)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(target, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, ErrChunkNotFound
		}
		return nil, fmt.Errorf("open chunk %s: %w", digest, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("fstat chunk %s: %w", digest, err)
	}
	if st.Nlink != 1 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: chunk %s unexpected hardlink count %d", ErrChunkCorrupted, digest, st.Nlink)
	}
	file := os.NewFile(uintptr(fd), "chunk")
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat chunk %s: %w", digest, err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxChunkBytes {
		return nil, fmt.Errorf("%w: chunk %s invalid file type or size", ErrChunkCorrupted, digest)
	}
	data := make([]byte, info.Size())
	if info.Size() > 0 {
		n, rErr := file.ReadAt(data, 0)
		if rErr != nil || int64(n) != info.Size() {
			return nil, fmt.Errorf("read chunk %s (got %d/%d): %w", digest, n, info.Size(), rErr)
		}
	}
	sum := sha256.Sum256(data)
	if "sha256:"+hex.EncodeToString(sum[:]) != strings.ToLower(digest) {
		return nil, fmt.Errorf("%w: on-disk chunk %s failed sha256 verification", ErrChunkCorrupted, digest)
	}
	return data, nil
}

func fsyncDir(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}
