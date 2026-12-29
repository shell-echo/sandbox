// Package files implements confined Guest Agent file observation. All client
// paths are guest-relative; traversal uses openat with O_NOFOLLOW for every
// component and never returns the configured host path.
package files

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shell-echo/sandbox/guestagent"
)

const (
	CapabilityList     = "files.list"
	CapabilityStat     = "files.stat"
	CapabilitySnapshot = "files.snapshot"
	MaxListEntries     = 1000
	MaxSnapshotEntries = 10000
	MaxSnapshotBytes   = int64(256 << 20)
	MaxDigestFileBytes = int64(64 << 20)
	MaxDirReadEntries  = 100000
	dirReadBatchSize   = 256
)

var (
	ErrUnsafePath             = errors.New("unsafe guest-relative path")
	ErrNotFound               = errors.New("guest file not found")
	ErrPermission             = errors.New("guest file permission denied")
	ErrIO                     = errors.New("guest file io error")
	ErrBounds                 = errors.New("guest file operation exceeds bounds")
	ErrSpecial                = errors.New("guest file type is not allowed")
	ErrHardlink               = errors.New("guest hardlink is not allowed")
	ErrConcurrentModification = errors.New("guest file changed while reading")
)

// Options tunes bounds and fail-closed strictness for confined guest file
// observation. Zero values use the conservative package defaults.
type Options struct {
	MaxDigestFileBytes int64
	MaxSnapshotBytes   int64
	MaxSnapshotEntries int
	MaxDirReadEntries  int
	RejectHardlinks    bool
	StrictMode         bool
}

func (o Options) normalized() Options {
	if o.MaxDigestFileBytes <= 0 {
		o.MaxDigestFileBytes = MaxDigestFileBytes
	}
	if o.MaxSnapshotBytes <= 0 {
		o.MaxSnapshotBytes = MaxSnapshotBytes
	}
	if o.MaxSnapshotEntries <= 0 {
		o.MaxSnapshotEntries = MaxSnapshotEntries
	}
	if o.MaxDirReadEntries <= 0 {
		o.MaxDirReadEntries = MaxDirReadEntries
	}
	return o
}

type Entry struct {
	Path       string `json:"path"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Mode       uint32 `json:"mode"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at"`
	Revision   string `json:"revision"`
}

type ListRequest struct {
	Path      string `json:"path"`
	AfterName string `json:"after_name,omitempty"`
	Limit     int    `json:"limit"`
}
type ListResponse struct {
	Items     []Entry `json:"items"`
	NextAfter string  `json:"next_after,omitempty"`
}
type StatRequest struct {
	Path string `json:"path"`
}
type SnapshotRequest struct {
	Path string `json:"path"`
}
type SnapshotResponse struct {
	Entries []Entry `json:"entries"`
}

type Service struct {
	mu     sync.RWMutex
	rootFD int
	opts   Options
}

func New(root string) (*Service, error) {
	return NewWithOptions(root, Options{})
}

func NewWithOptions(root string, opts Options) (*Service, error) {
	if root == "" {
		return nil, ErrUnsafePath
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrUnsafePath
	}
	return &Service{rootFD: fd, opts: opts.normalized()}, nil
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rootFD < 0 {
		return nil
	}
	err := unix.Close(s.rootFD)
	s.rootFD = -1
	return err
}

func (s *Service) Handlers() map[string]guestagent.OperationHandler {
	return map[string]guestagent.OperationHandler{
		CapabilityList: s.handleList, CapabilityStat: s.handleStat, CapabilitySnapshot: s.handleSnapshot,
	}
}

func (s *Service) handleList(ctx context.Context, payload json.RawMessage) (any, error) {
	var request ListRequest
	if guestagent.DecodeStrict(payload, &request) != nil {
		return nil, guestagent.ErrInvalid
	}
	return s.List(ctx, request)
}
func (s *Service) handleStat(ctx context.Context, payload json.RawMessage) (any, error) {
	var request StatRequest
	if guestagent.DecodeStrict(payload, &request) != nil {
		return nil, guestagent.ErrInvalid
	}
	return s.Stat(ctx, request.Path)
}
func (s *Service) handleSnapshot(ctx context.Context, payload json.RawMessage) (any, error) {
	var request SnapshotRequest
	if guestagent.DecodeStrict(payload, &request) != nil {
		return nil, guestagent.ErrInvalid
	}
	entries, err := s.Snapshot(ctx, request.Path)
	return SnapshotResponse{Entries: entries}, err
}

func (s *Service) List(ctx context.Context, request ListRequest) (ListResponse, error) {
	clean, err := normalize(request.Path)
	if err != nil || request.Limit < 1 || request.Limit > MaxListEntries || (request.AfterName != "" && !validName(request.AfterName)) {
		return ListResponse{}, ErrUnsafePath
	}
	fd, info, _, err := s.open(clean, true)
	if err != nil {
		return ListResponse{}, err
	}
	if !info.IsDir() {
		_ = unix.Close(fd)
		return ListResponse{}, ErrSpecial
	}
	file := os.NewFile(uintptr(fd), "guest-dir")
	defer file.Close()
	items, err := readDirBounded(ctx, file, s.opts.MaxDirReadEntries)
	if err != nil {
		return ListResponse{}, err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name() < items[j].Name() })
	response := ListResponse{Items: make([]Entry, 0, request.Limit)}
	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return ListResponse{}, err
		}
		if item.Name() <= request.AfterName {
			continue
		}
		itemPath := join(clean, item.Name())
		itemFD, itemInfo, itemStat, err := s.open(itemPath, false)
		if err != nil {
			if errors.Is(err, ErrPermission) || errors.Is(err, ErrIO) || errors.Is(err, ErrBounds) {
				return ListResponse{}, err
			}
			if s.opts.StrictMode {
				return ListResponse{}, err
			}
			continue
		}
		if itemInfo.Mode().IsRegular() && s.opts.RejectHardlinks && itemStat.Nlink > 1 {
			_ = unix.Close(itemFD)
			return ListResponse{}, ErrHardlink
		}
		_ = unix.Close(itemFD)
		if !itemInfo.IsDir() && !itemInfo.Mode().IsRegular() && s.opts.StrictMode {
			return ListResponse{}, ErrSpecial
		}
		entry := metadataEntry(itemPath, itemInfo)
		response.Items = append(response.Items, entry)
		if len(response.Items) == request.Limit {
			response.NextAfter = item.Name()
			break
		}
	}
	return response, nil
}

func (s *Service) Stat(ctx context.Context, guestPath string) (Entry, error) {
	clean, err := normalize(guestPath)
	if err != nil || clean == "" {
		return Entry{}, ErrUnsafePath
	}
	fd, info, beforeStat, err := s.open(clean, false)
	if err != nil {
		return Entry{}, err
	}
	defer unix.Close(fd)
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return Entry{}, ErrSpecial
	}
	if info.Mode().IsRegular() && s.opts.RejectHardlinks && beforeStat.Nlink > 1 {
		return Entry{}, ErrHardlink
	}
	entry := metadataEntry(clean, info)
	if info.Mode().IsRegular() {
		entry.Revision, err = digestFD(ctx, fd, beforeStat, s.opts.MaxDigestFileBytes)
	}
	return entry, err
}

func (s *Service) Snapshot(ctx context.Context, guestPath string) ([]Entry, error) {
	clean, err := normalize(guestPath)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0)
	var totalBytes int64
	var walk func(string) error
	walk = func(current string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		fd, info, beforeStat, err := s.open(current, false)
		if err != nil {
			return err
		}
		if current != "" {
			if !info.IsDir() && !info.Mode().IsRegular() {
				_ = unix.Close(fd)
				if s.opts.StrictMode {
					return ErrSpecial
				}
				return nil
			}
			if info.Mode().IsRegular() && s.opts.RejectHardlinks && beforeStat.Nlink > 1 {
				_ = unix.Close(fd)
				return ErrHardlink
			}
			entry := metadataEntry(current, info)
			if info.Mode().IsRegular() {
				totalBytes += info.Size()
				if totalBytes > s.opts.MaxSnapshotBytes {
					_ = unix.Close(fd)
					return ErrBounds
				}
				entry.Revision, err = digestFD(ctx, fd, beforeStat, s.opts.MaxDigestFileBytes)
				if err != nil {
					_ = unix.Close(fd)
					return err
				}
			}
			entries = append(entries, entry)
			if len(entries) > s.opts.MaxSnapshotEntries {
				_ = unix.Close(fd)
				return ErrBounds
			}
		}
		if !info.IsDir() {
			_ = unix.Close(fd)
			return nil
		}
		file := os.NewFile(uintptr(fd), "guest-dir")
		children, readErr := readDirBounded(ctx, file, s.opts.MaxDirReadEntries)
		_ = file.Close()
		if readErr != nil {
			return readErr
		}
		sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
		for _, child := range children {
			if child.Type()&os.ModeSymlink != 0 || child.Type()&(os.ModeNamedPipe|os.ModeSocket|os.ModeDevice|os.ModeCharDevice) != 0 {
				if s.opts.StrictMode {
					if child.Type()&os.ModeSymlink != 0 {
						return ErrUnsafePath
					}
					return ErrSpecial
				}
				continue
			}
			if err := walk(join(current, child.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(clean); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *Service) open(clean string, requireDirectory bool) (int, os.FileInfo, unix.Stat_t, error) {
	if s == nil {
		return -1, nil, unix.Stat_t{}, ErrNotFound
	}
	s.mu.RLock()
	if s.rootFD < 0 {
		s.mu.RUnlock()
		return -1, nil, unix.Stat_t{}, ErrNotFound
	}
	fd, err := unix.Openat(s.rootFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	s.mu.RUnlock()
	if err != nil {
		return -1, nil, unix.Stat_t{}, classifyOpenError(err)
	}
	if clean != "" {
		components := strings.Split(clean, "/")
		for index, component := range components {
			flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
			if index < len(components)-1 || requireDirectory {
				flags |= unix.O_DIRECTORY
			}
			next, openErr := unix.Openat(fd, component, flags, 0)
			_ = unix.Close(fd)
			if openErr != nil {
				return -1, nil, unix.Stat_t{}, classifyOpenError(openErr)
			}
			fd = next
		}
	}
	var st unix.Stat_t
	if fstatErr := unix.Fstat(fd, &st); fstatErr != nil {
		_ = unix.Close(fd)
		return -1, nil, unix.Stat_t{}, classifyOpenError(fstatErr)
	}
	statFD, duplicateErr := unix.Dup(fd)
	if duplicateErr != nil {
		_ = unix.Close(fd)
		return -1, nil, unix.Stat_t{}, classifyOpenError(duplicateErr)
	}
	file := os.NewFile(uintptr(statFD), "guest-entry")
	info, err := file.Stat()
	_ = file.Close()
	if err != nil {
		_ = unix.Close(fd)
		return -1, nil, unix.Stat_t{}, classifyOpenError(err)
	}
	return fd, info, st, nil
}

func readDirBounded(ctx context.Context, file *os.File, maxEntries int) ([]os.DirEntry, error) {
	entries := make([]os.DirEntry, 0)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		batch, err := file.ReadDir(dirReadBatchSize)
		if len(batch) > 0 {
			if len(entries)+len(batch) > maxEntries {
				return nil, ErrBounds
			}
			entries = append(entries, batch...)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, classifyOpenError(err)
		}
	}
	return entries, nil
}

// sameFileStat compares immutable identity and change metadata on an open file
// descriptor, intentionally ignoring atime (which our own read may update).
// Comparing Ctim in addition to Size and Mtim detects same-size overwrites
// even if the writer restores the original mtime, as well as concurrent chmod,
// chown, or hardlink changes while digesting.
func sameFileStat(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev &&
		a.Ino == b.Ino &&
		a.Mode == b.Mode &&
		a.Uid == b.Uid &&
		a.Gid == b.Gid &&
		a.Nlink == b.Nlink &&
		a.Size == b.Size &&
		a.Mtim == b.Mtim &&
		a.Ctim == b.Ctim
}

func digestFD(ctx context.Context, fd int, before unix.Stat_t, maxBytes int64) (string, error) {
	size := before.Size
	if size < 0 || size > maxBytes {
		return "", ErrBounds
	}
	dup, err := unix.Dup(fd)
	if err != nil {
		return "", ErrIO
	}
	file := os.NewFile(uintptr(dup), "guest-file")
	defer file.Close()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", ErrIO
	}
	hash := sha256.New()
	buffer := make([]byte, 32<<10)
	var read int64
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, readErr := file.Read(buffer)
		if n > 0 {
			read += int64(n)
			if read > maxBytes {
				return "", ErrBounds
			}
			_, _ = hash.Write(buffer[:n])
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return "", classifyOpenError(readErr)
		}
	}
	if read != size {
		return "", ErrConcurrentModification
	}
	var after unix.Stat_t
	if statErr := unix.Fstat(int(file.Fd()), &after); statErr != nil {
		return "", classifyOpenError(statErr)
	}
	if !sameFileStat(before, after) {
		return "", ErrConcurrentModification
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

func normalize(value string) (string, error) {
	if len(value) > 4096 || strings.ContainsAny(value, "\x00\\") || strings.HasPrefix(value, "/") {
		return "", ErrUnsafePath
	}
	if value == "" || value == "." {
		return "", nil
	}
	clean := path.Clean(value)
	if clean != value || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", ErrUnsafePath
	}
	for _, component := range strings.Split(clean, "/") {
		if !validName(component) {
			return "", ErrUnsafePath
		}
	}
	return clean, nil
}

func validName(value string) bool {
	return value != "" && value != "." && value != ".." && len(value) <= 255 && !strings.ContainsAny(value, "/\x00\\")
}

func join(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "/" + name
}

func metadataEntry(guestPath string, info os.FileInfo) Entry {
	typeName := "special"
	if info.IsDir() {
		typeName = "directory"
	} else if info.Mode().IsRegular() {
		typeName = "file"
	} else if info.Mode()&os.ModeSymlink != 0 {
		typeName = "symlink"
	}
	revisionSource := strings.Join([]string{guestPath, typeName, info.Mode().String(), strconv.FormatInt(info.Size(), 10), time.Unix(0, info.ModTime().UnixNano()).UTC().Format(time.RFC3339Nano)}, "\x00")
	revision := sha256.Sum256([]byte(revisionSource))
	return Entry{Path: guestPath, Name: path.Base(guestPath), Type: typeName, Mode: uint32(info.Mode().Perm()), SizeBytes: info.Size(), ModifiedAt: info.ModTime().UTC().Format(time.RFC3339Nano), Revision: "sha256:" + hex.EncodeToString(revision[:])}
}

func classifyOpenError(err error) error {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return ErrUnsafePath
	}
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return ErrPermission
	}
	if errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return ErrIO
}
