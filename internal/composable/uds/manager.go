package uds

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// SocketFileName is the fixed socket basename listened on inside each
	// per-slot-generation directory (/run/sandbox-cap/cap.sock).
	SocketFileName = "cap.sock"

	// MaxSocketPathBytes keeps every socket path well below Linux SUN_LEN (108).
	MaxSocketPathBytes = 100
)

var relDirPattern = regexp.MustCompile(`^[0-9a-f]{16}/g[1-9][0-9]{0,18}$`)

// ValidateRelDir ensures relDir matches the strict "<16-hex>/g<gen>" format
// with no path traversal, leading slash, or unexpected components.
func ValidateRelDir(relDir string) error {
	if !relDirPattern.MatchString(relDir) {
		return fmt.Errorf("%w: malformed relative socket dir %q", ErrUntrustedSocketPath, relDir)
	}
	return nil
}

// DirManager creates and cleans up isolated per-slot-generation host UDS
// directories under a verified, non-symlinked host root using kernel-enforced
// os.OpenRoot operations.
type DirManager struct {
	root        string
	workloadUID uint32
	workloadGID uint32
	leafDirPerm os.FileMode
}

// NewDirManager validates socketRoot (clean absolute path <= 64 bytes, no
// symlinked ancestors, owned by current controller UID) and prepares it with
// restrictive permissions.
func NewDirManager(socketRoot string, workloadUser string) (*DirManager, error) {
	if socketRoot == "" || !filepath.IsAbs(socketRoot) || filepath.Clean(socketRoot) != socketRoot || socketRoot == "/" {
		return nil, fmt.Errorf("%w: socket_root must be a clean non-root absolute path", ErrSocketDirectoryInvalid)
	}
	if len(socketRoot) > 64 {
		return nil, fmt.Errorf("%w: socket_root length %d exceeds 64-byte bound", ErrSocketDirectoryInvalid, len(socketRoot))
	}
	uid, gid, err := ParseNumericUser(workloadUser)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSocketDirectoryInvalid, err)
	}

	leafPerm := os.FileMode(0o700)
	if uint32(os.Getuid()) != uid {
		if uint32(os.Getgid()) == gid {
			leafPerm = 0o770
		} else {
			// Root controller (UID 0) chowns leaf dir to workload UID:GID with 0700;
			// non-root controllers with mismatched UID & GID fail closed rather than 0777.
			if os.Getuid() != 0 {
				return nil, fmt.Errorf("%w: controller UID/GID (%d:%d) cannot safely share UDS directory with workload %d:%d without 0777",
					ErrSocketDirectoryInvalid, os.Getuid(), os.Getgid(), uid, gid)
			}
			leafPerm = 0o700
		}
	}

	// Verify existing ancestor prefix contains no symlinks BEFORE creating any directory.
	if err := verifyNoSymlinkExistingAncestors(socketRoot); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(socketRoot, 0o711); err != nil {
		return nil, fmt.Errorf("%w: create socket_root: %v", ErrSocketDirectoryInvalid, err)
	}
	// Verify no symlink exists anywhere in socketRoot or its ancestors, and confirm
	// socketRoot is owned by the current controller UID before adjusting permissions.
	if err := verifyNoSymlinkAncestors(socketRoot); err != nil {
		return nil, err
	}
	if err := verifySocketRootOwner(socketRoot); err != nil {
		return nil, err
	}
	// 0711 allows workload UID traversal into its own owned leaf dir without listing sibling hashes.
	if err := os.Chmod(socketRoot, 0o711); err != nil {
		return nil, fmt.Errorf("%w: chmod socket_root: %v", ErrSocketDirectoryInvalid, err)
	}

	return &DirManager{
		root:        socketRoot,
		workloadUID: uid,
		workloadGID: gid,
		leafDirPerm: leafPerm,
	}, nil
}

// Root returns the validated socket root path.
func (m *DirManager) Root() string { return m.root }

// SlotRelDir computes the deterministic, fixed-length relative socket directory
// "<16-hex>/g<gen>" for (slotID, slotGen). Callers can persist this value
// BEFORE container creation so crash recovery always knows which directory to
// clean up (P1-16).
func SlotRelDir(slotID string, slotGen uint64) (string, error) {
	if slotID == "" || slotGen == 0 {
		return "", fmt.Errorf("%w: slot_id and positive slot_generation are required", ErrUntrustedSocketPath)
	}
	sum := sha256.Sum256([]byte("uds-slot-v1:" + slotID))
	slotDir := hex.EncodeToString(sum[:8]) // 16 hex chars
	genDir := "g" + strconv.FormatUint(slotGen, 10)
	relDir := slotDir + "/" + genDir
	if err := ValidateRelDir(relDir); err != nil {
		return "", err
	}
	return relDir, nil
}

// PrepareSlotDir creates a fresh, isolated per-generation directory
// <socket_root>/<slot_hash_16>/g<gen> without following symlinks.
func (m *DirManager) PrepareSlotDir(slotID string, slotGen uint64) (hostDir string, relDir string, err error) {
	relDir, err = SlotRelDir(slotID, slotGen)
	if err != nil {
		return "", "", err
	}
	parts := strings.SplitN(relDir, "/", 2)
	slotDir, genDir := parts[0], parts[1]
	hostDir = filepath.Join(m.root, slotDir, genDir)
	fullSockPath := filepath.Join(hostDir, SocketFileName)
	if len(fullSockPath) > MaxSocketPathBytes {
		return "", "", fmt.Errorf("%w: socket path exceeds %d bytes", ErrUntrustedSocketPath, MaxSocketPathBytes)
	}

	rootFS, err := os.OpenRoot(m.root)
	if err != nil {
		return "", "", fmt.Errorf("open socket root: %w", err)
	}
	defer rootFS.Close()

	if err := ensureSubdirInRoot(rootFS, slotDir, 0o711); err != nil {
		return "", "", err
	}
	if err := ensureSubdirInRoot(rootFS, relDir, m.leafDirPerm); err != nil {
		return "", "", err
	}
	// Explicitly enforce final permissions (bypassing umask) and ownership when
	// running as root so non-root workload UID:GID can bind cap.sock (P0-11).
	if os.Getuid() == 0 {
		if err := rootFS.Chown(relDir, int(m.workloadUID), int(m.workloadGID)); err != nil {
			return "", "", fmt.Errorf("chown slot socket dir to %d:%d: %w", m.workloadUID, m.workloadGID, err)
		}
	}
	if err := rootFS.Chmod(relDir, m.leafDirPerm); err != nil {
		return "", "", fmt.Errorf("chmod slot socket dir: %w", err)
	}
	return hostDir, relDir, nil
}

// CleanupSlotDir removes the socket file, any nested entries, and the
// per-generation directory strictly within socketRoot without following
// container-planted symlinks (P1-16).
func (m *DirManager) CleanupSlotDir(relDir string) error {
	if m == nil {
		return nil
	}
	if err := ValidateRelDir(relDir); err != nil {
		return err
	}
	rootFS, err := os.OpenRoot(m.root)
	if err != nil {
		return fmt.Errorf("open socket root for cleanup: %w", err)
	}
	defer rootFS.Close()

	if err := removeTreeInRoot(rootFS, relDir, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove slot generation dir: %w", err)
	}
	// Best-effort remove parent <slot_hash> dir if now empty.
	parent := strings.SplitN(relDir, "/", 2)[0]
	_ = rootFS.Remove(parent)
	return nil
}

// ProbeHTTPReady verifies that a Web capability is actively serving HTTP over
// its pinned UDS socket with verified peer UID/GID and PID namespace (P0-11).
func (m *DirManager) ProbeHTTPReady(ctx context.Context, relDir, workloadUser string, containerPID int) error {
	if m == nil {
		return ErrSocketDirectoryInvalid
	}
	uid, gid, err := ParseNumericUser(workloadUser)
	if err != nil {
		return err
	}
	conn, err := SafeDial(ctx, DialTarget{
		SocketRoot:           m.root,
		RelDir:               relDir,
		ExpectedUID:          uid,
		ExpectedGID:          gid,
		ExpectedContainerPID: containerPID,
	})
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/", nil)
	if err != nil {
		return err
	}
	if err := req.Write(conn); err != nil {
		return fmt.Errorf("write readiness probe request: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReaderSize(conn, 8<<10), req)
	if err != nil {
		return fmt.Errorf("read readiness probe response: %w", err)
	}
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	_ = resp.Body.Close()
	// P1-D: Require a healthy HTTP response (2xx or 3xx redirect) from the Web
	// capability; reject 4xx/5xx startup errors (such as 503 initializing).
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("web capability not ready: HTTP status %d", resp.StatusCode)
	}
	return nil
}

func removeTreeInRoot(rootFS *os.Root, rel string, depth int) error {
	if depth > 256 {
		return fmt.Errorf("%w: directory depth exceeded during cleanup", ErrUntrustedSocketPath)
	}
	info, err := rootFS.Lstat(rel)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return rootFS.Remove(rel)
	}
	// Restore owner read/write/exec on container-created directories so a workload
	// calling chmod 0000/0500 inside /run/sandbox-cap cannot wedge cleanup or Recover().
	if info.Mode().Perm()&0o700 != 0o700 {
		_ = rootFS.Chmod(rel, 0o700)
	}
	subRoot, err := rootFS.OpenRoot(rel)
	if err != nil {
		return err
	}
	dirHandle, err := subRoot.Open(".")
	if err != nil {
		_ = subRoot.Close()
		return err
	}
	for {
		names, readErr := dirHandle.Readdirnames(128)
		for _, name := range names {
			if err := removeTreeInRoot(subRoot, name, depth+1); err != nil && !errors.Is(err, os.ErrNotExist) {
				_ = dirHandle.Close()
				_ = subRoot.Close()
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = dirHandle.Close()
			_ = subRoot.Close()
			return readErr
		}
	}
	_ = dirHandle.Close()
	_ = subRoot.Close()
	return rootFS.Remove(rel)
}

func ensureSubdirInRoot(rootFS *os.Root, rel string, perm os.FileMode) error {
	info, err := rootFS.Lstat(rel)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("%w: %q is not a real directory", ErrUntrustedSocketPath, rel)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat socket subdir %q: %w", rel, err)
	}
	if err := rootFS.Mkdir(rel, perm); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("mkdir socket subdir %q: %w", rel, err)
	}
	// Re-verify post-creation to prevent symlink race.
	info, err = rootFS.Lstat(rel)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: post-mkdir verification failed for %q", ErrUntrustedSocketPath, rel)
	}
	return nil
}

func verifyNoSymlinkExistingAncestors(absPath string) error {
	cur := filepath.Clean(absPath)
	for {
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			parent := filepath.Dir(cur)
			if parent == cur {
				return fmt.Errorf("%w: ancestor %q does not exist", ErrSocketDirectoryInvalid, cur)
			}
			cur = parent
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: lstat %q: %v", ErrSocketDirectoryInvalid, cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: ancestor %q must not be a symlink", ErrSocketDirectoryInvalid, cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %q is not a directory", ErrSocketDirectoryInvalid, cur)
		}
		return verifyNoSymlinkAncestors(cur)
	}
}

func verifyNoSymlinkAncestors(absPath string) error {
	// Resolve known OS-level canonical root prefixes (e.g., /var -> /private/var on macOS)
	// only when not on Linux, while strictly forbidding symlinks in Linux production paths.
	cur := filepath.Clean(absPath)
	for {
		info, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("%w: lstat %q: %v", ErrSocketDirectoryInvalid, cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: ancestor %q must not be a symlink", ErrSocketDirectoryInvalid, cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %q is not a directory", ErrSocketDirectoryInvalid, cur)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

// ParseNumericUser parses a non-root numeric "uid:gid" string.
func ParseNumericUser(user string) (uint32, uint32, error) {
	parts := strings.Split(user, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("user %q must be numeric uid:gid", user)
	}
	uid, err1 := strconv.ParseUint(parts[0], 10, 32)
	gid, err2 := strconv.ParseUint(parts[1], 10, 32)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 || uid > 2147483647 || gid > 2147483647 {
		return 0, 0, fmt.Errorf("user %q must specify non-root numeric uid:gid", user)
	}
	return uint32(uid), uint32(gid), nil
}
