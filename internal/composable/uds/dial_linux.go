//go:build linux

package uds

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// DialTarget specifies the server-authoritative UDS endpoint and expected
// kernel peer identity for one active Composable capability slot.
type DialTarget struct {
	SocketRoot           string
	RelDir               string
	ExpectedUID          uint32
	ExpectedGID          uint32
	ExpectedContainerPID int
}

// SafeDial connects to a slot's Unix Domain Socket without following symlinks,
// verifying socket inode type & owner UID via openat(O_PATH|O_NOFOLLOW)+fstat,
// connecting via the pinned descriptor, and verifying SO_PEERCRED UID/GID and
// container PID namespace equality before returning the connection (P0-04).
func SafeDial(ctx context.Context, target DialTarget) (*net.UnixConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateRelDir(target.RelDir); err != nil {
		return nil, err
	}
	if target.ExpectedUID == 0 || target.ExpectedGID == 0 {
		return nil, fmt.Errorf("%w: refusing root expected peer identity", ErrUntrustedSocketPeer)
	}
	if target.ExpectedContainerPID <= 0 {
		return nil, fmt.Errorf("%w: expected positive container PID for PID namespace verification", ErrUntrustedSocketPeer)
	}
	if err := verifyNoSymlinkAncestors(target.SocketRoot); err != nil {
		return nil, err
	}

	rootFD, err := unix.Open(target.SocketRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open socket root: %w", err)
	}
	defer unix.Close(rootFD)

	parts := strings.SplitN(target.RelDir, "/", 2)
	slotFD, err := unix.Openat(rootFD, parts[0], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open slot dir: %v", ErrUntrustedSocketPath, err)
	}
	defer unix.Close(slotFD)

	genFD, err := unix.Openat(slotFD, parts[1], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open generation dir: %v", ErrUntrustedSocketPath, err)
	}
	defer unix.Close(genFD)

	// Pin the socket inode via O_PATH|O_NOFOLLOW so container-planted symlinks
	// or path swaps cannot escape the generation directory.
	sockPathFD, err := unix.Openat(genFD, SocketFileName, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open socket entry: %v", ErrUntrustedSocketPath, err)
	}
	defer unix.Close(sockPathFD)

	var st unix.Stat_t
	if err := unix.Fstat(sockPathFD, &st); err != nil {
		return nil, fmt.Errorf("%w: fstat socket entry: %v", ErrUntrustedSocketPath, err)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFSOCK {
		return nil, fmt.Errorf("%w: entry is not a unix domain socket", ErrUntrustedSocketPath)
	}
	if st.Uid != target.ExpectedUID {
		return nil, fmt.Errorf("%w: socket owner uid=%d does not match expected %d", ErrUntrustedSocketPeer, st.Uid, target.ExpectedUID)
	}

	// Dial via the pinned /proc/self/fd/<sockPathFD> path so Linux resolves the
	// exact validated inode without re-traversing the container-writable dir.
	dialPath := "/proc/self/fd/" + strconv.Itoa(sockPathFD)
	var d net.Dialer
	if deadline, ok := ctx.Deadline(); ok {
		d.Deadline = deadline
	} else {
		d.Timeout = 5 * time.Second
	}
	rawConn, err := d.DialContext(ctx, "unix", dialPath)
	if err != nil {
		return nil, fmt.Errorf("dial pinned slot UDS: %w", err)
	}
	unixConn, ok := rawConn.(*net.UnixConn)
	if !ok {
		_ = rawConn.Close()
		return nil, fmt.Errorf("%w: unexpected connection type", ErrUntrustedSocketPeer)
	}

	if err := verifyPeerCredentials(unixConn, target.ExpectedUID, target.ExpectedGID, target.ExpectedContainerPID); err != nil {
		_ = unixConn.Close()
		return nil, err
	}
	return unixConn, nil
}

func verifyPeerCredentials(conn *net.UnixConn, expectedUID, expectedGID uint32, expectedContainerPID int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("%w: syscall conn: %v", ErrUntrustedSocketPeer, err)
	}
	var (
		ucred    *unix.Ucred
		ucredErr error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, ucredErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("%w: control fd: %v", ErrUntrustedSocketPeer, err)
	}
	if ucredErr != nil || ucred == nil {
		return fmt.Errorf("%w: SO_PEERCRED unavailable: %v", ErrUntrustedSocketPeer, ucredErr)
	}
	if ucred.Uid != expectedUID || ucred.Gid != expectedGID {
		return fmt.Errorf("%w: peer uid:gid=%d:%d != expected %d:%d", ErrUntrustedSocketPeer, ucred.Uid, ucred.Gid, expectedUID, expectedGID)
	}
	if ucred.Pid <= 0 {
		return fmt.Errorf("%w: peer pid invalid (%d)", ErrUntrustedSocketPeer, ucred.Pid)
	}
	if expectedContainerPID > 0 {
		containerNSBefore, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", expectedContainerPID))
		if err != nil {
			return fmt.Errorf("%w: read container pid namespace: %v", ErrUntrustedSocketPeer, err)
		}
		peerNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", ucred.Pid))
		if err != nil {
			return fmt.Errorf("%w: read peer pid namespace: %v", ErrUntrustedSocketPeer, err)
		}
		containerNSAfter, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", expectedContainerPID))
		if err != nil || containerNSBefore == "" || containerNSBefore != containerNSAfter {
			return fmt.Errorf("%w: container pid namespace changed or disappeared during verification", ErrUntrustedSocketPeer)
		}
		if peerNS == "" || peerNS != containerNSBefore {
			return fmt.Errorf("%w: peer pid namespace %q != container pid namespace %q", ErrUntrustedSocketPeer, peerNS, containerNSBefore)
		}
	}
	return nil
}
