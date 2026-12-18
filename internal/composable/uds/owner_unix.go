//go:build unix

package uds

import (
	"fmt"
	"os"
	"syscall"
)

func verifySocketRootOwner(absPath string) error {
	info, err := os.Lstat(absPath)
	if err != nil {
		return fmt.Errorf("%w: lstat %q: %v", ErrSocketDirectoryInvalid, absPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: %q must be a real directory", ErrSocketDirectoryInvalid, absPath)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot inspect owner of %q", ErrSocketDirectoryInvalid, absPath)
	}
	if st.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("%w: socket_root %q owner uid=%d does not match controller uid=%d", ErrSocketDirectoryInvalid, absPath, st.Uid, os.Getuid())
	}
	return nil
}
