//go:build unix

package secretfile

import (
	"errors"
	"os"
	"syscall"
)

func openPrivateNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func verifyPrivateFileOwner(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot verify private file owner")
	}
	if st.Uid != uint32(os.Getuid()) {
		return errors.New("private file owner mismatch")
	}
	return nil
}
