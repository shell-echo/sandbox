//go:build darwin || linux

package snapshot

import (
	"io/fs"
	"syscall"
)

type inodeKey struct {
	dev uint64
	ino uint64
}

func checkHardlink(info fs.FileInfo, seen map[inodeKey]struct{}) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if st.Nlink > 1 {
		return true
	}
	key := inodeKey{dev: uint64(st.Dev), ino: uint64(st.Ino)}
	if _, dup := seen[key]; dup {
		return true
	}
	seen[key] = struct{}{}
	return false
}
