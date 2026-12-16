//go:build !darwin && !linux

package snapshot

import "io/fs"

type inodeKey struct{}

func checkHardlink(fs.FileInfo, map[inodeKey]struct{}) bool {
	return false
}
