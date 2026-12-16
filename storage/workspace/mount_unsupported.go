//go:build !darwin && !linux

package workspace

import "errors"

// IsMountPoint fails closed on unsupported operating systems.
func IsMountPoint(string) (bool, error) {
	return false, errors.New("mount point verification is only supported on Linux and Darwin")
}
