//go:build !darwin && !linux

package workspace

import "os"

func VerifyWorkloadDirectoryAccess(string) (os.FileMode, error) {
	return 0o750, nil
}
