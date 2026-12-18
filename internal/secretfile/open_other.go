//go:build !unix

package secretfile

import "os"

func openPrivateNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}

func verifyPrivateFileOwner(os.FileInfo) error {
	return nil
}
