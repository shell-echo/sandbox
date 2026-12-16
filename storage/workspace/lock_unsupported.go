//go:build !darwin && !linux

package workspace

import (
	"errors"
	"os"
)

func acquireFileLock(string) (*os.File, error) {
	return nil, errors.New("workspace binding registry locking is supported only on Darwin and Linux")
}

func releaseFileLock(file *os.File) error {
	return file.Close()
}
