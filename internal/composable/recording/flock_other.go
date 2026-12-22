//go:build !darwin && !linux

package recording

import (
	"errors"
	"os"
)

func acquireStoreLock(string) (*os.File, error) {
	return nil, errors.New("recording local store locking is unsupported on this OS")
}

func releaseStoreLock(*os.File) error { return nil }
