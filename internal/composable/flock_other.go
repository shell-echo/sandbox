//go:build !darwin && !linux

package composable

import (
	"errors"
	"os"
)

func acquireStoreLock(string) (*os.File, error) {
	return nil, errors.New("composable file store locking is unsupported on this OS")
}

func releaseStoreLock(*os.File) error { return nil }
