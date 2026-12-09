//go:build darwin || linux

package phase6rolecandidate

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateProfileOriginalRejectsSameByteReplacement(t *testing.T) {
	directory := candidateTestDirectory(t)
	path := filepath.Join(directory, "profile.json")
	payload := []byte(`{"profile":"fixture"}`)
	candidateTestWrite(t, path, payload)
	if err := ReviewPrivateProfileOriginal(t.Context(), path, func(document []byte) error {
		if !bytes.Equal(document, payload) {
			t.Fatal("read returned different profile bytes")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := ReviewPrivateProfileOriginal(t.Context(), path, func([]byte) error {
		if err := os.Rename(path, path+".original"); err != nil {
			t.Fatal(err)
		}
		candidateTestWrite(t, path, payload)
		return nil
	}); err == nil {
		t.Fatal("same bytes at a different inode were accepted")
	}
	if err := os.Link(path, filepath.Join(directory, "alias.json")); err != nil {
		t.Fatal(err)
	}
	if err := ReviewPrivateProfileOriginal(t.Context(), path, func([]byte) error {
		t.Fatal("hard-linked original advanced to review")
		return nil
	}); err == nil {
		t.Fatal("hard-linked original was accepted")
	}
}
