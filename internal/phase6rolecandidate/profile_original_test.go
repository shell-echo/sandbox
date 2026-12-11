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
	inputs := []PrivateOriginal{{Path: path, MaxBytes: 4 << 20}}
	payload := []byte(`{"profile":"fixture"}`)
	candidateTestWrite(t, path, payload)
	if err := ReviewPrivateOriginals(t.Context(), inputs, func(documents [][]byte) error {
		if !bytes.Equal(documents[0], payload) {
			t.Fatal("read returned different profile bytes")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := ReviewPrivateOriginals(t.Context(), inputs, func([][]byte) error {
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
	if err := ReviewPrivateOriginals(t.Context(), inputs, func([][]byte) error {
		t.Fatal("hard-linked original advanced to review")
		return nil
	}); err == nil {
		t.Fatal("hard-linked original was accepted")
	}
}

func TestPrivateOriginalsHoldEveryProfileAndStorageInput(t *testing.T) {
	names := []string{"profile.json", "source-intent.json", "backend.json"}
	for changed, name := range names {
		t.Run(name, func(t *testing.T) {
			directory := candidateTestDirectory(t)
			inputs := make([]PrivateOriginal, 0, len(names))
			for _, name := range names {
				parent := filepath.Join(directory, name+"-input")
				if err := os.Mkdir(parent, 0o700); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(parent, name)
				candidateTestWrite(t, path, []byte(name))
				inputs = append(inputs, PrivateOriginal{Path: path, MaxBytes: 64})
			}
			checked := false
			err := ReviewPrivateOriginals(t.Context(), inputs, func(documents [][]byte) error {
				for index, document := range documents {
					if string(document) != names[index] {
						t.Fatal("received originals out of order")
					}
				}
				checked = true
				path := inputs[changed].Path
				if err := os.Rename(path, path+".prior"); err != nil {
					t.Fatal(err)
				}
				candidateTestWrite(t, path, documents[changed])
				return nil
			})
			if !checked || err == nil {
				t.Fatal("did not detect replacement during three-original review")
			}
		})
	}
}
