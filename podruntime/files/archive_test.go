package files

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func buildTestTar(t *testing.T, entries []struct {
	name     string
	typeflag byte
	mode     int64
	body     string
	linkname string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			if tf == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
		}
		if tf != tar.TypeReg && tf != tar.TypeRegA {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader(%s): %v", e.name, err)
		}
		if tf == tar.TypeReg || tf == tar.TypeRegA {
			if _, err := io.WriteString(tw, e.body); err != nil {
				t.Fatalf("Write(%s): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tw.Close: %v", err)
	}
	return buf.Bytes()
}

func TestStoreDeleteWithOptionsRegularOnlyAndIgnoreMissing(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	st, err := NewStore(root, 4<<20)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	if _, _, err := st.WriteAtomic(ctx, "dir/file.txt", nil, false, "", bytes.NewReader([]byte("ok"))); err != nil {
		t.Fatalf("WriteAtomic: %v", err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "sym")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	// RegularOnly rejects directory with ErrIsDirectory (EISDIR parity).
	if _, err := st.DeleteWithOptions("dir", DeleteOptions{RegularOnly: true}); !errors.Is(err, ErrIsDirectory) {
		t.Fatalf("expected ErrIsDirectory on regular-only dir delete, got %v", err)
	}

	// ReadRange and WriteAtomic also report ErrIsDirectory on a directory.
	if _, err := st.ReadRange("dir", false, 0, -1); !errors.Is(err, ErrIsDirectory) {
		t.Fatalf("expected ErrIsDirectory on ReadRange(dir), got %v", err)
	}
	if _, _, err := st.WriteAtomic(ctx, "dir", nil, false, "", bytes.NewReader([]byte("x"))); !errors.Is(err, ErrIsDirectory) {
		t.Fatalf("expected ErrIsDirectory on WriteAtomic(dir), got %v", err)
	}

	// IgnoreMissing returns (false, nil) for missing file or missing parent.
	if deleted, err := st.DeleteWithOptions("nope/missing.txt", DeleteOptions{RegularOnly: true, IgnoreMissing: true}); err != nil || deleted {
		t.Fatalf("IgnoreMissing missing path = (%v, %v), want (false, nil)", deleted, err)
	}
	if _, err := st.DeleteWithOptions("nope/missing.txt", DeleteOptions{RegularOnly: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound without IgnoreMissing, got %v", err)
	}

	// Symlink STILL fails closed even when IgnoreMissing=true!
	if _, err := st.DeleteWithOptions("sym", DeleteOptions{RegularOnly: true, IgnoreMissing: true}); !errors.Is(err, ErrSymlink) || !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrSymlink/ErrUnsafePath for symlink even with IgnoreMissing, got %v", err)
	}

	// Deleting regular file succeeds with (true, nil).
	if deleted, err := st.DeleteWithOptions("dir/file.txt", DeleteOptions{RegularOnly: true}); err != nil || !deleted {
		t.Fatalf("DeleteWithOptions(dir/file.txt) = (%v, %v), want (true, nil)", deleted, err)
	}
}

func TestStoreExtractAndPackArchiveReplaceReadOnlyAndSecurity(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	st, err := NewStore(root, 4<<20)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// 1. Extract read-only projected archive with atomic replace=["public"].
	tarV1 := buildTestTar(t, []struct {
		name     string
		typeflag byte
		mode     int64
		body     string
		linkname string
	}{
		{name: "public/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "public/skill-a/SKILL.md", body: "v1-a"},
		{name: "public/skill-b/SKILL.md", body: "v1-b"},
		{name: "extra/note.txt", body: "keep-me"},
	})
	res1, err := st.ExtractArchive(ctx, ArchiveExtractOptions{
		Replace:  []string{"public"},
		ReadOnly: true,
	}, bytes.NewReader(tarV1))
	if err != nil {
		t.Fatalf("ExtractArchive v1: %v", err)
	}
	if res1.FilesExtracted != 3 || res1.BytesExtracted != 15 || len(res1.Replaced) != 1 || res1.Replaced[0] != "public" {
		t.Fatalf("unexpected v1 extract result: %+v", res1)
	}

	// Verify read-only modes (0555 dir, 0444 file).
	pubInfo, err := os.Stat(filepath.Join(root, "public"))
	if err != nil || pubInfo.Mode().Perm() != 0o555 {
		t.Fatalf("public perm = %o (err=%v), want 0555", pubInfo.Mode().Perm(), err)
	}
	fileInfo, err := os.Stat(filepath.Join(root, "public/skill-a/SKILL.md"))
	if err != nil || fileInfo.Mode().Perm() != 0o444 {
		t.Fatalf("SKILL.md perm = %o (err=%v), want 0444", fileInfo.Mode().Perm(), err)
	}

	// 2. Second atomic replace=["public"] over prior read-only 0555/0444 tree
	//    must succeed, removing skill-b while keeping extra/note.txt untouched!
	tarV2 := buildTestTar(t, []struct {
		name     string
		typeflag byte
		mode     int64
		body     string
		linkname string
	}{
		{name: "public/skill-a/SKILL.md", body: "v2-a-updated"},
	})
	res2, err := st.ExtractArchive(ctx, ArchiveExtractOptions{
		Replace:  []string{"public"},
		ReadOnly: true,
	}, bytes.NewReader(tarV2))
	if err != nil {
		t.Fatalf("ExtractArchive v2 over prior-RO: %v", err)
	}
	if res2.FilesExtracted != 1 {
		t.Fatalf("unexpected v2 extract result: %+v", res2)
	}
	if _, err := os.Stat(filepath.Join(root, "public/skill-b/SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected replaced skill-b to be deleted, err=%v", err)
	}
	gotA, err := os.ReadFile(filepath.Join(root, "public/skill-a/SKILL.md"))
	if err != nil || string(gotA) != "v2-a-updated" {
		t.Fatalf("got skill-a = (%q, %v)", string(gotA), err)
	}
	gotExtra, err := os.ReadFile(filepath.Join(root, "extra/note.txt"))
	if err != nil || string(gotExtra) != "keep-me" {
		t.Fatalf("expected extra/note.txt preserved, got (%q, %v)", string(gotExtra), err)
	}

	// 3. Reject symlink, hardlink, traversal, and reserved staging entries.
	badTars := [][]byte{
		buildTestTar(t, []struct {
			name     string
			typeflag byte
			mode     int64
			body     string
			linkname string
		}{{name: "badlink", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}}),
		buildTestTar(t, []struct {
			name     string
			typeflag byte
			mode     int64
			body     string
			linkname string
		}{{name: "../escape.txt", body: "evil"}}),
		buildTestTar(t, []struct {
			name     string
			typeflag byte
			mode     int64
			body     string
			linkname string
		}{{name: ".sbxstage.fake/a.txt", body: "evil"}}),
	}
	for i, bad := range badTars {
		if _, err := st.ExtractArchive(ctx, ArchiveExtractOptions{}, bytes.NewReader(bad)); !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("badTar[%d]: expected ErrInvalidArchive, got %v", i, err)
		}
	}

	// 4. Reject symlink target in replace= BEFORE mutating anything.
	if err := os.Symlink("/tmp", filepath.Join(root, "linkcat")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := st.ExtractArchive(ctx, ArchiveExtractOptions{Replace: []string{"linkcat"}}, bytes.NewReader(tarV2)); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink on symlink replace target, got %v", err)
	}

	// 5. PackArchive skips symlinks, hardlinks, and staging dirs, and strips ownership.
	if err := os.MkdirAll(filepath.Join(root, ".sbxstage.leftover"), 0o700); err != nil {
		t.Fatalf("mkdir staging: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, ".sbxstage.leftover", "hidden.txt"), []byte("skip"), 0o600); err != nil {
		t.Fatalf("write staging: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "reg.txt"), []byte("packed-data"), 0o644); err != nil {
		t.Fatalf("write reg.txt: %v", err)
	}
	if err := os.Link(filepath.Join(root, "reg.txt"), filepath.Join(root, "hardlink.txt")); err != nil {
		t.Fatalf("Link: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "clean.txt"), []byte("clean-only"), 0o644); err != nil {
		t.Fatalf("write clean.txt: %v", err)
	}

	var packed bytes.Buffer
	pRes, err := st.PackArchive(ctx, ArchivePackOptions{}, &packed)
	if err != nil {
		t.Fatalf("PackArchive: %v", err)
	}
	if pRes.FilesPacked == 0 {
		t.Fatalf("expected packed files > 0, got %+v", pRes)
	}

	tr := tar.NewReader(&packed)
	packedFiles := make(map[string]string)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read packed tar: %v", err)
		}
		if hdr.Uid != 0 || hdr.Gid != 0 || hdr.Uname != "" || hdr.Gname != "" {
			t.Fatalf("expected zeroed ownership on %s, got %+v", hdr.Name, hdr)
		}
		if hdr.Typeflag == tar.TypeReg {
			raw, _ := io.ReadAll(tr)
			packedFiles[hdr.Name] = string(raw)
		}
	}
	if packedFiles["clean.txt"] != "clean-only" || packedFiles["public/skill-a/SKILL.md"] != "v2-a-updated" {
		t.Fatalf("missing expected packed files: %+v", packedFiles)
	}
	for _, forbidden := range []string{"linkcat", "reg.txt", "hardlink.txt", ".sbxstage.leftover/hidden.txt"} {
		if _, exists := packedFiles[forbidden]; exists {
			t.Fatalf("PackArchive should have skipped %q, got %+v", forbidden, packedFiles)
		}
	}

	// Single-file PackArchive works on clean.txt and rejects symlink root.
	var singleBuf bytes.Buffer
	sRes, err := st.PackArchive(ctx, ArchivePackOptions{PathRel: "clean.txt"}, &singleBuf)
	if err != nil || sRes.FilesPacked != 1 || sRes.BytesPacked != int64(len("clean-only")) {
		t.Fatalf("PackArchive(clean.txt) = (%+v, %v)", sRes, err)
	}
	if _, err := st.PackArchive(ctx, ArchivePackOptions{PathRel: "linkcat"}, io.Discard); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink packing symlink path, got %v", err)
	}

	// Ensure TempDir cleanup can remove read-only 0555/0444 dirs on macOS/Linux.
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
}
