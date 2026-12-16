package snapshot_test

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
)

func TestArchiveAndRestoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "workspace", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "workspace", "hello.txt"), []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "workspace", "sub", "data.bin"), []byte{0, 1, 2, 3, 4}, 0o750); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	aStats, err := snapshot.Archive(ctx, src, &buf, snapshot.Limits{})
	if err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if aStats.EntryCount != 4 || aStats.ExpandedBytes != 16 || aStats.ArchiveBytes != int64(buf.Len()) {
		t.Fatalf("unexpected ArchiveStats: %+v", aStats)
	}

	dst := t.TempDir()
	rStats, err := snapshot.Restore(ctx, bytes.NewReader(buf.Bytes()), dst, snapshot.Limits{})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if rStats.EntryCount != 4 || rStats.ExpandedBytes != 16 {
		t.Fatalf("unexpected RestoreStats: %+v", rStats)
	}

	got, err := os.ReadFile(filepath.Join(dst, "workspace", "hello.txt"))
	if err != nil || string(got) != "hello world" {
		t.Fatalf("restored hello.txt = (%q, %v)", string(got), err)
	}
}

func TestReadOnlyPermissionsPreservedAndGroupWorldWriteStripped(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	roDir := filepath.Join(src, "rodir")
	if err := os.MkdirAll(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	roFile := filepath.Join(roDir, "secret.txt")
	if err := os.WriteFile(roFile, []byte("readonly"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roFile, 0o400); err != nil {
		t.Fatal(err)
	}
	wideFile := filepath.Join(src, "wide.txt")
	if err := os.WriteFile(wideFile, []byte("wide"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wideFile, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(roDir, 0o700)
		_ = os.Chmod(roFile, 0o600)
	})

	var buf bytes.Buffer
	if _, err := snapshot.Archive(ctx, src, &buf, snapshot.Limits{}); err != nil {
		t.Fatalf("Archive read-only tree: %v", err)
	}

	dst := t.TempDir()
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(dst, "rodir"), 0o700)
		_ = os.Chmod(filepath.Join(dst, "rodir", "secret.txt"), 0o600)
	})
	if _, err := snapshot.Restore(ctx, bytes.NewReader(buf.Bytes()), dst, snapshot.Limits{}); err != nil {
		t.Fatalf("Restore read-only tree: %v", err)
	}

	roDirInfo, err := os.Stat(filepath.Join(dst, "rodir"))
	if err != nil {
		t.Fatal(err)
	}
	if roDirInfo.Mode().Perm() != 0o500 {
		t.Fatalf("restored rodir mode = %o, want 0500", roDirInfo.Mode().Perm())
	}
	roFileInfo, err := os.Stat(filepath.Join(dst, "rodir", "secret.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if roFileInfo.Mode().Perm() != 0o400 {
		t.Fatalf("restored roFile mode = %o, want 0400", roFileInfo.Mode().Perm())
	}
	wideInfo, err := os.Stat(filepath.Join(dst, "wide.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if wideInfo.Mode().Perm()&0o022 != 0 {
		t.Fatalf("restored wideFile retained group/world write bits: %o", wideInfo.Mode().Perm())
	}
}

func TestImplicitParentDirectoriesCountedAgainstMaxEntries(t *testing.T) {
	ctx := context.Background()
	raw := makeRawTar(t, []struct {
		hdr  tar.Header
		body []byte
	}{
		{hdr: tar.Header{Name: "a/b/c/file.txt", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("ok")},
	})
	// a, a/b, a/b/c (3 implicit dirs) + file.txt (1 file) = 4 entries total.
	if _, err := snapshot.Restore(ctx, bytes.NewReader(raw), t.TempDir(), snapshot.Limits{MaxEntries: 3}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("Restore implicit parents err = %v, want ErrLimitExceeded", err)
	}
	stats, err := snapshot.Restore(ctx, bytes.NewReader(raw), t.TempDir(), snapshot.Limits{MaxEntries: 4})
	if err != nil || stats.EntryCount != 4 {
		t.Fatalf("Restore implicit parents within budget = (%+v, %v), want 4 entries", stats, err)
	}
}

func TestArchiveRejectsSymlinkHardlinkAndLimits(t *testing.T) {
	ctx := context.Background()

	// Symlink rejected.
	symDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(symDir, "a.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(symDir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshot.Archive(ctx, symDir, &bytes.Buffer{}, snapshot.Limits{}); !errors.Is(err, snapshot.ErrUnsupportedEntry) {
		t.Fatalf("Archive symlink err = %v, want ErrUnsupportedEntry", err)
	}

	// Hardlink rejected.
	hlDir := t.TempDir()
	orig := filepath.Join(hlDir, "orig.txt")
	if err := os.WriteFile(orig, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, filepath.Join(hlDir, "hard.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshot.Archive(ctx, hlDir, &bytes.Buffer{}, snapshot.Limits{}); !errors.Is(err, snapshot.ErrUnsupportedEntry) {
		t.Fatalf("Archive hardlink err = %v, want ErrUnsupportedEntry", err)
	}

	// File size / expanded / archive / entry / depth limits.
	limDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(limDir, "d1", "d2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(limDir, "d1", "d2", "big.bin"), bytes.Repeat([]byte("a"), 256), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshot.Archive(ctx, limDir, &bytes.Buffer{}, snapshot.Limits{MaxFileBytes: 100}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("MaxFileBytes err = %v, want ErrLimitExceeded", err)
	}
	if _, err := snapshot.Archive(ctx, limDir, &bytes.Buffer{}, snapshot.Limits{MaxExpandedBytes: 100}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("MaxExpandedBytes err = %v, want ErrLimitExceeded", err)
	}
	if _, err := snapshot.Archive(ctx, limDir, &bytes.Buffer{}, snapshot.Limits{MaxEntries: 2}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("MaxEntries err = %v, want ErrLimitExceeded", err)
	}
	if _, err := snapshot.Archive(ctx, limDir, &bytes.Buffer{}, snapshot.Limits{MaxPathDepth: 2}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("MaxPathDepth err = %v, want ErrLimitExceeded", err)
	}
	if _, err := snapshot.Archive(ctx, limDir, &bytes.Buffer{}, snapshot.Limits{MaxArchiveBytes: 512}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("MaxArchiveBytes err = %v, want ErrLimitExceeded", err)
	}
}

func makeRawTar(t *testing.T, entries []struct {
	hdr  tar.Header
	body []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRestoreRejectsMaliciousArchives(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		raw     []byte
		limits  snapshot.Limits
		wantErr error
	}{
		{
			name: "absolute path",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{{hdr: tar.Header{Name: "/etc/passwd", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("x")}}),
			wantErr: snapshot.ErrUnsafeArchive,
		},
		{
			name: "path traversal",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{{hdr: tar.Header{Name: "../escape.txt", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("x")}}),
			wantErr: snapshot.ErrUnsafeArchive,
		},
		{
			name: "nested traversal",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{{hdr: tar.Header{Name: "a/../../escape.txt", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("x")}}),
			wantErr: snapshot.ErrUnsafeArchive,
		},
		{
			name: "symlink entry",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{{hdr: tar.Header{Name: "link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink}}}),
			wantErr: snapshot.ErrUnsupportedEntry,
		},
		{
			name: "hardlink entry",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{{hdr: tar.Header{Name: "hl", Linkname: "a.txt", Typeflag: tar.TypeLink}}}),
			wantErr: snapshot.ErrUnsupportedEntry,
		},
		{
			name: "fifo entry",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{{hdr: tar.Header{Name: "pipe", Typeflag: tar.TypeFifo}}}),
			wantErr: snapshot.ErrUnsupportedEntry,
		},
		{
			name: "duplicate file",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{
				{hdr: tar.Header{Name: "dup.txt", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("1")},
				{hdr: tar.Header{Name: "dup.txt", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("2")},
			}),
			wantErr: snapshot.ErrUnsafeArchive,
		},
		{
			name: "file and dir conflict",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{
				{hdr: tar.Header{Name: "node", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("1")},
				{hdr: tar.Header{Name: "node/child.txt", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("2")},
			}),
			wantErr: snapshot.ErrUnsafeArchive,
		},
		{
			name: "unsupported PAX xattr record",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{
				{hdr: tar.Header{
					Name:       "x.txt",
					Mode:       0o644,
					Typeflag:   tar.TypeReg,
					Format:     tar.FormatPAX,
					PAXRecords: map[string]string{"SCHILY.xattr.security.capability": "bad"},
				}, body: []byte("x")},
			}),
			wantErr: snapshot.ErrUnsupportedEntry,
		},
		{
			name: "exceeds max expanded bytes",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{
				{hdr: tar.Header{Name: "a.bin", Mode: 0o644, Typeflag: tar.TypeReg}, body: bytes.Repeat([]byte("a"), 80)},
				{hdr: tar.Header{Name: "b.bin", Mode: 0o644, Typeflag: tar.TypeReg}, body: bytes.Repeat([]byte("b"), 80)},
			}),
			limits:  snapshot.Limits{MaxExpandedBytes: 100},
			wantErr: snapshot.ErrLimitExceeded,
		},
		{
			name: "exceeds max entries",
			raw: makeRawTar(t, []struct {
				hdr  tar.Header
				body []byte
			}{
				{hdr: tar.Header{Name: "1.txt", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("1")},
				{hdr: tar.Header{Name: "2.txt", Mode: 0o644, Typeflag: tar.TypeReg}, body: []byte("2")},
			}),
			limits:  snapshot.Limits{MaxEntries: 1},
			wantErr: snapshot.ErrLimitExceeded,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			if _, err := snapshot.Restore(ctx, bytes.NewReader(tc.raw), dst, tc.limits); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Restore(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}
