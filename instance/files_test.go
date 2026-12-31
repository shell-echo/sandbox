package instance_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
)

func buildTarBytes(t *testing.T, fn func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestValidateFileTransferPath(t *testing.T) {
	validFiles := []string{
		"/mnt/user-data/hello.txt",
		"/mnt/user-data/workspace/sub/file.bin",
		"/mnt/projected/bundles/readme.md",
		"/mnt/projected/.meta/custom.txt",
	}
	for _, p := range validFiles {
		got, err := instance.ValidateFileTransferPath(p, false)
		if err != nil || got != p {
			t.Fatalf("ValidateFileTransferPath(%q, false) = (%q, %v)", p, got, err)
		}
	}
	for _, root := range []string{"/mnt/user-data", "/mnt/projected"} {
		if _, err := instance.ValidateFileTransferPath(root, false); !errors.Is(err, instance.ErrFilePathInvalid) {
			t.Fatalf("expected root %q rejected for single-file path, got %v", root, err)
		}
		got, err := instance.ValidateFileTransferPath(root, true)
		if err != nil || got != root {
			t.Fatalf("expected root %q allowed for archive path, got (%q, %v)", root, got, err)
		}
	}

	invalid := []string{
		"",
		"mnt/user-data/a.txt",
		"/etc/passwd",
		"/tmp/a.txt",
		"/mnt/user-data2/a.txt",
		"/mnt/projected-other/a.txt",
		"/mnt/user-data/../etc/passwd",
		"/mnt/user-data/a/../b",
		"/mnt/user-data/bad\x00name",
		"/mnt/user-data/bad\nname",
		"/mnt/user-data/bad\rname",
		"/mnt/user-data/dir/",
		"/mnt/user-data/" + strings.Repeat("a", instance.MaxArchivePathBytes),
	}
	for _, p := range invalid {
		if _, err := instance.ValidateFileTransferPath(p, false); !errors.Is(err, instance.ErrFilePathInvalid) {
			t.Fatalf("expected invalid path %q to return ErrFilePathInvalid, got %v", p, err)
		}
	}
}

func TestValidateReplaceSubdirsAndFileMode(t *testing.T) {
	got, err := instance.ParseReplaceCSV("public,custom,legacy,integrations,custom")
	if err != nil {
		t.Fatalf("ParseReplaceCSV valid: %v", err)
	}
	want := []string{"public", "custom", "legacy", "integrations"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ParseReplaceCSV = %v, want %v", got, want)
	}

	for _, bad := range []string{
		".",
		"..",
		".hidden",
		"a/b",
		"public,,custom",
		"bad space",
		"bad;cmd",
		strings.Repeat("a", 65),
		strings.Repeat("a,", 17) + "b",
	} {
		if _, err := instance.ParseReplaceCSV(bad); !errors.Is(err, instance.ErrFilePathInvalid) {
			t.Fatalf("ParseReplaceCSV(%q) = %v, want ErrFilePathInvalid", bad, err)
		}
	}

	if m, err := instance.ParseFileMode(""); err != nil || m != 0o644 {
		t.Fatalf("ParseFileMode empty = (%o, %v)", m, err)
	}
	if m, err := instance.ParseFileMode("0755"); err != nil || m != 0o755 {
		t.Fatalf("ParseFileMode 0755 = (%o, %v)", m, err)
	}
	for _, badMode := range []string{"0000", "4755", "2755", "1777", "999", "abc"} {
		if _, err := instance.ParseFileMode(badMode); !errors.Is(err, instance.ErrFilePathInvalid) {
			t.Fatalf("ParseFileMode(%q) = %v, want ErrFilePathInvalid", badMode, err)
		}
	}
}

func TestSanitizeTarArchiveCanonicalizesAndStripsUnsafeBits(t *testing.T) {
	rawTar := buildTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeDir,
			Name:     "./",
			Mode:     0o755,
		})
		_ = tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeDir,
			Name:     "./public/",
			Mode:     0o2555, // setgid + read-only dir
			Uid:      999,
			Gid:      999,
			Uname:    "root",
			Gname:    "wheel",
		})
		body := []byte("hello\x00world")
		_ = tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     "./public/run.sh",
			Mode:     0o4755, // setuid bit must be stripped
			Size:     int64(len(body)),
			Uid:      1234,
			Gid:      5678,
			Uname:    "alice",
			Gname:    "staff",
		})
		_, _ = tw.Write(body)
	})

	sanitized, err := instance.SanitizeTarArchive(bytes.NewReader(gzipBytes(t, rawTar)), true, instance.ArchiveSanitizeOptions{})
	if err != nil {
		t.Fatalf("SanitizeTarArchive: %v", err)
	}
	defer sanitized.Close()
	if sanitized.FilesCount != 1 || sanitized.BytesExtracted != 11 {
		t.Fatalf("stats = files:%d bytes:%d", sanitized.FilesCount, sanitized.BytesExtracted)
	}

	tr := tar.NewReader(sanitized.File)
	hdr1, err := tr.Next()
	if err != nil || hdr1.Typeflag != tar.TypeDir || hdr1.Name != "public/" {
		t.Fatalf("hdr1 = (%+v, %v)", hdr1, err)
	}
	if hdr1.Mode&0o7000 != 0 || hdr1.Uid != 0 || hdr1.Gid != 0 || hdr1.Uname != "" || hdr1.Gname != "" {
		t.Fatalf("dir header not sanitized: %+v", hdr1)
	}

	hdr2, err := tr.Next()
	if err != nil || hdr2.Typeflag != tar.TypeReg || hdr2.Name != "public/run.sh" {
		t.Fatalf("hdr2 = (%+v, %v)", hdr2, err)
	}
	if hdr2.Mode != 0o755 || hdr2.Uid != 0 || hdr2.Gid != 0 || hdr2.Uname != "" || hdr2.Gname != "" {
		t.Fatalf("file header not sanitized: %+v", hdr2)
	}
	data, _ := io.ReadAll(tr)
	if !bytes.Equal(data, []byte("hello\x00world")) {
		t.Fatalf("file payload = %q", data)
	}
}

func TestSanitizeTarArchiveRejectsMaliciousEntriesAndBombs(t *testing.T) {
	badCases := []struct {
		name    string
		entries func(*tar.Writer)
	}{
		{
			name: "symlink",
			entries: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: "evil", Linkname: "/etc/passwd"})
			},
		},
		{
			name: "hardlink",
			entries: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeLink, Name: "evil", Linkname: "other"})
			},
		},
		{
			name: "char device",
			entries: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeChar, Name: "devnull", Devmajor: 1, Devminor: 3})
			},
		},
		{
			name: "fifo",
			entries: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeFifo, Name: "pipe"})
			},
		},
		{
			name: "absolute path",
			entries: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "/etc/passwd", Size: 1, Mode: 0o644})
				_, _ = tw.Write([]byte("x"))
			},
		},
		{
			name: "traversal",
			entries: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "a/../../etc/passwd", Size: 1, Mode: 0o644})
				_, _ = tw.Write([]byte("x"))
			},
		},
		{
			name: "duplicate entry",
			entries: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "a.txt", Size: 1, Mode: 0o644})
				_, _ = tw.Write([]byte("1"))
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "./a.txt", Size: 1, Mode: 0o644})
				_, _ = tw.Write([]byte("2"))
			},
		},
		{
			name: "reserved staging prefix",
			entries: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: ".sbxstage.evil/a.txt", Size: 1, Mode: 0o644})
				_, _ = tw.Write([]byte("1"))
			},
		},
		{
			name: "file-dir conflict",
			entries: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "a", Size: 1, Mode: 0o644})
				_, _ = tw.Write([]byte("1"))
				_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "a/b", Size: 1, Mode: 0o644})
				_, _ = tw.Write([]byte("2"))
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildTarBytes(t, tc.entries)
			if _, err := instance.SanitizeTarArchive(bytes.NewReader(raw), false, instance.ArchiveSanitizeOptions{}); !errors.Is(err, instance.ErrArchiveInvalid) {
				t.Fatalf("%s: got %v, want ErrArchiveInvalid", tc.name, err)
			}
		})
	}

	// Gzip decompression bomb test: tiny compressed payload expanding past MaxExpandedBytes.
	zeros := bytes.Repeat([]byte("A"), 200<<10) // 200 KiB compressed to < 1 KiB
	bombTar := buildTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "bomb.bin", Size: int64(len(zeros)), Mode: 0o644})
		_, _ = tw.Write(zeros)
	})
	gzBomb := gzipBytes(t, bombTar)
	if len(gzBomb) > 4096 {
		t.Fatalf("expected small compressed bomb, got %d bytes", len(gzBomb))
	}
	_, err := instance.SanitizeTarArchive(bytes.NewReader(gzBomb), true, instance.ArchiveSanitizeOptions{
		MaxUploadBytes:   64 << 10,
		MaxExpandedBytes: 64 << 10,
	})
	if !errors.Is(err, instance.ErrFileTooLarge) {
		t.Fatalf("gzip bomb = %v, want ErrFileTooLarge", err)
	}

	// Max files limit test.
	manyTar := buildTarBytes(t, func(tw *tar.Writer) {
		for i := 0; i < 4; i++ {
			_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "f" + string(rune('a'+i)), Size: 1, Mode: 0o644})
			_, _ = tw.Write([]byte("x"))
		}
	})
	_, err = instance.SanitizeTarArchive(bytes.NewReader(manyTar), false, instance.ArchiveSanitizeOptions{MaxFiles: 3})
	if !errors.Is(err, instance.ErrFileTooLarge) {
		t.Fatalf("max files = %v, want ErrFileTooLarge", err)
	}
}

type noopDriver struct {
	state instance.RuntimeState
}

func (d *noopDriver) Create(context.Context, string, instance.Spec) error {
	d.state = instance.RuntimeStopped
	return nil
}
func (d *noopDriver) List(context.Context) ([]instance.RuntimeResource, error) { return nil, nil }
func (d *noopDriver) Inspect(context.Context, string) (instance.RuntimeObservation, error) {
	return instance.RuntimeObservation{State: d.state}, nil
}
func (d *noopDriver) Start(context.Context, string) error {
	d.state = instance.RuntimeRunning
	return nil
}
func (d *noopDriver) Stop(context.Context, string) error {
	d.state = instance.RuntimeStopped
	return nil
}
func (d *noopDriver) Remove(context.Context, string) error { return nil }

type failingReadStream struct{}

func (failingReadStream) Read([]byte) (int, error) { return 0, errors.New("stream cut") }

type countingFTDriver struct {
	noopDriver
	writeCalls   int
	extractCalls int
}

func (d *countingFTDriver) ReadFile(context.Context, string, instance.FileReadRequest, io.Writer) (instance.FileReadResult, error) {
	return instance.FileReadResult{}, nil
}
func (d *countingFTDriver) WriteFile(context.Context, string, instance.FileWriteRequest, io.Reader) (instance.FileWriteResult, error) {
	d.writeCalls++
	return instance.FileWriteResult{}, nil
}
func (d *countingFTDriver) DeleteFile(context.Context, string, instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	return instance.FileDeleteResult{}, nil
}
func (d *countingFTDriver) ExtractArchive(context.Context, string, instance.ArchiveExtractRequest, io.Reader) (instance.ArchiveExtractResult, error) {
	d.extractCalls++
	return instance.ArchiveExtractResult{}, nil
}
func (d *countingFTDriver) PackArchive(context.Context, string, instance.ArchivePackRequest, io.Writer) (instance.ArchivePackResult, error) {
	return instance.ArchivePackResult{}, nil
}

func TestServiceFileTransferGuardsAndZeroMutationOnError(t *testing.T) {
	ctx := context.Background()

	// Unsupported driver returns ErrFileTransferUnsupported.
	svcNoFT, err := instance.NewService(memory.NewRepository(), &noopDriver{})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := svcNoFT.Create(ctx, instance.Spec{Name: "s1", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcNoFT.Start(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	ftNo := svcNoFT.(instance.FileTransferService)
	if _, err := ftNo.ReadFile(ctx, inst.ID, instance.FileReadRequest{Path: "/mnt/user-data/a.txt"}, io.Discard); !errors.Is(err, instance.ErrFileTransferUnsupported) {
		t.Fatalf("ReadFile unsupported = %v", err)
	}

	// Stopped instance rejected; broken/invalid uploads never reach driver.
	drv := &countingFTDriver{}
	svc, err := instance.NewService(memory.NewRepository(), drv)
	if err != nil {
		t.Fatal(err)
	}
	inst2, err := svc.Create(ctx, instance.Spec{Name: "s2", Workload: instance.WorkloadShell})
	if err != nil {
		t.Fatal(err)
	}
	ft := svc.(instance.FileTransferService)
	if _, err := ft.WriteFile(ctx, inst2.ID, instance.FileWriteRequest{Path: "/mnt/user-data/a.txt"}, strings.NewReader("hi")); !errors.Is(err, instance.ErrInvalidTransition) {
		t.Fatalf("WriteFile stopped = %v, want ErrInvalidTransition", err)
	}

	if _, err := svc.Start(ctx, inst2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ft.WriteFile(ctx, inst2.ID, instance.FileWriteRequest{Path: "/mnt/user-data/a.txt"}, failingReadStream{}); err == nil {
		t.Fatal("expected error from failingReadStream")
	}
	if drv.writeCalls != 0 {
		t.Fatalf("driver.WriteFile called %d times after broken spool, want 0", drv.writeCalls)
	}

	badTar := buildTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: "bad", Linkname: "/etc/shadow"})
	})
	if _, err := ft.ExtractArchive(ctx, inst2.ID, instance.ArchiveExtractRequest{Dest: "/mnt/projected", Replace: []string{"public"}}, bytes.NewReader(badTar)); !errors.Is(err, instance.ErrArchiveInvalid) {
		t.Fatalf("ExtractArchive bad tar = %v, want ErrArchiveInvalid", err)
	}
	if drv.extractCalls != 0 {
		t.Fatalf("driver.ExtractArchive called %d times on invalid tar, want 0", drv.extractCalls)
	}
}
