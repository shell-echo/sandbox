package posixio_test

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/driver/internal/posixio"
	"github.com/shell-echo/sandbox/instance"
)

type localScriptRunner struct {
	rootDir  string
	forceSH  bool
	lastUser string
}

func (r *localScriptRunner) ExecBinaryIO(
	ctx context.Context,
	_, user string,
	argv, _ []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) (int, error) {
	r.lastUser = user
	// argv = ["/bin/sh", "-c", FileTransferDispatch, "--", pyScript, shScript, opArgs...]
	if len(argv) < 7 {
		return 1, errors.New("unexpected helper argv")
	}
	pyScript := argv[4]
	shScript := argv[5]
	opArgs := append([]string(nil), argv[6:]...)
	if strings.HasPrefix(opArgs[0], "/mnt/") {
		opArgs[0] = filepath.Join(r.rootDir, strings.TrimPrefix(opArgs[0], "/"))
	}

	var cmd *exec.Cmd
	if r.forceSH {
		cmdArgs := append([]string{"-c", shScript, "--"}, opArgs...)
		cmd = exec.CommandContext(ctx, "/bin/sh", cmdArgs...)
	} else {
		cmdArgs := append([]string{"-c", pyScript}, opArgs...)
		cmd = exec.CommandContext(ctx, "python3", cmdArgs...)
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func makeTestTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPosixIOHelperScriptsPython3AndPOSIXShell(t *testing.T) {
	modes := []struct {
		name    string
		forceSH bool
	}{
		{name: "python3", forceSH: false},
		{name: "posix_sh", forceSH: true},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			if !mode.forceSH {
				if _, err := exec.LookPath("python3"); err != nil {
					t.Skip("python3 not installed on test host")
				}
			}
			tmpRoot := t.TempDir()
			realRoot, err := filepath.EvalSymlinks(tmpRoot)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(realRoot, "mnt", "user-data"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(realRoot, "mnt", "projected"), 0o755); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = filepath.Walk(realRoot, func(p string, info os.FileInfo, err error) error {
					if err == nil && info != nil {
						if info.Mode()&os.ModeSymlink != 0 {
							return nil
						}
						if info.IsDir() {
							_ = os.Chmod(p, 0o755)
						} else {
							_ = os.Chmod(p, 0o644)
						}
					}
					return nil
				})
			}()

			runner := &localScriptRunner{rootDir: realRoot, forceSH: mode.forceSH}
			ctx := context.Background()
			var counters instance.FileTransferCounters

			// 1. Write binary (with unknown Size=-1 spooling) + Append + Read binary.
			binData := []byte{0x00, 0x01, 0x80, 0xff, 'H', 'i', '\n'}
			wRes, err := posixio.WriteFile(ctx, runner, "target-1", "1000:1000", instance.FileWriteRequest{
				Path: "/mnt/user-data/sub/data.bin",
				Mode: 0o600,
				Size: -1,
			}, bytes.NewReader(binData), &counters)
			if err != nil || wRes.SizeBytes != int64(len(binData)) || wRes.SHA256 == "" {
				t.Fatalf("WriteFile = (%+v, %v)", wRes, err)
			}
			if runner.lastUser != "1000:1000" {
				t.Fatalf("lastUser = %q, want 1000:1000", runner.lastUser)
			}
			if _, err := posixio.WriteFile(ctx, runner, "target-1", "1000:1000", instance.FileWriteRequest{
				Path:   "/mnt/user-data/sub/data.bin",
				Append: true,
				Size:   3,
			}, strings.NewReader("END"), &counters); err != nil {
				t.Fatalf("WriteFile append: %v", err)
			}
			var got bytes.Buffer
			rRes, err := posixio.ReadFile(ctx, runner, "target-1", "1000:1000", instance.FileReadRequest{
				Path: "/mnt/user-data/sub/data.bin",
			}, &got, &counters)
			want := append(append([]byte(nil), binData...), []byte("END")...)
			if err != nil || !bytes.Equal(got.Bytes(), want) || rRes.SizeBytes != int64(len(want)) {
				t.Fatalf("ReadFile = (%+v, %x, %v)", rRes, got.Bytes(), err)
			}

			// 2. MaxBytes exceeded -> ErrFileTooLarge + SizeLimitBlocked counter.
			if _, err := posixio.ReadFile(ctx, runner, "target-1", "1000:1000", instance.FileReadRequest{
				Path:     "/mnt/user-data/sub/data.bin",
				MaxBytes: 2,
			}, io.Discard, &counters); !errors.Is(err, instance.ErrFileTooLarge) {
				t.Fatalf("ReadFile > max_bytes = %v, want ErrFileTooLarge", err)
			}

			// 3. Directory & Symlink checks.
			if _, err := posixio.ReadFile(ctx, runner, "target-1", "1000:1000", instance.FileReadRequest{
				Path: "/mnt/user-data/sub",
			}, io.Discard, &counters); !errors.Is(err, instance.ErrFileIsDirectory) {
				t.Fatalf("ReadFile dir = %v, want ErrFileIsDirectory", err)
			}
			if err := os.Symlink("/etc/passwd", filepath.Join(realRoot, "mnt", "user-data", "escape")); err != nil {
				t.Fatal(err)
			}
			if _, err := posixio.ReadFile(ctx, runner, "target-1", "1000:1000", instance.FileReadRequest{
				Path: "/mnt/user-data/escape",
			}, io.Discard, &counters); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("ReadFile symlink = %v, want ErrFileSymlinkBlocked", err)
			}
			if _, err := posixio.DeleteFile(ctx, runner, "target-1", "1000:1000", instance.FileDeleteRequest{
				Path: "/mnt/user-data/escape",
			}, &counters); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("DeleteFile symlink = %v, want ErrFileSymlinkBlocked", err)
			}

			// 4. Delete regular file + ignore_missing (with nil counters too).
			dRes, err := posixio.DeleteFile(ctx, runner, "target-1", "1000:1000", instance.FileDeleteRequest{
				Path: "/mnt/user-data/sub/data.bin",
			}, &counters)
			if err != nil || !dRes.Deleted {
				t.Fatalf("DeleteFile = (%+v, %v)", dRes, err)
			}
			dMiss, err := posixio.DeleteFile(ctx, runner, "target-1", "1000:1000", instance.FileDeleteRequest{
				Path:          "/mnt/user-data/sub/data.bin",
				IgnoreMissing: true,
			}, nil)
			if err != nil || dMiss.Deleted {
				t.Fatalf("DeleteFile ignore_missing = (%+v, %v)", dMiss, err)
			}
			if _, err := posixio.DeleteFile(ctx, runner, "target-1", "1000:1000", instance.FileDeleteRequest{
				Path: "/mnt/user-data/sub/data.bin",
			}, &counters); !errors.Is(err, instance.ErrFileNotFound) {
				t.Fatalf("DeleteFile missing = %v, want ErrFileNotFound", err)
			}

			// 5. ExtractArchive with replace + read_only=true + .user + re-replace over prior RO tree.
			tar1 := makeTestTar(t, map[string][]byte{
				"public/a.md":       []byte("alpha"),
				"custom/stale.md":   []byte("stale"),
				".user/legacy.json": []byte(`{"ok":true}`),
			})
			ex1, err := posixio.ExtractArchive(ctx, runner, "target-1", "1000:1000", instance.ArchiveExtractRequest{
				Dest:     "/mnt/projected",
				Replace:  []string{"public", "custom", "legacy", "integrations"},
				ReadOnly: true,
			}, bytes.NewReader(tar1), &counters)
			if err != nil || ex1.FilesExtracted != 3 || len(ex1.Replaced) != 4 {
				t.Fatalf("ExtractArchive #1 = (%+v, %v)", ex1, err)
			}
			if fi, err := os.Stat(filepath.Join(realRoot, "mnt", "projected", "public", "a.md")); err != nil || fi.Mode().Perm() != 0o444 {
				t.Fatalf("read_only file perm = (%v, %v), want 0444", fi, err)
			}

			tar2 := makeTestTar(t, map[string][]byte{
				"public/b.md": []byte("beta"),
			})
			ex2, err := posixio.ExtractArchive(ctx, runner, "target-1", "1000:1000", instance.ArchiveExtractRequest{
				Dest:     "/mnt/projected",
				Replace:  []string{"public", "custom", "legacy", "integrations"},
				ReadOnly: true,
			}, bytes.NewReader(tar2), &counters)
			if err != nil || ex2.FilesExtracted != 1 {
				t.Fatalf("ExtractArchive #2 (over prior RO tree) = (%+v, %v)", ex2, err)
			}
			if _, err := os.Stat(filepath.Join(realRoot, "mnt", "projected", "custom", "stale.md")); !os.IsNotExist(err) {
				t.Fatalf("expected stale file wiped by replace, stat err=%v", err)
			}
			var gotBeta bytes.Buffer
			if _, err := posixio.ReadFile(ctx, runner, "target-1", "1000:1000", instance.FileReadRequest{
				Path: "/mnt/projected/public/b.md",
			}, &gotBeta, &counters); err != nil || gotBeta.String() != "beta" {
				t.Fatalf("ReadFile after replace = (%q, %v)", gotBeta.String(), err)
			}

			// 6. PackArchive roundtrip: skips symlinks AND prunes .sbxstage.*/.sbxold.*/.sbxtmp.*, enforces max_files.
			if _, err := posixio.WriteFile(ctx, runner, "target-1", "1000:1000", instance.FileWriteRequest{
				Path: "/mnt/user-data/pack/one.txt",
				Size: 3,
			}, strings.NewReader("111"), &counters); err != nil {
				t.Fatal(err)
			}
			if _, err := posixio.WriteFile(ctx, runner, "target-1", "1000:1000", instance.FileWriteRequest{
				Path: "/mnt/user-data/pack/two.txt",
				Size: 3,
			}, strings.NewReader("222"), &counters); err != nil {
				t.Fatal(err)
			}
			_ = os.Symlink("/etc/passwd", filepath.Join(realRoot, "mnt", "user-data", "pack", "skip-me"))
			for _, dir := range []string{".sbxstage.9999", ".sbxold.1234", ".sbxtmp.5555"} {
				p := filepath.Join(realRoot, "mnt", "user-data", "pack", dir)
				if err := os.MkdirAll(p, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(p, "noise.txt"), []byte("noise"), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			var tarOut bytes.Buffer
			pRes, err := posixio.PackArchive(ctx, runner, "target-1", "1000:1000", instance.ArchivePackRequest{
				Path: "/mnt/user-data/pack",
			}, &tarOut, &counters)
			if err != nil || pRes.FilesPacked != 2 || pRes.BytesPacked != 6 {
				t.Fatalf("PackArchive = (%+v, %v)", pRes, err)
			}
			if _, err := posixio.PackArchive(ctx, runner, "target-1", "1000:1000", instance.ArchivePackRequest{
				Path:     "/mnt/user-data/pack",
				MaxFiles: 1,
			}, io.Discard, &counters); !errors.Is(err, instance.ErrFileTooLarge) {
				t.Fatalf("PackArchive max_files = %v, want ErrFileTooLarge", err)
			}

			// 6b. Glob-metacharacter symlink bypass regression ("e*" with sibling "e1").
			if err := os.WriteFile(filepath.Join(realRoot, "mnt", "user-data", "e1"), []byte("benign"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/etc/passwd", filepath.Join(realRoot, "mnt", "user-data", "e*")); err != nil {
				t.Fatal(err)
			}
			origWD, _ := os.Getwd()
			if err := os.Chdir(filepath.Join(realRoot, "mnt", "user-data")); err == nil {
				defer func() { _ = os.Chdir(origWD) }()
			}
			if _, err := posixio.ReadFile(ctx, runner, "target-1", "1000:1000", instance.FileReadRequest{
				Path: "/mnt/user-data/e*",
			}, io.Discard, &counters); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("ReadFile glob symlink e* = %v, want ErrFileSymlinkBlocked", err)
			}

			// 6c. Nested dir symlink escape inside ExtractArchive MUST fail closed with ErrFileSymlinkBlocked.
			outsideDir := t.TempDir()
			nestedSub := filepath.Join(realRoot, "mnt", "user-data", "nested", "sub")
			if err := os.MkdirAll(nestedSub, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outsideDir, filepath.Join(nestedSub, "link")); err != nil {
				t.Fatal(err)
			}
			escapeTar := makeTestTar(t, map[string][]byte{
				"sub/link/pwned.txt": []byte("owned"),
			})
			if _, err := posixio.ExtractArchive(ctx, runner, "target-1", "1000:1000", instance.ArchiveExtractRequest{
				Dest: "/mnt/user-data/nested",
			}, bytes.NewReader(escapeTar), &counters); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("ExtractArchive nested dir symlink = %v, want ErrFileSymlinkBlocked", err)
			}
			if _, err := os.Stat(filepath.Join(outsideDir, "pwned.txt")); !os.IsNotExist(err) {
				t.Fatalf("nested symlink escape created file outside sandbox! stat err=%v", err)
			}

			// 6d. Nested leaf symlink target inside ExtractArchive MUST fail closed with ErrFileSymlinkBlocked.
			victimFile := filepath.Join(outsideDir, "victim.txt")
			if err := os.WriteFile(victimFile, []byte("intact"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victimFile, filepath.Join(nestedSub, "evil")); err != nil {
				t.Fatal(err)
			}
			leafEscapeTar := makeTestTar(t, map[string][]byte{
				"sub/evil": []byte("corrupted"),
			})
			if _, err := posixio.ExtractArchive(ctx, runner, "target-1", "1000:1000", instance.ArchiveExtractRequest{
				Dest: "/mnt/user-data/nested",
			}, bytes.NewReader(leafEscapeTar), &counters); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
				t.Fatalf("ExtractArchive nested leaf symlink = %v, want ErrFileSymlinkBlocked", err)
			}
			if gotVictim, err := os.ReadFile(victimFile); err != nil || string(gotVictim) != "intact" {
				t.Fatalf("victim file mutated via nested symlink: (%q, %v)", gotVictim, err)
			}

			// 6e. Invalid path traversal rejected before invoking runner + recorded in counters.
			if _, err := posixio.ReadFile(ctx, runner, "target-1", "1000:1000", instance.FileReadRequest{
				Path: "/mnt/user-data/../etc/passwd",
			}, io.Discard, &counters); !errors.Is(err, instance.ErrFilePathInvalid) {
				t.Fatalf("traversal path = %v, want ErrFilePathInvalid", err)
			}

			// 7. Read-only destination fails with ErrFilePermissionDenied.
			roDir := filepath.Join(realRoot, "mnt", "user-data", "rodest")
			if err := os.MkdirAll(roDir, 0o555); err != nil {
				t.Fatal(err)
			}
			expectPermDenied := int64(0)
			if os.Geteuid() != 0 {
				if _, err := posixio.ExtractArchive(ctx, runner, "target-1", "1000:1000", instance.ArchiveExtractRequest{
					Dest: "/mnt/user-data/rodest",
				}, bytes.NewReader(tar2), &counters); !errors.Is(err, instance.ErrFilePermissionDenied) {
					t.Fatalf("ExtractArchive into 0555 dir = %v, want ErrFilePermissionDenied", err)
				}
				expectPermDenied = 1
			}

			// Verify atomic counters recorded accurately.
			snap := counters.Snapshot()
			if snap.ReadOps != 6 || snap.WriteOps != 4 || snap.DeleteOps != 3 ||
				snap.ArchivePackOps != 2 || snap.ProjectedSyncOps != 2 || snap.ProjectedSyncErrors != 0 ||
				snap.SymlinkBlocked != 5 || snap.PathTraversalBlocked != 1 ||
				snap.SizeLimitBlocked != 2 || snap.PermissionDenied != expectPermDenied ||
				snap.BytesRx <= 0 || snap.BytesTx <= 0 {
				t.Fatalf("unexpected FileTransferCounters snapshot: %+v", snap)
			}
		})
	}
}

func TestPosixIOMapHelperErrorAndNilRunner(t *testing.T) {
	cases := []struct {
		stderr string
		want   error
	}{
		{"SBXERR:ENOENT\n", instance.ErrFileNotFound},
		{"SBXERR:EISDIR\n", instance.ErrFileIsDirectory},
		{"SBXERR:ELOOP\n", instance.ErrFileSymlinkBlocked},
		{"SBXERR:EACCES\n", instance.ErrFilePermissionDenied},
		{"SBXERR:EPERM\n", instance.ErrFilePermissionDenied},
		{"SBXERR:EROFS\n", instance.ErrFilePermissionDenied},
		{"SBXERR:EFBIG\n", instance.ErrFileTooLarge},
		{"SBXERR:ENOSPC\n", instance.ErrFileTooLarge},
		{"SBXERR:EINVAL\n", instance.ErrFilePathInvalid},
		{"SBXERR:ENOTDIR\n", instance.ErrFilePathInvalid},
		{"SBXERR:EARC\n", instance.ErrArchiveInvalid},
	}
	for _, tc := range cases {
		if got := posixio.MapHelperError(2, "noise\n"+tc.stderr); !errors.Is(got, tc.want) {
			t.Fatalf("MapHelperError(%q) = %v, want %v", tc.stderr, got, tc.want)
		}
	}
	if err := posixio.MapHelperError(7, "unknown"); err == nil || !strings.Contains(err.Error(), "exit 7") {
		t.Fatalf("MapHelperError unknown = %v", err)
	}

	ctx := context.Background()
	if _, err := posixio.ReadFile(ctx, nil, "id", "", instance.FileReadRequest{Path: "/mnt/user-data/a"}, io.Discard, nil); !errors.Is(err, instance.ErrFileTransferUnsupported) {
		t.Fatalf("nil runner ReadFile = %v, want ErrFileTransferUnsupported", err)
	}
	if _, err := posixio.WriteFile(ctx, nil, "id", "", instance.FileWriteRequest{Path: "/mnt/user-data/a"}, strings.NewReader("x"), nil); !errors.Is(err, instance.ErrFileTransferUnsupported) {
		t.Fatalf("nil runner WriteFile = %v, want ErrFileTransferUnsupported", err)
	}
	if _, err := posixio.DeleteFile(ctx, nil, "id", "", instance.FileDeleteRequest{Path: "/mnt/user-data/a"}, nil); !errors.Is(err, instance.ErrFileTransferUnsupported) {
		t.Fatalf("nil runner DeleteFile = %v, want ErrFileTransferUnsupported", err)
	}
	if _, err := posixio.ExtractArchive(ctx, nil, "id", "", instance.ArchiveExtractRequest{Dest: "/mnt/user-data"}, strings.NewReader(""), nil); !errors.Is(err, instance.ErrFileTransferUnsupported) {
		t.Fatalf("nil runner ExtractArchive = %v, want ErrFileTransferUnsupported", err)
	}
	if _, err := posixio.PackArchive(ctx, nil, "id", "", instance.ArchivePackRequest{Path: "/mnt/user-data"}, io.Discard, nil); !errors.Is(err, instance.ErrFileTransferUnsupported) {
		t.Fatalf("nil runner PackArchive = %v, want ErrFileTransferUnsupported", err)
	}
}

func TestPosixIOExecHygieneHelpers(t *testing.T) {
	t1 := posixio.RandomExecTag()
	t2 := posixio.RandomExecTag()
	if len(t1) != 32 || t1 == t2 {
		t.Fatalf("unexpected RandomExecTag values: %q vs %q", t1, t2)
	}

	base := []string{"FOO=1", "SANDBOX_EXEC_TAG=old", "BAR=2"}
	env := posixio.AppendExecTagEnv(base, "newtag")
	if len(env) != 3 || env[0] != "FOO=1" || env[1] != "BAR=2" || env[2] != "SANDBOX_EXEC_TAG=newtag" {
		t.Fatalf("AppendExecTagEnv = %v", env)
	}
	if base[1] != "SANDBOX_EXEC_TAG=old" {
		t.Fatalf("AppendExecTagEnv mutated caller slice: %v", base)
	}

	bb := posixio.NewBoundedBuffer(5)
	if n, err := bb.Write([]byte("hel")); err != nil || n != 3 || bb.Truncated() {
		t.Fatalf("Write 1 = (%d, %v, trunc=%v)", n, err, bb.Truncated())
	}
	if n, err := bb.Write([]byte("lo-world")); err != nil || n != 8 || !bb.Truncated() {
		t.Fatalf("Write 2 = (%d, %v, trunc=%v)", n, err, bb.Truncated())
	}
	if bb.String() != "hello" || string(bb.Bytes()) != "hello" || bb.Len() != 5 {
		t.Fatalf("BoundedBuffer state = %q len=%d", bb.String(), bb.Len())
	}

	// Verify ExecOOMAdjustWrapperScript executes command and preserves exit code.
	cmd := exec.Command("/bin/sh", "-c", posixio.ExecOOMAdjustWrapperScript, "--", "printf ok; exit 42")
	out, err := cmd.Output()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 42 || string(out) != "ok" {
		t.Fatalf("ExecOOMAdjustWrapperScript = (%q, %v), want ok + exit 42", out, err)
	}
}
