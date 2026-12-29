package files

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestServiceConfinesPathsAndRejectsSymlinkAndSpecialFiles(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "main.go"), []byte("package main\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	service, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	entry, err := service.Stat(context.Background(), "src/main.go")
	if err != nil || entry.Path != "src/main.go" || entry.Type != "file" || !strings.HasPrefix(entry.Revision, "sha256:") || strings.Contains(entry.Path, root) {
		t.Fatalf("Stat() = %#v, %v", entry, err)
	}
	for _, unsafe := range []string{"../secret", "/etc/passwd", "src/../escape", "src\\main.go", "escape", "pipe"} {
		if _, err := service.Stat(context.Background(), unsafe); err == nil {
			t.Fatalf("Stat(%q) unexpectedly succeeded", unsafe)
		}
	}
	listing, err := service.List(context.Background(), ListRequest{Limit: 10})
	if err != nil || len(listing.Items) != 2 {
		t.Fatalf("List() = %#v, %v", listing, err)
	}
	for _, item := range listing.Items {
		if strings.Contains(item.Path, root) || strings.Contains(item.Path, outside) {
			t.Fatalf("host path disclosed: %#v", item)
		}
	}
	snapshot, err := service.Snapshot(context.Background(), "")
	if err != nil || len(snapshot) != 2 {
		t.Fatalf("Snapshot() = %#v, %v", snapshot, err)
	}
	for _, item := range snapshot {
		if item.Path == "escape" || item.Path == "pipe" {
			t.Fatalf("unsafe entry included in snapshot: %#v", item)
		}
	}
}

func TestServicePaginationRenameAndContentRevision(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	service, _ := New(root)
	defer service.Close()
	first, err := service.List(context.Background(), ListRequest{Limit: 2})
	if err != nil || len(first.Items) != 2 || first.NextAfter != "b.txt" {
		t.Fatalf("first page = %#v, %v", first, err)
	}
	second, err := service.List(context.Background(), ListRequest{AfterName: first.NextAfter, Limit: 2})
	if err != nil || len(second.Items) != 1 || second.Items[0].Name != "c.txt" || second.NextAfter != "" {
		t.Fatalf("second page = %#v, %v", second, err)
	}
	before, _ := service.Stat(context.Background(), "a.txt")
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("changed content"), 0o600); err != nil {
		t.Fatal(err)
	}
	after, _ := service.Stat(context.Background(), "a.txt")
	if before.Revision == after.Revision {
		t.Fatal("content change did not alter revision")
	}
	if err := os.Rename(filepath.Join(root, "c.txt"), filepath.Join(root, "renamed.txt")); err != nil {
		t.Fatal(err)
	}
	snapshot, err := service.Snapshot(context.Background(), "")
	if err != nil || len(snapshot) != 3 || snapshot[2].Path != "renamed.txt" {
		t.Fatalf("renamed snapshot = %#v, %v", snapshot, err)
	}
}

func TestServiceRejectsSymlinkRootAndBounds(t *testing.T) {
	root := t.TempDir()
	link := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if _, err := New(link); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("New(symlink) err=%v", err)
	}
	service, _ := New(root)
	defer service.Close()
	if _, err := service.List(context.Background(), ListRequest{Limit: MaxListEntries + 1}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("oversized List() err=%v", err)
	}
}

func TestServiceStrictModeHardlinksPermissionsAndBoundedReadDir(t *testing.T) {
	root := t.TempDir()
	orig := filepath.Join(root, "orig.txt")
	if err := os.WriteFile(orig, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, filepath.Join(root, "hard.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(orig, filepath.Join(root, "sym.txt")); err != nil {
		t.Fatal(err)
	}

	strict, err := NewWithOptions(root, Options{
		RejectHardlinks: true,
		StrictMode:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer strict.Close()

	if _, err := strict.Stat(context.Background(), "orig.txt"); !errors.Is(err, ErrHardlink) {
		t.Fatalf("Stat(hardlinked) err=%v, want ErrHardlink", err)
	}
	if _, err := strict.Snapshot(context.Background(), ""); !errors.Is(err, ErrHardlink) && !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Snapshot(strict with symlink/hardlink) err=%v", err)
	}

	// Remove symlink and hardlink, test unreadable file maps to ErrPermission (never ErrNotFound).
	_ = os.Remove(filepath.Join(root, "sym.txt"))
	_ = os.Remove(filepath.Join(root, "hard.txt"))
	unreadable := filepath.Join(root, "no-read.txt")
	if err := os.WriteFile(unreadable, []byte("secret"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

	if os.Geteuid() != 0 {
		if _, err := strict.Stat(context.Background(), "no-read.txt"); !errors.Is(err, ErrPermission) {
			t.Fatalf("Stat(unreadable) err=%v, want ErrPermission", err)
		}
		if _, err := strict.List(context.Background(), ListRequest{Limit: 10}); !errors.Is(err, ErrPermission) {
			t.Fatalf("List(with unreadable entry) err=%v, want ErrPermission", err)
		}
	}
	_ = os.Remove(unreadable)

	// Test MaxDirReadEntries enforcement.
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(filepath.Join(root, "f-"+string(rune('a'+i))+".txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bounded, err := NewWithOptions(root, Options{MaxDirReadEntries: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer bounded.Close()
	if _, err := bounded.List(context.Background(), ListRequest{Limit: 10}); !errors.Is(err, ErrBounds) {
		t.Fatalf("List(over MaxDirReadEntries) err=%v, want ErrBounds", err)
	}
}

func TestServiceConfigurableLargeFileLimitAndRevisionIncludesSize(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "data.bin")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := NewWithOptions(root, Options{MaxDigestFileBytes: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if _, err := svc.Stat(context.Background(), "data.bin"); !errors.Is(err, ErrBounds) {
		t.Fatalf("Stat(over custom MaxDigestFileBytes) err=%v, want ErrBounds", err)
	}

	allow, err := NewWithOptions(root, Options{MaxDigestFileBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer allow.Close()
	entry, err := allow.Stat(context.Background(), "data.bin")
	if err != nil || entry.SizeBytes != 5 {
		t.Fatalf("Stat(within custom limit) = %#v, %v", entry, err)
	}
}

func TestDigestFDDetectsSameSizeMtimeRestoredConcurrentModification(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "doc.txt")
	if err := os.WriteFile(target, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	origInfo, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}

	fd, err := unix.Open(target, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		t.Fatal(err)
	}

	// Linux ext4 updates ctime with coarse kernel timer ticks (~4ms);
	// cross at least one tick so restored-mtime mutations advance ctime.
	time.Sleep(15 * time.Millisecond)

	// Overwrite with identical byte length and restore the original mtime to
	// simulate a writer masking a concurrent modification; ctime still changes.
	f, err := os.OpenFile(target, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("world"), 0); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(target, origInfo.ModTime(), origInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		t.Fatal(err)
	}
	if before.Mtim != after.Mtim || before.Ctim == after.Ctim {
		t.Fatalf("fixture did not restore mtime while advancing ctime: before=%+v after=%+v", before, after)
	}

	if _, err := digestFD(context.Background(), fd, before, MaxDigestFileBytes); !errors.Is(err, ErrConcurrentModification) {
		t.Fatalf("digestFD after same-size mtime-restored write err=%v, want ErrConcurrentModification", err)
	}
}
