package fake

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/shell-echo/sandbox/instance"
)

func TestDriverLifecycle(t *testing.T) {
	driver := NewDriver()
	ctx := context.Background()
	spec := instance.Spec{Name: "terminal", Workload: instance.WorkloadShell}
	if err := driver.Create(ctx, "one", spec); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if state, err := driver.Inspect(ctx, "one"); err != nil || state.State != instance.RuntimeStopped {
		t.Fatalf("Inspect after create = %+v, %v", state, err)
	}
	if err := driver.Start(ctx, "one"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if state, err := driver.Inspect(ctx, "one"); err != nil || state.State != instance.RuntimeRunning {
		t.Fatalf("Inspect after start = %+v, %v", state, err)
	}
	if err := driver.Stop(ctx, "one"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := driver.Remove(ctx, "one"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := driver.Inspect(ctx, "one"); !errors.Is(err, instance.ErrNotFound) {
		t.Fatalf("Inspect removed = %v", err)
	}
	if err := driver.Remove(ctx, "missing"); err != nil {
		t.Fatalf("idempotent Remove: %v", err)
	}
	if err := driver.Create(ctx, "two", spec); err != nil {
		t.Fatalf("Create second runtime: %v", err)
	}
	if err := driver.Start(ctx, "two"); err != nil {
		t.Fatalf("Start second runtime: %v", err)
	}
	if err := driver.Remove(ctx, "two"); err != nil {
		t.Fatalf("Remove running runtime: %v", err)
	}
}

func TestDriverErrorsAndCancellation(t *testing.T) {
	driver := NewDriver()
	ctx := context.Background()
	spec := instance.Spec{Name: "terminal", Workload: instance.WorkloadShell}
	if err := driver.Start(ctx, "missing"); !errors.Is(err, instance.ErrNotFound) {
		t.Fatalf("Start missing = %v", err)
	}
	if err := driver.Create(ctx, "one", spec); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := driver.Create(ctx, "one", spec); !errors.Is(err, instance.ErrAlreadyExists) {
		t.Fatalf("duplicate Create = %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := driver.Start(cancelled, "one"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start cancelled = %v", err)
	}
}

func makeFakeTestTar(t *testing.T, files map[string][]byte) []byte {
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

func TestFakeDriverFileAndArchiveVFS(t *testing.T) {
	drv := NewDriver()
	ctx := context.Background()
	if err := drv.Create(ctx, "inst-1", instance.Spec{Name: "shell", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if err := drv.Start(ctx, "inst-1"); err != nil {
		t.Fatal(err)
	}

	// Binary write/read/append/mode/delete roundtrip.
	payload := []byte{0x00, 0x01, 0xff, 'a', 'b', '\n'}
	wRes, err := drv.WriteFile(ctx, "inst-1", instance.FileWriteRequest{
		Path: "/mnt/user-data/workspace/bin.dat",
		Mode: 0o600,
	}, bytes.NewReader(payload))
	if err != nil || wRes.SizeBytes != int64(len(payload)) || wRes.SHA256 == "" || wRes.Appended {
		t.Fatalf("WriteFile = (%+v, %v)", wRes, err)
	}
	if mode, ok := drv.InspectFileMode("inst-1", "/mnt/user-data/workspace/bin.dat"); !ok || mode != 0o600 {
		t.Fatalf("InspectFileMode = (%o, %v)", mode, ok)
	}

	if _, err := drv.WriteFile(ctx, "inst-1", instance.FileWriteRequest{
		Path:   "/mnt/user-data/workspace/bin.dat",
		Append: true,
	}, bytes.NewReader([]byte("tail"))); err != nil {
		t.Fatalf("WriteFile append: %v", err)
	}
	var got bytes.Buffer
	rRes, err := drv.ReadFile(ctx, "inst-1", instance.FileReadRequest{Path: "/mnt/user-data/workspace/bin.dat"}, &got)
	if err != nil || !bytes.Equal(got.Bytes(), append(payload, []byte("tail")...)) || rRes.SizeBytes != int64(len(payload)+4) {
		t.Fatalf("ReadFile = (%+v, %q, %v)", rRes, got.Bytes(), err)
	}

	// MaxBytes enforced on ReadFile.
	if _, err := drv.ReadFile(ctx, "inst-1", instance.FileReadRequest{Path: "/mnt/user-data/workspace/bin.dat", MaxBytes: 3}, io.Discard); !errors.Is(err, instance.ErrFileTooLarge) {
		t.Fatalf("ReadFile > max_bytes = %v, want ErrFileTooLarge", err)
	}

	// Directory rejected on Read/Delete.
	if _, err := drv.ReadFile(ctx, "inst-1", instance.FileReadRequest{Path: "/mnt/user-data/workspace"}, io.Discard); !errors.Is(err, instance.ErrFileIsDirectory) {
		t.Fatalf("ReadFile dir = %v, want ErrFileIsDirectory", err)
	}
	if _, err := drv.DeleteFile(ctx, "inst-1", instance.FileDeleteRequest{Path: "/mnt/user-data/workspace"}); !errors.Is(err, instance.ErrFileIsDirectory) {
		t.Fatalf("DeleteFile dir = %v, want ErrFileIsDirectory", err)
	}

	// Symlink blocked on Read/Write/Delete.
	if err := drv.InjectSymlink("inst-1", "/mnt/user-data/link", "/etc/passwd"); err != nil {
		t.Fatal(err)
	}
	if _, err := drv.ReadFile(ctx, "inst-1", instance.FileReadRequest{Path: "/mnt/user-data/link"}, io.Discard); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
		t.Fatalf("ReadFile symlink = %v, want ErrFileSymlinkBlocked", err)
	}
	if _, err := drv.WriteFile(ctx, "inst-1", instance.FileWriteRequest{Path: "/mnt/user-data/link"}, bytes.NewReader([]byte("x"))); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
		t.Fatalf("WriteFile symlink = %v, want ErrFileSymlinkBlocked", err)
	}
	if _, err := drv.DeleteFile(ctx, "inst-1", instance.FileDeleteRequest{Path: "/mnt/user-data/link"}); !errors.Is(err, instance.ErrFileSymlinkBlocked) {
		t.Fatalf("DeleteFile symlink = %v, want ErrFileSymlinkBlocked", err)
	}

	// Delete regular file + ignore_missing.
	dRes, err := drv.DeleteFile(ctx, "inst-1", instance.FileDeleteRequest{Path: "/mnt/user-data/workspace/bin.dat"})
	if err != nil || !dRes.Deleted {
		t.Fatalf("DeleteFile = (%+v, %v)", dRes, err)
	}
	if _, err := drv.DeleteFile(ctx, "inst-1", instance.FileDeleteRequest{Path: "/mnt/user-data/workspace/bin.dat"}); !errors.Is(err, instance.ErrFileNotFound) {
		t.Fatalf("DeleteFile missing = %v, want ErrFileNotFound", err)
	}
	dMiss, err := drv.DeleteFile(ctx, "inst-1", instance.FileDeleteRequest{Path: "/mnt/user-data/workspace/bin.dat", IgnoreMissing: true})
	if err != nil || dMiss.Deleted {
		t.Fatalf("DeleteFile ignore_missing = (%+v, %v)", dMiss, err)
	}

	// /mnt/projected RO vs writable + atomic replace + read_only replacement.
	drv.SetProjectedWritable(false)
	tar1 := makeFakeTestTar(t, map[string][]byte{
		"public/a.md":       []byte("bundle-a"),
		"custom/old.md":     []byte("old-custom"),
		".user/legacy.json": []byte("{}"),
	})
	if _, err := drv.ExtractArchive(ctx, "inst-1", instance.ArchiveExtractRequest{
		Dest:     "/mnt/projected",
		Replace:  []string{"public", "custom", "legacy", "integrations"},
		ReadOnly: true,
	}, bytes.NewReader(tar1)); !errors.Is(err, instance.ErrFilePermissionDenied) {
		t.Fatalf("ExtractArchive on RO /mnt/projected = %v, want ErrFilePermissionDenied", err)
	}

	drv.SetProjectedWritable(true)
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(tar1)
	_ = gw.Close()
	exRes, err := drv.ExtractArchive(ctx, "inst-1", instance.ArchiveExtractRequest{
		Dest:     "/mnt/projected",
		Replace:  []string{"public", "custom", "legacy", "integrations"},
		ReadOnly: true,
		Gzipped:  true,
	}, &gzBuf)
	if err != nil || exRes.FilesExtracted != 3 || len(exRes.Replaced) != 4 {
		t.Fatalf("ExtractArchive writable = (%+v, %v)", exRes, err)
	}
	if mode, ok := drv.InspectFileMode("inst-1", "/mnt/projected/public/a.md"); !ok || mode != 0o444 {
		t.Fatalf("read_only file mode = (%o, %v), want 0444", mode, ok)
	}
	// Writing into a read_only directory fails with permission denied.
	if _, err := drv.WriteFile(ctx, "inst-1", instance.FileWriteRequest{Path: "/mnt/projected/public/tamper.md"}, bytes.NewReader([]byte("x"))); !errors.Is(err, instance.ErrFilePermissionDenied) {
		t.Fatalf("WriteFile into read_only projected dir = %v, want ErrFilePermissionDenied", err)
	}

	// Second replace cleanly wipes prior read_only custom/ tree!
	tar2 := makeFakeTestTar(t, map[string][]byte{
		"public/b.md": []byte("bundle-b"),
	})
	if _, err := drv.ExtractArchive(ctx, "inst-1", instance.ArchiveExtractRequest{
		Dest:     "/mnt/projected",
		Replace:  []string{"public", "custom", "legacy", "integrations"},
		ReadOnly: true,
	}, bytes.NewReader(tar2)); err != nil {
		t.Fatalf("second ExtractArchive replacing prior RO tree: %v", err)
	}
	if _, err := drv.ReadFile(ctx, "inst-1", instance.FileReadRequest{Path: "/mnt/projected/custom/old.md"}, io.Discard); !errors.Is(err, instance.ErrFileNotFound) {
		t.Fatalf("expected old custom bundle removed on replace, got %v", err)
	}
	var projectedOut bytes.Buffer
	if _, err := drv.ReadFile(ctx, "inst-1", instance.FileReadRequest{Path: "/mnt/projected/public/b.md"}, &projectedOut); err != nil || projectedOut.String() != "bundle-b" {
		t.Fatalf("new projected file = (%q, %v)", projectedOut.String(), err)
	}

	// PackArchive roundtrip (skips symlinks, enforces max_files/max_bytes).
	var packed bytes.Buffer
	pRes, err := drv.PackArchive(ctx, "inst-1", instance.ArchivePackRequest{Path: "/mnt/projected"}, &packed)
	if err != nil || pRes.FilesPacked != 2 {
		t.Fatalf("PackArchive = (%+v, %v)", pRes, err)
	}
	if _, err := drv.PackArchive(ctx, "inst-1", instance.ArchivePackRequest{Path: "/mnt/projected", MaxFiles: 1}, io.Discard); !errors.Is(err, instance.ErrFileTooLarge) {
		t.Fatalf("PackArchive max_files = %v, want ErrFileTooLarge", err)
	}
}

func TestFakeDriverCustomProjectedMountPath(t *testing.T) {
	drv := NewDriver(WithProjectedMountPath("/mnt/assets"))
	ctx := context.Background()
	if err := drv.Create(ctx, "inst-assets", instance.Spec{Name: "shell", Workload: instance.WorkloadShell}); err != nil {
		t.Fatal(err)
	}
	if err := drv.Start(ctx, "inst-assets"); err != nil {
		t.Fatal(err)
	}

	if drv.ProjectedMountPath() != "/mnt/assets" {
		t.Fatalf("ProjectedMountPath() = %q, want /mnt/assets", drv.ProjectedMountPath())
	}
	if _, err := drv.WriteFile(ctx, "inst-assets", instance.FileWriteRequest{Path: "/mnt/assets/readme.txt"}, bytes.NewReader([]byte("asset-ok"))); err != nil {
		t.Fatalf("WriteFile(/mnt/assets): %v", err)
	}
	var got bytes.Buffer
	if _, err := drv.ReadFile(ctx, "inst-assets", instance.FileReadRequest{Path: "/mnt/assets/readme.txt"}, &got); err != nil || got.String() != "asset-ok" {
		t.Fatalf("ReadFile(/mnt/assets) = (%q, %v)", got.String(), err)
	}
	drv.SetProjectedWritable(false)
	if _, err := drv.WriteFile(ctx, "inst-assets", instance.FileWriteRequest{Path: "/mnt/assets/denied.txt"}, bytes.NewReader([]byte("no"))); !errors.Is(err, instance.ErrFilePermissionDenied) {
		t.Fatalf("WriteFile on RO /mnt/assets = %v, want ErrFilePermissionDenied", err)
	}
}
