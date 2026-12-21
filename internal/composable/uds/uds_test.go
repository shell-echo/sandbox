package uds

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestPlatformGateRejectsNonLinuxDesktopAndRootless(t *testing.T) {
	if err := checkPlatformSupportForOS("darwin", "unix:///var/run/docker.sock", DockerEnginePlatformInfo{OSType: "linux"}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("expected darwin rejected, got %v", err)
	}
	if err := checkPlatformSupportForOS("linux", "tcp://10.0.0.5:2376", DockerEnginePlatformInfo{OSType: "linux"}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("expected remote tcp host rejected, got %v", err)
	}
	if err := checkPlatformSupportForOS("linux", "unix:///var/run/docker.sock", DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Docker Desktop",
	}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("expected Docker Desktop rejected, got %v", err)
	}
	if err := checkPlatformSupportForOS("linux", "unix:///var/run/docker.sock", DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Ubuntu 24.04.1 LTS",
		SecurityOptions: []string{"name=seccomp,profile=builtin", "name=rootless"},
	}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("expected rootless rejected, got %v", err)
	}
	if err := checkPlatformSupportForOS("linux", "unix:///var/run/docker.sock", DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Ubuntu 24.04.1 LTS",
		SecurityOptions: []string{"name=seccomp,profile=builtin"},
	}); err != nil {
		t.Fatalf("expected native Linux local Docker accepted, got %v", err)
	}
}

func TestEgressSocketPlatformGate(t *testing.T) {
	if err := CheckEgressSocketPlatformSupportForOS("darwin", "unix:///var/run/docker.sock", DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Docker Desktop",
	}); !errors.Is(err, ErrUnsupportedEgressPlatform) {
		t.Fatalf("expected darwin rejected, got %v", err)
	}
	if err := CheckEgressSocketPlatformSupportForOS("linux", "tcp://10.0.0.5:2376", DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Ubuntu 24.04.1 LTS",
	}); !errors.Is(err, ErrUnsupportedEgressPlatform) {
		t.Fatalf("expected remote tcp host rejected, got %v", err)
	}
	for _, vmOS := range []string{"Docker Desktop", "OrbStack", "Rancher Desktop", "Colima", "Lima"} {
		if err := CheckEgressSocketPlatformSupportForOS("linux", "unix:///var/run/docker.sock", DockerEnginePlatformInfo{
			OSType:          "linux",
			OperatingSystem: vmOS,
		}); !errors.Is(err, ErrUnsupportedEgressPlatform) {
			t.Fatalf("expected %q rejected, got %v", vmOS, err)
		}
	}
	if err := CheckEgressSocketPlatformSupportForOS("linux", "unix:///var/run/docker.sock", DockerEnginePlatformInfo{
		OSType:          "windows",
		OperatingSystem: "Windows Server",
	}); !errors.Is(err, ErrUnsupportedEgressPlatform) {
		t.Fatalf("expected non-linux engine rejected, got %v", err)
	}
	if err := CheckEgressSocketPlatformSupportForOS("linux", "unix:///var/run/docker.sock", DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Ubuntu 24.04.5 LTS",
	}); err != nil {
		t.Fatalf("expected native Linux local Docker accepted, got %v", err)
	}
}

func TestDirManagerPrepareCleanupAndSymlinkRejection(t *testing.T) {
	// Resolve canonical /tmp so root has no symlink ancestors and stays <= 64 bytes on macOS.
	tmpBase, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		tmpBase, err = filepath.EvalSymlinks(os.TempDir())
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.MkdirTemp(tmpBase, "su")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	uid := os.Getuid()
	gid := os.Getgid()
	if uid == 0 {
		uid, gid = 1000, 1000
	}
	user := strconv.Itoa(uid) + ":" + strconv.Itoa(gid)

	mgr, err := NewDirManager(root, user)
	if err != nil {
		t.Fatalf("NewDirManager: %v", err)
	}

	hostDir, relDir, err := mgr.PrepareSlotDir("slot-vscode-1", 1)
	if err != nil {
		t.Fatalf("PrepareSlotDir: %v", err)
	}
	if err := ValidateRelDir(relDir); err != nil {
		t.Fatalf("ValidateRelDir(%q): %v", relDir, err)
	}
	if len(filepath.Join(hostDir, SocketFileName)) > MaxSocketPathBytes {
		t.Fatalf("socket path exceeds SUN_LEN bound: %s", hostDir)
	}

	// Plant a symlink inside the generation dir and ensure CleanupSlotDir deletes
	// the symlink itself without deleting the symlink's target outside root!
	outsideFile := filepath.Join(t.TempDir(), "precious.txt")
	if err := os.WriteFile(outsideFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(hostDir, SocketFileName)); err != nil {
		t.Fatal(err)
	}

	if err := mgr.CleanupSlotDir(relDir); err != nil {
		t.Fatalf("CleanupSlotDir: %v", err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("CleanupSlotDir followed symlink and touched outside file: %v", err)
	}

	// Malformed relDirs must be rejected.
	for _, bad := range []string{"../escape", "/etc/passwd", "abc/g0", "0123456789abcdef/g1/extra", "0123456789ABCDEF/g1"} {
		if err := ValidateRelDir(bad); !errors.Is(err, ErrUntrustedSocketPath) {
			t.Fatalf("ValidateRelDir(%q) = %v, want ErrUntrustedSocketPath", bad, err)
		}
	}

	// Container-created deep nested dirs + chmod 0000 subdirs inside /run/sandbox-cap
	// MUST NOT wedge CleanupSlotDir!
	hostDir2, relDir2, err := mgr.PrepareSlotDir("slot-dos", 2)
	if err != nil {
		t.Fatalf("PrepareSlotDir 2: %v", err)
	}
	cur := hostDir2
	var lockedDirs []string
	for i := 0; i < 12; i++ {
		cur = filepath.Join(cur, "d")
		if err := os.Mkdir(cur, 0o700); err != nil {
			t.Fatal(err)
		}
		lockedDirs = append(lockedDirs, cur)
	}
	if err := os.WriteFile(filepath.Join(cur, "payload"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Chmod deepest-first to 0000 so naive removal fails with EACCES.
	for i := len(lockedDirs) - 1; i >= 0; i-- {
		if err := os.Chmod(lockedDirs[i], 0o000); err != nil {
			t.Fatal(err)
		}
	}
	if err := mgr.CleanupSlotDir(relDir2); err != nil {
		t.Fatalf("CleanupSlotDir must overcome container chmod 0000 and >8 nesting: %v", err)
	}
	if _, err := os.Stat(hostDir2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected hostDir2 completely removed, stat err=%v", err)
	}
}
