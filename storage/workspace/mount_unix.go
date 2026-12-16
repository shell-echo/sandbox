//go:build darwin || linux

package workspace

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// IsMountPoint reports whether cleanPath is an active filesystem mount point.
// On Linux it consults /proc/self/mountinfo (supporting bind mounts as well as
// distinct filesystems); on Darwin it compares st_dev with the parent directory.
func IsMountPoint(cleanPath string) (bool, error) {
	info, err := os.Lstat(cleanPath)
	if err != nil {
		return false, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("path is not a real directory")
	}
	if runtime.GOOS == "linux" {
		mounted, err := isLinuxMountInfoEntry(cleanPath)
		if err == nil {
			return mounted, nil
		}
	}
	parent := filepath.Dir(cleanPath)
	if parent == cleanPath {
		return true, nil
	}
	parentInfo, err := os.Stat(parent)
	if err != nil {
		return false, err
	}
	curStat, ok1 := info.Sys().(*syscall.Stat_t)
	parentStat, ok2 := parentInfo.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return false, fmt.Errorf("unable to inspect mount device identity")
	}
	return curStat.Dev != parentStat.Dev, nil
}

func isLinuxMountInfoEntry(cleanPath string) (bool, error) {
	resolved, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		resolved = cleanPath
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		// mountinfo format: id parent major:minor root mount_point ...
		if len(fields) < 5 {
			continue
		}
		mp := unescapeMountInfoPath(fields[4])
		if mp == cleanPath || mp == resolved {
			return true, nil
		}
	}
	return false, scanner.Err()
}

func unescapeMountInfoPath(raw string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(raw)
}
