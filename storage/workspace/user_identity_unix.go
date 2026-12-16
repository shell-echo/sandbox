//go:build darwin || linux

package workspace

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// VerifyWorkloadDirectoryAccess validates that the configured numeric
// runtime.docker.user ("uid:gid") matches the sandbox controller process's
// effective UID so bind-mounted POSIX and S3 scratch directories created at
// mode 0750 are genuinely readable and writable by the workload without
// weakening permissions to 0777 or relying on unverified group inheritance.
//
// When workloadUser is empty (isolated unit tests), it defaults to the current
// process's effective UID.
func VerifyWorkloadDirectoryAccess(workloadUser string) (os.FileMode, error) {
	euid := os.Geteuid()
	if strings.TrimSpace(workloadUser) == "" {
		return 0o750, nil
	}
	uid, _, err := parseNumericUserGroup(workloadUser)
	if err != nil {
		return 0, fmt.Errorf("invalid runtime.docker.user %q for workspace bind storage: %w", workloadUser, err)
	}
	if uid == euid {
		return 0o750, nil
	}
	return 0, fmt.Errorf(
		"workspace UID mismatch: runtime.docker.user=%q (uid=%d) does not match controller process euid=%d; align runtime.docker.user UID with the controller process for posix/s3 bind storage",
		workloadUser, uid, euid,
	)
}

func parseNumericUserGroup(spec string) (int, int, error) {
	parts := strings.Split(strings.TrimSpace(spec), ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return 0, 0, fmt.Errorf("expected numeric uid:gid")
	}
	uid, err := strconv.Atoi(parts[0])
	if err != nil || uid < 0 {
		return 0, 0, fmt.Errorf("invalid numeric uid")
	}
	gid, err := strconv.Atoi(parts[1])
	if err != nil || gid < 0 {
		return 0, 0, fmt.Errorf("invalid numeric gid")
	}
	return uid, gid, nil
}
