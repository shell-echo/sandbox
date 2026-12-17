// Package uds manages host-controlled per-slot-generation Unix Domain Socket
// directories and TOCTOU-resistant dialing for network-isolated Web capabilities
// on native Linux local Docker engines (P0-04).
package uds

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

var (
	ErrUnsupportedPlatform    = errors.New("composable UDS web capabilities require native Linux with a local Docker daemon")
	ErrUntrustedSocketPath    = errors.New("untrusted or invalid UDS socket path")
	ErrUntrustedSocketPeer    = errors.New("UDS peer failed UID/GID or container PID namespace verification")
	ErrSocketDirectoryInvalid = errors.New("invalid UDS socket root directory")
)

// DockerEnginePlatformInfo carries the subset of Docker Engine Info fields
// required to verify the Phase 1 native Linux local Docker boundary.
type DockerEnginePlatformInfo struct {
	OSType          string
	OperatingSystem string
	SecurityOptions []string
}

// CheckPlatformSupport enforces the Phase 1 platform boundary for UDS Web IDE
// capabilities: native Linux host, local unix:// Docker daemon, non-Desktop,
// and no unverified rootless or userns-remap topology.
func CheckPlatformSupport(configuredDockerHost string, info DockerEnginePlatformInfo) error {
	return checkPlatformSupportForOS(runtime.GOOS, configuredDockerHost, info)
}

func checkPlatformSupportForOS(goos, configuredDockerHost string, info DockerEnginePlatformInfo) error {
	if goos != "linux" {
		return fmt.Errorf("%w: unsupported host OS %q", ErrUnsupportedPlatform, goos)
	}
	effectiveHost := strings.TrimSpace(configuredDockerHost)
	if effectiveHost == "" {
		effectiveHost = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if effectiveHost != "" && !strings.HasPrefix(effectiveHost, "unix://") {
		return fmt.Errorf("%w: rejecting remote Docker host %q", ErrUnsupportedPlatform, effectiveHost)
	}
	if !strings.EqualFold(strings.TrimSpace(info.OSType), "linux") {
		return fmt.Errorf("%w: Docker engine OS %q is not linux", ErrUnsupportedPlatform, info.OSType)
	}
	lowerOS := strings.ToLower(info.OperatingSystem)
	for _, blocked := range []string{"docker desktop", "orbstack", "rancher desktop", "colima", "lima"} {
		if strings.Contains(lowerOS, blocked) {
			return fmt.Errorf("%w: virtualized Docker environment %q is not supported in Phase 1", ErrUnsupportedPlatform, info.OperatingSystem)
		}
	}
	for _, opt := range info.SecurityOptions {
		lowerOpt := strings.ToLower(opt)
		if strings.Contains(lowerOpt, "rootless") || strings.Contains(lowerOpt, "userns") {
			return fmt.Errorf("%w: unverified Docker security option %q is rejected in Phase 1", ErrUnsupportedPlatform, opt)
		}
	}
	return nil
}
