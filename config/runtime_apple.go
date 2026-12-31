package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	defaultRuntimeAppleBinaryPath       = "/usr/local/bin/container"
	defaultRuntimeAppleImage            = "alpine:3.24"
	defaultRuntimeApplePullPolicy       = DockerPullIfNotPresent
	defaultRuntimeAppleCPUs             = 1
	defaultRuntimeAppleMemoryBytes      = int64(512 << 20)
	defaultRuntimeApplePidsLimit        = int64(256)
	defaultRuntimeAppleUser             = "65532:65532"
	defaultRuntimeAppleNamespace        = "default"
	defaultRuntimeAppleNetworkMode      = "none"
	defaultRuntimeAppleOperationTimeout = 30
	defaultRuntimeApplePullTimeout      = 300
	defaultRuntimeAppleStopTimeout      = 10

	maxRuntimeAppleCPUs        = 64
	maxRuntimeAppleMemoryBytes = int64(256 << 30)
)

// RuntimeAppleContainerConfig configures the development-only single-host macOS
// Apple Container microVM runtime backend (ADR 0047). Production deployments
// reject runtime.driver = "apple_container" fail-closed.
type RuntimeAppleContainerConfig struct {
	BinaryPath              string           `toml:"binary_path" mapstructure:"binary_path"`
	Image                   string           `toml:"image" mapstructure:"image"`
	PullPolicy              DockerPullPolicy `toml:"pull_policy" mapstructure:"pull_policy"`
	CPUs                    int              `toml:"cpus" mapstructure:"cpus"`
	MemoryBytes             int64            `toml:"memory_bytes" mapstructure:"memory_bytes"`
	PidsLimit               int64            `toml:"pids_limit" mapstructure:"pids_limit"`
	User                    string           `toml:"user" mapstructure:"user"`
	Command                 []string         `toml:"command" mapstructure:"command"`
	Arch                    string           `toml:"arch" mapstructure:"arch"`
	Rosetta                 bool             `toml:"rosetta" mapstructure:"rosetta"`
	Namespace               string           `toml:"namespace" mapstructure:"namespace"`
	ControllerID            string           `toml:"controller_id" mapstructure:"controller_id"`
	ProjectedTmpfsBytes     int64            `toml:"projected_tmpfs_bytes" mapstructure:"projected_tmpfs_bytes"`
	ProjectedMountPath      string           `toml:"projected_mount_path" mapstructure:"projected_mount_path"`
	ProjectedBackingRoot    string           `toml:"projected_backing_root" mapstructure:"projected_backing_root"`
	SlotShimBinary          string           `toml:"slot_shim_binary" mapstructure:"slot_shim_binary"`
	ExecBrokerBinary        string           `toml:"exec_broker_binary" mapstructure:"exec_broker_binary"`
	NetworkMode             string           `toml:"network_mode" mapstructure:"network_mode"`
	OperationTimeoutSeconds int              `toml:"operation_timeout_seconds" mapstructure:"operation_timeout_seconds"`
	PullTimeoutSeconds      int              `toml:"pull_timeout_seconds" mapstructure:"pull_timeout_seconds"`
	StopTimeoutSeconds      int              `toml:"stop_timeout_seconds" mapstructure:"stop_timeout_seconds"`
}

func defaultRuntimeAppleContainerConfig() RuntimeAppleContainerConfig {
	return RuntimeAppleContainerConfig{
		BinaryPath:              defaultRuntimeAppleBinaryPath,
		Image:                   defaultRuntimeAppleImage,
		PullPolicy:              defaultRuntimeApplePullPolicy,
		CPUs:                    defaultRuntimeAppleCPUs,
		MemoryBytes:             defaultRuntimeAppleMemoryBytes,
		PidsLimit:               defaultRuntimeApplePidsLimit,
		User:                    defaultRuntimeAppleUser,
		Command:                 append([]string(nil), defaultRuntimeDockerCommand...),
		Namespace:               defaultRuntimeAppleNamespace,
		NetworkMode:             defaultRuntimeAppleNetworkMode,
		OperationTimeoutSeconds: defaultRuntimeAppleOperationTimeout,
		PullTimeoutSeconds:      defaultRuntimeApplePullTimeout,
		StopTimeoutSeconds:      defaultRuntimeAppleStopTimeout,
	}
}

func parseNonRootNumericUser(raw string) bool {
	uidStr, gidStr, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok || uidStr == "" || gidStr == "" {
		return false
	}
	uid, err := strconv.Atoi(uidStr)
	if err != nil || uid <= 0 {
		return false
	}
	gid, err := strconv.Atoi(gidStr)
	if err != nil || gid <= 0 {
		return false
	}
	return true
}

// EffectiveProjectedMountPath returns the configured projected mount path or
// DefaultRuntimeProjectedMountPath when unset.
func (a RuntimeAppleContainerConfig) EffectiveProjectedMountPath() string {
	if p, err := validateProjectedMountPath("runtime.apple_container.projected_mount_path", a.ProjectedMountPath); err == nil {
		return p
	}
	return DefaultRuntimeProjectedMountPath
}

func (a RuntimeAppleContainerConfig) validate(active bool) error {
	if err := validateCleanOptionalAbsPath("runtime.apple_container.projected_backing_root", a.ProjectedBackingRoot); err != nil {
		return err
	}
	if _, err := validateProjectedMountPath("runtime.apple_container.projected_mount_path", a.ProjectedMountPath); err != nil {
		return err
	}
	if err := validateCleanOptionalAbsPath("runtime.apple_container.slot_shim_binary", a.SlotShimBinary); err != nil {
		return err
	}
	if err := validateCleanOptionalAbsPath("runtime.apple_container.exec_broker_binary", a.ExecBrokerBinary); err != nil {
		return err
	}
	if !active {
		return nil
	}
	bin := strings.TrimSpace(a.BinaryPath)
	if bin == "" || bin != a.BinaryPath || strings.ContainsAny(bin, "\x00\r\n") || !filepath.IsAbs(bin) || filepath.Clean(bin) != bin || bin == "/" {
		return errors.New("runtime.apple_container.binary_path must be a clean non-root absolute path")
	}
	if strings.TrimSpace(a.Image) == "" || strings.ContainsAny(a.Image, " \t\r\n\x00") {
		return errors.New("runtime.apple_container.image is required and must not contain whitespace")
	}
	switch a.PullPolicy {
	case DockerPullNever, DockerPullIfNotPresent, DockerPullAlways:
	default:
		return fmt.Errorf("runtime.apple_container.pull_policy %q invalid", a.PullPolicy)
	}
	if a.CPUs <= 0 || a.CPUs > maxRuntimeAppleCPUs {
		return fmt.Errorf("runtime.apple_container.cpus must be between 1 and %d", maxRuntimeAppleCPUs)
	}
	if a.MemoryBytes <= 0 || a.MemoryBytes > maxRuntimeAppleMemoryBytes {
		return errors.New("runtime.apple_container.memory_bytes must be greater than zero and bounded")
	}
	if a.PidsLimit <= 0 {
		return errors.New("runtime.apple_container.pids_limit must be greater than zero")
	}
	if !parseNonRootNumericUser(a.User) {
		return errors.New("runtime.apple_container.user must be a non-root numeric uid:gid")
	}
	if len(a.Command) == 0 || strings.TrimSpace(a.Command[0]) == "" {
		return errors.New("runtime.apple_container.command is required")
	}
	for _, arg := range a.Command {
		if strings.ContainsRune(arg, 0) {
			return errors.New("runtime.apple_container.command must not contain NUL bytes")
		}
	}
	switch strings.TrimSpace(a.Arch) {
	case "", "arm64", "amd64":
	default:
		return fmt.Errorf("runtime.apple_container.arch %q invalid (allowed: arm64, amd64)", a.Arch)
	}
	if !validWorkspaceNamespace(a.Namespace) {
		return errors.New("runtime.apple_container.namespace must contain 1-63 letters, digits, dots, underscores, or hyphens")
	}
	if !validWorkspaceNamespace(a.ControllerID) {
		return errors.New("runtime.apple_container.controller_id is required and must contain 1-63 safe characters")
	}
	if a.ProjectedTmpfsBytes != 0 && (a.ProjectedTmpfsBytes < MinRuntimeDockerProjectedTmpfsBytes || a.ProjectedTmpfsBytes > MaxRuntimeDockerProjectedTmpfsBytes) {
		return fmt.Errorf("runtime.apple_container.projected_tmpfs_bytes must be 0 or between %d and %d", MinRuntimeDockerProjectedTmpfsBytes, MaxRuntimeDockerProjectedTmpfsBytes)
	}
	if netMode := strings.TrimSpace(a.NetworkMode); netMode != "" && netMode != defaultRuntimeAppleNetworkMode {
		return fmt.Errorf("runtime.apple_container.network_mode %q invalid (only %q is supported)", a.NetworkMode, defaultRuntimeAppleNetworkMode)
	}
	if a.OperationTimeoutSeconds <= 0 {
		return errors.New("runtime.apple_container.operation_timeout_seconds must be greater than zero")
	}
	if a.PullTimeoutSeconds <= 0 {
		return errors.New("runtime.apple_container.pull_timeout_seconds must be greater than zero")
	}
	if a.StopTimeoutSeconds < 0 {
		return errors.New("runtime.apple_container.stop_timeout_seconds must not be negative")
	}
	return nil
}
