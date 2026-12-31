package config

import (
	"errors"
	"fmt"

	"github.com/spf13/viper"
)

const (
	defaultRuntimeDriver                       = RuntimeFakeDriver
	defaultRuntimeDockerImage                  = "alpine:3.24"
	defaultRuntimeDockerPullPolicy             = DockerPullIfNotPresent
	defaultRuntimeDockerMemoryBytes      int64 = 512 << 20
	defaultRuntimeDockerNanoCPUs         int64 = 1_000_000_000
	defaultRuntimeDockerPidsLimit        int64 = 256
	defaultRuntimeDockerOperationTimeout       = 30
	defaultRuntimeDockerPullTimeout            = 300
	defaultRuntimeDockerStopTimeout            = 10
	defaultRuntimeDockerUser                   = "65532:65532"
	defaultRuntimeDockerNamespace              = "default"

	// DefaultRuntimeProjectedMountPath is the default container mount target for
	// optional bounded projected/read-only auxiliary mounts.
	DefaultRuntimeProjectedMountPath = "/mnt/projected"

	// MinRuntimeDockerProjectedTmpfsBytes and MaxRuntimeDockerProjectedTmpfsBytes
	// bound optional per-instance projected tmpfs mounts (0 disables).
	MinRuntimeDockerProjectedTmpfsBytes int64 = 1 << 20   // 1 MiB
	MaxRuntimeDockerProjectedTmpfsBytes int64 = 256 << 20 // 256 MiB
)

var defaultRuntimeDockerCommand = []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"}

// RuntimeDriver identifies the configured runtime backend.
type RuntimeDriver string

const (
	RuntimeFakeDriver           RuntimeDriver = "fake"
	RuntimeDockerDriver         RuntimeDriver = "docker"
	RuntimeKubernetesDriver     RuntimeDriver = "kubernetes"
	RuntimeAppleContainerDriver RuntimeDriver = "apple_container"
)

// DockerPullPolicy controls when the Docker driver pulls its configured image.
type DockerPullPolicy string

const (
	DockerPullNever        DockerPullPolicy = "never"
	DockerPullIfNotPresent DockerPullPolicy = "if_not_present"
	DockerPullAlways       DockerPullPolicy = "always"
)

// IsValidDockerOCIRuntime reports whether name is an empty string (Docker daemon
// default) or a reviewed OCI runtime name supported for container isolation.
func IsValidDockerOCIRuntime(name string) bool {
	switch name {
	case "", "runc", "runsc", "kata", "kata-runtime", "kata-qemu", "kata-clh", "kata-fc", "sysbox-runc":
		return true
	default:
		return false
	}
}

// IsIsolatedDockerOCIRuntime reports whether name selects a non-runc OCI
// runtime (such as gVisor runsc or Kata microVM) that isolates guest PID
// namespaces from the host kernel.
func IsIsolatedDockerOCIRuntime(name string) bool {
	return name != "" && name != "runc" && IsValidDockerOCIRuntime(name)
}

// RuntimeDockerConfig contains process-wide defaults for Docker-backed shell
// instances. Per-instance policy belongs in the instance model once the API
// exposes resource customization.
type RuntimeDockerConfig struct {
	Host                    string                 `mapstructure:"host"`
	OCIRuntime              string                 `mapstructure:"oci_runtime"`
	Image                   string                 `mapstructure:"image"`
	PullPolicy              DockerPullPolicy       `mapstructure:"pull_policy"`
	MemoryBytes             int64                  `mapstructure:"memory_bytes"`
	NanoCPUs                int64                  `mapstructure:"nano_cpus"`
	PidsLimit               int64                  `mapstructure:"pids_limit"`
	OperationTimeoutSeconds int                    `mapstructure:"operation_timeout_seconds"`
	PullTimeoutSeconds      int                    `mapstructure:"pull_timeout_seconds"`
	StopTimeoutSeconds      int                    `mapstructure:"stop_timeout_seconds"`
	User                    string                 `mapstructure:"user"`
	Command                 []string               `mapstructure:"command"`
	Namespace               string                 `mapstructure:"namespace"`
	ControllerID            string                 `mapstructure:"controller_id"`
	ProjectedTmpfsBytes     int64                  `mapstructure:"projected_tmpfs_bytes"`
	ProjectedMountPath      string                 `mapstructure:"projected_mount_path"`
	ExecBrokerBinary        string                 `mapstructure:"exec_broker_binary"`
	AutoDetectSocket        *bool                  `mapstructure:"auto_detect_socket"`
	WorkspaceStorage        WorkspaceStorageConfig `mapstructure:"workspace_storage"`
}

// EffectiveAutoDetectSocket reports whether development-mode Docker socket
// auto-detection is enabled (defaults to true when unset; production mode
// always fails closed and disables auto-detection regardless of this setting).
func (c RuntimeDockerConfig) EffectiveAutoDetectSocket() bool {
	if c.AutoDetectSocket == nil {
		return true
	}
	return *c.AutoDetectSocket
}

// EffectiveProjectedMountPath returns the configured projected mount path or
// DefaultRuntimeProjectedMountPath when unset.
func (c RuntimeDockerConfig) EffectiveProjectedMountPath() string {
	if p, err := validateProjectedMountPath("runtime.docker.projected_mount_path", c.ProjectedMountPath); err == nil {
		return p
	}
	return DefaultRuntimeProjectedMountPath
}

func validateProjectedMountPath(field, raw string) (string, error) {
	if raw == "" {
		return DefaultRuntimeProjectedMountPath, nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] == 0 || raw[i] == '\r' || raw[i] == '\n' {
			return "", fmt.Errorf("%s must not contain control characters", field)
		}
	}
	const prefix = "/mnt/"
	if len(raw) <= len(prefix) || raw[:len(prefix)] != prefix || raw[len(raw)-1] == '/' {
		return "", fmt.Errorf("%s must be a clean /mnt/<name> path", field)
	}
	seg := raw[len(prefix):]
	if seg == "user-data" || len(seg) > 32 {
		return "", fmt.Errorf("%s must be a single segment under /mnt/ distinct from /mnt/user-data", field)
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		isLowerNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isLowerNum {
				return "", fmt.Errorf("%s segment must start with a lowercase letter or digit", field)
			}
			continue
		}
		if !isLowerNum && c != '.' && c != '_' && c != '-' {
			return "", fmt.Errorf("%s segment contains invalid character %q", field, c)
		}
	}
	return raw, nil
}

// RuntimeConfig selects the runtime backend and configures its implementation.
type RuntimeConfig struct {
	Driver         RuntimeDriver               `mapstructure:"driver"`
	Docker         RuntimeDockerConfig         `mapstructure:"docker"`
	Kubernetes     RuntimeKubernetesConfig     `mapstructure:"kubernetes"`
	AppleContainer RuntimeAppleContainerConfig `mapstructure:"apple_container"`
}

func (c *RuntimeConfig) validate() error {
	switch c.Driver {
	case RuntimeFakeDriver, RuntimeDockerDriver, RuntimeKubernetesDriver, RuntimeAppleContainerDriver:
	default:
		return fmt.Errorf("runtime.driver %q invalid (%s|%s|%s|%s)", c.Driver, RuntimeFakeDriver, RuntimeDockerDriver, RuntimeKubernetesDriver, RuntimeAppleContainerDriver)
	}
	if err := c.Kubernetes.validate(c.Driver == RuntimeKubernetesDriver); err != nil {
		return err
	}
	if err := c.AppleContainer.validate(c.Driver == RuntimeAppleContainerDriver); err != nil {
		return err
	}
	if err := validateCleanOptionalAbsPath("runtime.docker.exec_broker_binary", c.Docker.ExecBrokerBinary); err != nil {
		return err
	}
	if c.Driver != RuntimeDockerDriver {
		return nil
	}
	if !IsValidDockerOCIRuntime(c.Docker.OCIRuntime) {
		return fmt.Errorf("runtime.docker.oci_runtime %q invalid (allowed: runc, runsc, kata, kata-runtime, kata-qemu, kata-clh, kata-fc, sysbox-runc)", c.Docker.OCIRuntime)
	}
	if c.Docker.Image == "" {
		return errors.New("runtime.docker.image is required")
	}
	switch c.Docker.PullPolicy {
	case DockerPullNever, DockerPullIfNotPresent, DockerPullAlways:
	default:
		return fmt.Errorf("runtime.docker.pull_policy %q invalid", c.Docker.PullPolicy)
	}
	if c.Docker.MemoryBytes <= 0 {
		return errors.New("runtime.docker.memory_bytes must be greater than zero")
	}
	if c.Docker.NanoCPUs <= 0 {
		return errors.New("runtime.docker.nano_cpus must be greater than zero")
	}
	if c.Docker.PidsLimit <= 0 {
		return errors.New("runtime.docker.pids_limit must be greater than zero")
	}
	if c.Docker.OperationTimeoutSeconds <= 0 {
		return errors.New("runtime.docker.operation_timeout_seconds must be greater than zero")
	}
	if c.Docker.PullTimeoutSeconds <= 0 {
		return errors.New("runtime.docker.pull_timeout_seconds must be greater than zero")
	}
	if c.Docker.StopTimeoutSeconds < 0 {
		return errors.New("runtime.docker.stop_timeout_seconds must not be negative")
	}
	if c.Docker.User == "" {
		return errors.New("runtime.docker.user is required")
	}
	if len(c.Docker.Command) == 0 {
		return errors.New("runtime.docker.command is required")
	}
	if c.Docker.Namespace == "" {
		return errors.New("runtime.docker.namespace is required")
	}
	if c.Docker.ControllerID == "" {
		return errors.New("runtime.docker.controller_id is required")
	}
	if c.Docker.ProjectedTmpfsBytes != 0 && (c.Docker.ProjectedTmpfsBytes < MinRuntimeDockerProjectedTmpfsBytes || c.Docker.ProjectedTmpfsBytes > MaxRuntimeDockerProjectedTmpfsBytes) {
		return fmt.Errorf("runtime.docker.projected_tmpfs_bytes must be 0 or between %d and %d", MinRuntimeDockerProjectedTmpfsBytes, MaxRuntimeDockerProjectedTmpfsBytes)
	}
	if _, err := validateProjectedMountPath("runtime.docker.projected_mount_path", c.Docker.ProjectedMountPath); err != nil {
		return err
	}
	if err := c.Docker.WorkspaceStorage.validate(c.Docker.Namespace); err != nil {
		return err
	}
	return nil
}

func (c *RuntimeConfig) load(v *viper.Viper) error {
	if err := bindEnvDefaults(v, "runtime", defaultRuntimeConfig()); err != nil {
		return fmt.Errorf("bind config %q: %w", "runtime", err)
	}

	var wrap struct {
		Runtime RuntimeConfig `mapstructure:"runtime"`
	}
	if err := v.Unmarshal(&wrap); err != nil {
		return fmt.Errorf("parse config %q: %w", "runtime", err)
	}
	if wsSection := v.Sub("runtime.docker.workspace_storage"); wsSection != nil {
		// Validate strictly against unknown fields in file/sub-section config
		// WITHOUT overwriting the env-bound values decoded into wrap above
		// (Viper v1.21 Sub() does not inherit parent BindEnv registrations).
		var strictCheck WorkspaceStorageConfig
		if err := wsSection.UnmarshalExact(&strictCheck); err != nil {
			return fmt.Errorf("parse config %q: %w", "runtime.docker.workspace_storage", err)
		}
	}
	if k8sSection := v.Sub("runtime.kubernetes"); k8sSection != nil {
		var strictK8s RuntimeKubernetesConfig
		if err := k8sSection.UnmarshalExact(&strictK8s); err != nil {
			return fmt.Errorf("parse config %q: %w", "runtime.kubernetes", err)
		}
	}
	if appleSection := v.Sub("runtime.apple_container"); appleSection != nil {
		var strictApple RuntimeAppleContainerConfig
		if err := appleSection.UnmarshalExact(&strictApple); err != nil {
			return fmt.Errorf("parse config %q: %w", "runtime.apple_container", err)
		}
	}
	*c = wrap.Runtime
	return c.validate()
}

func defaultRuntimeConfig() *RuntimeConfig {
	return &RuntimeConfig{
		Driver: defaultRuntimeDriver,
		Docker: RuntimeDockerConfig{
			Image:                   defaultRuntimeDockerImage,
			PullPolicy:              defaultRuntimeDockerPullPolicy,
			MemoryBytes:             defaultRuntimeDockerMemoryBytes,
			NanoCPUs:                defaultRuntimeDockerNanoCPUs,
			PidsLimit:               defaultRuntimeDockerPidsLimit,
			OperationTimeoutSeconds: defaultRuntimeDockerOperationTimeout,
			PullTimeoutSeconds:      defaultRuntimeDockerPullTimeout,
			StopTimeoutSeconds:      defaultRuntimeDockerStopTimeout,
			User:                    defaultRuntimeDockerUser,
			Command:                 append([]string(nil), defaultRuntimeDockerCommand...),
			Namespace:               defaultRuntimeDockerNamespace,
			WorkspaceStorage:        defaultWorkspaceStorageConfig(),
		},
		Kubernetes:     defaultRuntimeKubernetesConfig(),
		AppleContainer: defaultRuntimeAppleContainerConfig(),
	}
}

// Runtime is the committed runtime configuration, initialized to defaults and
// replaced only after Load validates every registered section.
var Runtime = defaultRuntimeConfig()

func init() {
	register(func(v *viper.Viper) (commit, error) {
		c := &RuntimeConfig{}
		if err := c.load(v); err != nil {
			return nil, err
		}
		return func() error { Runtime = c; return nil }, nil
	})
}
