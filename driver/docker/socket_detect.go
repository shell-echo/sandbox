package docker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Sanitized Docker host resolution source enums. Never emit raw $HOME socket
// paths in API errors, logs, or telemetry; emit only these closed source values.
const (
	DockerHostSourceConfig        = "config"
	DockerHostSourceEnv           = "env"
	DockerHostSourceDockerContext = "docker_context"
	DockerHostSourceAutoSocket    = "auto_socket"
	DockerHostSourceDefault       = "default"

	// DefaultDockerSocketHost is the canonical Unix socket fallback endpoint.
	DefaultDockerSocketHost = "unix:///var/run/docker.sock"

	dockerSocketProbeTimeout = 200 * time.Millisecond
	maxDockerConfigFileBytes = 1 << 20 // 1 MiB cap for ~/.docker JSON reads
)

// devDockerSocketRelPaths lists the well-known local developer Docker daemon
// Unix socket paths relative to $HOME, probed in deterministic order ONLY in
// non-production mode.
var devDockerSocketRelPaths = []string{
	filepath.Join(".docker", "run", "docker.sock"),
	filepath.Join(".colima", "default", "docker.sock"),
	filepath.Join(".config", "colima", "default", "docker.sock"),
	filepath.Join(".orbstack", "run", "docker.sock"),
	filepath.Join(".rd", "docker.sock"),
}

type dockerCLIConfig struct {
	CurrentContext string `json:"currentContext"`
}

type dockerContextMeta struct {
	Name      string `json:"Name"`
	Endpoints map[string]struct {
		Host string `json:"Host"`
	} `json:"Endpoints"`
}

// ResolveEffectiveDockerHost resolves the Docker Engine endpoint and its
// sanitized source enum according to strict precedence:
//  1. cfgHost (non-empty) -> "config"
//  2. DOCKER_HOST env var -> "env"
//  3. [dev only, !productionMode] active Docker context from
//     ~/.docker/config.json + ~/.docker/contexts/meta/<sha256>/meta.json -> "docker_context"
//  4. [dev only, !productionMode] live Unix socket probe (os.ModeSocket + 200ms
//     dial) across Docker Desktop, Colima, OrbStack, and Rancher Desktop -> "auto_socket"
//  5. unix:///var/run/docker.sock -> "default"
//
// Fail-closed production invariant: when productionMode is true, steps (3) and
// (4) are completely bypassed so production deployments never silently bind to
// developer home-directory sockets.
func ResolveEffectiveDockerHost(cfgHost string, productionMode bool) (host string, source string) {
	if trimmed := strings.TrimSpace(cfgHost); trimmed != "" {
		return trimmed, DockerHostSourceConfig
	}
	if envHost := strings.TrimSpace(os.Getenv("DOCKER_HOST")); envHost != "" {
		return envHost, DockerHostSourceEnv
	}
	if productionMode {
		return DefaultDockerSocketHost, DockerHostSourceDefault
	}

	homeDir, err := os.UserHomeDir()
	if err == nil && strings.TrimSpace(homeDir) != "" {
		ctxEndpoint, ctxLive := resolveDockerContextHost(homeDir)
		if ctxEndpoint != "" && ctxLive {
			return ctxEndpoint, DockerHostSourceDockerContext
		}
		if autoHost := probeWellKnownDevSockets(homeDir); autoHost != "" {
			return autoHost, DockerHostSourceAutoSocket
		}
		// If an explicit non-default Docker context was configured in
		// ~/.docker/config.json and no other local socket is live, preserve the
		// configured context endpoint rather than silently falling back to
		// /var/run/docker.sock.
		if ctxEndpoint != "" {
			return ctxEndpoint, DockerHostSourceDockerContext
		}
	}

	return DefaultDockerSocketHost, DockerHostSourceDefault
}

func resolveDockerContextHost(homeDir string) (endpoint string, live bool) {
	cfgBytes, err := readBoundedFile(filepath.Join(homeDir, ".docker", "config.json"), maxDockerConfigFileBytes)
	if err != nil {
		return "", false
	}
	var cliCfg dockerCLIConfig
	if err := json.Unmarshal(cfgBytes, &cliCfg); err != nil {
		return "", false
	}
	ctxName := strings.TrimSpace(cliCfg.CurrentContext)
	if ctxName == "" || ctxName == "default" {
		return "", false
	}

	sum := sha256.Sum256([]byte(ctxName))
	metaPath := filepath.Join(homeDir, ".docker", "contexts", "meta", hex.EncodeToString(sum[:]), "meta.json")
	metaBytes, err := readBoundedFile(metaPath, maxDockerConfigFileBytes)
	if err != nil {
		return "", false
	}
	var meta dockerContextMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return "", false
	}
	if meta.Name != "" && meta.Name != ctxName {
		return "", false
	}
	ep, ok := meta.Endpoints["docker"]
	if !ok {
		return "", false
	}
	host := strings.TrimSpace(ep.Host)
	if host == "" {
		return "", false
	}
	if strings.HasPrefix(host, "unix://") {
		sockPath := strings.TrimPrefix(host, "unix://")
		return host, probeUnixSocket(sockPath)
	}
	// Non-Unix endpoints (tcp://, ssh://, https://) are returned directly
	// without performing a Unix socket dial probe.
	return host, true
}

func probeWellKnownDevSockets(homeDir string) string {
	for _, rel := range devDockerSocketRelPaths {
		candidate := filepath.Join(homeDir, rel)
		if probeUnixSocket(candidate) {
			return "unix://" + candidate
		}
	}
	return ""
}

func probeUnixSocket(sockPath string) bool {
	if sockPath == "" {
		return false
	}
	info, err := os.Stat(sockPath)
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeSocket == 0 {
		return false
	}
	conn, err := net.DialTimeout("unix", sockPath, dockerSocketProbeTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("config file exceeds size limit")
	}
	return data, nil
}

// sanitizeDockerConnectError ensures developer $HOME socket paths resolved via
// docker_context or auto_socket are never leaked in returned error strings.
func sanitizeDockerConnectError(operation, source string, err error) error {
	if err == nil {
		return nil
	}
	if source != DockerHostSourceDockerContext && source != DockerHostSourceAutoSocket {
		return fmt.Errorf("%s: %w", operation, err)
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s (source=%s): %w", operation, source, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s (source=%s): %w", operation, source, context.DeadlineExceeded)
	}
	if strings.Contains(err.Error(), "unsupported Docker engine OS") {
		return fmt.Errorf("%s (source=%s): %w", operation, source, err)
	}
	return fmt.Errorf("%s (source=%s): docker daemon unreachable", operation, source)
}
