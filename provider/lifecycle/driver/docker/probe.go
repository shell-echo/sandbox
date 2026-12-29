package docker

import (
	"context"
	"errors"
	"strings"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/client"
)

// ErrImageNotFound indicates the target image is not present on the probed Docker daemon.
var ErrImageNotFound = errors.New("docker image not found")

// DaemonProbe describes the Docker daemon reached by the same SDK client
// construction used by the Provider Docker lifecycle driver.
type DaemonProbe struct {
	ServerVersion string
	OSType        string
}

// ProbeDaemon verifies reachability and strict Linux OS compatibility using
// the exact same client.FromEnv + optional client.WithHost construction as
// New(). Both Ping.OSType and ServerVersion.Os are cross-checked so missing,
// conflicting, or non-Linux OS responses fail closed.
func ProbeDaemon(ctx context.Context, host string) (DaemonProbe, error) {
	eng, err := newMobyEngine(host)
	if err != nil {
		return DaemonProbe{}, err
	}
	defer func() { _ = eng.close() }()

	pingRes, err := eng.client.Ping(ctx, client.PingOptions{NegotiateAPIVersion: true})
	if err != nil {
		return DaemonProbe{}, err
	}
	ver, err := eng.client.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return DaemonProbe{}, err
	}
	if pingRes.OSType != "linux" || ver.Os != "linux" {
		return DaemonProbe{}, errors.New("Docker engine OS must be explicitly verified as exact \"linux\" by both Ping and ServerVersion")
	}
	return DaemonProbe{
		ServerVersion: strings.TrimSpace(ver.Version),
		OSType:        "linux",
	}, nil
}

// InspectImageArchitecture inspects a local image's normalized architecture
// ("amd64" or "arm64") against the exact Docker daemon used by New().
// host is passed verbatim without trimming so behavior matches New() exactly.
func InspectImageArchitecture(ctx context.Context, host, image string) (string, error) {
	eng, err := newMobyEngine(host)
	if err != nil {
		return "", err
	}
	defer func() { _ = eng.close() }()

	arch, err := eng.imageArchitecture(ctx, image)
	if err != nil {
		if cerrdefs.IsNotFound(err) {
			return "", ErrImageNotFound
		}
		return "", err
	}
	return arch, nil
}
