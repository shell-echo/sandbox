package cmd

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/config"
	dockerdriver "github.com/shell-echo/sandbox/driver/docker"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/s3client"
	"github.com/shell-echo/sandbox/internal/secretfile"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/dockervolume"
	"github.com/shell-echo/sandbox/storage/workspace/posix"
	ws3 "github.com/shell-echo/sandbox/storage/workspace/s3"
	"github.com/shell-echo/sandbox/storage/workspace/snapshot"
)

const (
	maxWorkspaceS3CredentialsBytes int64 = 4 << 10
	maxWorkspaceS3CABytes          int64 = 256 << 10
)

type workspaceS3Credentials struct {
	AccessKeyID  string `json:"access_key_id"`
	SecretKey    string `json:"secret_key"`
	SessionToken string `json:"session_token,omitempty"`
}

func noOpWorkspaceClose() error { return nil }

func validateWorkspaceStorageTopology(application *config.ApplicationConfig, runtimeConfig *config.RuntimeConfig, repositoryConfig *config.RepositoryConfig) error {
	if runtimeConfig == nil || runtimeConfig.Driver != config.RuntimeDockerDriver {
		return nil
	}
	ws := runtimeConfig.Docker.WorkspaceStorage
	mode := ws.EffectiveMode()
	if mode == config.WorkspaceStorageDockerVolume {
		return nil
	}
	if repositoryConfig == nil || repositoryConfig.Driver != config.RepositoryFileDriver {
		return fmt.Errorf("workspace_storage mode %q requires repository.driver=\"file\"", mode)
	}
	if application != nil && application.Mode == config.ApplicationProductionMode && mode == config.WorkspaceStoragePOSIX && !ws.POSIX.EffectiveRequireMount() {
		return errors.New("production mode requires runtime.docker.workspace_storage.posix.require_mount=true")
	}

	isProd := application != nil && application.Mode == config.ApplicationProductionMode
	disableAuto := isProd || !runtimeConfig.Docker.EffectiveAutoDetectSocket()
	effectiveDockerHost, hostSource := dockerdriver.ResolveEffectiveDockerHost(runtimeConfig.Docker.Host, disableAuto)
	if effectiveDockerHost != "" && !strings.HasPrefix(effectiveDockerHost, "unix://") {
		if hostSource == dockerdriver.DockerHostSourceDockerContext || hostSource == dockerdriver.DockerHostSourceAutoSocket {
			return fmt.Errorf("workspace_storage mode %q requires a local Docker daemon (unix socket), rejecting non-unix host from source=%s", mode, hostSource)
		}
		return fmt.Errorf("workspace_storage mode %q requires a local Docker daemon (unix socket or default local host), rejecting remote host %q", mode, effectiveDockerHost)
	}

	repoPath, err := filepath.Abs(repositoryConfig.File.Path)
	if err != nil {
		return fmt.Errorf("resolve repository path: %w", err)
	}
	repoDir := filepath.Dir(repoPath)

	switch mode {
	case config.WorkspaceStoragePOSIX:
		if dirOverlaps(ws.POSIX.Root, repoDir) {
			return errors.New("workspace_storage.posix.root must not overlap with repository.file.path directory")
		}
	case config.WorkspaceStorageS3:
		if dirOverlaps(ws.S3.ScratchRoot, repoDir) {
			return errors.New("workspace_storage.s3.scratch_root must not overlap with repository.file.path directory")
		}
	}
	return nil
}

func newWorkspaceCoordinator(application *config.ApplicationConfig, runtimeConfig *config.RuntimeConfig, repositoryConfig *config.RepositoryConfig) (instance.WorkspaceCoordinator, func() error, error) {
	if runtimeConfig == nil {
		return nil, noOpWorkspaceClose, nil
	}
	if runtimeConfig.Driver == config.RuntimeAppleContainerDriver {
		ns := strings.TrimSpace(runtimeConfig.AppleContainer.Namespace)
		if ns == "" {
			ns = "default"
		}
		registryPath := ""
		if repositoryConfig != nil && repositoryConfig.Driver == config.RepositoryFileDriver && repositoryConfig.File.Path != "" {
			registryPath = filepath.Clean(repositoryConfig.File.Path) + ".workspace-bindings.json"
		}
		registry, err := workspace.OpenRegistry(registryPath)
		if err != nil {
			return nil, noOpWorkspaceClose, fmt.Errorf("open workspace binding registry: %w", err)
		}
		manager, err := workspace.NewManager(ns, dockervolume.New(), registry)
		if err != nil {
			_ = registry.Close()
			return nil, noOpWorkspaceClose, err
		}
		return manager, registry.Close, nil
	}
	if runtimeConfig.Driver != config.RuntimeDockerDriver {
		return nil, noOpWorkspaceClose, nil
	}
	if err := validateWorkspaceStorageTopology(application, runtimeConfig, repositoryConfig); err != nil {
		return nil, noOpWorkspaceClose, err
	}

	wsCfg := runtimeConfig.Docker.WorkspaceStorage
	namespace := wsCfg.EffectiveNamespace(runtimeConfig.Docker.Namespace)

	var backend workspace.Backend
	switch wsCfg.EffectiveMode() {
	case config.WorkspaceStorageDockerVolume:
		backend = dockervolume.New()

	case config.WorkspaceStoragePOSIX:
		b, err := posix.New(posix.Config{
			Root:         wsCfg.POSIX.Root,
			RequireMount: wsCfg.POSIX.EffectiveRequireMount(),
			StorageID:    wsCfg.POSIX.StorageID,
			WorkloadUser: runtimeConfig.Docker.User,
		})
		if err != nil {
			return nil, noOpWorkspaceClose, fmt.Errorf("initialize posix workspace backend: %w", err)
		}
		backend = b

	case config.WorkspaceStorageS3:
		s3Client, err := buildWorkspaceS3Client(wsCfg.S3)
		if err != nil {
			return nil, noOpWorkspaceClose, err
		}
		b, err := ws3.New(ws3.Config{
			Client:         s3Client,
			ScratchRoot:    wsCfg.S3.ScratchRoot,
			WorkloadUser:   runtimeConfig.Docker.User,
			HydrateTimeout: time.Duration(wsCfg.S3.EffectiveHydrateTimeoutSeconds()) * time.Second,
			FlushTimeout:   time.Duration(wsCfg.S3.EffectiveFlushTimeoutSeconds()) * time.Second,
			Limits: snapshot.Limits{
				MaxArchiveBytes:  wsCfg.S3.EffectiveMaxArchiveBytes(),
				MaxExpandedBytes: wsCfg.S3.EffectiveMaxExpandedBytes(),
				MaxFileBytes:     wsCfg.S3.EffectiveMaxFileBytes(),
				MaxEntries:       wsCfg.S3.EffectiveMaxEntries(),
				MaxPathDepth:     wsCfg.S3.EffectiveMaxPathDepth(),
				MaxPathBytes:     wsCfg.S3.EffectiveMaxPathBytes(),
			},
			MaxConcurrentTransfers: wsCfg.S3.EffectiveMaxConcurrentTransfers(),
			ChunkSize:              wsCfg.S3.ChunkSize,
			ChunkCacheMaxBytes:     wsCfg.S3.ChunkCacheMaxBytes,
			ChunkCacheWatermarkPct: wsCfg.S3.ChunkCacheWatermarkPct,
			ChunkCacheTTL:          wsCfg.S3.EffectiveChunkCacheTTL(),
			ChunkSubPrefix:         wsCfg.S3.EffectiveChunkSubPrefix(),
			DisableMultiSlot:       wsCfg.S3.DisableMultiSlot,
		})
		if err != nil {
			return nil, noOpWorkspaceClose, fmt.Errorf("initialize s3 workspace backend: %w", err)
		}
		backend = b

	default:
		return nil, noOpWorkspaceClose, fmt.Errorf("unsupported workspace storage mode %q", wsCfg.Mode)
	}

	// Derive binding registry filename uniquely from repository.file.path so two
	// repositories in the same directory never collide on a shared registry lock (P2-07).
	registryPath := ""
	if repositoryConfig != nil && repositoryConfig.Driver == config.RepositoryFileDriver {
		registryPath = filepath.Clean(repositoryConfig.File.Path) + ".workspace-bindings.json"
	}
	registry, err := workspace.OpenRegistry(registryPath)
	if err != nil {
		return nil, noOpWorkspaceClose, fmt.Errorf("open workspace binding registry: %w", err)
	}
	manager, err := workspace.NewManager(namespace, backend, registry)
	if err != nil {
		_ = registry.Close()
		return nil, noOpWorkspaceClose, err
	}
	return manager, registry.Close, nil
}

func buildWorkspaceS3Client(cfg config.WorkspaceS3StorageConfig) (*s3client.Client, error) {
	rawCreds, err := secretfile.Read(cfg.CredentialsFile, maxWorkspaceS3CredentialsBytes)
	if err != nil {
		return nil, errors.New("load workspace s3 credentials: invalid or unreadable private mode-0600 file")
	}
	var creds workspaceS3Credentials
	dec := json.NewDecoder(bytes.NewReader(rawCreds))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&creds); err != nil {
		return nil, errors.New("parse workspace s3 credentials: invalid JSON")
	}
	var trailing any
	if !errors.Is(dec.Decode(&trailing), io.EOF) {
		return nil, errors.New("parse workspace s3 credentials: unexpected trailing data")
	}
	if strings.TrimSpace(creds.AccessKeyID) == "" || strings.TrimSpace(creds.SecretKey) == "" {
		return nil, errors.New("parse workspace s3 credentials: access_key_id and secret_key are required")
	}

	var tlsCfg *tls.Config
	if cfg.CAFile != "" {
		caPEM, err := secretfile.Read(cfg.CAFile, maxWorkspaceS3CABytes)
		if err != nil {
			return nil, errors.New("load workspace s3 CA bundle: invalid or unreadable private file")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("load workspace s3 CA bundle: no valid PEM certificates")
		}
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
	}

	client, err := s3client.New(s3client.Config{
		Endpoint:        cfg.Endpoint,
		Bucket:          cfg.Bucket,
		Region:          cfg.Region,
		AddressingStyle: s3client.AddressingStyle(cfg.AddressingStyle),
		KeyPrefix:       cfg.EffectiveKeyPrefix(),
		Credentials: s3client.Credentials{
			AccessKeyID:  creds.AccessKeyID,
			SecretKey:    creds.SecretKey,
			SessionToken: creds.SessionToken,
		},
		TLSConfig:      tlsCfg,
		RequestTimeout: time.Duration(cfg.EffectiveRequestTimeoutSeconds()) * time.Second,
		AllowedHosts:   cfg.AllowedHosts,
	})
	if err != nil {
		return nil, errors.New("construct workspace s3 client: invalid configuration")
	}
	return client, nil
}

// dirOverlaps resolves symlinks when paths exist so symlink aliases cannot hide
// dangerous overlap between scratch/posix roots and the repository directory (P2-06).
func dirOverlaps(a, b string) bool {
	ca := resolveForOverlap(a)
	cb := resolveForOverlap(b)
	return isSubOrEqual(ca, cb) || isSubOrEqual(cb, ca)
}

func resolveForOverlap(p string) string {
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}
	parent := filepath.Dir(clean)
	if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
		return filepath.Join(filepath.Clean(resolvedParent), filepath.Base(clean))
	}
	return clean
}

func isSubOrEqual(candidate, base string) bool {
	if candidate == base {
		return true
	}
	rel, err := filepath.Rel(base, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
