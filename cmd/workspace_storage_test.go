package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/config"
)

func TestWorkspaceStorageTopologyAndCredentialsLoading(t *testing.T) {
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "repo")
	scratchDir := filepath.Join(dir, "scratch")
	posixDir := filepath.Join(dir, "posix")
	secretDir := filepath.Join(dir, "secrets")
	for _, d := range []string{repoDir, scratchDir, posixDir, secretDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	repoCfg := &config.RepositoryConfig{
		Driver: config.RepositoryFileDriver,
		File:   config.RepositoryFileConfig{Path: filepath.Join(repoDir, "instances.json")},
	}

	// Remote Docker Host must be rejected for posix and s3 bind modes.
	remotePosix := &config.RuntimeConfig{
		Driver: config.RuntimeDockerDriver,
		Docker: config.RuntimeDockerConfig{
			Host:      "tcp://10.0.0.5:2376",
			Namespace: "prod",
			User:      fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()),
			WorkspaceStorage: config.WorkspaceStorageConfig{
				Mode:  config.WorkspaceStoragePOSIX,
				POSIX: config.WorkspacePOSIXStorageConfig{Root: posixDir},
			},
		},
	}
	if err := validateWorkspaceStorageTopology(nil, remotePosix, repoCfg); err == nil {
		t.Fatal("expected remote Docker host to be rejected for posix mode")
	}

	// Production mode requires posix.require_mount=true.
	fBool := false
	prodNoMount := &config.RuntimeConfig{
		Driver: config.RuntimeDockerDriver,
		Docker: config.RuntimeDockerConfig{
			Host:      "unix:///var/run/docker.sock",
			Namespace: "prod",
			User:      fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()),
			WorkspaceStorage: config.WorkspaceStorageConfig{
				Mode:  config.WorkspaceStoragePOSIX,
				POSIX: config.WorkspacePOSIXStorageConfig{Root: posixDir, RequireMount: &fBool},
			},
		},
	}
	if err := validateWorkspaceStorageTopology(&config.ApplicationConfig{Mode: config.ApplicationProductionMode}, prodNoMount, repoCfg); err == nil {
		t.Fatal("expected production mode to reject posix.require_mount=false")
	}

	// Overlapping scratch_root with repository directory must be rejected.
	overlapS3 := &config.RuntimeConfig{
		Driver: config.RuntimeDockerDriver,
		Docker: config.RuntimeDockerConfig{
			Host:      "unix:///var/run/docker.sock",
			Namespace: "prod",
			User:      fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()),
			WorkspaceStorage: config.WorkspaceStorageConfig{
				Mode: config.WorkspaceStorageS3,
				S3: config.WorkspaceS3StorageConfig{
					ScratchRoot: repoDir,
				},
			},
		},
	}
	if err := validateWorkspaceStorageTopology(nil, overlapS3, repoCfg); err == nil {
		t.Fatal("expected overlapping scratch_root and repository dir to fail")
	}

	// Valid S3 coordinator construction with mode-0600 credentials file and matching UID:GID succeeds.
	credsPath := filepath.Join(secretDir, "workspace-s3.json")
	if err := os.WriteFile(credsPath, []byte(`{"access_key_id":"AKID_WS","secret_key":"SECRET_WS_NEVER_LEAK"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	validS3 := &config.RuntimeConfig{
		Driver: config.RuntimeDockerDriver,
		Docker: config.RuntimeDockerConfig{
			Host:      "unix:///var/run/docker.sock",
			Namespace: "deerflow-prod",
			User:      fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()),
			WorkspaceStorage: config.WorkspaceStorageConfig{
				Mode: config.WorkspaceStorageS3,
				S3: config.WorkspaceS3StorageConfig{
					Endpoint:        "https://cos.ap-guangzhou.myqcloud.com",
					Bucket:          "sandbox-workspaces-1250000000",
					Region:          "ap-guangzhou",
					AddressingStyle: "virtual-hosted",
					CredentialsFile: credsPath,
					ScratchRoot:     scratchDir,
				},
			},
		},
	}
	coord, closeFn, err := newWorkspaceCoordinator(nil, validS3, repoCfg)
	if err != nil || coord == nil {
		t.Fatalf("newWorkspaceCoordinator valid S3 = (%v, %v)", coord, err)
	}
	_ = closeFn()

	// Mismatched workload UID/GID fails closed (P1-R6).
	if os.Geteuid() != 65532 && os.Getegid() != 65532 {
		mismatchedUser := *validS3
		mismatchedUser.Docker.User = "65532:65532"
		if _, _, err := newWorkspaceCoordinator(nil, &mismatchedUser, repoCfg); err == nil {
			t.Fatal("expected UID/GID mismatch to fail closed")
		}
	}

	// World-readable credentials file must fail without leaking secret contents.
	badCreds := filepath.Join(secretDir, "world-s3.json")
	if err := os.WriteFile(badCreds, []byte(`{"access_key_id":"AKID_WS","secret_key":"SECRET_WS_NEVER_LEAK"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	validS3.Docker.WorkspaceStorage.S3.CredentialsFile = badCreds
	if _, _, err := newWorkspaceCoordinator(nil, validS3, repoCfg); err == nil {
		t.Fatal("expected 0644 credentials file to be rejected")
	} else if strings.Contains(err.Error(), "SECRET_WS_NEVER_LEAK") {
		t.Fatalf("error leaked secret: %v", err)
	}
}
