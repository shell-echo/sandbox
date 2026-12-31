package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceStorageConfigValidation(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }

	// Default docker_volume mode succeeds.
	base := *defaultRuntimeConfig()
	base.Driver = RuntimeDockerDriver
	base.Docker.ControllerID = "ctrl-1"
	if err := base.validate(); err != nil {
		t.Fatalf("default docker_volume rejected: %v", err)
	}

	// Valid POSIX mode succeeds.
	posixCfg := base
	posixCfg.Docker.WorkspaceStorage = WorkspaceStorageConfig{
		Mode:      WorkspaceStoragePOSIX,
		Namespace: "deerflow-prod",
		POSIX: WorkspacePOSIXStorageConfig{
			Root:         "/srv/sandbox/workspaces",
			RequireMount: boolPtr(true),
		},
	}
	if err := posixCfg.validate(); err != nil {
		t.Fatalf("valid posix config rejected: %v", err)
	}

	// Valid S3 virtual-hosted mode with optional multi-slot chunkstore tuning succeeds.
	s3Cfg := base
	s3Cfg.Docker.WorkspaceStorage = WorkspaceStorageConfig{
		Mode:      WorkspaceStorageS3,
		Namespace: "deerflow-prod",
		S3: WorkspaceS3StorageConfig{
			Endpoint:               "https://cos.ap-guangzhou.myqcloud.com",
			Bucket:                 "sandbox-workspaces-1250000000",
			Region:                 "ap-guangzhou",
			AddressingStyle:        "virtual-hosted",
			KeyPrefix:              "local-workspaces/v1",
			CredentialsFile:        "/run/sandbox/private/workspace-s3.json",
			ScratchRoot:            "/var/lib/sandbox/workspace-scratch",
			ChunkSize:              4 << 20,
			ChunkCacheMaxBytes:     512 << 20,
			ChunkCacheWatermarkPct: 80,
			ChunkCacheTTL:          "12h",
			ChunkSubPrefix:         "chunks-v2",
		},
	}
	if err := s3Cfg.validate(); err != nil {
		t.Fatalf("valid s3 config rejected: %v", err)
	}
	if got := s3Cfg.Docker.WorkspaceStorage.S3.EffectiveChunkCacheTTL(); got.Hours() != 12 {
		t.Fatalf("EffectiveChunkCacheTTL = %v, want 12h", got)
	}

	cases := []struct {
		name string
		cfg  WorkspaceStorageConfig
	}{
		{
			name: "unknown mode",
			cfg:  WorkspaceStorageConfig{Mode: "ceph"},
		},
		{
			name: "invalid namespace",
			cfg:  WorkspaceStorageConfig{Mode: WorkspaceStorageDockerVolume, Namespace: "bad/ns"},
		},
		{
			name: "posix fields under docker_volume",
			cfg: WorkspaceStorageConfig{
				Mode:  WorkspaceStorageDockerVolume,
				POSIX: WorkspacePOSIXStorageConfig{Root: "/srv/ws"},
			},
		},
		{
			name: "s3 fields under docker_volume",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageDockerVolume,
				S3:   WorkspaceS3StorageConfig{Bucket: "bkt"},
			},
		},
		{
			name: "s3 fields under posix",
			cfg: WorkspaceStorageConfig{
				Mode:  WorkspaceStoragePOSIX,
				POSIX: WorkspacePOSIXStorageConfig{Root: "/srv/ws"},
				S3:    WorkspaceS3StorageConfig{Bucket: "bkt"},
			},
		},
		{
			name: "posix relative root",
			cfg: WorkspaceStorageConfig{
				Mode:  WorkspaceStoragePOSIX,
				POSIX: WorkspacePOSIXStorageConfig{Root: "relative/ws"},
			},
		},
		{
			name: "posix filesystem root",
			cfg: WorkspaceStorageConfig{
				Mode:  WorkspaceStoragePOSIX,
				POSIX: WorkspacePOSIXStorageConfig{Root: "/"},
			},
		},
		{
			name: "s3 missing credentials",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageS3,
				S3: WorkspaceS3StorageConfig{
					Endpoint:    "https://s3.example.com",
					Bucket:      "my-bucket",
					Region:      "us-east-1",
					ScratchRoot: "/var/lib/sandbox/scratch",
				},
			},
		},
		{
			name: "s3 credentials inside scratch_root",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageS3,
				S3: WorkspaceS3StorageConfig{
					Endpoint:        "https://s3.example.com",
					Bucket:          "my-bucket",
					Region:          "us-east-1",
					CredentialsFile: "/var/lib/sandbox/scratch/creds.json",
					ScratchRoot:     "/var/lib/sandbox/scratch",
				},
			},
		},
		{
			name: "s3 virtual-hosted with ip endpoint",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageS3,
				S3: WorkspaceS3StorageConfig{
					Endpoint:        "https://127.0.0.1:9000",
					Bucket:          "my-bucket",
					Region:          "us-east-1",
					AddressingStyle: "virtual-hosted",
					CredentialsFile: "/run/sandbox/s3.json",
					ScratchRoot:     "/var/lib/sandbox/scratch",
				},
			},
		},
		{
			name: "s3 file bytes exceeds expanded bytes",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageS3,
				S3: WorkspaceS3StorageConfig{
					Endpoint:         "https://s3.example.com",
					Bucket:           "my-bucket",
					Region:           "us-east-1",
					CredentialsFile:  "/run/sandbox/s3.json",
					ScratchRoot:      "/var/lib/sandbox/scratch",
					MaxExpandedBytes: 1024,
					MaxFileBytes:     2048,
				},
			},
		},
		{
			name: "s3 negative timeout",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageS3,
				S3: WorkspaceS3StorageConfig{
					Endpoint:              "https://s3.example.com",
					Bucket:                "my-bucket",
					Region:                "us-east-1",
					CredentialsFile:       "/run/sandbox/s3.json",
					ScratchRoot:           "/var/lib/sandbox/scratch",
					RequestTimeoutSeconds: -1,
				},
			},
		},
		{
			name: "s3 chunk_size too small",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageS3,
				S3: WorkspaceS3StorageConfig{
					Endpoint:        "https://s3.example.com",
					Bucket:          "my-bucket",
					Region:          "us-east-1",
					CredentialsFile: "/run/sandbox/s3.json",
					ScratchRoot:     "/var/lib/sandbox/scratch",
					ChunkSize:       1024,
				},
			},
		},
		{
			name: "s3 chunk_cache_watermark_pct above 100",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageS3,
				S3: WorkspaceS3StorageConfig{
					Endpoint:               "https://s3.example.com",
					Bucket:                 "my-bucket",
					Region:                 "us-east-1",
					CredentialsFile:        "/run/sandbox/s3.json",
					ScratchRoot:            "/var/lib/sandbox/scratch",
					ChunkCacheWatermarkPct: 101,
				},
			},
		},
		{
			name: "s3 invalid chunk_cache_ttl",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageS3,
				S3: WorkspaceS3StorageConfig{
					Endpoint:        "https://s3.example.com",
					Bucket:          "my-bucket",
					Region:          "us-east-1",
					CredentialsFile: "/run/sandbox/s3.json",
					ScratchRoot:     "/var/lib/sandbox/scratch",
					ChunkCacheTTL:   "not-a-duration",
				},
			},
		},
		{
			name: "s3 chunkstore field under docker_volume rejected",
			cfg: WorkspaceStorageConfig{
				Mode: WorkspaceStorageDockerVolume,
				S3:   WorkspaceS3StorageConfig{DisableMultiSlot: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.Docker.WorkspaceStorage = tc.cfg
			if err := c.validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestWorkspaceStorageStrictDecodingRejectsUnknownFields(t *testing.T) {
	snapshotGlobals(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	content := `
[runtime]
driver = "docker"

[runtime.docker]
controller_id = "ctrl-strict"

[runtime.docker.workspace_storage]
mode = "s3"

[runtime.docker.workspace_storage.s3]
endpoint = "https://s3.example.com"
bucket = "my-bucket"
region = "us-east-1"
credentials_file = "/run/sandbox/creds.json"
scratch_root = "/var/lib/sandbox/scratch"
insecure_skip_verify = true
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Load(cfgPath); err == nil {
		t.Fatal("expected strict decode error for unknown field insecure_skip_verify")
	}
}

func TestWorkspaceStorageEnvironmentOverridesFileConfig(t *testing.T) {
	snapshotGlobals(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	// TOML selects default docker_volume; env vars override to S3 mode.
	content := `
[runtime]
driver = "docker"

[runtime.docker]
controller_id = "ctrl-env-override"

[runtime.docker.workspace_storage]
mode = "docker_volume"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_MODE", "s3")
	t.Setenv("SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_NAMESPACE", "env-prod")
	t.Setenv("SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_S3_ENDPOINT", "https://cos.ap-guangzhou.myqcloud.com")
	t.Setenv("SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_S3_BUCKET", "ws-bucket-1250000000")
	t.Setenv("SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_S3_REGION", "ap-guangzhou")
	t.Setenv("SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_S3_ADDRESSING_STYLE", "virtual-hosted")
	t.Setenv("SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_S3_CREDENTIALS_FILE", "/run/sandbox/private/s3.json")
	t.Setenv("SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_S3_SCRATCH_ROOT", "/var/lib/sandbox/scratch")

	if err := Load(cfgPath); err != nil {
		t.Fatalf("Load with env overrides failed: %v", err)
	}
	ws := Runtime.Docker.WorkspaceStorage
	if ws.Mode != WorkspaceStorageS3 || ws.Namespace != "env-prod" || ws.S3.Bucket != "ws-bucket-1250000000" || ws.S3.AddressingStyle != "virtual-hosted" {
		t.Fatalf("env overrides lost after strict decode: %+v", ws)
	}
}
