package config

import (
	"testing"
)

func TestValidateStorageAndCapabilities(t *testing.T) {
	validBase := func() *ProductProcessConfig {
		return &ProductProcessConfig{
			Enabled:         true,
			DeploymentLevel: ProductProductionLevel,
			ObjectStorage: ProductObjectStorageConfig{
				Enabled:               true,
				Endpoint:              "https://s3.ap-southeast-1.amazonaws.com",
				Bucket:                "sandbox-prod-blobs",
				Region:                "ap-southeast-1",
				KeyPrefix:             "phase6/v1",
				CredentialsFile:       "/etc/sandbox/s3-creds.json",
				CAFile:                "/etc/sandbox/s3-ca.pem",
				RequestTimeoutSeconds: 15,
				MaxObjectBytes:        8 << 20,
			},
		}
	}

	if err := validBase().validateStorageAndCapabilities(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	// Virtual-hosted addressing style with clean DNS endpoint succeeds.
	vhCfg := validBase()
	vhCfg.ObjectStorage.AddressingStyle = "virtual-hosted"
	if err := vhCfg.validateStorageAndCapabilities(); err != nil {
		t.Fatalf("valid virtual-hosted config rejected: %v", err)
	}

	// Default disabled config must pass.
	if err := (&ProductProcessConfig{}).validateStorageAndCapabilities(); err != nil {
		t.Fatalf("disabled default rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*ProductProcessConfig)
	}{
		{
			name: "stray field when disabled",
			mutate: func(c *ProductProcessConfig) {
				c.ObjectStorage = ProductObjectStorageConfig{Enabled: false, Bucket: "stray"}
			},
		},
		{
			name:   "plaintext http endpoint",
			mutate: func(c *ProductProcessConfig) { c.ObjectStorage.Endpoint = "http://127.0.0.1:9000" },
		},
		{
			name:   "invalid bucket",
			mutate: func(c *ProductProcessConfig) { c.ObjectStorage.Bucket = "BAD_BUCKET" },
		},
		{
			name:   "unknown addressing style",
			mutate: func(c *ProductProcessConfig) { c.ObjectStorage.AddressingStyle = "invalid" },
		},
		{
			name: "virtual-hosted with ip endpoint",
			mutate: func(c *ProductProcessConfig) {
				c.ObjectStorage.AddressingStyle = "virtual-hosted"
				c.ObjectStorage.Endpoint = "https://127.0.0.1:9000"
			},
		},
		{
			name:   "traversal key prefix",
			mutate: func(c *ProductProcessConfig) { c.ObjectStorage.KeyPrefix = "a/../b" },
		},
		{
			name:   "relative credentials path",
			mutate: func(c *ProductProcessConfig) { c.ObjectStorage.CredentialsFile = "relative/creds.json" },
		},
		{
			name:   "oversized max object bytes",
			mutate: func(c *ProductProcessConfig) { c.ObjectStorage.MaxObjectBytes = maxProductObjectStorageBytes + 1 },
		},
		{
			name: "files capability without object storage",
			mutate: func(c *ProductProcessConfig) {
				c.ObjectStorage = ProductObjectStorageConfig{}
				c.Capabilities.Files = true
			},
		},
		{
			name: "recording capability without object storage",
			mutate: func(c *ProductProcessConfig) {
				c.ObjectStorage = ProductObjectStorageConfig{}
				c.Capabilities.Recording = true
			},
		},
		{
			name: "web stray field when disabled",
			mutate: func(c *ProductProcessConfig) {
				c.Web = ProductWebConfig{Enabled: false, PublicOrigin: "https://product.example.test"}
			},
		},
		{
			name: "web plaintext origin",
			mutate: func(c *ProductProcessConfig) {
				c.Web = ProductWebConfig{Enabled: true, PublicOrigin: "http://product.example.test", SessionKeyFile: "/etc/sandbox/web.key"}
			},
		},
		{
			name: "web relative key path",
			mutate: func(c *ProductProcessConfig) {
				c.Web = ProductWebConfig{Enabled: true, PublicOrigin: "https://product.example.test", SessionKeyFile: "relative.key"}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBase()
			tc.mutate(cfg)
			if err := cfg.validateStorageAndCapabilities(); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
