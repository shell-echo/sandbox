package config

import "testing"

func TestDeploymentConfigValidation(t *testing.T) {
	if err := (DeploymentConfig{}).Validate(); err != nil {
		t.Fatalf("empty DeploymentConfig failed: %v", err)
	}
	valid := DeploymentConfig{
		Mode: DeploymentModeCompact,
		WarmPool: WarmPoolConfig{
			Enabled:           true,
			CodingMinReady:    2,
			CodingMaxIdle:     4,
			BrowserMinReady:   1,
			BrowserMaxIdle:    2,
			IdleMaxAgeSeconds: 600,
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid compact + warm pool config failed: %v", err)
	}

	invalidCases := map[string]DeploymentConfig{
		"bad_mode": {Mode: "turbo"},
		"zero_max_idle": {
			Mode:     DeploymentModeCompact,
			WarmPool: WarmPoolConfig{Enabled: true, IdleMaxAgeSeconds: 300},
		},
		"min_gt_max": {
			Mode: DeploymentModeCompact,
			WarmPool: WarmPoolConfig{
				Enabled:           true,
				CodingMinReady:    5,
				CodingMaxIdle:     2,
				IdleMaxAgeSeconds: 300,
			},
		},
		"ttl_too_short": {
			Mode: DeploymentModeCompact,
			WarmPool: WarmPoolConfig{
				Enabled:           true,
				CodingMinReady:    1,
				CodingMaxIdle:     2,
				IdleMaxAgeSeconds: 5,
			},
		},
	}
	for name, tc := range invalidCases {
		t.Run(name, func(t *testing.T) {
			if err := tc.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}
