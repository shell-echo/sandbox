package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestComposableQuotaAndMeteringConfigValidation(t *testing.T) {
	t.Run("defaults disabled", func(t *testing.T) {
		snapshotGlobals(t)
		chdirTemp(t)
		if err := Load(""); err != nil {
			t.Fatalf("Load defaults: %v", err)
		}
		if Composable.Quota.Enabled || Composable.Metering.Enabled {
			t.Fatal("composable.quota and composable.metering must default to disabled")
		}
	})

	dir := t.TempDir()
	validQuotaFile := filepath.Join(dir, "quota.json")
	validWALFile := filepath.Join(dir, "usage.wal.jsonl")

	t.Run("valid enabled configuration", func(t *testing.T) {
		snapshotGlobals(t)
		cfgTOML := `
[composable]
enabled = true

[composable.quota]
enabled = true
state_file = "` + validQuotaFile + `"
reservation_ttl_seconds = 60
max_retained_released = 128

[composable.quota.cluster]
max_workspaces = 8
max_gui_slots = 2

[composable.metering]
enabled = true
wal_file = "` + validWALFile + `"
max_pending_events = 256
max_dedupe_keys = 1024
allow_partial_tail_recovery = true
`
		if err := Load(writeConfig(t, cfgTOML)); err != nil {
			t.Fatalf("Load valid quota/metering: %v", err)
		}
		if !Composable.Quota.Enabled || Composable.Quota.Cluster.MaxGUISlots != 2 || !Composable.Metering.Enabled || Composable.Metering.MaxPendingEvents != 256 {
			t.Fatalf("unexpected parsed config: quota=%+v metering=%+v", Composable.Quota, Composable.Metering)
		}
	})

	badCases := []struct {
		name    string
		toml    string
		wantErr string
	}{
		{
			name: "relative quota state_file rejected",
			toml: `
[composable]
enabled = true
[composable.quota]
enabled = true
state_file = "relative/quota.json"
`,
			wantErr: "composable.quota.state_file",
		},
		{
			name: "quota enabled without composable enabled rejected",
			toml: `
[composable.quota]
enabled = true
`,
			wantErr: "composable.quota.enabled requires composable.enabled=true",
		},
		{
			name: "negative quota limit rejected",
			toml: `
[composable.quota.cluster]
max_workspaces = -1
`,
			wantErr: "non-negative",
		},
		{
			name: "unknown quota key rejected",
			toml: `
[composable.quota]
enabled = true
bogus_key = true
`,
			wantErr: "unknown or non-canonical key",
		},
		{
			name: "relative metering wal_file rejected",
			toml: `
[composable]
enabled = true
[composable.metering]
enabled = true
wal_file = "relative/usage.wal.jsonl"
`,
			wantErr: "composable.metering.wal_file",
		},
		{
			name: "max_dedupe_keys less than max_pending_events rejected",
			toml: `
[composable]
enabled = true
[composable.metering]
enabled = true
max_pending_events = 500
max_dedupe_keys = 100
`,
			wantErr: "max_dedupe_keys",
		},
		{
			name: "production rejects composable quota",
			toml: `
[application]
mode = "production"
[composable.quota]
enabled = true
`,
			wantErr: "production mode rejects Local Composable",
		},
		{
			name: "production rejects composable metering",
			toml: `
[application]
mode = "production"
[composable.metering]
enabled = true
`,
			wantErr: "production mode rejects Local Composable",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			snapshotGlobals(t)
			err := Load(writeConfig(t, tc.toml))
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("got err=%v want substring %q", err, tc.wantErr)
			}
		})
	}
}
