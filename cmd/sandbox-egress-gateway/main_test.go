package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressgateway"
)

func mutateEncodedConfig(t *testing.T, encoded string, mutate func(map[string]any)) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(encoded), &m); err != nil {
		t.Fatalf("unmarshal encoded config: %v", err)
	}
	mutate(m)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal mutated config: %v", err)
	}
	return string(raw)
}

func TestJSONAuditSinkConcurrentWritesValidJSONLines(t *testing.T) {
	var buf bytes.Buffer
	sink := &jsonAuditSink{enc: json.NewEncoder(&buf)}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ev := egresscore.AuditEvent{
				LeaseID:  "lease-test",
				Proto:    "tls",
				Host:     "example.test",
				Port:     egressgateway.TLSPort,
				Decision: egresscore.DecisionDeny,
				Reason:   "pending_tls_limit",
			}
			if err := sink.Emit(context.Background(), ev); err != nil {
				t.Errorf("Emit(%d): %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 16 {
		t.Fatalf("expected 16 JSON audit lines, got %d", len(lines))
	}
	for i, line := range lines {
		var decoded egresscore.AuditEvent
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("line %d invalid JSON (%q): %v", i, line, err)
		}
		if decoded.LeaseID != "lease-test" || decoded.Reason != "pending_tls_limit" {
			t.Fatalf("line %d unexpected audit event: %+v", i, decoded)
		}
	}
}

func TestRunRejectsInvalidArgsAndConfig(t *testing.T) {
	validCfg, err := egressgateway.EncodeConfig(egressgateway.Config{
		GatewayAddress: "127.0.0.1",
		LeaseID:        "lease-cli-test",
		Policy: egresscore.PolicySpec{
			Ref:          "allowlist-test",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"allowed.example.test"},
			AllowedPorts: []uint16{80, 443},
		},
	})
	if err != nil {
		t.Fatalf("EncodeConfig: %v", err)
	}

	unknownFieldCfg := mutateEncodedConfig(t, validCfg, func(m map[string]any) {
		m["unknown_field"] = true
	})
	publicIPCfg := mutateEncodedConfig(t, validCfg, func(m map[string]any) {
		m["gateway_address"] = "8.8.8.8"
	})

	cases := []struct {
		name    string
		args    []string
		cfg     string
		wantErr string
	}{
		{
			name:    "missing mode",
			args:    nil,
			cfg:     validCfg,
			wantErr: "usage: sandbox-egress-gateway",
		},
		{
			name:    "extra args",
			args:    []string{"serve", "extra"},
			cfg:     validCfg,
			wantErr: "usage: sandbox-egress-gateway",
		},
		{
			name:    "unsupported mode",
			args:    []string{"status"},
			cfg:     validCfg,
			wantErr: "unsupported mode",
		},
		{
			name:    "empty config",
			args:    []string{"serve"},
			cfg:     "",
			wantErr: "invalid egress gateway configuration",
		},
		{
			name:    "unknown json field",
			args:    []string{"serve"},
			cfg:     unknownFieldCfg,
			wantErr: `unknown field "unknown_field"`,
		},
		{
			name:    "public ip rejected",
			args:    []string{"serve"},
			cfg:     publicIPCfg,
			wantErr: "gateway_address must be a private or loopback IPv4 address",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := run(tc.args, tc.cfg, &out)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestBinaryCLIFailClosedSubprocess(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "sandbox-egress-gateway")
	buildCtx, buildCancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer buildCancel()
	buildCmd := exec.CommandContext(buildCtx, "go", "build", "-buildvcs=false", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build sandbox-egress-gateway binary: %v\n%s", err, string(out))
	}

	validCfg, err := egressgateway.EncodeConfig(egressgateway.Config{
		GatewayAddress: "127.0.0.1",
		LeaseID:        "lease-subproc",
		Policy: egresscore.PolicySpec{
			Ref:          "allowlist-subproc",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"allowed.example.test"},
			AllowedPorts: []uint16{80, 443},
		},
	})
	if err != nil {
		t.Fatalf("EncodeConfig: %v", err)
	}

	unknownFieldCfg := mutateEncodedConfig(t, validCfg, func(m map[string]any) {
		m["unknown_field"] = true
	})
	publicIPCfg := mutateEncodedConfig(t, validCfg, func(m map[string]any) {
		m["gateway_address"] = "1.1.1.1"
	})

	cases := []struct {
		name       string
		args       []string
		cfgEnv     string
		wantStderr string
	}{
		{
			name:       "no arguments",
			args:       nil,
			cfgEnv:     validCfg,
			wantStderr: "usage: sandbox-egress-gateway",
		},
		{
			name:       "unsupported mode",
			args:       []string{"bogus"},
			cfgEnv:     validCfg,
			wantStderr: "unsupported mode",
		},
		{
			name:       "missing config env",
			args:       []string{"serve"},
			cfgEnv:     "",
			wantStderr: "invalid egress gateway configuration",
		},
		{
			name:       "malformed json config",
			args:       []string{"healthcheck"},
			cfgEnv:     "{not-json",
			wantStderr: "invalid egress gateway configuration",
		},
		{
			name:       "unknown json field rejected",
			args:       []string{"serve"},
			cfgEnv:     unknownFieldCfg,
			wantStderr: `unknown field "unknown_field"`,
		},
		{
			name:       "public gateway address rejected",
			args:       []string{"serve"},
			cfgEnv:     publicIPCfg,
			wantStderr: "gateway_address must be a private or loopback IPv4 address",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binPath, tc.args...)
			cmd.Env = []string{egressgateway.ConfigEnvironment + "=" + tc.cfgEnv}
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			if err == nil {
				t.Fatalf("expected non-zero exit code, got 0 (stdout=%q stderr=%q)", stdout.String(), stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("expected empty stdout on failure, got %q", stdout.String())
			}
			if !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantStderr)
			}
			if strings.Contains(stderr.String(), "panic:") {
				t.Fatalf("unexpected panic in stderr: %s", stderr.String())
			}
		})
	}
}
