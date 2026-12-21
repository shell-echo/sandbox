package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shell-echo/sandbox/internal/composable/uds"
)

func TestRunDoctorJSONAndInvalidConfigDetection(t *testing.T) {
	dir := t.TempDir()
	if err := runInit("dev", dir, false, &bytes.Buffer{}); err != nil {
		t.Fatalf("runInit: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.toml")

	var out bytes.Buffer
	if err := runDoctor(cfgPath, true, &out); err != nil {
		t.Fatalf("runDoctor valid config: %v", err)
	}
	var report doctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid doctor JSON: %v\n%s", err, out.String())
	}
	if !report.Healthy || len(report.Checks) < 3 {
		t.Fatalf("unexpected doctor report: %+v", report)
	}

	// Corrupt config must produce a failing check with actionable hint.
	badCfg := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(badCfg, []byte("[application]\nmode = \"invalid-mode\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var failOut bytes.Buffer
	if err := runDoctor(badCfg, false, &failOut); err == nil {
		t.Fatalf("expected doctor failure on invalid config, output:\n%s", failOut.String())
	}
}

func TestEvaluateEgressUDSPlatform(t *testing.T) {
	// 1. macOS host always fails immediately (even without querying Docker daemon).
	chk := evaluateEgressUDSPlatform("darwin", "unix:///var/run/docker.sock", nil, errors.New("docker unreachable"))
	if chk.Status != "fail" || chk.Hint == "" {
		t.Fatalf("expected darwin fail with hint, got %+v", chk)
	}

	// 2. Native Linux + local unix Docker passes.
	chk = evaluateEgressUDSPlatform("linux", "unix:///var/run/docker.sock", &uds.DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Ubuntu 24.04.5 LTS",
	}, nil)
	if chk.Status != "ok" {
		t.Fatalf("expected linux native Docker ok, got %+v", chk)
	}

	// 3. Linux + Docker Desktop (cross-VM) fails.
	chk = evaluateEgressUDSPlatform("linux", "unix:///var/run/docker.sock", &uds.DockerEnginePlatformInfo{
		OSType:          "linux",
		OperatingSystem: "Docker Desktop",
	}, nil)
	if chk.Status != "fail" || chk.Hint == "" {
		t.Fatalf("expected linux Docker Desktop fail, got %+v", chk)
	}

	// 4. Remote non-unix Docker host fails immediately.
	chk = evaluateEgressUDSPlatform("linux", "tcp://10.0.0.5:2376", nil, errors.New("unreachable"))
	if chk.Status != "fail" {
		t.Fatalf("expected remote tcp Docker host fail, got %+v", chk)
	}

	// 5. Linux with unreachable local daemon warns instead of guessing.
	chk = evaluateEgressUDSPlatform("linux", "unix:///var/run/docker.sock", nil, errors.New("daemon down"))
	if chk.Status != "warn" {
		t.Fatalf("expected unreachable local linux daemon warn, got %+v", chk)
	}
}
