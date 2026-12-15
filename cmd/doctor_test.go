package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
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
