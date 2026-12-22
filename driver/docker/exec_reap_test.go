package docker

import (
	"os/exec"
	"strings"
	"testing"
)

func TestAppendExecTagEnvReplacesSpoofedTag(t *testing.T) {
	base := []string{"FOO=bar", "SANDBOX_EXEC_TAG=spoofed", "BAZ=1"}
	got := appendExecTagEnv(base, "real-tag-123")
	seen := 0
	for _, kv := range got {
		if strings.HasPrefix(kv, "SANDBOX_EXEC_TAG=") {
			seen++
			if kv != "SANDBOX_EXEC_TAG=real-tag-123" {
				t.Fatalf("unexpected tag value %q", kv)
			}
		}
	}
	if seen != 1 {
		t.Fatalf("expected exactly 1 SANDBOX_EXEC_TAG entry, got %d (%v)", seen, got)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 env entries, got %v", got)
	}
}

func TestRandomExecTagUniqueness(t *testing.T) {
	a := randomExecTag()
	b := randomExecTag()
	if len(a) < 16 || len(b) < 16 {
		t.Fatalf("expected >=16 char tags, got %q and %q", a, b)
	}
	if a == b {
		t.Fatalf("expected distinct tags, both were %q", a)
	}
}

func TestExecOOMAdjustWrapperPreservesCommandAndExitCode(t *testing.T) {
	if _, err := exec.LookPath("/bin/sh"); err != nil {
		t.Skip("/bin/sh not available")
	}
	cmd := exec.Command("/bin/sh", "-c", execOOMAdjustWrapperScript, "--", `printf 'hello-%s' "$TEST_VAL"; exit 42`)
	cmd.Env = []string{"TEST_VAL=world"}
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected exit 42, got nil (out=%q)", string(out))
	}
	var exitErr *exec.ExitError
	if !strings.Contains(string(out), "hello-world") {
		t.Fatalf("expected stdout hello-world, got %q", string(out))
	}
	if ok := execErrorAs(err, &exitErr); !ok || exitErr.ExitCode() != 42 {
		t.Fatalf("expected exit code 42, got err=%v", err)
	}
}

func execErrorAs(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}
