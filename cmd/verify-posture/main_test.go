package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyPosturePassesOnRepositoryRoot(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	checks := runChecks(root)
	if len(checks) < 4 {
		t.Fatalf("expected >=4 posture checks, got %d", len(checks))
	}
	for _, c := range checks {
		if !c.Passed {
			t.Errorf("posture check %s (%s) failed: %s", c.Name, c.OWASP, c.Details)
		}
	}
}

func TestVerifyPostureNegativeDriftDetection(t *testing.T) {
	// 1. Kyverno in Audit mode instead of Enforce must fail.
	if ok, _ := verifyKyvernoPolicy([]byte("apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nspec:\n  validationFailureAction: Audit\n  rules: []\n")); ok {
		t.Fatal("expected Audit-mode Kyverno policy to fail")
	}
	// 2. Malformed YAML must fail closed.
	if ok, _ := verifyTetragonPolicy([]byte(":::invalid-yaml::: [")); ok {
		t.Fatal("expected malformed Tetragon YAML to fail")
	}
	// 3. Missing kprobe in Tetragon must fail.
	if ok, _ := verifyTetragonPolicy([]byte("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nspec:\n  kprobes:\n    - call: security_file_open\n")); ok {
		t.Fatal("expected incomplete Tetragon TracingPolicy to fail")
	}
	// 4. Nested invalid plugin manifest under examples/plugins must fail closed.
	tmpRoot := t.TempDir()
	nestedPluginDir := filepath.Join(tmpRoot, "examples", "plugins", "nested", "bad-plugin")
	if err := os.MkdirAll(nestedPluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedPluginDir, "capability.yaml"), []byte("apiVersion: wrong/v0\nkind: Capability\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks := runChecks(tmpRoot)
	var sawPluginFail bool
	for _, c := range checks {
		if c.Name == "plugin-manifests" && !c.Passed {
			sawPluginFail = true
		}
	}
	if !sawPluginFail {
		t.Fatalf("expected nested malformed plugin manifest to fail posture check: %+v", checks)
	}
}
