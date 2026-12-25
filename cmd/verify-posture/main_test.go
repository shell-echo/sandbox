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
	// 3. Missing kprobe or cluster-wide TracingPolicy in Tetragon must fail.
	if ok, _ := verifyTetragonPolicy([]byte("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nspec:\n  kprobes:\n    - call: security_file_open\n    - call: sys_ptrace\n    - call: tcp_connect\n")); ok {
		t.Fatal("expected cluster-wide Tetragon TracingPolicy to fail")
	}
	if ok, _ := verifyTetragonPolicy([]byte("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  namespace: sandbox-enterprise\nspec:\n  podSelector:\n    matchLabels:\n      sandbox.shell-echo.io/managed: \"true\"\n  kprobes:\n    - call: security_file_open\n")); ok {
		t.Fatal("expected incomplete Tetragon TracingPolicyNamespaced to fail")
	}
	// Multi-document YAML smuggling a cluster-wide TracingPolicy after a valid namespaced policy must fail.
	if ok, _ := verifyTetragonPolicy([]byte("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  namespace: sandbox-enterprise\nspec:\n  podSelector:\n    matchLabels:\n      sandbox.shell-echo.io/managed: \"true\"\n  kprobes:\n    - call: security_file_open\n    - call: sys_ptrace\n    - call: tcp_connect\n---\napiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nspec:\n  kprobes:\n    - call: security_file_open\n")); ok {
		t.Fatal("expected multi-document Tetragon YAML with trailing cluster-wide TracingPolicy to fail")
	}
	// Empty matchLabels, wrong workload label, or wrong namespace must fail closed.
	if ok, _ := verifyTetragonPolicy([]byte("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  namespace: sandbox-enterprise\nspec:\n  podSelector:\n    matchLabels: {}\n  kprobes:\n    - call: security_file_open\n    - call: sys_ptrace\n    - call: tcp_connect\n")); ok {
		t.Fatal("expected empty podSelector.matchLabels to fail")
	}
	if ok, _ := verifyTetragonPolicy([]byte("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  namespace: sandbox-enterprise\nspec:\n  podSelector:\n    matchLabels:\n      app: unrelated\n  kprobes:\n    - call: security_file_open\n    - call: sys_ptrace\n    - call: tcp_connect\n")); ok {
		t.Fatal("expected podSelector without sandbox.shell-echo.io/managed=true to fail")
	}
	if ok, _ := verifyTetragonPolicy([]byte("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  namespace: default\nspec:\n  podSelector:\n    matchLabels:\n      sandbox.shell-echo.io/managed: \"true\"\n  kprobes:\n    - call: security_file_open\n    - call: sys_ptrace\n    - call: tcp_connect\n")); ok {
		t.Fatal("expected wrong namespace to fail")
	}
	if ok, _ := verifyTetragonPolicy([]byte("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicyNamespaced\nmetadata:\n  namespace: \" sandbox-enterprise \"\nspec:\n  podSelector:\n    matchLabels:\n      sandbox.shell-echo.io/managed: \"true\"\n  kprobes:\n    - call: security_file_open\n    - call: sys_ptrace\n    - call: tcp_connect\n")); ok {
		t.Fatal("expected padded namespace with whitespace to fail")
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
