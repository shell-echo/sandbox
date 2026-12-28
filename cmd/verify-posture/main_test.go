package main

import (
	"os"
	"path/filepath"
	"strings"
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

	// 5. M-04 & M-05: Kyverno policy with the exact 4 required rule names but empty validate bodies must fail.
	kyvernoStub := `apiVersion: kyverno.io/v1
kind: ClusterPolicy
spec:
  validationFailureAction: Enforce
  rules:
    - name: deny-kata-config-annotations
      match:
        any:
          - resources:
              kinds: [Pod]
              selector:
                matchLabels:
                  sandbox.shell-echo.io/managed: "true"
      validate: {}
    - name: require-no-serviceaccount-token-and-nonroot
      match:
        any:
          - resources:
              kinds: [Pod]
              selector:
                matchLabels:
                  sandbox.shell-echo.io/managed: "true"
      validate: {}
    - name: require-disable-serviceaccount-automount
      match:
        any:
          - resources:
              kinds: [Pod]
              selector:
                matchLabels:
                  sandbox.shell-echo.io/managed: "true"
      validate: {}
    - name: require-explicit-limits-and-no-subpath-for-kata
      match:
        any:
          - resources:
              kinds: [Pod]
              selector:
                matchLabels:
                  sandbox.shell-echo.io/managed: "true"
      validate: {}
`
	if ok, _ := verifyKyvernoPolicy([]byte(kyvernoStub)); ok {
		t.Fatal("M-04: expected Kyverno rule-name-only policy with empty validate bodies to fail")
	}

	// 6. M-05 & M-R01: Real Kyverno policy mutated in microvm label, operator, Kata class, or foreach.list must fail.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	realKyverno, err := os.ReadFile(filepath.Join(root, "deploy", "kubernetes", "security", "kyverno-kata-lockdown.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutated := range map[string]string{
		"missing microvm label":  strings.ReplaceAll(string(realKyverno), `sandbox.shell-echo.io/isolation-profile`, `sandbox.shell-echo.io/other`),
		"inverted microvm op":    strings.ReplaceAll(string(realKyverno), `operator: Equals`, `operator: NotEquals`),
		"missing kata class":     strings.ReplaceAll(string(realKyverno), `"kata-clh"`, `"kata-custom"`),
		"missing initContainers": strings.ReplaceAll(string(realKyverno), `[containers, initContainers]`, `[containers]`),
		"corrupted foreach expr": strings.ReplaceAll(string(realKyverno), `request.object.spec.[containers, initContainers][]`, `request.object.spec.[containers, initContainers][0]`),
	} {
		if ok, _ := verifyKyvernoPolicy([]byte(mutated)); ok {
			t.Fatalf("M-R01: expected Kyverno mutation (%s) to fail", name)
		}
	}

	// 7. M-04 & M-R02: NetworkPolicy drift checks:
	//    (a) 169.254.169.254 only in comment, missing ipBlock.except
	//    (b) default-deny narrowed with extra podSelector label
	//    (c) extra unrestricted egress: [{}] rule alongside valid metadata except
	netpolCommentOnly := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
  policyTypes: [Ingress, Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
  policyTypes: [Egress]
  egress:
    # comment mentioning 169.254.169.254/32 should NOT satisfy structural check
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
`
	if ok, _ := verifyDefaultDenyNetworkPolicy([]byte(netpolCommentOnly)); ok {
		t.Fatal("M-04: expected NetworkPolicy with 0.0.0.0/0 egress lacking metadata CIDR in ipBlock.except to fail")
	}

	netpolNarrowedDeny := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
      app: only-subset
  policyTypes: [Ingress, Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: [169.254.169.254/32]
`
	if ok, _ := verifyDefaultDenyNetworkPolicy([]byte(netpolNarrowedDeny)); ok {
		t.Fatal("M-R02: expected narrowed default-deny NetworkPolicy to fail")
	}

	netpolUnrestrictedEgress := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
  policyTypes: [Ingress, Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: [169.254.169.254/32]
    - {}
`
	if ok, _ := verifyDefaultDenyNetworkPolicy([]byte(netpolUnrestrictedEgress)); ok {
		t.Fatal("M-R02: expected NetworkPolicy with unrestricted egress: [{}] rule to fail")
	}

	netpolExplicitIMDSCIDR := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
  policyTypes: [Ingress, Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: [169.254.169.254/32]
    - to:
        - ipBlock:
            cidr: 169.254.0.0/16
`
	if ok, _ := verifyDefaultDenyNetworkPolicy([]byte(netpolExplicitIMDSCIDR)); ok {
		t.Fatal("M-R02+: expected NetworkPolicy with explicit 169.254.0.0/16 egress lacking IMDS except to fail")
	}

	netpolBadExceptOnNonIMDS := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
  policyTypes: [Ingress, Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web
spec:
  podSelector:
    matchLabels:
      sandbox.shell-echo.io/managed: "true"
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: [169.254.169.254/32]
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
            except: [not-a-cidr]
`
	if ok, _ := verifyDefaultDenyNetworkPolicy([]byte(netpolBadExceptOnNonIMDS)); ok {
		t.Fatal("M-R02+: expected NetworkPolicy with invalid ipBlock.except CIDR on non-IMDS ipBlock to fail")
	}
}
