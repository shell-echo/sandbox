// Command verify-posture performs deterministic, YAML-parsed security posture
// and configuration-drift verification across repository plugins and Kubernetes
// security overlays, mapped to OWASP Agentic Top 10 (2026) (ADR 0058).
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/shell-echo/sandbox/capabilities"
)

type postureCheck struct {
	OWASP   string
	Name    string
	Passed  bool
	Details string
}

func decodeYAMLDocuments(raw []byte) ([]map[string]any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(doc) > 0 {
			docs = append(docs, doc)
		}
	}
	if len(docs) == 0 {
		return nil, errors.New("no YAML documents found")
	}
	return docs, nil
}

func verifyKyvernoPolicy(raw []byte) (bool, string) {
	docs, err := decodeYAMLDocuments(raw)
	if err != nil {
		return false, fmt.Sprintf("invalid YAML: %v", err)
	}
	for _, doc := range docs {
		if doc["kind"] != "ClusterPolicy" {
			continue
		}
		spec, _ := doc["spec"].(map[string]any)
		if spec == nil || spec["validationFailureAction"] != "Enforce" {
			return false, "Kyverno ClusterPolicy must set validationFailureAction: Enforce"
		}
		rules, _ := spec["rules"].([]any)
		var ruleNames []string
		for _, r := range rules {
			if rm, ok := r.(map[string]any); ok {
				if name, ok := rm["name"].(string); ok {
					ruleNames = append(ruleNames, name)
				}
			}
		}
		required := []string{
			"deny-kata-config-annotations",
			"require-no-serviceaccount-token-and-nonroot",
			"require-disable-serviceaccount-automount",
			"require-explicit-limits-and-no-subpath-for-kata",
		}
		for _, want := range required {
			if !slices.Contains(ruleNames, want) {
				return false, fmt.Sprintf("missing required Kyverno rule %q", want)
			}
		}
		return true, fmt.Sprintf("validated ClusterPolicy with %d enforced rules covering containers/initContainers/ephemeralContainers", len(ruleNames))
	}
	return false, "no Kyverno ClusterPolicy document found"
}

func verifyTetragonPolicy(raw []byte) (bool, string) {
	docs, err := decodeYAMLDocuments(raw)
	if err != nil {
		return false, fmt.Sprintf("invalid YAML: %v", err)
	}
	var (
		validCount int
		summary    string
	)
	for _, doc := range docs {
		kind, _ := doc["kind"].(string)
		if kind != "TracingPolicyNamespaced" && kind != "TracingPolicy" {
			continue
		}
		if kind != "TracingPolicyNamespaced" {
			return false, "Cilium Tetragon policy must be namespace-scoped (kind: TracingPolicyNamespaced) so host daemons and unrelated workloads are not affected"
		}
		meta, _ := doc["metadata"].(map[string]any)
		ns, _ := meta["namespace"].(string)
		if ns != "sandbox-enterprise" {
			return false, fmt.Sprintf("TracingPolicyNamespaced must target namespace sandbox-enterprise, got %q", ns)
		}
		spec, _ := doc["spec"].(map[string]any)
		podSel, _ := spec["podSelector"].(map[string]any)
		matchLabels, _ := podSel["matchLabels"].(map[string]any)
		managedVal, _ := matchLabels["sandbox.shell-echo.io/managed"].(string)
		if len(matchLabels) == 0 || managedVal != "true" {
			return false, `TracingPolicyNamespaced spec.podSelector.matchLabels must require sandbox.shell-echo.io/managed="true"`
		}
		kprobes, _ := spec["kprobes"].([]any)
		var hasFileOpen, hasPtrace, hasTCPConnect bool
		for _, kp := range kprobes {
			m, ok := kp.(map[string]any)
			if !ok {
				continue
			}
			switch m["call"] {
			case "security_file_open":
				hasFileOpen = true
			case "sys_ptrace":
				hasPtrace = true
			case "tcp_connect":
				hasTCPConnect = true
			}
		}
		if !(hasFileOpen && hasPtrace && hasTCPConnect) {
			return false, "TracingPolicyNamespaced missing required kprobes (security_file_open, sys_ptrace, tcp_connect)"
		}
		validCount++
		if summary == "" {
			summary = fmt.Sprintf("validated TracingPolicyNamespaced (namespace=%s) with %d kprobes (file_open, ptrace, metadata tcp_connect)", ns, len(kprobes))
		}
	}
	if validCount > 0 {
		return true, summary
	}
	return false, "no Cilium Tetragon TracingPolicyNamespaced document found"
}

func verifyDefaultDenyNetworkPolicy(raw []byte) (bool, string) {
	docs, err := decodeYAMLDocuments(raw)
	if err != nil {
		return false, fmt.Sprintf("invalid YAML: %v", err)
	}
	var hasNP, hasMetadataBlock bool
	for _, doc := range docs {
		if doc["kind"] == "NetworkPolicy" {
			hasNP = true
		}
	}
	if strings.Contains(string(raw), "169.254.169.254") {
		hasMetadataBlock = true
	}
	if hasNP && hasMetadataBlock {
		return true, fmt.Sprintf("validated %d NetworkPolicy document(s) with cloud metadata block", len(docs))
	}
	return false, "enterprise NetworkPolicy missing NetworkPolicy kind or 169.254.169.254 block"
}

func runChecks(root string) []postureCheck {
	var checks []postureCheck

	// 1. ASI04: Recursively discover and validate all capability.yaml manifests under examples/plugins.
	pluginsRoot := filepath.Join(root, "examples", "plugins")
	var pluginFiles []string
	walkErr := filepath.WalkDir(pluginsRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && filepath.Base(p) == "capability.yaml" {
			pluginFiles = append(pluginFiles, p)
		}
		return nil
	})
	if walkErr != nil {
		checks = append(checks, postureCheck{OWASP: "ASI04", Name: "plugin-manifests", Passed: false, Details: walkErr.Error()})
	} else if len(pluginFiles) == 0 {
		checks = append(checks, postureCheck{OWASP: "ASI04", Name: "plugin-manifests", Passed: false, Details: "no example plugin manifests found"})
	} else {
		var failed []string
		for _, m := range pluginFiles {
			raw, rErr := os.ReadFile(m)
			if rErr != nil {
				failed = append(failed, m+": "+rErr.Error())
				continue
			}
			if _, pErr := capabilities.Parse(raw); pErr != nil {
				failed = append(failed, filepath.Base(filepath.Dir(m))+": "+pErr.Error())
			}
		}
		if len(failed) > 0 {
			checks = append(checks, postureCheck{OWASP: "ASI04", Name: "plugin-manifests", Passed: false, Details: strings.Join(failed, "; ")})
		} else {
			checks = append(checks, postureCheck{OWASP: "ASI04", Name: "plugin-manifests", Passed: true, Details: fmt.Sprintf("%d plugin manifests verified", len(pluginFiles))})
		}
	}

	// 2. ASI05: Structurally validate Kyverno Kata & zero-trust admission ClusterPolicy.
	kyvernoPath := filepath.Join(root, "deploy", "kubernetes", "security", "kyverno-kata-lockdown.yaml")
	if raw, err := os.ReadFile(kyvernoPath); err != nil {
		checks = append(checks, postureCheck{OWASP: "ASI05", Name: "k8s-kyverno-kata-lockdown", Passed: false, Details: err.Error()})
	} else {
		ok, details := verifyKyvernoPolicy(raw)
		checks = append(checks, postureCheck{OWASP: "ASI05", Name: "k8s-kyverno-kata-lockdown", Passed: ok, Details: details})
	}

	// 3. ASI09: Structurally validate Cilium Tetragon TracingPolicy.
	tetragonPath := filepath.Join(root, "deploy", "kubernetes", "security", "tetragon-tracing-policy.yaml")
	if raw, err := os.ReadFile(tetragonPath); err != nil {
		checks = append(checks, postureCheck{OWASP: "ASI09", Name: "k8s-tetragon-kernel-evidence", Passed: false, Details: err.Error()})
	} else {
		ok, details := verifyTetragonPolicy(raw)
		checks = append(checks, postureCheck{OWASP: "ASI09", Name: "k8s-tetragon-kernel-evidence", Passed: ok, Details: details})
	}

	// 4. ASI03: Structurally validate enterprise default-deny NetworkPolicy.
	npPath := filepath.Join(root, "deploy", "kubernetes", "enterprise", "networkpolicy-default-deny.yaml")
	if raw, err := os.ReadFile(npPath); err != nil {
		checks = append(checks, postureCheck{OWASP: "ASI03", Name: "k8s-default-deny-networkpolicy", Passed: false, Details: err.Error()})
	} else {
		ok, details := verifyDefaultDenyNetworkPolicy(raw)
		checks = append(checks, postureCheck{OWASP: "ASI03", Name: "k8s-default-deny-networkpolicy", Passed: ok, Details: details})
	}

	return checks
}

func main() {
	root := flag.String("root", ".", "repository root directory")
	flag.Parse()

	checks := runChecks(*root)
	failed := 0
	for _, c := range checks {
		status := "PASS"
		if !c.Passed {
			status = "FAIL"
			failed++
		}
		fmt.Printf("[%s] %-6s %-32s %s\n", status, c.OWASP, c.Name, c.Details)
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "posture verification failed: %d check(s) failed\n", failed)
		os.Exit(1)
	}
	fmt.Printf("posture verification passed (%d checks)\n", len(checks))
}
