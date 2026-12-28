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
	"net/netip"
	"os"
	"path/filepath"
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

func kyvernoRuleMatchesManagedPod(rule map[string]any) bool {
	match, _ := rule["match"].(map[string]any)
	anyList, _ := match["any"].([]any)
	for _, item := range anyList {
		im, _ := item.(map[string]any)
		res, _ := im["resources"].(map[string]any)
		kinds, _ := res["kinds"].([]any)
		hasPod := false
		for _, k := range kinds {
			if ks, _ := k.(string); ks == "Pod" {
				hasPod = true
				break
			}
		}
		sel, _ := res["selector"].(map[string]any)
		ml, _ := sel["matchLabels"].(map[string]any)
		if hasPod && ml["sandbox.shell-echo.io/managed"] == "true" {
			return true
		}
	}
	return false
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
		byName := make(map[string]map[string]any, len(rules))
		for _, r := range rules {
			if rm, ok := r.(map[string]any); ok {
				if name, ok := rm["name"].(string); ok {
					byName[name] = rm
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
			rm, ok := byName[want]
			if !ok {
				return false, fmt.Sprintf("missing required Kyverno rule %q", want)
			}
			if !kyvernoRuleMatchesManagedPod(rm) {
				return false, fmt.Sprintf("Kyverno rule %q must match Pod resources with sandbox.shell-echo.io/managed=true", want)
			}
			val, _ := rm["validate"].(map[string]any)
			if len(val) == 0 {
				return false, fmt.Sprintf("Kyverno rule %q missing validate block", want)
			}
			switch want {
			case "deny-kata-config-annotations":
				pat, _ := val["pattern"].(map[string]any)
				meta, _ := pat["metadata"].(map[string]any)
				ann, _ := meta["=(annotations)"].(map[string]any)
				if _, ok := ann["X(io.katacontainers.config.*)"]; !ok {
					return false, "deny-kata-config-annotations missing X(io.katacontainers.config.*) pattern"
				}
			case "require-no-serviceaccount-token-and-nonroot":
				fe, _ := val["foreach"].([]any)
				if len(fe) == 0 {
					return false, "require-no-serviceaccount-token-and-nonroot missing validate.foreach"
				}
				entry, _ := fe[0].(map[string]any)
				listExpr, _ := entry["list"].(string)
				if strings.TrimSpace(listExpr) != "request.object.spec.[containers, initContainers, ephemeralContainers][]" {
					return false, "require-no-serviceaccount-token-and-nonroot foreach.list must equal request.object.spec.[containers, initContainers, ephemeralContainers][]"
				}
				pat, _ := entry["pattern"].(map[string]any)
				sc, _ := pat["securityContext"].(map[string]any)
				runAsNonRoot, _ := sc["runAsNonRoot"].(bool)
				allowPriv, hasAllowPriv := sc["allowPrivilegeEscalation"].(bool)
				roRoot, _ := sc["readOnlyRootFilesystem"].(bool)
				caps, _ := sc["capabilities"].(map[string]any)
				drops, _ := caps["drop"].([]any)
				hasDropAll := false
				for _, d := range drops {
					if ds, _ := d.(string); ds == "ALL" {
						hasDropAll = true
					}
				}
				if !runAsNonRoot || !hasAllowPriv || allowPriv || !roRoot || !hasDropAll {
					return false, "require-no-serviceaccount-token-and-nonroot missing hardened securityContext constraints"
				}
			case "require-disable-serviceaccount-automount":
				pat, _ := val["pattern"].(map[string]any)
				sp, _ := pat["spec"].(map[string]any)
				auto, hasAuto := sp["automountServiceAccountToken"].(bool)
				sc, _ := sp["securityContext"].(map[string]any)
				nonRoot, _ := sc["runAsNonRoot"].(bool)
				if !hasAuto || auto || !nonRoot {
					return false, "require-disable-serviceaccount-automount must enforce automountServiceAccountToken=false and runAsNonRoot=true"
				}
			case "require-explicit-limits-and-no-subpath-for-kata":
				pre, _ := rm["preconditions"].(map[string]any)
				anyConds, _ := pre["any"].([]any)
				var hasKataRuntimeClasses, hasMicroVMLabel bool
				requiredKataClasses := []string{
					"kata-clh",
					"kata-clh-runtime-rs",
					"kata-dragonball",
					"kata-qemu-runtime-rs",
				}
				for _, c := range anyConds {
					cm, _ := c.(map[string]any)
					keyStr, _ := cm["key"].(string)
					opStr, _ := cm["operator"].(string)
					if strings.TrimSpace(keyStr) == "{{ request.object.spec.runtimeClassName || '' }}" && opStr == "AnyIn" {
						if vals, ok := cm["value"].([]any); ok {
							seen := map[string]bool{}
							for _, v := range vals {
								if vs, _ := v.(string); vs != "" {
									seen[vs] = true
								}
							}
							allPresent := true
							for _, wantClass := range requiredKataClasses {
								if !seen[wantClass] {
									allPresent = false
									break
								}
							}
							if allPresent {
								hasKataRuntimeClasses = true
							}
						}
					}
					if strings.TrimSpace(keyStr) == `{{ request.object.metadata.labels."sandbox.shell-echo.io/isolation-profile" || '' }}` && opStr == "Equals" && cm["value"] == "microvm" {
						hasMicroVMLabel = true
					}
				}
				if !hasKataRuntimeClasses {
					return false, "require-explicit-limits-and-no-subpath-for-kata preconditions.any must match all 4 Kata runtimeClassName values with operator AnyIn"
				}
				if !hasMicroVMLabel {
					return false, `require-explicit-limits-and-no-subpath-for-kata preconditions.any must match request.object.metadata.labels."sandbox.shell-echo.io/isolation-profile" Equals microvm`
				}
				fe, _ := val["foreach"].([]any)
				if len(fe) == 0 {
					return false, "require-explicit-limits-and-no-subpath-for-kata missing validate.foreach"
				}
				entry, _ := fe[0].(map[string]any)
				feList, _ := entry["list"].(string)
				if strings.TrimSpace(feList) != "request.object.spec.[containers, initContainers][]" {
					return false, "require-explicit-limits-and-no-subpath-for-kata validate.foreach.list must equal request.object.spec.[containers, initContainers][]"
				}
				pat, _ := entry["pattern"].(map[string]any)
				res, _ := pat["resources"].(map[string]any)
				lim, _ := res["limits"].(map[string]any)
				vms, _ := pat["=(volumeMounts)"].([]any)
				hasNoSubPath := false
				for _, vm := range vms {
					if vmm, _ := vm.(map[string]any); vmm != nil {
						if _, ok := vmm["X(subPath)"]; ok {
							hasNoSubPath = true
						}
					}
				}
				if lim["cpu"] == nil || lim["memory"] == nil || !hasNoSubPath {
					return false, "require-explicit-limits-and-no-subpath-for-kata must enforce cpu/memory limits and X(subPath)"
				}
			}
		}
		return true, fmt.Sprintf("validated ClusterPolicy with %d enforced rules covering containers/initContainers/ephemeralContainers", len(byName))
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
	var (
		npCount              int
		hasManagedDefaultDen bool
		hasMetadataCIDRBlock bool
	)
	for _, doc := range docs {
		if doc["kind"] != "NetworkPolicy" {
			continue
		}
		npCount++
		spec, _ := doc["spec"].(map[string]any)
		if spec == nil {
			return false, "NetworkPolicy document missing spec"
		}
		podSel, _ := spec["podSelector"].(map[string]any)
		ml, _ := podSel["matchLabels"].(map[string]any)
		var hasIngressType, hasEgressType bool
		if pts, ok := spec["policyTypes"].([]any); ok {
			for _, pt := range pts {
				switch pt {
				case "Ingress":
					hasIngressType = true
				case "Egress":
					hasEgressType = true
				}
			}
		}
		_, hasIngressRules := spec["ingress"]
		_, hasEgressRules := spec["egress"]
		_, hasMatchExprs := podSel["matchExpressions"]
		if len(ml) == 1 && ml["sandbox.shell-echo.io/managed"] == "true" && !hasMatchExprs && hasIngressType && hasEgressType && !hasIngressRules && !hasEgressRules {
			hasManagedDefaultDen = true
		}

		// Every NetworkPolicy egress rule MUST declare explicit destinations (rejecting
		// unrestricted egress: [{}] / empty to: blocks that implicitly open 169.254.169.254),
		// and ANY ipBlock CIDR overlapping cloud IMDS (169.254.169.254) MUST structurally
		// exclude it in ipBlock.except.
		imdsAddr := netip.MustParseAddr("169.254.169.254")
		if egressRules, ok := spec["egress"].([]any); ok {
			for _, er := range egressRules {
				erm, _ := er.(map[string]any)
				tos, _ := erm["to"].([]any)
				if len(tos) == 0 {
					return false, "NetworkPolicy egress rule without explicit 'to' peers allows unrestricted egress including cloud metadata"
				}
				for _, t := range tos {
					tm, _ := t.(map[string]any)
					if len(tm) == 0 {
						return false, "NetworkPolicy egress 'to' entry must not be empty"
					}
					ipb, _ := tm["ipBlock"].(map[string]any)
					if ipb == nil {
						continue
					}
					cidr, _ := ipb["cidr"].(string)
					pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
					if err != nil {
						return false, fmt.Sprintf("NetworkPolicy egress ipBlock has invalid CIDR %q: %v", cidr, err)
					}
					excepts, _ := ipb["except"].([]any)
					blocksMeta := false
					for _, ex := range excepts {
						exs, _ := ex.(string)
						exPfx, exErr := netip.ParsePrefix(strings.TrimSpace(exs))
						if exErr != nil {
							return false, fmt.Sprintf("NetworkPolicy egress ipBlock.except has invalid CIDR %q: %v", exs, exErr)
						}
						if exPfx.Contains(imdsAddr) {
							blocksMeta = true
						}
					}
					if !pfx.Contains(imdsAddr) {
						continue
					}
					if !blocksMeta {
						return false, fmt.Sprintf("NetworkPolicy egress ipBlock %q covers 169.254.169.254 and must exclude it in except", cidr)
					}
					hasMetadataCIDRBlock = true
				}
			}
		}
	}
	if npCount == 0 {
		return false, "no NetworkPolicy document found"
	}
	if !hasManagedDefaultDen {
		return false, "enterprise NetworkPolicy missing managed workload default-deny Ingress+Egress policy"
	}
	if !hasMetadataCIDRBlock {
		return false, "enterprise NetworkPolicy missing structural ipBlock.except exclusion for cloud metadata (169.254.169.254/32 or 169.254.0.0/16)"
	}
	return true, fmt.Sprintf("validated %d NetworkPolicy document(s) with managed default-deny and structural cloud metadata CIDR exclusion", npCount)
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
