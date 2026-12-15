package deploymentprofile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKubernetesProductionOverlaySecurityAndDisruptionControls(t *testing.T) {
	root := filepath.Join("..", "..", "deploy", "kubernetes", "production")
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(raw)
	}

	kustom := read("kustomization.yaml")
	for _, res := range []string{"serviceaccount.yaml", "service.yaml", "deployment.yaml", "pdb.yaml", "networkpolicy.yaml"} {
		if !strings.Contains(kustom, res) {
			t.Fatalf("kustomization.yaml missing %s", res)
		}
	}

	sa := read("serviceaccount.yaml")
	if !strings.Contains(sa, "automountServiceAccountToken: false") {
		t.Fatal("serviceaccount.yaml must disable automountServiceAccountToken")
	}

	dep := read("deployment.yaml")
	for _, required := range []string{
		"replicas: 2",
		"maxUnavailable: 0",
		"topologySpreadConstraints:",
		"topology.kubernetes.io/zone",
		"automountServiceAccountToken: false",
		"runAsNonRoot: true",
		"readOnlyRootFilesystem: true",
		"allowPrivilegeEscalation: false",
		"- ALL",
		"type: RuntimeDefault",
		"@sha256:",
		"path: /livez",
		"path: /readyz",
		"scheme: HTTPS",
		"defaultMode: 0400",
		"readOnly: true",
	} {
		if !strings.Contains(dep, required) {
			t.Fatalf("production deployment.yaml missing required hardening clause %q", required)
		}
	}
	if strings.Contains(dep, ":latest") || strings.Contains(dep, "imagePullPolicy: Always") {
		t.Fatal("production deployment.yaml must not use mutable :latest tags")
	}

	pdb := read("pdb.yaml")
	if !strings.Contains(pdb, "kind: PodDisruptionBudget") || !strings.Contains(pdb, "minAvailable: 1") {
		t.Fatal("pdb.yaml must define PodDisruptionBudget with minAvailable: 1")
	}

	netpol := read("networkpolicy.yaml")
	for _, required := range []string{"kind: NetworkPolicy", "- Ingress", "- Egress", "port: 8443", "port: 5432", "port: 443", "port: 8200"} {
		if !strings.Contains(netpol, required) {
			t.Fatalf("production networkpolicy.yaml missing %q", required)
		}
	}
}
