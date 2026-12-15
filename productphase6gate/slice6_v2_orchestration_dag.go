//go:build phase6slice6gate

package productphase6gate

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// slice6V2StartupWave represents one barrier-synchronized startup tier of the
// 82-principal ProfileV2 topology. Reverse order defines the bounded shutdown
// sequence.
type slice6V2StartupWave struct {
	Wave       int
	Name       string
	Principals []string
}

type slice6V2StartupPlan struct {
	ProfileDigest string
	Waves         []slice6V2StartupWave
	WaveByName    map[string]int
	CatalogByName map[string]slice6V2RoleExecutionSpec
}

// buildSlice6V2StartupPlan computes a deterministic 5-wave topological startup
// plan for all 82 ProfileV2 principals and verifies that every TLS-agent,
// material-agent, credential-issuer, and certificate-controller dependency
// starts in a strictly earlier wave than its consumers.
func buildSlice6V2StartupPlan(profile securityprofile.ProfileV2) (*slice6V2StartupPlan, error) {
	catalog, err := resolveSlice6V2RoleCatalog(profile)
	if err != nil {
		return nil, err
	}
	catalogByName := make(map[string]slice6V2RoleExecutionSpec, len(catalog))
	for _, spec := range catalog {
		catalogByName[spec.DeploymentName] = spec
	}

	waveBuckets := map[int][]string{
		1: nil, // Root secret & break-glass controllers (workload-credential-controller, break-glass-controller)
		2: nil, // PKI controller (certificate-controller, consumes workload-credential-controller)
		3: nil, // All 38 TLS agents (networked + socket-only)
		4: nil, // All 11 material agents
		5: nil, // Migrations, egress policy authorities, egress brokers, control & scanner
		6: nil, // Core runtimes, ingress/relay, executors, brokers, sandboxes
	}
	waveByName := make(map[string]int, len(profile.Principals))

	for _, p := range profile.Principals {
		w := classifySlice6V2Wave(p.Name)
		waveBuckets[w] = append(waveBuckets[w], p.Name)
		waveByName[p.Name] = w
	}

	waveNames := map[int]string{
		1: "root_controllers",
		2: "certificate_controller",
		3: "tls_agents",
		4: "material_agents",
		5: "migrations_egress_control_scanner",
		6: "core_runtimes_ingress_executors_sandboxes",
	}
	waves := make([]slice6V2StartupWave, 0, 6)
	total := 0
	for w := 1; w <= 6; w++ {
		names := waveBuckets[w]
		sort.Strings(names)
		total += len(names)
		waves = append(waves, slice6V2StartupWave{
			Wave:       w,
			Name:       waveNames[w],
			Principals: names,
		})
	}
	if total != 82 {
		return nil, fmt.Errorf("startup plan assigned %d principals, want 82", total)
	}

	// Verify strict topological ordering: provider wave < consumer wave.
	for _, b := range profile.TLSAgentBindings {
		pw, pok := waveByName[b.AgentDeployment]
		cw, cok := waveByName[b.SubjectDeployment]
		if !pok || !cok || pw >= cw {
			return nil, fmt.Errorf("TLSAgentBinding inversion: agent %s (wave %d) must precede subject %s (wave %d)",
				b.AgentDeployment, pw, b.SubjectDeployment, cw)
		}
	}
	for _, ms := range profile.MaterialSockets {
		pw, pok := waveByName[ms.AgentDeployment]
		cw, cok := waveByName[ms.OwnerDeployment]
		if !pok || !cok || pw >= cw {
			return nil, fmt.Errorf("MaterialSocket inversion: agent %s (wave %d) must precede owner %s (wave %d)",
				ms.AgentDeployment, pw, ms.OwnerDeployment, cw)
		}
	}
	credWave, credOK := waveByName["workload-credential-controller"]
	for _, cs := range profile.CredentialIssuerSockets {
		cw, cok := waveByName[cs.ClientDeployment]
		if !credOK || !cok || credWave >= cw {
			return nil, fmt.Errorf("CredentialIssuerSocket inversion: workload-credential-controller (wave %d) must precede client %s (wave %d)",
				credWave, cs.ClientDeployment, cw)
		}
	}
	if cc := profile.CertificateController.DeploymentName; cc != "" {
		ccWave, ok := waveByName[cc]
		if !ok || ccWave != 2 {
			return nil, fmt.Errorf("certificate controller %s must be in wave 2, got wave %d", cc, ccWave)
		}
	}

	return &slice6V2StartupPlan{
		ProfileDigest: profile.ProfileDigest,
		Waves:         waves,
		WaveByName:    waveByName,
		CatalogByName: catalogByName,
	}, nil
}

func classifySlice6V2Wave(name string) int {
	switch name {
	case "workload-credential-controller", "break-glass-controller":
		return 1
	case "certificate-controller":
		return 2
	}
	if strings.HasPrefix(name, "egress-policy-authority-") {
		return 1
	}
	if strings.HasSuffix(name, "-tls-agent") {
		return 3
	}
	if strings.HasSuffix(name, "-agent") {
		return 4
	}
	if strings.HasSuffix(name, "-migration-job") ||
		strings.HasPrefix(name, "egress-broker-") ||
		name == "provider-docker-control" ||
		name == "provider-artifact-scanner" {
		return 5
	}
	return 6
}

// slice6V2ProductionLaunchSpec is the deterministic, least-privilege Docker
// invocation for one of the 82 ProfileV2 principals using its real production
// binary (never a /bin/sh placeholder).
type slice6V2ProductionLaunchSpec struct {
	DeploymentName string
	BuildTarget    string
	UsesFDLoader   bool
	Wave           int
	ContainerName  string
	ImageDigest    string
	BinaryPath     string
	Args           []string
	DockerFlags    []string
}

func buildSlice6V2ProductionLaunchSpec(
	plan *slice6V2StartupPlan,
	principal securityprofile.Principal,
	runID string,
	networkName func(string) string,
) (slice6V2ProductionLaunchSpec, error) {
	if plan == nil {
		return slice6V2ProductionLaunchSpec{}, fmt.Errorf("nil startup plan")
	}
	spec, ok := plan.CatalogByName[principal.Name]
	if !ok {
		return slice6V2ProductionLaunchSpec{}, fmt.Errorf("principal %s not in startup plan catalog", principal.Name)
	}
	wave := plan.WaveByName[principal.Name]
	containerName := "p6v2-" + runID[:8] + "-" + principal.Name

	flags := []string{
		"--label", slice6V2RunLabelKey + "=" + runID,
		"--label", "io.github.shell-echo.sandbox-runtime.deployment=" + principal.Name,
		"--name", containerName,
		"--user", fmt.Sprintf("%d:%d", principal.UID, principal.GID),
		"--read-only",
		"--security-opt", "no-new-privileges:true",
		"--cap-drop", "ALL",
		"--memory", strconv.FormatInt(principal.Resources.MemoryBytes, 10),
		"--pids-limit", strconv.FormatInt(principal.Resources.PIDs, 10),
	}
	if spec.SocketOnly || len(principal.Networks) == 0 {
		flags = append(flags, "--network", "none")
	} else {
		netName := principal.Networks[0]
		if networkName != nil {
			netName = networkName(netName)
		}
		flags = append(flags, "--network", netName)
	}

	args := productionArgsForPrincipal(principal.Name, spec)
	return slice6V2ProductionLaunchSpec{
		DeploymentName: principal.Name,
		BuildTarget:    spec.BuildTarget,
		UsesFDLoader:   spec.UsesFDLoader,
		Wave:           wave,
		ContainerName:  containerName,
		ImageDigest:    principal.ImageDigest,
		BinaryPath:     spec.BinaryPath,
		Args:           args,
		DockerFlags:    flags,
	}, nil
}

func productionArgsForPrincipal(name string, spec slice6V2RoleExecutionSpec) []string {
	switch spec.BuildTarget {
	case "core":
		switch {
		case name == "product-runtime":
			return []string{"product", "serve"}
		case name == "product-migration-job":
			return []string{"product", "migrate"}
		case strings.HasSuffix(name, "-migration-job"):
			return []string{"provider", "migrate"}
		case name == "provider-runtime", name == "provider-browser-runtime", name == "provider-desktop-runtime":
			return []string{"provider", "serve"}
		case name == "gateway-runtime":
			return []string{"gateway", "serve"}
		case name == "guest-runtime":
			return []string{"guest", "serve"}
		case name == "browser-runtime-role":
			return []string{"browser", "serve"}
		case name == "desktop-runtime-role":
			return []string{"desktop", "serve"}
		default:
			return []string{"serve"}
		}
	case securityprofile.Slice6BrowserPublishedImage:
		return []string{"--headless=new", "--no-first-run", "--disable-gpu", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=9222"}
	default:
		return []string{"serve"}
	}
}
