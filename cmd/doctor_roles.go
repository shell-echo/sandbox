package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/config"
	productprovider "github.com/shell-echo/sandbox/product/adapter/provider"
	lifecycledocker "github.com/shell-echo/sandbox/provider/lifecycle/driver/docker"
	"github.com/shell-echo/sandbox/provider/network/restricted"
	restricteddocker "github.com/shell-echo/sandbox/provider/network/restricted/docker"
)

var (
	// Injectable probes backed by Provider's exact Docker SDK client construction.
	doctorCheckDockerDaemon  = probeProviderDockerDaemon
	doctorInspectDockerImage = inspectProviderDockerImageArch
	doctorCallerIDs          = func() (uint32, uint32) { return uint32(os.Getuid()), uint32(os.Getgid()) }
)

func runProductionRoleDoctorChecks(role, target string) []doctorCheck {
	switch role {
	case doctorRoleProductServe:
		return runProductServeDoctorChecks(target)
	case doctorRoleProductMigrate:
		return runProductMigrateDoctorChecks(target)
	case doctorRoleProviderServe:
		return runProviderServeDoctorChecks(target)
	case doctorRoleProviderMigrate:
		return runProviderMigrateDoctorChecks(target)
	default:
		return []doctorCheck{{
			Name:   "configuration",
			Status: "fail",
			Detail: fmt.Sprintf("unknown production role %q for %s", role, target),
		}}
	}
}

func phase6AdmissionCheck(schemaVersion string) doctorCheck {
	return doctorCheck{
		Name:   "phase6_startup_admission",
		Status: "warn",
		Detail: fmt.Sprintf("schema %s requires Phase 6 core FD startup admission and pinned Security Profile verification, which offline doctor cannot prove", schemaVersion),
		Hint:   "Start this role via the Phase 6 core FD loader with its verified Security Profile and peer CRL bundles",
	}
}

func runProductServeDoctorChecks(target string) []doctorCheck {
	cfg := config.ProductProcess
	if err := validateProductServeStartup(
		config.Application, cfg, config.ProviderProcess,
		config.ProductMigration, config.ProviderMigration, config.Fleet,
	); err != nil {
		return []doctorCheck{{
			Name:   "configuration",
			Status: "fail",
			Detail: fmt.Sprintf("product serve configuration check failed for %s: %v", target, err),
			Hint:   "Fix [product_process] settings or re-generate via `sandbox init --profile prod-coding`",
		}}
	}

	checks := []doctorCheck{{
		Name:   "configuration",
		Status: "ok",
		Detail: fmt.Sprintf("loaded %s (role=product_serve, mode=%s, schema=%s, level=%s)", target, config.Application.Mode, cfg.SchemaVersion, cfg.DeploymentLevel),
	}}
	if cfg.DeploymentLevel == config.ProductProductionLevel {
		if cfg.SchemaVersion == config.ProductProductionSchemaV3 {
			checks = append(checks, phase6AdmissionCheck(cfg.SchemaVersion))
		}
		checks = append(checks,
			checkMaterialAgentSocket(cfg.Materials.Provider),
			checkProductProviderExecution(cfg.ProviderExecution),
		)
	}
	checks = append(checks, checkRoleTCPPort(
		"product_api_port",
		cfg.API.Addr(),
		fmt.Sprintf("Edit [product_process.api] in %s or stop the process bound to %s", target, cfg.API.Addr()),
	))
	return checks
}

func runProductMigrateDoctorChecks(target string) []doctorCheck {
	cfg := config.ProductMigration
	if err := validateProductMigrateStartup(
		config.Application, cfg, config.ProductProcess,
		config.ProviderProcess, config.ProviderMigration, config.Fleet,
	); err != nil {
		return []doctorCheck{{
			Name:   "configuration",
			Status: "fail",
			Detail: fmt.Sprintf("product migrate configuration check failed for %s: %v", target, err),
			Hint:   "Fix [product_migration] settings or re-generate via `sandbox init --profile prod-coding`",
		}}
	}
	checks := []doctorCheck{{
		Name:   "configuration",
		Status: "ok",
		Detail: fmt.Sprintf("loaded %s (role=product_migrate, mode=%s, schema=%s, db_role=%s)", target, config.Application.Mode, cfg.SchemaVersion, cfg.Postgres.Role),
	}}
	if cfg.SchemaVersion == config.ProductMigrationSchemaV2 {
		checks = append(checks, phase6AdmissionCheck(cfg.SchemaVersion))
	}
	checks = append(checks, checkMaterialAgentSocket(cfg.Materials.Provider))
	return checks
}

func runProviderMigrateDoctorChecks(target string) []doctorCheck {
	cfg := config.ProviderMigration
	if err := validateProviderMigrateStartup(
		config.Application, cfg, config.ProviderProcess,
		config.ProductProcess, config.ProductMigration, config.Fleet,
	); err != nil {
		return []doctorCheck{{
			Name:   "configuration",
			Status: "fail",
			Detail: fmt.Sprintf("provider migrate configuration check failed for %s: %v", target, err),
			Hint:   "Fix [provider_migration] settings or re-generate via `sandbox init --profile prod-coding`",
		}}
	}
	checks := []doctorCheck{{
		Name:   "configuration",
		Status: "ok",
		Detail: fmt.Sprintf("loaded %s (role=provider_migrate, mode=%s, schema=%s, db_role=%s)", target, config.Application.Mode, cfg.SchemaVersion, cfg.Postgres.Role),
	}}
	if cfg.SchemaVersion == config.ProviderMigrationSchemaV2 {
		checks = append(checks, phase6AdmissionCheck(cfg.SchemaVersion))
	}
	checks = append(checks, checkMaterialAgentSocket(cfg.Materials.Provider))
	return checks
}

func runProviderServeDoctorChecks(target string) []doctorCheck {
	cfg := config.ProviderProcess
	if err := validateProviderServeStartup(
		config.Application, cfg, config.ProductProcess,
		config.ProductMigration, config.ProviderMigration, config.Fleet, config.Server,
	); err != nil {
		return []doctorCheck{{
			Name:   "configuration",
			Status: "fail",
			Detail: fmt.Sprintf("provider serve configuration check failed for %s: %v", target, err),
			Hint:   "Fix [provider_process] settings or re-generate via `sandbox init --profile prod-coding`",
		}}
	}

	checks := []doctorCheck{{
		Name:   "configuration",
		Status: "ok",
		Detail: fmt.Sprintf("loaded %s (role=provider_serve, mode=%s, schema=%s, profile=%s)", target, config.Application.Mode, cfg.SchemaVersion, cfg.Profile),
	}}
	if cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		checks = append(checks, phase6AdmissionCheck(cfg.SchemaVersion))
	}
	if cfg.SchemaVersion == config.ProviderProductionSchemaV2 || cfg.SchemaVersion == config.ProviderProductionSchemaV3 {
		checks = append(checks, checkMaterialAgentSocket(cfg.Materials.Provider))
	}
	if cfg.Capability.ProviderRevisionID != productprovider.LockedProviderRevision {
		checks = append(checks, doctorCheck{
			Name:   "provider_contract_revision",
			Status: "fail",
			Detail: fmt.Sprintf("provider_revision_id %q does not match locked repository revision %q", cfg.Capability.ProviderRevisionID, productprovider.LockedProviderRevision),
			Hint:   fmt.Sprintf("Set [provider_process.capability].provider_revision_id = %q", productprovider.LockedProviderRevision),
		})
	} else {
		checks = append(checks, doctorCheck{
			Name:   "provider_contract_revision",
			Status: "ok",
			Detail: fmt.Sprintf("locked Provider contract revision verified (%s)", cfg.Capability.ProviderRevisionID),
		})
	}
	checks = append(checks, checkProviderCapabilityMetadata(cfg.Capability))

	if cfg.Profile == config.ProviderProcessCodingShellProfile && cfg.SchemaVersion == config.ProviderProductionSchemaV2 {
		checks = append(checks,
			checkProviderRuntimeUser(cfg.Coding.Lifecycle.User),
			checkProviderArtifactScanners(cfg.Coding.Artifact),
		)
		dockerCheck, dockerReachable := checkConfiguredDockerDaemon(cfg.Coding.Lifecycle.Host)
		checks = append(checks,
			dockerCheck,
			checkProviderCodingImage(cfg.Coding.Lifecycle, dockerReachable),
		)
		if cfg.Coding.RestrictedNetwork != nil {
			checks = append(checks, checkProviderCodingRestrictedNetwork(*cfg.Coding.RestrictedNetwork, dockerReachable))
		}
	}

	checks = append(checks,
		checkRoleTCPPort(
			"provider_transport_port",
			cfg.Transport.Address.Addr(),
			fmt.Sprintf("Edit [provider_process.transport.address] in %s or stop the process bound to %s", target, cfg.Transport.Address.Addr()),
		),
		checkRoleTCPPort(
			"provider_probe_port",
			cfg.Probe.Addr(),
			fmt.Sprintf("Edit [provider_process.probe] in %s or stop the process bound to %s", target, cfg.Probe.Addr()),
		),
	)
	return checks
}

func checkProviderCodingRestrictedNetwork(netCfg config.ProviderBrowserNetworkConfig, dockerReachable bool) doctorCheck {
	if !dockerReachable {
		return doctorCheck{
			Name:   "provider_coding_restricted_network",
			Status: "warn",
			Detail: fmt.Sprintf("restricted_network enabled (%d policies), but Docker daemon is unreachable to inspect gateway image/uplink", len(netCfg.Policies)),
			Hint:   "Ensure Docker is reachable, the pinned gateway image is pulled, and the dedicated uplink network exists",
		}
	}
	path, err := exec.LookPath("docker")
	if err != nil {
		return doctorCheck{
			Name:   "provider_coding_restricted_network",
			Status: "warn",
			Detail: "docker CLI not found to verify coding restricted_network image and uplink",
		}
	}
	runDocker := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...)
		if host := strings.TrimSpace(netCfg.Host); host != "" {
			cmd.Env = envWithDockerHost(host)
		}
		return cmd.Output()
	}
	if _, err := runDocker("image", "inspect", netCfg.GatewayImage); err != nil {
		return doctorCheck{
			Name:   "provider_coding_restricted_network",
			Status: "fail",
			Detail: fmt.Sprintf("pinned coding restricted-network gateway_image %q is not present locally", netCfg.GatewayImage),
			Hint:   "Pull or build the digest-pinned browser-egress-gateway image before starting provider serve",
		}
	}
	netOut, err := runDocker("network", "inspect", netCfg.UplinkNetwork, "--format", "{{json .}}")
	if err != nil {
		return doctorCheck{
			Name:   "provider_coding_restricted_network",
			Status: "fail",
			Detail: fmt.Sprintf("dedicated coding restricted-network uplink_network %q does not exist", netCfg.UplinkNetwork),
			Hint:   fmt.Sprintf("Create %s as a managed bridge network with required Provider ownership labels", netCfg.UplinkNetwork),
		}
	}
	var netInfo struct {
		Name       string            `json:"Name"`
		Driver     string            `json:"Driver"`
		Scope      string            `json:"Scope"`
		Internal   bool              `json:"Internal"`
		Ingress    bool              `json:"Ingress"`
		ConfigOnly bool              `json:"ConfigOnly"`
		EnableIPv6 bool              `json:"EnableIPv6"`
		Labels     map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal(netOut, &netInfo); err != nil {
		return doctorCheck{
			Name:   "provider_coding_restricted_network",
			Status: "fail",
			Detail: fmt.Sprintf("failed to parse Docker inspect output for coding uplink_network %q", netCfg.UplinkNetwork),
			Hint:   fmt.Sprintf("Inspect %s manually and verify exact name, driver=bridge, scope=local, internal=false, ingress=false, configOnly=false, ipv6=false, and Provider ownership labels", netCfg.UplinkNetwork),
		}
	}
	if netInfo.Name != netCfg.UplinkNetwork {
		return doctorCheck{
			Name:   "provider_coding_restricted_network",
			Status: "fail",
			Detail: fmt.Sprintf("coding uplink_network %q resolved to Docker network %q (exact network name is required, not a network ID)", netCfg.UplinkNetwork, netInfo.Name),
			Hint:   fmt.Sprintf("Configure uplink_network = %q (exact Docker network name)", netInfo.Name),
		}
	}
	if netInfo.Driver != "bridge" || netInfo.Scope != "local" || netInfo.Internal || netInfo.Ingress || netInfo.ConfigOnly || netInfo.EnableIPv6 {
		return doctorCheck{
			Name:   "provider_coding_restricted_network",
			Status: "fail",
			Detail: fmt.Sprintf("coding uplink_network %q has unsafe settings (driver=%q scope=%q internal=%v ingress=%v configOnly=%v ipv6=%v)", netCfg.UplinkNetwork, netInfo.Driver, netInfo.Scope, netInfo.Internal, netInfo.Ingress, netInfo.ConfigOnly, netInfo.EnableIPv6),
			Hint:   fmt.Sprintf("Recreate %s as a local non-internal IPv4 bridge with required Provider ownership labels", netCfg.UplinkNetwork),
		}
	}
	if netInfo.Labels[restricted.ManagedLabel] != "true" ||
		netInfo.Labels[restricted.OwnerLabel] != restricteddocker.UplinkRole ||
		netInfo.Labels[restricted.NamespaceLabel] != netCfg.Namespace {
		return doctorCheck{
			Name:   "provider_coding_restricted_network",
			Status: "fail",
			Detail: fmt.Sprintf("coding uplink_network %q is missing required Provider ownership labels (managed=true, owner=%s, namespace=%s)", netCfg.UplinkNetwork, restricteddocker.UplinkRole, netCfg.Namespace),
			Hint:   fmt.Sprintf("Recreate %s with --label %s=true --label %s=%s --label %s=%s", netCfg.UplinkNetwork, restricted.ManagedLabel, restricted.OwnerLabel, restricteddocker.UplinkRole, restricted.NamespaceLabel, netCfg.Namespace),
		}
	}
	return doctorCheck{
		Name:   "provider_coding_restricted_network",
		Status: "ok",
		Detail: fmt.Sprintf("coding restricted_network verified (%d policies, uplink=%s)", len(netCfg.Policies), netCfg.UplinkNetwork),
	}
}

func checkProviderCapabilityMetadata(capCfg config.ProviderProcessCapabilityConfig) doctorCheck {
	var placeholderProfiles []string
	for _, p := range capCfg.SnapshotRestoreProfiles {
		if p.SuiteDigest == onboardingPlaceholderSuiteDigest {
			placeholderProfiles = append(placeholderProfiles, p.ProfileID)
		}
	}
	if len(placeholderProfiles) > 0 {
		return doctorCheck{
			Name:   "provider_capability_metadata",
			Status: "warn",
			Detail: fmt.Sprintf("snapshot_restore_profiles (%s) still use onboarding placeholder suite_digest (%s)", strings.Join(placeholderProfiles, ", "), onboardingPlaceholderSuiteDigest),
			Hint:   "Replace placeholder suite_digest in [[provider_process.capability.snapshot_restore_profiles]] with your verified conformance suite digest before launch",
		}
	}
	return doctorCheck{
		Name:   "provider_capability_metadata",
		Status: "ok",
		Detail: fmt.Sprintf("snapshot_restore_profiles (%d) use non-placeholder suite_digest values", len(capCfg.SnapshotRestoreProfiles)),
	}
}

func checkProductProviderExecution(execCfg config.ProductProviderExecutionConfig) doctorCheck {
	if !execCfg.Enabled {
		return doctorCheck{
			Name:   "product_provider_execution",
			Status: "ok",
			Detail: "disabled (fail-closed): /api/v1/capabilities reports product.workspace=unavailable and workspace creation returns 422",
		}
	}
	if execCfg.ExpectedRevisionID != productprovider.LockedProviderRevision ||
		execCfg.ExpectedTree != productprovider.LockedProviderTree {
		return doctorCheck{
			Name:   "product_provider_execution",
			Status: "fail",
			Detail: fmt.Sprintf("expected_revision_id/expected_tree (%s / %s) does not match locked contract (%s / %s)",
				execCfg.ExpectedRevisionID, execCfg.ExpectedTree,
				productprovider.LockedProviderRevision, productprovider.LockedProviderTree),
			Hint: "Update [product_process.provider_execution] expected_revision_id and expected_tree to match the built binary's locked Provider contract",
		}
	}
	var placeholders []string
	if execCfg.CodingProfile.ImageDigest == onboardingPlaceholderImageDigest {
		placeholders = append(placeholders, "coding_profile.image_digest")
	}
	if execCfg.CodingProfile.BaseRevisionDigest == onboardingPlaceholderBaseDigest {
		placeholders = append(placeholders, "coding_profile.base_revision_digest")
	}
	if execCfg.CodingProfile.PolicyDigest == onboardingPlaceholderPolicyDigest {
		placeholders = append(placeholders, "coding_profile.policy_digest")
	}
	if len(placeholders) > 0 {
		return doctorCheck{
			Name:   "product_provider_execution",
			Status: "warn",
			Detail: fmt.Sprintf("enabled (origin=%s, arch=%s, lease=%ds), but onboarding placeholder digest(s) remain: %s",
				execCfg.Origin, execCfg.CodingProfile.Architecture, execCfg.EffectiveWorkerLeaseSeconds(), strings.Join(placeholders, ", ")),
			Hint: "Replace onboarding placeholder digests in [product_process.provider_execution.coding_profile] with your verified CodingShell image and policy digests before launch",
		}
	}
	return doctorCheck{
		Name:   "product_provider_execution",
		Status: "ok",
		Detail: fmt.Sprintf("enabled (origin=%s, arch=%s, lease=%ds, locked revision/tree verified)",
			execCfg.Origin, execCfg.CodingProfile.Architecture, execCfg.EffectiveWorkerLeaseSeconds()),
	}
}

func checkMaterialAgentSocket(provider config.RoleMaterialProviderConfig) doctorCheck {
	socketPath := provider.SocketPath
	parent := filepath.Dir(socketPath)
	switch provider.Type {
	case config.UnixWorkloadMaterialProviderV1:
		return checkMaterialAgentSocketV1(socketPath, parent, uint32(provider.ExpectedUID), uint32(provider.ExpectedGID))
	case config.UnixWorkloadMaterialProviderV2:
		callerUID, callerGID := doctorCallerIDs()
		return checkMaterialAgentSocketV2ForCaller(
			socketPath, parent,
			uint32(provider.ExpectedUID), uint32(provider.ExpectedGID), uint32(provider.DirectoryGID),
			callerUID, callerGID,
		)
	default:
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("unsupported material provider type %q", provider.Type),
		}
	}
}

func checkMaterialAgentSocketV1(socketPath, parent string, expectedUID, expectedGID uint32) doctorCheck {
	parentInfo, err := os.Lstat(parent)
	if errors.Is(err, os.ErrNotExist) {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "warn",
			Detail: fmt.Sprintf("parent directory %s does not exist yet (pre-launch)", parent),
			Hint:   fmt.Sprintf("Mount/create %s (mode 0700, owner %d:%d) and start the role workload-material-agent at %s (mode 0600)", parent, expectedUID, expectedGID, socketPath),
		}
	}
	if err != nil {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("cannot inspect material-agent parent %s: %v", parent, err),
		}
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("material-agent parent %s must be a real non-symlink directory", parent),
		}
	}
	if parentInfo.Mode().Perm() != 0o700 {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("material-agent parent %s has mode %04o; unix-workload-material.v1 requires 0700", parent, parentInfo.Mode().Perm()),
			Hint:   fmt.Sprintf("Run `chmod 0700 %s`", parent),
		}
	}
	if !fileOwnedBy(parentInfo, expectedUID, expectedGID) {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("material-agent parent %s owner does not match expected_uid:expected_gid (%d:%d)", parent, expectedUID, expectedGID),
			Hint:   fmt.Sprintf("Align ownership of %s or expected_uid/expected_gid with the role material-agent user", parent),
		}
	}

	sockInfo, err := os.Lstat(socketPath)
	if errors.Is(err, os.ErrNotExist) {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "warn",
			Detail: fmt.Sprintf("socket %s is not listening yet (pre-launch; parent directory layout verified)", socketPath),
			Hint:   fmt.Sprintf("Start the role workload-material-agent listening at %s (mode 0600, owner %d:%d) before launching this process", socketPath, expectedUID, expectedGID),
		}
	}
	if err != nil {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("cannot inspect material-agent socket %s: %v", socketPath, err),
		}
	}
	if sockInfo.Mode()&os.ModeSymlink != 0 || sockInfo.Mode()&os.ModeSocket == 0 {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("material-agent path %s must be a non-symlink Unix domain socket", socketPath),
		}
	}
	if sockInfo.Mode().Perm() != 0o600 {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("material-agent socket %s has mode %04o; unix-workload-material.v1 requires 0600", socketPath, sockInfo.Mode().Perm()),
			Hint:   fmt.Sprintf("Ensure the workload-material-agent creates %s with mode 0600", socketPath),
		}
	}
	if !fileOwnedBy(sockInfo, expectedUID, expectedGID) {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("material-agent socket %s owner does not match expected_uid:expected_gid (%d:%d)", socketPath, expectedUID, expectedGID),
		}
	}
	return doctorCheck{
		Name:   "material_agent_socket",
		Status: "ok",
		Detail: fmt.Sprintf("socket %s static layout verified (v1: parent 0700, socket 0600, owner %d:%d; live peer credentials verified on connect)", socketPath, expectedUID, expectedGID),
	}
}

// checkMaterialAgentSocketV2ForCaller mirrors workloadagent.NewV2 +
// restrictedunix.ValidateSocket: caller process identity is verified first (so
// deterministic UID/GID misconfigurations always FAIL even before socket
// provisioning), followed by non-symlink ancestors, parent mode 0710 owned by
// expectedUID:directoryGID, and socket mode 0666 owned by expectedUID.
func checkMaterialAgentSocketV2ForCaller(socketPath, parent string, expectedUID, expectedGID, directoryGID, callerUID, callerGID uint32) doctorCheck {
	if callerUID == expectedUID || callerGID == expectedGID || callerGID != directoryGID {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("current process UID:GID (%d:%d) violates unix-workload-material.v2 caller boundary (requires UID != %d, GID != %d, GID == %d)", callerUID, callerGID, expectedUID, expectedGID, directoryGID),
			Hint:   fmt.Sprintf("Run this role under its dedicated workload UID/GID (GID=%d) distinct from agent UID:GID (%d:%d)", directoryGID, expectedUID, expectedGID),
		}
	}
	for dir := parent; dir != "/" && dir != "."; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return doctorCheck{
				Name:   "material_agent_socket",
				Status: "fail",
				Detail: fmt.Sprintf("cannot inspect ancestor %s for %s: %v", dir, socketPath, err),
			}
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return doctorCheck{
				Name:   "material_agent_socket",
				Status: "fail",
				Detail: fmt.Sprintf("material-agent ancestor %s must be a non-symlink directory for unix-workload-material.v2", dir),
			}
		}
	}
	parentInfo, err := os.Lstat(parent)
	if errors.Is(err, os.ErrNotExist) {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "warn",
			Detail: fmt.Sprintf("parent directory %s does not exist yet (pre-launch)", parent),
			Hint:   fmt.Sprintf("Provision %s (mode 0710, owner %d:%d) and start the v2 workload-material-agent at %s (mode 0666)", parent, expectedUID, directoryGID, socketPath),
		}
	}
	if err != nil {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("cannot inspect material-agent parent %s: %v", parent, err),
		}
	}
	if parentInfo.Mode().Perm() != 0o710 || !fileOwnedBy(parentInfo, expectedUID, directoryGID) {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("material-agent parent %s must be mode 0710 owned by %d:%d for unix-workload-material.v2", parent, expectedUID, directoryGID),
		}
	}
	sockInfo, err := os.Lstat(socketPath)
	if errors.Is(err, os.ErrNotExist) {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "warn",
			Detail: fmt.Sprintf("socket %s is not listening yet (pre-launch; parent directory layout verified)", socketPath),
			Hint:   fmt.Sprintf("Start the v2 workload-material-agent listening at %s (mode 0666, owner UID %d)", socketPath, expectedUID),
		}
	}
	if err != nil {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("cannot inspect material-agent socket %s: %v", socketPath, err),
		}
	}
	if sockInfo.Mode()&os.ModeSymlink != 0 || sockInfo.Mode()&os.ModeSocket == 0 ||
		sockInfo.Mode().Perm() != 0o666 || !fileOwnedByUID(sockInfo, expectedUID) {
		return doctorCheck{
			Name:   "material_agent_socket",
			Status: "fail",
			Detail: fmt.Sprintf("material-agent socket %s must be a non-symlink Unix socket with mode 0666 owned by UID %d for unix-workload-material.v2", socketPath, expectedUID),
		}
	}
	return doctorCheck{
		Name:   "material_agent_socket",
		Status: "ok",
		Detail: fmt.Sprintf("socket %s static layout and caller UID:GID boundary verified (v2: parent 0710, socket 0666, owner UID %d; live peer credentials verified on connect)", socketPath, expectedUID),
	}
}

func checkProviderRuntimeUser(userSpec string) doctorCheck {
	return checkProviderRuntimeUserForProcess(userSpec, os.Geteuid(), os.Getegid())
}

func checkProviderRuntimeUserForProcess(userSpec string, euid, egid int) doctorCheck {
	parts := strings.Split(userSpec, ":")
	if len(parts) != 2 {
		return doctorCheck{
			Name:   "provider_runtime_user",
			Status: "fail",
			Detail: fmt.Sprintf("coding.lifecycle.user %q is not numeric uid:gid", userSpec),
		}
	}
	uid, uidErr := strconv.Atoi(parts[0])
	gid, gidErr := strconv.Atoi(parts[1])
	if uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 {
		return doctorCheck{
			Name:   "provider_runtime_user",
			Status: "fail",
			Detail: fmt.Sprintf("coding.lifecycle.user %q must be positive non-root numeric uid:gid", userSpec),
		}
	}
	if euid == 0 {
		return doctorCheck{
			Name:   "provider_runtime_user",
			Status: "ok",
			Detail: fmt.Sprintf("current process has euid=0; can chown sandbox mount directories to configured non-root user %s", userSpec),
		}
	}
	if euid == uid && egid == gid {
		return doctorCheck{
			Name:   "provider_runtime_user",
			Status: "ok",
			Detail: fmt.Sprintf("configured non-root coding.lifecycle.user (%s) matches current process uid:gid (%d:%d); unprivileged mount ownership compatible", userSpec, euid, egid),
		}
	}
	return doctorCheck{
		Name:   "provider_runtime_user",
		Status: "warn",
		Detail: fmt.Sprintf("configured coding.lifecycle.user (%s) differs from current non-root process uid:gid (%d:%d); unprivileged provider serve without CAP_CHOWN will fail os.Chown on first workspace creation", userSpec, euid, egid),
		Hint:   fmt.Sprintf("Align [provider_process.coding.lifecycle].user with the provider serve process UID:GID (%d:%d), or run provider serve as %s", euid, egid, userSpec),
	}
}

func fileOwnedBy(info os.FileInfo, uid, gid uint32) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uid && stat.Gid == gid
}

func fileOwnedByUID(info os.FileInfo, uid uint32) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uid
}

func checkProviderArtifactScanners(artifact config.ProviderArtifactConfig) doctorCheck {
	type scannerSpec struct {
		field       string
		argv        []string
		placeholder string
	}
	specs := []scannerSpec{
		{"active_content_command", artifact.ActiveContentCommand, onboardingActiveContentScannerPlaceholder},
		{"malware_command", artifact.MalwareCommand, onboardingMalwareScannerPlaceholder},
	}

	var fails []string
	var warns []string
	for _, spec := range specs {
		if len(spec.argv) == 0 {
			fails = append(fails, spec.field+" is empty")
			continue
		}
		if _, err := validateProductionArtifactScanner(spec.argv); err != nil {
			switch {
			case errors.Is(err, errScannerNoOpCommand) ||
				errors.Is(err, errScannerNotCleanAbsolute) ||
				errors.Is(err, errScannerWorldWritable) ||
				errors.Is(err, errScannerSymlinkLoop):
				fails = append(fails, fmt.Sprintf("%s: %v", spec.field, err))
			case errors.Is(err, os.ErrNotExist):
				exe := spec.argv[0]
				if exe == spec.placeholder {
					warns = append(warns, fmt.Sprintf("%s uses uninstalled onboarding placeholder %s (fail-closed at startup)", spec.field, exe))
				} else {
					warns = append(warns, fmt.Sprintf("%s executable %q not found on host (fail-closed at startup)", spec.field, exe))
				}
			default:
				fails = append(fails, fmt.Sprintf("%s (%q) failed executable admission: %v", spec.field, spec.argv[0], err))
			}
		}
	}

	if len(fails) > 0 {
		return doctorCheck{
			Name:   "provider_artifact_scanners",
			Status: "fail",
			Detail: strings.Join(fails, "; "),
			Hint:   "Configure clean absolute runnable artifact scanner executables (exit 0=pass, exit 1=reject); never use `true` or no-op commands in production",
		}
	}
	if len(warns) > 0 {
		return doctorCheck{
			Name:   "provider_artifact_scanners",
			Status: "warn",
			Detail: strings.Join(warns, "; "),
			Hint:   "Install and configure real fail-closed active-content and malware scanners before starting `sandbox provider serve`",
		}
	}
	return doctorCheck{
		Name:   "provider_artifact_scanners",
		Status: "ok",
		Detail: "both scanners passed static executable admission (shared with provider serve); doctor does not execute scanners or verify detection efficacy",
	}
}

func checkConfiguredDockerDaemon(configuredHost string) (doctorCheck, bool) {
	targetDesc := "default Docker SDK target"
	if configuredHost != "" {
		targetDesc = "configured Docker host"
	}
	probe, err := doctorCheckDockerDaemon(configuredHost)
	if err != nil {
		return doctorCheck{
			Name:   "container_runtime",
			Status: "warn",
			Detail: fmt.Sprintf("Docker daemon unreachable or incompatible via Provider SDK client (%s)", targetDesc),
			Hint:   "Start a Linux Docker daemon and verify provider_process.coding.lifecycle.host / DOCKER_HOST before running `sandbox provider serve` (Apple Container does not satisfy Docker CodingShell)",
		}, false
	}
	if probe.OSType != "linux" {
		return doctorCheck{
			Name:   "container_runtime",
			Status: "warn",
			Detail: fmt.Sprintf("Docker daemon OS could not be confirmed as linux via Provider SDK client (%s)", targetDesc),
			Hint:   "Ensure the target Docker daemon explicitly reports linux OS compatibility before running `sandbox provider serve`",
		}, false
	}
	return doctorCheck{
		Name:   "container_runtime",
		Status: "ok",
		Detail: fmt.Sprintf("Docker daemon reachable via Provider SDK client (%s, os=linux)", targetDesc),
	}, true
}

// imageDigestOnly extracts only the validated sha256 digest portion from a
// digest-pinned image reference so diagnostic output never echoes private
// registry hostnames, IPs, ports, or internal paths.
func imageDigestOnly(ref string) string {
	if _, digest, ok := strings.Cut(ref, "@"); ok && strings.HasPrefix(digest, "sha256:") && len(digest) == len("sha256:")+64 {
		return digest
	}
	return "configured image"
}

func checkProviderCodingImage(lifecycle config.ProviderLifecycleDockerConfig, dockerReachable bool) doctorCheck {
	wantArch := config.EffectiveCodingArchitecture(lifecycle.Architecture)
	imgDigest := imageDigestOnly(lifecycle.Image)
	if strings.HasSuffix(lifecycle.Image, "@"+onboardingPlaceholderImageDigest) {
		return doctorCheck{
			Name:   "provider_coding_image",
			Status: "warn",
			Detail: fmt.Sprintf("coding.lifecycle.image uses onboarding placeholder digest (%s, arch=%s, pull_policy=%s)", onboardingPlaceholderImageDigest, wantArch, lifecycle.PullPolicy),
			Hint:   "Build/pull your verified CodingShell image and replace [provider_process.coding.lifecycle].image (and matching product.toml image_reference/image_digest)",
		}
	}
	if !dockerReachable {
		if lifecycle.PullPolicy == "never" {
			return doctorCheck{
				Name:   "provider_coding_image",
				Status: "warn",
				Detail: fmt.Sprintf("cannot verify local CodingShell image (%s, arch=%s) because Docker daemon is unreachable", imgDigest, wantArch),
				Hint:   "Ensure the configured Docker daemon is reachable and has the digest-pinned image loaded for pull_policy=never",
			}
		}
		return doctorCheck{
			Name:   "provider_coding_image",
			Status: "warn",
			Detail: fmt.Sprintf("Docker daemon unreachable; skipped local image architecture inspection (%s, pull_policy=%s)", wantArch, lifecycle.PullPolicy),
			Hint:   "Start the configured Docker daemon and re-run `sandbox doctor`",
		}
	}

	gotArch, err := doctorInspectDockerImage(lifecycle.Host, lifecycle.Image)
	if errors.Is(err, lifecycledocker.ErrImageNotFound) {
		if lifecycle.PullPolicy == "never" {
			return doctorCheck{
				Name:   "provider_coding_image",
				Status: "warn",
				Detail: fmt.Sprintf("CodingShell image (%s) is not present on the configured Docker daemon (pull_policy=never)", imgDigest),
				Hint:   "Load or pull the exact digest-pinned CodingShell image onto the configured Docker daemon before launching `sandbox provider serve`",
			}
		}
		return doctorCheck{
			Name:   "provider_coding_image",
			Status: "ok",
			Detail: fmt.Sprintf("CodingShell image (%s) not cached locally yet (will be pulled on demand; pull_policy=%s, expected arch=%s)", imgDigest, lifecycle.PullPolicy, wantArch),
		}
	}
	if err != nil {
		return doctorCheck{
			Name:   "provider_coding_image",
			Status: "warn",
			Detail: fmt.Sprintf("failed to inspect CodingShell image (%s) on configured Docker daemon (daemon error or permission denied)", imgDigest),
			Hint:   "Verify Docker daemon permissions and connectivity for provider_process.coding.lifecycle.host",
		}
	}
	if gotArch != wantArch {
		reportedArch := "unsupported architecture"
		if gotArch == "amd64" || gotArch == "arm64" {
			reportedArch = gotArch
		}
		hint := fmt.Sprintf("Load a %s CodingShell image onto the configured Docker daemon", wantArch)
		if reportedArch == "amd64" || reportedArch == "arm64" {
			hint = fmt.Sprintf("Set [provider_process.coding.lifecycle].architecture = %q (and matching product.toml coding_profile.architecture) or load a %s image", reportedArch, wantArch)
		}
		return doctorCheck{
			Name:   "provider_coding_image",
			Status: "fail",
			Detail: fmt.Sprintf("local image architecture (%s) does not match configured coding.lifecycle architecture (%s)", reportedArch, wantArch),
			Hint:   hint,
		}
	}
	return doctorCheck{
		Name:   "provider_coding_image",
		Status: "ok",
		Detail: fmt.Sprintf("local CodingShell image verified on configured Docker daemon (arch=%s, pull_policy=%s)", gotArch, lifecycle.PullPolicy),
	}
}

func probeProviderDockerDaemon(configuredHost string) (lifecycledocker.DaemonProbe, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return lifecycledocker.ProbeDaemon(ctx, configuredHost)
}

func inspectProviderDockerImageArch(configuredHost, image string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return lifecycledocker.InspectImageArchitecture(ctx, configuredHost, image)
}
