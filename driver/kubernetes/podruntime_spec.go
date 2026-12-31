package kubernetes

import (
	"errors"
	"fmt"
	"math"
	"path"
	"strconv"
	"strings"

	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

const (
	defaultRunSandboxBytes      int64  = 64 << 20  // 64 MiB memory-backed UDS/runtime dir
	defaultBrowserUDSBytes      int64  = 1 << 20   // 1 MiB memory-backed private supervisor<->browser UDS dir
	defaultSupervisorStateBytes int64  = 512 << 20 // 512 MiB supervisor staging/ledger
	defaultExtensionsBytes      int64  = 256 << 20 // 256 MiB dynamic read-only user extension bundles
	defaultScratchTmpBytes      int64  = 4 << 30   // 4 GiB isolated worker /tmp
	defaultBrowserProfileBytes  int64  = 1 << 30   // 1 GiB isolated browser profile
	defaultBrowserCDPSocketPath string = "/run/sandbox-browser/cdp.sock"

	// DefaultProjectedSizeLimitBytes is the default memory-backed emptyDir size
	// limit for the projected mount when enabled on Kubernetes RuntimePods.
	DefaultProjectedSizeLimitBytes int64 = 64 << 20
	MinProjectedSizeLimitBytes     int64 = 1 << 20
	MaxProjectedSizeLimitBytes     int64 = 256 << 20
)

// VolumeMountSpec describes a container volume mount.
type VolumeMountSpec struct {
	Name      string `json:"name"`
	MountPath string `json:"mount_path"`
	ReadOnly  bool   `json:"read_only,omitempty"`
}

// EmptyDirVolumeSpec describes a size-bounded Kubernetes emptyDir volume.
type EmptyDirVolumeSpec struct {
	Name           string `json:"name"`
	Medium         string `json:"medium,omitempty"` // "" (disk) or "Memory"
	SizeLimitBytes int64  `json:"size_limit_bytes"`
}

// SecretKeyItem restricts which keys of a Kubernetes Secret are projected into
// a volume mount (preventing over-projection of unrelated secrets).
type SecretKeyItem struct {
	Key  string `json:"key"`
	Path string `json:"path"`
}

// SecretVolumeSpec mounts a Kubernetes Secret strictly read-only into a
// designated container with an explicit key projection allowlist.
type SecretVolumeSpec struct {
	Name        string          `json:"name"`
	SecretName  string          `json:"secret_name"`
	DefaultMode int32           `json:"default_mode"`
	Items       []SecretKeyItem `json:"items,omitempty"`
}

// ProbeSpec defines an HTTP or HTTPS readiness/liveness probe.
type ProbeSpec struct {
	Path                string `json:"path"`
	Port                int    `json:"port"`
	Scheme              string `json:"scheme,omitempty"`
	InitialDelaySeconds int    `json:"initial_delay_seconds,omitempty"`
	PeriodSeconds       int    `json:"period_seconds,omitempty"`
	FailureThreshold    int    `json:"failure_threshold,omitempty"`
}

// ContainerPortSpec describes a named container port on a Pod container.
type ContainerPortSpec struct {
	Name          string `json:"name,omitempty"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol,omitempty"`
}

// ContainerSpec describes one container inside a hardened multi-container
// sandbox Pod.
type ContainerSpec struct {
	Name                         string              `json:"name"`
	Image                        string              `json:"image"`
	Command                      []string            `json:"command"`
	Args                         []string            `json:"args,omitempty"`
	Env                          map[string]string   `json:"env,omitempty"`
	WorkingDir                   string              `json:"working_dir,omitempty"`
	Ports                        []ContainerPortSpec `json:"ports,omitempty"`
	NanoCPUs                     int64               `json:"nano_cpus"`
	MemoryBytes                  int64               `json:"memory_bytes"`
	EphemeralStorageRequestBytes int64               `json:"ephemeral_storage_request_bytes"`
	EphemeralStorageLimitBytes   int64               `json:"ephemeral_storage_limit_bytes"`
	VolumeMounts                 []VolumeMountSpec   `json:"volume_mounts,omitempty"`
	SecurityContext              PodSecurityContext  `json:"security_context"`
	LivenessProbe                *ProbeSpec          `json:"liveness_probe,omitempty"`
	ReadinessProbe               *ProbeSpec          `json:"readiness_probe,omitempty"`
}

// ExtraContainerPlan allows users and downstream developers to attach custom
// software sidecars (e.g. custom tool servers, language servers, renderers)
// that automatically inherit the Pod's hardened non-root security baseline.
type ExtraContainerPlan struct {
	Name             string
	Image            string
	Command          []string
	Args             []string
	Env              map[string]string
	NanoCPUs         int64
	MemoryBytes      int64
	MountWorkspaceRO bool
	MountExtensions  bool
}

// TopologySpreadSpec spreads sandbox Pods across nodes to prevent disk/IO hot spots.
type TopologySpreadSpec struct {
	MaxSkew           int               `json:"max_skew"`
	TopologyKey       string            `json:"topology_key"`
	WhenUnsatisfiable string            `json:"when_unsatisfiable"`
	MatchLabels       map[string]string `json:"match_labels"`
}

// RuntimePodSpec is the hardened same-image, same-UID (1000:1000) multi-container
// Pod specification (supervisor + worker + optional browser + optional user
// capability sidecars) with split emptyDir quotas, supervisor-private Secret
// mounts, read-only user extensions volume, and zero PVC / zero hostPath.
type RuntimePodSpec struct {
	Name                         string               `json:"name"`
	Namespace                    string               `json:"namespace"`
	Labels                       map[string]string    `json:"labels"`
	RestartPolicy                string               `json:"restart_policy"`
	ShareProcessNamespace        bool                 `json:"share_process_namespace"`
	EnableServiceLinks           bool                 `json:"enable_service_links"`
	AutomountServiceAccountToken bool                 `json:"automount_service_account_token"`
	HostNetwork                  bool                 `json:"host_network"`
	HostPID                      bool                 `json:"host_pid"`
	HostIPC                      bool                 `json:"host_ipc"`
	RuntimeClassName             string               `json:"runtime_class_name,omitempty"`
	NetworkPolicyRef             string               `json:"network_policy_ref"`
	NodeSelector                 map[string]string    `json:"node_selector,omitempty"`
	Tolerations                  []Toleration         `json:"tolerations,omitempty"`
	TopologySpreadConstraints    []TopologySpreadSpec `json:"topology_spread_constraints,omitempty"`
	Volumes                      []EmptyDirVolumeSpec `json:"volumes"`
	SecretVolumes                []SecretVolumeSpec   `json:"secret_volumes"`
	Containers                   []ContainerSpec      `json:"containers"`
}

// RuntimePodPlan describes a hardened multi-container sandbox-pod-runtime Pod.
type RuntimePodPlan struct {
	TenantID                       string
	WorkspaceID                    string
	SlotID                         string
	SlotGeneration                 uint64
	InstanceID                     string
	BootGeneration                 string
	CapabilityID                   string
	IsolationProfile               multitenant.IsolationProfile
	NetworkPolicyRef               string
	Image                          string
	BrowserImage                   string // optional override when browser uses a specialized image
	RuntimeBinaryPath              string // defaults to /usr/local/bin/sandbox-pod-runtime
	SupervisorAuthSecretName       string // required: K8s Secret with caller.pub + server.priv (mounted ONLY in supervisor)
	BootstrapTokenSecretName       string // required: K8s Secret with token (mounted RO in supervisor & worker)
	SupervisorTLSSecretName        string // optional: K8s Secret with tls.crt + tls.key (+ ca.crt for mTLS), mounted ONLY in supervisor
	SupervisorTLSRequireClientAuth bool   // when true, requires mTLS client certs via ca.crt and routes kubelet probes to a dedicated HTTP probe port
	SupervisorPort                 int    // defaults to 8443
	SupervisorProbePort            int    // optional dedicated HTTP probe-only port (auto-assigned when mTLS is enabled)
	BrowserCDPPort                 int    // defaults to 9223
	InitialReady                   bool   // true ONLY for brand-new empty workspaces; false (default) enters StateRestoreReady (C-01)
	EnableBrowser                  bool
	AccessMode                     string // optional: "" | "control" | "view" (enforces controller-owned SANDBOX_ACCESS_MODE and RO /workspace mount for view)
	WorkerNanoCPUs                 int64
	WorkerMemoryBytes              int64
	WorkspaceSizeLimitBytes        int64
	ScratchTmpSizeLimitBytes       int64
	ExtensionsSizeLimitBytes       int64
	ProjectedSizeLimitBytes        int64  // 0 (disabled) or [1 MiB, 256 MiB]; default 64 MiB when enabled
	ProjectedMountPath             string // optional single-segment /mnt/<name> target (default /mnt/projected)
	WorkerSeccompLocalhost         string // optional localhost seccomp profile for worker
	BrowserSeccompLocalhost        string // required when EnableBrowser is true
	SupervisorEnv                  map[string]string
	WorkerEnv                      map[string]string
	ExtraContainers                []ExtraContainerPlan
}

func pickDistinctProbePort(supPort, cdpPort int, hasCDP bool) int {
	isFree := func(p int) bool {
		if p < 1 || p > 65535 || p == supPort {
			return false
		}
		if hasCDP && p == cdpPort {
			return false
		}
		return true
	}
	for _, cand := range []int{supPort + 1, supPort - 1, supPort + 2, supPort - 2} {
		if isFree(cand) {
			return cand
		}
	}
	for p := 1; p <= 65535; p++ {
		if isFree(p) {
			return p
		}
	}
	return 0
}

func isValidLocalhostSeccompProfile(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" || len(p) > 256 || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") || strings.ContainsAny(p, " \t\r\n\x00") {
		return false
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || cleaned != p {
		return false
	}
	return true
}

func checkedAddInt64(vals ...int64) (int64, error) {
	var total int64
	for _, v := range vals {
		if v < 0 {
			return 0, fmt.Errorf("negative resource quantity %d", v)
		}
		if v > math.MaxInt64-total {
			return 0, errors.New("resource quantity sum overflows int64")
		}
		total += v
	}
	return total, nil
}

// BuildRuntimePodSpec compiles a validated multi-container PodSpec enforcing
// non-root UID 1000, RestartPolicy=Never, ShareProcessNamespace=false,
// supervisor-private key Secret isolation, kernel-RO worker mounts for uploads
// and dynamic user extensions, and hardened user sidecars.
func (d *Driver) BuildRuntimePodSpec(plan RuntimePodPlan) (RuntimePodSpec, error) {
	if _, err := multitenant.WorkspaceStoragePrefix(plan.TenantID, plan.WorkspaceID); err != nil {
		return RuntimePodSpec{}, fmt.Errorf("%w: %v", ErrInvalidPodPlan, err)
	}
	if err := instance.ValidateID(plan.SlotID); err != nil {
		return RuntimePodSpec{}, fmt.Errorf("%w: %v", ErrInvalidPodPlan, err)
	}
	if plan.SlotGeneration == 0 || strings.TrimSpace(plan.InstanceID) == "" ||
		strings.TrimSpace(plan.BootGeneration) == "" || strings.TrimSpace(plan.Image) == "" {
		return RuntimePodSpec{}, fmt.Errorf("%w: slot_generation, instance_id, boot_generation, and image are required", ErrInvalidPodPlan)
	}
	if strings.TrimSpace(plan.SupervisorAuthSecretName) == "" || strings.TrimSpace(plan.BootstrapTokenSecretName) == "" {
		return RuntimePodSpec{}, fmt.Errorf("%w: supervisor_auth_secret_name and bootstrap_token_secret_name are required", ErrInvalidPodPlan)
	}
	if strings.TrimSpace(plan.SupervisorAuthSecretName) == strings.TrimSpace(plan.BootstrapTokenSecretName) {
		return RuntimePodSpec{}, fmt.Errorf("%w: supervisor_auth_secret_name and bootstrap_token_secret_name must be distinct secrets", ErrInvalidPodPlan)
	}
	tlsSecretName := strings.TrimSpace(plan.SupervisorTLSSecretName)
	if plan.SupervisorTLSRequireClientAuth && tlsSecretName == "" {
		return RuntimePodSpec{}, fmt.Errorf("%w: supervisor_tls_secret_name is required when supervisor_tls_require_client_auth is enabled", ErrInvalidPodPlan)
	}
	if tlsSecretName != "" && (tlsSecretName == strings.TrimSpace(plan.SupervisorAuthSecretName) || tlsSecretName == strings.TrimSpace(plan.BootstrapTokenSecretName)) {
		return RuntimePodSpec{}, fmt.Errorf("%w: supervisor_tls_secret_name must be distinct from supervisor auth and bootstrap token secrets", ErrInvalidPodPlan)
	}
	if plan.WorkerNanoCPUs <= 0 || plan.WorkerMemoryBytes <= 0 {
		return RuntimePodSpec{}, fmt.Errorf("%w: positive worker CPU and memory limits are required", ErrInvalidPodPlan)
	}
	if strings.TrimSpace(string(plan.IsolationProfile)) == "" {
		return RuntimePodSpec{}, fmt.Errorf("%w: isolation_profile is required (no silent default)", ErrInvalidPodPlan)
	}
	iso, err := multitenant.ParseIsolationProfile(string(plan.IsolationProfile))
	if err != nil {
		return RuntimePodSpec{}, fmt.Errorf("%w: %v", ErrInvalidPodPlan, err)
	}
	runtimeClass, err := d.resolveK8sRuntimeClass(iso)
	if err != nil {
		return RuntimePodSpec{}, err
	}
	netRef := strings.TrimSpace(plan.NetworkPolicyRef)
	if netRef == "" || !validNetworkPolicyRefPattern.MatchString(netRef) || strings.Contains(netRef, "..") {
		return RuntimePodSpec{}, fmt.Errorf("%w: valid network_policy_ref is required", ErrInvalidPodPlan)
	}
	if plan.EnableBrowser && !isValidLocalhostSeccompProfile(plan.BrowserSeccompLocalhost) {
		return RuntimePodSpec{}, fmt.Errorf("%w: clean relative browser seccomp localhost profile path is required when browser is enabled", ErrInvalidPodPlan)
	}
	if strings.TrimSpace(plan.WorkerSeccompLocalhost) != "" && !isValidLocalhostSeccompProfile(plan.WorkerSeccompLocalhost) {
		return RuntimePodSpec{}, fmt.Errorf("%w: worker seccomp localhost profile must be a clean relative path", ErrInvalidPodPlan)
	}
	if len(plan.SupervisorEnv) > 0 {
		if err := capabilities.ValidateEnvMap(plan.SupervisorEnv); err != nil {
			return RuntimePodSpec{}, fmt.Errorf("%w: supervisor env: %v", ErrInvalidPodPlan, err)
		}
	}
	if len(plan.WorkerEnv) > 0 {
		if err := capabilities.ValidateEnvMap(plan.WorkerEnv); err != nil {
			return RuntimePodSpec{}, fmt.Errorf("%w: worker env: %v", ErrInvalidPodPlan, err)
		}
	}
	accessMode := strings.TrimSpace(plan.AccessMode)
	if accessMode != "" && accessMode != "control" && accessMode != "view" {
		return RuntimePodSpec{}, fmt.Errorf("%w: invalid access_mode %q (must be view or control)", ErrInvalidPodPlan, plan.AccessMode)
	}

	binPath := strings.TrimSpace(plan.RuntimeBinaryPath)
	if binPath == "" {
		binPath = "/usr/local/bin/sandbox-pod-runtime"
	}
	supPort := plan.SupervisorPort
	if supPort == 0 {
		supPort = 8443
	}
	if supPort < 1 || supPort > 65535 {
		return RuntimePodSpec{}, fmt.Errorf("%w: supervisor_port %d out of range [1,65535]", ErrInvalidPodPlan, supPort)
	}
	cdpPort := plan.BrowserCDPPort
	if cdpPort == 0 {
		cdpPort = 9223
	}
	if cdpPort < 1 || cdpPort > 65535 {
		return RuntimePodSpec{}, fmt.Errorf("%w: browser_cdp_port %d out of range [1,65535]", ErrInvalidPodPlan, cdpPort)
	}
	if plan.EnableBrowser && cdpPort == supPort {
		return RuntimePodSpec{}, fmt.Errorf("%w: supervisor_port and browser_cdp_port must be distinct (%d)", ErrInvalidPodPlan, supPort)
	}
	probePort := plan.SupervisorProbePort
	if probePort == 0 && plan.SupervisorTLSRequireClientAuth {
		probePort = pickDistinctProbePort(supPort, cdpPort, plan.EnableBrowser)
	}
	if probePort != 0 {
		if probePort < 1 || probePort > 65535 {
			return RuntimePodSpec{}, fmt.Errorf("%w: supervisor_probe_port %d out of range [1,65535]", ErrInvalidPodPlan, probePort)
		}
		if probePort == supPort {
			return RuntimePodSpec{}, fmt.Errorf("%w: supervisor_probe_port must be distinct from supervisor_port (%d)", ErrInvalidPodPlan, supPort)
		}
		if plan.EnableBrowser && probePort == cdpPort {
			return RuntimePodSpec{}, fmt.Errorf("%w: supervisor_probe_port and browser_cdp_port must be distinct (%d)", ErrInvalidPodPlan, probePort)
		}
	}
	wsLimit := plan.WorkspaceSizeLimitBytes
	if wsLimit < 0 {
		return RuntimePodSpec{}, fmt.Errorf("%w: workspace sizeLimit must be non-negative", ErrInvalidPodPlan)
	}
	if wsLimit == 0 {
		wsLimit = defaultEphemeralStorageBytes
	}
	if wsLimit > maxEphemeralStorageBytes {
		return RuntimePodSpec{}, fmt.Errorf("%w: workspace sizeLimit out of bounds", ErrInvalidPodPlan)
	}
	scratchLimit := plan.ScratchTmpSizeLimitBytes
	if scratchLimit < 0 {
		return RuntimePodSpec{}, fmt.Errorf("%w: scratch tmp sizeLimit must be non-negative", ErrInvalidPodPlan)
	}
	if scratchLimit == 0 {
		scratchLimit = defaultScratchTmpBytes
	}
	if scratchLimit > maxEphemeralStorageBytes {
		return RuntimePodSpec{}, fmt.Errorf("%w: scratch tmp sizeLimit out of bounds", ErrInvalidPodPlan)
	}
	extLimit := plan.ExtensionsSizeLimitBytes
	if extLimit < 0 {
		return RuntimePodSpec{}, fmt.Errorf("%w: extensions sizeLimit must be non-negative", ErrInvalidPodPlan)
	}
	if extLimit == 0 {
		extLimit = defaultExtensionsBytes
	}
	if extLimit > maxEphemeralStorageBytes {
		return RuntimePodSpec{}, fmt.Errorf("%w: extensions sizeLimit out of bounds", ErrInvalidPodPlan)
	}
	projectedLimit := plan.ProjectedSizeLimitBytes
	if projectedLimit < 0 || (projectedLimit > 0 && (projectedLimit < MinProjectedSizeLimitBytes || projectedLimit > MaxProjectedSizeLimitBytes)) {
		return RuntimePodSpec{}, fmt.Errorf("%w: projected_size_limit_bytes must be 0 or between %d and %d", ErrInvalidPodPlan, MinProjectedSizeLimitBytes, MaxProjectedSizeLimitBytes)
	}
	projectedPath, err := instance.ValidateProjectedMountPath(plan.ProjectedMountPath)
	if err != nil {
		return RuntimePodSpec{}, fmt.Errorf("%w: projected_mount_path: %v", ErrInvalidPodPlan, err)
	}
	supEphemeral, err := checkedAddInt64(defaultSupervisorStateBytes, wsLimit, extLimit)
	if err != nil {
		return RuntimePodSpec{}, fmt.Errorf("%w: supervisor ephemeral storage: %v", ErrInvalidPodPlan, err)
	}
	wrkEphemeral, err := checkedAddInt64(scratchLimit, wsLimit)
	if err != nil {
		return RuntimePodSpec{}, fmt.Errorf("%w: worker ephemeral storage: %v", ErrInvalidPodPlan, err)
	}

	capID := strings.TrimSpace(plan.CapabilityID)
	if capID == "" {
		if plan.EnableBrowser {
			capID = "browser"
		} else {
			capID = "coding"
		}
	}
	poolClass := PoolClassForSlot(capID, iso)
	pool := d.nodePools[poolClass]
	nodeSel := make(map[string]string, len(pool.NodeSelector))
	for k, v := range pool.NodeSelector {
		nodeSel[k] = v
	}

	baseSC := PodSecurityContext{
		RunAsNonRoot:             true,
		RunAsUser:                1000,
		RunAsGroup:               1000,
		FSGroup:                  1000,
		ReadOnlyRootFilesystem:   true,
		AllowPrivilegeEscalation: false,
		CapabilitiesDrop:         []string{"ALL"},
		SeccompProfileType:       "RuntimeDefault",
	}
	workerSC := baseSC
	if p := strings.TrimSpace(plan.WorkerSeccompLocalhost); p != "" {
		workerSC.SeccompProfileType = "Localhost"
		workerSC.SeccompLocalhostProfile = p
	}

	volumes := []EmptyDirVolumeSpec{
		{Name: "run-sandbox", Medium: "Memory", SizeLimitBytes: defaultRunSandboxBytes},
		{Name: "workspace-vol", SizeLimitBytes: wsLimit},
		{Name: "uploads-vol", SizeLimitBytes: wsLimit},
		{Name: "extensions-vol", SizeLimitBytes: extLimit},
		{Name: "scratch-tmp", SizeLimitBytes: scratchLimit},
		// Separate supervisor authoritative ledger volume from staging volume (P1-N18).
		{Name: "supervisor-state", SizeLimitBytes: defaultSupervisorStateBytes},
		{Name: "supervisor-staging", SizeLimitBytes: wsLimit},
	}
	secretVolumes := []SecretVolumeSpec{
		{
			Name:        "supervisor-auth",
			SecretName:  strings.TrimSpace(plan.SupervisorAuthSecretName),
			DefaultMode: 0o400,
			Items: []SecretKeyItem{
				{Key: "caller.pub", Path: "caller.pub"},
				{Key: "server.priv", Path: "server.priv"},
			},
		},
		{
			Name:        "bootstrap-token",
			SecretName:  strings.TrimSpace(plan.BootstrapTokenSecretName),
			DefaultMode: 0o400,
			Items: []SecretKeyItem{
				{Key: "token", Path: "token"},
			},
		},
	}
	if tlsSecretName != "" {
		tlsItems := []SecretKeyItem{
			{Key: "tls.crt", Path: "tls.crt"},
			{Key: "tls.key", Path: "tls.key"},
		}
		if plan.SupervisorTLSRequireClientAuth {
			tlsItems = append(tlsItems, SecretKeyItem{Key: "ca.crt", Path: "ca.crt"})
		}
		secretVolumes = append(secretVolumes, SecretVolumeSpec{
			Name:        "supervisor-tls",
			SecretName:  tlsSecretName,
			DefaultMode: 0o400,
			Items:       tlsItems,
		})
	}

	supEnv := copyEnvMap(plan.SupervisorEnv)
	supEnv["SANDBOX_INSTANCE_ID"] = plan.InstanceID
	supEnv["SANDBOX_BOOT_GENERATION"] = plan.BootGeneration

	wrkEnv := copyEnvMap(plan.WorkerEnv)
	wrkEnv["SANDBOX_BOOT_GENERATION"] = plan.BootGeneration
	if accessMode != "" {
		wrkEnv["SANDBOX_ACCESS_MODE"] = accessMode
	}

	supArgs := []string{
		"supervisor",
		"--listen", fmt.Sprintf("0.0.0.0:%d", supPort),
		"--bootstrap-socket", "/run/sandbox/bootstrap.sock",
		"--bootstrap-token-file", "/run/secrets/bootstrap/token",
		"--caller-pubkey-file", "/run/secrets/auth/caller.pub",
		"--server-privkey-file", "/run/secrets/auth/server.priv",
		"--workspace-dir", "/workspace",
		"--staging-dir", "/var/lib/sandbox-staging",
		"--state-dir", "/var/lib/sandbox-supervisor/state",
		"--extensions-dir", "/extensions",
	}
	if tlsSecretName != "" {
		supArgs = append(supArgs,
			"--tls-cert-file", "/run/secrets/tls/tls.crt",
			"--tls-key-file", "/run/secrets/tls/tls.key",
		)
		if plan.SupervisorTLSRequireClientAuth {
			supArgs = append(supArgs, "--tls-client-ca-file", "/run/secrets/tls/ca.crt")
		}
	}
	if probePort > 0 {
		supArgs = append(supArgs, "--probe-listen", fmt.Sprintf("0.0.0.0:%d", probePort))
	}
	if plan.InitialReady {
		supArgs = append(supArgs, "--initial-ready=true")
	}
	if projectedLimit > 0 {
		volumes = append(volumes, EmptyDirVolumeSpec{
			Name:           "projected-vol",
			Medium:         "Memory",
			SizeLimitBytes: projectedLimit,
		})
		supArgs = append(supArgs, "--projected-dir", projectedPath)
	}
	if plan.EnableBrowser {
		// Isolate browser CDP proxy traffic from the untrusted worker container
		// via a supervisor+browser-only memory-backed UDS (ADR 0066).
		volumes = append(volumes, EmptyDirVolumeSpec{
			Name:           "browser-uds",
			Medium:         "Memory",
			SizeLimitBytes: defaultBrowserUDSBytes,
		})
		supArgs = append(supArgs, "--browser-cdp-socket", defaultBrowserCDPSocketPath)
	}

	supMounts := []VolumeMountSpec{
		{Name: "run-sandbox", MountPath: "/run/sandbox"},
		{Name: "workspace-vol", MountPath: "/workspace"},
		{Name: "uploads-vol", MountPath: "/uploads"},
		{Name: "extensions-vol", MountPath: "/extensions"},
		{Name: "supervisor-state", MountPath: "/var/lib/sandbox-supervisor"},
		{Name: "supervisor-staging", MountPath: "/var/lib/sandbox-staging"},
		// Supervisor-private Ed25519 keys (never mounted in worker or browser).
		{Name: "supervisor-auth", MountPath: "/run/secrets/auth", ReadOnly: true},
		{Name: "bootstrap-token", MountPath: "/run/secrets/bootstrap", ReadOnly: true},
	}
	if projectedLimit > 0 {
		supMounts = append(supMounts, VolumeMountSpec{
			Name:      "projected-vol",
			MountPath: projectedPath,
			ReadOnly:  false,
		})
	}
	if plan.EnableBrowser {
		supMounts = append(supMounts, VolumeMountSpec{
			Name:      "browser-uds",
			MountPath: "/run/sandbox-browser",
		})
	}
	if tlsSecretName != "" {
		supMounts = append(supMounts, VolumeMountSpec{
			Name:      "supervisor-tls",
			MountPath: "/run/secrets/tls",
			ReadOnly:  true,
		})
	}

	effectiveProbePort := supPort
	effectiveProbeScheme := ""
	if probePort > 0 {
		effectiveProbePort = probePort
		effectiveProbeScheme = "HTTP"
	} else if tlsSecretName != "" {
		effectiveProbeScheme = "HTTPS"
	}

	supPorts := []ContainerPortSpec{
		{Name: "rpc", ContainerPort: supPort, Protocol: "TCP"},
	}
	if probePort > 0 {
		supPorts = append(supPorts, ContainerPortSpec{Name: "probe", ContainerPort: probePort, Protocol: "TCP"})
	}

	workerMounts := []VolumeMountSpec{
		{Name: "run-sandbox", MountPath: "/run/sandbox"},
		{Name: "workspace-vol", MountPath: "/workspace", ReadOnly: accessMode == "view"},
		{Name: "workspace-vol", MountPath: instance.WorkspaceTargetPath, ReadOnly: accessMode == "view"},
		{Name: "uploads-vol", MountPath: "/uploads", ReadOnly: true},
		{Name: "extensions-vol", MountPath: "/extensions", ReadOnly: true},
		{Name: "scratch-tmp", MountPath: "/tmp"},
		{Name: "bootstrap-token", MountPath: "/run/secrets/bootstrap", ReadOnly: true},
	}
	if projectedLimit > 0 {
		workerMounts = append(workerMounts, VolumeMountSpec{
			Name:      "projected-vol",
			MountPath: projectedPath,
			ReadOnly:  true,
		})
	}

	containers := []ContainerSpec{
		{
			Name:                         "supervisor",
			Image:                        plan.Image,
			Command:                      []string{binPath},
			Args:                         supArgs,
			Env:                          supEnv,
			Ports:                        supPorts,
			NanoCPUs:                     500_000_000,
			MemoryBytes:                  256 << 20,
			EphemeralStorageRequestBytes: supEphemeral,
			EphemeralStorageLimitBytes:   supEphemeral,
			VolumeMounts:                 supMounts,
			SecurityContext:              baseSC,
			LivenessProbe:                &ProbeSpec{Path: "/livez", Port: effectiveProbePort, Scheme: effectiveProbeScheme, PeriodSeconds: 10, FailureThreshold: 3},
			ReadinessProbe:               &ProbeSpec{Path: "/readyz", Port: effectiveProbePort, Scheme: effectiveProbeScheme, PeriodSeconds: 5, FailureThreshold: 3},
		},
		{
			Name:    "worker",
			Image:   plan.Image,
			Command: []string{binPath},
			Args: []string{
				"worker",
				"--bootstrap-socket", "/run/sandbox/bootstrap.sock",
				"--bootstrap-token-file", "/run/secrets/bootstrap/token",
				"--script-dir", "/tmp/scripts",
				"--require-pid1-sweeper=true",
			},
			Env:                          wrkEnv,
			WorkingDir:                   "/workspace",
			NanoCPUs:                     plan.WorkerNanoCPUs,
			MemoryBytes:                  plan.WorkerMemoryBytes,
			EphemeralStorageRequestBytes: wrkEphemeral,
			EphemeralStorageLimitBytes:   wrkEphemeral,
			VolumeMounts:                 workerMounts,
			SecurityContext:              workerSC,
		},
	}

	if plan.EnableBrowser {
		volumes = append(volumes, EmptyDirVolumeSpec{
			Name:           "browser-profile",
			SizeLimitBytes: defaultBrowserProfileBytes,
		})
		browserImg := strings.TrimSpace(plan.BrowserImage)
		if browserImg == "" {
			browserImg = plan.Image
		}
		browserSC := baseSC
		browserSC.SeccompProfileType = "Localhost"
		browserSC.SeccompLocalhostProfile = strings.TrimSpace(plan.BrowserSeccompLocalhost)
		cdpWSScheme := "ws"
		if tlsSecretName != "" {
			cdpWSScheme = "wss"
		}
		browserMounts := []VolumeMountSpec{
			{Name: "workspace-vol", MountPath: "/workspace", ReadOnly: true},
			{Name: "uploads-vol", MountPath: "/uploads", ReadOnly: true},
			{Name: "extensions-vol", MountPath: "/extensions", ReadOnly: true},
			{Name: "browser-profile", MountPath: "/tmp"},
			{Name: "browser-uds", MountPath: "/run/sandbox-browser"},
		}
		if projectedLimit > 0 {
			browserMounts = append(browserMounts, VolumeMountSpec{
				Name:      "projected-vol",
				MountPath: projectedPath,
				ReadOnly:  true,
			})
		}
		containers = append(containers, ContainerSpec{
			Name:    "browser",
			Image:   browserImg,
			Command: []string{binPath},
			Args: []string{
				"browser",
				"--listen-socket", defaultBrowserCDPSocketPath,
				"--public-ws-base", fmt.Sprintf("%s://127.0.0.1:%d/v1/ext/cdp", cdpWSScheme, supPort),
			},
			NanoCPUs:                     1_000_000_000,
			MemoryBytes:                  1 << 30,
			EphemeralStorageRequestBytes: defaultBrowserProfileBytes,
			EphemeralStorageLimitBytes:   defaultBrowserProfileBytes,
			VolumeMounts:                 browserMounts,
			SecurityContext:              browserSC,
		})
	}

	// Validate and attach user-defined custom capability sidecars inheriting the
	// hardened security baseline (zero secrets mounted, non-root, RO rootfs).
	reservedNames := map[string]bool{"supervisor": true, "worker": true, "browser": true}
	for _, extra := range plan.ExtraContainers {
		name := strings.TrimSpace(extra.Name)
		if !capabilities.IsValidCapabilityID(name) || reservedNames[name] {
			return RuntimePodSpec{}, fmt.Errorf("%w: invalid or reserved extra container name %q", ErrInvalidPodPlan, extra.Name)
		}
		if strings.TrimSpace(extra.Image) == "" || len(extra.Command) == 0 || extra.NanoCPUs <= 0 || extra.MemoryBytes <= 0 {
			return RuntimePodSpec{}, fmt.Errorf("%w: extra container %q requires image, command, CPU, and memory", ErrInvalidPodPlan, name)
		}
		if len(extra.Env) > 0 {
			if err := capabilities.ValidateEnvMap(extra.Env); err != nil {
				return RuntimePodSpec{}, fmt.Errorf("%w: extra container %q env: %v", ErrInvalidPodPlan, name, err)
			}
		}
		reservedNames[name] = true
		var mounts []VolumeMountSpec
		if extra.MountWorkspaceRO {
			mounts = append(mounts, VolumeMountSpec{Name: "workspace-vol", MountPath: "/workspace", ReadOnly: true})
		}
		if extra.MountExtensions {
			mounts = append(mounts, VolumeMountSpec{Name: "extensions-vol", MountPath: "/extensions", ReadOnly: true})
		}
		if projectedLimit > 0 {
			mounts = append(mounts, VolumeMountSpec{Name: "projected-vol", MountPath: projectedPath, ReadOnly: true})
		}
		containers = append(containers, ContainerSpec{
			Name:                         name,
			Image:                        extra.Image,
			Command:                      append([]string(nil), extra.Command...),
			Args:                         append([]string(nil), extra.Args...),
			Env:                          copyEnvMap(extra.Env),
			NanoCPUs:                     extra.NanoCPUs,
			MemoryBytes:                  extra.MemoryBytes,
			EphemeralStorageRequestBytes: 256 << 20,
			EphemeralStorageLimitBytes:   256 << 20,
			VolumeMounts:                 mounts,
			SecurityContext:              baseSC,
		})
	}

	labels := map[string]string{
		LabelManaged:          "true",
		LabelControllerID:     d.controllerID,
		LabelTenantHash:       stableShortHash(plan.TenantID),
		LabelWorkspaceHash:    stableShortHash(plan.TenantID + "/" + plan.WorkspaceID),
		LabelSlotHash:         slotOwnershipHash(plan.TenantID, plan.WorkspaceID, plan.SlotID),
		LabelSlotID:           safeLabelSlotID(plan.SlotID),
		LabelSlotGeneration:   strconv.FormatUint(plan.SlotGeneration, 10),
		LabelCapabilityID:     capID,
		LabelIsolationProfile: string(iso),
		LabelNetworkPolicyRef: netRef,
		LabelNodePool:         string(poolClass),
	}
	if err := validatePodLabels(labels); err != nil {
		return RuntimePodSpec{}, err
	}

	return RuntimePodSpec{
		Name:                         podNameForOwnedSlot(plan.TenantID, plan.WorkspaceID, plan.SlotID),
		Namespace:                    d.namespace,
		Labels:                       labels,
		RestartPolicy:                "Never",
		ShareProcessNamespace:        false,
		EnableServiceLinks:           false,
		AutomountServiceAccountToken: false,
		HostNetwork:                  false,
		HostPID:                      false,
		HostIPC:                      false,
		RuntimeClassName:             runtimeClass,
		NetworkPolicyRef:             netRef,
		NodeSelector:                 nodeSel,
		Tolerations:                  append([]Toleration(nil), pool.Tolerations...),
		TopologySpreadConstraints: []TopologySpreadSpec{
			{
				MaxSkew:           1,
				TopologyKey:       "kubernetes.io/hostname",
				WhenUnsatisfiable: "ScheduleAnyway",
				MatchLabels: map[string]string{
					LabelManaged:      "true",
					LabelControllerID: d.controllerID,
					LabelNodePool:     string(poolClass),
				},
			},
		},
		Volumes:       volumes,
		SecretVolumes: secretVolumes,
		Containers:    containers,
	}, nil
}

func copyEnvMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+2)
	for k, v := range in {
		out[k] = v
	}
	return out
}
