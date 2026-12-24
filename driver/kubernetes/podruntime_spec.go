package kubernetes

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/multitenant"
)

const (
	defaultRunSandboxBytes      int64 = 64 << 20  // 64 MiB memory-backed UDS/runtime dir
	defaultSupervisorStateBytes int64 = 512 << 20 // 512 MiB supervisor staging/ledger
	defaultExtensionsBytes      int64 = 256 << 20 // 256 MiB dynamic read-only user extension bundles
	defaultScratchTmpBytes      int64 = 4 << 30   // 4 GiB isolated worker /tmp
	defaultBrowserProfileBytes  int64 = 1 << 30   // 1 GiB isolated browser profile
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

// ProbeSpec defines an HTTP readiness or liveness probe.
type ProbeSpec struct {
	Path                string `json:"path"`
	Port                int    `json:"port"`
	InitialDelaySeconds int    `json:"initial_delay_seconds,omitempty"`
	PeriodSeconds       int    `json:"period_seconds,omitempty"`
	FailureThreshold    int    `json:"failure_threshold,omitempty"`
}

// ContainerSpec describes one container inside a hardened multi-container
// sandbox Pod.
type ContainerSpec struct {
	Name                         string             `json:"name"`
	Image                        string             `json:"image"`
	Command                      []string           `json:"command"`
	Args                         []string           `json:"args,omitempty"`
	Env                          map[string]string  `json:"env,omitempty"`
	WorkingDir                   string             `json:"working_dir,omitempty"`
	NanoCPUs                     int64              `json:"nano_cpus"`
	MemoryBytes                  int64              `json:"memory_bytes"`
	EphemeralStorageRequestBytes int64              `json:"ephemeral_storage_request_bytes"`
	EphemeralStorageLimitBytes   int64              `json:"ephemeral_storage_limit_bytes"`
	VolumeMounts                 []VolumeMountSpec  `json:"volume_mounts,omitempty"`
	SecurityContext              PodSecurityContext `json:"security_context"`
	LivenessProbe                *ProbeSpec         `json:"liveness_probe,omitempty"`
	ReadinessProbe               *ProbeSpec         `json:"readiness_probe,omitempty"`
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
	TenantID                 string
	WorkspaceID              string
	SlotID                   string
	SlotGeneration           uint64
	InstanceID               string
	BootGeneration           string
	CapabilityID             string
	IsolationProfile         multitenant.IsolationProfile
	NetworkPolicyRef         string
	Image                    string
	BrowserImage             string // optional override when browser uses a specialized image
	RuntimeBinaryPath        string // defaults to /usr/local/bin/sandbox-pod-runtime
	SupervisorAuthSecretName string // required: K8s Secret with caller.pub + server.priv (mounted ONLY in supervisor)
	BootstrapTokenSecretName string // required: K8s Secret with token (mounted RO in supervisor & worker)
	SupervisorPort           int    // defaults to 8443
	BrowserCDPPort           int    // defaults to 9223
	EnableBrowser            bool
	WorkerNanoCPUs           int64
	WorkerMemoryBytes        int64
	WorkspaceSizeLimitBytes  int64
	ScratchTmpSizeLimitBytes int64
	ExtensionsSizeLimitBytes int64
	WorkerSeccompLocalhost   string // optional localhost seccomp profile for worker
	BrowserSeccompLocalhost  string // required when EnableBrowser is true
	SupervisorEnv            map[string]string
	WorkerEnv                map[string]string
	ExtraContainers          []ExtraContainerPlan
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
	runtimeClass, err := d.runtimeCaps.ResolveK8sRuntimeClass(iso)
	if err != nil {
		return RuntimePodSpec{}, err
	}
	netRef := strings.TrimSpace(plan.NetworkPolicyRef)
	if netRef == "" || !validNetworkPolicyRefPattern.MatchString(netRef) || strings.Contains(netRef, "..") {
		return RuntimePodSpec{}, fmt.Errorf("%w: valid network_policy_ref is required", ErrInvalidPodPlan)
	}
	if plan.EnableBrowser && strings.TrimSpace(plan.BrowserSeccompLocalhost) == "" {
		return RuntimePodSpec{}, fmt.Errorf("%w: browser seccomp localhost profile path is required when browser is enabled", ErrInvalidPodPlan)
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

	binPath := strings.TrimSpace(plan.RuntimeBinaryPath)
	if binPath == "" {
		binPath = "/usr/local/bin/sandbox-pod-runtime"
	}
	supPort := plan.SupervisorPort
	if supPort <= 0 {
		supPort = 8443
	}
	cdpPort := plan.BrowserCDPPort
	if cdpPort <= 0 {
		cdpPort = 9223
	}
	wsLimit := plan.WorkspaceSizeLimitBytes
	if wsLimit <= 0 {
		wsLimit = defaultEphemeralStorageBytes
	}
	if wsLimit > maxEphemeralStorageBytes {
		return RuntimePodSpec{}, fmt.Errorf("%w: workspace sizeLimit out of bounds", ErrInvalidPodPlan)
	}
	scratchLimit := plan.ScratchTmpSizeLimitBytes
	if scratchLimit <= 0 {
		scratchLimit = defaultScratchTmpBytes
	}
	extLimit := plan.ExtensionsSizeLimitBytes
	if extLimit <= 0 {
		extLimit = defaultExtensionsBytes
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

	supEnv := copyEnvMap(plan.SupervisorEnv)
	supEnv["SANDBOX_INSTANCE_ID"] = plan.InstanceID
	supEnv["SANDBOX_BOOT_GENERATION"] = plan.BootGeneration

	wrkEnv := copyEnvMap(plan.WorkerEnv)
	wrkEnv["SANDBOX_BOOT_GENERATION"] = plan.BootGeneration

	containers := []ContainerSpec{
		{
			Name:    "supervisor",
			Image:   plan.Image,
			Command: []string{binPath},
			Args: []string{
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
			},
			Env:                          supEnv,
			NanoCPUs:                     500_000_000,
			MemoryBytes:                  256 << 20,
			EphemeralStorageRequestBytes: defaultSupervisorStateBytes + wsLimit + extLimit,
			EphemeralStorageLimitBytes:   defaultSupervisorStateBytes + wsLimit + extLimit,
			VolumeMounts: []VolumeMountSpec{
				{Name: "run-sandbox", MountPath: "/run/sandbox"},
				{Name: "workspace-vol", MountPath: "/workspace"},
				{Name: "uploads-vol", MountPath: "/uploads"},
				{Name: "extensions-vol", MountPath: "/extensions"},
				{Name: "supervisor-state", MountPath: "/var/lib/sandbox-supervisor"},
				{Name: "supervisor-staging", MountPath: "/var/lib/sandbox-staging"},
				// Supervisor-private Ed25519 keys (never mounted in worker or browser).
				{Name: "supervisor-auth", MountPath: "/run/secrets/auth", ReadOnly: true},
				{Name: "bootstrap-token", MountPath: "/run/secrets/bootstrap", ReadOnly: true},
			},
			SecurityContext: baseSC,
			LivenessProbe:   &ProbeSpec{Path: "/livez", Port: supPort, PeriodSeconds: 10, FailureThreshold: 3},
			ReadinessProbe:  &ProbeSpec{Path: "/readyz", Port: supPort, PeriodSeconds: 5, FailureThreshold: 3},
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
			EphemeralStorageRequestBytes: scratchLimit + wsLimit,
			EphemeralStorageLimitBytes:   scratchLimit + wsLimit,
			VolumeMounts: []VolumeMountSpec{
				{Name: "run-sandbox", MountPath: "/run/sandbox"},
				{Name: "workspace-vol", MountPath: "/workspace"},
				{Name: "uploads-vol", MountPath: "/uploads", ReadOnly: true},
				{Name: "extensions-vol", MountPath: "/extensions", ReadOnly: true},
				{Name: "scratch-tmp", MountPath: "/tmp"},
				{Name: "bootstrap-token", MountPath: "/run/secrets/bootstrap", ReadOnly: true},
			},
			SecurityContext: workerSC,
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
		containers = append(containers, ContainerSpec{
			Name:                         "browser",
			Image:                        browserImg,
			Command:                      []string{binPath},
			Args:                         []string{"browser", "--listen", fmt.Sprintf("127.0.0.1:%d", cdpPort), "--public-ws-base", fmt.Sprintf("ws://127.0.0.1:%d/cdp", cdpPort)},
			NanoCPUs:                     1_000_000_000,
			MemoryBytes:                  1 << 30,
			EphemeralStorageRequestBytes: defaultBrowserProfileBytes,
			EphemeralStorageLimitBytes:   defaultBrowserProfileBytes,
			VolumeMounts: []VolumeMountSpec{
				{Name: "workspace-vol", MountPath: "/workspace", ReadOnly: true},
				{Name: "uploads-vol", MountPath: "/uploads", ReadOnly: true},
				{Name: "extensions-vol", MountPath: "/extensions", ReadOnly: true},
				{Name: "browser-profile", MountPath: "/tmp"},
			},
			SecurityContext: browserSC,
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
		LabelSlotID:           plan.SlotID,
		LabelSlotGeneration:   strconv.FormatUint(plan.SlotGeneration, 10),
		LabelCapabilityID:     capID,
		LabelIsolationProfile: string(iso),
		LabelNetworkPolicyRef: netRef,
		LabelNodePool:         string(poolClass),
	}

	return RuntimePodSpec{
		Name:                         podNameForSlot(plan.SlotID),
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
