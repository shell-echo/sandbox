// Package k8ssource adapts read-only Kubernetes managed Pod status into a
// strictly sanitized fleet.InventorySource (ADR 0063).
//
// Invariants:
//   - Depends ONLY on internal/fleet (zero driver, config, instance,
//     composable, provider, product, or server imports).
//   - NEVER accepts or exposes PodIP, PodUID, NodeName, Namespace, container
//     images, or raw Kubernetes event strings.
//   - Maps all capability and network-policy labels through closed allowlists
//     so arbitrary label values can never smuggle node/environment identities (M-08).
//   - Flags degraded coverage whenever managed Pods have missing/invalid
//     attribution, mismatched controller labels, or duplicate slots (M-09).
//   - NEVER mutates workload state, activity timestamps, or Pod lifecycle.
package k8ssource

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/fleet"
)

const (
	DefaultSourceName                = "kubernetes_cluster"
	defaultNotReadyDegradedThreshold = 2 * time.Minute
)

// ObservedPod carries strictly sanitized operational metadata from one managed
// Kubernetes Pod. Sensitive runtime fields (PodIP, PodUID, NodeName, Namespace,
// container images, raw daemon messages) are intentionally omitted at the port.
type ObservedPod struct {
	ControllerID          string
	TenantHash            string
	WorkspaceHash         string
	SlotID                string
	SlotGeneration        uint64
	InvalidSlotGeneration bool
	CapabilityID          string
	CapabilitySource      string
	CapabilityVersion     string
	IsolationProfile      string
	RuntimeClassName      string
	NetworkPolicyRef      string
	StorageBackend        string // "pvc" | "ephemeral" | "s3" | ""
	StorageSyncState      string
	ProjectedMountMode    string // "disabled" | "ro" | "rw" | ""
	ProjectedTmpfsBytes   int64
	Phase                 string // Pending | Running | Succeeded | Failed
	NotReady              bool
	Terminating           bool
	ContainerRestartCount int32
	WaitingReason         string
	TerminatedReason      string
	MemoryLimitBytes      int64
	NanoCPUs              int64
	PidsLimit             int64
	StatsAvailable        bool
	CPUPercent            float64
	MemoryUsedBytes       int64
	PIDsUsed              int64
	StatsSampledAt        time.Time
	ActiveExecJobs        int
	FileSecurity          fleet.FileSecuritySummary
	CreatedAt             time.Time
	StartedAt             time.Time
	ReadyTransitionAt     time.Time
}

// ObservedCluster is returned by PodObserver.ObserveManagedPods.
type ObservedCluster struct {
	ObservedAt            time.Time
	Degraded              bool
	RuntimeVersion        string
	Healthy               *bool
	Capabilities          []string
	DefaultStorageBackend string
	Pods                  []ObservedPod
}

// PodObserver is the read-only dependency-inverted port implemented by the
// composition root over driver/kubernetes.Driver.
type PodObserver interface {
	ObserveManagedPods(ctx context.Context) (ObservedCluster, error)
}

// Options configures a read-only Kubernetes Fleet InventorySource.
type Options struct {
	Name                      string
	SourceID                  string
	ClusterAlias              string
	ScopedRefs                bool
	Observer                  PodObserver
	ExpectedControllerID      string
	HardenedRuntimeClass      string
	MicroVMRuntimeClass       string
	NotReadyDegradedThreshold time.Duration
}

// Source implements fleet.InventorySource over a Kubernetes PodObserver.
type Source struct {
	name                      string
	sourceID                  string
	clusterAlias              string
	scopedRefs                bool
	observer                  PodObserver
	expectedControllerID      string
	hardenedRuntimeClass      string
	microVMRuntimeClass       string
	notReadyDegradedThreshold time.Duration
}

// New constructs a read-only Kubernetes InventorySource.
func New(opts Options) (*Source, error) {
	if opts.Observer == nil {
		return nil, errors.New("kubernetes fleet inventory source requires a PodObserver")
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = DefaultSourceName
	}
	sourceID := strings.TrimSpace(opts.SourceID)
	if sourceID == "" {
		sourceID = name
	}
	hardened := strings.TrimSpace(opts.HardenedRuntimeClass)
	if hardened == "" {
		hardened = "gvisor"
	}
	microvm := strings.TrimSpace(opts.MicroVMRuntimeClass)
	if microvm == "" {
		microvm = "kata-clh"
	}
	threshold := opts.NotReadyDegradedThreshold
	if threshold <= 0 {
		threshold = defaultNotReadyDegradedThreshold
	}
	return &Source{
		name:                      name,
		sourceID:                  sourceID,
		clusterAlias:              strings.TrimSpace(opts.ClusterAlias),
		scopedRefs:                opts.ScopedRefs,
		observer:                  opts.Observer,
		expectedControllerID:      strings.TrimSpace(opts.ExpectedControllerID),
		hardenedRuntimeClass:      hardened,
		microVMRuntimeClass:       microvm,
		notReadyDegradedThreshold: threshold,
	}, nil
}

// Descriptor returns the source identity and optional multi-cluster metadata.
func (s *Source) Descriptor() fleet.SourceDescriptor {
	return fleet.SourceDescriptor{
		Name:         s.name,
		SourceID:     s.sourceID,
		ClusterAlias: s.clusterAlias,
		ScopedRefs:   s.scopedRefs,
	}
}

// Fetch observes managed Kubernetes Pods and aggregates them by
// (TenantHash, WorkspaceHash) into sanitized Tier-2 fleet.SourceSnapshot.
func (s *Source) Fetch(ctx context.Context) (fleet.SourceSnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return fleet.SourceSnapshot{}, ctx.Err()
	}
	if s == nil || s.observer == nil {
		return fleet.SourceSnapshot{}, fleet.ErrUnavailable
	}
	obs, err := s.observer.ObserveManagedPods(ctx)
	if err != nil {
		return fleet.SourceSnapshot{}, err
	}

	obsAt := obs.ObservedAt.UTC()
	if obsAt.IsZero() {
		obsAt = time.Now().UTC()
	}

	type wsKey struct {
		tenantHash    string
		workspaceHash string
	}
	type slotKey struct {
		tenantHash    string
		workspaceHash string
		slotID        string
	}
	grouped := make(map[wsKey]*fleet.RawWorkspace)
	slotStates := make(map[wsKey][]string)
	seenSlots := make(map[slotKey]struct{})
	var keys []wsKey
	degraded := obs.Degraded
	var clusterFileSec fleet.FileSecuritySummary
	hasClusterFileSec := false
	totalActiveExecJobs := 0
	isoCounts := make(map[fleet.IsolationProfile]int)
	defaultBackend := sanitizeK8sStorageBackend(obs.DefaultStorageBackend)
	if defaultBackend == "" {
		defaultBackend = string(fleet.StorageBackendPVC)
	}

	for _, pod := range obs.Pods {
		if ctx != nil && ctx.Err() != nil {
			return fleet.SourceSnapshot{}, ctx.Err()
		}
		if s.expectedControllerID != "" && strings.TrimSpace(pod.ControllerID) != s.expectedControllerID {
			degraded = true
			continue
		}
		th := strings.TrimSpace(pod.TenantHash)
		wh := strings.TrimSpace(pod.WorkspaceHash)
		slotID := strings.TrimSpace(pod.SlotID)
		// M-05: Validate that TenantHash and WorkspaceHash match the exact
		// 16-character lowercase hex digest emitted by driver/kubernetes.
		if !isValidStableShortHash(th) || !isValidStableShortHash(wh) || slotID == "" {
			degraded = true
			continue
		}
		if pod.InvalidSlotGeneration {
			degraded = true
		}
		sk := slotKey{tenantHash: th, workspaceHash: wh, slotID: slotID}
		if _, dup := seenSlots[sk]; dup {
			degraded = true
			continue
		}
		seenSlots[sk] = struct{}{}

		k := wsKey{tenantHash: th, workspaceHash: wh}
		sanitizedEgress := sanitizeK8sEgressAlias(pod.NetworkPolicyRef)
		sanitizedCap := sanitizeK8sCapabilityID(pod.CapabilityID)
		podIso := s.normalizePodIsolation(pod)
		isoCounts[podIso]++

		podStorageBackend := sanitizeK8sStorageBackend(pod.StorageBackend)
		if podStorageBackend == "" {
			podStorageBackend = defaultBackend
		}
		podSyncState := string(fleet.StorageSyncLocalOnly)
		if strings.TrimSpace(pod.StorageSyncState) != "" {
			podSyncState = string(fleet.NormalizeStorageSyncState(pod.StorageSyncState))
		}

		ws, exists := grouped[k]
		if !exists {
			ws = &fleet.RawWorkspace{
				WorkspaceID:      wh,
				TenantID:         th,
				Generation:       pod.SlotGeneration,
				RuntimeKind:      string(fleet.RuntimeKindKubernetes),
				IsolationProfile: podIso,
				NetworkPolicyRef: sanitizedEgress,
				WorkspaceKeyHash: wh,
				CreatedAt:        pod.CreatedAt,
				UpdatedAt:        pod.CreatedAt,
				Storage: &fleet.RawStorageSummary{
					Backend:    podStorageBackend,
					SyncState:  podSyncState,
					Tier2Local: podStorageBackend == string(fleet.StorageBackendPVC),
					Tier3Cloud: podStorageBackend == string(fleet.StorageBackendS3),
				},
				Network: &fleet.RawNetworkSummary{
					Mode:      deriveK8sNetworkMode(sanitizedEgress),
					PolicyRef: sanitizedEgress,
				},
			}
			grouped[k] = ws
			keys = append(keys, k)
		} else {
			if ws.NetworkPolicyRef != sanitizedEgress {
				// Multiple slots disagree on egress policy: surface controlled "restricted"
				// rather than arbitrarily keeping the first Pod's policy (M-10).
				ws.NetworkPolicyRef = "restricted"
				if ws.Network != nil {
					ws.Network.PolicyRef = "restricted"
					ws.Network.Mode = string(fleet.NetworkModeAllowlist)
				}
			}
			if ws.Storage != nil && ws.Storage.Backend != podStorageBackend {
				ws.Storage.Backend = string(fleet.StorageBackendUnknown)
			}
		}

		slotState, errCode := s.classifyPodSlotState(pod, s.runtimeClassMatches(pod), obsAt)
		slotUpdated := pod.StartedAt
		if slotUpdated.IsZero() {
			slotUpdated = pod.CreatedAt
		}
		var slotProjected *fleet.RawProjectedMountSummary
		if strings.TrimSpace(pod.ProjectedMountMode) != "" || pod.ProjectedTmpfsBytes > 0 {
			mode := fleet.NormalizeProjectedMountMode(pod.ProjectedMountMode)
			slotProjected = &fleet.RawProjectedMountSummary{
				MountMode:  string(mode),
				TmpfsBytes: max(int64(0), pod.ProjectedTmpfsBytes),
				ReadOnly:   mode == fleet.ProjectedMountRO,
			}
		}
		var slotRes *fleet.RawResourceStats
		if pod.StatsAvailable || pod.MemoryLimitBytes > 0 || pod.NanoCPUs > 0 || pod.PidsLimit > 0 {
			slotRes = &fleet.RawResourceStats{
				Available:        pod.StatsAvailable,
				CPUPercent:       pod.CPUPercent,
				NanoCPUsLimit:    max(int64(0), pod.NanoCPUs),
				MemoryUsedBytes:  max(int64(0), pod.MemoryUsedBytes),
				MemoryLimitBytes: max(int64(0), pod.MemoryLimitBytes),
				PIDsUsed:         max(int64(0), pod.PIDsUsed),
				PIDsLimit:        max(int64(0), pod.PidsLimit),
				SampledAt:        pod.StatsSampledAt,
			}
		}
		capSource := string(fleet.CapSourceBuiltin)
		if strings.TrimSpace(pod.CapabilitySource) != "" {
			capSource = string(fleet.NormalizeCapabilitySource(pod.CapabilitySource))
		}
		var capVersion string
		if strings.TrimSpace(pod.CapabilityVersion) != "" {
			capVersion = fleet.SanitizeVersion(pod.CapabilityVersion)
		}
		activeJobs := max(0, pod.ActiveExecJobs)
		totalActiveExecJobs += activeJobs
		ws.ActiveExecJobs += activeJobs

		if !pod.FileSecurity.IsZero() {
			if ws.FileSecurity == nil {
				ws.FileSecurity = &fleet.FileSecuritySummary{}
			}
			ws.FileSecurity.Add(pod.FileSecurity)
			clusterFileSec.Add(pod.FileSecurity)
			hasClusterFileSec = true
		}

		ws.Slots = append(ws.Slots, fleet.RawSlot{
			SlotID:              slotID,
			CapabilityID:        sanitizedCap,
			CapabilitySource:    capSource,
			CapabilityVersion:   capVersion,
			SlotGeneration:      pod.SlotGeneration,
			AccessMode:          "control",
			State:               slotState,
			MemoryLimitBytes:    max(0, pod.MemoryLimitBytes),
			NanoCPUs:            max(int64(0), pod.NanoCPUs),
			PidsLimit:           max(int64(0), pod.PidsLimit),
			ReadyAt:             pod.ReadyTransitionAt,
			EgressPolicyRef:     sanitizedEgress,
			LastErrorCode:       errCode,
			CreatedAt:           pod.CreatedAt,
			UpdatedAt:           slotUpdated,
			LastActivityUnknown: true, // Pod status does not track user activity (M-10)
			ProjectedMount:      slotProjected,
			Resources:           slotRes,
			ActiveExecJobs:      activeJobs,
		})
		slotStates[k] = append(slotStates[k], slotState)
		if pod.SlotGeneration > ws.Generation {
			ws.Generation = pod.SlotGeneration
		}
		if !pod.CreatedAt.IsZero() && (ws.CreatedAt.IsZero() || pod.CreatedAt.Before(ws.CreatedAt)) {
			ws.CreatedAt = pod.CreatedAt
		}
		if !slotUpdated.IsZero() && slotUpdated.After(ws.UpdatedAt) {
			ws.UpdatedAt = slotUpdated
		}
		// Downgrade isolation to unknown if constituent Pods disagree on isolation tier.
		if ws.IsolationProfile != podIso {
			ws.IsolationProfile = fleet.IsolationUnknown
		}
	}

	slices.SortFunc(keys, func(a, b wsKey) int {
		if c := strings.Compare(a.tenantHash, b.tenantHash); c != 0 {
			return c
		}
		return strings.Compare(a.workspaceHash, b.workspaceHash)
	})
	rawWS := make([]fleet.RawWorkspace, 0, len(keys))
	for _, k := range keys {
		ws := grouped[k]
		ws.State = aggregateWorkspaceState(slotStates[k])
		rawWS = append(rawWS, *ws)
	}

	runtimeHealthy := !degraded
	if obs.Healthy != nil {
		runtimeHealthy = *obs.Healthy
	}
	dominantIso := fleet.IsolationStandard
	switch {
	case isoCounts[fleet.IsolationMicroVM] > 0:
		dominantIso = fleet.IsolationMicroVM
	case isoCounts[fleet.IsolationHardened] > 0:
		dominantIso = fleet.IsolationHardened
	case isoCounts[fleet.IsolationStandard] > 0:
		dominantIso = fleet.IsolationStandard
	case len(isoCounts) > 0:
		dominantIso = fleet.IsolationUnknown
	}
	sanitizedCaps := make([]string, 0, len(obs.Capabilities))
	for _, c := range obs.Capabilities {
		if clean := fleet.SanitizeFeatureFlag(c); clean != "" {
			sanitizedCaps = append(sanitizedCaps, clean)
		}
	}
	var execOverview *fleet.ExecJobsOverview
	if totalActiveExecJobs > 0 {
		execOverview = &fleet.ExecJobsOverview{Active: totalActiveExecJobs}
	}
	var fsPtr *fleet.FileSecuritySummary
	if hasClusterFileSec {
		cp := clusterFileSec
		fsPtr = &cp
	}

	return fleet.SourceSnapshot{
		ObservedAt: obsAt,
		Degraded:   degraded,
		Runtime: &fleet.RawRuntimeSummary{
			RuntimeKind:      string(fleet.RuntimeKindKubernetes),
			IsolationProfile: dominantIso,
			Healthy:          runtimeHealthy,
			Version:          fleet.SanitizeVersion(obs.RuntimeVersion),
			Capabilities:     sanitizedCaps,
			ObservedAt:       obsAt,
		},
		Workspaces:   rawWS,
		ExecJobs:     execOverview,
		FileSecurity: fsPtr,
	}, nil
}

// sanitizeK8sCapabilityID restricts Kubernetes capability labels to a closed
// vocabulary so arbitrary label strings can never smuggle environment or node
// identifiers into Fleet DTOs or Prometheus metrics (M-08).
func sanitizeK8sCapabilityID(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "coding", "coding-dev", "coding-data", "browser", "desktop", "vscode", "jupyter", "full":
		return strings.ToLower(strings.TrimSpace(raw))
	case "":
		return "unknown"
	default:
		return "custom"
	}
}

func sanitizeK8sStorageBackend(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "pvc", "kubernetes_pvc", "persistent_volume_claim":
		return string(fleet.StorageBackendPVC)
	case "ephemeral", "emptydir", "tmpfs":
		return string(fleet.StorageBackendEphemeral)
	case "s3", "cloud_s3":
		return string(fleet.StorageBackendS3)
	case "posix":
		return string(fleet.StorageBackendPOSIX)
	default:
		return string(fleet.StorageBackendUnknown)
	}
}

func deriveK8sNetworkMode(egressAlias string) string {
	switch egressAlias {
	case "air-gapped":
		return string(fleet.NetworkModeAirGapped)
	case "strict-egress", "restricted":
		return string(fleet.NetworkModeAllowlist)
	case "standard":
		return string(fleet.NetworkModeHostDefault)
	default:
		return string(fleet.NetworkModeUnknown)
	}
}

// sanitizeK8sEgressAlias restricts Kubernetes network policy labels to a closed
// operational alias set so arbitrary label text can never leak runtime details (M-08).
func sanitizeK8sEgressAlias(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "none"
	case "air-gapped", "air_gapped", "airgapped":
		return "air-gapped"
	case "strict-egress", "strict_egress", "allowlist", "allowlist-only", "proxy-allowlist":
		return "strict-egress"
	case "default", "standard", "nat":
		return "standard"
	default:
		return "restricted"
	}
}

func (s *Source) normalizePodIsolation(pod ObservedPod) fleet.IsolationProfile {
	if !s.runtimeClassMatches(pod) {
		return fleet.IsolationUnknown
	}
	switch strings.ToLower(strings.TrimSpace(pod.IsolationProfile)) {
	case "standard":
		return fleet.IsolationStandard
	case "hardened":
		return fleet.IsolationHardened
	case "microvm":
		return fleet.IsolationMicroVM
	default:
		return fleet.IsolationUnknown
	}
}

// runtimeClassMatches enforces exact parity with the configured hardened and
// microVM RuntimeClasses (no wildcards or unconfigured kata aliases, H-03).
func (s *Source) runtimeClassMatches(pod ObservedPod) bool {
	rc := strings.ToLower(strings.TrimSpace(pod.RuntimeClassName))
	switch strings.ToLower(strings.TrimSpace(pod.IsolationProfile)) {
	case "standard":
		return rc == "" || rc == "runc"
	case "hardened":
		return rc == strings.ToLower(s.hardenedRuntimeClass)
	case "microvm":
		return rc == strings.ToLower(s.microVMRuntimeClass)
	default:
		return false
	}
}

func (s *Source) classifyPodSlotState(pod ObservedPod, runtimeClassOK bool, obsAt time.Time) (state string, errCode string) {
	if !runtimeClassOK {
		return "outcome_unknown", "runtime_isolation_mismatch"
	}
	if pod.Terminating {
		return "removing", ""
	}
	if pod.ContainerRestartCount > 0 {
		return "failed", "runtime_container_restarted"
	}
	switch pod.Phase {
	case "Pending":
		if r := classifyK8sReason(pod.WaitingReason); r != "" {
			return "failed", r
		}
		return "creating", ""
	case "Running":
		if pod.NotReady {
			if r := classifyK8sReason(pod.WaitingReason); r != "" {
				return "failed", r
			}
			// M-04: Measure NotReady duration from Ready condition's
			// LastTransitionTime (falling back to StartedAt/CreatedAt only when
			// ReadyTransitionAt is absent) so a long-running healthy Pod that
			// briefly becomes NotReady is not immediately marked failed.
			since := pod.ReadyTransitionAt
			if since.IsZero() {
				since = pod.StartedAt
			}
			if since.IsZero() {
				since = pod.CreatedAt
			}
			if !since.IsZero() && obsAt.Sub(since) > s.notReadyDegradedThreshold {
				return "failed", "runtime_error"
			}
			return "creating", ""
		}
		return "ready", ""
	case "Failed":
		if r := classifyK8sReason(pod.TerminatedReason); r != "" {
			return "failed", r
		}
		return "failed", "runtime_pod_failed"
	case "Succeeded":
		return "removed", ""
	default:
		return "outcome_unknown", "runtime_unknown_phase"
	}
}

func classifyK8sReason(raw string) string {
	r := strings.ToLower(strings.TrimSpace(raw))
	if r == "" {
		return ""
	}
	switch {
	case strings.Contains(r, "oom") || strings.Contains(r, "evict") || strings.Contains(r, "quota") || strings.Contains(r, "unschedulable"):
		return "capacity_exceeded"
	case strings.Contains(r, "network") || strings.Contains(r, "dns"):
		return "network_error"
	case strings.Contains(r, "crashloop") || strings.Contains(r, "imagepull") || strings.Contains(r, "errimagepull") || strings.Contains(r, "createcontainer") || strings.Contains(r, "runcontainer") || strings.Contains(r, "error"):
		return "runtime_error"
	default:
		return ""
	}
}

func isValidStableShortHash(s string) bool {
	if len(s) != 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// aggregateWorkspaceState derives workspace status honestly from ALL slot
// states (e.g., all-Succeeded -> "destroyed" rather than "ready", M-10).
func aggregateWorkspaceState(states []string) string {
	if len(states) == 0 {
		return "unknown"
	}
	var hasUnknown, hasFailed, hasRemoving, hasCreating, hasReady, hasRemoved bool
	for _, st := range states {
		switch st {
		case "outcome_unknown":
			hasUnknown = true
		case "failed":
			hasFailed = true
		case "removing":
			hasRemoving = true
		case "creating":
			hasCreating = true
		case "ready":
			hasReady = true
		case "removed":
			hasRemoved = true
		default:
			hasUnknown = true
		}
	}
	switch {
	case hasUnknown:
		return "outcome_unknown"
	case hasFailed:
		return "failed"
	case hasRemoving:
		return "destroying"
	case hasCreating:
		return "creating"
	case hasReady:
		return "ready"
	case hasRemoved:
		return "destroyed"
	default:
		return "unknown"
	}
}
