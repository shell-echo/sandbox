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
	IsolationProfile      string
	RuntimeClassName      string
	NetworkPolicyRef      string
	Phase                 string // Pending | Running | Succeeded | Failed
	NotReady              bool
	Terminating           bool
	ContainerRestartCount int32
	WaitingReason         string
	TerminatedReason      string
	MemoryLimitBytes      int64
	CreatedAt             time.Time
	StartedAt             time.Time
	ReadyTransitionAt     time.Time
}

// ObservedCluster is returned by PodObserver.ObserveManagedPods.
type ObservedCluster struct {
	ObservedAt time.Time
	Degraded   bool
	Pods       []ObservedPod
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

		ws, exists := grouped[k]
		if !exists {
			ws = &fleet.RawWorkspace{
				WorkspaceID:      wh,
				TenantID:         th,
				Generation:       pod.SlotGeneration,
				IsolationProfile: s.normalizePodIsolation(pod),
				NetworkPolicyRef: sanitizedEgress,
				WorkspaceKeyHash: wh,
				CreatedAt:        pod.CreatedAt,
				UpdatedAt:        pod.CreatedAt,
			}
			grouped[k] = ws
			keys = append(keys, k)
		} else if ws.NetworkPolicyRef != sanitizedEgress {
			// Multiple slots disagree on egress policy: surface controlled "restricted"
			// rather than arbitrarily keeping the first Pod's policy (M-10).
			ws.NetworkPolicyRef = "restricted"
		}

		slotState, errCode := s.classifyPodSlotState(pod, s.runtimeClassMatches(pod), obsAt)
		slotUpdated := pod.StartedAt
		if slotUpdated.IsZero() {
			slotUpdated = pod.CreatedAt
		}
		ws.Slots = append(ws.Slots, fleet.RawSlot{
			SlotID:              slotID,
			CapabilityID:        sanitizedCap,
			SlotGeneration:      pod.SlotGeneration,
			AccessMode:          "control",
			State:               slotState,
			MemoryLimitBytes:    max(0, pod.MemoryLimitBytes),
			EgressPolicyRef:     sanitizedEgress,
			LastErrorCode:       errCode,
			CreatedAt:           pod.CreatedAt,
			UpdatedAt:           slotUpdated,
			LastActivityUnknown: true, // Pod status does not track user activity (M-10)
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
		podIso := s.normalizePodIsolation(pod)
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

	return fleet.SourceSnapshot{
		ObservedAt: obsAt,
		Degraded:   degraded,
		Workspaces: rawWS,
	}, nil
}

// sanitizeK8sCapabilityID restricts Kubernetes capability labels to a closed
// vocabulary so arbitrary label strings can never smuggle environment or node
// identifiers into Fleet DTOs or Prometheus metrics (M-08).
func sanitizeK8sCapabilityID(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "coding", "coding-dev", "browser", "desktop", "vscode", "jupyter", "full":
		return strings.ToLower(strings.TrimSpace(raw))
	case "":
		return "unknown"
	default:
		return "custom"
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
