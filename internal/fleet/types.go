// Package fleet implements the pure-infrastructure Sandbox Fleet Console
// domain model, HMAC redaction, dedicated admin authenticator, low-cardinality
// metrics, and bounded read-only projection layer (ADR 0059).
//
// This package is strictly decoupled from runtime drivers, composable
// orchestration, Provider/Product wire contracts, and configuration loaders.
package fleet

import (
	"context"
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidConfig = errors.New("invalid fleet configuration")
	ErrInvalidFilter = errors.New("invalid fleet query filter")
	ErrInvalidCursor = errors.New("invalid fleet pagination cursor")
	ErrNotFound      = errors.New("fleet resource not found")
	ErrUnavailable   = errors.New("fleet projection unavailable")
)

const (
	DefaultPageLimit = 50
	MaxPageLimit     = 200
)

// WorkspaceState is a closed normalized operational state enum.
type WorkspaceState string

const (
	WorkspaceCreating       WorkspaceState = "creating"
	WorkspaceReady          WorkspaceState = "ready"
	WorkspaceDestroying     WorkspaceState = "destroying"
	WorkspaceDestroyed      WorkspaceState = "destroyed"
	WorkspaceFailed         WorkspaceState = "failed"
	WorkspaceOutcomeUnknown WorkspaceState = "outcome_unknown"
	WorkspaceUnknown        WorkspaceState = "unknown"
)

// IsValidWorkspaceState reports whether s is a closed WorkspaceState enum value.
func IsValidWorkspaceState(s WorkspaceState) bool {
	switch s {
	case WorkspaceCreating, WorkspaceReady, WorkspaceDestroying, WorkspaceDestroyed,
		WorkspaceFailed, WorkspaceOutcomeUnknown, WorkspaceUnknown:
		return true
	default:
		return false
	}
}

// NormalizeWorkspaceState maps any raw workspace state string into the closed enum.
func NormalizeWorkspaceState(raw string) WorkspaceState {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "creating":
		return WorkspaceCreating
	case "ready":
		return WorkspaceReady
	case "destroying":
		return WorkspaceDestroying
	case "destroyed":
		return WorkspaceDestroyed
	case "failed":
		return WorkspaceFailed
	case "outcome_unknown":
		return WorkspaceOutcomeUnknown
	default:
		return WorkspaceUnknown
	}
}

// StateRank orders workspace operational states deterministically so anomalies
// surface first before truncation and pagination.
func StateRank(s WorkspaceState) int {
	switch s {
	case WorkspaceOutcomeUnknown:
		return 0
	case WorkspaceFailed:
		return 1
	case WorkspaceDestroying:
		return 2
	case WorkspaceCreating:
		return 3
	case WorkspaceReady:
		return 4
	case WorkspaceDestroyed:
		return 5
	default:
		return 6
	}
}

// SlotState is a closed normalized operational state enum for a capability slot.
type SlotState string

const (
	SlotPending        SlotState = "pending"
	SlotCreating       SlotState = "creating"
	SlotReady          SlotState = "ready"
	SlotDraining       SlotState = "draining"
	SlotRemoving       SlotState = "removing"
	SlotRemoved        SlotState = "removed"
	SlotFailed         SlotState = "failed"
	SlotOutcomeUnknown SlotState = "outcome_unknown"
	SlotUnknown        SlotState = "unknown"
)

// NormalizeSlotState maps any raw slot state string into the closed enum.
func NormalizeSlotState(raw string) SlotState {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pending":
		return SlotPending
	case "creating":
		return SlotCreating
	case "ready":
		return SlotReady
	case "draining":
		return SlotDraining
	case "removing":
		return SlotRemoving
	case "removed":
		return SlotRemoved
	case "failed":
		return SlotFailed
	case "outcome_unknown":
		return SlotOutcomeUnknown
	default:
		return SlotUnknown
	}
}

// IsolationProfile is a closed normalized runtime isolation tier enum.
type IsolationProfile string

const (
	IsolationStandard IsolationProfile = "standard"
	IsolationHardened IsolationProfile = "hardened"
	IsolationMicroVM  IsolationProfile = "microvm"
	IsolationUnknown  IsolationProfile = "unknown"
)

// IsValidIsolationProfile reports whether p is a closed IsolationProfile enum.
func IsValidIsolationProfile(p IsolationProfile) bool {
	switch p {
	case IsolationStandard, IsolationHardened, IsolationMicroVM, IsolationUnknown:
		return true
	default:
		return false
	}
}

// NormalizeIsolationProfile derives the honest isolation profile from the
// configured runtime driver and OCI runtime/RuntimeClass without guessing.
func NormalizeIsolationProfile(driver, ociRuntime string) IsolationProfile {
	drv := strings.ToLower(strings.TrimSpace(driver))
	rt := strings.ToLower(strings.TrimSpace(ociRuntime))
	switch drv {
	case "apple_container", "apple-container", "applecontainer":
		return IsolationMicroVM
	case "docker":
		switch rt {
		case "", "runc", "standard":
			return IsolationStandard
		case "runsc", "hardened":
			return IsolationHardened
		case "kata", "kata-runtime", "kata-qemu", "kata-clh", "kata-fc", "microvm":
			return IsolationMicroVM
		default:
			// Includes sysbox-runc and any unrecognized runtime until explicitly qualified.
			return IsolationUnknown
		}
	case "kubernetes", "k8s":
		switch rt {
		case "", "runc", "standard":
			return IsolationStandard
		case "gvisor", "runsc", "hardened":
			return IsolationHardened
		case "kata", "kata-runtime", "kata-qemu", "kata-clh", "kata-fc", "microvm":
			return IsolationMicroVM
		default:
			return IsolationUnknown
		}
	default:
		return IsolationUnknown
	}
}

// RuntimeKind is a closed normalized sandbox runtime engine enum.
type RuntimeKind string

const (
	RuntimeKindDocker         RuntimeKind = "docker"
	RuntimeKindKubernetes     RuntimeKind = "kubernetes"
	RuntimeKindAppleContainer RuntimeKind = "apple_container"
	RuntimeKindFake           RuntimeKind = "fake"
	RuntimeKindUnknown        RuntimeKind = "unknown"
)

// IsValidRuntimeKind reports whether k is a closed RuntimeKind enum value.
func IsValidRuntimeKind(k RuntimeKind) bool {
	switch k {
	case RuntimeKindDocker, RuntimeKindKubernetes, RuntimeKindAppleContainer, RuntimeKindFake, RuntimeKindUnknown:
		return true
	default:
		return false
	}
}

// NormalizeRuntimeKind maps any raw runtime driver identifier into the closed enum.
func NormalizeRuntimeKind(raw string) RuntimeKind {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "docker":
		return RuntimeKindDocker
	case "kubernetes", "k8s":
		return RuntimeKindKubernetes
	case "apple_container", "apple-container", "applecontainer":
		return RuntimeKindAppleContainer
	case "fake":
		return RuntimeKindFake
	default:
		return RuntimeKindUnknown
	}
}

// CapabilitySource is a closed capability provenance enum.
type CapabilitySource string

const (
	CapSourceBuiltin CapabilitySource = "builtin"
	CapSourcePlugin  CapabilitySource = "plugin"
	CapSourceBlock   CapabilitySource = "block"
	CapSourceConfig  CapabilitySource = "config"
	CapSourceUnknown CapabilitySource = "unknown"
)

// IsValidCapabilitySource reports whether s is a closed CapabilitySource enum.
func IsValidCapabilitySource(s CapabilitySource) bool {
	switch s {
	case CapSourceBuiltin, CapSourcePlugin, CapSourceBlock, CapSourceConfig, CapSourceUnknown:
		return true
	default:
		return false
	}
}

// NormalizeCapabilitySource maps raw capability provenance into the closed enum.
func NormalizeCapabilitySource(raw string) CapabilitySource {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "builtin", "built-in", "preset":
		return CapSourceBuiltin
	case "plugin", "manifest":
		return CapSourcePlugin
	case "block":
		return CapSourceBlock
	case "config", "override":
		return CapSourceConfig
	default:
		return CapSourceUnknown
	}
}

// StorageBackend is a closed workspace/instance storage backend enum.
type StorageBackend string

const (
	StorageBackendDockerVolume StorageBackend = "docker_volume"
	StorageBackendPOSIX        StorageBackend = "posix"
	StorageBackendS3           StorageBackend = "s3"
	StorageBackendPVC          StorageBackend = "pvc"
	StorageBackendEphemeral    StorageBackend = "ephemeral"
	StorageBackendUnknown      StorageBackend = "unknown"
)

// IsValidStorageBackend reports whether b is a closed StorageBackend enum.
func IsValidStorageBackend(b StorageBackend) bool {
	switch b {
	case StorageBackendDockerVolume, StorageBackendPOSIX, StorageBackendS3,
		StorageBackendPVC, StorageBackendEphemeral, StorageBackendUnknown:
		return true
	default:
		return false
	}
}

// NormalizeStorageBackend maps any raw storage backend string into the closed enum.
func NormalizeStorageBackend(raw string) StorageBackend {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "docker_volume", "docker-volume", "volume":
		return StorageBackendDockerVolume
	case "posix", "local_posix", "bind":
		return StorageBackendPOSIX
	case "s3", "cloud_s3", "object_store":
		return StorageBackendS3
	case "pvc", "kubernetes_pvc", "persistent_volume_claim":
		return StorageBackendPVC
	case "ephemeral", "tmpfs", "emptydir", "none":
		return StorageBackendEphemeral
	default:
		return StorageBackendUnknown
	}
}

// StorageSyncState is a closed cloud/local workspace storage synchronization enum.
type StorageSyncState string

const (
	StorageSyncLocalOnly     StorageSyncState = "local_only"
	StorageSyncHydrated      StorageSyncState = "hydrated"
	StorageSyncSyncing       StorageSyncState = "syncing"
	StorageSyncCommitted     StorageSyncState = "committed"
	StorageSyncCommitPending StorageSyncState = "commit_pending"
	StorageSyncConflict      StorageSyncState = "conflict"
	StorageSyncFenced        StorageSyncState = "fenced"
	StorageSyncQuarantined   StorageSyncState = "quarantined"
	StorageSyncUnknown       StorageSyncState = "unknown"
)

// IsValidStorageSyncState reports whether s is a closed StorageSyncState enum.
func IsValidStorageSyncState(s StorageSyncState) bool {
	switch s {
	case StorageSyncLocalOnly, StorageSyncHydrated, StorageSyncSyncing,
		StorageSyncCommitted, StorageSyncCommitPending, StorageSyncConflict,
		StorageSyncFenced, StorageSyncQuarantined, StorageSyncUnknown:
		return true
	default:
		return false
	}
}

// NormalizeStorageSyncState maps any raw sync state string into the closed enum.
func NormalizeStorageSyncState(raw string) StorageSyncState {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "local_only", "local":
		return StorageSyncLocalOnly
	case "hydrated", "bound", "active":
		return StorageSyncHydrated
	case "syncing", "hydrating", "committing":
		return StorageSyncSyncing
	case "committed", "synced", "clean":
		return StorageSyncCommitted
	case "commit_pending", "dirty", "pending":
		return StorageSyncCommitPending
	case "conflict":
		return StorageSyncConflict
	case "fenced", "superseded":
		return StorageSyncFenced
	case "quarantined":
		return StorageSyncQuarantined
	default:
		return StorageSyncUnknown
	}
}

// ProjectedMountMode is a closed projected mount posture enum.
type ProjectedMountMode string

const (
	ProjectedMountDisabled ProjectedMountMode = "disabled"
	ProjectedMountRO       ProjectedMountMode = "ro"
	ProjectedMountRW       ProjectedMountMode = "rw"
	ProjectedMountUnknown  ProjectedMountMode = "unknown"
)

// IsValidProjectedMountMode reports whether m is a closed ProjectedMountMode enum.
func IsValidProjectedMountMode(m ProjectedMountMode) bool {
	switch m {
	case ProjectedMountDisabled, ProjectedMountRO, ProjectedMountRW, ProjectedMountUnknown:
		return true
	default:
		return false
	}
}

// NormalizeProjectedMountMode maps raw projected mount mode strings into the closed enum.
func NormalizeProjectedMountMode(raw string) ProjectedMountMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "disabled", "none", "off":
		return ProjectedMountDisabled
	case "ro", "readonly", "read_only":
		return ProjectedMountRO
	case "rw", "readwrite", "read_write":
		return ProjectedMountRW
	default:
		return ProjectedMountUnknown
	}
}

// NetworkMode is a closed sandbox outbound network posture enum.
type NetworkMode string

const (
	NetworkModeAirGapped   NetworkMode = "air_gapped"
	NetworkModeEgressProxy NetworkMode = "egress_proxy"
	NetworkModeAllowlist   NetworkMode = "allowlist"
	NetworkModePublicWeb   NetworkMode = "public_web"
	NetworkModeHostDefault NetworkMode = "host_default"
	NetworkModeUnknown     NetworkMode = "unknown"
)

// IsValidNetworkMode reports whether m is a closed NetworkMode enum.
func IsValidNetworkMode(m NetworkMode) bool {
	switch m {
	case NetworkModeAirGapped, NetworkModeEgressProxy, NetworkModeAllowlist,
		NetworkModePublicWeb, NetworkModeHostDefault, NetworkModeUnknown:
		return true
	default:
		return false
	}
}

// NormalizeNetworkMode maps raw network mode strings into the closed enum.
func NormalizeNetworkMode(raw string) NetworkMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "air_gapped", "air-gapped", "airgapped", "none", "isolated":
		return NetworkModeAirGapped
	case "egress_proxy", "egress-proxy", "proxy":
		return NetworkModeEgressProxy
	case "allowlist", "strict-egress", "strict_egress":
		return NetworkModeAllowlist
	case "public_web", "public-web":
		return NetworkModePublicWeb
	case "host_default", "default", "bridge", "nat", "standard":
		return NetworkModeHostDefault
	default:
		return NetworkModeUnknown
	}
}

// ExecJobState is a closed async exec job lifecycle enum.
type ExecJobState string

const (
	ExecJobPending      ExecJobState = "pending"
	ExecJobRunning      ExecJobState = "running"
	ExecJobExited       ExecJobState = "exited"
	ExecJobTimedOut     ExecJobState = "timed_out"
	ExecJobIdleTimedOut ExecJobState = "idle_timed_out"
	ExecJobCancelled    ExecJobState = "cancelled"
	ExecJobFailed       ExecJobState = "failed"
	ExecJobReaped       ExecJobState = "reaped"
	ExecJobUnknown      ExecJobState = "unknown"
)

// IsValidExecJobState reports whether s is a closed ExecJobState enum.
func IsValidExecJobState(s ExecJobState) bool {
	switch s {
	case ExecJobPending, ExecJobRunning, ExecJobExited, ExecJobTimedOut,
		ExecJobIdleTimedOut, ExecJobCancelled, ExecJobFailed, ExecJobReaped, ExecJobUnknown:
		return true
	default:
		return false
	}
}

// NormalizeExecJobState maps raw async exec job state strings into the closed enum.
func NormalizeExecJobState(raw string) ExecJobState {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pending":
		return ExecJobPending
	case "running":
		return ExecJobRunning
	case "exited":
		return ExecJobExited
	case "timed_out":
		return ExecJobTimedOut
	case "idle_timed_out":
		return ExecJobIdleTimedOut
	case "cancelled", "canceled":
		return ExecJobCancelled
	case "failed":
		return ExecJobFailed
	case "reaped":
		return ExecJobReaped
	default:
		return ExecJobUnknown
	}
}

// InstanceState is a closed operational state enum for standalone /instances sandboxes.
type InstanceState string

const (
	InstanceCreating InstanceState = "creating"
	InstanceRunning  InstanceState = "running"
	InstanceStopped  InstanceState = "stopped"
	InstanceRemoving InstanceState = "removing"
	InstanceRemoved  InstanceState = "removed"
	InstanceFailed   InstanceState = "failed"
	InstanceUnknown  InstanceState = "unknown"
)

// IsValidInstanceState reports whether s is a closed InstanceState enum.
func IsValidInstanceState(s InstanceState) bool {
	switch s {
	case InstanceCreating, InstanceRunning, InstanceStopped, InstanceRemoving,
		InstanceRemoved, InstanceFailed, InstanceUnknown:
		return true
	default:
		return false
	}
}

// NormalizeInstanceState maps raw instance state strings into the closed enum.
func NormalizeInstanceState(raw string) InstanceState {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "creating", "starting", "pending":
		return InstanceCreating
	case "running", "ready":
		return InstanceRunning
	case "stopped", "exited", "paused":
		return InstanceStopped
	case "removing", "stopping", "destroying":
		return InstanceRemoving
	case "removed", "destroyed":
		return InstanceRemoved
	case "failed", "error":
		return InstanceFailed
	default:
		return InstanceUnknown
	}
}

// InstanceStateRank orders standalone instance states deterministically with
// anomalies first before truncation and pagination.
func InstanceStateRank(s InstanceState) int {
	switch s {
	case InstanceFailed:
		return 0
	case InstanceUnknown:
		return 1
	case InstanceRemoving:
		return 2
	case InstanceCreating:
		return 3
	case InstanceRunning:
		return 4
	case InstanceStopped:
		return 5
	case InstanceRemoved:
		return 6
	default:
		return 1
	}
}

// SanitizeVersion validates a strict numeric major.minor(.patch) version string
// (stripping OS banners, kernel/git hashes, hostnames, and build metadata).
func SanitizeVersion(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return "unknown"
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return "unknown"
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 4 {
			return "unknown"
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return "unknown"
			}
		}
	}
	return s
}

// SanitizeShortDigest validates a hex digest (with optional "sha256:" prefix)
// and returns strictly the first 12 lowercase hex characters, else "".
func SanitizeShortDigest(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) < 12 || len(s) > 128 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return s[:12]
}

// SanitizeEgressBlockReason maps raw egress decision reasons through the closed
// telemetry allowlist (matching internal/telemetry/egress.go). It NEVER passes
// raw hosts, SNIs, IPs, subnets, or URLs.
func SanitizeEgressBlockReason(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	switch v {
	case "ok", "policy_match", "policy_denied", "blocked_ip_or_dns", "missing_or_invalid_sni",
		"invalid_http_request", "invalid_request", "invalid_path", "invalid_query",
		"method_denied", "path_denied", "upgrade_denied", "expect_denied",
		"redirect_denied", "redirect_blocked", "dns_qps_limit", "connect_qps_limit",
		"qps_exceeded", "concurrency_exceeded", "tunnel_concurrency_limit", "pending_tls_limit",
		"byte_quota_exceeded", "request_limit_exceeded", "response_limit_exceeded",
		"secret_unavailable", "upstream_denied", "upstream_timeout", "idle_timeout",
		"client_canceled", "stream_error", "upstream_error",
		"lease_revoked", "gateway_shutdown", "upstream_unavailable", "upstream_dial_failed":
		return v
	default:
		return "other"
	}
}

// SanitizeFeatureFlag validates a runtime feature capability against the closed
// infrastructure feature flag allowlist. Unknown strings are dropped ("").
func SanitizeFeatureFlag(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "file_transfer", "exec_stream", "projected_tmpfs",
		"live_terminal", "live_rfb", "live_webrtc",
		"frame_capture", "recording", "egress_gateway",
		"warm_pool", "snapshots", "hibernation", "erasure",
		"cloud_storage", "web_ide_uds", "web_ide_exec_mux":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

// NormalizeWorkspaceMountMode maps raw workspace mount modes into a closed enum.
func NormalizeWorkspaceMountMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "rw", "ro", "none":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "unknown"
	}
}

// NormalizeAdapterKind maps raw capability adapter kinds into a closed enum.
func NormalizeAdapterKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "exec", "cdp", "desktop", "web-http", "web-vscode", "web-jupyter", "composite":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "unknown"
	}
}

// NormalizeCapabilityCategory maps raw capability categories into a closed enum.
func NormalizeCapabilityCategory(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "coding", "browser", "desktop", "ide", "composite", "custom", "web", "terminal", "agent", "data":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "unknown"
	}
}

// NormalizeWorkloadType maps standalone /instances workload kinds into a closed enum.
func NormalizeWorkloadType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "shell", "coding", "coding-dev", "coding-data", "browser", "desktop", "full", "vscode", "jupyter", "custom":
		return strings.ToLower(strings.TrimSpace(raw))
	case "":
		return "unknown"
	default:
		return "custom"
	}
}

// HealthStatus is a closed operational health classification.
type HealthStatus string

const (
	HealthHealthy     HealthStatus = "healthy"
	HealthDegraded    HealthStatus = "degraded"
	HealthQuarantined HealthStatus = "quarantined"
	HealthUnknown     HealthStatus = "unknown"
)

// AccessMode is a closed slot access posture enum.
type AccessMode string

const (
	AccessModeView    AccessMode = "view"
	AccessModeControl AccessMode = "control"
	AccessModeUnknown AccessMode = "unknown"
)

// NormalizeAccessMode maps raw access modes into the closed enum.
func NormalizeAccessMode(raw string) AccessMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "view":
		return AccessModeView
	case "control":
		return AccessModeControl
	default:
		return AccessModeUnknown
	}
}

// ErrorCategory is a closed error classification enum; raw daemon diagnostics
// are never passed through verbatim.
type ErrorCategory string

const (
	ErrorNone             ErrorCategory = "none"
	ErrorRuntime          ErrorCategory = "runtime_error"
	ErrorCapacityExceeded ErrorCategory = "capacity_exceeded"
	ErrorNetwork          ErrorCategory = "network_error"
	ErrorRecoveryRequired ErrorCategory = "recovery_required"
	ErrorUnknown          ErrorCategory = "unknown"
)

// NormalizeErrorCategory classifies raw error codes into a closed enum.
func NormalizeErrorCategory(raw string) ErrorCategory {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "none" {
		return ErrorNone
	}
	switch {
	case strings.Contains(s, "capacity") || strings.Contains(s, "quota") || strings.Contains(s, "limit"):
		return ErrorCapacityExceeded
	case strings.Contains(s, "network") || strings.Contains(s, "egress") || strings.Contains(s, "dns"):
		return ErrorNetwork
	case strings.Contains(s, "recover") || strings.Contains(s, "corrupt"):
		return ErrorRecoveryRequired
	case strings.Contains(s, "runtime") || strings.Contains(s, "container") || strings.Contains(s, "alloc") || strings.Contains(s, "start") || strings.Contains(s, "timeout") || strings.Contains(s, "exec"):
		return ErrorRuntime
	default:
		return ErrorUnknown
	}
}

// CapabilityKind is a strictly low-cardinality capability category for
// Tier 3 Prometheus metrics.
type CapabilityKind string

const (
	CapKindCoding  CapabilityKind = "coding"
	CapKindBrowser CapabilityKind = "browser"
	CapKindDesktop CapabilityKind = "desktop"
	CapKindWebIDE  CapabilityKind = "web_ide"
	CapKindFull    CapabilityKind = "full"
	CapKindCustom  CapabilityKind = "custom"
	CapKindUnknown CapabilityKind = "unknown"
)

// IsValidCapabilityKind reports whether k is a closed CapabilityKind enum.
func IsValidCapabilityKind(k CapabilityKind) bool {
	switch k {
	case CapKindCoding, CapKindBrowser, CapKindDesktop, CapKindWebIDE, CapKindFull, CapKindCustom, CapKindUnknown:
		return true
	default:
		return false
	}
}

// NormalizeCapabilityType strictly validates a raw capability identifier for
// Tier 2 DTOs without silently mutating non-canonical casing or whitespace (L4).
func NormalizeCapabilityType(raw string) string {
	if !isSafeIdentifier(raw) {
		return "unknown"
	}
	return raw
}

// NormalizeCapabilityKind collapses any capability ID into a closed low-cardinality
// category suitable for Tier 3 Prometheus labels.
func NormalizeCapabilityKind(capType string) CapabilityKind {
	switch strings.ToLower(strings.TrimSpace(capType)) {
	case "coding", "coding-dev", "coding-data":
		return CapKindCoding
	case "browser":
		return CapKindBrowser
	case "desktop":
		return CapKindDesktop
	case "vscode", "jupyter":
		return CapKindWebIDE
	case "full":
		return CapKindFull
	case "", "unknown":
		return CapKindUnknown
	default:
		if isSafeIdentifier(strings.ToLower(strings.TrimSpace(capType))) {
			return CapKindCustom
		}
		return CapKindUnknown
	}
}

// NormalizeEgressPolicyAlias returns a sanitized policy alias ("none",
// strictly validated lowercase identifier, or "restricted"). It never exposes
// hostnames, IPs, subnets, proxy URLs, or silently mutates non-canonical input (L4).
func NormalizeEgressPolicyAlias(raw string) string {
	if raw == "" {
		return "none"
	}
	if !isSafeIdentifier(raw) {
		return "restricted"
	}
	return raw
}

func isSafeIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha && !isDigit {
			return false
		}
		if !isAlpha && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// Freshness indicates whether the projection snapshot is within its staleness SLA.
type Freshness string

const (
	FreshnessFresh Freshness = "fresh"
	FreshnessStale Freshness = "stale"
)

// Completeness indicates whether every expected source contributed an
// untruncated snapshot.
type Completeness string

const (
	CompletenessComplete Completeness = "complete"
	CompletenessPartial  Completeness = "partial"
)

// SourceStatus reports the health of a single registered InventorySource.
type SourceStatus string

const (
	SourceAvailable   SourceStatus = "available"
	SourceDegraded    SourceStatus = "degraded"
	SourceUnavailable SourceStatus = "unavailable"
)

// SourceDescriptor uniquely names a registered read-only InventorySource.
type SourceDescriptor struct {
	Name         string
	SourceID     string // stable internal source identity; defaults to Name
	ClusterAlias string // optional Hub-configured display slug (^[a-z0-9][a-z0-9-]{0,31}$)
	ScopedRefs   bool   // when true, derive source-scoped v2 opaque refs (ADR 0065)
}

// RawResourceStats carries unsanitized per-slot/instance live resource stats.
type RawResourceStats struct {
	Available        bool
	CPUPercent       float64
	NanoCPUsLimit    int64
	MemoryUsedBytes  int64
	MemoryLimitBytes int64
	PIDsUsed         int64
	PIDsLimit        int64
	SampledAt        time.Time
}

// RawProjectedMountSummary carries unsanitized projected mount status before normalization.
type RawProjectedMountSummary struct {
	MountMode  string
	TmpfsBytes int64
	ReadOnly   bool
	FileCount  int
	LastSyncAt time.Time
}

// RawStorageSummary carries unsanitized workspace storage posture before normalization.
type RawStorageSummary struct {
	Backend          string
	SyncState        string
	DirtyPending     bool
	Generation       uint64
	ETagShort        string
	Tier1Tmpfs       bool
	Tier2Local       bool
	Tier3Cloud       bool
	LastSyncAt       time.Time
	SnapshotCount    int
	SnapshotBytes    int64
	LatestSnapshotAt time.Time
}

// RawNetworkSummary carries unsanitized workspace network/egress counts before normalization.
type RawNetworkSummary struct {
	Mode              string
	PolicyRef         string
	Allowed           int64
	Denied            int64
	QuotaExceeded     int64
	Revoked           int64
	Errors            int64
	LastBlockedReason string
	LastBlockedAt     time.Time
}

// RawExecJob carries a sanitized-at-source async exec job summary before HMAC redaction.
type RawExecJob struct {
	JobID       string
	SlotID      string
	Capability  string
	State       string
	ExitCode    *int
	OutputBytes int
	StartedAt   time.Time
	FinishedAt  *time.Time
}

// RawControlLease carries active ControlLease state before HMAC holder redaction.
type RawControlLease struct {
	Active       bool
	Holder       string
	ControlFence uint64
	ExpiresAt    time.Time
}

// RawRuntimeSummary carries sanitized runtime engine metadata from one source.
type RawRuntimeSummary struct {
	RuntimeKind      string
	IsolationProfile IsolationProfile
	Healthy          bool
	Version          string
	Capabilities     []string
	ObservedAt       time.Time
}

// RawCatalogCapability carries one compiled capability entry before normalization.
type RawCatalogCapability struct {
	ID                  string
	Source              string
	Version             string
	Category            string
	AdapterKind         string
	Enabled             bool
	WorkspaceMountMode  string
	SpecDigestShort     string
	WarmMaxIdle         int
	MemoryLimitBytes    int64
	NanoCPUs            int64
	PidsLimit           int64
	ProjectedTmpfsBytes int64
}

// RawCatalogSummary carries the compiled capability catalog before normalization.
type RawCatalogSummary struct {
	Available    bool
	Revision     uint64
	LastReloadAt time.Time
	BuiltinTotal int
	PluginTotal  int
	EnabledTotal int
	Capabilities []RawCatalogCapability
}

// RawInstance carries unsanitized standalone /instances metadata before redaction.
type RawInstance struct {
	InstanceID       string
	InstanceHandle   string
	RuntimeKind      string
	IsolationProfile IsolationProfile
	WorkloadType     string
	State            string
	StorageBackend   string
	NetworkMode      string
	ProjectedMount   *RawProjectedMountSummary
	Resources        *RawResourceStats
	ActiveExecJobs   int
	RecentExecJobs   []RawExecJob
	FileSecurity     *FileSecuritySummary
	CreatedAt        time.Time
	UpdatedAt        time.Time
	StartedAt        time.Time
}

// RawSlot is the internal, unsanitized read-only slot record returned by an
// InventorySource before redaction and normalization.
type RawSlot struct {
	SlotID              string
	SlotHandle          string // optional stable peer/source handle for remote routing (defaults to SlotID)
	CapabilityID        string
	CapabilitySource    string
	CapabilityVersion   string
	CapabilityCategory  string
	AdapterKind         string
	WorkspaceMountMode  string
	SpecDigestShort     string
	SlotGeneration      uint64
	AccessMode          string
	State               string
	WarmHit             bool
	MemoryLimitBytes    int64
	NanoCPUs            int64
	PidsLimit           int64
	IdleDetachTTL       time.Duration
	MaxLifetime         time.Duration
	ReadyAt             time.Time
	EgressPolicyRef     string
	LastErrorCode       string
	CreatedAt           time.Time
	UpdatedAt           time.Time
	LastActivity        time.Time
	LastActivityUnknown bool
	Pinned              bool
	ActiveStream        bool
	ProjectedMount      *RawProjectedMountSummary
	Resources           *RawResourceStats
	ActiveExecJobs      int
	ActiveLiveConns     int
	ActiveGatewayConns  int
	ActiveRecordings    int
	ControlLease        *RawControlLease
}

// RawWorkspace is the internal, unsanitized read-only workspace record returned
// by an InventorySource before redaction and normalization.
type RawWorkspace struct {
	WorkspaceID      string
	WorkspaceHandle  string // optional stable peer/source handle for remote routing (defaults to WorkspaceID)
	TenantID         string
	Generation       uint64
	State            string
	RuntimeKind      string
	IsolationProfile IsolationProfile
	NetworkPolicyRef string
	WorkspaceKeyHash string // internal correlation only; never serialized
	Quarantined      bool   // optional pre-classified quarantine state from a sanitized peer
	CreatedAt        time.Time
	UpdatedAt        time.Time
	Slots            []RawSlot
	Storage          *RawStorageSummary
	Network          *RawNetworkSummary
	ProjectedMount   *RawProjectedMountSummary
	FileSecurity     *FileSecuritySummary
	ActiveExecJobs   int
	RecentExecJobs   []RawExecJob
	ActiveGrants     int
	ActiveLiveConns  int
	ActiveRecordings int
}

// SanitizedQuarantinedSlot is the redacted quarantined-slot summary retained
// in Projection snapshots for atomic federation inventory export (ADR 0065).
type SanitizedQuarantinedSlot struct {
	SlotRef        string
	WorkspaceRef   string
	Running        bool
	CapabilityType string
	ObservedAt     time.Time
}

// RawQuarantinedSlot is the internal read-only representation of an untracked
// quarantined slot record before redaction.
type RawQuarantinedSlot struct {
	SlotID           string
	Running          bool
	WorkspaceKeyHash string // internal correlation only; never serialized
	CapabilityID     string
	ObservedAt       time.Time
}

// WarmPoolSnapshot carries read-only warm-pool watermarks when active.
type WarmPoolSnapshot struct {
	Available       bool
	ReadyByProfile  map[string]int
	ClaimHits       uint64
	ColdFallbacks   uint64
	ExpiredRecycled uint64
	CreateErrors    uint64
}

// QuotaUsageSnapshot holds sanitized cluster-aggregate quota usage (zero tenant IDs).
type QuotaUsageSnapshot struct {
	Workspaces        int64 `json:"workspaces"`
	NanoCPUs          int64 `json:"nano_cpus"`
	MemoryBytes       int64 `json:"memory_bytes"`
	GUISlots          int64 `json:"gui_slots"`
	StorageBytes      int64 `json:"storage_bytes"`
	EgressBytesPerSec int64 `json:"egress_bytes_per_sec"`
}

// QuotaLimitsSnapshot holds sanitized cluster-aggregate quota limits.
type QuotaLimitsSnapshot struct {
	MaxWorkspaces        int64 `json:"max_workspaces"`
	MaxNanoCPUs          int64 `json:"max_nano_cpus"`
	MaxMemoryBytes       int64 `json:"max_memory_bytes"`
	MaxGUISlots          int64 `json:"max_gui_slots"`
	MaxStorageBytes      int64 `json:"max_storage_bytes"`
	MaxEgressBytesPerSec int64 `json:"max_egress_bytes_per_sec"`
}

// QuotaSummary exposes sanitized aggregate quota watermarks when configured (ADR 0061).
type QuotaSummary struct {
	Available          bool                `json:"available"`
	Healthy            bool                `json:"healthy"`
	Revision           uint64              `json:"revision,omitempty"`
	ActiveReservations int                 `json:"active_reservations"`
	ClusterUsage       QuotaUsageSnapshot  `json:"cluster_usage"`
	ClusterLimits      QuotaLimitsSnapshot `json:"cluster_limits"`
}

// HibernationSummary exposes sanitized aggregate hibernation watermarks when configured (ADR 0062).
type HibernationSummary struct {
	Available        bool `json:"available"`
	Healthy          bool `json:"healthy"`
	Total            int  `json:"total"`
	Ready            int  `json:"ready"`
	Hibernating      int  `json:"hibernating"`
	Hibernated       int  `json:"hibernated"`
	Hydrating        int  `json:"hydrating"`
	HibernateFailed  int  `json:"hibernate_failed"`
	RecoveryRequired int  `json:"recovery_required"`
}

// ErasureSummary exposes sanitized aggregate verifiable erasure watermarks when configured (ADR 0062).
type ErasureSummary struct {
	Available        bool `json:"available"`
	Healthy          bool `json:"healthy"`
	InProgress       int  `json:"in_progress"`
	Completed        int  `json:"completed"`
	RetainedReceipts int  `json:"retained_receipts"`
}

// SourceSnapshot is returned by InventorySource.Fetch.
type SourceSnapshot struct {
	ObservedAt   time.Time
	SourceEpoch  string // optional incarnation/epoch identifier invalidated on peer restart/key rotation
	Degraded     bool
	Runtime      *RawRuntimeSummary
	Runtimes     []RawRuntimeSummary
	Workspaces   []RawWorkspace
	Instances    []RawInstance
	Quarantined  []RawQuarantinedSlot
	WarmPool     WarmPoolSnapshot
	Quota        QuotaSummary
	Hibernation  HibernationSummary
	Erasure      ErasureSummary
	Catalog      *RawCatalogSummary
	Sessions     *SessionActivitySummary
	ExecJobs     *ExecJobsOverview
	FileSecurity *FileSecuritySummary
	Snapshots    *SnapshotOverview
}

// InventorySource is the pure infrastructure read-only data port consumed by
// Fleet Projection. Implementations MUST be side-effect-free and MUST NOT
// refresh workload activity timestamps or invoke runtime mutations.
type InventorySource interface {
	Descriptor() SourceDescriptor
	Fetch(ctx context.Context) (SourceSnapshot, error)
}

// SourceCoverage describes the status of one registered source inside a
// projection response.
type SourceCoverage struct {
	Name      string       `json:"name"`
	Status    SourceStatus `json:"status"`
	AsOf      string       `json:"as_of,omitempty"`
	Truncated bool         `json:"truncated"`
}

// Coverage reports expected vs available registered inventory sources.
type Coverage struct {
	ExpectedSources  int              `json:"expected_sources"`
	AvailableSources int              `json:"available_sources"`
	Sources          []SourceCoverage `json:"sources"`
}

// ProjectionMeta is attached to every Fleet API response so callers never
// confuse stale or partial views with exact global counts.
type ProjectionMeta struct {
	AsOf         string       `json:"as_of,omitempty"`
	Revision     uint64       `json:"revision"`
	Freshness    Freshness    `json:"freshness"`
	Completeness Completeness `json:"completeness"`
	Truncated    bool         `json:"truncated"`
	Coverage     Coverage     `json:"coverage"`
}

// WarmPoolSummary exposes sanitized warm-pool watermark counters.
type WarmPoolSummary struct {
	Available         bool           `json:"available"`
	ReadyByCapability map[string]int `json:"ready_by_capability"`
	TotalReady        int            `json:"total_ready"`
	ClaimHits         uint64         `json:"claim_hits"`
	ColdFallbacks     uint64         `json:"cold_fallbacks"`
	ExpiredRecycled   uint64         `json:"expired_recycled"`
	CreateErrors      uint64         `json:"create_errors"`
}

// RuntimeSummary exposes sanitized runtime engine posture, version, and feature flags.
type RuntimeSummary struct {
	SourceName       string           `json:"source_name,omitempty"`
	ClusterAlias     string           `json:"cluster_alias,omitempty"`
	RuntimeKind      RuntimeKind      `json:"runtime_kind"`
	IsolationProfile IsolationProfile `json:"isolation_profile"`
	Healthy          bool             `json:"healthy"`
	Version          string           `json:"version"`
	Capabilities     []string         `json:"capabilities,omitempty"`
	ObservedAt       string           `json:"observed_at,omitempty"`
}

// CatalogCapabilitySummary exposes one sanitized compiled capability catalog entry.
type CatalogCapabilitySummary struct {
	CapabilityType      string           `json:"capability_type"`
	Source              CapabilitySource `json:"source"`
	Version             string           `json:"version"`
	Category            string           `json:"category"`
	AdapterKind         string           `json:"adapter_kind"`
	Enabled             bool             `json:"enabled"`
	WorkspaceMountMode  string           `json:"workspace_mount_mode"`
	SpecDigestShort     string           `json:"spec_digest_short,omitempty"`
	WarmMaxIdle         int              `json:"warm_max_idle,omitempty"`
	MemoryLimitBytes    int64            `json:"memory_limit_bytes,omitempty"`
	NanoCPUs            int64            `json:"nano_cpus,omitempty"`
	PidsLimit           int64            `json:"pids_limit,omitempty"`
	ProjectedTmpfsBytes int64            `json:"projected_tmpfs_bytes,omitempty"`
}

// CatalogSummary exposes the sanitized compiled Capability Registry and reload revision.
type CatalogSummary struct {
	Available    bool                       `json:"available"`
	Revision     uint64                     `json:"revision"`
	LastReloadAt string                     `json:"last_reload_at,omitempty"`
	BuiltinTotal int                        `json:"builtin_total"`
	PluginTotal  int                        `json:"plugin_total"`
	EnabledTotal int                        `json:"enabled_total"`
	Capabilities []CatalogCapabilitySummary `json:"capabilities,omitempty"`
}

// ResourceTelemetry exposes sanitized per-slot/instance CPU, memory, and PID usage.
type ResourceTelemetry struct {
	Available        bool    `json:"available"`
	CPUPercent       float64 `json:"cpu_percent,omitempty"`
	NanoCPUsLimit    int64   `json:"nano_cpus_limit,omitempty"`
	MemoryUsedBytes  int64   `json:"memory_used_bytes,omitempty"`
	MemoryLimitBytes int64   `json:"memory_limit_bytes,omitempty"`
	PIDsUsed         int64   `json:"pids_used,omitempty"`
	PIDsLimit        int64   `json:"pids_limit,omitempty"`
	SampledAt        string  `json:"sampled_at,omitempty"`
}

// ProjectedMountSummary exposes sanitized projected mount and sync posture.
type ProjectedMountSummary struct {
	MountMode  ProjectedMountMode `json:"mount_mode"`
	TmpfsBytes int64              `json:"tmpfs_bytes,omitempty"`
	ReadOnly   bool               `json:"read_only,omitempty"`
	FileCount  int                `json:"file_count,omitempty"`
	LastSyncAt string             `json:"last_sync_at,omitempty"`
}

// StorageSummary exposes sanitized workspace storage backend, sync state, and snapshots.
type StorageSummary struct {
	Backend           StorageBackend   `json:"backend"`
	SyncState         StorageSyncState `json:"sync_state"`
	DirtyPending      bool             `json:"dirty_pending,omitempty"`
	StorageGeneration uint64           `json:"storage_generation,omitempty"`
	ETagShort         string           `json:"etag_short,omitempty"`
	Tier1Tmpfs        bool             `json:"tier1_tmpfs,omitempty"`
	Tier2Local        bool             `json:"tier2_local,omitempty"`
	Tier3Cloud        bool             `json:"tier3_cloud,omitempty"`
	LastSyncAt        string           `json:"last_sync_at,omitempty"`
	SnapshotCount     int              `json:"snapshot_count,omitempty"`
	SnapshotBytes     int64            `json:"snapshot_bytes,omitempty"`
	LatestSnapshotAt  string           `json:"latest_snapshot_at,omitempty"`
}

// NetworkSummary exposes sanitized network mode, policy alias, and closed-enum
// egress decision counters (zero raw hosts, SNIs, IPs, or URLs).
type NetworkSummary struct {
	Mode              NetworkMode `json:"mode"`
	PolicyAlias       string      `json:"policy_alias"`
	Allowed           int64       `json:"allowed,omitempty"`
	Denied            int64       `json:"denied,omitempty"`
	QuotaExceeded     int64       `json:"quota_exceeded,omitempty"`
	Revoked           int64       `json:"revoked,omitempty"`
	Errors            int64       `json:"errors,omitempty"`
	LastBlockedReason string      `json:"last_blocked_reason,omitempty"`
	LastBlockedAt     string      `json:"last_blocked_at,omitempty"`
}

// TotalBlocked returns the total count of non-allow egress decisions.
func (n *NetworkSummary) TotalBlocked() int64 {
	if n == nil {
		return 0
	}
	return addSatInt64(addSatInt64(n.Denied, n.QuotaExceeded), n.Revoked)
}

// ExecJobSummary exposes one strictly sanitized recent async exec job (zero
// command text, cwd, env, output chunks, client_call_id, or diagnostic strings).
type ExecJobSummary struct {
	JobRef         string       `json:"job_ref"`
	SlotRef        string       `json:"slot_ref,omitempty"`
	CapabilityType string       `json:"capability_type,omitempty"`
	State          ExecJobState `json:"state"`
	ExitCode       *int         `json:"exit_code,omitempty"`
	OutputBytes    int          `json:"output_bytes,omitempty"`
	DurationMS     int64        `json:"duration_ms,omitempty"`
	StartedAt      string       `json:"started_at,omitempty"`
	FinishedAt     string       `json:"finished_at,omitempty"`
}

// ExecJobsOverview summarizes async exec job totals across workspaces & instances.
type ExecJobsOverview struct {
	Active       int `json:"active"`
	Exited       int `json:"exited"`
	TimedOut     int `json:"timed_out"`
	IdleTimedOut int `json:"idle_timed_out"`
	Cancelled    int `json:"cancelled"`
	Failed       int `json:"failed"`
	Reaped       int `json:"reaped"`
}

// Add merges other into e.
func (e *ExecJobsOverview) Add(other ExecJobsOverview) {
	if e == nil {
		return
	}
	e.Active += other.Active
	e.Exited += other.Exited
	e.TimedOut += other.TimedOut
	e.IdleTimedOut += other.IdleTimedOut
	e.Cancelled += other.Cancelled
	e.Failed += other.Failed
	e.Reaped += other.Reaped
}

// FileSecuritySummary exposes sanitized native /files and /files/archive
// operational volume and security block counters.
type FileSecuritySummary struct {
	ReadOps              int64 `json:"read_ops,omitempty"`
	WriteOps             int64 `json:"write_ops,omitempty"`
	DeleteOps            int64 `json:"delete_ops,omitempty"`
	ArchivePackOps       int64 `json:"archive_pack_ops,omitempty"`
	ArchiveExtractOps    int64 `json:"archive_extract_ops,omitempty"`
	BytesRx              int64 `json:"bytes_rx,omitempty"`
	BytesTx              int64 `json:"bytes_tx,omitempty"`
	SymlinkBlocked       int64 `json:"symlink_blocked,omitempty"`
	PathTraversalBlocked int64 `json:"path_traversal_blocked,omitempty"`
	PermissionDenied     int64 `json:"permission_denied,omitempty"`
	SizeLimitBlocked     int64 `json:"size_limit_blocked,omitempty"`
	ArchiveRejected      int64 `json:"archive_rejected,omitempty"`
	ProjectedSyncOps     int64 `json:"projected_sync_ops,omitempty"`
	ProjectedSyncErrors  int64 `json:"projected_sync_errors,omitempty"`
}

// TotalBlocks returns the cumulative count of blocked file security violations.
func (f *FileSecuritySummary) TotalBlocks() int64 {
	if f == nil {
		return 0
	}
	total := addSatInt64(f.SymlinkBlocked, f.PathTraversalBlocked)
	total = addSatInt64(total, f.PermissionDenied)
	total = addSatInt64(total, f.SizeLimitBlocked)
	total = addSatInt64(total, f.ArchiveRejected)
	return total
}

// Add accumulates other into f.
func (f *FileSecuritySummary) Add(other FileSecuritySummary) {
	if f == nil {
		return
	}
	f.ReadOps = addSatInt64(f.ReadOps, other.ReadOps)
	f.WriteOps = addSatInt64(f.WriteOps, other.WriteOps)
	f.DeleteOps = addSatInt64(f.DeleteOps, other.DeleteOps)
	f.ArchivePackOps = addSatInt64(f.ArchivePackOps, other.ArchivePackOps)
	f.ArchiveExtractOps = addSatInt64(f.ArchiveExtractOps, other.ArchiveExtractOps)
	f.BytesRx = addSatInt64(f.BytesRx, other.BytesRx)
	f.BytesTx = addSatInt64(f.BytesTx, other.BytesTx)
	f.SymlinkBlocked = addSatInt64(f.SymlinkBlocked, other.SymlinkBlocked)
	f.PathTraversalBlocked = addSatInt64(f.PathTraversalBlocked, other.PathTraversalBlocked)
	f.PermissionDenied = addSatInt64(f.PermissionDenied, other.PermissionDenied)
	f.SizeLimitBlocked = addSatInt64(f.SizeLimitBlocked, other.SizeLimitBlocked)
	f.ArchiveRejected = addSatInt64(f.ArchiveRejected, other.ArchiveRejected)
	f.ProjectedSyncOps = addSatInt64(f.ProjectedSyncOps, other.ProjectedSyncOps)
	f.ProjectedSyncErrors = addSatInt64(f.ProjectedSyncErrors, other.ProjectedSyncErrors)
}

// IsZero reports whether all counters are zero.
func (f FileSecuritySummary) IsZero() bool {
	return f == (FileSecuritySummary{})
}

// SessionActivitySummary aggregates active live streams, exclusive control
// leases, Web IDE grants/streams, and bypass recordings.
type SessionActivitySummary struct {
	ActiveLiveConns     int `json:"active_live_conns"`
	ActiveTerminal      int `json:"active_terminal,omitempty"`
	ActiveRFB           int `json:"active_rfb,omitempty"`
	ActiveWebRTC        int `json:"active_webrtc,omitempty"`
	ActiveControlLeases int `json:"active_control_leases"`
	ActiveGatewayGrants int `json:"active_gateway_grants"`
	ActiveGatewayConns  int `json:"active_gateway_conns"`
	ActiveRecordings    int `json:"active_recordings"`
}

// Add accumulates other into s.
func (s *SessionActivitySummary) Add(other SessionActivitySummary) {
	if s == nil {
		return
	}
	s.ActiveLiveConns += other.ActiveLiveConns
	s.ActiveTerminal += other.ActiveTerminal
	s.ActiveRFB += other.ActiveRFB
	s.ActiveWebRTC += other.ActiveWebRTC
	s.ActiveControlLeases += other.ActiveControlLeases
	s.ActiveGatewayGrants += other.ActiveGatewayGrants
	s.ActiveGatewayConns += other.ActiveGatewayConns
	s.ActiveRecordings += other.ActiveRecordings
}

// SlotControlLease exposes sanitized active exclusive human-takeover lease state.
type SlotControlLease struct {
	Active           bool   `json:"active"`
	HolderAlias      string `json:"holder_alias,omitempty"`
	ControlFence     uint64 `json:"control_fence,omitempty"`
	ExpiresInSeconds int64  `json:"expires_in_seconds,omitempty"`
}

// SnapshotOverview exposes aggregate immutable workspace snapshot totals.
type SnapshotOverview struct {
	Available          bool   `json:"available"`
	TotalCount         int    `json:"total_count"`
	TotalArchiveBytes  int64  `json:"total_archive_bytes"`
	TotalExpandedBytes int64  `json:"total_expanded_bytes,omitempty"`
	EncryptedCount     int    `json:"encrypted_count,omitempty"`
	PinnedCount        int    `json:"pinned_count,omitempty"`
	LatestSnapshotAt   string `json:"latest_snapshot_at,omitempty"`
}

// InstanceSummary is the sanitized wire DTO for standalone /instances list items.
type InstanceSummary struct {
	InstanceRef        string             `json:"instance_ref"`
	ClusterAlias       string             `json:"cluster_alias,omitempty"`
	RuntimeKind        RuntimeKind        `json:"runtime_kind"`
	IsolationProfile   IsolationProfile   `json:"isolation_profile"`
	WorkloadType       string             `json:"workload_type"`
	State              InstanceState      `json:"state"`
	HealthStatus       HealthStatus       `json:"health_status"`
	StorageBackend     StorageBackend     `json:"storage_backend"`
	ProjectedMountMode ProjectedMountMode `json:"projected_mount_mode,omitempty"`
	NetworkMode        NetworkMode        `json:"network_mode,omitempty"`
	ActiveExecJobs     int                `json:"active_exec_jobs,omitempty"`
	SecurityBlocks     int64              `json:"security_blocks,omitempty"`
	Anomaly            bool               `json:"anomaly"`
	UptimeSeconds      int64              `json:"uptime_seconds,omitempty"`
	Resources          *ResourceTelemetry `json:"resources,omitempty"`
	CreatedAt          string             `json:"created_at,omitempty"`
	UpdatedAt          string             `json:"updated_at,omitempty"`
}

// InstanceDetail is the sanitized single-instance detail wire DTO.
type InstanceDetail struct {
	InstanceSummary
	ProjectedMount *ProjectedMountSummary `json:"projected_mount,omitempty"`
	FileSecurity   *FileSecuritySummary   `json:"file_security,omitempty"`
	RecentExecJobs []ExecJobSummary       `json:"recent_exec_jobs,omitempty"`
}

// InstanceListResponse is the wire DTO for GET /api/v1/instances.
type InstanceListResponse struct {
	Projection   ProjectionMeta    `json:"projection"`
	Items        []InstanceSummary `json:"items"`
	NextCursor   string            `json:"next_cursor,omitempty"`
	TotalMatched int               `json:"total_matched"`
}

// InstanceDetailResponse is the wire DTO for GET /api/v1/instances/{instance_ref}.
type InstanceDetailResponse struct {
	Projection ProjectionMeta `json:"projection"`
	Instance   InstanceDetail `json:"instance"`
}

// InstanceFilter specifies validated query parameters for standalone instance listing.
type InstanceFilter struct {
	ClusterAlias     string
	RuntimeKind      RuntimeKind
	State            InstanceState
	IsolationProfile IsolationProfile
	StorageBackend   StorageBackend
	Limit            int
	Cursor           string
}

// RuntimesResponse is the wire DTO for GET /api/v1/runtimes.
type RuntimesResponse struct {
	Projection ProjectionMeta   `json:"projection"`
	Runtimes   []RuntimeSummary `json:"runtimes"`
	Catalog    *CatalogSummary  `json:"catalog,omitempty"`
}

// FullAtomicSnapshot captures the complete, revision-consistent Fleet projection
// state under one single read lock for atomic federation export (ADR 0065).
type FullAtomicSnapshot struct {
	Overview    OverviewResponse
	Workspaces  []WorkspaceDetail
	Instances   []InstanceDetail
	Quarantined []SanitizedQuarantinedSlot
	Runtimes    []RuntimeSummary
	Catalog     *CatalogSummary
}

// OverviewResponse is the sanitized wire DTO for GET /api/v1/overview.
type OverviewResponse struct {
	Projection            ProjectionMeta          `json:"projection"`
	WorkspacesTotal       int                     `json:"workspaces_total"`
	WorkspacesByState     map[string]int          `json:"workspaces_by_state"`
	WorkspacesByIsolation map[string]int          `json:"workspaces_by_isolation"`
	WorkspacesByHealth    map[string]int          `json:"workspaces_by_health"`
	WorkspacesByRuntime   map[string]int          `json:"workspaces_by_runtime,omitempty"`
	WorkspacesByStorage   map[string]int          `json:"workspaces_by_storage,omitempty"`
	AnomalyWorkspaces     int                     `json:"anomaly_workspaces"`
	SlotsTotal            int                     `json:"slots_total"`
	SlotsByState          map[string]int          `json:"slots_by_state"`
	SlotsByCapability     map[string]int          `json:"slots_by_capability"`
	SlotsBySource         map[string]int          `json:"slots_by_source,omitempty"`
	ProjectedMountsByMode map[string]int          `json:"projected_mounts_by_mode,omitempty"`
	InstancesTotal        int                     `json:"instances_total,omitempty"`
	InstancesByState      map[string]int          `json:"instances_by_state,omitempty"`
	InstancesByRuntime    map[string]int          `json:"instances_by_runtime,omitempty"`
	QuarantinedSlots      int                     `json:"quarantined_slots"`
	QuarantinedRunning    int                     `json:"quarantined_running"`
	EgressBlockedTotal    int64                   `json:"egress_blocked_total,omitempty"`
	WarmPool              WarmPoolSummary         `json:"warm_pool"`
	Quota                 *QuotaSummary           `json:"quota,omitempty"`
	Hibernation           *HibernationSummary     `json:"hibernation,omitempty"`
	Erasure               *ErasureSummary         `json:"erasure,omitempty"`
	Runtimes              []RuntimeSummary        `json:"runtimes,omitempty"`
	Catalog               *CatalogSummary         `json:"catalog,omitempty"`
	Sessions              *SessionActivitySummary `json:"sessions,omitempty"`
	ExecJobs              *ExecJobsOverview       `json:"exec_jobs,omitempty"`
	FileSecurity          *FileSecuritySummary    `json:"file_security,omitempty"`
	Snapshots             *SnapshotOverview       `json:"snapshots,omitempty"`
}

// WorkspaceSummary is the sanitized wire DTO for workspace list items.
type WorkspaceSummary struct {
	ResourceRef           string             `json:"resource_ref"`
	ClusterAlias          string             `json:"cluster_alias,omitempty"`
	TenantAlias           string             `json:"tenant_alias"`
	WorkspaceGeneration   uint64             `json:"workspace_generation"`
	Revision              uint64             `json:"revision"`
	State                 WorkspaceState     `json:"state"`
	RuntimeKind           RuntimeKind        `json:"runtime_kind,omitempty"`
	IsolationProfile      IsolationProfile   `json:"isolation_profile"`
	HealthStatus          HealthStatus       `json:"health_status"`
	EgressPolicyAlias     string             `json:"egress_policy_alias"`
	StorageBackend        StorageBackend     `json:"storage_backend,omitempty"`
	StorageSyncState      StorageSyncState   `json:"storage_sync_state,omitempty"`
	ProjectedMountMode    ProjectedMountMode `json:"projected_mount_mode,omitempty"`
	Capabilities          []string           `json:"capabilities"`
	SlotCount             int                `json:"slot_count"`
	ReadySlotCount        int                `json:"ready_slot_count"`
	ActiveExecJobs        int                `json:"active_exec_jobs,omitempty"`
	SecurityBlocks        int64              `json:"security_blocks,omitempty"`
	EgressBlocked         int64              `json:"egress_blocked,omitempty"`
	Anomaly               bool               `json:"anomaly"`
	Quarantined           bool               `json:"quarantined"`
	MaxIdleSeconds        int64              `json:"max_idle_seconds"`
	TotalMemoryLimitBytes int64              `json:"total_memory_limit_bytes"`
	CreatedAt             string             `json:"created_at,omitempty"`
	UpdatedAt             string             `json:"updated_at,omitempty"`
}

// SlotSummary is the sanitized wire DTO for a slot inside workspace detail.
type SlotSummary struct {
	SlotRef            string                 `json:"slot_ref"`
	CapabilityType     string                 `json:"capability_type"`
	CapabilitySource   CapabilitySource       `json:"capability_source,omitempty"`
	CapabilityVersion  string                 `json:"capability_version,omitempty"`
	Category           string                 `json:"category,omitempty"`
	AdapterKind        string                 `json:"adapter_kind,omitempty"`
	WorkspaceMountMode string                 `json:"workspace_mount_mode,omitempty"`
	SpecDigestShort    string                 `json:"spec_digest_short,omitempty"`
	SlotGeneration     uint64                 `json:"slot_generation"`
	State              SlotState              `json:"state"`
	AccessMode         AccessMode             `json:"access_mode"`
	IdleSeconds        int64                  `json:"idle_seconds"`
	IdleTTLSeconds     int64                  `json:"idle_ttl_seconds,omitempty"`
	MaxLifetimeSeconds int64                  `json:"max_lifetime_seconds,omitempty"`
	UptimeSeconds      int64                  `json:"uptime_seconds,omitempty"`
	MemoryLimitBytes   int64                  `json:"memory_limit_bytes"`
	NanoCPUs           int64                  `json:"nano_cpus,omitempty"`
	PidsLimit          int64                  `json:"pids_limit,omitempty"`
	WarmHit            bool                   `json:"warm_hit"`
	Pinned             bool                   `json:"pinned"`
	ActiveStream       bool                   `json:"active_stream"`
	EgressPolicyAlias  string                 `json:"egress_policy_alias"`
	ErrorCategory      ErrorCategory          `json:"error_category"`
	ProjectedMount     *ProjectedMountSummary `json:"projected_mount,omitempty"`
	Resources          *ResourceTelemetry     `json:"resources,omitempty"`
	ActiveExecJobs     int                    `json:"active_exec_jobs,omitempty"`
	ActiveLiveConns    int                    `json:"active_live_conns,omitempty"`
	ActiveGatewayConns int                    `json:"active_gateway_conns,omitempty"`
	ActiveRecordings   int                    `json:"active_recordings,omitempty"`
	ControlLease       *SlotControlLease      `json:"control_lease,omitempty"`
	CreatedAt          string                 `json:"created_at,omitempty"`
	UpdatedAt          string                 `json:"updated_at,omitempty"`
}

// WorkspaceDetail is the sanitized single-workspace detail wire DTO.
type WorkspaceDetail struct {
	WorkspaceSummary
	Slots            []SlotSummary          `json:"slots"`
	Storage          *StorageSummary        `json:"storage,omitempty"`
	Network          *NetworkSummary        `json:"network,omitempty"`
	ProjectedMount   *ProjectedMountSummary `json:"projected_mount,omitempty"`
	FileSecurity     *FileSecuritySummary   `json:"file_security,omitempty"`
	RecentExecJobs   []ExecJobSummary       `json:"recent_exec_jobs,omitempty"`
	ActiveGrants     int                    `json:"active_grants,omitempty"`
	ActiveLiveConns  int                    `json:"active_live_conns,omitempty"`
	ActiveRecordings int                    `json:"active_recordings,omitempty"`
}

// WorkspaceDetailResponse is the wire DTO for GET /api/v1/workspaces/{ref}.
type WorkspaceDetailResponse struct {
	Projection ProjectionMeta  `json:"projection"`
	Workspace  WorkspaceDetail `json:"workspace"`
}

// WorkspaceListResponse is the wire DTO for GET /api/v1/workspaces.
type WorkspaceListResponse struct {
	Projection   ProjectionMeta     `json:"projection"`
	Items        []WorkspaceSummary `json:"items"`
	NextCursor   string             `json:"next_cursor,omitempty"`
	TotalMatched int                `json:"total_matched"`
}

// WorkspaceFilter specifies validated query parameters for workspace listing.
type WorkspaceFilter struct {
	State            WorkspaceState
	IsolationProfile IsolationProfile
	RuntimeKind      RuntimeKind
	StorageBackend   StorageBackend
	ClusterAlias     string
	Capability       string
	Quarantined      *bool
	Anomaly          *bool
	Limit            int
	Cursor           string
}
