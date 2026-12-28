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
// configured runtime driver and OCI runtime without guessing.
func NormalizeIsolationProfile(driver, ociRuntime string) IsolationProfile {
	if !strings.EqualFold(strings.TrimSpace(driver), "docker") {
		return IsolationUnknown
	}
	switch strings.ToLower(strings.TrimSpace(ociRuntime)) {
	case "", "runc":
		return IsolationStandard
	case "runsc":
		return IsolationHardened
	case "kata", "kata-runtime", "kata-qemu", "kata-clh", "kata-fc":
		return IsolationMicroVM
	default:
		// Includes sysbox-runc and any unrecognized runtime until explicitly qualified.
		return IsolationUnknown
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
	case "coding", "coding-dev":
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

// RawSlot is the internal, unsanitized read-only slot record returned by an
// InventorySource before redaction and normalization.
type RawSlot struct {
	SlotID              string
	SlotHandle          string // optional stable peer/source handle for remote routing (defaults to SlotID)
	CapabilityID        string
	SlotGeneration      uint64
	AccessMode          string
	State               string
	WarmHit             bool
	MemoryLimitBytes    int64
	EgressPolicyRef     string
	LastErrorCode       string
	CreatedAt           time.Time
	UpdatedAt           time.Time
	LastActivity        time.Time
	LastActivityUnknown bool
	Pinned              bool
	ActiveStream        bool
}

// RawWorkspace is the internal, unsanitized read-only workspace record returned
// by an InventorySource before redaction and normalization.
type RawWorkspace struct {
	WorkspaceID      string
	WorkspaceHandle  string // optional stable peer/source handle for remote routing (defaults to WorkspaceID)
	TenantID         string
	Generation       uint64
	State            string
	IsolationProfile IsolationProfile
	NetworkPolicyRef string
	WorkspaceKeyHash string // internal correlation only; never serialized
	Quarantined      bool   // optional pre-classified quarantine state from a sanitized peer
	CreatedAt        time.Time
	UpdatedAt        time.Time
	Slots            []RawSlot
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
	ObservedAt  time.Time
	SourceEpoch string // optional incarnation/epoch identifier invalidated on peer restart/key rotation
	Degraded    bool
	Workspaces  []RawWorkspace
	Quarantined []RawQuarantinedSlot
	WarmPool    WarmPoolSnapshot
	Quota       QuotaSummary
	Hibernation HibernationSummary
	Erasure     ErasureSummary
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

// OverviewResponse is the sanitized wire DTO for GET /api/v1/overview.
type OverviewResponse struct {
	Projection            ProjectionMeta      `json:"projection"`
	WorkspacesTotal       int                 `json:"workspaces_total"`
	WorkspacesByState     map[string]int      `json:"workspaces_by_state"`
	WorkspacesByIsolation map[string]int      `json:"workspaces_by_isolation"`
	WorkspacesByHealth    map[string]int      `json:"workspaces_by_health"`
	AnomalyWorkspaces     int                 `json:"anomaly_workspaces"`
	SlotsTotal            int                 `json:"slots_total"`
	SlotsByState          map[string]int      `json:"slots_by_state"`
	SlotsByCapability     map[string]int      `json:"slots_by_capability"`
	QuarantinedSlots      int                 `json:"quarantined_slots"`
	QuarantinedRunning    int                 `json:"quarantined_running"`
	WarmPool              WarmPoolSummary     `json:"warm_pool"`
	Quota                 *QuotaSummary       `json:"quota,omitempty"`
	Hibernation           *HibernationSummary `json:"hibernation,omitempty"`
	Erasure               *ErasureSummary     `json:"erasure,omitempty"`
}

// WorkspaceSummary is the sanitized wire DTO for workspace list items.
type WorkspaceSummary struct {
	ResourceRef           string           `json:"resource_ref"`
	ClusterAlias          string           `json:"cluster_alias,omitempty"`
	TenantAlias           string           `json:"tenant_alias"`
	WorkspaceGeneration   uint64           `json:"workspace_generation"`
	Revision              uint64           `json:"revision"`
	State                 WorkspaceState   `json:"state"`
	IsolationProfile      IsolationProfile `json:"isolation_profile"`
	HealthStatus          HealthStatus     `json:"health_status"`
	EgressPolicyAlias     string           `json:"egress_policy_alias"`
	Capabilities          []string         `json:"capabilities"`
	SlotCount             int              `json:"slot_count"`
	ReadySlotCount        int              `json:"ready_slot_count"`
	Anomaly               bool             `json:"anomaly"`
	Quarantined           bool             `json:"quarantined"`
	MaxIdleSeconds        int64            `json:"max_idle_seconds"`
	TotalMemoryLimitBytes int64            `json:"total_memory_limit_bytes"`
	CreatedAt             string           `json:"created_at,omitempty"`
	UpdatedAt             string           `json:"updated_at,omitempty"`
}

// SlotSummary is the sanitized wire DTO for a slot inside workspace detail.
type SlotSummary struct {
	SlotRef           string        `json:"slot_ref"`
	CapabilityType    string        `json:"capability_type"`
	SlotGeneration    uint64        `json:"slot_generation"`
	State             SlotState     `json:"state"`
	AccessMode        AccessMode    `json:"access_mode"`
	IdleSeconds       int64         `json:"idle_seconds"`
	MemoryLimitBytes  int64         `json:"memory_limit_bytes"`
	WarmHit           bool          `json:"warm_hit"`
	Pinned            bool          `json:"pinned"`
	ActiveStream      bool          `json:"active_stream"`
	EgressPolicyAlias string        `json:"egress_policy_alias"`
	ErrorCategory     ErrorCategory `json:"error_category"`
	CreatedAt         string        `json:"created_at,omitempty"`
	UpdatedAt         string        `json:"updated_at,omitempty"`
}

// WorkspaceDetail is the sanitized single-workspace detail wire DTO.
type WorkspaceDetail struct {
	WorkspaceSummary
	Slots []SlotSummary `json:"slots"`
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
	ClusterAlias     string
	Capability       string
	Quarantined      *bool
	Anomaly          *bool
	Limit            int
	Cursor           string
}
