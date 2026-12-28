package product

import (
	"errors"
	"regexp"
	"time"
	"unicode/utf8"
)

const (
	PrimarySlotKey              = "primary-code"
	PrimaryCodingRuntimeProfile = "sandbox-coding-shell-v1"
	BrowserSlotProfile          = "sandbox-browser-v1"
	BrowserSlotKind             = "browser"
	BrowserCapabilityID         = "sandbox.browser"
	BrowserCapabilityVersion    = "1.0.0"
	BrowserCapabilityProfile    = "browser-v1"
	DesktopSlotProfile          = "sandbox-desktop-v1"
	DesktopSlotKind             = "desktop"
	DesktopCapabilityID         = "sandbox.desktop"
	DesktopCapabilityVersion    = "1.0.0"
	DesktopCapabilityProfile    = "desktop-v1"

	SessionKindTerminal          = "terminal"
	SessionKindBrowserAutomation = "browser_automation"
	SessionKindBrowserLive       = "browser_live"
	SessionKindDesktop           = "desktop"

	SessionProfileTerminal          = "product-terminal.v1"
	SessionProfileBrowserAutomation = "product-browser-automation.v1"
	SessionProfileBrowserLive       = "product-browser-live.v1"
	SessionProfileDesktop           = "product-desktop.v1"

	GrantAccessView    = "view"
	GrantAccessControl = "control"

	SessionStateRequested    = "requested"
	SessionStateProvisioning = "provisioning"
	SessionStateReady        = "ready"
	SessionStateActive       = "active"
	SessionStateDraining     = "draining"
	SessionStateClosed       = "closed"
	SessionStateExpired      = "expired"
	SessionStateFailed       = "failed"

	CreateWorkspaceMethod          = "POST"
	CreateWorkspacePath            = "/api/v1/workspaces"
	SetWorkspaceDesiredStateMethod = "POST"
)

var (
	ErrInvalid                    = errors.New("invalid product request")
	ErrCapabilityUnsupported      = errors.New("product capability is unsupported")
	ErrIdempotencyConflict        = errors.New("product idempotency conflict")
	ErrStoreUnavailable           = errors.New("product store is unavailable")
	ErrStoreOutcomeUnknown        = errors.New("product store outcome is unknown")
	ErrGuestConnectedBusy         = errors.New("product Guest connection is still locally owned")
	ErrNotFound                   = errors.New("product resource not found")
	ErrForbidden                  = errors.New("product action is forbidden")
	ErrVersionConflict            = errors.New("product version conflict")
	ErrControlConflict            = errors.New("product control conflict")
	ErrControlStale               = errors.New("product control authority is stale")
	ErrQuotaExceeded              = errors.New("product quota exceeded")
	ErrCursorExpired              = errors.New("product cursor has expired")
	ErrWorkspaceStateConflict     = errors.New("product workspace state conflict")
	ErrProviderNotFound           = errors.New("provider resource not found")
	ErrProviderGenerationConflict = errors.New("provider generation conflict")
	ErrProviderFencingConflict    = errors.New("provider fencing token conflict")

	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
	versionPattern    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

type ActorType string

const (
	ActorHuman   ActorType = "human"
	ActorAgent   ActorType = "agent"
	ActorService ActorType = "service"
)

type ActorRef struct {
	Type ActorType
	ID   string
}

func (a ActorRef) Validate() error {
	if a.Type != ActorHuman && a.Type != ActorAgent && a.Type != ActorService {
		return ErrInvalid
	}
	if !validIdentifier(a.ID) {
		return ErrInvalid
	}
	return nil
}

type CapabilityRequirement struct {
	CapabilityID string `json:"capability_id"`
	Version      string `json:"version"`
	ProfileID    string `json:"profile_id"`
}

func (r CapabilityRequirement) validate() error {
	if !validIdentifier(r.CapabilityID) || !versionPattern.MatchString(r.Version) ||
		len(r.Version) > 32 || !validIdentifier(r.ProfileID) {
		return ErrInvalid
	}
	return nil
}

type SlotSpec struct {
	SlotKey              string                  `json:"slot_key"`
	Kind                 string                  `json:"kind"`
	ProfileID            string                  `json:"profile_id"`
	RequiredCapabilities []CapabilityRequirement `json:"required_capabilities"`
	DesiredState         string                  `json:"desired_state"`
}

func (s SlotSpec) validatePrimary() error {
	if s.SlotKey != PrimarySlotKey || s.Kind != "code" || s.DesiredState != "ready" ||
		!validIdentifier(s.ProfileID) || len(s.RequiredCapabilities) < 1 || len(s.RequiredCapabilities) > 32 {
		return ErrInvalid
	}
	for _, capability := range s.RequiredCapabilities {
		if err := capability.validate(); err != nil {
			return err
		}
	}
	return nil
}

type CreateWorkspaceRequest struct {
	DisplayName     string
	LifetimeSeconds int64
	PrimarySlot     SlotSpec
}

func (r CreateWorkspaceRequest) validate() error {
	if !utf8.ValidString(r.DisplayName) || utf8.RuneCountInString(r.DisplayName) < 1 ||
		utf8.RuneCountInString(r.DisplayName) > 128 || r.LifetimeSeconds < 60 ||
		r.LifetimeSeconds > 604800 {
		return ErrInvalid
	}
	return r.PrimarySlot.validatePrimary()
}

type SetWorkspaceDesiredStateRequest struct {
	ExpectedVersion int64
	DesiredState    string
	Reason          string
}

func (r SetWorkspaceDesiredStateRequest) validate() error {
	if r.ExpectedVersion < 1 || r.DesiredState != "terminated" ||
		!utf8.ValidString(r.Reason) || utf8.RuneCountInString(r.Reason) < 1 ||
		utf8.RuneCountInString(r.Reason) > 256 || len(stringsTrimSpace(r.Reason)) == 0 {
		return ErrInvalid
	}
	return nil
}

func stringsTrimSpace(value string) string {
	start := 0
	for start < len(value) && (value[start] == ' ' || value[start] == '\t' || value[start] == '\n' || value[start] == '\r') {
		start++
	}
	end := len(value)
	for end > start && (value[end-1] == ' ' || value[end-1] == '\t' || value[end-1] == '\n' || value[end-1] == '\r') {
		end--
	}
	return value[start:end]
}

type Operation struct {
	ID                   string
	Type                 string
	WorkspaceID          string
	SlotKey              string
	SessionID            string
	AgentRunID           string
	SubmittedBy          ActorRef
	State                string
	ReconciliationStatus string
	Version              int64
	AcceptedAt           time.Time
	UpdatedAt            time.Time
}

type RuntimeSession struct {
	ID                   string
	WorkspaceID          string
	SlotKey              string
	Kind                 string
	ProtocolProfile      string
	State                string
	RequiresControlLease bool
	RecordingPolicy      string
	Version              int64
	ExpiresAt            time.Time
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

type CreateSessionRequest struct {
	ExpectedWorkspaceVersion       int64
	SlotKey, Kind, ProtocolProfile string
	ExpiresInSeconds               int64
	RecordingPolicy                string
}
type CloseSessionRequest struct {
	ExpectedVersion int64
	Reason          string
}

type WorkspaceSlot struct {
	SlotKey              string
	Kind                 string
	ProfileID            string
	RequiredCapabilities []CapabilityRequirement
	DesiredState         string
	ObservedState        string
	Generation           int64
	ObservedGeneration   int64
	Version              int64
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

type Workspace struct {
	ID             string
	TenantID       string
	Owner          ActorRef
	DisplayName    string
	PrimarySlotKey string
	DesiredState   string
	ObservedState  string
	Version        int64
	LeaseExpiresAt time.Time
	Slots          []WorkspaceSlot
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type CreateWorkspaceResult struct {
	Operation Operation
	Replay    bool
}

type ControlScope struct {
	Type string
	ID   string
}

func (s ControlScope) Validate(workspaceID string) error {
	if (s.Type != "workspace" && s.Type != "session") || !validIdentifier(s.ID) {
		return ErrInvalid
	}
	if s.Type == "workspace" && s.ID != workspaceID {
		return ErrInvalid
	}
	return nil
}

type ControlLease struct {
	ID          string
	WorkspaceID string
	Scope       ControlScope
	Controller  ActorRef
	Fence       int64
	IssuedAt    time.Time
	ExpiresAt   time.Time
}

type AcquireControlLeaseRequest struct {
	ExpectedWorkspaceVersion int64
	Scope                    ControlScope
	DurationSeconds          int64
}
type RenewControlLeaseRequest struct {
	Fence           int64
	DurationSeconds int64
}

func validIdentifier(value string) bool {
	return utf8.ValidString(value) && identifierPattern.MatchString(value)
}
