package product

import (
	"context"
	"time"
)

type PrimarySlotPolicy interface {
	AuthorizePrimarySlot(context.Context, SlotSpec) error
}

// PrimarySlotLifetimePolicy is an optional extension of PrimarySlotPolicy that
// validates requested workspace lifetime against Provider limits.
type PrimarySlotLifetimePolicy interface {
	AuthorizePrimarySlotWithLifetime(context.Context, SlotSpec, time.Duration) error
}

// IdempotencyLookupStore is an optional extension of WorkspaceCommandStore that
// resolves idempotent CreateWorkspace replays and conflicts before contacting
// external Provider discovery.
type IdempotencyLookupStore interface {
	LookupCreateWorkspaceIdempotency(context.Context, string, ActorRef, string, string, string, [32]byte) (CreateWorkspaceResult, bool, error)
}

type SetWorkspaceDesiredStateCommand struct {
	TenantID       string
	Actor          ActorRef
	Method         string
	Path           string
	IdempotencyKey string
	RequestDigest  [32]byte

	WorkspaceID string
	OperationID string
	EventID     string
	OutboxID    string
	AuditID     string

	ExpectedVersion int64
	DesiredState    string
	Reason          string
}

// WorkspaceLifecycleStore is an optional extension of WorkspaceCommandStore
// for workspace-level desired-state transitions such as termination.
type WorkspaceLifecycleStore interface {
	SetWorkspaceDesiredState(context.Context, SetWorkspaceDesiredStateCommand) (CreateWorkspaceResult, error)
}

type IDGenerator interface {
	NewID(prefix string) (string, error)
}

type CreateWorkspaceCommand struct {
	TenantID       string
	Actor          ActorRef
	Method         string
	Path           string
	IdempotencyKey string
	RequestDigest  [32]byte

	WorkspaceID string
	OperationID string
	EventID     string
	OutboxID    string

	DisplayName string
	Lifetime    time.Duration
	PrimarySlot SlotSpec
}

type WorkspaceCommandStore interface {
	CreateWorkspace(context.Context, CreateWorkspaceCommand) (CreateWorkspaceResult, error)
	ListWorkspaces(context.Context, string, ActorRef, string, int) ([]Workspace, string, error)
	GetWorkspace(context.Context, string, string) (Workspace, error)
	GetOperation(context.Context, string, string) (Operation, error)
}
