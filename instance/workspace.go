package instance

import "context"

// WorkspaceTargetPath is the fixed mount destination inside Local sandbox containers.
const WorkspaceTargetPath = "/mnt/user-data"

// WorkspaceMountKind classifies how a workspace is attached to a container.
type WorkspaceMountKind string

const (
	WorkspaceMountVolume WorkspaceMountKind = "volume"
	WorkspaceMountBind   WorkspaceMountKind = "bind"
)

// RuntimePresence distinguishes an absent container from one present under this
// controller or one owned by a foreign controller/namespace.
type RuntimePresence string

const (
	RuntimeAbsent       RuntimePresence = "absent"
	RuntimePresent      RuntimePresence = "present"
	RuntimeForeignOwner RuntimePresence = "foreign_owner"
)

// WorkspaceMountPlan is the server-authoritative mount instruction passed from
// WorkspaceCoordinator to a WorkspaceMountDriver. Callers never construct this
// type directly from API input.
type WorkspaceMountPlan struct {
	Kind     WorkspaceMountKind
	Source   string
	Target   string
	ReadOnly bool
	// Labels carries non-sensitive recovery clues (such as binding ID, backend
	// kind, workspace key hash, generation, and format version). Host paths,
	// S3 endpoints, and credentials must never be placed in Labels.
	Labels map[string]string
}

// WorkspaceMountEvidence captures the runtime's observed mount configuration
// and workspace recovery labels for an existing container.
type WorkspaceMountEvidence struct {
	Present              bool
	Kind                 WorkspaceMountKind
	Source               string
	Target               string
	ReadWrite            bool
	ExtraWorkspaceMounts int
	Labels               map[string]string
}

// WorkspaceMountDriver is a focused optional capability interface implemented
// by runtime drivers that support server-planned workspace mounts and mount
// evidence inspection.
type WorkspaceMountDriver interface {
	CreateWithWorkspace(ctx context.Context, id string, spec Spec, mount WorkspaceMountPlan) error
	InspectWorkspaceMount(ctx context.Context, id string) (WorkspaceMountEvidence, error)
}

// WorkspaceCoordinator orchestrates Local workspace persistence independently
// of runtime container drivers. Service owns lifecycle transitions and invokes
// these hooks so runtime stop/remove can never silently discard uncommitted
// workspace data.
type WorkspaceCoordinator interface {
	PrepareCreate(ctx context.Context, instanceID string, spec Spec) (*WorkspaceMountPlan, error)
	AbortCreate(ctx context.Context, instanceID string) error
	PrepareStart(ctx context.Context, instanceID string, evidence WorkspaceMountEvidence) error
	ConfirmStart(ctx context.Context, instanceID string, started bool, startErr error) error
	CommitOnStop(ctx context.Context, instanceID string, evidence WorkspaceMountEvidence, wasRunningBeforeStop bool) error
	BeforeRemove(ctx context.Context, instanceID string, presence RuntimePresence, runtimeState RuntimeState, evidence WorkspaceMountEvidence) error
	AfterRemove(ctx context.Context, instanceID string) error
	ReconcileInstance(ctx context.Context, instanceID string, presence RuntimePresence, runtimeState RuntimeState, evidence WorkspaceMountEvidence) error
	CheckOrphanBindings(ctx context.Context, knownInstanceIDs map[string]struct{}) error
}
