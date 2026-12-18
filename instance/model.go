// Package instance defines runtime instances and their lifecycle independently
// of any concrete isolation backend.
package instance

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxNameLength       = 128
	MaxIDLength         = 128
	MaxFailureLength    = 4096
	DefaultMaxInstances = 1000
)

// ValidateID rejects identifiers that cannot safely cross repository, label,
// and runtime-name boundaries.
func ValidateID(id string) error {
	if id == "" || len(id) > MaxIDLength || id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("%w: ID must contain 1-%d safe characters", ErrInvalidSpec, MaxIDLength)
	}
	for _, char := range id {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return fmt.Errorf("%w: ID contains an unsupported character", ErrInvalidSpec)
	}
	return nil
}

// WorkloadType identifies the kind of remote workload hosted by an instance.
type WorkloadType string

const (
	WorkloadShell WorkloadType = "shell"
)

// Validate reports whether the workload type is supported by the core model.
func (w WorkloadType) Validate() error {
	switch w {
	case WorkloadShell:
		return nil
	default:
		return fmt.Errorf("%w: unsupported workload %q", ErrInvalidSpec, w)
	}
}

// State is the lifecycle state of a runtime instance.
type State string

const (
	StateCreating State = "creating"
	StateStopped  State = "stopped"
	StateStarting State = "starting"
	StateRunning  State = "running"
	StateStopping State = "stopping"
	StateRemoving State = "removing"
	StateFailed   State = "failed"
)

// CanTransition reports whether moving from the current state to next is a
// valid lifecycle transition.
func (s State) CanTransition(next State) bool {
	switch s {
	case StateCreating:
		return next == StateStopped || next == StateFailed
	case StateStopped:
		return next == StateStarting || next == StateRemoving
	case StateStarting:
		return next == StateRunning || next == StateStopped || next == StateFailed
	case StateRunning:
		return next == StateStopping || next == StateFailed
	case StateStopping:
		return next == StateStopped || next == StateRunning || next == StateFailed
	case StateFailed:
		return next == StateStarting || next == StateRemoving
	default:
		return false
	}
}

// Instance is a runtime environment managed by a Driver.
type Instance struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Workload  WorkloadType `json:"workload"`
	State     State        `json:"state"`
	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
	Failure   string       `json:"failure,omitempty"`
}

// Spec contains the backend-independent inputs used to create an instance.
type Spec struct {
	Name            string       `json:"name"`
	Workload        WorkloadType `json:"workload"`
	WorkspaceVolume string       `json:"workspace_volume,omitempty"`
}

// Validate checks the backend-independent instance creation rules.
func (s Spec) Validate() error {
	trimmed := strings.TrimSpace(s.Name)
	if trimmed == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidSpec)
	}
	if trimmed != s.Name {
		return fmt.Errorf("%w: name must not have surrounding whitespace", ErrInvalidSpec)
	}
	if utf8.RuneCountInString(s.Name) > MaxNameLength {
		return fmt.Errorf("%w: name must not exceed %d characters", ErrInvalidSpec, MaxNameLength)
	}
	if err := s.Workload.Validate(); err != nil {
		return err
	}
	if s.WorkspaceVolume != "" {
		if err := ValidateVolumeName(s.WorkspaceVolume); err != nil {
			return err
		}
		if strings.HasPrefix(strings.ToLower(s.WorkspaceVolume), "sbx-ws-") {
			return fmt.Errorf("%w: workspace_volume prefix \"sbx-ws-\" is reserved for composable workspaces", ErrInvalidSpec)
		}
	}
	return nil
}

// ValidateVolumeName checks an optional named shared workspace volume mounted
// at /mnt/user-data inside the sandbox.
func ValidateVolumeName(name string) error {
	if len(name) == 0 || len(name) > 64 || strings.Contains(name, "..") {
		return fmt.Errorf("%w: workspace_volume must be 1-64 safe characters", ErrInvalidSpec)
	}
	for _, c := range name {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return fmt.Errorf("%w: workspace_volume contains unsupported character", ErrInvalidSpec)
	}
	return nil
}

var (
	ErrInvalidSpec        = errors.New("invalid instance spec")
	ErrNotFound           = errors.New("instance not found")
	ErrAlreadyExists      = errors.New("instance already exists")
	ErrInvalidTransition  = errors.New("invalid instance state transition")
	ErrLimitExceeded      = errors.New("instance limit exceeded")
	ErrInvalidRuntime     = errors.New("invalid runtime state")
	ErrOwnershipMismatch  = errors.New("runtime resource is owned by another controller or namespace")
	ErrWorkspaceBusy      = errors.New("workspace is already attached to another instance")
	ErrWorkspaceProtected = errors.New("workspace has uncommitted or protected state")
)
