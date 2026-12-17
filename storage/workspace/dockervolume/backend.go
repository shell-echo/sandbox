// Package dockervolume implements the default Docker Named Volume workspace
// backend, preserving existing local development and pre-provisioned Docker
// volume plugin behavior with single-writer binding tracking.
package dockervolume

import (
	"context"
	"fmt"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/storage/workspace"
)

// Backend mounts named Docker volumes at /mnt/user-data.
type Backend struct {
	profileID string
}

// New returns a Docker Named Volume workspace backend.
func New() *Backend {
	return &Backend{
		profileID: workspace.DeriveStorageProfileID(workspace.BackendDockerVolume, "default"),
	}
}

func (b *Backend) Kind() workspace.BackendKind {
	return workspace.BackendDockerVolume
}

func (b *Backend) StorageProfileID() string {
	return b.profileID
}

func (b *Backend) PrepareMount(_ context.Context, binding workspace.Binding) (instance.WorkspaceMountPlan, error) {
	if err := instance.ValidateVolumeName(binding.VolumeName); err != nil {
		return instance.WorkspaceMountPlan{}, err
	}
	return instance.WorkspaceMountPlan{
		Kind:   instance.WorkspaceMountVolume,
		Source: binding.VolumeName,
		Target: instance.WorkspaceTargetPath,
		Labels: binding.RecoveryLabels(),
	}, nil
}

func (b *Backend) ValidateMountEvidence(_ context.Context, binding workspace.Binding, evidence instance.WorkspaceMountEvidence) error {
	if !evidence.Present {
		return fmt.Errorf("%w: expected docker volume mount at %s", instance.ErrOwnershipMismatch, instance.WorkspaceTargetPath)
	}
	if evidence.Kind != instance.WorkspaceMountVolume || evidence.Source != binding.VolumeName {
		return fmt.Errorf("%w: docker volume mount mismatch", instance.ErrOwnershipMismatch)
	}
	return nil
}

func (b *Backend) Hydrate(_ context.Context, _ *workspace.Binding, _ *workspace.WorkspaceRecord, _ workspace.HydrateHooks) error {
	return nil
}

func (b *Backend) Commit(_ context.Context, _ *workspace.Binding, record *workspace.WorkspaceRecord, _ workspace.CommitHooks) error {
	record.Initialized = true
	return nil
}

func (b *Backend) CleanupOnAbort(_ context.Context, _ workspace.Binding) error {
	return nil
}

func (b *Backend) CleanupAfterRemove(_ context.Context, _ workspace.Binding) error {
	// Named volumes persist across container removals.
	return nil
}

var _ workspace.Backend = (*Backend)(nil)
