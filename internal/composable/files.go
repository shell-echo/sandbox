package composable

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable/planner"
)

// SlotFileTransferDriver is a focused optional capability interface
// implemented by runtime drivers that support native binary file and
// tar-archive transfer inside running composable capability slots.
type SlotFileTransferDriver interface {
	ReadSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error)
	WriteSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error)
	DeleteSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error)
	ExtractSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error)
	PackSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error)
}

// WithSlotFileTransfer enables native binary file and tar-archive transfer
// routes on composable Workspaces.
func WithSlotFileTransfer(ft SlotFileTransferDriver) ManagerOption {
	return func(m *Manager) {
		if ft != nil {
			m.slotFiles = ft
		}
	}
}

// WithProjectedMountPath configures the single allowed container projected
// mount root (/mnt/<name>, default /mnt/projected) for composable file transfer
// and observation routes.
func WithProjectedMountPath(mountPath string) ManagerOption {
	return func(m *Manager) {
		if norm, err := instance.ValidateProjectedMountPath(mountPath); err == nil {
			m.projectedMountPath = norm
		}
	}
}

// ProjectedMountPath returns the normalized container projected mount root
// configured on this Manager (default instance.DefaultProjectedTargetPath).
func (m *Manager) ProjectedMountPath() string {
	if m == nil || m.projectedMountPath == "" {
		return instance.DefaultProjectedTargetPath
	}
	return m.projectedMountPath
}

// WorkspaceFileReadResult wraps a single-file read from a composable Workspace.
type WorkspaceFileReadResult struct {
	WorkspaceID         string     `json:"workspace_id"`
	WorkspaceGeneration uint64     `json:"workspace_generation"`
	Capability          Capability `json:"capability"`
	ProvidedBy          Capability `json:"provided_by"`
	SlotID              string     `json:"slot_id"`
	Path                string     `json:"path"`
	SizeBytes           int64      `json:"size_bytes"`
	SHA256              string     `json:"sha256"`
}

// WorkspaceFileWriteResult wraps a single-file write into a composable Workspace.
type WorkspaceFileWriteResult struct {
	WorkspaceID         string `json:"workspace_id"`
	WorkspaceGeneration uint64 `json:"workspace_generation"`
	Path                string `json:"path"`
	SizeBytes           int64  `json:"size_bytes"`
	SHA256              string `json:"sha256"`
	Appended            bool   `json:"appended"`
}

// WorkspaceFileDeleteResult wraps a single-file deletion inside a composable Workspace.
type WorkspaceFileDeleteResult struct {
	WorkspaceID         string `json:"workspace_id"`
	WorkspaceGeneration uint64 `json:"workspace_generation"`
	Path                string `json:"path"`
	Deleted             bool   `json:"deleted"`
}

// WorkspaceArchiveExtractResult wraps an archive extraction inside a composable Workspace.
type WorkspaceArchiveExtractResult struct {
	WorkspaceID         string   `json:"workspace_id"`
	WorkspaceGeneration uint64   `json:"workspace_generation"`
	Dest                string   `json:"dest"`
	FilesExtracted      int      `json:"files_extracted"`
	BytesExtracted      int64    `json:"bytes_extracted"`
	Replaced            []string `json:"replaced"`
}

// WorkspaceArchivePackResult wraps an archive pack read from a composable Workspace.
type WorkspaceArchivePackResult struct {
	WorkspaceID         string `json:"workspace_id"`
	WorkspaceGeneration uint64 `json:"workspace_generation"`
	Path                string `json:"path"`
	FilesPacked         int    `json:"files_packed"`
	BytesPacked         int64  `json:"bytes_packed"`
}

func (m *Manager) preflightWorkspaceFileOp(
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	purpose string,
) (Capability, error) {
	if err := m.checkRecovered(); err != nil {
		return "", err
	}
	targetCap := capability
	if strings.TrimSpace(string(targetCap)) == "" {
		targetCap = CapabilityCoding
	}
	if err := targetCap.Validate(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	reg := m.Registry()
	targetSpec, err := reg.GetEnabled(string(targetCap))
	if err != nil {
		return "", err
	}
	if err := validateExecControlSpec(targetSpec, purpose); err != nil {
		return "", err
	}
	ws, exists, err := m.store.GetWorkspaceForTenantIfHealthy(tenantID, workspaceID)
	if err != nil {
		return "", err
	}
	if !exists || (tenantID != "" && ws.TenantID != tenantID) {
		return "", ErrWorkspaceMissing
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return "", ErrStaleGeneration
	}
	if ws.State != WorkspaceReady {
		return "", fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}
	return targetCap, nil
}

func (m *Manager) resolveReadySlotWithoutAttach(
	tenantID, workspaceID string,
	expectedWSGen uint64,
	targetCap Capability,
	purpose string,
) (EnsureCapabilityResult, error) {
	if err := m.checkRecovered(); err != nil {
		return EnsureCapabilityResult{}, err
	}
	reg := m.Registry()
	targetSpec, err := reg.GetEnabled(string(targetCap))
	if err != nil {
		return EnsureCapabilityResult{}, err
	}
	if err := validateExecControlSpec(targetSpec, purpose); err != nil {
		return EnsureCapabilityResult{}, err
	}
	ws, exists, err := m.store.GetWorkspaceForTenantIfHealthy(tenantID, workspaceID)
	if err != nil {
		return EnsureCapabilityResult{}, err
	}
	if !exists || (tenantID != "" && ws.TenantID != tenantID) {
		return EnsureCapabilityResult{}, ErrWorkspaceMissing
	}
	if expectedWSGen != 0 && ws.Generation != expectedWSGen {
		return EnsureCapabilityResult{}, ErrStaleGeneration
	}
	if ws.State != WorkspaceReady {
		return EnsureCapabilityResult{}, fmt.Errorf("%w: workspace %q is %s", ErrWorkspaceBusy, workspaceID, ws.State)
	}

	readyCandidates := make([]planner.ReadySlotCandidate, 0, len(ws.Slots))
	for _, candidate := range ws.Slots {
		if candidate == nil || candidate.State != SlotReady {
			continue
		}
		spec, enabledErr := reg.GetEnabled(candidate.CapabilityID)
		mode := candidate.EffectiveAccessMode()
		readyCandidates = append(readyCandidates, planner.ReadySlotCandidate{
			CapabilityID:      candidate.CapabilityID,
			AccessMode:        string(mode),
			CompositeProvides: spec.CompositeProvides,
			Enabled:           enabledErr == nil && spec.SupportsAccessMode(mode),
		})
	}
	plan, planErr := planner.PlanActivation(planner.ActivationInput{
		RequestedCapability: string(targetCap),
		RequestedAccessMode: string(AccessModeControl),
		ReadySlots:          readyCandidates,
	})
	if planErr != nil {
		if errors.Is(planErr, planner.ErrAccessModeConflict) {
			return EnsureCapabilityResult{}, fmt.Errorf("%w: %v", ErrWorkspaceBusy, planErr)
		}
		if errors.Is(planErr, planner.ErrAmbiguousProvider) {
			return EnsureCapabilityResult{}, fmt.Errorf("%w: %v", ErrAmbiguousProvider, planErr)
		}
		return EnsureCapabilityResult{}, planErr
	}
	if !plan.Reused {
		return EnsureCapabilityResult{}, ErrSlotMissing
	}
	providerCap := Capability(plan.ProvidedBy)
	providerSlot := ws.Slots[plan.ProvidedBy]
	if providerSlot == nil {
		return EnsureCapabilityResult{}, ErrSlotMissing
	}
	if plan.Kind == planner.ActivateReuse && !targetSpec.SupportsAccessMode(providerSlot.EffectiveAccessMode()) {
		return EnsureCapabilityResult{}, fmt.Errorf(
			"%w: slot %q is attached in access_mode=%s which is no longer supported; detach before reusing",
			ErrWorkspaceBusy, targetSpec.ID, providerSlot.EffectiveAccessMode(),
		)
	}
	return EnsureCapabilityResult{
		TenantID:            ws.TenantID,
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		RequestedCapability: targetCap,
		ProvidedBy:          providerCap,
		Reused:              true,
		Slot:                slotFromPersisted(providerSlot),
	}, nil
}

func (m *Manager) resolveAndPinSlotForFileOp(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	purpose string,
	allowAttach bool,
) (EnsureCapabilityResult, Capability, func(), error) {
	if m.slotFiles == nil {
		return EnsureCapabilityResult{}, "", nil, instance.ErrFileTransferUnsupported
	}
	targetCap := capability
	if strings.TrimSpace(string(targetCap)) == "" {
		targetCap = CapabilityCoding
	}
	if err := targetCap.Validate(); err != nil {
		return EnsureCapabilityResult{}, "", nil, fmt.Errorf("%w: %v", ErrInvalidWorkspace, err)
	}
	// Pre-check exec/file eligibility BEFORE EnsureCapabilityForTenant so
	// non-exec capabilities (browser/desktop/vscode) never spawn leaked slots.
	reg := m.Registry()
	targetSpec, err := reg.GetEnabled(string(targetCap))
	if err != nil {
		return EnsureCapabilityResult{}, "", nil, err
	}
	if err := validateExecControlSpec(targetSpec, purpose); err != nil {
		return EnsureCapabilityResult{}, "", nil, err
	}

	var ensured EnsureCapabilityResult
	if allowAttach {
		ensured, err = m.EnsureCapabilityForTenant(ctx, tenantID, workspaceID, expectedWSGen, targetCap, AccessModeControl)
	} else {
		// Read-only routes (composable:read) MUST NEVER cold-attach or spawn new
		// slot containers; resolve only already-ready direct/composite slots.
		ensured, err = m.resolveReadySlotWithoutAttach(tenantID, workspaceID, expectedWSGen, targetCap, purpose)
	}
	if err != nil {
		return EnsureCapabilityResult{}, "", nil, err
	}
	providerSpec, err := m.Registry().GetEnabled(string(ensured.ProvidedBy))
	if err != nil {
		return EnsureCapabilityResult{}, "", nil, err
	}
	if err := validateExecControlSpec(providerSpec, purpose); err != nil {
		return EnsureCapabilityResult{}, "", nil, err
	}

	unpin, ok := m.tryPinSlotForGen(ctx, ensured.Slot.SlotID, ensured.Slot.SlotGeneration, "")
	if !ok {
		return EnsureCapabilityResult{}, "", nil, ErrSlotMissing
	}
	if !m.isSlotReadyInStore(ensured.TenantID, ensured.WorkspaceID, ensured.WorkspaceGeneration, ensured.ProvidedBy, ensured.Slot.SlotID, ensured.Slot.SlotGeneration) {
		unpin()
		return EnsureCapabilityResult{}, "", nil, ErrSlotMissing
	}
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)
	return ensured, targetCap, unpin, nil
}

func fileTargetRoot(rawPath, projectedRoot string) string {
	clean := strings.TrimSpace(rawPath)
	if instance.IsProjectedTargetPath(clean, projectedRoot) {
		return "projected"
	}
	if clean == instance.WorkspaceTargetPath || strings.HasPrefix(clean, instance.WorkspaceTargetPath+"/") {
		return "workspace"
	}
	return "other"
}

// ReadWorkspaceFileForTenant streams a single regular file from a tenant's
// Workspace into dst via an already-ready exec-capable slot container.
func (m *Manager) ReadWorkspaceFileForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	req instance.FileReadRequest,
	dst io.Writer,
) (WorkspaceFileReadResult, error) {
	if m.slotFiles == nil {
		return WorkspaceFileReadResult{}, instance.ErrFileTransferUnsupported
	}
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = m.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		m.RecordWorkspaceFileOp(tenantID, workspaceID, "read", fileTargetRoot(req.Path, req.ProjectedRoot), 0, 0, err)
		return WorkspaceFileReadResult{}, err
	}
	ensured, targetCap, unpin, err := m.resolveAndPinSlotForFileOp(ctx, tenantID, workspaceID, expectedWSGen, capability, "file transfer", false)
	if err != nil {
		return WorkspaceFileReadResult{}, err
	}
	defer unpin()

	root := fileTargetRoot(normReq.Path, normReq.ProjectedRoot)
	res, err := m.slotFiles.ReadSlotFile(ctx, ensured.Slot.SlotID, ensured.Slot.ResourceKind, normReq, dst)
	if err != nil {
		m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "read", root, 0, 0, err)
		return WorkspaceFileReadResult{}, err
	}
	m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "read", root, 0, res.SizeBytes, nil)
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)
	return WorkspaceFileReadResult{
		WorkspaceID:         ensured.WorkspaceID,
		WorkspaceGeneration: ensured.WorkspaceGeneration,
		Capability:          targetCap,
		ProvidedBy:          ensured.ProvidedBy,
		SlotID:              ensured.Slot.SlotID,
		Path:                res.Path,
		SizeBytes:           res.SizeBytes,
		SHA256:              res.SHA256,
	}, nil
}

// WriteWorkspaceFileForTenant pre-checks workspace/tenant/generation/capability
// eligibility, spools src to a bounded private temp file BEFORE mutating any
// slot, then atomically writes the regular file inside the tenant's Workspace.
func (m *Manager) WriteWorkspaceFileForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	req instance.FileWriteRequest,
	src io.Reader,
) (WorkspaceFileWriteResult, error) {
	if m.slotFiles == nil {
		return WorkspaceFileWriteResult{}, instance.ErrFileTransferUnsupported
	}
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = m.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		m.RecordWorkspaceFileOp(tenantID, workspaceID, "write", fileTargetRoot(req.Path, req.ProjectedRoot), 0, 0, err)
		return WorkspaceFileWriteResult{}, err
	}
	root := fileTargetRoot(normReq.Path, normReq.ProjectedRoot)
	projected := instance.IsProjectedTargetPath(normReq.Path, normReq.ProjectedRoot)
	if _, err := m.preflightWorkspaceFileOp(tenantID, workspaceID, expectedWSGen, capability, "file transfer"); err != nil {
		return WorkspaceFileWriteResult{}, err
	}
	spooled, err := instance.SpoolBoundedPayload(src, instance.MaxFileTransferBytes)
	if err != nil {
		if projected {
			m.RecordWorkspaceProjectedSync(tenantID, workspaceID, false, 0, err)
		} else {
			m.RecordWorkspaceFileOp(tenantID, workspaceID, "write", root, 0, 0, err)
		}
		return WorkspaceFileWriteResult{}, err
	}
	defer spooled.Close()

	ensured, _, unpin, err := m.resolveAndPinSlotForFileOp(ctx, tenantID, workspaceID, expectedWSGen, capability, "file transfer", true)
	if err != nil {
		return WorkspaceFileWriteResult{}, err
	}
	defer unpin()

	normReq.Size = spooled.Size
	res, err := m.slotFiles.WriteSlotFile(ctx, ensured.Slot.SlotID, ensured.Slot.ResourceKind, normReq, spooled.File)
	if err != nil {
		if projected {
			m.RecordWorkspaceProjectedSync(ensured.TenantID, ensured.WorkspaceID, false, 0, err)
		} else {
			m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "write", root, 0, 0, err)
		}
		return WorkspaceFileWriteResult{}, err
	}
	m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "write", root, spooled.Size, 0, nil)
	if projected {
		m.RecordWorkspaceProjectedSync(ensured.TenantID, ensured.WorkspaceID, false, -1, nil)
	}
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)
	shaHex := res.SHA256
	if shaHex == "" {
		shaHex = spooled.SHA256
	}
	return WorkspaceFileWriteResult{
		WorkspaceID:         ensured.WorkspaceID,
		WorkspaceGeneration: ensured.WorkspaceGeneration,
		Path:                normReq.Path,
		SizeBytes:           spooled.Size,
		SHA256:              shaHex,
		Appended:            normReq.Append,
	}, nil
}

// DeleteWorkspaceFileForTenant deletes a single regular file inside a tenant's
// Workspace (rejecting directories and symlinks).
func (m *Manager) DeleteWorkspaceFileForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	req instance.FileDeleteRequest,
) (WorkspaceFileDeleteResult, error) {
	if m.slotFiles == nil {
		return WorkspaceFileDeleteResult{}, instance.ErrFileTransferUnsupported
	}
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = m.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		m.RecordWorkspaceFileOp(tenantID, workspaceID, "delete", fileTargetRoot(req.Path, req.ProjectedRoot), 0, 0, err)
		return WorkspaceFileDeleteResult{}, err
	}
	root := fileTargetRoot(normReq.Path, normReq.ProjectedRoot)
	projected := instance.IsProjectedTargetPath(normReq.Path, normReq.ProjectedRoot)
	ensured, _, unpin, err := m.resolveAndPinSlotForFileOp(ctx, tenantID, workspaceID, expectedWSGen, capability, "file transfer", true)
	if err != nil {
		return WorkspaceFileDeleteResult{}, err
	}
	defer unpin()

	res, err := m.slotFiles.DeleteSlotFile(ctx, ensured.Slot.SlotID, ensured.Slot.ResourceKind, normReq)
	if err != nil {
		if projected {
			m.RecordWorkspaceProjectedSync(ensured.TenantID, ensured.WorkspaceID, false, 0, err)
		} else {
			m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "delete", root, 0, 0, err)
		}
		return WorkspaceFileDeleteResult{}, err
	}
	m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "delete", root, 0, 0, nil)
	if projected {
		m.RecordWorkspaceProjectedSync(ensured.TenantID, ensured.WorkspaceID, false, -1, nil)
	}
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)
	return WorkspaceFileDeleteResult{
		WorkspaceID:         ensured.WorkspaceID,
		WorkspaceGeneration: ensured.WorkspaceGeneration,
		Path:                res.Path,
		Deleted:             res.Deleted,
	}, nil
}

// ExtractWorkspaceArchiveForTenant pre-checks workspace/tenant/generation/capability
// eligibility, validates and sanitizes tarStream on the host BEFORE mutating any
// slot, then extracts into dest inside the tenant's Workspace.
func (m *Manager) ExtractWorkspaceArchiveForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	req instance.ArchiveExtractRequest,
	tarStream io.Reader,
) (WorkspaceArchiveExtractResult, error) {
	if m.slotFiles == nil {
		return WorkspaceArchiveExtractResult{}, instance.ErrFileTransferUnsupported
	}
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = m.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		root := fileTargetRoot(req.Dest, req.ProjectedRoot)
		if instance.IsProjectedTargetPath(strings.TrimSpace(req.Dest), req.ProjectedRoot) {
			m.RecordWorkspaceProjectedSync(tenantID, workspaceID, req.ReadOnly, 0, err)
		} else {
			m.RecordWorkspaceFileOp(tenantID, workspaceID, "archive_extract", root, 0, 0, err)
		}
		return WorkspaceArchiveExtractResult{}, err
	}
	root := fileTargetRoot(normReq.Dest, normReq.ProjectedRoot)
	projected := instance.IsProjectedTargetPath(normReq.Dest, normReq.ProjectedRoot)
	if _, err := m.preflightWorkspaceFileOp(tenantID, workspaceID, expectedWSGen, capability, "file transfer"); err != nil {
		return WorkspaceArchiveExtractResult{}, err
	}
	sanitized, err := instance.SanitizeTarArchive(tarStream, normReq.Gzipped, instance.ArchiveSanitizeOptions{})
	if err != nil {
		if projected {
			m.RecordWorkspaceProjectedSync(tenantID, workspaceID, normReq.ReadOnly, 0, err)
		} else {
			m.RecordWorkspaceFileOp(tenantID, workspaceID, "archive_extract", root, 0, 0, err)
		}
		return WorkspaceArchiveExtractResult{}, err
	}
	defer sanitized.Close()

	ensured, _, unpin, err := m.resolveAndPinSlotForFileOp(ctx, tenantID, workspaceID, expectedWSGen, capability, "file transfer", true)
	if err != nil {
		return WorkspaceArchiveExtractResult{}, err
	}
	defer unpin()

	driverReq := normReq
	driverReq.Gzipped = false
	driverReq.PreSanitized = true
	res, err := m.slotFiles.ExtractSlotArchive(ctx, ensured.Slot.SlotID, ensured.Slot.ResourceKind, driverReq, sanitized.File)
	if err != nil {
		if projected {
			m.RecordWorkspaceProjectedSync(ensured.TenantID, ensured.WorkspaceID, normReq.ReadOnly, 0, err)
		} else {
			m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "archive_extract", root, 0, 0, err)
		}
		return WorkspaceArchiveExtractResult{}, err
	}
	m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "archive_extract", root, sanitized.BytesExtracted, 0, nil)
	if projected {
		m.RecordWorkspaceProjectedSync(ensured.TenantID, ensured.WorkspaceID, normReq.ReadOnly, sanitized.FilesCount, nil)
	}
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)
	replaced := res.Replaced
	if replaced == nil {
		replaced = make([]string, 0, len(normReq.Replace))
		replaced = append(replaced, normReq.Replace...)
	}
	return WorkspaceArchiveExtractResult{
		WorkspaceID:         ensured.WorkspaceID,
		WorkspaceGeneration: ensured.WorkspaceGeneration,
		Dest:                normReq.Dest,
		FilesExtracted:      sanitized.FilesCount,
		BytesExtracted:      sanitized.BytesExtracted,
		Replaced:            replaced,
	}, nil
}

// PackWorkspaceArchiveForTenant packs a path inside a tenant's Workspace into
// a sanitized POSIX tar stream written to dst via an already-ready slot.
func (m *Manager) PackWorkspaceArchiveForTenant(
	ctx context.Context,
	tenantID, workspaceID string,
	expectedWSGen uint64,
	capability Capability,
	req instance.ArchivePackRequest,
	dst io.Writer,
) (WorkspaceArchivePackResult, error) {
	if m.slotFiles == nil {
		return WorkspaceArchivePackResult{}, instance.ErrFileTransferUnsupported
	}
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = m.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		m.RecordWorkspaceFileOp(tenantID, workspaceID, "archive_pack", fileTargetRoot(req.Path, req.ProjectedRoot), 0, 0, err)
		return WorkspaceArchivePackResult{}, err
	}
	root := fileTargetRoot(normReq.Path, normReq.ProjectedRoot)
	ensured, _, unpin, err := m.resolveAndPinSlotForFileOp(ctx, tenantID, workspaceID, expectedWSGen, capability, "file transfer", false)
	if err != nil {
		return WorkspaceArchivePackResult{}, err
	}
	defer unpin()

	res, err := m.slotFiles.PackSlotArchive(ctx, ensured.Slot.SlotID, ensured.Slot.ResourceKind, normReq, dst)
	if err != nil {
		m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "archive_pack", root, 0, 0, err)
		return WorkspaceArchivePackResult{}, err
	}
	m.RecordWorkspaceFileOp(ensured.TenantID, ensured.WorkspaceID, "archive_pack", root, 0, res.BytesPacked, nil)
	m.TouchSlotActivity(ensured.TenantID, ensured.WorkspaceID, ensured.ProvidedBy)
	return WorkspaceArchivePackResult{
		WorkspaceID:         ensured.WorkspaceID,
		WorkspaceGeneration: ensured.WorkspaceGeneration,
		Path:                res.Path,
		FilesPacked:         res.FilesPacked,
		BytesPacked:         res.BytesPacked,
	}, nil
}
