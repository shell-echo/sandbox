package applecontainer

import (
	"context"
	"fmt"
	"io"

	"github.com/shell-echo/sandbox/driver/internal/posixio"
	"github.com/shell-echo/sandbox/instance"
)

// FileCounters exposes the driver's lock-free atomic file/archive transfer and
// security-block counters for operational telemetry.
func (d *Driver) FileCounters() *instance.FileTransferCounters {
	return &d.fileCounters
}

func (d *Driver) inspectRunningInstanceForFiles(ctx context.Context, id string) (containerRecord, error) {
	if err := instance.ValidateID(id); err != nil {
		return containerRecord{}, err
	}
	rec, err := d.inspectOwned(ctx, id)
	if err != nil {
		return containerRecord{}, err
	}
	if !rec.Running {
		return containerRecord{}, fmt.Errorf("%w: apple container %q is not running", instance.ErrInvalidTransition, id)
	}
	return rec, nil
}

func (d *Driver) inspectRunningSlotForFiles(ctx context.Context, slotID, resourceKind string) (containerRecord, error) {
	if err := instance.ValidateID(slotID); err != nil {
		return containerRecord{}, err
	}
	if resourceKind == "" {
		resourceKind = ResourceKindComposableSlot
	}
	if resourceKind != ResourceKindComposableSlot && resourceKind != ResourceKindWarmIdle {
		return containerRecord{}, fmt.Errorf("%w: unsupported slot resource kind %q", instance.ErrInvalidSpec, resourceKind)
	}
	rec, err := d.inspectResourceByKind(ctx, slotID, resourceKind)
	if err != nil {
		return containerRecord{}, err
	}
	if !rec.Running {
		return containerRecord{}, fmt.Errorf("%w: composable slot %q is not running", instance.ErrInvalidTransition, slotID)
	}
	return rec, nil
}

// --- Instance FileTransferDriver implementation ---

func (d *Driver) ReadFile(ctx context.Context, id string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileReadResult{}, err
	}
	rec, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.FileReadResult{}, err
	}
	return posixio.ReadFile(ctx, d, rec.Name, d.cfg.User, normReq, dst, &d.fileCounters)
}

func (d *Driver) WriteFile(ctx context.Context, id string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileWriteResult{}, err
	}
	rec, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.FileWriteResult{}, err
	}
	return posixio.WriteFile(ctx, d, rec.Name, d.cfg.User, normReq, src, &d.fileCounters)
}

func (d *Driver) DeleteFile(ctx context.Context, id string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileDeleteResult{}, err
	}
	rec, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.FileDeleteResult{}, err
	}
	return posixio.DeleteFile(ctx, d, rec.Name, d.cfg.User, normReq, &d.fileCounters)
}

func (d *Driver) ExtractArchive(ctx context.Context, id string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.ArchiveExtractResult{}, err
	}
	rec, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	return posixio.ExtractArchive(ctx, d, rec.Name, d.cfg.User, normReq, tarStream, &d.fileCounters)
}

func (d *Driver) PackArchive(ctx context.Context, id string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.ArchivePackResult{}, err
	}
	rec, err := d.inspectRunningInstanceForFiles(ctx, id)
	if err != nil {
		return instance.ArchivePackResult{}, err
	}
	return posixio.PackArchive(ctx, d, rec.Name, d.cfg.User, normReq, dst, &d.fileCounters)
}

// --- Composable Slot FileTransfer methods ---

func (d *Driver) ReadComposableSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileReadResult{}, err
	}
	rec, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.FileReadResult{}, err
	}
	return posixio.ReadFile(ctx, d, rec.Name, "", normReq, dst, &d.fileCounters)
}

func (d *Driver) WriteComposableSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileWriteResult{}, err
	}
	rec, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.FileWriteResult{}, err
	}
	return posixio.WriteFile(ctx, d, rec.Name, "", normReq, src, &d.fileCounters)
}

func (d *Driver) DeleteComposableSlotFile(ctx context.Context, slotID, resourceKind string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.FileDeleteResult{}, err
	}
	rec, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.FileDeleteResult{}, err
	}
	return posixio.DeleteFile(ctx, d, rec.Name, "", normReq, &d.fileCounters)
}

func (d *Driver) ExtractComposableSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.ArchiveExtractResult{}, err
	}
	rec, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	return posixio.ExtractArchive(ctx, d, rec.Name, "", normReq, tarStream, &d.fileCounters)
}

func (d *Driver) PackComposableSlotArchive(ctx context.Context, slotID, resourceKind string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.projectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		d.fileCounters.RecordFileError(err)
		return instance.ArchivePackResult{}, err
	}
	rec, err := d.inspectRunningSlotForFiles(ctx, slotID, resourceKind)
	if err != nil {
		return instance.ArchivePackResult{}, err
	}
	return posixio.PackArchive(ctx, d, rec.Name, "", normReq, dst, &d.fileCounters)
}

var _ instance.FileTransferDriver = (*Driver)(nil)
