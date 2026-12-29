// Package volumes implements first-class independent persistent data volumes
// (/volumes + volumeMounts) decoupled from sandbox lifecycles, enforcing
// read-only semantics, PinToOrigin node affinity, per-node refcount delete
// guards (409), declarative node mount reconciliation, and external-reference
// snapshot invariants (ADR 0058).
package volumes

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxVolumeLabels     = 32
	maxVolumeLabelBytes = 128
	maxVolumeIDBytes    = 128
)

var (
	ErrVolumeExists       = errors.New("volume already exists")
	ErrVolumeNotFound     = errors.New("volume not found")
	ErrVolumeBusy         = errors.New("volume is currently mounted and cannot be deleted")
	ErrVolumeReadOnly     = errors.New("cannot mount read-only volume in read-write mode")
	ErrNodeAffinityDenied = errors.New("volume is pinned to a different origin node")
	ErrInvalidVolumeSpec  = errors.New("invalid volume specification")
	ErrMountPathImmutable = errors.New("cannot change mounted volume path across memory-snapshot resume")
	ErrMountConflict      = errors.New("mount path already occupied by another volume on this sandbox")
)

func validateSafeIdentifier(raw, field string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > maxVolumeIDBytes || v == "." || v == ".." {
		return "", fmt.Errorf("%w: invalid %s", ErrInvalidVolumeSpec, field)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return "", fmt.Errorf("%w: %s contains disallowed character", ErrInvalidVolumeSpec, field)
		}
	}
	return v, nil
}

// Volume represents a tenant-owned persistent volume independent of any single
// sandbox or workspace lifecycle.
type Volume struct {
	ID           string            `json:"id"`
	TenantID     string            `json:"tenant_id"`
	Name         string            `json:"name,omitempty"`
	ReadOnly     bool              `json:"read_only"`
	PinToOrigin  bool              `json:"pin_to_origin,omitempty"`
	OriginNodeID string            `json:"origin_node_id,omitempty"`
	SizeBytes    int64             `json:"size_bytes,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// MountBinding records one active attachment of a Volume to a sandbox on a node.
type MountBinding struct {
	VolumeID  string    `json:"volume_id"`
	TenantID  string    `json:"tenant_id"`
	NodeID    string    `json:"node_id"`
	SandboxID string    `json:"sandbox_id"`
	MountPath string    `json:"mount_path"`
	ReadOnly  bool      `json:"read_only"`
	MountedAt time.Time `json:"mounted_at"`
}

// SnapshotVolumeRef captures the external volume reference recorded in a
// compute/VM snapshot (volumes are NEVER copied into compute snapshots).
type SnapshotVolumeRef struct {
	VolumeID  string `json:"volume_id"`
	MountPath string `json:"mount_path"`
	ReadOnly  bool   `json:"read_only"`
}

// ObservedNodeMount is reported by a node agent during periodic declarative
// mount reconciliation.
type ObservedNodeMount struct {
	VolumeID  string
	SandboxID string
	MountPath string
}

// ReconcileReport summarizes drift corrected between expected and observed node mounts.
type ReconcileReport struct {
	NodeID        string
	PrunedStale   int
	RetainedCount int
}

// Registry manages tenant-scoped persistent Volumes and their active mounts.
type Registry struct {
	mu        sync.Mutex
	volumes   map[string]Volume
	mounts    map[string]MountBinding // key: volumeID + "\x00" + nodeID + "\x00" + sandboxID
	now       func() time.Time
	storePath string
}

// NewRegistry creates an independent Volume registry.
func NewRegistry(now func() time.Time) *Registry {
	if now == nil {
		now = time.Now
	}
	return &Registry{
		volumes: make(map[string]Volume),
		mounts:  make(map[string]MountBinding),
		now:     now,
	}
}

func mountKey(volumeID, nodeID, sandboxID string) string {
	return volumeID + "\x00" + nodeID + "\x00" + sandboxID
}

// Create registers a new tenant-scoped persistent Volume.
func (r *Registry) Create(vol Volume) (Volume, error) {
	var err error
	if vol.ID, err = validateSafeIdentifier(vol.ID, "id"); err != nil {
		return Volume{}, err
	}
	if vol.TenantID, err = validateSafeIdentifier(vol.TenantID, "tenant_id"); err != nil {
		return Volume{}, err
	}
	if vol.SizeBytes < 0 {
		return Volume{}, fmt.Errorf("%w: size_bytes must be >= 0", ErrInvalidVolumeSpec)
	}
	if len(vol.Labels) > maxVolumeLabels {
		return Volume{}, fmt.Errorf("%w: labels exceed max %d", ErrInvalidVolumeSpec, maxVolumeLabels)
	}
	for k, v := range vol.Labels {
		if len(k) == 0 || len(k) > maxVolumeLabelBytes || len(v) > maxVolumeLabelBytes {
			return Volume{}, fmt.Errorf("%w: invalid label key/value length", ErrInvalidVolumeSpec)
		}
	}
	if vol.PinToOrigin {
		if vol.OriginNodeID, err = validateSafeIdentifier(vol.OriginNodeID, "origin_node_id"); err != nil {
			return Volume{}, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.volumes[vol.ID]; exists {
		return Volume{}, ErrVolumeExists
	}
	vol.CreatedAt = r.now().UTC()
	stored := vol
	if vol.Labels != nil {
		stored.Labels = maps.Clone(vol.Labels)
	}
	r.volumes[vol.ID] = stored
	if err := r.persistLocked(); err != nil {
		delete(r.volumes, vol.ID)
		return Volume{}, err
	}
	out := stored
	if stored.Labels != nil {
		out.Labels = maps.Clone(stored.Labels)
	}
	return out, nil
}

// Mount attaches a tenant-owned volume to a sandbox on nodeID, enforcing
// read-only immutability, PinToOrigin node affinity, and unique mount paths.
func (r *Registry) Mount(volumeID, tenantID, nodeID, sandboxID, mountPath string, readOnly bool) (MountBinding, error) {
	var err error
	if nodeID, err = validateSafeIdentifier(nodeID, "node_id"); err != nil {
		return MountBinding{}, err
	}
	if sandboxID, err = validateSafeIdentifier(sandboxID, "sandbox_id"); err != nil {
		return MountBinding{}, err
	}
	cleanMount, err := validateSafeMountPath(mountPath)
	if err != nil {
		return MountBinding{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	vol, ok := r.volumes[volumeID]
	if !ok || vol.TenantID != tenantID {
		return MountBinding{}, ErrVolumeNotFound
	}
	if vol.ReadOnly && !readOnly {
		return MountBinding{}, ErrVolumeReadOnly
	}
	if vol.PinToOrigin && vol.OriginNodeID != nodeID {
		return MountBinding{}, fmt.Errorf("%w: volume %q pinned to %q, got %q", ErrNodeAffinityDenied, volumeID, vol.OriginNodeID, nodeID)
	}
	for _, existing := range r.mounts {
		if existing.NodeID == nodeID && existing.SandboxID == sandboxID && existing.VolumeID != volumeID && pathsOverlap(existing.MountPath, cleanMount) {
			return MountBinding{}, fmt.Errorf("%w: %q overlaps existing mount %q of volume %q", ErrMountConflict, cleanMount, existing.MountPath, existing.VolumeID)
		}
	}
	binding := MountBinding{
		VolumeID:  volumeID,
		TenantID:  tenantID,
		NodeID:    nodeID,
		SandboxID: sandboxID,
		MountPath: cleanMount,
		ReadOnly:  vol.ReadOnly || readOnly,
		MountedAt: r.now().UTC(),
	}
	mk := mountKey(volumeID, nodeID, sandboxID)
	prev, hadPrev := r.mounts[mk]
	r.mounts[mk] = binding
	if err := r.persistLocked(); err != nil {
		if hadPrev {
			r.mounts[mk] = prev
		} else {
			delete(r.mounts, mk)
		}
		return MountBinding{}, err
	}
	return binding, nil
}

// Unmount releases a sandbox's mount reference on a volume.
func (r *Registry) Unmount(volumeID, nodeID, sandboxID string) {
	_ = r.UnmountChecked(volumeID, nodeID, sandboxID)
}

// UnmountChecked releases a sandbox's mount reference on a volume, rolling back
// the in-memory removal if crash-safe persistence fails so memory and disk stay
// consistent.
func (r *Registry) UnmountChecked(volumeID, nodeID, sandboxID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	mk := mountKey(volumeID, nodeID, sandboxID)
	prev, exists := r.mounts[mk]
	if !exists {
		return nil
	}
	delete(r.mounts, mk)
	if err := r.persistLocked(); err != nil {
		r.mounts[mk] = prev
		return err
	}
	return nil
}

// RefCount returns the total active mount references for volumeID across all nodes.
func (r *Registry) RefCount(volumeID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, b := range r.mounts {
		if b.VolumeID == volumeID {
			count++
		}
	}
	return count
}

// Delete removes a tenant-owned volume ONLY when zero active mounts remain
// (returning ErrVolumeBusy / HTTP 409 otherwise).
func (r *Registry) Delete(volumeID, tenantID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	vol, ok := r.volumes[volumeID]
	if !ok || vol.TenantID != tenantID {
		return ErrVolumeNotFound
	}
	for _, b := range r.mounts {
		if b.VolumeID == volumeID {
			return fmt.Errorf("%w: volume %q still mounted by sandbox %q on node %q", ErrVolumeBusy, volumeID, b.SandboxID, b.NodeID)
		}
	}
	delete(r.volumes, volumeID)
	if err := r.persistLocked(); err != nil {
		r.volumes[volumeID] = vol
		return err
	}
	return nil
}

// ReconcileNodeMounts performs declarative periodic reconciliation for nodeID.
func (r *Registry) ReconcileNodeMounts(nodeID string, observed []ObservedNodeMount) ReconcileReport {
	rep, _ := r.ReconcileNodeMountsChecked(nodeID, observed)
	return rep
}

// ReconcileNodeMountsChecked performs declarative periodic reconciliation for
// nodeID, rolling back pruned entries if persistence fails so memory and disk
// never diverge.
func (r *Registry) ReconcileNodeMountsChecked(nodeID string, observed []ObservedNodeMount) (ReconcileReport, error) {
	obsSet := make(map[string]struct{}, len(observed))
	for _, o := range observed {
		obsSet[mountKey(o.VolumeID, nodeID, o.SandboxID)] = struct{}{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	report := ReconcileReport{NodeID: nodeID}
	pruned := make(map[string]MountBinding)
	for k, b := range r.mounts {
		if b.NodeID != nodeID {
			continue
		}
		if _, alive := obsSet[k]; !alive {
			pruned[k] = b
			delete(r.mounts, k)
			report.PrunedStale++
		} else {
			report.RetainedCount++
		}
	}
	if report.PrunedStale > 0 {
		if err := r.persistLocked(); err != nil {
			for k, b := range pruned {
				r.mounts[k] = b
			}
			report.RetainedCount += report.PrunedStale
			report.PrunedStale = 0
			return report, err
		}
	}
	return report, nil
}

// SnapshotRefsForSandbox returns the sorted external volume references attached
// to sandboxID so compute snapshots record ONLY references, never volume bytes.
func (r *Registry) SnapshotRefsForSandbox(sandboxID string) []SnapshotVolumeRef {
	r.mu.Lock()
	defer r.mu.Unlock()
	var refs []SnapshotVolumeRef
	for _, b := range r.mounts {
		if b.SandboxID == sandboxID {
			refs = append(refs, SnapshotVolumeRef{
				VolumeID:  b.VolumeID,
				MountPath: b.MountPath,
				ReadOnly:  b.ReadOnly,
			})
		}
	}
	slices.SortFunc(refs, func(a, b SnapshotVolumeRef) int {
		return strings.Compare(a.VolumeID, b.VolumeID)
	})
	return refs
}

// ValidateResumeMountRefs enforces that a memory-snapshot resume preserves
// exact volume mount paths (since mount paths are frozen inside guest memory)
// and rejects duplicate volume IDs.
func ValidateResumeMountRefs(saved, requested []SnapshotVolumeRef) error {
	if len(saved) != len(requested) {
		return fmt.Errorf("%w: volume reference count mismatch (%d != %d)", ErrMountPathImmutable, len(saved), len(requested))
	}
	savedMap := make(map[string]SnapshotVolumeRef, len(saved))
	for _, s := range saved {
		if _, dup := savedMap[s.VolumeID]; dup {
			return fmt.Errorf("%w: duplicate saved volume_id %q", ErrMountPathImmutable, s.VolumeID)
		}
		savedMap[s.VolumeID] = s
	}
	seenReq := make(map[string]struct{}, len(requested))
	for _, req := range requested {
		if _, dup := seenReq[req.VolumeID]; dup {
			return fmt.Errorf("%w: duplicate requested volume_id %q", ErrMountPathImmutable, req.VolumeID)
		}
		seenReq[req.VolumeID] = struct{}{}
		orig, ok := savedMap[req.VolumeID]
		if !ok || orig.MountPath != req.MountPath || (orig.ReadOnly && !req.ReadOnly) {
			return fmt.Errorf("%w: volume %q mount configuration changed across resume", ErrMountPathImmutable, req.VolumeID)
		}
	}
	return nil
}
