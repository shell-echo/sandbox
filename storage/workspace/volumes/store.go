package volumes

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	ExternalVolumeMountPrefix = "/mnt/volumes/"
	ToolchainMountPrefix      = "/opt/sandbox-toolchains/"
	maxVolumeStoreFileBytes   = 16 << 20
)

// PersistedState is the atomic on-disk (and external StateStore) snapshot of
// persistent Volumes and their active mount bindings (ADR 0066).
type PersistedState struct {
	Version int            `json:"version"`
	Volumes []Volume       `json:"volumes"`
	Mounts  []MountBinding `json:"mounts"`
}

func pathsOverlap(a, b string) bool {
	if a == b {
		return true
	}
	return strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

var forbiddenMountPrefixes = []string{
	"/etc", "/proc", "/sys", "/dev", "/run",
	"/bin", "/sbin", "/usr", "/lib", "/lib64",
	"/boot", "/root", "/var", "/mnt/user-data",
}

func validateSafeMountPath(mountPath string) (string, error) {
	trimmed := strings.TrimSpace(mountPath)
	if trimmed == "" || strings.ContainsAny(trimmed, "\x00\r\n") {
		return "", fmt.Errorf("%w: invalid mount_path %q", ErrInvalidVolumeSpec, mountPath)
	}
	clean := path.Clean(trimmed)
	if !strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") || clean == "/" {
		return "", fmt.Errorf("%w: invalid mount_path %q", ErrInvalidVolumeSpec, mountPath)
	}
	for _, prefix := range forbiddenMountPrefixes {
		if pathsOverlap(clean, prefix) {
			return "", fmt.Errorf("%w: mount_path %q targets forbidden system or reserved path %q", ErrInvalidVolumeSpec, mountPath, prefix)
		}
	}
	return clean, nil
}

// OpenFileRegistry loads (or initializes) a crash-safe JSON-backed Volume
// Registry at storePath so volume definitions and mount refcounts survive
// controller restarts and participate in declarative node reconciliation.
func OpenFileRegistry(storePath string, now func() time.Time) (*Registry, error) {
	r := NewRegistry(now)
	clean := strings.TrimSpace(storePath)
	if clean == "" {
		return r, nil
	}
	clean = filepath.Clean(clean)
	if !filepath.IsAbs(clean) {
		abs, err := filepath.Abs(clean)
		if err != nil {
			return nil, fmt.Errorf("resolve volume store path: %w", err)
		}
		clean = abs
	}
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("create volume store dir: %w", err)
	}
	r.storePath = clean

	fi, err := os.Lstat(clean)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat volume store: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > maxVolumeStoreFileBytes {
		return nil, errors.New("volume store must be a bounded regular file")
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return nil, fmt.Errorf("read volume store: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("volume store file is unexpectedly empty (possible truncated crash state)")
	}
	var st PersistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("decode volume store: %w", err)
	}
	if err := r.LoadState(st); err != nil {
		return nil, err
	}
	return r, nil
}

// ExportState returns a deterministic deep copy of all volumes and mounts.
func (r *Registry) ExportState() PersistedState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.exportLocked()
}

func (r *Registry) exportLocked() PersistedState {
	st := PersistedState{
		Version: 1,
		Volumes: make([]Volume, 0, len(r.volumes)),
		Mounts:  make([]MountBinding, 0, len(r.mounts)),
	}
	for _, v := range r.volumes {
		cp := v
		if v.Labels != nil {
			cp.Labels = maps.Clone(v.Labels)
		}
		st.Volumes = append(st.Volumes, cp)
	}
	slices.SortFunc(st.Volumes, func(a, b Volume) int { return strings.Compare(a.ID, b.ID) })
	for _, b := range r.mounts {
		st.Mounts = append(st.Mounts, b)
	}
	slices.SortFunc(st.Mounts, func(a, b MountBinding) int {
		return strings.Compare(mountKey(a.VolumeID, a.NodeID, a.SandboxID), mountKey(b.VolumeID, b.NodeID, b.SandboxID))
	})
	return st
}

// LoadState validates and replaces the in-memory registry state from st.
// Fails closed on duplicate IDs, invalid identifiers, cross-tenant mounts,
// read-write mounts on read-only volumes, or overlapping sandbox mount paths.
func (r *Registry) LoadState(st PersistedState) error {
	if st.Version != 0 && st.Version != 1 {
		return fmt.Errorf("unsupported volume store version %d", st.Version)
	}
	vols := make(map[string]Volume, len(st.Volumes))
	for _, v := range st.Volumes {
		id, err := validateSafeIdentifier(v.ID, "id")
		if err != nil {
			return err
		}
		tenantID, err := validateSafeIdentifier(v.TenantID, "tenant_id")
		if err != nil {
			return err
		}
		if v.SizeBytes < 0 {
			return fmt.Errorf("%w: negative size_bytes on volume %q", ErrInvalidVolumeSpec, id)
		}
		if len(v.Labels) > maxVolumeLabels {
			return fmt.Errorf("%w: labels exceed max %d on volume %q", ErrInvalidVolumeSpec, maxVolumeLabels, id)
		}
		for k, val := range v.Labels {
			if len(k) == 0 || len(k) > maxVolumeLabelBytes || len(val) > maxVolumeLabelBytes {
				return fmt.Errorf("%w: invalid label length on volume %q", ErrInvalidVolumeSpec, id)
			}
		}
		if v.PinToOrigin {
			if _, err := validateSafeIdentifier(v.OriginNodeID, "origin_node_id"); err != nil {
				return err
			}
		}
		if _, dup := vols[id]; dup {
			return fmt.Errorf("%w: duplicate volume id %q", ErrVolumeExists, id)
		}
		cp := v
		cp.ID = id
		cp.TenantID = tenantID
		if v.Labels != nil {
			cp.Labels = maps.Clone(v.Labels)
		}
		vols[id] = cp
	}

	mounts := make(map[string]MountBinding, len(st.Mounts))
	for _, b := range st.Mounts {
		vol, ok := vols[b.VolumeID]
		if !ok {
			return fmt.Errorf("%w: mount references unknown volume %q", ErrVolumeNotFound, b.VolumeID)
		}
		nodeID, err := validateSafeIdentifier(b.NodeID, "node_id")
		if err != nil {
			return err
		}
		sandboxID, err := validateSafeIdentifier(b.SandboxID, "sandbox_id")
		if err != nil {
			return err
		}
		if b.TenantID != vol.TenantID {
			return fmt.Errorf("%w: mount tenant %q does not match volume %q owner %q", ErrInvalidVolumeSpec, b.TenantID, vol.ID, vol.TenantID)
		}
		if vol.ReadOnly && !b.ReadOnly {
			return fmt.Errorf("%w: volume %q mounted read-write in persisted state", ErrVolumeReadOnly, vol.ID)
		}
		if vol.PinToOrigin && vol.OriginNodeID != nodeID {
			return fmt.Errorf("%w: volume %q mounted on non-origin node %q", ErrNodeAffinityDenied, vol.ID, nodeID)
		}
		cleanMount, err := validateSafeMountPath(b.MountPath)
		if err != nil {
			return err
		}
		for _, existing := range mounts {
			if existing.NodeID == nodeID && existing.SandboxID == sandboxID && existing.VolumeID != vol.ID && pathsOverlap(existing.MountPath, cleanMount) {
				return fmt.Errorf("%w: overlapping mount paths %q and %q on sandbox %q", ErrMountConflict, existing.MountPath, cleanMount, sandboxID)
			}
		}
		b.NodeID = nodeID
		b.SandboxID = sandboxID
		b.MountPath = cleanMount
		mounts[mountKey(vol.ID, nodeID, sandboxID)] = b
	}

	r.mu.Lock()
	r.volumes = vols
	r.mounts = mounts
	r.mu.Unlock()
	return nil
}

func (r *Registry) persistLocked() error {
	if r.storePath == "" {
		return nil
	}
	raw, err := json.MarshalIndent(r.exportLocked(), "", "  ")
	if err != nil {
		return fmt.Errorf("marshal volume store: %w", err)
	}
	if int64(len(raw)) > maxVolumeStoreFileBytes {
		return fmt.Errorf("volume store size %d exceeds maximum %d bytes", len(raw), maxVolumeStoreFileBytes)
	}
	dir := filepath.Dir(r.storePath)
	tmp, err := os.CreateTemp(dir, ".volumes-store-*.tmp")
	if err != nil {
		return fmt.Errorf("create volume store temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, r.storePath); err != nil {
		return fmt.Errorf("commit volume store: %w", err)
	}
	cleanup = false
	if df, dErr := os.Open(dir); dErr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// ValidateExternalVolumeMountPath enforces ADR 0066 mount-path separation so
// persistent /volumes and Tier-1 toolchains NEVER overlap /mnt/user-data (and
// therefore are never bundled into workspace snapshots) or reserved /run paths.
func ValidateExternalVolumeMountPath(mountPath string) (string, error) {
	clean := path.Clean(strings.TrimSpace(mountPath))
	if !strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") {
		return "", fmt.Errorf("%w: invalid mount_path %q", ErrInvalidVolumeSpec, mountPath)
	}
	if strings.HasPrefix(clean, ExternalVolumeMountPrefix) {
		alias := strings.TrimPrefix(clean, ExternalVolumeMountPrefix)
		if strings.Contains(alias, "/") {
			return "", fmt.Errorf("%w: external volume mount must be single-level %s<alias>", ErrInvalidVolumeSpec, ExternalVolumeMountPrefix)
		}
		if _, err := validateSafeIdentifier(alias, "volume_alias"); err != nil {
			return "", err
		}
		return clean, nil
	}
	if strings.HasPrefix(clean, ToolchainMountPrefix) {
		id := strings.TrimPrefix(clean, ToolchainMountPrefix)
		if strings.Contains(id, "/") {
			return "", fmt.Errorf("%w: toolchain mount must be single-level %s<id>", ErrInvalidVolumeSpec, ToolchainMountPrefix)
		}
		if _, err := validateSafeIdentifier(id, "toolchain_id"); err != nil {
			return "", err
		}
		return clean, nil
	}
	return "", fmt.Errorf("%w: external volume mount %q must reside under %s or %s",
		ErrInvalidVolumeSpec, mountPath, ExternalVolumeMountPrefix, ToolchainMountPrefix)
}
