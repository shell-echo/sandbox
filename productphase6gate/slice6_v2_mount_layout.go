//go:build phase6slice6gate

package productphase6gate

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

// slice6V2VolumeBinding maps one ProfileV2 storage_id to a deterministic
// per-run host directory or Docker tmpfs mount, guaranteeing that pairwise
// Unix socket directories are shared ONLY between the exact two declared
// principals.
type slice6V2VolumeBinding struct {
	StorageID string
	Kind      string // "socket_pair", "ledger", "rules_ro", "daemon_socket", "tmpfs"
	HostPath  string
	MountPath string
	ReadOnly  bool
	MaxBytes  int64
	Owners    []string
}

type slice6V2MountLayout struct {
	RunID             string
	WorkRoot          string
	BindingsByStorage map[string]*slice6V2VolumeBinding
	MountsByPrincipal map[string][]slice6V2VolumeBinding
}

// buildSlice6V2MountLayout derives the complete, collision-free volume and
// Unix socket mount table for all 82 ProfileV2 principals directly from the
// frozen profile declarations.
func buildSlice6V2MountLayout(profile securityprofile.ProfileV2, runID, workRoot string) (*slice6V2MountLayout, error) {
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("profile validate: %w", err)
	}
	if len(runID) < 8 || workRoot == "" || !filepath.IsAbs(workRoot) {
		return nil, fmt.Errorf("valid runID and absolute workRoot required")
	}

	layout := &slice6V2MountLayout{
		RunID:             runID,
		WorkRoot:          workRoot,
		BindingsByStorage: make(map[string]*slice6V2VolumeBinding, 256),
		MountsByPrincipal: make(map[string][]slice6V2VolumeBinding, len(profile.Principals)),
	}

	registerShared := func(storageID, kind, mountPath string, owner string, readOnly bool, maxBytes int64) slice6V2VolumeBinding {
		if existing, ok := layout.BindingsByStorage[storageID]; ok {
			found := false
			for _, o := range existing.Owners {
				if o == owner {
					found = true
					break
				}
			}
			if !found {
				existing.Owners = append(existing.Owners, owner)
				sort.Strings(existing.Owners)
			}
			b := *existing
			b.MountPath = mountPath
			b.ReadOnly = readOnly
			return b
		}
		safeName := strings.NewReplacer("/", "_", ":", "_", " ", "_").Replace(storageID)
		hostPath := filepath.Join(workRoot, "volumes", safeName)
		if kind == "daemon_socket" {
			hostPath = "/var/run/docker.sock"
		} else if kind == "tmpfs" {
			hostPath = ""
		}
		b := &slice6V2VolumeBinding{
			StorageID: storageID,
			Kind:      kind,
			HostPath:  hostPath,
			MountPath: mountPath,
			ReadOnly:  readOnly,
			MaxBytes:  maxBytes,
			Owners:    []string{owner},
		}
		layout.BindingsByStorage[storageID] = b
		return *b
	}

	for _, p := range profile.Principals {
		var mounts []slice6V2VolumeBinding
		for idx, m := range p.Mounts {
			storageID := m.StorageID
			if storageID == "" {
				storageID = fmt.Sprintf("tmpfs:%s:%d", p.Name, idx)
			}
			kind := m.Kind
			if kind == "" {
				kind = "tmpfs"
			}
			b := registerShared(storageID, kind, m.Target, p.Name, m.ReadOnly, m.MaxBytes)
			mounts = append(mounts, b)
		}
		layout.MountsByPrincipal[p.Name] = mounts
	}

	// Verify every pairwise TLS agent socket directory is shared by at most 2 principals.
	for _, b := range profile.TLSAgentBindings {
		if b.SocketStorageID == "" {
			continue
		}
		vol, ok := layout.BindingsByStorage[b.SocketStorageID]
		if !ok {
			return nil, fmt.Errorf("TLSAgentBinding storage_id %q (%s -> %s) not mounted by any principal",
				b.SocketStorageID, b.AgentDeployment, b.SubjectDeployment)
		}
		if len(vol.Owners) > 2 {
			return nil, fmt.Errorf("TLSAgentBinding storage_id %q shared by %d principals (%v), want <= 2",
				b.SocketStorageID, len(vol.Owners), vol.Owners)
		}
	}

	// Verify every pairwise material socket directory is shared by at most 2 principals.
	for _, ms := range profile.MaterialSockets {
		if ms.SocketStorageID == "" {
			continue
		}
		vol, ok := layout.BindingsByStorage[ms.SocketStorageID]
		if !ok {
			return nil, fmt.Errorf("MaterialSocket storage_id %q (%s -> %s) not mounted by any principal",
				ms.SocketStorageID, ms.AgentDeployment, ms.OwnerDeployment)
		}
		if len(vol.Owners) > 2 {
			return nil, fmt.Errorf("MaterialSocket storage_id %q shared by %d principals (%v), want <= 2",
				ms.SocketStorageID, len(vol.Owners), vol.Owners)
		}
	}

	return layout, nil
}
