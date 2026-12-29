// Package k8sruntime is the Kubernetes leaf adapter bridging internal/composable
// to driver/kubernetes (ADR 0063 RuntimePod) and podruntime/client without
// leaking Kubernetes types or dependencies into internal/composable root
// (ADR 0066).
package k8sruntime

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/slottransport"
)

const (
	RuntimeDriverName  = "kubernetes"
	RuntimeRefVersion1 = 1
)

var (
	// ErrWorkspaceRecreateRequired is returned whenever an attach or topology
	// change cannot be satisfied non-disruptively and would require recreating
	// the underlying Pod (ADR 0066 Invariant #2).
	ErrWorkspaceRecreateRequired = errors.New("requires_workspace_recreate")
	ErrInvalidRuntimeRef         = errors.New("invalid kubernetes runtime reference")
	ErrHostSlotUnavailable       = errors.New("dev-rw host slot is not available for non-disruptive attachment")
)

// AttachmentMode describes how a capability slot is materialized in Kubernetes
// under ADR 0066's non-disruptive trust-domain placement model.
type AttachmentMode string

const (
	// AttachmentPeerPod runs the capability in its own isolated RuntimePod
	// (default for coding, browser, desktop, and untrusted MCP).
	AttachmentPeerPod AttachmentMode = "peer_pod"
	// AttachmentDevRWProcess activates an on-demand IDE/Jupyter backend inside
	// an existing Ready dev-rw Pod over a container-private UDS without rolling
	// the Pod or interrupting running PTYs/Python kernels.
	AttachmentDevRWProcess AttachmentMode = "dev_rw_process"
	// AttachmentExternalView serves read-only view capabilities via the
	// stateless external ViewFilesHandler calling supervisor /v1/files/* with
	// zero extra containers inside the Pod.
	AttachmentExternalView AttachmentMode = "external_view"
)

// IsValid reports whether m is one of the allowed ADR 0066 Kubernetes
// attachment modes.
func (m AttachmentMode) IsValid() bool {
	switch m {
	case AttachmentPeerPod, AttachmentDevRWProcess, AttachmentExternalView:
		return true
	default:
		return false
	}
}

// K8sRuntimeData is the versioned, driver-opaque JSON payload stored inside
// composable.RuntimeRef.Data so controller restarts and multi-replica HA nodes
// preserve exact PodUID/InstanceID/BootGeneration identity anchors and
// non-disruptive attachment topology.
type K8sRuntimeData struct {
	TenantID         string         `json:"tenant_id"`
	WorkspaceID      string         `json:"workspace_id"`
	SlotID           string         `json:"slot_id"`
	SlotGeneration   uint64         `json:"slot_generation"`
	CapabilityID     string         `json:"capability_id,omitempty"`
	SpecDigest       string         `json:"spec_digest,omitempty"`
	PodUID           string         `json:"pod_uid,omitempty"`
	PodName          string         `json:"pod_name,omitempty"`
	Namespace        string         `json:"namespace,omitempty"`
	RuntimeClassName string         `json:"runtime_class_name,omitempty"`
	IsolationProfile string         `json:"isolation_profile,omitempty"`
	InstanceID       string         `json:"instance_id,omitempty"`
	BootGeneration   string         `json:"boot_generation,omitempty"`
	AttachmentMode   AttachmentMode `json:"attachment_mode"`
	HostSlotID       string         `json:"host_slot_id,omitempty"`
	HostSlotGen      uint64         `json:"host_slot_gen,omitempty"`
	ServiceSocket    string         `json:"service_socket,omitempty"`
	Prepared         bool           `json:"prepared,omitempty"`
}

func validateK8sRuntimeData(data *K8sRuntimeData) error {
	if data.AttachmentMode == "" {
		data.AttachmentMode = AttachmentPeerPod
	}
	if !data.AttachmentMode.IsValid() {
		return fmt.Errorf("%w: unsupported attachment_mode %q", ErrInvalidRuntimeRef, data.AttachmentMode)
	}
	if data.TenantID == "" || data.WorkspaceID == "" || data.SlotID == "" || data.SlotGeneration == 0 {
		return fmt.Errorf("%w: tenant_id, workspace_id, slot_id, and positive slot_generation are required", ErrInvalidRuntimeRef)
	}
	return nil
}

// EncodeRuntimeRef serializes K8sRuntimeData into a versioned composable.RuntimeRef.
func EncodeRuntimeRef(data K8sRuntimeData) (*composable.RuntimeRef, error) {
	if err := validateK8sRuntimeData(&data); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("encode k8s runtime ref: %w", err)
	}
	return &composable.RuntimeRef{
		Driver:        RuntimeDriverName,
		Version:       RuntimeRefVersion1,
		TransportKind: string(slottransport.KindPodMTLS),
		HostSlotID:    data.HostSlotID,
		Data:          raw,
	}, nil
}

// DecodeRuntimeRef validates and extracts K8sRuntimeData from a persisted
// composable.RuntimeRef.
func DecodeRuntimeRef(ref *composable.RuntimeRef) (K8sRuntimeData, error) {
	if ref == nil {
		return K8sRuntimeData{}, fmt.Errorf("%w: nil runtime ref", ErrInvalidRuntimeRef)
	}
	if ref.Driver != RuntimeDriverName || ref.Version != RuntimeRefVersion1 {
		return K8sRuntimeData{}, fmt.Errorf("%w: unexpected driver=%q version=%d", ErrInvalidRuntimeRef, ref.Driver, ref.Version)
	}
	if len(ref.Data) == 0 {
		return K8sRuntimeData{}, fmt.Errorf("%w: empty runtime ref data", ErrInvalidRuntimeRef)
	}
	var out K8sRuntimeData
	if err := json.Unmarshal(ref.Data, &out); err != nil {
		return K8sRuntimeData{}, fmt.Errorf("%w: %v", ErrInvalidRuntimeRef, err)
	}
	if err := validateK8sRuntimeData(&out); err != nil {
		return K8sRuntimeData{}, err
	}
	return out, nil
}
