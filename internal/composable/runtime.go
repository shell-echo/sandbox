package composable

import (
	"context"
	"encoding/json"
)

// RuntimeRef stores opaque, versioned, driver-specific runtime attachment
// metadata (for example K8s PodUID/InstanceID/BootGeneration or Docker UDS/
// egress handles) so core lifecycle orchestration stays decoupled from any
// single container engine's physical fields (ADR 0066).
type RuntimeRef struct {
	Driver        string          `json:"driver"`
	Version       int             `json:"version"`
	TransportKind string          `json:"transport_kind,omitempty"`
	HostSlotID    string          `json:"host_slot_id,omitempty"`
	Data          json.RawMessage `json:"data,omitempty"`
}

// Clone returns a deep defensive copy of r.
func (r *RuntimeRef) Clone() *RuntimeRef {
	if r == nil {
		return nil
	}
	cp := *r
	if len(r.Data) > 0 {
		cp.Data = append(json.RawMessage(nil), r.Data...)
	}
	return &cp
}

// SlotRuntime composes the core allocation and live-inventory reconciliation
// capabilities implemented by concrete runtime adapters (Docker, Kubernetes).
type SlotRuntime interface {
	RichSlotAllocator
	RuntimeReconciler
}

// ExtensionBundleFile describes one content-addressed file inside a read-only
// Tier-2 extension bundle installed into a running execution unit.
type ExtensionBundleFile struct {
	Path       string
	Executable bool
	SHA256     string
	Content    []byte
}

// ExtensionBundleSpec describes a read-only extension bundle (scripts, plugins,
// lightweight CLI tools) installed without restarting the underlying slot.
type ExtensionBundleSpec struct {
	Name        string
	Version     string
	Description string
	Provenance  string
	Entrypoints map[string]string
	Env         map[string]string
	Files       []ExtensionBundleFile
}

// ExtensionRuntime is a focused optional interface implemented by runtimes
// capable of Tier-A read-only extension hot-mounting (e.g., podruntime/extensions).
type ExtensionRuntime interface {
	InstallExtension(ctx context.Context, slotID string, ref *RuntimeRef, spec ExtensionBundleSpec) (bundleDigest string, err error)
	RemoveExtension(ctx context.Context, slotID string, ref *RuntimeRef, name string) error
}
