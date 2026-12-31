package fleet

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/shell-echo/sandbox/internal/secretfile"
)

// Redactor produces process-scoped, domain-separated opaque resource references
// and tenant aliases using HMAC-SHA256 so raw workspace IDs, tenant IDs, slot
// IDs, and backend container IDs never cross the Fleet wire boundary.
type Redactor struct {
	key [32]byte
}

// NewRedactor constructs a Redactor with a fresh 256-bit cryptographic key.
func NewRedactor(random io.Reader) (*Redactor, error) {
	if random == nil {
		random = rand.Reader
	}
	var r Redactor
	if _, err := io.ReadFull(random, r.key[:]); err != nil {
		return nil, fmt.Errorf("generate fleet redaction key: %w", err)
	}
	return &r, nil
}

// NewRedactorWithKey constructs a deterministic Redactor for unit testing.
func NewRedactorWithKey(key []byte) (*Redactor, error) {
	if len(key) != 32 {
		return nil, errors.New("fleet redaction key must be 32 bytes")
	}
	var r Redactor
	copy(r.key[:], key)
	return &r, nil
}

// LoadRedactionKeyFile loads a shared 32-byte Enterprise HMAC redaction key
// from a private mode-0600 file (accepting 32 raw bytes or 64 hex characters)
// so multi-replica Hub deployments derive consistent opaque references (ADR 0065).
func LoadRedactionKeyFile(path string) (*Redactor, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("fleet redaction key path must be a clean non-root absolute path")
	}
	raw, err := secretfile.Read(path, 256)
	if err != nil {
		return nil, fmt.Errorf("read fleet redaction key file: %w", err)
	}
	defer clear(raw)
	if len(raw) == 32 {
		return NewRedactorWithKey(raw)
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == 64 {
		decoded, err := hex.DecodeString(trimmed)
		if err != nil || len(decoded) != 32 {
			return nil, errors.New("fleet redaction key file must contain 32 raw bytes or 64 hex characters")
		}
		return NewRedactorWithKey(decoded)
	}
	return nil, errors.New("fleet redaction key file must contain 32 raw bytes or 64 hex characters")
}

// WorkspaceRef returns a stable process-scoped opaque workspace reference
// ("ws_<32 lowercase hex>") bound to both tenantID and workspaceID.
func (r *Redactor) WorkspaceRef(tenantID, workspaceID string) string {
	return "ws_" + r.deriveHex("fleet-ws-v1", fmt.Sprintf("%d:%s:%s", len(tenantID), tenantID, workspaceID), 16)
}

// WorkspaceRefScoped returns a source-scoped opaque workspace reference
// ("ws_<32 lowercase hex>") preventing cross-cluster collisions (ADR 0065).
func (r *Redactor) WorkspaceRefScoped(sourceID, tenantID, workspaceID string) string {
	return "ws_" + r.deriveHex("fleet-ws-v2", lengthPrefixEncode(sourceID, tenantID, workspaceID), 16)
}

// SlotRef returns a stable process-scoped opaque slot reference
// ("slot_<32 lowercase hex>").
func (r *Redactor) SlotRef(slotID string) string {
	return "slot_" + r.deriveHex("fleet-slot-v1", slotID, 16)
}

// SlotRefScoped returns a source- and workspace-scoped opaque slot reference
// ("slot_<32 lowercase hex>") preventing cross-cluster collisions (ADR 0065).
func (r *Redactor) SlotRefScoped(sourceID, workspaceID, slotID string) string {
	return "slot_" + r.deriveHex("fleet-slot-v2", lengthPrefixEncode(sourceID, workspaceID, slotID), 16)
}

// QuarantinedRef returns a stable process-scoped opaque quarantined-slot
// reference ("qslot_<32 lowercase hex>").
func (r *Redactor) QuarantinedRef(slotID string) string {
	return "qslot_" + r.deriveHex("fleet-qslot-v1", slotID, 16)
}

// TenantAlias returns an opaque sanitized tenant alias ("tenant-<16 lowercase hex>").
func (r *Redactor) TenantAlias(tenantID string) string {
	return "tenant-" + r.deriveHex("fleet-tenant-v1", tenantID, 8)
}

// TenantAliasScoped returns a source-scoped sanitized tenant alias
// ("tenant-<16 lowercase hex>") isolating tenant identity across sources (ADR 0065).
func (r *Redactor) TenantAliasScoped(sourceID, tenantID string) string {
	return "tenant-" + r.deriveHex("fleet-tenant-v2", lengthPrefixEncode(sourceID, tenantID), 8)
}

// RecordingRef returns a stable process-scoped opaque recording reference
// ("rec_<32 lowercase hex>").
func (r *Redactor) RecordingRef(recordingID string) string {
	return "rec_" + r.deriveHex("fleet-rec-v1", recordingID, 16)
}

// RecordingRefScoped returns a source-scoped opaque recording reference
// ("rec_<32 lowercase hex>") preventing cross-peer collisions (ADR 0065).
func (r *Redactor) RecordingRefScoped(sourceID, recordingID string) string {
	return "rec_" + r.deriveHex("fleet-rec-v2", lengthPrefixEncode(sourceID, recordingID), 16)
}

// InstanceRef returns a stable process-scoped opaque standalone instance
// reference ("inst_<32 lowercase hex>").
func (r *Redactor) InstanceRef(instanceID string) string {
	return "inst_" + r.deriveHex("fleet-inst-v1", instanceID, 16)
}

// InstanceRefScoped returns a source-scoped opaque standalone instance
// reference ("inst_<32 lowercase hex>") preventing cross-cluster collisions.
func (r *Redactor) InstanceRefScoped(sourceID, instanceID string) string {
	return "inst_" + r.deriveHex("fleet-inst-v2", lengthPrefixEncode(sourceID, instanceID), 16)
}

// ExecJobRef returns a stable process-scoped opaque async exec job reference
// ("job_<24 lowercase hex>") scoped to its parent workspace or instance ID.
func (r *Redactor) ExecJobRef(scopeID, jobID string) string {
	return "job_" + r.deriveHex("fleet-job-v1", lengthPrefixEncode(scopeID, jobID), 12)
}

// ExecJobRefScoped returns a source-scoped opaque async exec job reference
// ("job_<24 lowercase hex>") preventing cross-cluster collisions.
func (r *Redactor) ExecJobRefScoped(sourceID, scopeID, jobID string) string {
	return "job_" + r.deriveHex("fleet-job-v2", lengthPrefixEncode(sourceID, scopeID, jobID), 12)
}

// HolderAlias returns an opaque sanitized control-lease holder alias
// ("holder-<16 lowercase hex>").
func (r *Redactor) HolderAlias(holderSubject string) string {
	return "holder-" + r.deriveHex("fleet-holder-v1", holderSubject, 8)
}

// HolderAliasScoped returns a source-scoped opaque control-lease holder alias
// ("holder-<16 lowercase hex>").
func (r *Redactor) HolderAliasScoped(sourceID, holderSubject string) string {
	return "holder-" + r.deriveHex("fleet-holder-v2", lengthPrefixEncode(sourceID, holderSubject), 8)
}

func lengthPrefixEncode(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&b, "%d:%s;", len(p), p)
	}
	return b.String()
}

// IsValidWorkspaceRef reports whether ref has the exact "ws_<32 lowercase hex>" form.
func IsValidWorkspaceRef(ref string) bool {
	return hasHexRefPrefix(ref, "ws_", 32)
}

// IsValidSlotRef reports whether ref has the exact "slot_<32 lowercase hex>" form.
func IsValidSlotRef(ref string) bool {
	return hasHexRefPrefix(ref, "slot_", 32)
}

// IsValidRecordingRef reports whether ref has the exact "rec_<32 lowercase hex>" form.
func IsValidRecordingRef(ref string) bool {
	return hasHexRefPrefix(ref, "rec_", 32)
}

// IsValidInstanceRef reports whether ref has the exact "inst_<32 lowercase hex>" form.
func IsValidInstanceRef(ref string) bool {
	return hasHexRefPrefix(ref, "inst_", 32)
}

// IsValidExecJobRef reports whether ref has the exact "job_<24 lowercase hex>" form.
func IsValidExecJobRef(ref string) bool {
	return hasHexRefPrefix(ref, "job_", 24)
}

// IsValidHolderAlias reports whether alias has the exact "holder-<16 lowercase hex>" form.
func IsValidHolderAlias(alias string) bool {
	return hasHexRefPrefix(alias, "holder-", 16)
}

func hasHexRefPrefix(ref, prefix string, hexLen int) bool {
	if !strings.HasPrefix(ref, prefix) {
		return false
	}
	h := strings.TrimPrefix(ref, prefix)
	if len(h) != hexLen {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (r *Redactor) deriveHex(domain, value string, numBytes int) string {
	mac := hmac.New(sha256.New, r.key[:])
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(value))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:numBytes])
}
