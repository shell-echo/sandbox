package fleet

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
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

// WorkspaceRef returns a stable process-scoped opaque workspace reference
// ("ws_<32 lowercase hex>") bound to both tenantID and workspaceID.
func (r *Redactor) WorkspaceRef(tenantID, workspaceID string) string {
	return "ws_" + r.deriveHex("fleet-ws-v1", fmt.Sprintf("%d:%s:%s", len(tenantID), tenantID, workspaceID), 16)
}

// SlotRef returns a stable process-scoped opaque slot reference
// ("slot_<32 lowercase hex>").
func (r *Redactor) SlotRef(slotID string) string {
	return "slot_" + r.deriveHex("fleet-slot-v1", slotID, 16)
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

// RecordingRef returns a stable process-scoped opaque recording reference
// ("rec_<32 lowercase hex>").
func (r *Redactor) RecordingRef(recordingID string) string {
	return "rec_" + r.deriveHex("fleet-rec-v1", recordingID, 16)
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
