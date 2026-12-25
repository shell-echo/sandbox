//go:build !nofleet

package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/breakglass"
	"github.com/shell-echo/sandbox/internal/fleet"
)

// ADR0054BreakGlassConsumer is the narrow port matching ADR 0054's separate
// operator-owned internal/breakglass.Controller.Consume method.
type ADR0054BreakGlassConsumer interface {
	Consume(ctx context.Context, consume breakglass.Consume) error
}

// ADR0054BreakGlassAdapter bridges Fleet Console's dependency-inverted
// fleet.BreakGlassVerifier port to ADR 0054's separate operator-owned
// internal/breakglass.Controller WITHOUT internal/fleet or server/fleet ever
// importing internal/breakglass and WITHOUT weakening ADR 0054's persistent
// single-use capability consumption ledger (ADR 0064).
type ADR0054BreakGlassAdapter struct {
	controller    ADR0054BreakGlassConsumer
	targetAgentID string
	targetPrivKey ed25519.PrivateKey
	clock         func() time.Time
}

// NewADR0054BreakGlassAdapter constructs an adapter verifying and atomically
// consuming base64url-encoded ADR 0054 breakglass.Capability payloads against
// the operator-owned break-glass controller.
func NewADR0054BreakGlassAdapter(
	controller ADR0054BreakGlassConsumer,
	targetAgentID string,
	targetPrivKey ed25519.PrivateKey,
	clock func() time.Time,
) (*ADR0054BreakGlassAdapter, error) {
	if controller == nil || strings.TrimSpace(targetAgentID) == "" || len(targetPrivKey) != ed25519.PrivateKeySize {
		return nil, errors.New("ADR 0054 break-glass adapter requires controller, target_agent_id, and ed25519 target private key")
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &ADR0054BreakGlassAdapter{
		controller:    controller,
		targetAgentID: strings.TrimSpace(targetAgentID),
		targetPrivKey: targetPrivKey,
		clock:         clock,
	}, nil
}

// VerifyAndConsume decodes a base64url-encoded ADR 0054 breakglass.Capability,
// verifies its target binding & operation match the Fleet request, signs an
// authenticated Consume request as the Fleet target agent, and atomically
// consumes it against the ADR 0054 controller's persistent single-use ledger.
func (a *ADR0054BreakGlassAdapter) VerifyAndConsume(ctx context.Context, req fleet.BreakGlassVerificationRequest) (fleet.VerifiedBreakGlassTicket, error) {
	if a == nil || a.controller == nil {
		return fleet.VerifiedBreakGlassTicket{}, fleet.ErrBreakGlassDenied
	}
	rawCap, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(req.TicketRaw))
	if err != nil || len(rawCap) == 0 || len(rawCap) > 8<<10 {
		return fleet.VerifiedBreakGlassTicket{}, fleet.ErrBreakGlassInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(rawCap))
	dec.DisallowUnknownFields()
	var capDoc breakglass.Capability
	if err := dec.Decode(&capDoc); err != nil {
		return fleet.VerifiedBreakGlassTicket{}, fleet.ErrBreakGlassInvalid
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return fleet.VerifiedBreakGlassTicket{}, fleet.ErrBreakGlassInvalid
	}
	if capDoc.TargetAgentID != a.targetAgentID {
		return fleet.VerifiedBreakGlassTicket{}, fmt.Errorf("%w: capability target agent mismatch", fleet.ErrBreakGlassDenied)
	}
	if strings.TrimSpace(req.ActorSubject) == "" {
		return fleet.VerifiedBreakGlassTicket{}, fmt.Errorf("%w: missing authenticated actor subject", fleet.ErrBreakGlassDenied)
	}
	if strings.TrimSpace(req.ResourceRef) == "" && strings.TrimSpace(req.RecordingRef) == "" {
		return fleet.VerifiedBreakGlassTicket{}, fmt.Errorf("%w: missing target resource or recording ref", fleet.ErrBreakGlassDenied)
	}
	if strings.TrimSpace(req.Reason) == "" {
		return fleet.VerifiedBreakGlassTicket{}, fmt.Errorf("%w: missing break-glass audit reason", fleet.ErrBreakGlassDenied)
	}
	wantOp := "fleet." + req.Capability
	if capDoc.Operation != wantOp {
		return fleet.VerifiedBreakGlassTicket{}, fmt.Errorf("%w: capability operation %q != %q", fleet.ErrBreakGlassDenied, capDoc.Operation, wantOp)
	}
	// H-02 + M-08: Cryptographically bind requester identity, exact action,
	// exact opaque target, and exact audit reason into ADR 0054's
	// Capability.BindingDigest so a quorum approval for one operator/action/
	// incident/resource can NEVER be replayed for another!
	wantBinding := ComputeADR0054FleetActionBindingDigest(req.ActorSubject, req.Action, req.ResourceRef, req.SlotRef, req.RecordingRef, req.Reason)
	if capDoc.BindingDigest != wantBinding {
		return fleet.VerifiedBreakGlassTicket{}, fmt.Errorf("%w: capability binding digest mismatch", fleet.ErrBreakGlassDenied)
	}

	var jtiBuf [32]byte
	if _, err := rand.Read(jtiBuf[:]); err != nil {
		return fleet.VerifiedBreakGlassTicket{}, err
	}
	consumeReq := breakglass.Consume{
		Protocol:      breakglass.ProtocolID,
		Capability:    capDoc,
		TargetAgentID: a.targetAgentID,
		Deadline:      a.clock().UTC().Add(30 * time.Second).Format(time.RFC3339Nano),
		JTI:           base64.RawURLEncoding.EncodeToString(jtiBuf[:]),
	}
	signedConsume, err := breakglass.NewSignedConsume(consumeReq, a.targetPrivKey)
	if err != nil {
		return fleet.VerifiedBreakGlassTicket{}, fmt.Errorf("sign ADR 0054 consume request: %w", err)
	}
	if err := a.controller.Consume(ctx, signedConsume); err != nil {
		switch {
		case errors.Is(err, breakglass.ErrExpired):
			return fleet.VerifiedBreakGlassTicket{}, fleet.ErrBreakGlassExpired
		case errors.Is(err, breakglass.ErrConsumed):
			return fleet.VerifiedBreakGlassTicket{}, fleet.ErrBreakGlassReplayed
		default:
			return fleet.VerifiedBreakGlassTicket{}, fmt.Errorf("%w: %v", fleet.ErrBreakGlassDenied, err)
		}
	}
	exp, _ := time.Parse(time.RFC3339Nano, capDoc.ExpiresAt)
	return fleet.VerifiedBreakGlassTicket{
		TicketID:       capDoc.CapabilityID,
		RequesterID:    req.ActorSubject,
		ApproverID:     "adr0054-quorum",
		ApprovalDigest: capDoc.Digest,
		ExpiresAt:      exp,
	}, nil
}

// ComputeADR0054FleetBindingDigest produces the canonical "sha256:<hex>" digest
// binding an ADR 0054 break-glass capability to the exact Fleet requester
// identity, opaque target refs, and approved incident reason (H-02).
func ComputeADR0054FleetBindingDigest(actorSubject, resourceRef, slotRef, recordingRef, reason string) string {
	return ComputeADR0054FleetActionBindingDigest(actorSubject, "", resourceRef, slotRef, recordingRef, reason)
}

// ComputeADR0054FleetActionBindingDigest produces the canonical "sha256:<hex>"
// digest binding an ADR 0054 break-glass capability to requester identity,
// exact action (when non-empty), opaque target refs, and incident reason (M-08).
func ComputeADR0054FleetActionBindingDigest(actorSubject, action, resourceRef, slotRef, recordingRef, reason string) string {
	reasonSum := sha256.Sum256([]byte(strings.TrimSpace(reason)))
	trimmedAction := strings.TrimSpace(action)
	if trimmedAction == "" {
		sum := sha256.Sum256([]byte(
			"fleet-target-v2\x00" +
				strings.TrimSpace(actorSubject) + "\x00" +
				strings.TrimSpace(resourceRef) + "\x00" +
				strings.TrimSpace(slotRef) + "\x00" +
				strings.TrimSpace(recordingRef) + "\x00" +
				hex.EncodeToString(reasonSum[:]),
		))
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256([]byte(
		"fleet-target-v3\x00" +
			strings.TrimSpace(actorSubject) + "\x00" +
			trimmedAction + "\x00" +
			strings.TrimSpace(resourceRef) + "\x00" +
			strings.TrimSpace(slotRef) + "\x00" +
			strings.TrimSpace(recordingRef) + "\x00" +
			hex.EncodeToString(reasonSum[:]),
	))
	return "sha256:" + hex.EncodeToString(sum[:])
}
