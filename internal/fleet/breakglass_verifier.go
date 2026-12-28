package fleet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shell-echo/sandbox/internal/secretfile"
)

const (
	maxBreakGlassKeyringBytes    = 64 << 10
	maxBreakGlassTicketBytes     = 8 << 10
	maxBreakGlassConsumedEntries = 100000
	defaultBreakGlassMaxTTL      = 15 * time.Minute
	maxBreakGlassSkew            = 30 * time.Second
	breakGlassSigningDomain      = "sandbox.fleet.breakglass.dual.v1\n"
)

var (
	ErrBreakGlassInvalid  = errors.New("break-glass ticket is invalid or malformed")
	ErrBreakGlassDenied   = errors.New("break-glass ticket authorization denied")
	ErrBreakGlassExpired  = errors.New("break-glass ticket expired")
	ErrBreakGlassReplayed = errors.New("break-glass ticket already consumed")
)

// BreakGlassVerificationRequest binds a submitted cryptographic Break-Glass
// ticket to the exact authenticated Fleet operator, sensitive capability,
// target opaque resource/slot/recording, and audit reason (ADR 0064).
type BreakGlassVerificationRequest struct {
	TicketRaw    string
	ActorSubject string
	Capability   string // frame_preview | live | takeover | playback
	Action       string // optional exact action binding (e.g. slot.recording.playback_grant vs slot.recording.finalize)
	ResourceRef  string
	SlotRef      string
	RecordingRef string
	Reason       string
}

// VerifiedBreakGlassTicket carries verified dual-approval evidence recorded in
// the immutable Fleet AuditLedger.
type VerifiedBreakGlassTicket struct {
	TicketID       string
	RequesterID    string
	ApproverID     string
	ApprovalDigest string
	ExpiresAt      time.Time
}

// DistributedBreakGlassVerifier is an optional marker interface implemented
// ONLY by BreakGlassVerifier implementations backed by shared multi-replica
// replay protection (e.g. ADR 0054 external break-glass controller or shared DB).
// Single-node file-locked verifiers MUST NOT implement this interface (ADR 0065 C1.1).
type DistributedBreakGlassVerifier interface {
	BreakGlassVerifier
	IsDistributedBreakGlass() bool
}

// BreakGlassVerifier is the dependency-inverted cryptographic Break-Glass
// verification and atomic single-use consumption port (ADR 0064).
//
// Implementations include:
//   - DualApprovalBreakGlassVerifier (built-in Ed25519 dual-approval verifier)
//   - Composition-root adapter bridging to ADR 0054's separate operator-owned
//     internal/breakglass.Controller without violating archguard boundaries.
type BreakGlassVerifier interface {
	VerifyAndConsume(ctx context.Context, req BreakGlassVerificationRequest) (VerifiedBreakGlassTicket, error)
}

// DualApprovalTicket is the signed Ed25519 dual-approval Break-Glass envelope.
// Both requester and a distinct approver MUST sign the exact canonical payload.
type DualApprovalTicket struct {
	Version            int    `json:"version"`
	TicketID           string `json:"ticket_id"`
	RequesterID        string `json:"requester_id"`
	ApproverID         string `json:"approver_id"`
	Capability         string `json:"capability"` // frame_preview | live | takeover | playback
	Action             string `json:"action,omitempty"`
	ResourceRef        string `json:"resource_ref,omitempty"`
	SlotRef            string `json:"slot_ref,omitempty"`
	RecordingRef       string `json:"recording_ref,omitempty"`
	ReasonSHA256       string `json:"reason_sha256"`
	IssuedAt           string `json:"issued_at"`
	ExpiresAt          string `json:"expires_at"`
	Nonce              string `json:"nonce"`
	RequesterSignature string `json:"requester_signature"`
	ApproverSignature  string `json:"approver_signature"`
}

type dualApprovalCanonicalPayload struct {
	Version      int    `json:"version"`
	TicketID     string `json:"ticket_id"`
	RequesterID  string `json:"requester_id"`
	ApproverID   string `json:"approver_id"`
	Capability   string `json:"capability"`
	Action       string `json:"action,omitempty"`
	ResourceRef  string `json:"resource_ref,omitempty"`
	SlotRef      string `json:"slot_ref,omitempty"`
	RecordingRef string `json:"recording_ref,omitempty"`
	ReasonSHA256 string `json:"reason_sha256"`
	IssuedAt     string `json:"issued_at"`
	ExpiresAt    string `json:"expires_at"`
	Nonce        string `json:"nonce"`
}

// BreakGlassKeyringFile is the mode-0600 JSON keyring pinning distinct
// requester and approver Ed25519 public keys.
type BreakGlassKeyringFile struct {
	Version    int               `json:"version"`
	Requesters map[string]string `json:"requesters"` // subject -> base64url or hex 32-byte Ed25519 pubkey
	Approvers  map[string]string `json:"approvers"`  // subject -> base64url or hex 32-byte Ed25519 pubkey
}

// DualApprovalBreakGlassVerifier enforces cryptographic Ed25519 dual-approval
// Break-Glass verification with separation of duties and single-writer durable
// single-use replay protection via exclusive flock + fsync (ADR 0064, H-03).
type DualApprovalBreakGlassVerifier struct {
	mu           sync.Mutex
	requesters   map[string]ed25519.PublicKey
	approvers    map[string]ed25519.PublicKey
	maxTicketTTL time.Duration
	clock        func() time.Time
	consumed     map[string]time.Time // ticketDigest -> expiresAt (pruned only after expiry, M-04)
	consumedFile *os.File
	closed       bool
	faulted      bool
}

// DualApprovalVerifierConfig configures a DualApprovalBreakGlassVerifier.
type DualApprovalVerifierConfig struct {
	KeyringFile  string
	KeyringBytes []byte // optional in-memory keyring for tests
	ConsumedFile string // mode-0600 append-only replay ledger (fsynced on consume)
	MaxTicketTTL time.Duration
	Clock        func() time.Time
}

// NewDualApprovalBreakGlassVerifier loads pinned Ed25519 requester/approver
// public keys and replays any persisted single-use consumption ledger.
func NewDualApprovalBreakGlassVerifier(cfg DualApprovalVerifierConfig) (*DualApprovalBreakGlassVerifier, error) {
	var raw []byte
	if len(cfg.KeyringBytes) > 0 {
		raw = cfg.KeyringBytes
	} else {
		var err error
		raw, err = secretfile.Read(cfg.KeyringFile, maxBreakGlassKeyringBytes)
		if err != nil {
			return nil, errors.New("load break-glass keyring: invalid or unreadable private mode-0600 file")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc BreakGlassKeyringFile
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse break-glass keyring: %w", err)
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, errors.New("parse break-glass keyring: trailing data")
	}
	if doc.Version != 1 || len(doc.Requesters) == 0 || len(doc.Approvers) == 0 {
		return nil, errors.New("break-glass keyring requires version=1 and non-empty requesters and approvers maps")
	}
	reqs := make(map[string]ed25519.PublicKey, len(doc.Requesters))
	for sub, rawKey := range doc.Requesters {
		if err := validateAdminSubject(sub); err != nil {
			return nil, fmt.Errorf("break-glass requester %q: %w", sub, err)
		}
		pub, err := parseEd25519PublicKey(rawKey)
		if err != nil {
			return nil, fmt.Errorf("break-glass requester %q key: %w", sub, err)
		}
		reqs[sub] = pub
	}
	apps := make(map[string]ed25519.PublicKey, len(doc.Approvers))
	for sub, rawKey := range doc.Approvers {
		if err := validateAdminSubject(sub); err != nil {
			return nil, fmt.Errorf("break-glass approver %q: %w", sub, err)
		}
		pub, err := parseEd25519PublicKey(rawKey)
		if err != nil {
			return nil, fmt.Errorf("break-glass approver %q key: %w", sub, err)
		}
		apps[sub] = pub
	}

	maxTTL := cfg.MaxTicketTTL
	if maxTTL <= 0 {
		maxTTL = defaultBreakGlassMaxTTL
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	consumed := make(map[string]time.Time)
	var consumedFile *os.File
	if cfg.ConsumedFile != "" {
		if !filepath.IsAbs(cfg.ConsumedFile) || filepath.Clean(cfg.ConsumedFile) != cfg.ConsumedFile || cfg.ConsumedFile == "/" {
			return nil, errors.New("break-glass consumed_file must be a clean non-root absolute path")
		}
		// H-03: Open and acquire exclusive advisory flock BEFORE replaying the
		// consumed-ticket ledger so a previous writer cannot append between read and lock.
		f, err := openPrivateAuditReadWriteFile(cfg.ConsumedFile)
		if err != nil {
			return nil, fmt.Errorf("open break-glass consumed_file: %w", err)
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = f.Close()
			return nil, errors.New("break-glass consumed_file is exclusively locked by another process; use a shared transactional store for multi-replica deployments")
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
			return nil, fmt.Errorf("seek break-glass consumed_file: %w", err)
		}
		if err := loadConsumedDigestsFromReader(f, clock().UTC(), consumed); err != nil {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
			return nil, err
		}
		consumedFile = f
	}

	return &DualApprovalBreakGlassVerifier{
		requesters:   reqs,
		approvers:    apps,
		maxTicketTTL: maxTTL,
		clock:        clock,
		consumed:     consumed,
		consumedFile: consumedFile,
	}, nil
}

// Close marks the verifier closed, releases its advisory flock, and closes any
// backing single-use consumption ledger file (M-05).
func (v *DualApprovalBreakGlassVerifier) Close() error {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closed = true
	if v.consumedFile == nil {
		return nil
	}
	_ = syscall.Flock(int(v.consumedFile.Fd()), syscall.LOCK_UN)
	err := v.consumedFile.Close()
	v.consumedFile = nil
	return err
}

// VerifyAndConsume cryptographically verifies both requester and approver
// Ed25519 signatures, enforces strict separation of duties, binds the ticket
// to actor/capability/resource/slot/reason/TTL, and atomically records
// single-use consumption to prevent replay.
func (v *DualApprovalBreakGlassVerifier) VerifyAndConsume(ctx context.Context, req BreakGlassVerificationRequest) (VerifiedBreakGlassTicket, error) {
	if ctx != nil && ctx.Err() != nil {
		return VerifiedBreakGlassTicket{}, ctx.Err()
	}
	if v == nil {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassDenied
	}
	rawStr := strings.TrimSpace(req.TicketRaw)
	if rawStr == "" || len(rawStr) > maxBreakGlassTicketBytes*2 {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	ticketJSON, err := base64.RawURLEncoding.DecodeString(rawStr)
	if err != nil || len(ticketJSON) == 0 || len(ticketJSON) > maxBreakGlassTicketBytes {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(ticketJSON))
	dec.DisallowUnknownFields()
	var ticket DualApprovalTicket
	if err := dec.Decode(&ticket); err != nil {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	if ticket.Version != 1 {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	ticketID, err := ValidateTicketID(ticket.TicketID, true)
	if err != nil || ticketID == "" {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	if len(ticket.Nonce) < 16 || len(ticket.Nonce) > 128 || strings.TrimSpace(ticket.Nonce) != ticket.Nonce {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	// Strict dual-control separation of duties: requester and approver MUST be distinct!
	if ticket.RequesterID == "" || ticket.ApproverID == "" || ticket.RequesterID == ticket.ApproverID {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: requester and approver must be distinct identities", ErrBreakGlassDenied)
	}
	// Caller must be the ticket's exact requester!
	if req.ActorSubject == "" || ticket.RequesterID != req.ActorSubject {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket requester does not match authenticated operator", ErrBreakGlassDenied)
	}
	// C-01: Exact capability + mandatory non-empty target binding!
	// Neither the request nor the ticket may omit all target refs, and every
	// target ref field must match identically (no wildcard or partial bindings).
	if ticket.Capability != req.Capability {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket capability mismatch", ErrBreakGlassDenied)
	}
	if strings.TrimSpace(req.Action) != "" && ticket.Action != req.Action {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket action mismatch", ErrBreakGlassDenied)
	}
	if strings.TrimSpace(req.Action) == "" && strings.TrimSpace(ticket.Action) != "" {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: unexpected ticket action binding", ErrBreakGlassDenied)
	}
	if strings.TrimSpace(req.ResourceRef) == "" && strings.TrimSpace(req.RecordingRef) == "" {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: break-glass request requires an explicit target ref", ErrBreakGlassDenied)
	}
	if strings.TrimSpace(ticket.ResourceRef) == "" && strings.TrimSpace(ticket.RecordingRef) == "" {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket missing target resource or recording ref", ErrBreakGlassDenied)
	}
	if ticket.ResourceRef != req.ResourceRef {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket resource_ref mismatch", ErrBreakGlassDenied)
	}
	if ticket.SlotRef != req.SlotRef {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket slot_ref mismatch", ErrBreakGlassDenied)
	}
	if ticket.RecordingRef != req.RecordingRef {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket recording_ref mismatch", ErrBreakGlassDenied)
	}
	// Bind audit reason digest so a ticket approved for one incident cannot be reused for another!
	reasonSum := sha256.Sum256([]byte(strings.TrimSpace(req.Reason)))
	wantReasonHex := hex.EncodeToString(reasonSum[:])
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(ticket.ReasonSHA256)), []byte(wantReasonHex)) != 1 {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket reason_sha256 mismatch", ErrBreakGlassDenied)
	}

	issuedAt, err := time.Parse(time.RFC3339Nano, ticket.IssuedAt)
	if err != nil {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, ticket.ExpiresAt)
	if err != nil {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	now := v.clock().UTC()
	if !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > v.maxTicketTTL {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket TTL out of bounds", ErrBreakGlassDenied)
	}
	if issuedAt.After(now.Add(maxBreakGlassSkew)) {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket issued in the future", ErrBreakGlassDenied)
	}
	if !now.Before(expiresAt) {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassExpired
	}

	signingMsg, approvalDigest, err := canonicalBreakGlassMessage(ticket)
	if err != nil {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	reqSig, err := base64.RawURLEncoding.DecodeString(ticket.RequesterSignature)
	if err != nil || len(reqSig) != ed25519.SignatureSize {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}
	appSig, err := base64.RawURLEncoding.DecodeString(ticket.ApproverSignature)
	if err != nil || len(appSig) != ed25519.SignatureSize {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassInvalid
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.closed || v.faulted {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: break-glass verifier is closed or faulted", ErrBreakGlassDenied)
	}
	// M-07: Re-verify ticket temporal validity AFTER acquiring mutex so waiting
	// behind slow disk I/O can never consume an expired ticket.
	now = v.clock().UTC()
	if issuedAt.After(now.Add(maxBreakGlassSkew)) {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: ticket issued in the future", ErrBreakGlassDenied)
	}
	if !now.Before(expiresAt) {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassExpired
	}

	reqPub, ok := v.requesters[ticket.RequesterID]
	if !ok {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: unknown requester key", ErrBreakGlassDenied)
	}
	appPub, ok := v.approvers[ticket.ApproverID]
	if !ok {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: unknown approver key", ErrBreakGlassDenied)
	}
	if subtle.ConstantTimeCompare(reqPub, appPub) == 1 {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: requester and approver keys must be distinct", ErrBreakGlassDenied)
	}
	if !ed25519.Verify(reqPub, signingMsg, reqSig) {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: invalid requester signature", ErrBreakGlassDenied)
	}
	if !ed25519.Verify(appPub, signingMsg, appSig) {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: invalid approver signature", ErrBreakGlassDenied)
	}

	// Single-use replay check & atomic durable consumption!
	if _, already := v.consumed[approvalDigest]; already {
		return VerifiedBreakGlassTicket{}, ErrBreakGlassReplayed
	}
	// Prune already-expired tickets from the in-memory replay set if near ceiling
	// (expired tickets are already rejected by timestamp checks above, M-04).
	if len(v.consumed) >= maxBreakGlassConsumedEntries {
		for dig, exp := range v.consumed {
			if !exp.IsZero() && !now.Before(exp) {
				delete(v.consumed, dig)
			}
		}
	}
	if len(v.consumed) >= maxBreakGlassConsumedEntries {
		return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: consumed ledger capacity exhausted", ErrBreakGlassDenied)
	}
	if v.consumedFile != nil {
		rec := struct {
			Digest     string    `json:"digest"`
			TicketID   string    `json:"ticket_id"`
			ConsumedAt time.Time `json:"consumed_at"`
			ExpiresAt  time.Time `json:"expires_at,omitempty"`
		}{
			Digest:     approvalDigest,
			TicketID:   ticketID,
			ConsumedAt: now,
			ExpiresAt:  expiresAt,
		}
		line, mErr := json.Marshal(rec)
		if mErr != nil {
			return VerifiedBreakGlassTicket{}, mErr
		}
		line = append(line, '\n')
		if n, wErr := v.consumedFile.Write(line); wErr != nil || n != len(line) {
			v.faulted = true
			return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: persist break-glass consumption failed", ErrBreakGlassDenied)
		}
		if sErr := v.consumedFile.Sync(); sErr != nil {
			v.faulted = true
			return VerifiedBreakGlassTicket{}, fmt.Errorf("%w: fsync break-glass consumption failed", ErrBreakGlassDenied)
		}
	}
	v.consumed[approvalDigest] = expiresAt

	return VerifiedBreakGlassTicket{
		TicketID:       ticketID,
		RequesterID:    ticket.RequesterID,
		ApproverID:     ticket.ApproverID,
		ApprovalDigest: approvalDigest,
		ExpiresAt:      expiresAt,
	}, nil
}

// SignDualApprovalTicket constructs and base64url-encodes a signed
// DualApprovalTicket using distinct requester and approver Ed25519 private keys.
func SignDualApprovalTicket(ticket DualApprovalTicket, requesterPriv, approverPriv ed25519.PrivateKey) (string, error) {
	ticket.Version = 1
	msg, _, err := canonicalBreakGlassMessage(ticket)
	if err != nil {
		return "", err
	}
	ticket.RequesterSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(requesterPriv, msg))
	ticket.ApproverSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(approverPriv, msg))
	raw, err := json.Marshal(ticket)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func canonicalBreakGlassMessage(t DualApprovalTicket) ([]byte, string, error) {
	payload := dualApprovalCanonicalPayload{
		Version:      t.Version,
		TicketID:     t.TicketID,
		RequesterID:  t.RequesterID,
		ApproverID:   t.ApproverID,
		Capability:   t.Capability,
		Action:       t.Action,
		ResourceRef:  t.ResourceRef,
		SlotRef:      t.SlotRef,
		RecordingRef: t.RecordingRef,
		ReasonSHA256: strings.ToLower(t.ReasonSHA256),
		IssuedAt:     t.IssuedAt,
		ExpiresAt:    t.ExpiresAt,
		Nonce:        t.Nonce,
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	msg := make([]byte, 0, len(breakGlassSigningDomain)+len(canonical))
	msg = append(msg, breakGlassSigningDomain...)
	msg = append(msg, canonical...)
	sum := sha256.Sum256(msg)
	return msg, hex.EncodeToString(sum[:]), nil
}

func parseEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty ed25519 public key")
	}
	if len(trimmed) == 64 {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	b, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		b, err = base64.StdEncoding.DecodeString(trimmed)
	}
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key encoding or length")
	}
	return ed25519.PublicKey(b), nil
}

func loadConsumedDigestsFromReader(r io.Reader, now time.Time, out map[string]time.Time) error {
	br := bufio.NewReaderSize(r, 32<<10)
	for {
		line, _, rErr := readBoundedLine(br, 4096)
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return fmt.Errorf("read break-glass consumed_file: %w", rErr)
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var rec struct {
				Digest     string    `json:"digest"`
				TicketID   string    `json:"ticket_id"`
				ConsumedAt time.Time `json:"consumed_at"`
				ExpiresAt  time.Time `json:"expires_at,omitempty"`
			}
			if err := json.Unmarshal(trimmed, &rec); err != nil || len(rec.Digest) != 64 {
				return errors.New("corrupted break-glass consumed_file record")
			}
			// M-01: Expired historical tickets are already rejected by timestamp
			// validation and must not exhaust the active replay set ceiling on restart.
			if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
				if errors.Is(rErr, io.EOF) {
					break
				}
				continue
			}
			out[rec.Digest] = rec.ExpiresAt
			if len(out) > maxBreakGlassConsumedEntries {
				return errors.New("break-glass consumed_file exceeds maximum active entry ceiling")
			}
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
	}
	return nil
}
