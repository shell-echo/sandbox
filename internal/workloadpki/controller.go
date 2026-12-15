package workloadpki

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/securityprincipal"
)

const (
	LedgerSchema          = "sandbox-runtime.workload-certificate-ledger.v1"
	certificateActive     = "active"
	certificateRevoked    = "revoked"
	certificateExpired    = "expired"
	maxControllerPolicies = 128
	maxLedgerRecords      = 8192
	maxActiveCertificates = 2
)

type CertificateAuthority interface {
	Issue(context.Context, Policy, []byte, time.Duration) (IssuedCertificate, error)
	Revocations(context.Context) (RevocationSnapshot, error)
	Revoke(context.Context, string) error
}

// PolicyIssuerAuthority is the production multi-issuer capability. The v1
// request already authenticates PolicyID; no caller-selected Vault path or
// issuer is added to the wire protocol.
type PolicyIssuerAuthority interface {
	ValidatePolicyIssuers([]Policy) error
	PolicyRevocations(context.Context, Policy) (RevocationSnapshot, error)
}

// PeerIssuerAuthority is an optional, read-only capability. It must never
// accept a caller-supplied Vault path, issuer reference, or token.
type PeerIssuerAuthority interface {
	ValidatePeerSources([]securityprofile.PeerCRLSource) error
	PeerIssuerCertificate(context.Context, string) ([]byte, error)
	PeerRevocations(context.Context, string, []byte) (RevocationSnapshot, error)
}

type ControllerConfig struct {
	LedgerPath       string
	Policies         []Policy
	Authority        CertificateAuthority
	ControllerKeyID  string
	ControllerKey    ed25519.PrivateKey
	Now              func() time.Time
	MaximumActive    int
	MaximumLedgerAge time.Duration
	PeerCRLProfile   *securityprofile.Profile
	PeerCRLSources   *securityprofile.PeerCRLSources
}

type Controller struct {
	permit           chan struct{}
	ledgerPath       string
	policies         map[string]Policy
	authority        CertificateAuthority
	controllerKeyID  string
	controllerKey    ed25519.PrivateKey
	now              func() time.Time
	maximumActive    int
	maximumLedgerAge time.Duration
	quiescing        bool
	quiesceErr       error
	ledger           Ledger
	peerCRL          *controllerPeerCRLBinding
}

// Both typed admission paths compile to this immutable, version-independent
// binding. Request handling never infers admission from a v1 Profile pointer.
type controllerPeerCRLBinding struct {
	profileDigest string
	sources       []securityprofile.PeerCRLSource
	identity      peerCRLSourceAuthorizer
}

type peerCRLSourceAuthorizer interface {
	AuthorizedSourceID(profileDigest, mappingDigest, edgeID, localPrincipalDigest,
		direction, peerAnchorID, issuerDigest, postgresOwner string) (string, error)
	MappingDigest() string
}

func NewController(config ControllerConfig) (*Controller, error) {
	// The legacy entry point may operate without a peer-CRL profile for its
	// existing component callers. New private v2 roles must never use that
	// path to bypass the explicit Profile-v2 source/image admission hold.
	for _, policy := range config.Policies {
		if policy.Subject.Kind == securityprincipal.KindDockerControl || policy.Subject.Kind == securityprincipal.KindArtifactScanner ||
			policy.Requester.Name == "provider_docker_control_tls_agent" || policy.Requester.Name == "provider_artifact_scanner_tls_agent" {
			return nil, ErrUnavailable
		}
	}
	if (config.PeerCRLProfile == nil) != (config.PeerCRLSources == nil) {
		return nil, ErrUnavailable
	}
	var binding *controllerPeerCRLBinding
	if config.PeerCRLProfile != nil {
		profile, sources, identity, err := securityprofile.CompilePrivatePeerCRLAuthorizer(
			*config.PeerCRLProfile, *config.PeerCRLSources)
		if err != nil {
			return nil, ErrUnavailable
		}
		binding = &controllerPeerCRLBinding{profileDigest: profile.ProfileDigest, sources: sources.Sources, identity: identity}
	}
	return newController(config, binding)
}

func freezeControllerPolicies(input []Policy) []Policy {
	policies := make([]Policy, len(input))
	for i, policy := range input {
		policy.PublicKey = append(ed25519.PublicKey(nil), policy.PublicKey...)
		policy.DNSNames = append([]string(nil), policy.DNSNames...)
		policy.Usages = append([]string(nil), policy.Usages...)
		policies[i] = policy
	}
	return policies
}

func newController(config ControllerConfig, binding *controllerPeerCRLBinding) (*Controller, error) {
	if config.Authority == nil || !namePattern.MatchString(config.ControllerKeyID) || len(config.ControllerKey) != ed25519.PrivateKeySize ||
		config.Now == nil || config.Now().IsZero() || len(config.Policies) < 1 || len(config.Policies) > maxControllerPolicies ||
		config.MaximumActive < 1 || config.MaximumActive > maxActiveCertificates || config.MaximumLedgerAge < time.Hour || config.MaximumLedgerAge > 7*24*time.Hour {
		return nil, ErrUnavailable
	}
	// Freeze policy purpose/owner and signature authority before validating
	// issuer mappings. A caller cannot mutate these slices between validation
	// and the controller's later read-only request path.
	config.Policies = freezeControllerPolicies(config.Policies)
	if binding != nil {
		peerAuthority, ok := config.Authority.(PeerIssuerAuthority)
		if !ok {
			return nil, ErrUnavailable
		}
		policyAuthority, ok := config.Authority.(PolicyIssuerAuthority)
		if !ok || policyAuthority.ValidatePolicyIssuers(config.Policies) != nil {
			return nil, ErrUnavailable
		}
		if peerAuthority.ValidatePeerSources(binding.sources) != nil {
			return nil, ErrUnavailable
		}
	}
	controller := &Controller{permit: make(chan struct{}, 1), ledgerPath: config.LedgerPath, policies: make(map[string]Policy, len(config.Policies)), authority: config.Authority,
		controllerKeyID: config.ControllerKeyID, controllerKey: append(ed25519.PrivateKey(nil), config.ControllerKey...), now: config.Now,
		maximumActive: config.MaximumActive, maximumLedgerAge: config.MaximumLedgerAge, peerCRL: binding}
	controller.permit <- struct{}{}
	for _, policy := range config.Policies {
		if policy.Validate() != nil {
			controller.Close()
			return nil, ErrUnavailable
		}
		if _, duplicate := controller.policies[policy.ID]; duplicate {
			controller.Close()
			return nil, ErrUnavailable
		}
		controller.policies[policy.ID] = policy
	}
	ledger, err := loadLedger(config.LedgerPath)
	if err != nil {
		controller.Close()
		return nil, err
	}
	controller.ledger = ledger
	if controller.ledger.Schema == "" {
		controller.ledger = Ledger{Schema: LedgerSchema, Revision: 1}
		if err := saveLedger(controller.ledgerPath, controller.ledger); err != nil {
			controller.Close()
			return nil, err
		}
	}
	if controller.validateLedger() != nil {
		controller.Close()
		return nil, ErrUnavailable
	}
	controller.quiescing = controller.ledger.QuiescedAt != nil
	return controller, nil
}

func (c *Controller) Close() {
	if c == nil {
		return
	}
	clear(c.controllerKey)
	c.controllerKey = nil
	for id, policy := range c.policies {
		clear(policy.PublicKey)
		delete(c.policies, id)
	}
}

// BeginQuiesce closes issuance while retaining authenticated revocation and
// fixed-issuer CRL reads. The caller must keep the listener and Vault authority
// alive until those operations have drained or terminal cleanup takes over.
func (c *Controller) BeginQuiesce(ctx context.Context) error {
	if err := c.acquire(ctx); err != nil {
		return err
	}
	defer c.release()
	if c.quiescing {
		return c.quiesceErr
	}
	c.quiescing = true
	now := c.now().UTC()
	c.ledger.QuiescedAt = &now
	if err := c.persist(); err != nil {
		c.quiesceErr = ErrUnavailable
		return c.quiesceErr
	}
	return nil
}

func (c *Controller) Handle(ctx context.Context, request Request, peerUID, peerGID uint32) (Response, error) {
	if err := c.acquireRequest(ctx, request.Deadline); err != nil {
		return Response{}, err
	}
	defer c.release()
	now := c.now().UTC()
	policy, known := c.policies[request.PolicyID]
	if !known || policy.ExpectedUID != peerUID || policy.ExpectedGID != peerGID || request.Validate(policy, now) != nil {
		return c.errorResponse(request, StatusDenied, ErrDenied)
	}
	if c.quiescing && request.Type == IssueType {
		return c.errorResponse(request, StatusDenied, ErrDenied)
	}
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	if !c.consumeReplay(request.Nonce, request.Deadline, now) {
		return c.errorResponse(request, StatusDenied, ErrDenied)
	}
	// Persist replay consumption before any PKI operation. A crash may consume
	// one nonce but can never replay an issuance or revocation mutation.
	if err := c.persist(); err != nil {
		return c.errorResponse(request, StatusUnavailable, ErrUnavailable)
	}
	deadline, _ := parseTime(request.Deadline)
	operationContext, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	switch request.Type {
	case IssueType:
		return c.issue(operationContext, request, policy, now)
	case RevocationsType:
		return c.revocations(operationContext, request, policy)
	case RevokeType:
		return c.revoke(operationContext, request, policy, now)
	default:
		return c.errorResponse(request, StatusDenied, ErrDenied)
	}
}

func (c *Controller) issue(ctx context.Context, request Request, policy Policy, now time.Time) (Response, error) {
	active := 0
	for index := range c.ledger.Certificates {
		record := &c.ledger.Certificates[index]
		if record.PolicyID == policy.ID && record.State == certificateActive {
			if !record.NotAfter.After(now) {
				record.State = certificateExpired
				continue
			}
			active++
		}
	}
	if active >= c.maximumActive {
		return c.errorResponse(request, StatusDenied, ErrDenied)
	}
	issued, err := c.authority.Issue(ctx, policy, request.CSRPEM, time.Duration(request.RequestedTTLSeconds)*time.Second)
	if err != nil || validateAuthorityIssue(issued, now, time.Duration(request.RequestedTTLSeconds)*time.Second) != nil {
		issued.Destroy()
		return c.errorResponse(request, StatusUnavailable, normalizeAuthorityError(err))
	}
	defer issued.Destroy()
	verifiedResponse := Response{Type: CertificateType, Status: StatusOK, IssuerRevision: issued.IssuerRevision,
		CertificatePEM: issued.CertificatePEM, IssuingCAPEM: issued.IssuingCAPEM,
		CAChainPEM: issued.CAChainPEM, Serial: issued.Serial,
		NotBefore: issued.NotBefore.Format(time.RFC3339Nano), NotAfter: issued.NotAfter.Format(time.RFC3339Nano)}
	if validateIssuedCertificate(verifiedResponse, request, policy, now) != nil {
		_ = c.authority.Revoke(context.WithoutCancel(ctx), issued.Serial)
		return c.errorResponse(request, StatusUnavailable, ErrUnavailable)
	}
	record := CertificateRecord{Serial: issued.Serial, AgentID: policy.Requester.Name, RequesterDigest: policy.Requester.Digest(), PolicyID: policy.ID,
		Principal: policy.Subject.Name, SubjectDigest: policy.Subject.Digest(),
		IssuerRevision: issued.IssuerRevision, CertificateDigest: certificateDigest(issued.CertificatePEM), NotBefore: issued.NotBefore,
		NotAfter: issued.NotAfter, IssuedAt: now, State: certificateActive}
	for _, existing := range c.ledger.Certificates {
		if existing.Serial == record.Serial {
			_ = c.authority.Revoke(context.WithoutCancel(ctx), issued.Serial)
			return c.errorResponse(request, StatusUnavailable, ErrUnavailable)
		}
	}
	c.ledger.Certificates = append(c.ledger.Certificates, record)
	if err := c.persist(); err != nil {
		_ = c.authority.Revoke(context.WithoutCancel(ctx), issued.Serial)
		return c.errorResponse(request, StatusUnavailable, ErrUnavailable)
	}
	return c.successResponse(request, Response{Type: CertificateType, Status: StatusOK, IssuerRevision: issued.IssuerRevision,
		CertificatePEM: append([]byte(nil), issued.CertificatePEM...), IssuingCAPEM: append([]byte(nil), issued.IssuingCAPEM...),
		CAChainPEM: append([]byte(nil), issued.CAChainPEM...), Serial: issued.Serial, NotBefore: issued.NotBefore.Format(time.RFC3339Nano),
		NotAfter: issued.NotAfter.Format(time.RFC3339Nano)})
}

func (c *Controller) revocations(ctx context.Context, request Request, policy Policy) (Response, error) {
	var snapshot RevocationSnapshot
	var err error
	if c.peerCRL != nil {
		snapshot, err = c.authority.(PolicyIssuerAuthority).PolicyRevocations(ctx, policy)
	} else {
		snapshot, err = c.authority.Revocations(ctx)
	}
	if err != nil || len(snapshot.DER) < 1 || snapshot.ThisUpdate.IsZero() || snapshot.NextUpdate.IsZero() || !snapshot.NextUpdate.After(snapshot.ThisUpdate) {
		snapshot.Destroy()
		return c.errorResponse(request, StatusUnavailable, normalizeAuthorityError(err))
	}
	defer snapshot.Destroy()
	return c.successResponse(request, Response{Type: RevocationSnapshotType, Status: StatusOK, IssuerRevision: snapshot.IssuerRevision,
		CRLDER: append([]byte(nil), snapshot.DER...), CRLThisUpdate: snapshot.ThisUpdate.Format(time.RFC3339Nano), CRLNextUpdate: snapshot.NextUpdate.Format(time.RFC3339Nano)})
}

func (c *Controller) revoke(ctx context.Context, request Request, policy Policy, now time.Time) (Response, error) {
	index := -1
	for candidate := range c.ledger.Certificates {
		record := c.ledger.Certificates[candidate]
		if record.Serial == request.Serial && record.AgentID == policy.Requester.Name && record.RequesterDigest == policy.Requester.Digest() &&
			record.PolicyID == policy.ID && record.Principal == policy.Subject.Name && record.SubjectDigest == policy.Subject.Digest() && record.State == certificateActive {
			index = candidate
			break
		}
	}
	if index < 0 {
		return c.errorResponse(request, StatusDenied, ErrDenied)
	}
	if err := c.authority.Revoke(ctx, request.Serial); err != nil {
		return c.errorResponse(request, StatusUnavailable, normalizeAuthorityError(err))
	}
	c.ledger.Certificates[index].State = certificateRevoked
	c.ledger.Certificates[index].RevokedAt = now
	if err := c.persist(); err != nil {
		return c.errorResponse(request, StatusUnavailable, ErrUnavailable)
	}
	return c.successResponse(request, Response{Type: RevokedType, Status: StatusOK,
		IssuerRevision: c.ledger.Certificates[index].IssuerRevision, Serial: request.Serial, Revoked: true})
}

func (c *Controller) Reap(ctx context.Context) error {
	if err := c.acquire(ctx); err != nil {
		return err
	}
	defer c.release()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := c.now().UTC()
	changed := false
	for index := range c.ledger.Certificates {
		record := &c.ledger.Certificates[index]
		if record.State == certificateActive && !record.NotAfter.After(now) {
			record.State = certificateExpired
			changed = true
		}
	}
	keptReplays := c.ledger.Replays[:0]
	for _, replay := range c.ledger.Replays {
		if replay.ExpiresAt.Add(c.maximumLedgerAge).After(now) {
			keptReplays = append(keptReplays, replay)
		} else {
			changed = true
		}
	}
	c.ledger.Replays = keptReplays
	if changed {
		return c.persist()
	}
	return nil
}

// The single permit preserves the controller's existing serialized replay,
// authority and ledger transaction. Unlike a mutex wait, admission can stop
// before any mutation when the caller's deadline or cancellation fires.
func (c *Controller) acquire(ctx context.Context) error {
	if c == nil || c.permit == nil || ctx == nil {
		return ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.permit:
		if err := ctx.Err(); err != nil {
			c.release()
			return err
		}
		return nil
	}
}

// A parseable, locally valid request deadline also bounds permit waiting.
// This preliminary deadline is never authorization: signature, peer identity
// and current validity are still checked under the acquired permit.
func (c *Controller) acquireRequest(ctx context.Context, deadlineValue string) error {
	if c == nil || ctx == nil || c.now == nil {
		return ErrUnavailable
	}
	deadline, err := parseTime(deadlineValue)
	now := c.now().UTC()
	if err != nil || !deadline.After(now) || deadline.After(now.Add(time.Minute)) {
		return c.acquire(ctx)
	}
	waitContext, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	return c.acquire(waitContext)
}

func (c *Controller) release() {
	c.permit <- struct{}{}
}

func (c *Controller) consumeReplay(nonce, deadlineValue string, now time.Time) bool {
	deadline, err := parseTime(deadlineValue)
	if err != nil {
		return false
	}
	for _, replay := range c.ledger.Replays {
		if replay.Nonce == nonce {
			return false
		}
	}
	if len(c.ledger.Replays) >= maxLedgerRecords {
		return false
	}
	c.ledger.Replays = append(c.ledger.Replays, ReplayRecord{Nonce: nonce, ExpiresAt: deadline, AcceptedAt: now})
	return true
}

func (c *Controller) successResponse(request Request, response Response) (Response, error) {
	sealed, err := NewResponse(request, response, c.controllerKeyID, c.controllerKey)
	if err != nil {
		return Response{}, ErrUnavailable
	}
	return sealed, nil
}

func (c *Controller) errorResponse(request Request, status string, result error) (Response, error) {
	sealed, err := NewResponse(request, Response{Type: ErrorType, Status: status}, c.controllerKeyID, c.controllerKey)
	if err != nil {
		return Response{}, result
	}
	return sealed, result
}

func validateAuthorityIssue(issued IssuedCertificate, now time.Time, ttl time.Duration) error {
	if !revisionPattern.MatchString(issued.IssuerRevision) || !serialPattern.MatchString(issued.Serial) || len(issued.CertificatePEM) < 1 ||
		len(issued.CertificatePEM) > maxPEMBytes || len(issued.IssuingCAPEM) < 1 || len(issued.IssuingCAPEM) > maxPEMBytes ||
		len(issued.CAChainPEM) < 1 || len(issued.CAChainPEM) > maxPEMBytes || issued.NotBefore.After(now) || !issued.NotAfter.After(now) ||
		issued.NotAfter.Sub(issued.NotBefore) <= 0 || issued.NotAfter.Sub(issued.NotBefore) > ttl+2*time.Minute {
		return ErrUnavailable
	}
	return nil
}

func normalizeAuthorityError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return ErrUnavailable
}
