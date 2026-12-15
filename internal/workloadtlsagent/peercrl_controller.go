package workloadtlsagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/workloadpki"
)

type PeerCRLControllerClient interface {
	PeerRevocations(context.Context, workloadpki.PeerCRLBinding) (workloadpki.PeerCRLResponse, error)
}

// ControllerPeerCRLProvider is the only production v2 adapter from the
// role-owned agent to the certificate controller. The role can name an edge,
// never a Vault source; this adapter selects the source from a pinned profile.
type ControllerPeerCRLProvider struct {
	profileDigest string
	identity      peerCRLSourceAuthorizer
	subjectDigest string
	postgresOwner string
	client        PeerCRLControllerClient
	now           func() time.Time
}

type peerCRLSourceAuthorizer interface {
	AuthorizedSourceID(profileDigest, mappingDigest, edgeID, localPrincipalDigest,
		direction, peerAnchorID, issuerDigest, postgresOwner string) (string, error)
}

func NewControllerPeerCRLProvider(profile securityprofile.Profile, sources securityprofile.PeerCRLSources,
	subjectDigest string, client PeerCRLControllerClient, now func() time.Time) (*ControllerPeerCRLProvider, error) {
	return newControllerPeerCRLProvider(profile, sources, subjectDigest, "", client, now)
}

// NewPostgresControllerPeerCRLProvider confines the PostgreSQL-purpose agent
// to the owner's one external server edge. Ordinary role agents cannot read
// that source even when the operator mapping contains it.
func NewPostgresControllerPeerCRLProvider(profile securityprofile.Profile, sources securityprofile.PeerCRLSources,
	owner, subjectDigest string, client PeerCRLControllerClient, now func() time.Time) (*ControllerPeerCRLProvider, error) {
	if owner == "" {
		return nil, ErrUnavailable
	}
	return newControllerPeerCRLProvider(profile, sources, subjectDigest, owner, client, now)
}

func newControllerPeerCRLProvider(profile securityprofile.Profile, sources securityprofile.PeerCRLSources,
	subjectDigest, postgresOwner string, client PeerCRLControllerClient, now func() time.Time) (*ControllerPeerCRLProvider, error) {
	if client == nil || now == nil || now().IsZero() {
		return nil, ErrUnavailable
	}
	copyProfile, _, identity, err := securityprofile.CompilePrivatePeerCRLAuthorizer(profile, sources)
	if err != nil {
		return nil, ErrUnavailable
	}
	return newControllerPeerCRLProviderFromSnapshot(copyProfile.ProfileDigest, copyProfile.TLSAgentBindings,
		identity, subjectDigest, postgresOwner, client, now)
}

// Both typed entry points fully admit and copy their inputs before calling
// this core. Bindings come only from that same private snapshot; the compiled
// authorizer retains immutable scalar authority rather than caller slices.
func newControllerPeerCRLProviderFromSnapshot(profileDigest string, bindings []securityprofile.TLSAgentBinding,
	identity securityprofile.PeerCRLAuthorizer, subjectDigest, postgresOwner string,
	client PeerCRLControllerClient, now func() time.Time) (*ControllerPeerCRLProvider, error) {
	found := false
	if postgresOwner == "" {
		for _, binding := range bindings {
			if binding.SubjectPrincipalDigest == subjectDigest {
				found = true
				break
			}
		}
	} else {
		validatedSubject, ok := identity.PostgresSubjectForOwner(postgresOwner)
		found = ok && validatedSubject == subjectDigest
	}
	if !found {
		return nil, ErrUnavailable
	}
	return &ControllerPeerCRLProvider{profileDigest: profileDigest, identity: identity,
		subjectDigest: subjectDigest, postgresOwner: postgresOwner, client: client, now: now}, nil
}

func (p *ControllerPeerCRLProvider) ReadPeerCRL(ctx context.Context, request PeerCRLRequest) (string, []byte, []byte, time.Time, error) {
	if p == nil || p.identity == nil || ctx == nil || ctx.Err() != nil || request.Validate(p.now().UTC()) != nil ||
		request.ProfileDigest != p.profileDigest || request.LocalPrincipalDigest != p.subjectDigest {
		return "", nil, nil, time.Time{}, ErrUnavailable
	}
	sourceID, err := p.identity.AuthorizedSourceID(request.ProfileDigest, request.SourceMappingDigest,
		request.EdgeID, request.LocalPrincipalDigest, request.Direction, request.PeerAnchorID,
		request.IssuerDigest, p.postgresOwner)
	if err != nil {
		return "", nil, nil, time.Time{}, ErrUnavailable
	}
	response, err := p.client.PeerRevocations(ctx, workloadpki.PeerCRLBinding{
		ProfileDigest: request.ProfileDigest, EdgeID: request.EdgeID,
		LocalPrincipalDigest: request.LocalPrincipalDigest, Direction: request.Direction,
		PeerAnchorID: request.PeerAnchorID, IssuerDigest: request.IssuerDigest, SourceID: sourceID})
	if err != nil || ctx.Err() != nil || response.Status != workloadpki.StatusOK || response.SourceID != sourceID ||
		response.ProfileDigest != request.ProfileDigest || response.EdgeID != request.EdgeID ||
		response.Direction != request.Direction || response.PeerAnchorID != request.PeerAnchorID ||
		response.IssuerDigest != request.IssuerDigest {
		clear(response.IssuerDER)
		clear(response.CRLDER)
		return "", nil, nil, time.Time{}, ErrUnavailable
	}
	defer clear(response.IssuerDER)
	issuerHash := sha256.Sum256(response.IssuerDER)
	if "sha256:"+hex.EncodeToString(issuerHash[:]) != request.IssuerDigest {
		clear(response.CRLDER)
		return "", nil, nil, time.Time{}, ErrUnavailable
	}
	thisUpdate, firstErr := time.Parse(time.RFC3339Nano, response.ThisUpdate)
	nextUpdate, secondErr := time.Parse(time.RFC3339Nano, response.NextUpdate)
	if firstErr != nil || secondErr != nil || thisUpdate.UTC().Format(time.RFC3339Nano) != response.ThisUpdate ||
		nextUpdate.UTC().Format(time.RFC3339Nano) != response.NextUpdate {
		clear(response.CRLDER)
		return "", nil, nil, time.Time{}, ErrUnavailable
	}
	snapshot := workloadpki.RevocationSnapshot{DER: response.CRLDER, ThisUpdate: thisUpdate, NextUpdate: nextUpdate}
	collectedAt, err := time.Parse(time.RFC3339Nano, response.CollectedAt)
	if err != nil || collectedAt.UTC().Format(time.RFC3339Nano) != response.CollectedAt ||
		collectedAt.Before(p.now().UTC().Add(-time.Minute)) || collectedAt.After(p.now().UTC().Add(5*time.Second)) {
		clear(response.CRLDER)
		return "", nil, nil, time.Time{}, ErrUnavailable
	}
	if _, err := workloadpki.VerifyCRLForIssuer(snapshot, response.IssuerDER, p.now().UTC()); err != nil {
		clear(response.CRLDER)
		return "", nil, nil, time.Time{}, ErrUnavailable
	}
	return sourceID, append([]byte(nil), response.IssuerDER...), response.CRLDER, collectedAt, nil
}
