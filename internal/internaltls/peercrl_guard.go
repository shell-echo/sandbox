package internaltls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/connectiondrain"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/workloadpki"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
)

var ErrPeerCRLUnavailable = errors.New("peer revocation evidence unavailable")

const maxObservedRevokedPeers = 8192

type PeerCRLClient interface {
	PeerCRL(context.Context, workloadtlsagent.PeerCRLBinding, []byte) (workloadtlsagent.PeerCRLResponse, error)
	BootstrapPeerCRL(context.Context, workloadtlsagent.PeerCRLBinding, string) (workloadtlsagent.PeerCRLResponse, error)
}

type PeerCRLGuard struct {
	binding              workloadtlsagent.PeerCRLBinding
	expectedIssuerDigest string
	client               PeerCRLClient
	pullPermit           chan struct{}
	maxStaleness         time.Duration
	timeout              time.Duration
	pollInterval         time.Duration
	closeBudget          time.Duration
	now                  func() time.Time

	mu              sync.Mutex
	failed          bool
	unavailable     bool
	failureSequence uint64
	lastNow         time.Time
	sourceID        string
	issuerDigest    string
	number          *big.Int
	thisUpdate      time.Time
	crlDigest       string
	collectedAt     time.Time
	nextUpdate      time.Time
	current         workloadpki.VerifiedCRL
	observedRevoked map[string]revokedPeerObservation
	active          map[net.Conn]tls.ConnectionState
	closing         map[net.Conn]struct{}
	draining        *peerCRLDrain
	expiryTimer     *time.Timer
	expirySequence  uint64
}

type revokedPeerObservation struct {
	serial   *big.Int
	notAfter time.Time
}

// NewPeerCRLGuard binds one local role's exact mTLS edge to its role-owned
// agent. The caller cannot provide a Vault source, issuer reference or URL.
func NewPeerCRLGuard(profile securityprofile.Profile, roleDocument securityprofile.PeerCRLRoleDocument,
	edgeID, localPrincipalDigest, direction string,
	client PeerCRLClient, timeout time.Duration, now func() time.Time) (*PeerCRLGuard, error) {
	roleBinding, bindingErr := roleDocument.Binding(edgeID, direction)
	if profile.Validate() != nil || client == nil || now == nil || now().IsZero() ||
		timeout < time.Second || timeout > 30*time.Second ||
		roleDocument.ValidateForPrincipal(profile, roleDocument.SourceMappingDigest, localPrincipalDigest) != nil ||
		bindingErr != nil ||
		!validPeerCRLDigest(roleBinding.IssuerDigest) {
		return nil, ErrPeerCRLUnavailable
	}
	for _, edge := range profile.TrustEdges {
		if edge.ID != edgeID || edge.Authentication != "mtls" ||
			(edge.ClientAnchorID == "" && !(direction == "outbound" &&
				(profile.IsSlice6FinalPostgresPeerEdge(edgeID, localPrincipalDigest) ||
					profile.IsSlice6DNSPeerEdge(edgeID, localPrincipalDigest, direction)))) {
			continue
		}
		localName, anchorID, principalDigest := "", "", ""
		switch direction {
		case "outbound":
			localName, anchorID, principalDigest = edge.From, edge.ServerAnchorID, edge.FromPrincipalDigest
		case "inbound":
			localName, anchorID, principalDigest = edge.To, edge.ClientAnchorID, edge.ToPrincipalDigest
		default:
			return nil, ErrPeerCRLUnavailable
		}
		if principalDigest != localPrincipalDigest || anchorID == "" || roleBinding.PeerAnchorID != anchorID {
			return nil, ErrPeerCRLUnavailable
		}
		for _, principal := range profile.Principals {
			if principal.Name != localName || principal.PrincipalDigest != localPrincipalDigest || principal.TLS == nil {
				continue
			}
			staleness := time.Duration(principal.TLS.RevocationMaxStalenessSeconds) * time.Second
			drain := time.Duration(principal.TLS.ConnectionDrainSeconds) * time.Second
			budget, budgetErr := derivePeerCRLBudget(staleness, drain, timeout)
			if budgetErr != nil {
				return nil, ErrPeerCRLUnavailable
			}
			return &PeerCRLGuard{binding: workloadtlsagent.PeerCRLBinding{
				ProfileDigest: profile.ProfileDigest, SourceMappingDigest: roleDocument.SourceMappingDigest,
				EdgeID: edgeID, LocalPrincipalDigest: localPrincipalDigest,
				Direction: direction, PeerAnchorID: anchorID}, expectedIssuerDigest: roleBinding.IssuerDigest,
				client: client, pullPermit: make(chan struct{}, 1), timeout: budget.timeout,
				pollInterval: budget.interval, closeBudget: budget.close,
				maxStaleness: staleness, now: now, observedRevoked: make(map[string]revokedPeerObservation),
				active: make(map[net.Conn]tls.ConnectionState)}, nil
		}
	}
	return nil, ErrPeerCRLUnavailable
}

type peerCRLBudget struct {
	timeout  time.Duration
	interval time.Duration
	close    time.Duration
}

// D is the exact local role's declared drain bound, S is evidence freshness,
// T includes permit queueing and the entire pull, P is poll wait, C is total
// close time. The real gate must additionally verify U+J <= D/5 and leave
// >=D/10 margin: U + 2*T + P + C + J < D. This configuration calculation is
// not a substitute for measuring Vault publication and scheduler behavior.
func derivePeerCRLBudget(staleness, drain, operationTimeout time.Duration) (peerCRLBudget, error) {
	if staleness < time.Second || staleness > 5*time.Minute ||
		drain < time.Second || drain > 5*time.Minute ||
		operationTimeout < time.Second || operationTimeout > 30*time.Second {
		return peerCRLBudget{}, ErrPeerCRLUnavailable
	}
	budget := peerCRLBudget{timeout: min(operationTimeout, drain/5),
		interval: min(staleness/2, drain/5, 30*time.Second), close: drain / 10}
	if budget.timeout < 100*time.Millisecond || budget.interval < 100*time.Millisecond ||
		budget.close < 100*time.Millisecond ||
		2*budget.timeout+budget.interval+budget.close+drain/5 > drain-drain/10 {
		return peerCRLBudget{}, ErrPeerCRLUnavailable
	}
	return budget, nil
}

// CheckHandshake runs only after standard TLS chain and identity verification.
// The actual verified leaf and its immediate issuer, not a claimed serial or
// header, select the CRL. Every call makes a fresh nonce-bound agent pull.
func (g *PeerCRLGuard) CheckHandshake(ctx context.Context, state tls.ConnectionState) error {
	return g.checkHandshake(ctx, state, &peerCRLCloseScope{})
}

func (g *PeerCRLGuard) checkHandshake(ctx context.Context, state tls.ConnectionState, scope *peerCRLCloseScope) error {
	if g == nil || ctx == nil || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) != 1 ||
		len(state.VerifiedChains[0]) < 2 || len(state.PeerCertificates) < 1 ||
		state.VerifiedChains[0][0] == nil || state.PeerCertificates[0] == nil ||
		!bytes.Equal(state.PeerCertificates[0].Raw, state.VerifiedChains[0][0].Raw) {
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	if err := peerCRLContextFailure(ctx, nil); err != nil {
		return err
	}
	leaf, issuer := state.VerifiedChains[0][0], state.VerifiedChains[0][1]
	if leaf == nil || issuer == nil || len(leaf.Raw) == 0 || len(issuer.Raw) == 0 {
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	return g.refresh(ctx, issuer.Raw, leaf.Raw, false, scope)
}

// Bootstrap reads the same fixed source before any peer exists. It validates
// the returned full issuer DER against the operator-pinned digest, but does
// not identify a peer or add the issuer to TLS trust roots.
func (g *PeerCRLGuard) Bootstrap(ctx context.Context) error {
	return g.bootstrap(ctx, &peerCRLCloseScope{})
}

func (g *PeerCRLGuard) bootstrap(ctx context.Context, scope *peerCRLCloseScope) error {
	if g == nil || ctx == nil {
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	return g.refresh(ctx, nil, nil, true, scope)
}

func (g *PeerCRLGuard) refresh(ctx context.Context, issuerDER, leafDER []byte, bootstrap bool, scope *peerCRLCloseScope) (result error) {
	if g == nil || ctx == nil {
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	if err := peerCRLContextFailure(ctx, nil); err != nil {
		return err
	}
	if !bootstrap && (len(issuerDER) == 0 || len(leafDER) == 0) {
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	if !bootstrap && peerCRLIssuerDigest(issuerDER) != g.expectedIssuerDigest {
		return newPeerCRLFailure(PeerCRLBindingFailure, nil)
	}
	g.mu.Lock()
	if g.draining != nil {
		g.mu.Unlock()
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	startedFailureSequence := g.failureSequence
	g.mu.Unlock()
	permitHeld := false
	defer func() {
		var batch *peerCRLDrain
		if result != nil && !errors.Is(result, workloadpki.ErrPeerRevoked) {
			g.mu.Lock()
			batch = g.invalidatePeerEvidenceLocked(scope)
			g.mu.Unlock()
		}
		// Publish invalidation and pending closure before releasing the pull permit.
		if permitHeld {
			<-g.pullPermit
		}
		g.awaitPeerDrain(batch)
	}()
	operationContext, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	if g.pullPermit == nil {
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	select {
	case g.pullPermit <- struct{}{}:
		permitHeld = true
	case <-operationContext.Done():
		return peerCRLContextFailure(ctx, operationContext)
	}
	g.mu.Lock()
	start := g.now().UTC()
	if g.failed || (!g.lastNow.IsZero() && start.Before(g.lastNow)) {
		g.failed = true
		g.mu.Unlock()
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	g.lastNow = start
	g.mu.Unlock()
	var response workloadtlsagent.PeerCRLResponse
	var err error
	if bootstrap {
		response, err = g.client.BootstrapPeerCRL(operationContext, g.binding, g.expectedIssuerDigest)
		issuerDER = response.IssuerDER
	} else {
		response, err = g.client.PeerCRL(operationContext, g.binding, issuerDER)
	}
	defer clear(response.CRLDER)
	if contextFailure := peerCRLContextFailure(ctx, operationContext); contextFailure != nil {
		return contextFailure
	}
	if err != nil {
		return peerCRLAgentFailure(err)
	}
	verifiedAt := g.now().UTC()
	issuerDigest := peerCRLIssuerDigest(issuerDER)
	if response.SourceID == "" || response.ProfileDigest != g.binding.ProfileDigest ||
		response.SourceMappingDigest != g.binding.SourceMappingDigest ||
		response.EdgeID != g.binding.EdgeID || response.Direction != g.binding.Direction ||
		response.PeerAnchorID != g.binding.PeerAnchorID || response.IssuerDigest != issuerDigest ||
		issuerDigest != g.expectedIssuerDigest || !bytes.Equal(response.IssuerDER, issuerDER) {
		return newPeerCRLFailure(PeerCRLBindingFailure, nil)
	}
	thisUpdate, firstErr := parsePeerCRLTime(response.ThisUpdate)
	nextUpdate, secondErr := parsePeerCRLTime(response.NextUpdate)
	collectedAt, thirdErr := parsePeerCRLTime(response.CollectedAt)
	if firstErr != nil || secondErr != nil || thirdErr != nil ||
		collectedAt.Before(verifiedAt.Add(-g.maxStaleness)) || collectedAt.After(verifiedAt.Add(5*time.Second)) ||
		collectedAt.Before(thisUpdate) || !collectedAt.Before(nextUpdate) {
		return newPeerCRLFailure(PeerCRLSemanticFailure, nil)
	}
	verified, err := workloadpki.VerifyCRLForIssuer(workloadpki.RevocationSnapshot{DER: response.CRLDER,
		ThisUpdate: thisUpdate, NextUpdate: nextUpdate}, issuerDER, verifiedAt)
	if err != nil || verified.IssuerDigest() != issuerDigest || verified.CRLDigest() != response.CRLDigest ||
		verified.Number().String() != response.CRLNumber {
		return newPeerCRLFailure(PeerCRLSemanticFailure, nil)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	observedAt := g.now().UTC()
	if contextFailure := peerCRLContextFailure(ctx, operationContext); contextFailure != nil {
		return contextFailure
	}
	if g.failed || observedAt.Before(g.lastNow) {
		g.failed = true
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	if g.draining != nil {
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	if g.failureSequence != startedFailureSequence {
		return newPeerCRLFailure(PeerCRLLocalGuardFailure, nil)
	}
	g.lastNow = observedAt
	if collectedAt.Before(observedAt.Add(-g.maxStaleness)) || collectedAt.After(observedAt.Add(5*time.Second)) ||
		observedAt.Before(verified.ThisUpdate()) || !observedAt.Before(verified.NextUpdate()) {
		return newPeerCRLFailure(PeerCRLSemanticFailure, nil)
	}
	if g.sourceID != "" && (g.sourceID != response.SourceID || g.issuerDigest != issuerDigest) {
		g.failed = true
		return newPeerCRLFailure(PeerCRLBindingFailure, nil)
	}
	if g.number != nil {
		comparison := verified.Number().Cmp(g.number)
		if comparison < 0 || verified.ThisUpdate().Before(g.thisUpdate) ||
			(comparison == 0 && (verified.CRLDigest() != g.crlDigest || !verified.ThisUpdate().Equal(g.thisUpdate))) {
			g.failed = true
			return newPeerCRLFailure(PeerCRLSemanticFailure, nil)
		}
	}
	for key, prior := range g.observedRevoked {
		if !observedAt.Before(prior.notAfter) {
			delete(g.observedRevoked, key)
			continue
		}
		if !verified.RevokesSerial(prior.serial) {
			g.failed = true
			return newPeerCRLFailure(PeerCRLSemanticFailure, nil)
		}
	}
	timerAnchor := time.Now()
	var checkErr error
	var revokedLeaf *x509.Certificate
	var parseErr error
	if !bootstrap {
		checkErr = verified.CheckPeer(leafDER, issuerDER, observedAt)
		if errors.Is(checkErr, workloadpki.ErrPeerRevoked) {
			revokedLeaf, parseErr = x509.ParseCertificate(leafDER)
		}
	}
	// The original pull deadline covers verification and lock wait as well as
	// agent I/O. Do not publish a late result or a revocation observation.
	if contextFailure := peerCRLContextFailure(ctx, operationContext); contextFailure != nil {
		return contextFailure
	}
	g.sourceID, g.issuerDigest = response.SourceID, issuerDigest
	g.number, g.thisUpdate, g.crlDigest = verified.Number(), verified.ThisUpdate(), verified.CRLDigest()
	g.collectedAt, g.nextUpdate = collectedAt, verified.NextUpdate()
	g.current = verified
	g.unavailable = false
	g.scheduleEvidenceExpiryLocked(observedAt, timerAnchor)
	if errors.Is(checkErr, workloadpki.ErrPeerRevoked) {
		if parseErr != nil || !g.observeRevokedPeerLocked(revokedLeaf) {
			return newPeerCRLFailure(PeerCRLSemanticFailure, nil)
		}
	}
	if checkErr != nil && !errors.Is(checkErr, workloadpki.ErrPeerRevoked) {
		return newPeerCRLFailure(PeerCRLSemanticFailure, nil)
	}
	return checkErr
}

// observeRevokedPeerLocked retains only a leaf already checked against the
// current complete CRL. All admission and polling paths share the same bound.
func (g *PeerCRLGuard) observeRevokedPeerLocked(leaf *x509.Certificate) bool {
	if len(g.observedRevoked) >= maxObservedRevokedPeers {
		g.failed = true
		return false
	}
	g.observedRevoked[leaf.SerialNumber.String()] = revokedPeerObservation{
		serial: new(big.Int).Set(leaf.SerialNumber), notAfter: leaf.NotAfter}
	return true
}

// scheduleEvidenceExpiryLocked closes active sockets at the earlier of source
// freshness expiry and CRL nextUpdate, even if the next poll has not run yet.
// The sequence prevents an old timer from draining a newer valid snapshot.
func (g *PeerCRLGuard) scheduleEvidenceExpiryLocked(observedAt, timerAnchor time.Time) {
	g.expirySequence++
	sequence := g.expirySequence
	if g.expiryTimer != nil {
		g.expiryTimer.Stop()
	}
	deadline := g.collectedAt.Add(g.maxStaleness)
	if g.nextUpdate.Before(deadline) {
		deadline = g.nextUpdate
	}
	// Peer verification now precedes publication. Preserve the original expiry
	// point by charging its elapsed monotonic time to the same freshness bound.
	delay := deadline.Sub(observedAt) - time.Since(timerAnchor)
	if delay < 0 {
		delay = 0
	}
	g.expiryTimer = time.AfterFunc(delay, func() {
		g.mu.Lock()
		if sequence != g.expirySequence || g.failed || g.unavailable {
			g.mu.Unlock()
			return
		}
		g.unavailable = true
		batch := g.beginPeerDrainLocked(&peerCRLCloseScope{}, nil, true)
		g.mu.Unlock()
		g.awaitPeerDrain(batch)
	})
}

// expireEvidenceLocked handles wall-clock expiry observed before the relative
// timer fires. The caller drains after unlocking, under the existing total C.
// Ordinary expiry remains recoverable by a pull verified at its completion.
func (g *PeerCRLGuard) expireEvidenceLocked(now time.Time) bool {
	if g.failed || g.unavailable || g.collectedAt.IsZero() ||
		(now.Before(g.collectedAt.Add(g.maxStaleness)) && now.Before(g.nextUpdate)) {
		return false
	}
	g.unavailable = true
	g.lastNow = now
	g.expirySequence++
	if g.expiryTimer != nil {
		g.expiryTimer.Stop()
	}
	return true
}

// Track adds a connection only after its actual TLS handshake passed the
// configured VerifyConnection callback. It rechecks the current complete CRL
// and source availability under the same lock before admitting the connection
// to the bounded drain registry; a prior handshake cannot undo a failed pull.
func (g *PeerCRLGuard) Track(connection net.Conn, state tls.ConnectionState) error {
	if g == nil || connection == nil || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) != 1 ||
		len(state.VerifiedChains[0]) < 2 || len(state.PeerCertificates) < 1 ||
		state.PeerCertificates[0] == nil || state.VerifiedChains[0][0] == nil || state.VerifiedChains[0][1] == nil ||
		!bytes.Equal(state.PeerCertificates[0].Raw, state.VerifiedChains[0][0].Raw) {
		return ErrPeerCRLUnavailable
	}
	scope := &peerCRLCloseScope{}
	leaf, issuer := state.VerifiedChains[0][0], state.VerifiedChains[0][1]
	g.mu.Lock()
	now := g.now().UTC()
	if !g.failed && now.Before(g.lastNow) {
		// Latch before releasing the admission lock, then close outside it:
		// closing a tracked socket can call Forget and take the same lock.
		g.failed = true
		g.mu.Unlock()
		g.closePeerGuard(scope)
		return ErrPeerCRLUnavailable
	}
	if g.expireEvidenceLocked(now) {
		batch := g.beginPeerDrainLocked(scope, nil, true)
		g.mu.Unlock()
		g.awaitPeerDrain(batch)
		return ErrPeerCRLUnavailable
	}

	_, alreadyTracked := g.active[connection]
	if g.failed || g.unavailable || g.draining != nil || g.current.Number() == nil || g.collectedAt.IsZero() ||
		(len(g.active)+len(g.closing) >= maxObservedRevokedPeers && !alreadyTracked) {
		g.mu.Unlock()
		return ErrPeerCRLUnavailable
	}
	if err := g.current.CheckPeer(leaf.Raw, issuer.Raw, now); err != nil {
		if errors.Is(err, workloadpki.ErrPeerRevoked) {
			if !g.observeRevokedPeerLocked(leaf) {
				g.mu.Unlock()
				g.closePeerGuard(scope)
				return ErrPeerCRLUnavailable
			}
			// A valid revocation observation advances the live watermark even
			// though this particular connection must not be registered.
			g.lastNow = now
		}
		g.mu.Unlock()
		return ErrPeerCRLUnavailable
	}
	g.lastNow = now
	g.active[connection] = state
	g.mu.Unlock()
	return nil
}

func (g *PeerCRLGuard) Forget(connection net.Conn) {
	if g == nil || connection == nil {
		return
	}
	g.mu.Lock()
	// Forget removes registration, never an unresolved claimed Close identity.
	delete(g.active, connection)
	g.mu.Unlock()
}

// Poll performs one fresh authority pull for the exact issuer observed in a
// real TLS handshake, then rechecks every active peer. A failed pull or a
// rollback closes all tracked connections immediately; it never retains a
// last-good response as an authorization to keep them alive.
func (g *PeerCRLGuard) Poll(ctx context.Context) error {
	if g == nil || ctx == nil {
		return ErrPeerCRLUnavailable
	}
	scope := &peerCRLCloseScope{}
	g.mu.Lock()
	var representative tls.ConnectionState
	for _, state := range g.active {
		representative = state
		break
	}
	g.mu.Unlock()
	var err error
	if len(representative.VerifiedChains) == 0 {
		err = g.bootstrap(ctx, scope)
	} else {
		err = g.checkHandshake(ctx, representative, scope)
	}
	if err != nil && !errors.Is(err, workloadpki.ErrPeerRevoked) {
		if !scope.failureHandled {
			g.invalidateAndDrain(scope)
		}
		return ErrPeerCRLUnavailable
	}
	g.mu.Lock()
	now := g.now().UTC()
	toClose := make([]net.Conn, 0)
	for connection, state := range g.active {
		leaf, issuer := state.VerifiedChains[0][0], state.VerifiedChains[0][1]
		checkErr := g.current.CheckPeer(leaf.Raw, issuer.Raw, now)
		if checkErr == nil {
			continue
		}
		if errors.Is(checkErr, workloadpki.ErrPeerRevoked) {
			g.observeRevokedPeerLocked(leaf)
		}
		toClose = append(toClose, connection)
	}
	failed := g.failed
	// Claim under the scan's admission lock; Forget cannot erase selected work.
	batch := g.beginPeerDrainLocked(scope, toClose, failed)
	g.mu.Unlock()
	if !g.awaitPeerDrain(batch) || failed {
		return ErrPeerCRLUnavailable
	}
	if !g.ready(scope) {
		return ErrPeerCRLUnavailable
	}
	return nil
}

func (g *PeerCRLGuard) Close() { g.closePeerGuard(&peerCRLCloseScope{}) }

func (g *PeerCRLGuard) closePeerGuard(scope *peerCRLCloseScope) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.failed = true
	g.expirySequence++
	if g.expiryTimer != nil {
		g.expiryTimer.Stop()
	}
	batch := g.beginPeerDrainLocked(scope, nil, true)
	g.mu.Unlock()
	g.awaitPeerDrain(batch)
}

func parsePeerCRLTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, ErrPeerCRLUnavailable
	}
	return parsed, nil
}

func validPeerCRLDigest(value string) bool {
	if len(value) != len("sha256:")+64 || value[:len("sha256:")] != "sha256:" {
		return false
	}
	decoded, err := hex.DecodeString(value[len("sha256:"):])
	return err == nil && len(decoded) == sha256.Size && "sha256:"+hex.EncodeToString(decoded) == value
}

func peerCRLIssuerDigest(issuerDER []byte) string {
	digest := sha256.Sum256(issuerDER)
	return "sha256:" + hex.EncodeToString(digest[:])
}

// Ready reports only observed, unexpired evidence. A new process has no
// last-good state. A fresh pull must succeed before this becomes true.
func (g *PeerCRLGuard) Ready() bool { return g.ready(&peerCRLCloseScope{}) }

func (g *PeerCRLGuard) ready(scope *peerCRLCloseScope) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	now := g.now().UTC()
	if !g.failed && now.Before(g.lastNow) {
		g.failed = true
		g.mu.Unlock()
		g.closePeerGuard(scope)
		return false
	}
	if g.expireEvidenceLocked(now) {
		batch := g.beginPeerDrainLocked(scope, nil, true)
		g.mu.Unlock()
		g.awaitPeerDrain(batch)
		return false
	}
	defer g.mu.Unlock()

	if g.failed || g.unavailable || g.draining != nil || g.collectedAt.IsZero() {
		return false
	}
	g.lastNow = now
	return true
}

func (g *PeerCRLGuard) PollInterval() time.Duration {
	if g == nil {
		return 0
	}
	return g.pollInterval
}

// StartPolling keeps both zero-peer readiness and active connections bounded
// to fresh authority evidence. The returned stop function waits for a pull in
// flight to observe cancellation before role shutdown completes.
func (g *PeerCRLGuard) StartPolling(parent context.Context) (func(), error) {
	if g == nil || parent == nil || g.PollInterval() == 0 {
		return nil, ErrPeerCRLUnavailable
	}
	return connectiondrain.StartPeerPoll(parent, g), nil
}
