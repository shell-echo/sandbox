package internaltls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox-runtime/internal/workloadpki"
	"github.com/shell-echo/sandbox-runtime/internal/workloadtlsagent"
)

type testGuardClient struct {
	response        workloadtlsagent.PeerCRLResponse
	responseForCall func(int32) workloadtlsagent.PeerCRLResponse
	calls           atomic.Int32
	err             error
}

func (c *testGuardClient) PeerCRL(ctx context.Context, binding workloadtlsagent.PeerCRLBinding,
	issuerDER []byte) (workloadtlsagent.PeerCRLResponse, error) {
	call := c.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return workloadtlsagent.PeerCRLResponse{}, err
	}
	r := c.response
	if c.responseForCall != nil {
		r = c.responseForCall(call)
	}
	r.IssuerDER = append([]byte(nil), r.IssuerDER...)
	r.CRLDER = append([]byte(nil), r.CRLDER...)
	return r, c.err
}

func TestPeerCRLGuardSerializesConcurrentPullsWithoutFalseRollback(t *testing.T) {
	f := newGuardFixture(t)
	first, second := f.response(t, 1, false, "fixed-source"), f.response(t, 2, false, "fixed-source")
	started := make(chan struct{})
	f.client.responseForCall = func(call int32) workloadtlsagent.PeerCRLResponse {
		if call == 1 {
			close(started)
			time.Sleep(40 * time.Millisecond)
			return first
		}
		return second
	}
	result := make(chan error, 2)
	go func() { result <- f.guard.CheckHandshake(t.Context(), f.state) }()
	<-started
	go func() { result <- f.guard.CheckHandshake(t.Context(), f.state) }()
	for range 2 {
		if err := <-result; err != nil {
			t.Fatalf("concurrent fresh pull falsely rolled back: %v", err)
		}
	}
	if !f.guard.Ready() || f.guard.number.Cmp(big.NewInt(2)) != 0 {
		t.Fatal("latest CRL was not retained")
	}
}

func (c *testGuardClient) BootstrapPeerCRL(ctx context.Context, binding workloadtlsagent.PeerCRLBinding,
	issuerDigest string) (workloadtlsagent.PeerCRLResponse, error) {
	return c.PeerCRL(ctx, binding, nil)
}

type guardFixture struct {
	now       time.Time
	issuer    *x509.Certificate
	issuerKey *ecdsa.PrivateKey
	leafKey   *ecdsa.PrivateKey
	leaf      *x509.Certificate
	state     tls.ConnectionState
	guard     *PeerCRLGuard
	client    *testGuardClient
	clock     *time.Time
}

func newGuardFixture(t *testing.T) guardFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerTemplate := &x509.Certificate{SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "guard issuer"},
		SubjectKeyId: []byte{1, 2, 3, 4}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(42), NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(10 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, issuer, &leafKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	clock := &now
	client := &testGuardClient{}
	guard := &PeerCRLGuard{binding: workloadtlsagent.PeerCRLBinding{
		ProfileDigest: "sha256:" + hex.EncodeToString(make([]byte, 32)), EdgeID: "test-edge",
		SourceMappingDigest:  "sha256:" + hex.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		LocalPrincipalDigest: "sha256:" + hex.EncodeToString(make([]byte, 32)), Direction: "inbound",
		PeerAnchorID: "client-ca"}, expectedIssuerDigest: peerCRLIssuerDigest(issuer.Raw),
		client: client, pullPermit: make(chan struct{}, 1), maxStaleness: 30 * time.Second,
		timeout: time.Second, pollInterval: 2 * time.Second, closeBudget: time.Second,
		now:             func() time.Time { return *clock },
		observedRevoked: make(map[string]revokedPeerObservation), active: make(map[net.Conn]tls.ConnectionState)}
	t.Cleanup(guard.Close)
	return guardFixture{now: now, issuer: issuer, issuerKey: issuerKey, leaf: leaf, leafKey: leafKey,
		state: tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf, issuer},
			VerifiedChains: [][]*x509.Certificate{{leaf, issuer}}}, guard: guard, client: client, clock: clock}
}

func (f guardFixture) response(t *testing.T, number int64, revoked bool, sourceID string) workloadtlsagent.PeerCRLResponse {
	t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: f.now.Add(-time.Minute),
		NextUpdate: f.now.Add(5 * time.Minute)}
	if revoked {
		list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: f.leaf.SerialNumber,
			RevocationTime: f.now.Add(-time.Second)}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, f.issuer, f.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerHash, crlHash := sha256.Sum256(f.issuer.Raw), sha256.Sum256(der)
	return workloadtlsagent.PeerCRLResponse{Protocol: workloadtlsagent.PeerCRLProtocolID,
		Type: workloadtlsagent.PeerCRLSnapshotType, ProfileDigest: f.guard.binding.ProfileDigest,
		SourceMappingDigest: f.guard.binding.SourceMappingDigest,
		EdgeID:              f.guard.binding.EdgeID, Direction: f.guard.binding.Direction,
		PeerAnchorID: f.guard.binding.PeerAnchorID, IssuerDigest: "sha256:" + hex.EncodeToString(issuerHash[:]),
		SourceID: sourceID, IssuerDER: append([]byte(nil), f.issuer.Raw...),
		CRLDER: der, CRLDigest: "sha256:" + hex.EncodeToString(crlHash[:]),
		CRLNumber: big.NewInt(number).String(), ThisUpdate: list.ThisUpdate.UTC().Format(time.RFC3339Nano),
		NextUpdate: list.NextUpdate.UTC().Format(time.RFC3339Nano), CollectedAt: f.clock.UTC().Format(time.RFC3339Nano)}
}

func TestPeerCRLGuardRequiresFreshEvidenceAndRejectsRevokedPeer(t *testing.T) {
	f := newGuardFixture(t)
	if f.guard.Ready() {
		t.Fatal("new process inherited good revocation state")
	}
	f.client.response = f.response(t, 1, false, "fixed-source")
	if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil || !f.guard.Ready() || f.client.calls.Load() != 1 {
		t.Fatalf("fresh good peer admission failed: %v", err)
	}
	f.client.response = f.response(t, 2, true, "fixed-source")
	if err := f.guard.CheckHandshake(t.Context(), f.state); !errors.Is(err, workloadpki.ErrPeerRevoked) {
		t.Fatalf("revoked verified peer accepted: %v", err)
	}
	f.client.response = f.response(t, 3, false, "fixed-source")
	if err := f.guard.CheckHandshake(t.Context(), f.state); !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
		t.Fatalf("revoked-to-good resurrection admitted: %v", err)
	}
}

func TestPeerCRLGuardBootstrapWithoutPeerAndPinnedIssuer(t *testing.T) {
	f := newGuardFixture(t)
	f.client.response = f.response(t, 1, false, "fixed-source")
	if err := f.guard.Bootstrap(t.Context()); err != nil || !f.guard.Ready() || f.client.calls.Load() != 1 {
		t.Fatalf("zero-peer bootstrap failed: %v", err)
	}
	f.guard.expectedIssuerDigest = "sha256:" + hex.EncodeToString(make([]byte, 32))
	if err := f.guard.CheckHandshake(t.Context(), f.state); !errors.Is(err, ErrPeerCRLUnavailable) {
		t.Fatalf("actual peer issuer escaped pinned binding: %v", err)
	}
	f.guard.expectedIssuerDigest = peerCRLIssuerDigest(f.issuer.Raw)
	f.client.response = f.response(t, 2, false, "fixed-source")
	f.client.response.IssuerDER[0] ^= 1
	if err := f.guard.Bootstrap(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) {
		t.Fatalf("mismatched bootstrap issuer accepted: %v", err)
	}
}

func TestPeerCRLGuardRejectsAgentSourceMappingDrift(t *testing.T) {
	f := newGuardFixture(t)
	f.client.response = f.response(t, 1, false, "fixed-source")
	f.client.response.SourceMappingDigest = "sha256:" + hex.EncodeToString(bytes.Repeat([]byte{2}, 32))
	if err := f.guard.Bootstrap(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
		t.Fatalf("agent mapping drift admitted at zero-peer bootstrap: %v", err)
	}
}

func TestPeerCRLBootstrapLocalFailureClassesAreClosed(t *testing.T) {
	for _, candidate := range []struct {
		name  string
		setup func(*testing.T, guardFixture) context.Context
		want  PeerCRLFailureClass
	}{
		{"parent-canceled", func(t *testing.T, f guardFixture) context.Context {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			return ctx
		}, PeerCRLParentCanceledFailure},
		{"parent-deadline", func(t *testing.T, f guardFixture) context.Context {
			ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			t.Cleanup(cancel)
			return ctx
		}, PeerCRLParentDeadlineFailure},
		{"internal-deadline", func(t *testing.T, f guardFixture) context.Context {
			f.guard.timeout = 10 * time.Millisecond
			f.guard.pullPermit <- struct{}{}
			return t.Context()
		}, PeerCRLInternalDeadlineFailure},
		{"local-clock", func(t *testing.T, f guardFixture) context.Context {
			f.guard.lastNow = f.now.Add(time.Second)
			return t.Context()
		}, PeerCRLLocalGuardFailure},
		{"agent-error", func(t *testing.T, f guardFixture) context.Context {
			f.client.err = errors.New("password=private " + string(bytes.Repeat([]byte("x"), 32768)))
			return t.Context()
		}, PeerCRLAgentResponseFailure},
		{"binding", func(t *testing.T, f guardFixture) context.Context {
			f.client.response.SourceMappingDigest = "sha256:" + hex.EncodeToString(bytes.Repeat([]byte{3}, 32))
			return t.Context()
		}, PeerCRLBindingFailure},
		{"crl-semantic", func(t *testing.T, f guardFixture) context.Context {
			f.client.response.CRLNumber = "999"
			return t.Context()
		}, PeerCRLSemanticFailure},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 1, false, "fixed-source")
			ctx := candidate.setup(t, f)
			err := f.guard.Bootstrap(ctx)
			if !errors.Is(err, ErrPeerCRLUnavailable) || PeerCRLFailureOf(err) != candidate.want ||
				err.Error() != ErrPeerCRLUnavailable.Error() || f.guard.Ready() {
				t.Fatalf("closed failure: class=%q err=%v ready=%v", PeerCRLFailureOf(err), err, f.guard.Ready())
			}
		})
	}
	if PeerCRLFailureOf(errors.New("untrusted")) != PeerCRLUnknownFailure {
		t.Fatal("untyped error did not remain unknown")
	}
}

func TestPeerCRLFailureParentContextHasFixedPriority(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	operation, stop := context.WithTimeout(parent, time.Nanosecond)
	defer stop()
	cancel()
	<-operation.Done()
	err := peerCRLContextFailure(parent, operation)
	if PeerCRLFailureOf(err) != PeerCRLParentCanceledFailure ||
		!errors.Is(err, context.Canceled) || !errors.Is(err, ErrPeerCRLUnavailable) ||
		errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("parent cancellation lost fixed priority: %v", err)
	}
	deadlineParent, deadlineCancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer deadlineCancel()
	deadlineOperation, deadlineStop := context.WithTimeout(deadlineParent, time.Nanosecond)
	defer deadlineStop()
	err = peerCRLContextFailure(deadlineParent, deadlineOperation)
	if PeerCRLFailureOf(err) != PeerCRLParentDeadlineFailure || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("parent deadline lost fixed priority: %v", err)
	}
}

func TestPeerCRLGuardMalformedVerifiedChainIsLocalFailure(t *testing.T) {
	f := newGuardFixture(t)
	state := f.state
	state.VerifiedChains = [][]*x509.Certificate{{nil, f.issuer}}
	if err := f.guard.CheckHandshake(t.Context(), state); PeerCRLFailureOf(err) != PeerCRLLocalGuardFailure ||
		!errors.Is(err, ErrPeerCRLUnavailable) || f.client.calls.Load() != 0 {
		t.Fatal("malformed verified chain reached agent")
	}
}

func TestPeerCRLGuardTrackRejectsMalformedState(t *testing.T) {
	for _, candidate := range []struct {
		name   string
		mutate func(*tls.ConnectionState)
	}{
		{"nil-peer-leaf", func(state *tls.ConnectionState) { state.PeerCertificates[0] = nil }},
		{"nil-verified-leaf", func(state *tls.ConnectionState) { state.VerifiedChains[0][0] = nil }},
		{"nil-issuer", func(state *tls.ConnectionState) { state.VerifiedChains[0][1] = nil }},
		{"no-peer", func(state *tls.ConnectionState) { state.PeerCertificates = nil }},
		{"no-chain", func(state *tls.ConnectionState) { state.VerifiedChains = nil }},
		{"short-chain", func(state *tls.ConnectionState) { state.VerifiedChains[0] = state.VerifiedChains[0][:1] }},
		{"multiple-chains", func(state *tls.ConnectionState) {
			state.VerifiedChains = append(state.VerifiedChains, state.VerifiedChains[0])
		}},
		{"tls12", func(state *tls.ConnectionState) { state.Version = tls.VersionTLS12 }},
		{"mismatched-leaf", func(state *tls.ConnectionState) { state.PeerCertificates[0] = state.VerifiedChains[0][1] }},
		{"empty-leaf-der", func(state *tls.ConnectionState) {
			state.PeerCertificates[0] = &x509.Certificate{}
			state.VerifiedChains[0][0] = state.PeerCertificates[0]
		}},
		{"empty-issuer-der", func(state *tls.ConnectionState) { state.VerifiedChains[0][1] = &x509.Certificate{} }},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 1, false, "fixed-source")
			if err := f.guard.Bootstrap(t.Context()); err != nil {
				t.Fatal(err)
			}
			healthy, _ := peerClosePipe(t)
			if err := f.guard.Track(healthy, f.state); err != nil {
				t.Fatalf("healthy connection rejected: %v", err)
			}
			rawConnection, _ := peerClosePipe(t)
			connection := &controlledPeerClose{Conn: rawConnection}
			state := f.state
			state.PeerCertificates = append([]*x509.Certificate(nil), f.state.PeerCertificates...)
			state.VerifiedChains = [][]*x509.Certificate{append([]*x509.Certificate(nil), f.state.VerifiedChains[0]...)}
			candidate.mutate(&state)
			calls := f.client.calls.Load()
			if err := f.guard.Track(connection, state); !errors.Is(err, ErrPeerCRLUnavailable) {
				t.Fatalf("malformed state admitted: %v", err)
			}
			f.guard.mu.Lock()
			preserved := len(f.guard.active) == 1 && f.guard.active[healthy].Version == tls.VersionTLS13
			f.guard.mu.Unlock()
			if !preserved ||
				!f.guard.Ready() || f.client.calls.Load() != calls || connection.calls.Load() != 0 {
				t.Fatal("malformed state changed healthy registration, readiness, authority pulls or candidate ownership")
			}
			if err := f.guard.Track(connection, f.state); err != nil {
				t.Fatalf("valid state rejected after malformed candidate: %v", err)
			}
			f.guard.mu.Lock()
			registered := len(f.guard.active) == 2
			f.guard.mu.Unlock()
			if !registered {
				t.Fatal("valid state did not register after malformed candidate")
			}
			f.guard.Forget(connection)
			f.guard.Forget(healthy)
			f.guard.mu.Lock()
			empty := len(f.guard.active) == 0
			f.guard.mu.Unlock()
			if !empty {
				t.Fatal("valid registrations were not forgotten")
			}
		})
	}
}

func TestPeerCRLGuardPollBootstrapsWithoutActiveConnection(t *testing.T) {
	f := newGuardFixture(t)
	f.client.response = f.response(t, 1, false, "fixed-source")
	if err := f.guard.Poll(t.Context()); err != nil || !f.guard.Ready() {
		t.Fatalf("zero-connection poll did not establish readiness: %v", err)
	}
	f.client.err = workloadpki.ErrUnavailable
	if err := f.guard.Poll(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
		t.Fatalf("zero-connection source loss retained readiness: %v", err)
	}
}

func TestGuardedClientTransportDrainsRevokedRealHTTPSConnection(t *testing.T) {
	f := newGuardFixture(t)
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{SerialNumber: new(big.Int).Set(f.leaf.SerialNumber),
		NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(10 * time.Minute),
		DNSNames: []string{"provider.example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, f.issuer, &serverKey.PublicKey, f.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte("open"))
		writer.(http.Flusher).Flush()
		<-request.Context().Done()
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER, f.issuer.Raw}, PrivateKey: serverKey}}}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(f.issuer)
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: "provider.example.test"}
	f.client.response = f.response(t, 1, false, "fixed-source")
	transport := guardedClientTransport(clientTLS, func(tls.ConnectionState) error { return nil }, f.guard,
		server.Listener.Addr().String())
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("real HTTPS peer admission: %v", err)
	}
	defer response.Body.Close()
	f.guard.mu.Lock()
	activeBefore := len(f.guard.active)
	f.guard.mu.Unlock()
	if activeBefore != 1 {
		t.Fatalf("HTTPS connection not tracked: %d", activeBefore)
	}
	f.client.response = f.response(t, 2, true, "fixed-source")
	if err := f.guard.Poll(t.Context()); err != nil {
		t.Fatalf("signed revocation poll: %v", err)
	}
	f.guard.mu.Lock()
	activeAfter := len(f.guard.active)
	f.guard.mu.Unlock()
	if activeAfter != 0 {
		t.Fatalf("revoked HTTPS connection remained tracked: %d", activeAfter)
	}
}

func TestGuardedClientTransportNeverDialsPlaintext(t *testing.T) {
	transport := guardedClientTransport(&tls.Config{MinVersion: tls.VersionTLS13},
		func(tls.ConnectionState) error { return nil }, &PeerCRLGuard{}, "127.0.0.1:8448")
	if transport.DialContext == nil {
		t.Fatal("private transport has no plaintext-dial denial")
	}
	for _, address := range []string{"127.0.0.1:8448", "127.0.0.1:80", "example.test:80"} {
		if connection, err := transport.DialContext(t.Context(), "tcp", address); !errors.Is(err, ErrPeerCRLUnavailable) || connection != nil {
			t.Fatalf("plaintext dial %q = %v, %v", address, connection, err)
		}
	}
}

func TestPeerCRLGuardLatchesRollbackSourceAndClockDrift(t *testing.T) {
	for name, change := range map[string]func(*guardFixture, *testing.T){
		"CRL number rollback": func(f *guardFixture, t *testing.T) { f.client.response = f.response(t, 1, false, "fixed-source") },
		"same number changed": func(f *guardFixture, t *testing.T) { f.client.response = f.response(t, 2, true, "fixed-source") },
		"source switched":     func(f *guardFixture, t *testing.T) { f.client.response = f.response(t, 3, false, "other-source") },
		"clock rollback":      func(f *guardFixture, t *testing.T) { *f.clock = f.now.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 2, false, "fixed-source")
			if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil {
				t.Fatal(err)
			}
			change(&f, t)
			if err := f.guard.CheckHandshake(t.Context(), f.state); !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
				t.Fatalf("rollback/source drift admitted: %v", err)
			}
		})
	}
}

func TestPeerCRLGuardRejectsStaleCollectionAndAuthorityLoss(t *testing.T) {
	f := newGuardFixture(t)
	f.client.response = f.response(t, 1, false, "fixed-source")
	f.client.response.CollectedAt = f.now.Add(-time.Minute).Format(time.RFC3339Nano)
	if err := f.guard.CheckHandshake(t.Context(), f.state); !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
		t.Fatalf("stale source collection admitted: %v", err)
	}
	f.client.response = f.response(t, 1, false, "fixed-source")
	f.client.err = workloadpki.ErrUnavailable
	if err := f.guard.CheckHandshake(t.Context(), f.state); !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
		t.Fatalf("authority loss admitted: %v", err)
	}
	f.client.err = nil
	if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil || !f.guard.Ready() {
		t.Fatalf("fresh source recovery rejected: %v", err)
	}
}

func TestPeerCRLGuardRealTLSHandshakeAdmission(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		t.Run(map[bool]string{false: "good", true: "revoked"}[revoked], func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 1, revoked, "fixed-source")
			serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			serverTemplate := &x509.Certificate{SerialNumber: big.NewInt(900), NotBefore: f.now.Add(-time.Minute),
				NotAfter: f.now.Add(10 * time.Minute), DNSNames: []string{"provider.example.test"},
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, f.issuer, &serverKey.PublicKey, f.issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(f.issuer)
			serverConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER, f.issuer.Raw}, PrivateKey: serverKey}},
				ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: roots,
				VerifyConnection: func(state tls.ConnectionState) error {
					return f.guard.CheckHandshake(t.Context(), state)
				}}
			clientConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				RootCAs: roots, ServerName: "provider.example.test",
				Certificates: []tls.Certificate{{Certificate: [][]byte{f.leaf.Raw, f.issuer.Raw}, PrivateKey: f.leafKey}}}
			serverPipe, clientPipe := net.Pipe()
			defer serverPipe.Close()
			defer clientPipe.Close()
			deadline := time.Now().Add(3 * time.Second)
			_ = serverPipe.SetDeadline(deadline)
			_ = clientPipe.SetDeadline(deadline)
			server := tls.Server(serverPipe, serverConfig)
			client := tls.Client(clientPipe, clientConfig)
			serverDone := make(chan error, 1)
			go func() {
				err := server.Handshake()
				if err != nil {
					_ = serverPipe.Close()
				}
				serverDone <- err
			}()
			clientErr := client.Handshake()
			serverErr := <-serverDone
			if !revoked && (clientErr != nil || serverErr != nil || f.client.calls.Load() != 1) {
				t.Fatalf("fresh good TLS peer rejected: client=%v server=%v calls=%d", clientErr, serverErr, f.client.calls.Load())
			}
			if revoked && (!errors.Is(serverErr, workloadpki.ErrPeerRevoked) || f.client.calls.Load() != 1) {
				t.Fatalf("revoked verified TLS peer admitted: client=%v server=%v calls=%d", clientErr, serverErr, f.client.calls.Load())
			}
			if !revoked {
				// A successful TLS handshake can precede a source-loss poll and
				// reach connection registration only after that poll has drained.
				f.client.err = workloadpki.ErrUnavailable
				if err := f.guard.Poll(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
					t.Fatalf("source loss after real TLS handshake retained readiness: %v", err)
				}
				if err := f.guard.Track(serverPipe, server.ConnectionState()); !errors.Is(err, ErrPeerCRLUnavailable) {
					t.Fatalf("late real TLS connection admitted after source loss: %v", err)
				}
			}
		})
	}
}

func TestPeerCRLGuardConcurrentFreshPullsDoNotInventClockRollback(t *testing.T) {
	f := newGuardFixture(t)
	f.client.response = f.response(t, 1, false, "fixed-source")
	var ticks atomic.Int64
	f.guard.now = func() time.Time { return f.now.Add(time.Duration(ticks.Add(1)) * time.Nanosecond) }
	const concurrent = 96
	var group sync.WaitGroup
	errorsSeen := make(chan error, concurrent)
	for range concurrent {
		group.Add(1)
		go func() {
			defer group.Done()
			errorsSeen <- f.guard.CheckHandshake(t.Context(), f.state)
		}()
	}
	group.Wait()
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatalf("valid concurrent pull falsely marked rollback: %v", err)
		}
	}
	if !f.guard.Ready() || f.client.calls.Load() != concurrent {
		t.Fatal("concurrent fresh authority reads did not preserve readiness")
	}
}

func TestPeerCRLGuardPollDrainsRevokedAndUnavailableConnections(t *testing.T) {
	for name, fail := range map[string]bool{"revoke": false, "authority loss": true} {
		t.Run(name, func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 1, false, "fixed-source")
			if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil {
				t.Fatal(err)
			}
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			if err := f.guard.Track(local, f.state); err != nil {
				t.Fatal(err)
			}
			if fail {
				f.client.err = workloadpki.ErrUnavailable
			} else {
				f.client.response = f.response(t, 2, true, "fixed-source")
			}
			err := f.guard.Poll(t.Context())
			if fail && !errors.Is(err, ErrPeerCRLUnavailable) {
				t.Fatalf("authority loss did not fail closed: %v", err)
			}
			if !fail && err != nil {
				t.Fatalf("revocation poll failed: %v", err)
			}
			_ = remote.SetReadDeadline(time.Now().Add(time.Second))
			var one [1]byte
			if _, readErr := remote.Read(one[:]); readErr == nil {
				t.Fatal("revoked or unverifiable live connection remained open")
			}
			f.guard.mu.Lock()
			active := len(f.guard.active)
			f.guard.mu.Unlock()
			if active != 0 {
				t.Fatalf("tracked connections retained after drain: %d", active)
			}
		})
	}
}

func TestPeerCRLGuardRejectsLateTrackAfterSourceLoss(t *testing.T) {
	f := newGuardFixture(t)
	f.client.response = f.response(t, 1, false, "fixed-source")
	if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil || !f.guard.Ready() {
		t.Fatalf("initial verified peer unavailable: %v", err)
	}
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	if err := f.guard.Track(local, f.state); err != nil {
		t.Fatal(err)
	}
	f.client.err = workloadpki.ErrUnavailable
	if err := f.guard.Poll(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
		t.Fatalf("source loss did not fail closed: %v", err)
	}
	_ = remote.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := remote.Read(one[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("source loss did not close the existing connection: %v", err)
	}
	late, latePeer := net.Pipe()
	defer late.Close()
	defer latePeer.Close()
	if err := f.guard.Track(late, f.state); !errors.Is(err, ErrPeerCRLUnavailable) {
		t.Fatalf("late registration reused old CRL after source loss: %v", err)
	}
	f.guard.mu.Lock()
	active := len(f.guard.active)
	f.guard.mu.Unlock()
	if active != 0 || f.client.calls.Load() != 2 {
		t.Fatalf("late registration changed authority state: active=%d pulls=%d", active, f.client.calls.Load())
	}
	// The caller closes a refused connection; recovery must not resurrect it.
	_ = late.Close()
	f.client.err = nil
	f.client.response = f.response(t, 2, false, "fixed-source")
	if err := f.guard.Bootstrap(t.Context()); err != nil || !f.guard.Ready() || f.client.calls.Load() != 3 {
		t.Fatalf("fresh post-loss pull did not restore readiness: %v", err)
	}
	recovered, recoveredPeer := net.Pipe()
	defer recovered.Close()
	defer recoveredPeer.Close()
	if err := f.guard.Track(recovered, f.state); err != nil {
		t.Fatalf("fresh authority did not admit a new connection: %v", err)
	}
	f.guard.mu.Lock()
	active = len(f.guard.active)
	_, tracked := f.guard.active[recovered]
	f.guard.mu.Unlock()
	if active != 1 || !tracked {
		t.Fatalf("recovery revived a refused connection: active=%d recovered=%v", active, tracked)
	}
}

func TestPeerCRLGuardLatchesClockRollbackAtAdmission(t *testing.T) {
	for _, entry := range []string{"Track", "Ready"} {
		t.Run(entry, func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 1, false, "fixed-source")
			if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil {
				t.Fatal(err)
			}
			var peers []net.Conn
			for _, advance := range []time.Duration{0, 2 * time.Second} {
				*f.clock = f.now.Add(advance)
				local, peer := net.Pipe()
				t.Cleanup(func() { _ = local.Close(); _ = peer.Close() })
				if err := f.guard.Track(local, f.state); err != nil {
					t.Fatalf("valid connection before rollback refused: %v", err)
				}
				peers = append(peers, peer)
			}
			*f.clock = f.now.Add(time.Second)
			late, latePeer := net.Pipe()
			t.Cleanup(func() { _ = late.Close(); _ = latePeer.Close() })
			f.guard.mu.Lock()
			beforeExpirySequence := f.guard.expirySequence
			f.guard.mu.Unlock()
			if entry == "Track" {
				if err := f.guard.Track(late, f.state); !errors.Is(err, ErrPeerCRLUnavailable) {
					t.Errorf("rollback registration did not fail closed: %v", err)
				}
			} else if f.guard.Ready() {
				t.Error("rollback readiness did not fail closed")
			}
			// Restore the clock before asking Ready, so that Ready cannot mask
			// whether the original admission path itself latched the failure.
			*f.clock = f.now.Add(2 * time.Second)
			f.guard.mu.Lock()
			failed, active := f.guard.failed, len(f.guard.active)
			expirySequence := f.guard.expirySequence
			f.guard.mu.Unlock()
			if !failed || active != 0 || expirySequence <= beforeExpirySequence {
				t.Errorf("rollback did not latch and drain: failed=%v active=%d expiry=%d->%d", failed, active, beforeExpirySequence, expirySequence)
			}
			for _, peer := range peers {
				_ = peer.SetReadDeadline(time.Now().Add(time.Second))
				var one [1]byte
				if n, err := peer.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
					t.Errorf("rollback retained existing connection: n=%d err=%v", n, err)
				}
			}
			if f.guard.Ready() {
				t.Error("clock recovery restored failed guard readiness")
			}
			if err := f.guard.Bootstrap(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) {
				t.Errorf("fresh pull revived clock-failed guard: %v", err)
			}
			if err := f.guard.Track(late, f.state); !errors.Is(err, ErrPeerCRLUnavailable) {
				t.Errorf("clock recovery admitted a new connection: %v", err)
			}
			if calls := f.client.calls.Load(); calls != 1 {
				t.Errorf("failed guard contacted authority again: %d pulls", calls)
			}
		})
	}
}

func TestPeerCRLGuardAdmissionAcceptsNondecreasingClock(t *testing.T) {
	for _, advance := range []time.Duration{0, 2 * time.Second} {
		t.Run(advance.String(), func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 1, false, "fixed-source")
			if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil {
				t.Fatal(err)
			}
			*f.clock = f.now.Add(advance)
			local, peer := net.Pipe()
			t.Cleanup(func() { _ = local.Close(); _ = peer.Close() })
			if err := f.guard.Track(local, f.state); err != nil || !f.guard.Ready() {
				t.Fatalf("nondecreasing clock rejected: %v", err)
			}
			f.guard.mu.Lock()
			failed, active := f.guard.failed, len(f.guard.active)
			f.guard.mu.Unlock()
			if failed || active != 1 || f.client.calls.Load() != 1 {
				t.Fatalf("normal admission changed authority: failed=%v active=%d pulls=%d", failed, active, f.client.calls.Load())
			}
		})
	}
}

func TestPeerCRLGuardTrackRetainsRevocationObservation(t *testing.T) {
	for _, next := range []string{"omitted", "retained", "expired", "clock rollback"} {
		t.Run(next, func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 1, false, "fixed-source")
			if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil {
				t.Fatal(err)
			}
			// With no registered peer, Poll must take its zero-peer Bootstrap
			// path. This is not another handshake observing the revoked leaf.
			f.client.response = f.response(t, 2, true, "fixed-source")
			if err := f.guard.Poll(t.Context()); err != nil || !f.guard.Ready() {
				t.Fatalf("zero-peer revoked CRL refresh failed: %v", err)
			}
			*f.clock = f.now.Add(2 * time.Second)
			late, peer := net.Pipe()
			t.Cleanup(func() { _ = late.Close(); _ = peer.Close() })
			if err := f.guard.Track(late, f.state); !errors.Is(err, ErrPeerCRLUnavailable) {
				t.Fatalf("late revoked peer registered: %v", err)
			}
			f.guard.mu.Lock()
			active := len(f.guard.active)
			f.guard.mu.Unlock()
			if active != 0 || f.client.calls.Load() != 2 {
				t.Fatalf("refused Track changed registry/pulls: active=%d pulls=%d", active, f.client.calls.Load())
			}
			if next == "clock rollback" {
				*f.clock = f.now.Add(time.Second)
				if f.guard.Ready() {
					t.Error("revocation observation did not advance the clock watermark")
				}
				*f.clock = f.now.Add(2 * time.Second)
				if f.guard.Ready() {
					t.Error("clock restoration revived failed revocation guard")
				}
				if err := f.guard.Bootstrap(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) || f.client.calls.Load() != 2 {
					t.Errorf("failed observation clock permitted a fresh pull: err=%v pulls=%d", err, f.client.calls.Load())
				}
				return
			}
			if next == "expired" {
				*f.clock = f.leaf.NotAfter
				future := f
				future.now = *f.clock
				f.client.response = future.response(t, 3, false, "fixed-source")
			} else {
				f.client.response = f.response(t, 3, next == "retained", "fixed-source")
			}
			err := f.guard.Bootstrap(t.Context())
			if next == "omitted" {
				if !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
					t.Errorf("higher CRL resurrected an unexpired observed revoked peer: %v", err)
				}
				if err := f.guard.CheckHandshake(t.Context(), f.state); !errors.Is(err, ErrPeerCRLUnavailable) || f.client.calls.Load() != 3 {
					t.Errorf("resurrection failure did not latch: err=%v pulls=%d", err, f.client.calls.Load())
				}
			} else if err != nil || !f.guard.Ready() || f.client.calls.Load() != 3 {
				t.Fatalf("valid %s CRL rejected: err=%v pulls=%d", next, err, f.client.calls.Load())
			}
			if err := f.guard.Track(late, f.state); !errors.Is(err, ErrPeerCRLUnavailable) {
				t.Errorf("%s peer admitted after later CRL: %v", next, err)
			}
			if next == "expired" {
				f.guard.mu.Lock()
				observed := len(f.guard.observedRevoked)
				f.guard.mu.Unlock()
				if observed != 0 || !f.guard.Ready() {
					t.Errorf("expired peer was retained as a revocation observation: %d", observed)
				}
			}
		})
	}
}

func TestPeerCRLGuardTrackRevocationObservationBound(t *testing.T) {
	for _, repeated := range []bool{false, true} {
		t.Run(map[bool]string{false: "new serial", true: "repeated serial"}[repeated], func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 1, false, "fixed-source")
			if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil {
				t.Fatal(err)
			}
			old, oldPeer := net.Pipe()
			t.Cleanup(func() { _ = old.Close(); _ = oldPeer.Close() })
			if err := f.guard.Track(old, f.state); err != nil {
				t.Fatal(err)
			}
			f.client.response = f.response(t, 2, true, "fixed-source")
			if err := f.guard.Bootstrap(t.Context()); err != nil {
				t.Fatal(err)
			}
			// Seed only the bounded-observation capacity fixture. The actual
			// incoming leaf is still checked against the complete signed CRL.
			f.guard.mu.Lock()
			for index := range maxObservedRevokedPeers {
				serial := big.NewInt(int64(index + 10000))
				if repeated && index == 0 {
					serial = new(big.Int).Set(f.leaf.SerialNumber)
				}
				f.guard.observedRevoked[serial.String()] = revokedPeerObservation{serial: serial, notAfter: f.leaf.NotAfter}
			}
			f.guard.mu.Unlock()
			late, latePeer := net.Pipe()
			t.Cleanup(func() { _ = late.Close(); _ = latePeer.Close() })
			if err := f.guard.Track(late, f.state); !errors.Is(err, ErrPeerCRLUnavailable) {
				t.Errorf("full observation table admitted revoked peer: %v", err)
			}
			f.guard.mu.Lock()
			failed, active, observed := f.guard.failed, len(f.guard.active), len(f.guard.observedRevoked)
			f.guard.mu.Unlock()
			if !failed || active != 0 || observed != maxObservedRevokedPeers || f.client.calls.Load() != 2 {
				t.Errorf("full table did not fail closed: failed=%v active=%d observed=%d pulls=%d", failed, active, observed, f.client.calls.Load())
			}
			_ = oldPeer.SetReadDeadline(time.Now().Add(time.Second))
			var one [1]byte
			if n, err := oldPeer.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
				t.Errorf("full observation table retained existing peer: n=%d err=%v", n, err)
			}
			if f.guard.Ready() {
				t.Error("full observation table retained readiness")
			}
		})
	}
}

// observeGuardExpiry exercises each public admission observation without a
// second Ready call masking which entry point invalidated the old evidence.
func observeGuardExpiry(t *testing.T, guard *PeerCRLGuard, state tls.ConnectionState, entry string) {
	t.Helper()
	if entry == "Ready" {
		if guard.Ready() {
			t.Error("expired evidence retained readiness")
		}
		return
	}
	late, peer := net.Pipe()
	defer late.Close()
	defer peer.Close()
	if err := guard.Track(late, state); !errors.Is(err, ErrPeerCRLUnavailable) {
		t.Errorf("expired evidence admitted a late connection: %v", err)
	}
}

func requireGuardPeerEOF(t *testing.T, peer net.Conn) {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if n, err := peer.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("observed expiry retained an existing connection: n=%d err=%v", n, err)
	}
}

func TestPeerCRLGuardObservedExpiryDrainsConnections(t *testing.T) {
	for _, entry := range []string{"Ready", "Track"} {
		for _, bound := range []string{"source freshness", "CRL nextUpdate"} {
			for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Second} {
				t.Run(entry+"/"+bound+"/"+offset.String(), func(t *testing.T) {
					f := newGuardFixture(t)
					deadline := f.now.Add(f.guard.maxStaleness)
					if bound == "CRL nextUpdate" {
						// Both inputs remain within the production five-minute
						// staleness maximum; nextUpdate now precedes collection+S.
						f.guard.maxStaleness = 5 * time.Minute
						*f.clock = f.now.Add(10 * time.Second)
						deadline = f.now.Add(5 * time.Minute)
					}
					f.client.response = f.response(t, 1, false, "fixed-source")
					if err := f.guard.CheckHandshake(t.Context(), f.state); err != nil {
						t.Fatal(err)
					}
					local, peer := net.Pipe()
					t.Cleanup(func() { _ = local.Close(); _ = peer.Close() })
					if err := f.guard.Track(local, f.state); err != nil {
						t.Fatal(err)
					}
					*f.clock = deadline.Add(offset)
					if offset < 0 {
						if entry == "Ready" {
							if !f.guard.Ready() {
								t.Fatal("unexpired evidence rejected")
							}
						} else if err := f.guard.Track(local, f.state); err != nil {
							t.Fatalf("unexpired tracked peer rejected: %v", err)
						}
						_ = local.SetWriteDeadline(time.Now().Add(time.Second))
						_ = peer.SetReadDeadline(time.Now().Add(time.Second))
						written := make(chan error, 1)
						go func() { _, err := local.Write([]byte{42}); written <- err }()
						var one [1]byte
						n, err := peer.Read(one[:])
						writeErr := <-written
						if n != 1 || one[0] != 42 || err != nil || writeErr != nil {
							t.Fatalf("unexpired connection lost forwarding: n=%d read=%v write=%v", n, err, writeErr)
						}
						return
					}
					f.guard.mu.Lock()
					sequence, failures := f.guard.expirySequence, f.guard.failureSequence
					f.guard.mu.Unlock()
					observeGuardExpiry(t, f.guard, f.state, entry)
					f.guard.mu.Lock()
					unavailable, failed, active := f.guard.unavailable, f.guard.failed, len(f.guard.active)
					advanced := f.guard.expirySequence > sequence && f.guard.lastNow.Equal(*f.clock)
					failureSequence := f.guard.failureSequence
					f.guard.mu.Unlock()
					if !unavailable || failed || active != 0 || !advanced || failureSequence != failures || f.client.calls.Load() != 1 {
						t.Errorf("expiry did not invalidate and drain once: unavailable=%v failed=%v active=%d advanced=%v failures=%d->%d pulls=%d", unavailable, failed, active, advanced, failures, failureSequence, f.client.calls.Load())
					}
					requireGuardPeerEOF(t, peer)
					future := f
					future.now = *f.clock
					f.client.response = future.response(t, 2, false, "fixed-source")
					if err := f.guard.Bootstrap(t.Context()); err != nil || !f.guard.Ready() {
						t.Fatalf("fresh signed post-expiry CRL did not recover: %v", err)
					}
					recovered, recoveredPeer := net.Pipe()
					t.Cleanup(func() { _ = recovered.Close(); _ = recoveredPeer.Close() })
					if err := f.guard.Track(recovered, f.state); err != nil {
						t.Fatalf("new connection after fresh recovery refused: %v", err)
					}
					f.guard.mu.Lock()
					active = len(f.guard.active)
					_, oldTracked := f.guard.active[local]
					f.guard.mu.Unlock()
					if active != 1 || oldTracked || f.client.calls.Load() != 2 {
						t.Errorf("recovery restored an old connection: active=%d old=%v pulls=%d", active, oldTracked, f.client.calls.Load())
					}
				})
			}
		}
	}
}

func TestPeerCRLGuardObservedExpiryInflightRefresh(t *testing.T) {
	for _, entry := range []string{"Ready", "Track"} {
		for _, fresh := range []bool{false, true} {
			t.Run(entry+"/"+map[bool]string{false: "stale", true: "fresh"}[fresh], func(t *testing.T) {
				f := newGuardFixture(t)
				f.client.response = f.response(t, 1, false, "fixed-source")
				if err := f.guard.Bootstrap(t.Context()); err != nil {
					t.Fatal(err)
				}
				local, peer := net.Pipe()
				t.Cleanup(func() { _ = local.Close(); _ = peer.Close() })
				if err := f.guard.Track(local, f.state); err != nil {
					t.Fatal(err)
				}
				jump := f.now.Add(f.guard.maxStaleness + time.Second)
				response := f.response(t, 2, false, "fixed-source")
				if fresh {
					future := f
					future.now, future.clock = jump, &jump
					response = future.response(t, 2, false, "fixed-source")
				}
				var clock atomic.Int64
				clock.Store(f.now.UnixNano())
				f.guard.now = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
				started, release := make(chan struct{}), make(chan struct{})
				var releaseOnce sync.Once
				defer releaseOnce.Do(func() { close(release) })
				f.client.responseForCall = func(int32) workloadtlsagent.PeerCRLResponse {
					close(started)
					<-release
					return response
				}
				done := make(chan error, 1)
				go func() { done <- f.guard.Bootstrap(t.Context()) }()
				<-started
				clock.Store(jump.UnixNano())
				observeGuardExpiry(t, f.guard, f.state, entry)
				requireGuardPeerEOF(t, peer)
				releaseOnce.Do(func() { close(release) })
				err := <-done
				if fresh {
					if err != nil || !f.guard.Ready() {
						t.Fatalf("fresh in-flight pull could not recover ordinary expiry: %v", err)
					}
				} else if !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() {
					t.Fatalf("stale in-flight pull revived expired evidence: %v", err)
				}
			})
		}
	}
}

func TestPeerCRLGuardObservedExpiryClockRollback(t *testing.T) {
	for _, entry := range []string{"Ready", "Track"} {
		t.Run(entry, func(t *testing.T) {
			f := newGuardFixture(t)
			f.client.response = f.response(t, 1, false, "fixed-source")
			if err := f.guard.Bootstrap(t.Context()); err != nil {
				t.Fatal(err)
			}
			jump := f.now.Add(f.guard.maxStaleness + time.Second)
			*f.clock = jump
			observeGuardExpiry(t, f.guard, f.state, entry)
			*f.clock = f.now
			if f.guard.Ready() {
				t.Error("clock rollback restored expired readiness")
			}
			*f.clock = jump
			future := f
			future.now = jump
			f.client.response = future.response(t, 2, false, "fixed-source")
			if err := f.guard.Bootstrap(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) || f.guard.Ready() || f.client.calls.Load() != 1 {
				t.Errorf("fresh pull revived a rollback-failed guard: err=%v pulls=%d", err, f.client.calls.Load())
			}
		})
	}
}

func TestPeerCRLBudgetRespectsDeclaredDrain(t *testing.T) {
	budget, err := derivePeerCRLBudget(30*time.Second, 10*time.Second, 3*time.Second)
	if err != nil || budget.timeout != 2*time.Second || budget.interval != 2*time.Second ||
		budget.close != time.Second {
		t.Fatalf("10s drain budget = %+v, %v", budget, err)
	}
	if 2*budget.timeout+budget.interval+budget.close+2*time.Second >= 10*time.Second {
		t.Fatal("budget lacks strict 10s margin")
	}
	for _, candidate := range []struct{ stale, drain, timeout time.Duration }{
		{30 * time.Second, 0, 3 * time.Second},
		{30 * time.Second, 500 * time.Millisecond, 3 * time.Second},
		{30 * time.Second, 10 * time.Second, 31 * time.Second},
	} {
		if _, err := derivePeerCRLBudget(candidate.stale, candidate.drain, candidate.timeout); err == nil {
			t.Fatalf("unsafe drain budget accepted: %+v", candidate)
		}
	}
}

func TestPeerCRLGuardPermitWaitConsumesSinglePullDeadline(t *testing.T) {
	f := newGuardFixture(t)
	f.guard.timeout = 50 * time.Millisecond
	f.guard.pullPermit <- struct{}{}
	start := time.Now()
	if err := f.guard.Bootstrap(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) {
		t.Fatalf("occupied permit did not fail closed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("permit wait reset pull deadline: %v", elapsed)
	}
	<-f.guard.pullPermit
	if f.guard.Ready() {
		t.Fatal("timed-out permit wait advertised readiness")
	}
}

func TestPeerCRLGuardLateOldPullCannotResurrectAfterPermitTimeout(t *testing.T) {
	f := newGuardFixture(t)
	good := f.response(t, 1, false, "fixed-source")
	f.guard.timeout = 500 * time.Millisecond
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	f.client.responseForCall = func(call int32) workloadtlsagent.PeerCRLResponse {
		if call == 1 {
			close(started)
			<-release
		}
		return good
	}
	first := make(chan error, 1)
	go func() { first <- f.guard.CheckHandshake(t.Context(), f.state) }()
	<-started
	f.guard.timeout = 50 * time.Millisecond
	if err := f.guard.Poll(t.Context()); !errors.Is(err, ErrPeerCRLUnavailable) {
		t.Fatalf("contended poll did not fail closed: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-first; !errors.Is(err, ErrPeerCRLUnavailable) {
		t.Fatalf("old in-flight pull resurrected authority: %v", err)
	}
	if f.guard.Ready() {
		t.Fatal("old response restored readiness after newer failure")
	}
	f.guard.timeout = time.Second
	f.client.responseForCall = nil
	f.client.response = good
	if err := f.guard.Bootstrap(t.Context()); err != nil || !f.guard.Ready() {
		t.Fatalf("fresh post-failure pull did not recover: %v", err)
	}
}

func TestPeerCRLGuardEvidenceExpiryDrainsBeforeNextPoll(t *testing.T) {
	now := time.Now()
	first, second := net.Pipe()
	defer second.Close()
	guard := &PeerCRLGuard{maxStaleness: time.Second, pollInterval: 2 * time.Second,
		closeBudget: 100 * time.Millisecond,
		collectedAt: now, nextUpdate: now.Add(40 * time.Millisecond),
		active: map[net.Conn]tls.ConnectionState{first: {}}, now: time.Now}
	guard.mu.Lock()
	guard.scheduleEvidenceExpiryLocked(now, time.Now())
	guard.mu.Unlock()
	defer guard.Close()
	_ = second.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var one [1]byte
	if _, err := second.Read(one[:]); err == nil {
		t.Fatal("expired CRL retained active connection")
	}
	guard.mu.Lock()
	active, unavailable := len(guard.active), guard.unavailable
	guard.mu.Unlock()
	if active != 0 || !unavailable {
		t.Fatalf("expiry did not clear guard state: active=%d unavailable=%v", active, unavailable)
	}
}

type blockingCloseConn struct {
	net.Conn
	release <-chan struct{}
}

func (c blockingCloseConn) Close() error {
	<-c.release
	return c.Conn.Close()
}

func TestPeerCRLCloseBudgetDoesNotSeriallyBlockOtherPeers(t *testing.T) {
	blocked, blockedPeer := net.Pipe()
	defer blockedPeer.Close()
	other, otherPeer := net.Pipe()
	defer otherPeer.Close()
	release := make(chan struct{})
	defer close(release)
	start := time.Now()
	guard := &PeerCRLGuard{active: map[net.Conn]tls.ConnectionState{
		blockingCloseConn{Conn: blocked, release: release}: {}, other: {}}, closeBudget: 50 * time.Millisecond}
	guard.Close()
	guard.mu.Lock()
	timedOut := guard.draining != nil && guard.draining.timedOut
	guard.mu.Unlock()
	if !timedOut {
		t.Fatal("blocked collection reported within total close budget")
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("collection close waited beyond budget: %v", elapsed)
	}
	_ = otherPeer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var one [1]byte
	if _, err := otherPeer.Read(one[:]); err == nil {
		t.Fatal("one slow close blocked another peer")
	}
}
