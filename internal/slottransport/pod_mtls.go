package slottransport

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// RawConnDialer opens an underlying stream (TCP to K8s PodIP or AF_VSOCK to
// MicroVM) before SPKI-pinned TLS 1.3 mTLS runs on top.
type RawConnDialer func(ctx context.Context, remoteAddr string) (net.Conn, error)

// PodMTLSConfig configures an SPKI-pinned TLS 1.3 mTLS transport for
// physically isolated peer key domains (Kubernetes supervisor container with
// ShareProcessNamespace=false, or MicroVM guest init under isolated UID).
type PodMTLSConfig struct {
	Kind             TransportKind // KindPodMTLS (default) or KindVirtioVsockMTLS
	ClientCert       tls.Certificate
	RawDial          RawConnDialer // defaults to net.Dialer TCP
	Timeout          time.Duration
	RevokedRetention time.Duration
	Clock            func() time.Time
}

type trackedMTLSConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackedMTLSConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// PodMTLSTransport enforces zero-payload-before-pin TLS 1.3 mTLS against
// Pod IP reuse (ADR 0063 C-03) and MicroVM vsock CID reuse (ADR 0066), with
// active-connection tracking for immediate revocation.
type PodMTLSTransport struct {
	kind             TransportKind
	clientCert       tls.Certificate
	rawDial          RawConnDialer
	timeout          time.Duration
	revokedRetention time.Duration
	clock            func() time.Time

	mu      sync.Mutex
	closed  bool
	revoked map[slotGenKey]time.Time
	active  map[slotGenKey]map[*trackedMTLSConn]struct{}
}

// NewPodMTLSTransport constructs a validated SPKI-pinned TLS 1.3 mTLS transport.
func NewPodMTLSTransport(cfg PodMTLSConfig) (*PodMTLSTransport, error) {
	if len(cfg.ClientCert.Certificate) == 0 || cfg.ClientCert.PrivateKey == nil {
		return nil, errors.New("client TLS certificate and private key are required for mTLS transport")
	}
	kind := cfg.Kind
	if kind == "" {
		kind = KindPodMTLS
	}
	if kind != KindPodMTLS && kind != KindVirtioVsockMTLS {
		return nil, fmt.Errorf("unsupported mTLS transport kind %q", kind)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ret := cfg.RevokedRetention
	if ret <= 0 {
		ret = 15 * time.Minute
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	rawDial := cfg.RawDial
	if rawDial == nil {
		d := &net.Dialer{Timeout: timeout}
		rawDial = func(ctx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	return &PodMTLSTransport{
		kind:             kind,
		clientCert:       cfg.ClientCert,
		rawDial:          rawDial,
		timeout:          timeout,
		revokedRetention: ret,
		clock:            clk,
		revoked:          make(map[slotGenKey]time.Time),
		active:           make(map[slotGenKey]map[*trackedMTLSConn]struct{}),
	}, nil
}

func (t *PodMTLSTransport) Kind() TransportKind { return t.kind }

func (t *PodMTLSTransport) isRevokedLocked(key slotGenKey) bool {
	if _, rev := t.revoked[key]; rev {
		return true
	}
	if _, rev := t.revoked[slotGenKey{slotID: key.slotID, slotGen: 0}]; rev {
		return true
	}
	return false
}

func (t *PodMTLSTransport) pruneRevokedLocked(now time.Time) {
	if len(t.revoked) < 512 {
		return
	}
	cutoff := now.Add(-t.revokedRetention)
	for k, ts := range t.revoked {
		if ts.Before(cutoff) {
			delete(t.revoked, k)
		}
	}
}

// DialStream dials ep.RemoteAddr and completes a TLS 1.3 mTLS handshake verifying
// exact peer SPKI SHA-256 pinning (and optional SAN URI) BEFORE returning the
// connection or transmitting any application bytes.
func (t *PodMTLSTransport) DialStream(ctx context.Context, ep Target) (net.Conn, error) {
	if ep.SlotID == "" || ep.SlotGeneration == 0 {
		return nil, fmt.Errorf("%w: slot_id and positive slot_generation are required", ErrGenerationMismatch)
	}
	if ep.RemoteAddr == "" {
		return nil, errors.New("remote address is required for mTLS transport")
	}
	if !ep.HasSPKIPin {
		return nil, fmt.Errorf("%w: explicit SPKI SHA-256 pin is required", ErrPeerPinMismatch)
	}

	key := slotGenKey{slotID: ep.SlotID, slotGen: ep.SlotGeneration}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, ErrTransportClosed
	}
	if t.isRevokedLocked(key) {
		t.mu.Unlock()
		return nil, ErrSlotRevoked
	}
	t.mu.Unlock()

	hsCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		hsCtx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}

	rawConn, err := t.rawDial(hsCtx, ep.RemoteAddr)
	if err != nil {
		return nil, err
	}

	expectedSPKI := ep.ExpectedSPKISHA256
	expectedSAN := ep.ExpectedSANURI
	tlsCfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{t.clientCert},
		// Custom certificate pinning replaces ambient system CAs so reassigned
		// Pod IPs or vsock CIDs fail closed during the TLS handshake.
		InsecureSkipVerify: true, //nolint:gosec // verified strictly by VerifyPeerCertificate SPKI SHA-256 pin
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("%w: peer presented no certificate", ErrPeerPinMismatch)
			}
			cert, pErr := x509.ParseCertificate(rawCerts[0])
			if pErr != nil {
				return fmt.Errorf("%w: parse peer cert: %v", ErrPeerPinMismatch, pErr)
			}
			now := t.clock()
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return fmt.Errorf("%w: peer certificate expired or not yet valid", ErrPeerPinMismatch)
			}
			actualSPKI := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(actualSPKI[:], expectedSPKI[:]) != 1 {
				return fmt.Errorf("%w: peer SPKI SHA-256 mismatch", ErrPeerPinMismatch)
			}
			if expectedSAN != "" {
				matched := false
				for _, u := range cert.URIs {
					if u != nil && u.String() == expectedSAN {
						matched = true
						break
					}
				}
				if !matched {
					return fmt.Errorf("%w: peer certificate missing required SAN URI %q", ErrPeerPinMismatch, expectedSAN)
				}
			}
			return nil
		},
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	// Re-check closed/revoked AFTER handshake and register for immediate active revocation.
	var tracked *trackedMTLSConn
	tracked = &trackedMTLSConn{
		Conn: tlsConn,
		onClose: func() {
			t.mu.Lock()
			if set := t.active[key]; set != nil {
				delete(set, tracked)
				if len(set) == 0 {
					delete(t.active, key)
				}
			}
			t.mu.Unlock()
		},
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = tlsConn.Close()
		return nil, ErrTransportClosed
	}
	if t.isRevokedLocked(key) {
		t.mu.Unlock()
		_ = tlsConn.Close()
		return nil, ErrSlotRevoked
	}
	if t.active[key] == nil {
		t.active[key] = make(map[*trackedMTLSConn]struct{})
	}
	t.active[key][tracked] = struct{}{}
	t.mu.Unlock()

	return tracked, nil
}

func (t *PodMTLSTransport) ProbeReady(ctx context.Context, ep Target) error {
	c, err := t.DialStream(ctx, ep)
	if err != nil {
		return err
	}
	return c.Close()
}

// RevokeSlot permanently taints (slotID, slotGen) (or all generations when
// slotGen == 0) and immediately closes every live mTLS connection for that slot.
func (t *PodMTLSTransport) RevokeSlot(slotID string, slotGen uint64) {
	if slotID == "" {
		return
	}
	now := t.clock()
	var toClose []*trackedMTLSConn

	t.mu.Lock()
	t.pruneRevokedLocked(now)
	t.revoked[slotGenKey{slotID: slotID, slotGen: slotGen}] = now
	for k, set := range t.active {
		if k.slotID == slotID && (slotGen == 0 || k.slotGen == slotGen) {
			for c := range set {
				toClose = append(toClose, c)
			}
			delete(t.active, k)
		}
	}
	t.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
}

func (t *PodMTLSTransport) Close() error {
	var toClose []*trackedMTLSConn
	t.mu.Lock()
	t.closed = true
	for k, set := range t.active {
		for c := range set {
			toClose = append(toClose, c)
		}
		delete(t.active, k)
	}
	t.mu.Unlock()

	var errs []error
	for _, c := range toClose {
		if err := c.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// CertSPKISHA256 computes the canonical 32-byte SPKI SHA-256 pin for cert.
func CertSPKISHA256(cert *x509.Certificate) [32]byte {
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo)
}

var _ SlotTransport = (*PodMTLSTransport)(nil)
