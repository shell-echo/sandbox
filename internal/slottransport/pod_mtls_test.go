package slottransport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func selfSignedEd25519Cert(t *testing.T, sanURI string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	u, err := url.Parse(sanURI)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsed,
	}, parsed
}

func TestPodMTLSTransportSPKIPinningDefeatsIPReuse(t *testing.T) {
	clientCert, _ := selfSignedEd25519Cert(t, "spiffe://sandbox.local/gateway/1")
	goodServerCert, goodParsed := selfSignedEd25519Cert(t, "spiffe://sandbox.local/slot/slot-1/gen/1")
	rogueServerCert, rogueParsed := selfSignedEd25519Cert(t, "spiffe://sandbox.local/slot/slot-2/gen/1")

	startEchoServer := func(cert tls.Certificate) string {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			ClientAuth:   tls.RequireAnyClientCert,
		})
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn io.ReadWriteCloser) {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()
		return ln.Addr().String()
	}

	goodAddr := startEchoServer(goodServerCert)
	rogueAddr := startEchoServer(rogueServerCert)

	tr, err := NewPodMTLSTransport(PodMTLSConfig{ClientCert: clientCert})
	if err != nil {
		t.Fatalf("NewPodMTLSTransport: %v", err)
	}
	defer tr.Close()

	// 1. Matching SPKI + SAN URI succeeds.
	goodEP := Target{
		SlotID:             "slot-1",
		SlotGeneration:     1,
		RemoteAddr:         goodAddr,
		ExpectedSPKISHA256: CertSPKISHA256(goodParsed),
		HasSPKIPin:         true,
		ExpectedSANURI:     "spiffe://sandbox.local/slot/slot-1/gen/1",
	}
	conn, err := tr.DialStream(context.Background(), goodEP)
	if err != nil {
		t.Fatalf("DialStream matching pin failed: %v", err)
	}
	_, _ = conn.Write([]byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("mTLS echo failed: %q err=%v", string(buf), err)
	}
	_ = conn.Close()

	// 2. Wrong SPKI (simulating Pod IP reuse or vsock CID reuse) MUST fail closed at handshake!
	wrongPinEP := goodEP
	wrongPinEP.ExpectedSPKISHA256 = CertSPKISHA256(rogueParsed)
	if _, err := tr.DialStream(context.Background(), wrongPinEP); !errors.Is(err, ErrPeerPinMismatch) {
		t.Fatalf("expected ErrPeerPinMismatch on SPKI mismatch, got %v", err)
	}

	// 2b. Dialing a rogue peer (IP reused by another slot) while pinning goodParsed MUST fail closed!
	reusedIPEP := goodEP
	reusedIPEP.RemoteAddr = rogueAddr
	if _, err := tr.DialStream(context.Background(), reusedIPEP); !errors.Is(err, ErrPeerPinMismatch) {
		t.Fatalf("expected ErrPeerPinMismatch against rogue server cert, got %v", err)
	}

	// 3. Wrong SAN URI fails closed even if SPKI matches.
	wrongSANEP := goodEP
	wrongSANEP.ExpectedSANURI = "spiffe://sandbox.local/slot/slot-1/gen/99"
	if _, err := tr.DialStream(context.Background(), wrongSANEP); !errors.Is(err, ErrPeerPinMismatch) {
		t.Fatalf("expected ErrPeerPinMismatch on SAN mismatch, got %v", err)
	}

	// 4. Revoked slot immediately terminates live mTLS connections AND rejects future dials.
	liveConn, err := tr.DialStream(context.Background(), goodEP)
	if err != nil {
		t.Fatalf("DialStream live before revoke: %v", err)
	}
	tr.RevokeSlot("slot-1", 1)
	readDone := make(chan error, 1)
	go func() {
		var one [1]byte
		_, rErr := liveConn.Read(one[:])
		readDone <- rErr
	}()
	select {
	case rErr := <-readDone:
		if rErr == nil {
			t.Fatal("expected live mTLS Read to fail after RevokeSlot")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("live mTLS connection was not actively closed on RevokeSlot")
	}
	if _, err := tr.DialStream(context.Background(), goodEP); !errors.Is(err, ErrSlotRevoked) {
		t.Fatalf("expected ErrSlotRevoked after RevokeSlot, got %v", err)
	}
}
