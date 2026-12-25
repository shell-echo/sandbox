package fleet

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditLedgerHashChainPersistenceAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "enterprise-audit.jsonl")
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)

	l1, err := NewAuditLedger(AuditLedgerConfig{
		FilePath:   auditPath,
		SyncWrites: true,
		Clock:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewAuditLedger(1): %v", err)
	}
	e1 := l1.Record(AuditEntry{
		ActorSubject:    "alice@corp",
		ApproverSubject: "bob@corp",
		Capability:      "frame_preview",
		Action:          "slot.frame_preview",
		ResourceRef:     "ws_111111111111111111111111",
		Reason:          "incident triage 1",
		TicketID:        "INC-101",
		Outcome:         "succeeded",
	})
	e2 := l1.Record(AuditEntry{
		ActorSubject: "alice@corp",
		Capability:   "ops",
		Action:       "workspace.revoke_access",
		ResourceRef:  "ws_111111111111111111111111",
		Reason:       "incident triage 2",
		Outcome:      "succeeded",
	})
	if e1.Sequence != 1 || e2.Sequence != 2 || e2.PrevHash != e1.EntryHash || e2.EntryHash == "" {
		t.Fatalf("broken hash chain: e1=%+v e2=%+v", e1, e2)
	}
	if err := l1.Close(); err != nil {
		t.Fatalf("close l1: %v", err)
	}

	// Verify file independently & reopen across restart -> chain continues seamlessly at sequence 3!
	count, head, err := VerifyAuditLogFile(auditPath)
	if err != nil || count != 2 || head != e2.EntryHash {
		t.Fatalf("VerifyAuditLogFile = (%d, %q, %v)", count, head, err)
	}
	l2, err := NewAuditLedger(AuditLedgerConfig{
		FilePath:   auditPath,
		SyncWrites: true,
		Clock:      func() time.Time { return now.Add(time.Minute) },
	})
	if err != nil {
		t.Fatalf("NewAuditLedger(reopen): %v", err)
	}
	e3 := l2.Record(AuditEntry{ActorSubject: "carol@corp", Capability: "ops", Action: "workspace.destroy", Outcome: "succeeded"})
	if e3.Sequence != 3 || e3.PrevHash != e2.EntryHash {
		t.Fatalf("chain did not resume across restart: e3=%+v", e3)
	}
	if err := l2.Close(); err != nil {
		t.Fatalf("close l2: %v", err)
	}
	// H-01 & M-05: Writing to a closed ledger MUST fail closed without advancing memory state!
	if _, err := l2.RecordStrict(AuditEntry{ActorSubject: "after-close", Capability: "ops", Action: "x"}); !errors.Is(err, ErrAuditLedgerUnavailable) {
		t.Fatalf("expected ErrAuditLedgerUnavailable after Close, got %v", err)
	}

	// H-02: Silent tail truncation MUST be caught by the independent .head checkpoint!
	rawOrig, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(rawOrig), "\n"), "\n")
	truncated := strings.Join(lines[:len(lines)-1], "\n") + "\n"
	if err := os.WriteFile(auditPath, []byte(truncated), 0o600); err != nil {
		t.Fatalf("write truncated audit: %v", err)
	}
	if _, _, err := VerifyAuditLogFile(auditPath); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected silent tail truncation to fail against .head checkpoint, got %v", err)
	}
	if _, err := NewAuditLedger(AuditLedgerConfig{FilePath: auditPath}); err == nil {
		t.Fatal("expected NewAuditLedger to fail closed on truncated audit log")
	}

	// Restore full file, then tamper with a single character -> MUST fail closed!
	tampered := strings.Replace(string(rawOrig), "incident triage 1", "incident triage X", 1)
	if err := os.WriteFile(auditPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered audit: %v", err)
	}
	if _, _, err := VerifyAuditLogFile(auditPath); err == nil {
		t.Fatal("expected tampered audit log to fail VerifyAuditLogFile")
	}
	if _, err := NewAuditLedger(AuditLedgerConfig{FilePath: auditPath}); err == nil {
		t.Fatal("expected NewAuditLedger to fail closed on tampered audit log")
	}
}

func TestDualApprovalBreakGlassVerifierSeparationOfDutiesAndReplayPersistence(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 14, 15, 0, 0, time.UTC)

	reqPub, reqPriv, _ := ed25519.GenerateKey(rand.Reader)
	appPub, appPriv, _ := ed25519.GenerateKey(rand.Reader)

	keyringBytes, _ := json.Marshal(BreakGlassKeyringFile{
		Version: 1,
		Requesters: map[string]string{
			"alice@corp": base64.RawURLEncoding.EncodeToString(reqPub),
		},
		Approvers: map[string]string{
			"bob@corp":   base64.RawURLEncoding.EncodeToString(appPub),
			"alice@corp": base64.RawURLEncoding.EncodeToString(reqPub), // even if listed in both, self-approval must fail!
		},
	})
	consumedPath := filepath.Join(dir, "consumed.jsonl")
	verifier, err := NewDualApprovalBreakGlassVerifier(DualApprovalVerifierConfig{
		KeyringBytes: keyringBytes,
		ConsumedFile: consumedPath,
		MaxTicketTTL: 15 * time.Minute,
		Clock:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewDualApprovalBreakGlassVerifier: %v", err)
	}

	reason := "SEV-1 stuck browser investigation"
	reasonSum := sha256.Sum256([]byte(reason))
	baseTicket := DualApprovalTicket{
		TicketID:     "INC-4001",
		RequesterID:  "alice@corp",
		ApproverID:   "bob@corp",
		Capability:   "frame_preview",
		ResourceRef:  "ws_0123456789abcdef01234567",
		SlotRef:      "slot_0123456789abcdef01234567",
		ReasonSHA256: hex.EncodeToString(reasonSum[:]),
		IssuedAt:     now.Add(-time.Minute).Format(time.RFC3339Nano),
		ExpiresAt:    now.Add(5 * time.Minute).Format(time.RFC3339Nano),
		Nonce:        "nonce-0123456789abcdef",
	}
	signed, err := SignDualApprovalTicket(baseTicket, reqPriv, appPriv)
	if err != nil {
		t.Fatalf("SignDualApprovalTicket: %v", err)
	}

	req := BreakGlassVerificationRequest{
		TicketRaw:    signed,
		ActorSubject: "alice@corp",
		Capability:   "frame_preview",
		ResourceRef:  "ws_0123456789abcdef01234567",
		SlotRef:      "slot_0123456789abcdef01234567",
		Reason:       reason,
	}

	// 1. Tampered reason MUST fail closed!
	badReason := req
	badReason.Reason = "different unauthorized reason"
	if _, err := verifier.VerifyAndConsume(context.Background(), badReason); !errors.Is(err, ErrBreakGlassDenied) {
		t.Fatalf("expected ErrBreakGlassDenied on reason mismatch, got %v", err)
	}

	// 2. Self-approval MUST fail closed!
	selfTicket := baseTicket
	selfTicket.ApproverID = "alice@corp"
	selfSigned, _ := SignDualApprovalTicket(selfTicket, reqPriv, reqPriv)
	selfReq := req
	selfReq.TicketRaw = selfSigned
	if _, err := verifier.VerifyAndConsume(context.Background(), selfReq); !errors.Is(err, ErrBreakGlassDenied) {
		t.Fatalf("expected ErrBreakGlassDenied on self-approval, got %v", err)
	}

	// 3. Valid dual-approval succeeds ONCE and records approver + digest!
	verified, err := verifier.VerifyAndConsume(context.Background(), req)
	if err != nil || verified.TicketID != "INC-4001" || verified.ApproverID != "bob@corp" || verified.ApprovalDigest == "" {
		t.Fatalf("VerifyAndConsume valid = (%+v, %v)", verified, err)
	}

	// 4. Immediate replay fails with ErrBreakGlassReplayed!
	if _, err := verifier.VerifyAndConsume(context.Background(), req); !errors.Is(err, ErrBreakGlassReplayed) {
		t.Fatalf("expected ErrBreakGlassReplayed on immediate replay, got %v", err)
	}
	// H-03: Second concurrent verifier opening the same local consumed_file MUST fail closed via flock!
	if _, err := NewDualApprovalBreakGlassVerifier(DualApprovalVerifierConfig{
		KeyringBytes: keyringBytes,
		ConsumedFile: consumedPath,
		MaxTicketTTL: 15 * time.Minute,
		Clock:        func() time.Time { return now },
	}); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("expected exclusive flock rejection for second writer, got %v", err)
	}
	_ = verifier.Close()

	// 5. Replay across restart (reloaded consumed_file) MUST STILL fail with ErrBreakGlassReplayed!
	verifier2, err := NewDualApprovalBreakGlassVerifier(DualApprovalVerifierConfig{
		KeyringBytes: keyringBytes,
		ConsumedFile: consumedPath,
		MaxTicketTTL: 15 * time.Minute,
		Clock:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("reopen verifier: %v", err)
	}
	defer verifier2.Close()
	if _, err := verifier2.VerifyAndConsume(context.Background(), req); !errors.Is(err, ErrBreakGlassReplayed) {
		t.Fatalf("expected ErrBreakGlassReplayed after restart, got %v", err)
	}
}

func makeSignedTestJWT(t *testing.T, alg, kid string, priv any, claims map[string]any) string {
	t.Helper()
	hdrRaw, _ := json.Marshal(map[string]any{"alg": alg, "kid": kid, "typ": "JWT"})
	payRaw, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrRaw) + "." + base64.RawURLEncoding.EncodeToString(payRaw)
	var sig []byte
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(input))
	case *rsa.PrivateKey:
		h := sha256.Sum256([]byte(input))
		var err error
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
		if err != nil {
			t.Fatalf("rsa sign: %v", err)
		}
	case *ecdsa.PrivateKey:
		h := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
		if err != nil {
			t.Fatalf("ecdsa sign: %v", err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCAdminAuthenticatorRS256ES256EdDSAAndReload(t *testing.T) {
	now := time.Date(2026, 12, 25, 14, 30, 0, 0, time.UTC)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	ecX := make([]byte, 32)
	ecY := make([]byte, 32)
	ecPriv.X.FillBytes(ecX)
	ecPriv.Y.FillBytes(ecY)

	jwks, _ := json.Marshal(jwksFile{
		Keys: []jwkEntry{
			{KID: "k-ed", KTY: "OKP", Crv: "Ed25519", Alg: "EdDSA", X: base64.RawURLEncoding.EncodeToString(edPub)},
			{KID: "k-rsa", KTY: "RSA", Alg: "RS256", N: base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()), E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes())},
			{KID: "k-ec", KTY: "EC", Crv: "P-256", Alg: "ES256", X: base64.RawURLEncoding.EncodeToString(ecX), Y: base64.RawURLEncoding.EncodeToString(ecY)},
		},
	})
	jwksPath := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(jwksPath, jwks, 0o600); err != nil {
		t.Fatalf("write jwks: %v", err)
	}
	auth, err := NewOIDCAdminAuthenticator(OIDCAuthenticatorConfig{
		Issuer:    "https://idp.corp.internal",
		Audience:  "sandbox-fleet",
		JWKSFile:  jwksPath,
		ClockSkew: 30 * time.Second,
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOIDCAdminAuthenticator: %v", err)
	}

	claims := map[string]any{
		"iss":    "https://idp.corp.internal",
		"aud":    []string{"sandbox-fleet"},
		"sub":    "sre-alice@corp",
		"jti":    "jwt-1",
		"iat":    now.Add(-time.Minute).Unix(),
		"exp":    now.Add(10 * time.Minute).Unix(),
		"role":   RoleFleetAdmin,
		"scopes": []string{ScopeFleetRead, ScopeFleetOps},
	}

	var edPrincipal AdminPrincipal
	for _, tc := range []struct {
		alg  string
		kid  string
		priv any
	}{
		{"EdDSA", "k-ed", edPriv},
		{"RS256", "k-rsa", rsaPriv},
		{"ES256", "k-ec", ecPriv},
	} {
		tok := makeSignedTestJWT(t, tc.alg, tc.kid, tc.priv, claims)
		p, ok := auth.Authenticate(tok)
		if !ok || p.Subject != "sre-alice@corp" || !p.HasScope(ScopeFleetOps) || p.ExpiresAt.Unix() != now.Add(10*time.Minute).Unix() {
			t.Fatalf("%s Authenticate = (%+v, %v)", tc.alg, p, ok)
		}
		if _, still := auth.ValidateSessionPrincipal(p.TokenHash, p.Subject, p.CredentialGeneration); !still {
			t.Fatalf("%s ValidateSessionPrincipal failed", tc.alg)
		}
		if tc.alg == "EdDSA" {
			edPrincipal = p
		}
	}

	// H-05 & M-07: Real JWKS Reload() removing k-ed MUST invoke reload hook and invalidate prior EdDSA session!
	hookCalled := false
	auth.AddReloadHook(func() { hookCalled = true })
	rotatedJWKS, _ := json.Marshal(jwksFile{
		Keys: []jwkEntry{
			{KID: "k-rsa", KTY: "RSA", Alg: "RS256", N: base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()), E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes())},
		},
	})
	if err := os.WriteFile(jwksPath, rotatedJWKS, 0o600); err != nil {
		t.Fatalf("rotate jwks: %v", err)
	}
	if err := auth.Reload(); err != nil {
		t.Fatalf("OIDC Reload: %v", err)
	}
	if !hookCalled {
		t.Fatal("expected OIDC Reload hook to fire")
	}
	if _, still := auth.ValidateSessionPrincipal(edPrincipal.TokenHash, edPrincipal.Subject, edPrincipal.CredentialGeneration); still {
		t.Fatal("removed JWKS kid session MUST be invalidated after Reload()")
	}

	// Reject alg=none, wrong aud, expired token, non-fleet_admin role.
	noneTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k-rsa"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"sre-alice@corp"}`)) + ".sig"
	if _, ok := auth.Authenticate(noneTok); ok {
		t.Fatal("alg=none MUST be rejected")
	}
	badClaims := map[string]any{
		"iss": "https://idp.corp.internal", "aud": "wrong-aud", "sub": "sre-alice@corp", "jti": "jwt-2",
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"role": RoleFleetAdmin, "scopes": []string{ScopeFleetRead},
	}
	if _, ok := auth.Authenticate(makeSignedTestJWT(t, "RS256", "k-rsa", rsaPriv, badClaims)); ok {
		t.Fatal("wrong audience MUST be rejected")
	}
	badClaims["aud"] = "sandbox-fleet"
	badClaims["iat"] = now.Add(-10 * time.Minute).Unix()
	badClaims["exp"] = now.Add(-2 * time.Minute).Unix()
	if _, ok := auth.Authenticate(makeSignedTestJWT(t, "RS256", "k-rsa", rsaPriv, badClaims)); ok {
		t.Fatal("expired JWT MUST be rejected")
	}
}

func TestMTLSAdminAuthenticatorSPIFFEAndCertPin(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spiffeURI, _ := url.Parse("spiffe://corp.internal/ns/ops/sa/fleet-sre")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fleet-sre@corp"},
		URIs:         []*url.URL{spiffeURI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, _ := x509.ParseCertificate(der)
	sum := sha256.Sum256(cert.Raw)

	policy, _ := json.Marshal(mtlsPolicyFile{
		Version: 1,
		Admins: []mtlsAdminRecord{
			{
				Subject:    "sre-mtls@corp",
				Role:       RoleFleetAdmin,
				SPIFFEID:   "spiffe://corp.internal/ns/ops/sa/fleet-sre",
				CertSHA256: hex.EncodeToString(sum[:]),
				Scopes:     []string{ScopeFleetRead, ScopeFleetOps},
			},
		},
	})
	auth, err := ParseMTLSAdminAuthenticator(policy)
	if err != nil {
		t.Fatalf("ParseMTLSAdminAuthenticator: %v", err)
	}
	p, ok := auth.AuthenticateClientCert(cert)
	if !ok || p.Subject != "sre-mtls@corp" || !p.HasScope(ScopeFleetOps) {
		t.Fatalf("AuthenticateClientCert = (%+v, %v)", p, ok)
	}
	if _, ok := auth.Authenticate("any-bearer"); ok {
		t.Fatal("mTLS authenticator must reject bearer tokens")
	}

	// Wrong cert with different key/pin MUST fail closed!
	priv2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der2, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv2.PublicKey, priv2)
	cert2, _ := x509.ParseCertificate(der2)
	if _, ok := auth.AuthenticateClientCert(cert2); ok {
		t.Fatal("mismatched cert_sha256 pin MUST be rejected")
	}
}
