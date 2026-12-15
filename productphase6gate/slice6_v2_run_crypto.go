//go:build phase6slice6gate

package productphase6gate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	guestdevelopment "github.com/shell-echo/sandbox-runtime/guestagent/development"
	"github.com/shell-echo/sandbox-runtime/internal/desktopcandidate"
	"github.com/shell-echo/sandbox-runtime/internal/dockercontrol"
	"github.com/shell-echo/sandbox-runtime/internal/egresspolicystate"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
)

type slice6V2BreakGlassActorDoc struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	PublicKey string `json:"public_key"`
}

// slice6V2RunPKI holds the run-scoped Trust Anchor CAs and external server /
// Vault bootstrap client certificates bound into ProfileV2.TrustAnchors.
type slice6V2RunPKI struct {
	CAPEMs              map[string][]byte
	CACerts             map[string]*x509.Certificate
	CAKeys              map[string]*ecdsa.PrivateKey
	GeneralPeerCertPEM  []byte
	GeneralPeerBundle   string
	BrokerPeerCertPEM   []byte
	BrokerPeerBundle    string
	VaultServerCert     []byte
	VaultServerKey      []byte
	PostgresServerCrt   []byte
	PostgresServerKey   []byte
	ActionHistoryPGCert []byte
	ActionHistoryPGKey  []byte
	CapacityValkeyCert  []byte
	CapacityValkeyKey   []byte
	DNSServerCert       []byte
	DNSServerKey        []byte
	AdminClientCert     []byte
	AdminClientKey      []byte
}

func generateRunCA(cn string) (pemBytes []byte, cert *x509.Certificate, key *ecdsa.PrivateKey, err error) {
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().UTC().Add(-5 * time.Minute),
		NotAfter:              time.Now().UTC().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	pemBytes = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return pemBytes, cert, key, nil
}

func generateRunLeafWithTTL(
	ca *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	cn string,
	dnsNames []string,
	ips []net.IP,
	uriRaw string,
	extUsage x509.ExtKeyUsage,
	ttl time.Duration,
) (certPEM, keyPEM []byte, err error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             now.Add(-5 * time.Second),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{extUsage},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	if cn != "" {
		tmpl.Subject = pkix.Name{CommonName: cn}
	}
	if uriRaw != "" {
		u, err := url.Parse(uriRaw)
		if err != nil {
			return nil, nil, err
		}
		tmpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keyDER)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

func generateRunLeaf(
	ca *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	cn string,
	dnsNames []string,
	ips []net.IP,
	uriRaw string,
	extUsage x509.ExtKeyUsage,
) (certPEM, keyPEM []byte, err error) {
	return generateRunLeafWithTTL(ca, caKey, cn, dnsNames, ips, uriRaw, extUsage, 12*time.Hour)
}

func sha256DigestPEM(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func extractFDBytes(vault *slice6V2FDMaterialVault, deploymentName string, fd int) ([]byte, bool) {
	if vault == nil {
		return nil, false
	}
	_, files, ok := vault.MaterialFor(deploymentName)
	if !ok {
		return nil, false
	}
	for _, f := range files {
		if f.FD == fd {
			return f.Data, true
		}
	}
	return nil, false
}

func extractFDEd25519Pub(vault *slice6V2FDMaterialVault, deploymentName string, fd int) (ed25519.PublicKey, error) {
	raw, ok := extractFDBytes(vault, deploymentName, fd)
	if !ok {
		return nil, fmt.Errorf("missing FD %d for %s", fd, deploymentName)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw).Public().(ed25519.PublicKey), nil
	case ed25519.PublicKeySize:
		return ed25519.PublicKey(append([]byte(nil), raw...)), nil
	default:
		return nil, fmt.Errorf("unexpected key size %d on FD %d for %s", len(raw), fd, deploymentName)
	}
}

func setFDBytes(vault *slice6V2FDMaterialVault, deploymentName string, fd int, data []byte) error {
	if vault == nil {
		return fmt.Errorf("nil vault")
	}
	entry, ok := vault.entries[deploymentName]
	if !ok {
		return fmt.Errorf("principal %s not in FD vault", deploymentName)
	}
	for i := range entry.Files {
		if entry.Files[i].FD == fd {
			clear(entry.Files[i].Data)
			entry.Files[i].Data = append([]byte(nil), data...)
			vault.entries[deploymentName] = entry
			return nil
		}
	}
	return fmt.Errorf("FD %d not found for %s", fd, deploymentName)
}

// rebindSlice6V2ProfileCrypto updates all run-scoped Ed25519 public-key digests
// and TrustAnchor CA bundle digests in profile to match the live in-memory
// private keys held in vault (plus fresh independent break-glass actor keys and
// real Vault mTLS bootstrap certificates), injects the live Vault bootstrap
// token into workload-credential-controller FD3, recomputes ProfileDigest, and
// verifies the resulting ProfileV2 with Validate().
func rebindSlice6V2ProfileCrypto(
	profile *securityprofile.ProfileV2,
	vault *slice6V2FDMaterialVault,
	vaultRootToken string,
) (*slice6V2RunPKI, error) {
	if profile == nil || vault == nil {
		return nil, fmt.Errorf("profile and vault are required")
	}

	// 0. Generate real run-scoped Trust Anchor CAs + Vault PKI root CAs (general-peer & broker-peer).
	generalPEM, generalCert, generalKey, err := generateRunCA("sandbox-runtime-slice6-general-peer")
	if err != nil {
		return nil, fmt.Errorf("generate general-peer CA: %w", err)
	}
	generalKeyDER, err := x509.MarshalECPrivateKey(generalKey)
	if err != nil {
		return nil, fmt.Errorf("marshal general-peer key: %w", err)
	}
	generalKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: generalKeyDER})
	clear(generalKeyDER)

	brokerPEM, _, brokerKey, err := generateRunCA("sandbox-runtime-slice6-broker-peer")
	if err != nil {
		return nil, fmt.Errorf("generate broker-peer CA: %w", err)
	}
	brokerKeyDER, err := x509.MarshalECPrivateKey(brokerKey)
	if err != nil {
		return nil, fmt.Errorf("marshal broker-peer key: %w", err)
	}
	brokerKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: brokerKeyDER})
	clear(brokerKeyDER)

	pki := &slice6V2RunPKI{
		CAPEMs:             make(map[string][]byte, len(profile.TrustAnchors)),
		CACerts:            make(map[string]*x509.Certificate, len(profile.TrustAnchors)),
		CAKeys:             make(map[string]*ecdsa.PrivateKey, len(profile.TrustAnchors)),
		GeneralPeerCertPEM: generalPEM,
		GeneralPeerBundle:  string(generalPEM) + string(generalKeyPEM),
		BrokerPeerCertPEM:  brokerPEM,
		BrokerPeerBundle:   string(brokerPEM) + string(brokerKeyPEM),
	}
	for i := range profile.TrustAnchors {
		ta := &profile.TrustAnchors[i]
		switch ta.ID {
		case "internal-server-ca":
			combined := make([]byte, 0, len(generalPEM)+len(brokerPEM))
			combined = append(combined, generalPEM...)
			combined = append(combined, brokerPEM...)
			pki.CAPEMs[ta.ID] = combined
			pki.CACerts[ta.ID] = generalCert
			pki.CAKeys[ta.ID] = generalKey
			ta.BundleDigest = sha256DigestPEM(combined)
		case "external-server-ca", "internal-client-ca", "postgres-client-ca", "vault-client-ca":
			pki.CAPEMs[ta.ID] = append([]byte(nil), generalPEM...)
			pki.CACerts[ta.ID] = generalCert
			pki.CAKeys[ta.ID] = generalKey
			ta.BundleDigest = sha256DigestPEM(generalPEM)
		default:
			pemBytes, cert, key, err := generateRunCA("sandbox-runtime-slice6-" + ta.ID)
			if err != nil {
				return nil, fmt.Errorf("generate trust anchor CA %s: %w", ta.ID, err)
			}
			pki.CAPEMs[ta.ID] = pemBytes
			pki.CACerts[ta.ID] = cert
			pki.CAKeys[ta.ID] = key
			ta.BundleDigest = sha256DigestPEM(pemBytes)
		}
	}
	if extCA, ok := pki.CACerts["external-server-ca"]; ok {
		extKey := pki.CAKeys["external-server-ca"]
		vaultURI, vaultDNS := "spiffe://sandbox-runtime.test/external/vault", []string{"vault.sandbox-runtime.test"}
		pgURI, pgDNS := "spiffe://sandbox-runtime.test/external/postgres", []string{"postgres.sandbox-runtime.test"}
		ahURI, ahDNS := "spiffe://sandbox-runtime.test/external/action_history_postgres", []string{"action-history-postgres.sandbox-runtime.test"}
		vkURI, vkDNS := "spiffe://sandbox-runtime.test/external/capacity_valkey", []string{"capacity-valkey.sandbox-runtime.test"}
		dnsURI, dnsDNS := "spiffe://sandbox-runtime.test/external/dns", []string{"dns.sandbox-runtime.test"}
		for _, ext := range profile.External {
			switch ext.Name {
			case "vault":
				vaultURI, vaultDNS = ext.URI, append([]string(nil), ext.DNSNames...)
			case "postgres":
				pgURI, pgDNS = ext.URI, append([]string(nil), ext.DNSNames...)
			case "action-history-postgres":
				ahURI, ahDNS = ext.URI, append([]string(nil), ext.DNSNames...)
			case "capacity-valkey":
				vkURI, vkDNS = ext.URI, append([]string(nil), ext.DNSNames...)
			case "dns":
				dnsURI, dnsDNS = ext.URI, append([]string(nil), ext.DNSNames...)
			}
		}
		vCert, vKey, err := generateRunLeafWithTTL(extCA, extKey, "",
			vaultDNS, nil, vaultURI, x509.ExtKeyUsageServerAuth, 55*time.Minute)
		if err != nil {
			return nil, fmt.Errorf("generate vault server cert: %w", err)
		}
		pki.VaultServerCert, pki.VaultServerKey = vCert, vKey

		pgCert, pgKey, err := generateRunLeafWithTTL(extCA, extKey, "",
			pgDNS, nil, pgURI, x509.ExtKeyUsageServerAuth, 55*time.Minute)
		if err != nil {
			return nil, fmt.Errorf("generate postgres server cert: %w", err)
		}
		pki.PostgresServerCrt, pki.PostgresServerKey = pgCert, pgKey

		ahCert, ahKey, err := generateRunLeafWithTTL(extCA, extKey, "",
			ahDNS, nil, ahURI, x509.ExtKeyUsageServerAuth, 55*time.Minute)
		if err != nil {
			return nil, fmt.Errorf("generate action-history-postgres server cert: %w", err)
		}
		pki.ActionHistoryPGCert, pki.ActionHistoryPGKey = ahCert, ahKey

		vkCert, vkKey, err := generateRunLeafWithTTL(extCA, extKey, "",
			vkDNS, nil, vkURI, x509.ExtKeyUsageServerAuth, 55*time.Minute)
		if err != nil {
			return nil, fmt.Errorf("generate capacity-valkey server cert: %w", err)
		}
		pki.CapacityValkeyCert, pki.CapacityValkeyKey = vkCert, vkKey

		dnsCert, dnsKey, err := generateRunLeafWithTTL(extCA, extKey, "",
			dnsDNS, nil, dnsURI, x509.ExtKeyUsageServerAuth, 55*time.Minute)
		if err != nil {
			return nil, fmt.Errorf("generate dns server cert: %w", err)
		}
		pki.DNSServerCert, pki.DNSServerKey = dnsCert, dnsKey
	}
	if vaultClientCA, ok := pki.CACerts["vault-client-ca"]; ok {
		vcKey := pki.CAKeys["vault-client-ca"]
		if vault.vaultClientCerts == nil {
			vault.vaultClientCerts = make(map[string][]byte, 4)
		}
		if extPEM, ok := pki.CAPEMs["external-server-ca"]; ok {
			vault.vaultClientCerts["external-server-ca"] = extPEM
		}
		adminCert, adminKey, err := generateRunLeaf(vaultClientCA, vcKey, "slice6-v2-vault-bootstrap-admin",
			nil, nil, "spiffe://sandbox-runtime.test/operator/bootstrap", x509.ExtKeyUsageClientAuth)
		if err != nil {
			return nil, fmt.Errorf("generate vault admin client cert: %w", err)
		}
		pki.AdminClientCert, pki.AdminClientKey = adminCert, adminKey

		principalBy := make(map[string]securityprofile.Principal, len(profile.Principals))
		for _, p := range profile.Principals {
			principalBy[p.Name] = p
		}
		credP := principalBy["workload-credential-controller"]
		credURI := "spiffe://sandbox-runtime.test/controller/workload_credential_controller"
		var credDNS []string
		credTTL := 9 * time.Minute
		if credP.TLS != nil {
			credURI = credP.TLS.URI
			credDNS = credP.TLS.DNSNames
			if credP.TLS.TTLSeconds > 60 {
				credTTL = time.Duration(credP.TLS.TTLSeconds-30) * time.Second
			}
		}
		credCert, credKey, err := generateRunLeafWithTTL(vaultClientCA, vcKey, "",
			credDNS, nil, credURI, x509.ExtKeyUsageClientAuth, credTTL)
		if err != nil {
			return nil, fmt.Errorf("generate credential-controller vault bootstrap cert: %w", err)
		}
		vault.vaultClientCerts["workload-credential-controller"] = append(append([]byte(nil), credCert...), pki.CAPEMs["vault-client-ca"]...)
		if err := setFDBytes(vault, "workload-credential-controller", 4, credKey); err != nil {
			return nil, fmt.Errorf("inject credential-controller vault TLS key FD4: %w", err)
		}

		ccP := principalBy["certificate-controller"]
		ccURI := "spiffe://sandbox-runtime.test/controller/certificate_controller"
		var ccDNS []string
		ccTTL := 9 * time.Minute
		if ccP.TLS != nil {
			ccURI = ccP.TLS.URI
			ccDNS = ccP.TLS.DNSNames
			if ccP.TLS.TTLSeconds > 60 {
				ccTTL = time.Duration(ccP.TLS.TTLSeconds-30) * time.Second
			}
		}
		ccCert, ccKey, err := generateRunLeafWithTTL(vaultClientCA, vcKey, "",
			ccDNS, nil, ccURI, x509.ExtKeyUsageClientAuth, ccTTL)
		if err != nil {
			return nil, fmt.Errorf("generate certificate-controller vault bootstrap cert: %w", err)
		}
		vault.vaultClientCerts["certificate-controller"] = append(append([]byte(nil), ccCert...), pki.CAPEMs["vault-client-ca"]...)
		if err := setFDBytes(vault, "certificate-controller", 5, ccKey); err != nil {
			return nil, fmt.Errorf("inject certificate-controller vault TLS key FD5: %w", err)
		}
	}

	// 1. Break-glass controller signing key (FD3) + 11 actor keys.
	bgPub, err := extractFDEd25519Pub(vault, "break-glass-controller", 3)
	if err != nil {
		return nil, fmt.Errorf("break-glass controller key: %w", err)
	}
	profile.BreakGlassKeyAuthority.ControllerPublicKeyDigest = securityprofile.Slice6BreakGlassPublicKeyDigest(bgPub)
	actors := make([]slice6V2BreakGlassActorDoc, 0, len(profile.BreakGlassKeyAuthority.Actors))
	for i := range profile.BreakGlassKeyAuthority.Actors {
		a := &profile.BreakGlassKeyAuthority.Actors[i]
		var pub ed25519.PublicKey
		if a.Kind == "target" {
			pub, err = extractFDEd25519Pub(vault, a.Owner, 3)
			if err != nil {
				return nil, fmt.Errorf("break-glass target actor %s (%s): %w", a.ID, a.Owner, err)
			}
		} else {
			var priv ed25519.PrivateKey
			pub, priv, err = ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, fmt.Errorf("generate break-glass actor %s: %w", a.ID, err)
			}
			clear(priv)
		}
		a.PublicKeyDigest = securityprofile.Slice6BreakGlassPublicKeyDigest(pub)
		kind := a.Kind
		if kind == "target" {
			kind = "target-agent"
		}
		actors = append(actors, slice6V2BreakGlassActorDoc{
			ID:        a.ID,
			Kind:      kind,
			PublicKey: base64.RawURLEncoding.EncodeToString(pub),
		})
	}
	vault.breakGlassActors = actors

	// 2. Certificate controller response (FD4), managed request (FD6), and credential-controller request (FD5).
	ccRespPub, err := extractFDEd25519Pub(vault, "certificate-controller", 4)
	if err != nil {
		return nil, fmt.Errorf("certificate-controller FD4: %w", err)
	}
	ccReqPub, err := extractFDEd25519Pub(vault, "certificate-controller", 6)
	if err != nil {
		return nil, fmt.Errorf("certificate-controller FD6: %w", err)
	}
	credReqPub, err := extractFDEd25519Pub(vault, "workload-credential-controller", 5)
	if err != nil {
		return nil, fmt.Errorf("workload-credential-controller FD5: %w", err)
	}
	profile.CertificateController.ResponsePublicKeyDigest = securityprofile.CertificateControllerPublicKeyDigest(ccRespPub)
	profile.CertificateController.ManagedRequestKeyDigest = securityprofile.TLSAgentRequestPublicKeyDigest(ccReqPub)
	profile.CertificateController.CredentialController.RequestKeyDigest = securityprofile.TLSAgentRequestPublicKeyDigest(credReqPub)

	// 3. Inject real live Vault token into workload-credential-controller FD3.
	if vaultRootToken != "" {
		if err := setFDBytes(vault, "workload-credential-controller", 3, []byte(vaultRootToken)); err != nil {
			return nil, fmt.Errorf("inject vault token: %w", err)
		}
	}

	// 4. All TLSAgentBindings and PostgresClientAgents request keys (FD3).
	for i := range profile.TLSAgentBindings {
		b := &profile.TLSAgentBindings[i]
		pub, err := extractFDEd25519Pub(vault, b.AgentDeployment, 3)
		if err != nil {
			return nil, fmt.Errorf("tls agent %s FD3: %w", b.AgentDeployment, err)
		}
		b.AgentRequestKeyDigest = securityprofile.TLSAgentRequestPublicKeyDigest(pub)
	}
	for i := range profile.PostgresClientAgents {
		b := &profile.PostgresClientAgents[i]
		pub, err := extractFDEd25519Pub(vault, b.AgentDeployment, 3)
		if err != nil {
			return nil, fmt.Errorf("postgres tls agent %s FD3: %w", b.AgentDeployment, err)
		}
		b.AgentRequestKeyDigest = securityprofile.TLSAgentRequestPublicKeyDigest(pub)
	}

	// 5. EgressPolicies authority keys (FD3 of each distinct egress-policy-authority-* principal).
	for i := range profile.EgressPolicies {
		dep := profile.EgressPolicies[i].Authority.DeploymentName
		egressPub, err := extractFDEd25519Pub(vault, dep, 3)
		if err != nil {
			return nil, fmt.Errorf("egress authority %s FD3: %w", dep, err)
		}
		profile.EgressPolicies[i].Authority.PublicKeyDigest = securityprofile.OperatorPublicKeyDigest(egressPub)
	}

	// 6. Recompute canonical ProfileDigest and verify fail-closed.
	profile.ProfileDigest = ""
	profile.ProfileDigest = profile.Digest()
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("validate rebound ProfileV2: %w", err)
	}
	return pki, nil
}

// materializeSlice6V2TrustAnchors writes each run-scoped CA PEM bundle to the
// exact host path bound to ta.StorageID so containers read verified bundles at
// ta.TargetPath.
func materializeSlice6V2TrustAnchors(
	profile securityprofile.ProfileV2,
	layout *slice6V2MountLayout,
	pki *slice6V2RunPKI,
) error {
	if layout == nil || pki == nil {
		return fmt.Errorf("layout and pki are required")
	}
	for _, ta := range profile.TrustAnchors {
		pemBytes, ok := pki.CAPEMs[ta.ID]
		if !ok || len(pemBytes) == 0 {
			return fmt.Errorf("missing generated CA PEM for trust anchor %s", ta.ID)
		}
		vol, ok := layout.BindingsByStorage[ta.StorageID]
		if !ok || vol.HostPath == "" {
			return fmt.Errorf("missing volume binding for trust anchor storage %s", ta.StorageID)
		}
		// If the mount is a directory (e.g. /run/trust/internal-client-ca -> bundle.pem),
		// write <HostPath>/<basename(TargetPath)>; if the mount target IS the file itself,
		// write <HostPath> directly as a file.
		var targetFile string
		if ta.MountDirectory != "" && ta.MountDirectory != ta.TargetPath {
			if err := os.MkdirAll(vol.HostPath, 0o755); err != nil {
				return fmt.Errorf("mkdir trust anchor dir %s: %w", vol.HostPath, err)
			}
			targetFile = filepath.Join(vol.HostPath, filepath.Base(ta.TargetPath))
		} else {
			if err := os.MkdirAll(filepath.Dir(vol.HostPath), 0o755); err != nil {
				return fmt.Errorf("mkdir parent of trust anchor %s: %w", vol.HostPath, err)
			}
			_ = os.RemoveAll(vol.HostPath)
			targetFile = vol.HostPath
		}
		if err := os.WriteFile(targetFile, pemBytes, 0o444); err != nil {
			return fmt.Errorf("write trust anchor %s: %w", targetFile, err)
		}
		_ = os.Chmod(targetFile, 0o444)
	}
	return nil
}

// initializeSlice6V2EgressAuthorityLedgers pre-initializes the durable ledger
// of all 5 egress-policy-authority-* principals to status="active" using each
// authority's live FD3 Ed25519 key so Wave 1 `serve` mode opens cleanly.
func initializeSlice6V2EgressAuthorityLedgers(
	profile securityprofile.ProfileV2,
	layout *slice6V2MountLayout,
	vault *slice6V2FDMaterialVault,
) error {
	if layout == nil || vault == nil {
		return fmt.Errorf("layout and vault are required")
	}
	principalBy := make(map[string]securityprofile.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalBy[p.Name] = p
	}
	for _, ep := range profile.EgressPolicies {
		dep := ep.Authority.DeploymentName
		authPrincipal, ok := principalBy[dep]
		if !ok {
			return fmt.Errorf("unknown egress authority principal %s", dep)
		}
		privRaw, ok := extractFDBytes(vault, dep, 3)
		if !ok || len(privRaw) != ed25519.PrivateKeySize {
			return fmt.Errorf("missing FD3 signing key for %s", dep)
		}
		priv := ed25519.PrivateKey(privRaw)
		pub := priv.Public().(ed25519.PublicKey)
		vol, ok := layout.BindingsByStorage[ep.Authority.LedgerStorageID]
		if !ok || vol.HostPath == "" {
			return fmt.Errorf("missing ledger storage %s for %s", ep.Authority.LedgerStorageID, dep)
		}
		binding, err := egresspolicystate.NewBinding(egresspolicystate.BindingConfig{
			EnvironmentDigest: profile.EnvironmentDigest,
			ProfileDigest:     profile.ProfileDigest,
			Policy:            ep,
			OperatorKeyID:     ep.Authority.KeyID,
			OperatorPublicKey: pub,
			MaxAge:            time.Duration(ep.Authority.StateMaxAgeSeconds) * time.Second,
		})
		if err != nil {
			return fmt.Errorf("egress authority binding %s: %w", dep, err)
		}
		if err := os.MkdirAll(vol.HostPath, 0o700); err != nil {
			return fmt.Errorf("mkdir egress ledger %s: %w", vol.HostPath, err)
		}
		if os.Geteuid() == 0 {
			_ = os.Chown(vol.HostPath, 0, 0)
		}
		_ = os.Chmod(vol.HostPath, 0o700)
		realHostDir := vol.HostPath
		if resolved, err := filepath.EvalSymlinks(vol.HostPath); err == nil && resolved != "" {
			realHostDir = resolved
		}
		ledgerFile := filepath.Join(realHostDir, "ledger.json")
		authority, err := egresspolicystate.OpenAuthority(egresspolicystate.AuthorityConfig{
			Binding:         binding,
			LedgerPath:      ledgerFile,
			PrivateKey:      priv,
			Now:             time.Now,
			AllowInitialize: true,
		})
		if err != nil {
			return fmt.Errorf("open egress authority %s: %w", dep, err)
		}
		if _, err := authority.Commit(0, "active", time.Duration(ep.Authority.StateMaxAgeSeconds)*time.Second); err != nil {
			_ = authority.Close()
			return fmt.Errorf("commit initial active state %s: %w", dep, err)
		}
		_ = authority.Close()
		if os.Geteuid() == 0 {
			_ = os.Chown(realHostDir, int(authPrincipal.UID), int(authPrincipal.GID))
			_ = os.Chown(ledgerFile, int(authPrincipal.UID), int(authPrincipal.GID))
			_ = os.Chown(ledgerFile+".lock", int(authPrincipal.UID), int(authPrincipal.GID))
		}
	}
	return nil
}

// prepareSlice6V2HostMountDirectories pre-creates every host bind-mount
// directory in layout with the exact restrictedunix (0710 ServerUID:ClientGID)
// or private ledger/self-socket (0700 OwnerUID:OwnerGID) ownership and mode
// required by the frozen ProfileV2.
func prepareSlice6V2HostMountDirectories(profile securityprofile.ProfileV2, layout *slice6V2MountLayout) error {
	if layout == nil {
		return fmt.Errorf("nil mount layout")
	}
	principalBy := make(map[string]securityprofile.Principal, len(profile.Principals))
	for _, p := range profile.Principals {
		principalBy[p.Name] = p
	}
	setDir := func(storageID string, uid, gid uint32, mode os.FileMode) error {
		vol, ok := layout.BindingsByStorage[storageID]
		if !ok || vol.HostPath == "" || vol.Kind == "tmpfs" || vol.Kind == "daemon_socket" {
			return nil
		}
		if err := os.MkdirAll(vol.HostPath, mode); err != nil {
			return fmt.Errorf("mkdir %s (%s): %w", storageID, vol.HostPath, err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(vol.HostPath, int(uid), int(gid)); err != nil {
				return fmt.Errorf("chown %s (%d:%d): %w", storageID, uid, gid, err)
			}
		}
		if err := os.Chmod(vol.HostPath, mode); err != nil {
			return fmt.Errorf("chmod %s (%04o): %w", storageID, mode, err)
		}
		return nil
	}

	// Default: create all bind-mount directories with 0700 owned by their first owner (or 0755 for trust anchors / shared ro).
	for sid, vol := range layout.BindingsByStorage {
		if vol.HostPath == "" || vol.Kind == "tmpfs" || vol.Kind == "daemon_socket" {
			continue
		}
		var uid, gid uint32
		mode := os.FileMode(0o700)
		if len(vol.Owners) == 1 {
			if p, ok := principalBy[vol.Owners[0]]; ok {
				uid, gid = p.UID, p.GID
			}
		} else {
			mode = 0o755
		}
		if err := setDir(sid, uid, gid, mode); err != nil {
			return err
		}
	}

	// Break-glass 8 pairwise Unix sockets (0710 ServerUID:ClientGID).
	for _, bs := range profile.BreakGlassSockets {
		if err := setDir(bs.SocketStorageID, bs.ServerUID, bs.ClientGID, 0o710); err != nil {
			return err
		}
	}

	// Certificate controller self-socket (0700) & credential-controller socket (0710).
	cc := principalBy["certificate-controller"]
	credCtrl := principalBy["workload-credential-controller"]
	if err := setDir(profile.CertificateController.SelfSocketStorageID, cc.UID, cc.GID, 0o700); err != nil {
		return err
	}
	if err := setDir(profile.CertificateController.CredentialController.SocketStorageID, cc.UID, credCtrl.GID, 0o710); err != nil {
		return err
	}

	// TLSAgentBindings + PostgresClientAgents pairwise sockets (0710).
	applyTLS := func(b securityprofile.TLSAgentBinding) error {
		agent := principalBy[b.AgentDeployment]
		subject := principalBy[b.SubjectDeployment]
		if b.ControllerSocketStorageID != "" {
			if err := setDir(b.ControllerSocketStorageID, cc.UID, agent.GID, 0o710); err != nil {
				return err
			}
		}
		if b.SocketStorageID != "" {
			if err := setDir(b.SocketStorageID, agent.UID, subject.GID, 0o710); err != nil {
				return err
			}
		}
		return nil
	}
	for _, b := range profile.TLSAgentBindings {
		if err := applyTLS(b); err != nil {
			return err
		}
	}
	for _, pg := range profile.PostgresClientAgents {
		if err := applyTLS(pg.TLSAgentBinding); err != nil {
			return err
		}
	}

	// CredentialIssuerSockets (0710 credCtrl:client) & MaterialSockets (0710 agent:owner).
	for _, cs := range profile.CredentialIssuerSockets {
		client := principalBy[cs.ClientDeployment]
		if err := setDir(cs.SocketStorageID, credCtrl.UID, client.GID, 0o710); err != nil {
			return err
		}
	}
	for _, ms := range profile.MaterialSockets {
		agent := principalBy[ms.AgentDeployment]
		owner := principalBy[ms.OwnerDeployment]
		if err := setDir(ms.SocketStorageID, agent.UID, owner.GID, 0o710); err != nil {
			return err
		}
	}

	// Egress policy authorities: socket (0710 authority:broker) + ledger (0700 authority:authority).
	for _, ep := range profile.EgressPolicies {
		auth := principalBy[ep.Authority.DeploymentName]
		broker := principalBy[ep.Broker]
		if err := setDir(ep.Authority.SocketStorageID, auth.UID, broker.GID, 0o710); err != nil {
			return err
		}
		if err := setDir(ep.Authority.LedgerStorageID, auth.UID, auth.GID, 0o700); err != nil {
			return err
		}
	}

	// Browser Provider <-> Browser Executor Backend pairwise mux socket (0710).
	if provBrowser, okP := principalBy["provider-browser-runtime"]; okP {
		if browBackend, okB := principalBy["browser-executor-backend"]; okB {
			if _, okVol := layout.BindingsByStorage["browser-provider-mux-socket"]; okVol {
				if err := setDir("browser-provider-mux-socket", provBrowser.UID, browBackend.GID, 0o710); err != nil {
					return err
				}
			}
		}
	}

	// Provider Docker Control persistent ledger (0700 control:control) & control source (0755).
	if ctrlP, ok := principalBy[profile.DockerControl.Deployment]; ok {
		for _, m := range ctrlP.Mounts {
			switch m.Kind {
			case "persistent_ledger":
				if err := setDir(m.StorageID, ctrlP.UID, ctrlP.GID, 0o700); err != nil {
					return err
				}
			case "control_source":
				if err := setDir(m.StorageID, 0, 0, 0o755); err != nil {
					return err
				}
			}
		}
	}

	// Trust anchors (0755 root:root).
	for _, ta := range profile.TrustAnchors {
		if err := setDir(ta.StorageID, 0, 0, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// prepareSlice6V2GuestStorage initializes the three persistent guest_storage
// volumes (guest-workspace, guest-state, guest-inputs) with canonical
// Slice6GuestStorageReceipt files, input-manifest.json, and strict ownership/modes
// required by roleprocess.verifyGuestV3Directories and verifyGuestV3StorageReceipts.
func prepareSlice6V2GuestStorage(profile securityprofile.ProfileV2, layout *slice6V2MountLayout, runID string) error {
	if layout == nil || len(runID) != 32 {
		return fmt.Errorf("valid layout and 32-char runID required")
	}
	var guest securityprofile.Principal
	found := false
	for _, p := range profile.Principals {
		if p.Name == "guest-runtime" {
			guest = p
			found = true
			break
		}
	}
	if !found {
		return nil
	}
	for _, entry := range []struct {
		storageID string
		dirMode   os.FileMode
		isInputs  bool
	}{
		{"guest-workspace", 0o700, false},
		{"guest-state", 0o700, false},
		{"guest-inputs", 0o500, true},
	} {
		vol, ok := layout.BindingsByStorage[entry.storageID]
		if !ok || vol.HostPath == "" {
			continue
		}
		if err := os.MkdirAll(vol.HostPath, 0o700); err != nil {
			return fmt.Errorf("mkdir guest storage %s: %w", entry.storageID, err)
		}
		_ = os.Chmod(vol.HostPath, 0o700)
		receipt := securityprofile.Slice6GuestStorageReceipt{
			Protocol:  "sandbox-runtime.guest-storage.v1",
			Identity:  runID,
			StorageID: entry.storageID,
		}
		receiptBytes, err := json.Marshal(receipt)
		if err != nil {
			return fmt.Errorf("marshal guest receipt %s: %w", entry.storageID, err)
		}
		receiptMode := os.FileMode(0o600)
		receiptPath := filepath.Join(vol.HostPath, guestdevelopment.StorageIdentityFileName)
		if err := os.WriteFile(receiptPath, receiptBytes, receiptMode); err != nil {
			return fmt.Errorf("write guest receipt %s: %w", receiptPath, err)
		}
		_ = os.Chmod(receiptPath, receiptMode)
		if os.Geteuid() == 0 {
			_ = os.Chown(receiptPath, int(guest.UID), int(guest.GID))
		}
		if entry.isInputs {
			manifestPath := filepath.Join(vol.HostPath, securityprofile.Slice6GuestInputsManifestFileName)
			if err := os.WriteFile(manifestPath, []byte(securityprofile.Slice6GuestInputsManifest), 0o600); err != nil {
				return fmt.Errorf("write guest inputs manifest: %w", err)
			}
			_ = os.Chmod(manifestPath, 0o600)
			if os.Geteuid() == 0 {
				_ = os.Chown(manifestPath, int(guest.UID), int(guest.GID))
			}
		}
		if err := os.Chmod(vol.HostPath, entry.dirMode); err != nil {
			return fmt.Errorf("chmod guest storage %s: %w", entry.storageID, err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(vol.HostPath, int(guest.UID), int(guest.GID)); err != nil {
				return fmt.Errorf("chown guest storage %s: %w", entry.storageID, err)
			}
		}
	}
	return nil
}

// prepareSlice6V2DesktopBrokerSocket prepares a restricted 0700 host directory
// and Unix domain listener matching desktop-executor-backend's BrokerSocketPath
// ownership requirements (validateDesktopBrokerSocket).
func prepareSlice6V2DesktopBrokerSocket(profile securityprofile.ProfileV2, workRoot, runID string) (string, func(), error) {
	if workRoot == "" || len(runID) != 32 {
		return "", func() {}, fmt.Errorf("valid workRoot and 32-char runID required")
	}
	var deskBackend securityprofile.Principal
	found := false
	for _, p := range profile.Principals {
		if p.Name == "desktop-executor-backend" {
			deskBackend = p
			found = true
			break
		}
	}
	if !found {
		return "", func() {}, nil
	}
	dir := filepath.Join(os.TempDir(), "p6db-"+runID[:8])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", func() {}, fmt.Errorf("mkdir desktop-broker dir: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	sockPath := filepath.Join(dir, "desktop-broker-"+runID+".sock")
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return "", func() {}, fmt.Errorf("listen desktop-broker socket: %w", err)
	}
	_ = os.Chmod(sockPath, 0o600)
	if os.Geteuid() == 0 {
		_ = os.Chown(dir, int(deskBackend.UID), int(deskBackend.GID))
		_ = os.Chown(sockPath, int(deskBackend.UID), int(deskBackend.GID))
	}
	cleanup := func() {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
	}
	return dir, cleanup, nil
}

// initializeSlice6V2CodingReceiptLedger pre-initializes provider-docker-control's
// persistent coding-receipts.json ledger bound to the exact CodingReceiptBinding
// before provider-docker-control opens it exclusively via OpenCodingReceiptLedger.
func initializeSlice6V2CodingReceiptLedger(ctx context.Context, profile securityprofile.ProfileV2, layout *slice6V2MountLayout) error {
	if layout == nil || profile.DockerControl.Deployment == "" || profile.DockerControl.ReceiptStorageID == "" {
		return nil
	}
	vol, ok := layout.BindingsByStorage[profile.DockerControl.ReceiptStorageID]
	if !ok || vol.HostPath == "" {
		return nil
	}
	var ctrlP securityprofile.Principal
	found := false
	for _, p := range profile.Principals {
		if p.Name == profile.DockerControl.Deployment {
			ctrlP = p
			found = true
			break
		}
	}
	if !found {
		return nil
	}
	binding, err := buildSlice6V2CodingReceiptBinding(profile)
	if err != nil {
		return fmt.Errorf("build coding receipt binding: %w", err)
	}
	if err := os.MkdirAll(vol.HostPath, 0o700); err != nil {
		return fmt.Errorf("mkdir control receipt dir: %w", err)
	}
	_ = os.Chmod(vol.HostPath, 0o700)
	if os.Geteuid() == 0 {
		// Temporarily own directory as current UID so InitializeCodingReceiptLedger's
		// validReceiptPath check passes, then chown directory, ledger, and lock to ctrlP.
		_ = os.Chown(vol.HostPath, os.Getuid(), os.Getgid())
	}
	ledgerPath := filepath.Join(vol.HostPath, "coding-receipts.json")
	ledger, err := dockercontrol.InitializeCodingReceiptLedger(ctx, ledgerPath, binding, func(context.Context) error { return nil })
	if err != nil {
		return fmt.Errorf("initialize coding receipt ledger: %w", err)
	}
	_ = ledger.Close()
	_ = os.Chmod(ledgerPath, 0o600)
	_ = os.Chmod(ledgerPath+".lock", 0o600)
	if os.Geteuid() == 0 {
		_ = os.Chown(vol.HostPath, int(ctrlP.UID), int(ctrlP.GID))
		_ = os.Chown(ledgerPath, int(ctrlP.UID), int(ctrlP.GID))
		_ = os.Chown(ledgerPath+".lock", int(ctrlP.UID), int(ctrlP.GID))
	}
	return nil
}

// prepareSlice6V2DesktopCandidate builds a verified desktopcandidate.Manifest
// and sidecar .oci.tar covering the profile's Desktop sandbox identity slots,
// bound to the current repository source tree for linux/arm64/v8.
func prepareSlice6V2DesktopCandidate(profile securityprofile.ProfileV2, repoRoot, workRoot string) (dir string, imageDigest string, err error) {
	if repoRoot == "" || workRoot == "" {
		return "", "", fmt.Errorf("repoRoot and workRoot required")
	}
	var provDesktop securityprofile.Principal
	found := false
	for _, p := range profile.Principals {
		if p.Name == "provider-desktop-runtime" {
			provDesktop = p
			found = true
			break
		}
	}
	if !found {
		return "", "", nil
	}
	accounts := desktopcandidate.AccountAllowlist{
		Schema: desktopcandidate.AccountAllowlistSchema,
	}
	for _, slot := range profile.SandboxIdentitySlots {
		if slot.Template == "desktop-sandbox-runtime" {
			accounts.Accounts = append(accounts.Accounts, desktopcandidate.WorkloadAccount{
				UID: slot.WorkloadUID,
				GID: slot.WorkloadGID,
			})
		}
	}
	if len(accounts.Accounts) == 0 {
		return "", "", fmt.Errorf("no desktop-sandbox-runtime slots in profile")
	}
	passwdFrag, groupFrag, err := accounts.NSSFragments()
	if err != nil {
		return "", "", fmt.Errorf("desktop candidate NSS fragments: %w", err)
	}
	passwd := append([]byte("root:x:0:0:root:/root:/bin/sh\ndesktop:x:1000:1000::/tmp/desktop-home:/bin/sh\n"), passwdFrag...)
	group := append([]byte("root:x:0:\ndesktop:x:1000:\n"), groupFrag...)
	var layerBuf bytes.Buffer
	lw := tar.NewWriter(&layerBuf)
	for _, item := range []struct {
		name string
		data []byte
	}{{"etc/passwd", passwd}, {"etc/group", group}} {
		if err := lw.WriteHeader(&tar.Header{Name: item.name, Mode: 0o644, Size: int64(len(item.data))}); err != nil {
			return "", "", err
		}
		if _, err := lw.Write(item.data); err != nil {
			return "", "", err
		}
	}
	if err := lw.Close(); err != nil {
		return "", "", err
	}
	layerBytes := layerBuf.Bytes()
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(layerBytes); err != nil {
		return "", "", err
	}
	if err := gw.Close(); err != nil {
		return "", "", err
	}
	accDigest, err := accounts.Digest()
	if err != nil {
		return "", "", err
	}
	cfgBytes, err := json.Marshal(map[string]any{
		"architecture": "arm64",
		"os":           "linux",
		"config": map[string]any{
			"Labels": map[string]string{
				"io.github.shell-echo.sandbox-runtime.workload-account-digest": accDigest,
			},
		},
		"rootfs": map[string]any{
			"type":     "layers",
			"diff_ids": []string{sha256HexPrefixed(layerBytes)},
		},
	})
	if err != nil {
		return "", "", err
	}
	cfgDigest := sha256HexPrefixed(cfgBytes)
	manifestBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    cfgDigest,
			"size":      len(cfgBytes),
		},
		"layers": []any{map[string]any{
			"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
			"digest":    sha256HexPrefixed(gzBuf.Bytes()),
			"size":      gzBuf.Len(),
		}},
	})
	if err != nil {
		return "", "", err
	}
	manifestDigest := sha256HexPrefixed(manifestBytes)
	var arcBuf bytes.Buffer
	aw := tar.NewWriter(&arcBuf)
	for _, blob := range [][]byte{manifestBytes, cfgBytes, gzBuf.Bytes()} {
		if err := aw.WriteHeader(&tar.Header{
			Name: "blobs/sha256/" + strings.TrimPrefix(sha256HexPrefixed(blob), "sha256:"),
			Mode: 0o600,
			Size: int64(len(blob)),
		}); err != nil {
			return "", "", err
		}
		if _, err := aw.Write(blob); err != nil {
			return "", "", err
		}
	}
	if err := aw.Close(); err != nil {
		return "", "", err
	}
	arcBytes := arcBuf.Bytes()
	proof, err := securityprofile.VerifyImageDescriptorDocuments(
		"local", securityprofile.ImageIdentityOCIManifest,
		manifestDigest, manifestDigest, "linux/arm64/v8", "", cfgDigest,
		securityprofile.ImageDescriptorDocuments{Manifest: manifestBytes, Config: cfgBytes},
	)
	if err != nil {
		return "", "", fmt.Errorf("verify desktop candidate descriptors: %w", err)
	}
	cand, err := desktopcandidate.NewCurrent(repoRoot, "linux/arm64/v8", desktopcandidate.CurrentIdentity{
		Accounts:              accounts,
		Kind:                  securityprofile.ImageIdentityOCIManifest,
		Store:                 securityprofile.ImageDescriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: manifestDigest, Size: int64(len(manifestBytes))},
		Selected:              securityprofile.ImageDescriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: manifestDigest, Size: int64(len(manifestBytes))},
		ConfigDigest:          cfgDigest,
		DescriptorProofDigest: proof.ProofDigest,
		ArchiveDigest:         sha256HexPrefixed(arcBytes),
		ArchiveSize:           int64(len(arcBytes)),
	})
	if err != nil {
		return "", "", fmt.Errorf("desktopcandidate.NewCurrent: %w", err)
	}
	dir = filepath.Join(workRoot, "desktop-candidate")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	_ = os.Chmod(dir, 0o755)
	manifestPath := filepath.Join(dir, "candidate.json")
	archivePath := manifestPath + ".oci.tar"
	if err := os.WriteFile(archivePath, arcBytes, 0o600); err != nil {
		return "", "", err
	}
	if err := desktopcandidate.Save(manifestPath, cand); err != nil {
		return "", "", fmt.Errorf("desktopcandidate.Save: %w", err)
	}
	_ = os.Chmod(manifestPath, 0o600)
	_ = os.Chmod(archivePath, 0o600)
	if os.Geteuid() == 0 {
		_ = os.Chown(dir, int(provDesktop.UID), int(provDesktop.GID))
		_ = os.Chown(manifestPath, int(provDesktop.UID), int(provDesktop.GID))
		_ = os.Chown(archivePath, int(provDesktop.UID), int(provDesktop.GID))
	}
	return dir, cand.ImageDigest, nil
}
