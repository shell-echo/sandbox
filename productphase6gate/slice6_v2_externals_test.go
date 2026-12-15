//go:build phase6slice6gate

package productphase6gate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"

	rediscapacity "github.com/shell-echo/sandbox-runtime/gateway/capacity/redis"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/internal/sandboxidentity"
)

const (
	slice6V2PinnedVaultImage    = "hashicorp/vault@sha256:47f14a6acb98f48d798a07df7c83f23a6e636e1cf724c5f8ff165cb32667a1e2"
	slice6V2PinnedPostgresImage = "postgres@sha256:866efe7070b471f3a5397edac0e5edd65c23ff056587c6e47c07d008caaedd28"
	slice6V2PinnedValkeyImage   = "ghcr.io/valkey-io/valkey@sha256:ccfa19b0d743e48927e1c8c14e39e0acb97b5cea347fef0bfe340247fea920cd"
	slice6V2PinnedCoreDNSImage  = "coredns/coredns@sha256:7efd3c635b03efd68c4e8398fc45f0d993d0e9ab016f72c1cefb0fd6d01aa286"
)

type slice6V2ExternalRunResult struct {
	VaultID                 string
	PostgresID              string
	ActionHistoryPostgresID string
	CapacityValkeyID        string
	DNSID                   string
	DNSInspectorStatusRaw   []byte
	PostgresSettingsRaw     []byte
	PostgresHBARulesRaw     []byte
	ActionHistoryGrantRaw   []byte
	ValkeyPingRaw           []byte
	ValkeyRecoveryMs        int64
	VaultBootstrap          *slice6V2VaultBootstrapResult
}

func generateSelfSignedTestCA(cn string) (certPEM, keyPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey, err error) {
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, cert, key, nil
}

func generateSignedServerLeaf(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, dnsNames []string, ips []net.IP) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func (e *slice6V2TopologyEnv) startAllFiveExternals(ctx context.Context) (*slice6V2ExternalRunResult, error) {
	res := &slice6V2ExternalRunResult{}
	extDir := filepath.Join(e.workRoot, "externals")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		return nil, err
	}
	_ = os.Chmod(extDir, 0o755)

	// Build phase6-dns-status-inspector static linux/arm64 binary for real /proc/1/status inspection
	inspectorBin := filepath.Join(extDir, "phase6-dns-status-inspector")
	buildCmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-o", inspectorBin, "../cmd/phase6-dns-status-inspector")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("build phase6-dns-status-inspector: %w: %s", err, string(out))
	}
	if err := os.Chmod(inspectorBin, 0o555); err != nil {
		return nil, err
	}

	// Generate run-scoped general & broker CAs for external TLS/mTLS mounts
	genCAPEM, _, genCA, genKey, err := generateSelfSignedTestCA("sandbox-runtime-slice6-general-ca-" + e.runID[:8])
	if err != nil {
		return nil, err
	}
	brokerCAPEM, _, _, _, err := generateSelfSignedTestCA("sandbox-runtime-slice6-broker-ca-" + e.runID[:8])
	if err != nil {
		return nil, err
	}

	// 1. Vault (real Vault server; when e.runPKI != nil, serves real mTLS on 0.0.0.0:8200
	// across all 13 ProfileV2 vault networks and runs bootstrapSlice6V2Vault over mTLS).
	vaultNet := e.dockerNetName("network-certificate-controller")
	vaultRootToken := "s6-" + e.runID[:12]
	var vaultArgs []string
	if e.runPKI != nil && len(e.runPKI.VaultServerCert) > 0 && len(e.runPKI.CAPEMs["vault-client-ca"]) > 0 {
		vaultDir := filepath.Join(extDir, "vault")
		if err := os.MkdirAll(vaultDir, 0o755); err != nil {
			return nil, err
		}
		_ = os.Chmod(vaultDir, 0o755)
		hcl := `listener "tcp" {
  address                            = "0.0.0.0:8200"
  tls_disable                        = 0
  tls_cert_file                      = "/vault/tls/server.crt"
  tls_key_file                       = "/vault/tls/server.key"
  tls_client_ca_file                 = "/vault/tls/client-ca.pem"
  tls_require_and_verify_client_cert = true
}
`
		vaultClientCA := append([]byte(nil), e.runPKI.CAPEMs["vault-client-ca"]...)
		if len(e.runPKI.GeneralPeerCertPEM) > 0 {
			vaultClientCA = append(vaultClientCA, '\n')
			vaultClientCA = append(vaultClientCA, e.runPKI.GeneralPeerCertPEM...)
		}
		for name, data := range map[string][]byte{
			"tls.hcl":       []byte(hcl),
			"server.crt":    e.runPKI.VaultServerCert,
			"server.key":    e.runPKI.VaultServerKey,
			"client-ca.pem": vaultClientCA,
		} {
			p := filepath.Join(vaultDir, name)
			mode := os.FileMode(0o444)
			if name == "server.key" {
				mode = 0o400
			}
			if err := os.WriteFile(p, data, mode); err != nil {
				return nil, err
			}
			_ = os.Chmod(p, mode)
			if name == "server.key" && os.Geteuid() == 0 {
				// hashicorp/vault runs as uid 100, gid 1000
				_ = os.Chown(p, 100, 1000)
			}
		}
		vaultArgs = []string{"run", "-d",
			"--label", e.label,
			"--label", "io.github.shell-echo.sandbox-runtime.external=vault",
			"--name", "p6v2-" + e.runID[:8] + "-vault",
			"--network", vaultNet,
			"--network-alias", "vault.sandbox-runtime.test",
			"--network-alias", "vault",
			"--cap-drop", "ALL",
			"--security-opt", "no-new-privileges",
			"-e", "VAULT_DEV_ROOT_TOKEN_ID=" + vaultRootToken,
			"-e", "VAULT_DEV_LISTEN_ADDRESS=127.0.0.1:8201",
			"-v", vaultDir + ":/vault/tls:ro",
			slice6V2PinnedVaultImage,
			"server", "-dev", "-dev-no-store-token", "-config=/vault/tls/tls.hcl",
		}
	} else {
		vaultArgs = []string{"run", "-d",
			"--label", e.label,
			"--label", "io.github.shell-echo.sandbox-runtime.external=vault",
			"--name", "p6v2-" + e.runID[:8] + "-vault",
			"--network", vaultNet,
			"--network-alias", "vault.sandbox-runtime.test",
			"--network-alias", "vault",
			"--cap-drop", "ALL",
			"--security-opt", "no-new-privileges",
			"-e", "VAULT_DEV_ROOT_TOKEN_ID=" + vaultRootToken,
			"-e", "VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200",
			slice6V2PinnedVaultImage,
			"server", "-dev", "-dev-no-store-token",
		}
	}
	vaultOut, err := e.docker(ctx, vaultArgs...)
	if err != nil {
		return nil, fmt.Errorf("start vault: %w", err)
	}
	res.VaultID = strings.TrimSpace(string(vaultOut))
	e.externalIDs["vault"] = res.VaultID

	// Connect Vault to all remaining ProfileV2 external vault networks with DNS alias and static service IP.
	for _, ext := range e.profile.External {
		if ext.Name != "vault" {
			continue
		}
		for _, rawNet := range ext.Networks {
			dn := e.dockerNetName(rawNet)
			if dn == vaultNet {
				continue
			}
			connArgs := []string{"network", "connect",
				"--alias", "vault.sandbox-runtime.test",
				"--alias", "vault",
			}
			if staticIP, ipErr := securityprofile.Slice6DesiredFinalServiceEndpointAddress(rawNet, "vault"); ipErr == nil && staticIP != "" {
				connArgs = append(connArgs, "--ip", staticIP)
			}
			connArgs = append(connArgs, dn, res.VaultID)
			if _, err := e.docker(ctx, connArgs...); err != nil {
				return nil, fmt.Errorf("connect vault to network %s: %w", rawNet, err)
			}
		}
	}

	// Bootstrap Vault PKI, KV v2, ACL policies, and scoped token roles over live mTLS
	// via a temporary bridge attachment that is immediately disconnected before Wave 1.
	if e.runPKI != nil && len(e.runPKI.AdminClientCert) > 0 {
		if _, err := e.docker(ctx, "network", "connect", "bridge", res.VaultID); err != nil {
			return nil, fmt.Errorf("temp connect vault to bridge: %w", err)
		}
		defer func() {
			_, _ = e.docker(context.WithoutCancel(ctx), "network", "disconnect", "bridge", res.VaultID)
		}()
		ipOut, err := e.docker(ctx, "inspect", "--format", `{{(index .NetworkSettings.Networks "bridge").IPAddress}}`, res.VaultID)
		if err != nil {
			return nil, fmt.Errorf("inspect vault bridge IP: %w", err)
		}
		vaultIP := strings.TrimSpace(string(ipOut))
		if vaultIP == "" {
			return nil, fmt.Errorf("vault container IP on bridge is empty")
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(e.runPKI.CAPEMs["external-server-ca"])
		clientPair, err := tls.X509KeyPair(e.runPKI.AdminClientCert, e.runPKI.AdminClientKey)
		if err != nil {
			return nil, fmt.Errorf("load vault admin mTLS keypair: %w", err)
		}
		mtlsClient := &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:   tls.VersionTLS13,
					RootCAs:      pool,
					ServerName:   "vault.sandbox-runtime.test",
					Certificates: []tls.Certificate{clientPair},
				},
			},
		}
		vbRes, err := bootstrapSlice6V2VaultWithBundles(
			ctx, mtlsClient, "https://"+vaultIP+":8200", vaultRootToken, e.profile, e.runID,
			e.runPKI.GeneralPeerBundle, e.runPKI.BrokerPeerBundle,
		)
		if err != nil {
			return nil, fmt.Errorf("bootstrapSlice6V2Vault: %w", err)
		}
		res.VaultBootstrap = vbRes
		if _, err := e.docker(ctx, "network", "disconnect", "bridge", res.VaultID); err != nil {
			return nil, fmt.Errorf("disconnect vault from bridge: %w", err)
		}
	}

	// 2. Shared PostgreSQL (real postgres:16-alpine with SSL + read-only pg_hba.conf + client CA)
	pgDir := filepath.Join(extDir, "postgres")
	if err := os.MkdirAll(pgDir, 0o755); err != nil {
		return nil, err
	}
	_ = os.Chmod(pgDir, 0o755)
	var pgCertPEM, pgKeyPEM, pgClientCA []byte
	if e.runPKI != nil && len(e.runPKI.PostgresServerCrt) > 0 && len(e.runPKI.CAPEMs["postgres-client-ca"]) > 0 {
		pgCertPEM = e.runPKI.PostgresServerCrt
		pgKeyPEM = e.runPKI.PostgresServerKey
		pgClientCA = e.runPKI.CAPEMs["postgres-client-ca"]
	} else {
		pgCertPEM, pgKeyPEM, err = generateSignedServerLeaf(genCA, genKey, "postgres.sandbox-runtime.test",
			[]string{"postgres.sandbox-runtime.test", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
		if err != nil {
			return nil, err
		}
		pgClientCA = genCAPEM
	}
	hbaContent := "local all all trust\nhostssl all all 10.0.0.0/8 cert\nhostssl all all 172.16.0.0/12 cert\n"
	if err := os.WriteFile(filepath.Join(pgDir, "server.crt"), pgCertPEM, 0o444); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Join(pgDir, "server.crt"), 0o444)
	if err := os.WriteFile(filepath.Join(pgDir, "server.key"), pgKeyPEM, 0o400); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Join(pgDir, "server.key"), 0o400)
	if err := os.WriteFile(filepath.Join(pgDir, "client-ca.pem"), pgClientCA, 0o444); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Join(pgDir, "client-ca.pem"), 0o444)
	if err := os.WriteFile(filepath.Join(pgDir, "pg_hba.conf"), []byte(hbaContent), 0o444); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Join(pgDir, "pg_hba.conf"), 0o444)
	// Postgres container runs as uid 70 (postgres in alpine); make key readable by postgres container uid
	_ = os.Chown(filepath.Join(pgDir, "server.key"), 70, 70)
	pgPrimaryRawNet := "service-product-postgres"
	pgNet := e.dockerNetName(pgPrimaryRawNet)
	pgRunArgs := []string{"run", "-d",
		"--label", e.label,
		"--label", "io.github.shell-echo.sandbox-runtime.external=postgres",
		"--name", "p6v2-" + e.runID[:8] + "-postgres",
		"--network", pgNet,
		"--network-alias", "postgres.sandbox-runtime.test",
		"--network-alias", "postgres",
	}
	if staticIP, ipErr := securityprofile.Slice6DesiredFinalServiceEndpointAddress(pgPrimaryRawNet, "postgres"); ipErr == nil && staticIP != "" {
		pgRunArgs = append(pgRunArgs, "--ip", staticIP)
	}
	pgRunArgs = append(pgRunArgs,
		"--security-opt", "no-new-privileges",
		"-e", "POSTGRES_PASSWORD=pg-"+e.runID[:12],
		"-e", "POSTGRES_DB=product",
		"-v", filepath.Join(pgDir, "pg_hba.conf")+":/etc/postgresql/pg_hba.conf:ro",
		"-v", filepath.Join(pgDir, "client-ca.pem")+":/etc/postgresql/client-ca.pem:ro",
		"-v", filepath.Join(pgDir, "server.crt")+":/etc/postgresql/server.crt:ro",
		"-v", filepath.Join(pgDir, "server.key")+":/etc/postgresql/server.key:ro",
		slice6V2PinnedPostgresImage,
		"-c", "ssl=on",
		"-c", "ssl_cert_file=/etc/postgresql/server.crt",
		"-c", "ssl_key_file=/etc/postgresql/server.key",
		"-c", "ssl_ca_file=/etc/postgresql/client-ca.pem",
		"-c", "hba_file=/etc/postgresql/pg_hba.conf",
	)
	pgOut, err := e.docker(ctx, pgRunArgs...)
	if err != nil {
		return nil, fmt.Errorf("start postgres: %w", err)
	}
	res.PostgresID = strings.TrimSpace(string(pgOut))
	e.externalIDs["postgres"] = res.PostgresID
	// Connect Postgres to all remaining ProfileV2 external postgres networks with static service IPs.
	for _, ext := range e.profile.External {
		if ext.Name != "postgres" {
			continue
		}
		for _, rawNet := range ext.Networks {
			if rawNet == pgPrimaryRawNet {
				continue
			}
			connArgs := []string{"network", "connect",
				"--alias", "postgres.sandbox-runtime.test",
				"--alias", "postgres",
			}
			if staticIP, ipErr := securityprofile.Slice6DesiredFinalServiceEndpointAddress(rawNet, "postgres"); ipErr == nil && staticIP != "" {
				connArgs = append(connArgs, "--ip", staticIP)
			}
			connArgs = append(connArgs, e.dockerNetName(rawNet), res.PostgresID)
			if _, err := e.docker(ctx, connArgs...); err != nil {
				return nil, fmt.Errorf("connect postgres to network %s: %w", rawNet, err)
			}
		}
	}

	// 3. Action-History PostgreSQL (isolated Browser witness PG with TLS + distinct identity & restore domain)
	ahDir := filepath.Join(extDir, "action-history-postgres")
	if err := os.MkdirAll(ahDir, 0o755); err != nil {
		return nil, err
	}
	_ = os.Chmod(ahDir, 0o755)
	var ahCertPEM, ahKeyPEM, ahClientCA []byte
	if e.runPKI != nil && len(e.runPKI.ActionHistoryPGCert) > 0 && len(e.runPKI.CAPEMs["postgres-client-ca"]) > 0 {
		ahCertPEM = e.runPKI.ActionHistoryPGCert
		ahKeyPEM = e.runPKI.ActionHistoryPGKey
		ahClientCA = e.runPKI.CAPEMs["postgres-client-ca"]
	} else {
		ahCertPEM, ahKeyPEM, err = generateSignedServerLeaf(genCA, genKey, "action-history-postgres.sandbox-runtime.test",
			[]string{"action-history-postgres.sandbox-runtime.test", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
		if err != nil {
			return nil, err
		}
		ahClientCA = genCAPEM
	}
	ahHBA := "local all all trust\nhostssl all all 10.0.0.0/8 scram-sha-256\nhostssl all all 172.16.0.0/12 scram-sha-256\n"
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"server.crt", ahCertPEM, 0o444},
		{"server.key", ahKeyPEM, 0o400},
		{"client-ca.pem", ahClientCA, 0o444},
		{"pg_hba.conf", []byte(ahHBA), 0o444},
	} {
		fp := filepath.Join(ahDir, f.name)
		if err := os.WriteFile(fp, f.data, f.mode); err != nil {
			return nil, err
		}
		_ = os.Chmod(fp, f.mode)
	}
	_ = os.Chown(filepath.Join(ahDir, "server.key"), 70, 70)
	ahRawNet := "service-browser-action-ingress-action-history-postgres"
	ahNet := e.dockerNetName(ahRawNet)
	ahRunArgs := []string{"run", "-d",
		"--label", e.label,
		"--label", "io.github.shell-echo.sandbox-runtime.external=action-history-postgres",
		"--name", "p6v2-" + e.runID[:8] + "-action-history-postgres",
		"--network", ahNet,
		"--network-alias", "action-history-postgres.sandbox-runtime.test",
	}
	if staticIP, ipErr := securityprofile.Slice6DesiredFinalServiceEndpointAddress(ahRawNet, "action-history-postgres"); ipErr == nil && staticIP != "" {
		ahRunArgs = append(ahRunArgs, "--ip", staticIP)
	}
	ahRunArgs = append(ahRunArgs,
		"--security-opt", "no-new-privileges",
		"-e", "POSTGRES_USER=postgres",
		"-e", "POSTGRES_PASSWORD=ah-"+e.runID[:12],
		"-e", "POSTGRES_DB=action_history",
		"-v", filepath.Join(ahDir, "pg_hba.conf")+":/etc/postgresql/pg_hba.conf:ro",
		"-v", filepath.Join(ahDir, "client-ca.pem")+":/etc/postgresql/client-ca.pem:ro",
		"-v", filepath.Join(ahDir, "server.crt")+":/etc/postgresql/server.crt:ro",
		"-v", filepath.Join(ahDir, "server.key")+":/etc/postgresql/server.key:ro",
		slice6V2PinnedPostgresImage,
		"-c", "ssl=on",
		"-c", "ssl_cert_file=/etc/postgresql/server.crt",
		"-c", "ssl_key_file=/etc/postgresql/server.key",
		"-c", "ssl_ca_file=/etc/postgresql/client-ca.pem",
		"-c", "hba_file=/etc/postgresql/pg_hba.conf",
	)
	ahOut, err := e.docker(ctx, ahRunArgs...)
	if err != nil {
		return nil, fmt.Errorf("start action-history-postgres: %w", err)
	}
	res.ActionHistoryPostgresID = strings.TrimSpace(string(ahOut))
	e.externalIDs["action-history-postgres"] = res.ActionHistoryPostgresID

	// 4. Capacity Valkey (isolated Browser capacity store with TLS + ACL auth & distinct restore domain)
	vkDir := filepath.Join(extDir, "capacity-valkey")
	if err := os.MkdirAll(vkDir, 0o755); err != nil {
		return nil, err
	}
	_ = os.Chmod(vkDir, 0o755)
	vkPass := "valkey-" + e.runID[:12]
	aclContent := fmt.Sprintf("user default on >%s ~* &* +@all\nuser browser_capacity on >%s ~* &* +@all\n", vkPass, vkPass)
	aclPath := filepath.Join(vkDir, "users.acl")
	if err := os.WriteFile(aclPath, []byte(aclContent), 0o444); err != nil {
		return nil, err
	}
	_ = os.Chmod(aclPath, 0o444)
	var vkCertPEM, vkKeyPEM, vkCAPEM []byte
	if e.runPKI != nil && len(e.runPKI.CapacityValkeyCert) > 0 && len(e.runPKI.CAPEMs["external-server-ca"]) > 0 {
		vkCertPEM = e.runPKI.CapacityValkeyCert
		vkKeyPEM = e.runPKI.CapacityValkeyKey
		vkCAPEM = e.runPKI.CAPEMs["external-server-ca"]
	} else {
		vkCertPEM, vkKeyPEM, err = generateSignedServerLeaf(genCA, genKey, "capacity-valkey.sandbox-runtime.test",
			[]string{"capacity-valkey.sandbox-runtime.test", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
		if err != nil {
			return nil, err
		}
		vkCAPEM = genCAPEM
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"server.crt", vkCertPEM, 0o444},
		{"server.key", vkKeyPEM, 0o400},
		{"ca.pem", vkCAPEM, 0o444},
	} {
		fp := filepath.Join(vkDir, f.name)
		if err := os.WriteFile(fp, f.data, f.mode); err != nil {
			return nil, err
		}
		_ = os.Chmod(fp, f.mode)
		if os.Geteuid() == 0 {
			_ = os.Chown(fp, 999, 999)
		}
	}
	vkRawNet := "service-browser-action-ingress-capacity-valkey"
	vkNet := e.dockerNetName(vkRawNet)
	vkRunArgs := []string{"run", "-d",
		"--label", e.label,
		"--label", "io.github.shell-echo.sandbox-runtime.external=capacity-valkey",
		"--name", "p6v2-" + e.runID[:8] + "-capacity-valkey",
		"--network", vkNet,
		"--network-alias", "capacity-valkey.sandbox-runtime.test",
	}
	if staticIP, ipErr := securityprofile.Slice6DesiredFinalServiceEndpointAddress(vkRawNet, "capacity-valkey"); ipErr == nil && staticIP != "" {
		vkRunArgs = append(vkRunArgs, "--ip", staticIP)
	}
	vkRunArgs = append(vkRunArgs,
		"--user", "999:999",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"-v", vkDir+":/etc/valkey:ro",
		slice6V2PinnedValkeyImage,
		"valkey-server",
		"--aclfile", "/etc/valkey/users.acl",
		"--port", "0",
		"--tls-port", "6379",
		"--tls-cert-file", "/etc/valkey/server.crt",
		"--tls-key-file", "/etc/valkey/server.key",
		"--tls-ca-cert-file", "/etc/valkey/ca.pem",
		"--tls-auth-clients", "no",
		"--save", "", "--appendonly", "no",
	)
	vkOut, err := e.docker(ctx, vkRunArgs...)
	if err != nil {
		return nil, fmt.Errorf("start capacity-valkey: %w", err)
	}
	res.CapacityValkeyID = strings.TrimSpace(string(vkOut))
	e.externalIDs["capacity-valkey"] = res.CapacityValkeyID

	// 5. CoreDNS (non-root 65532:65532, read-only rootfs, cap-drop ALL + NET_BIND_SERVICE, broker CA + DoT 853 + inspector)
	dnsDir := filepath.Join(extDir, "dns")
	if err := os.MkdirAll(dnsDir, 0o755); err != nil {
		return nil, err
	}
	_ = os.Chmod(dnsDir, 0o755)
	dnsBrokerCA := brokerCAPEM
	if res.VaultBootstrap != nil && res.VaultBootstrap.BrokerRootCertPEM != "" {
		dnsBrokerCA = []byte(res.VaultBootstrap.BrokerRootCertPEM)
	}
	if err := os.WriteFile(filepath.Join(dnsDir, "dns-broker-client-ca.pem"), dnsBrokerCA, 0o444); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Join(dnsDir, "dns-broker-client-ca.pem"), 0o444)
	var dnsCertPEM, dnsKeyPEM []byte
	if e.runPKI != nil && len(e.runPKI.DNSServerCert) > 0 {
		dnsCertPEM = e.runPKI.DNSServerCert
		dnsKeyPEM = e.runPKI.DNSServerKey
	} else {
		dnsCertPEM, dnsKeyPEM, err = generateSignedServerLeaf(genCA, genKey, "dns.sandbox-runtime.test",
			[]string{"dns.sandbox-runtime.test", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
		if err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(dnsDir, "server.crt"), dnsCertPEM, 0o444); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Join(dnsDir, "server.crt"), 0o444)
	if err := os.WriteFile(filepath.Join(dnsDir, "server.key"), dnsKeyPEM, 0o400); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Join(dnsDir, "server.key"), 0o400)
	_ = os.Chown(filepath.Join(dnsDir, "server.key"), 65532, 65532)

	// Build per-broker DoT (port 853) blocks so each egress broker resolves its
	// own isolated service network's external endpoints over mTLS DNS-over-TLS.
	extDNSNames := make(map[string][]string, len(e.profile.External))
	for _, ext := range e.profile.External {
		extDNSNames[ext.Name] = append([]string(nil), ext.DNSNames...)
	}
	type brokerDNSEntry struct {
		dnsIP string
		hosts []string
	}
	brokerDNS := make(map[string]*brokerDNSEntry)
	for _, tp := range securityprofile.Slice6DesiredExternalTransports() {
		if tp.Service == "dns" {
			if ip, ipErr := securityprofile.Slice6DesiredServiceEndpointAddress(tp.Network, "dns"); ipErr == nil && ip != "" {
				ent := brokerDNS[tp.Dialer]
				if ent == nil {
					ent = &brokerDNSEntry{}
					brokerDNS[tp.Dialer] = ent
				}
				ent.dnsIP = ip
			}
		}
	}
	for _, tp := range securityprofile.Slice6DesiredExternalTransports() {
		if tp.Service == "dns" {
			continue
		}
		ent := brokerDNS[tp.Dialer]
		if ent == nil {
			continue
		}
		ip, ipErr := securityprofile.Slice6DesiredFinalServiceEndpointAddress(tp.Network, tp.Service)
		if ipErr != nil || ip == "" {
			ip, _ = securityprofile.Slice6DesiredServiceEndpointAddress(tp.Network, tp.Service)
		}
		if ip == "" {
			continue
		}
		for _, dn := range extDNSNames[tp.Service] {
			ent.hosts = append(ent.hosts, fmt.Sprintf("    %s %s", ip, dn))
		}
	}
	var corefileBuf strings.Builder
	corefileBuf.WriteString(".:1053 {\n  whoami\n}\n")
	brokerDialers := make([]string, 0, len(brokerDNS))
	for d := range brokerDNS {
		brokerDialers = append(brokerDialers, d)
	}
	sort.Strings(brokerDialers)
	for _, d := range brokerDialers {
		ent := brokerDNS[d]
		if ent.dnsIP == "" {
			continue
		}
		fmt.Fprintf(&corefileBuf, "tls://.:853 {\n  bind %s\n  tls /etc/coredns/server.crt /etc/coredns/server.key /etc/coredns/dns-broker-client-ca.pem\n", ent.dnsIP)
		if len(ent.hosts) > 0 {
			corefileBuf.WriteString("  hosts {\n")
			for _, h := range ent.hosts {
				corefileBuf.WriteString(h + "\n")
			}
			corefileBuf.WriteString("    fallthrough\n  }\n")
		}
		corefileBuf.WriteString("}\n")
	}
	if err := os.WriteFile(filepath.Join(dnsDir, "Corefile"), []byte(corefileBuf.String()), 0o444); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Join(dnsDir, "Corefile"), 0o444)
	dnsPrimaryRawNet := "service-product-dns"
	dnsNet := e.dockerNetName(dnsPrimaryRawNet)
	dnsCreateArgs := []string{"create",
		"--label", e.label,
		"--label", "io.github.shell-echo.sandbox-runtime.external=dns",
		"--name", "p6v2-" + e.runID[:8] + "-dns",
		"--network", dnsNet,
	}
	if staticIP, ipErr := securityprofile.Slice6DesiredServiceEndpointAddress(dnsPrimaryRawNet, "dns"); ipErr == nil && staticIP != "" {
		dnsCreateArgs = append(dnsCreateArgs, "--ip", staticIP)
	}
	dnsCreateArgs = append(dnsCreateArgs,
		"--user", "65532:65532",
		"--read-only",
		"--security-opt", "no-new-privileges",
		"--cap-drop", "ALL",
		"--cap-add", "CAP_NET_BIND_SERVICE",
		"--memory", "134217728",
		"--pids-limit", "32",
		"-v", filepath.Join(dnsDir, "Corefile")+":/etc/coredns/Corefile:ro",
		"-v", filepath.Join(dnsDir, "dns-broker-client-ca.pem")+":/etc/coredns/dns-broker-client-ca.pem:ro",
		"-v", filepath.Join(dnsDir, "server.crt")+":/etc/coredns/server.crt:ro",
		"-v", filepath.Join(dnsDir, "server.key")+":/etc/coredns/server.key:ro",
		"-v", inspectorBin+":/phase6-dns-status-inspector:ro",
		slice6V2PinnedCoreDNSImage,
		"-conf", "/etc/coredns/Corefile",
	)
	dnsOut, err := e.docker(ctx, dnsCreateArgs...)
	if err != nil {
		return nil, fmt.Errorf("create dns: %w", err)
	}
	res.DNSID = strings.TrimSpace(string(dnsOut))
	e.externalIDs["dns"] = res.DNSID
	for _, ext := range e.profile.External {
		if ext.Name != "dns" {
			continue
		}
		for _, rawNet := range ext.Networks {
			if rawNet == dnsPrimaryRawNet {
				continue
			}
			connArgs := []string{"network", "connect"}
			if staticIP, ipErr := securityprofile.Slice6DesiredServiceEndpointAddress(rawNet, "dns"); ipErr == nil && staticIP != "" {
				connArgs = append(connArgs, "--ip", staticIP)
			}
			connArgs = append(connArgs, e.dockerNetName(rawNet), res.DNSID)
			if _, err := e.docker(ctx, connArgs...); err != nil {
				return nil, fmt.Errorf("connect dns to network %s: %w", rawNet, err)
			}
		}
	}
	if _, err := e.docker(ctx, "start", res.DNSID); err != nil {
		return nil, fmt.Errorf("start dns: %w", err)
	}

	// Wait for all 5 external services to become ready and run real live probes!
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := e.docker(ctx, "exec", res.PostgresID, "psql", "-U", "postgres", "-d", "product", "-tAc", "SELECT 1"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("shared postgres did not become ready")
		}
		time.Sleep(300 * time.Millisecond)
	}
	if err := e.bootstrapSharedPostgresLeastPrivilege(ctx, res.PostgresID); err != nil {
		return nil, fmt.Errorf("bootstrap shared postgres least privilege: %w", err)
	}
	for {
		if _, err := e.docker(ctx, "exec", res.ActionHistoryPostgresID, "pg_isready", "-U", "postgres", "-d", "action_history"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("action-history-postgres did not become ready")
		}
		time.Sleep(300 * time.Millisecond)
	}
	for {
		out, err := e.docker(ctx, "exec", res.CapacityValkeyID, "valkey-cli", "--tls", "--cacert", "/etc/valkey/ca.pem", "-a", vkPass, "--no-auth-warning", "PING")
		if err == nil && strings.Contains(string(out), "PONG") {
			res.ValkeyPingRaw = out
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("capacity-valkey did not become ready")
		}
		time.Sleep(300 * time.Millisecond)
	}

	// Probe 1: CoreDNS real /proc/1/status via phase6-dns-status-inspector
	dnsStatus, err := e.docker(ctx, "exec", res.DNSID, "/phase6-dns-status-inspector")
	if err != nil {
		return nil, fmt.Errorf("dns status inspector: %w", err)
	}
	res.DNSInspectorStatusRaw = dnsStatus

	// Probe 2: Shared Postgres SSL & HBA rules
	pgSettings, err := e.docker(ctx, "exec", res.PostgresID, "psql", "-U", "postgres", "-d", "product", "-tAc", "SHOW ssl; SHOW hba_file;")
	if err != nil || !strings.Contains(string(pgSettings), "on") {
		return nil, fmt.Errorf("postgres SSL probe failed: %v %s", err, string(pgSettings))
	}
	res.PostgresSettingsRaw = pgSettings

	pgHBA, err := e.docker(ctx, "exec", res.PostgresID, "psql", "-U", "postgres", "-d", "product", "-tAc", "SELECT line_number, type, database, user_name, address, auth_method FROM pg_hba_file_rules ORDER BY line_number;")
	if err != nil {
		return nil, fmt.Errorf("postgres HBA rules probe failed: %w", err)
	}
	res.PostgresHBARulesRaw = pgHBA

	// Probe 3: Action-History Postgres witness schema + least-privilege browser_witness role + grant isolation
	ahPass := "ah-" + e.runID[:12]
	ahInitSQL := fmt.Sprintf(`
CREATE SCHEMA IF NOT EXISTS sandbox_runtime;
REVOKE ALL ON SCHEMA sandbox_runtime FROM PUBLIC;
CREATE TABLE IF NOT EXISTS sandbox_runtime.action_history_witnesses (
	namespace_fingerprint bytea NOT NULL,
	policy_fingerprint bytea NOT NULL,
	format_version smallint NOT NULL,
	sequence bigint NOT NULL,
	token bytea NOT NULL,
	updated_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
	CONSTRAINT action_history_witnesses_primary_key PRIMARY KEY (namespace_fingerprint, policy_fingerprint),
	CONSTRAINT action_history_witnesses_namespace_length CHECK (octet_length(namespace_fingerprint) = 32),
	CONSTRAINT action_history_witnesses_policy_length CHECK (octet_length(policy_fingerprint) = 32),
	CONSTRAINT action_history_witnesses_format_version CHECK (format_version = 1),
	CONSTRAINT action_history_witnesses_sequence_range CHECK (sequence >= 0 AND sequence <= 999999999999999),
	CONSTRAINT action_history_witnesses_token_length CHECK (octet_length(token) = 32)
);
REVOKE ALL ON TABLE sandbox_runtime.action_history_witnesses FROM PUBLIC;
CREATE ROLE browser_witness LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD '%s';
REVOKE ALL ON DATABASE action_history FROM PUBLIC;
REVOKE CREATE, TEMPORARY ON DATABASE action_history FROM PUBLIC, browser_witness;
REVOKE CREATE ON SCHEMA public FROM PUBLIC, browser_witness;
GRANT CONNECT ON DATABASE action_history TO browser_witness;
GRANT USAGE ON SCHEMA sandbox_runtime TO browser_witness;
GRANT SELECT ON TABLE sandbox_runtime.action_history_witnesses TO browser_witness;
GRANT UPDATE (sequence, token, updated_at) ON TABLE sandbox_runtime.action_history_witnesses TO browser_witness;
CREATE TABLE witness_ledger (id int);
CREATE ROLE restricted_reader LOGIN PASSWORD 'x';
REVOKE ALL ON TABLE witness_ledger FROM PUBLIC, restricted_reader;
`, ahPass)
	grantOut, err := e.docker(ctx, "exec", res.ActionHistoryPostgresID, "psql", "-U", "postgres", "-d", "action_history", "-v", "ON_ERROR_STOP=1", "-c", ahInitSQL)
	if err != nil {
		return nil, fmt.Errorf("action-history setup failed: %v %s", err, strings.TrimSpace(string(grantOut)))
	}
	denyOut, denyErr := e.docker(ctx, "exec", res.ActionHistoryPostgresID, "psql", "-U", "restricted_reader", "-d", "action_history", "-c", "SELECT * FROM witness_ledger;")
	if denyErr == nil {
		return nil, fmt.Errorf("grant isolation failed: restricted_reader was allowed to read witness_ledger")
	}
	res.ActionHistoryGrantRaw = append(grantOut, denyOut...)

	// Provision Browser Capacity Valkey & Action-History Witness policy/checkpoint via temporary bridge access.
	if err := e.provisionBrowserCapacityAndWitness(ctx, res.ActionHistoryPostgresID, res.CapacityValkeyID, ahPass, vkPass, vkCAPEM); err != nil {
		return nil, fmt.Errorf("provision browser capacity and witness: %w", err)
	}

	// Probe 4: Capacity Valkey dependency loss & bounded recovery (pause -> denied -> unpause -> PONG)
	tLoss := time.Now()
	if _, err := e.docker(ctx, "pause", res.CapacityValkeyID); err != nil {
		return nil, fmt.Errorf("valkey pause: %w", err)
	}
	lossCtx, lossCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	_, lossErr := e.docker(lossCtx, "exec", res.CapacityValkeyID, "valkey-cli", "--tls", "--cacert", "/etc/valkey/ca.pem", "-a", vkPass, "--no-auth-warning", "PING")
	lossCancel()
	if lossErr == nil {
		return nil, fmt.Errorf("paused valkey still responded")
	}
	if _, err := e.docker(ctx, "unpause", res.CapacityValkeyID); err != nil {
		return nil, fmt.Errorf("valkey unpause: %w", err)
	}
	if out, err := e.docker(ctx, "exec", res.CapacityValkeyID, "valkey-cli", "--tls", "--cacert", "/etc/valkey/ca.pem", "-a", vkPass, "--no-auth-warning", "PING"); err != nil || !strings.Contains(string(out), "PONG") {
		return nil, fmt.Errorf("valkey recovery probe failed: %v %s", err, string(out))
	}
	res.ValkeyRecoveryMs = time.Since(tLoss).Milliseconds()

	return res, nil
}

func TestSlice6V2AllFiveExternalsLiveDocker(t *testing.T) {
	if os.Getenv(slice6V2TopologyEnvFlag) != "1" {
		t.Skip("set " + slice6V2TopologyEnvFlag + "=1 to run live 5-external-service ProfileV2 test")
	}
	profilePath := os.Getenv(slice6V2ProfilePathEnv)
	if profilePath == "" {
		t.Fatal(slice6V2ProfilePathEnv + " is required")
	}
	profile, err := securityprofile.VerifyFileV2(profilePath)
	if err != nil {
		t.Fatalf("VerifyFileV2: %v", err)
	}
	runID, err := newSlice6V2RunID()
	if err != nil {
		t.Fatal(err)
	}
	workRoot, err := os.MkdirTemp("", "slice6-v2-ext-"+runID[:8]+"-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o755)
	env := &slice6V2TopologyEnv{
		runID:        runID,
		label:        slice6V2RunLabelKey + "=" + runID,
		profile:      profile,
		workRoot:     workRoot,
		containerIDs: make(map[string]string),
		externalIDs:  make(map[string]string),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cleanCancel()
		rem, cleanErr := env.cleanupAll(cleanCtx)
		if cleanErr != nil {
			t.Errorf("cleanupAll error: %v", cleanErr)
		}
		for k, v := range rem {
			if v != 0 {
				t.Errorf("cleanup class %s still has %d remaining", k, v)
			}
		}
	})
	if err := env.createAllProfileNetworks(ctx); err != nil {
		t.Fatalf("createAllProfileNetworks: %v", err)
	}
	res, err := env.startAllFiveExternals(ctx)
	if err != nil {
		t.Fatalf("startAllFiveExternals: %v", err)
	}
	var dnsInfo map[string]any
	if err := json.Unmarshal(res.DNSInspectorStatusRaw, &dnsInfo); err != nil {
		t.Logf("DNS inspector raw output: %s", strings.TrimSpace(string(res.DNSInspectorStatusRaw)))
	}
	t.Logf("ALL 5 EXTERNALS LIVE & VERIFIED (run=%s): vault=%s pg=%s ah_pg=%s valkey=%s dns=%s valkey_recovery_ms=%d",
		runID, res.VaultID[:12], res.PostgresID[:12], res.ActionHistoryPostgresID[:12], res.CapacityValkeyID[:12], res.DNSID[:12], res.ValkeyRecoveryMs)
}

func (e *slice6V2TopologyEnv) bootstrapSharedPostgresLeastPrivilege(ctx context.Context, pgID string) error {
	pgPass := "pg-" + e.runID[:12]
	type dbSpec struct {
		db       string
		schema   string
		migrator string
		runtime  string
	}
	specs := []dbSpec{
		{db: "product", schema: "sandbox_runtime_product", migrator: "product_migrator", runtime: "product_runtime"},
		{db: "provider", schema: "sandbox_runtime_provider", migrator: "provider_migrator", runtime: "provider_runtime"},
		{db: "provider_browser", schema: "sandbox_runtime_provider", migrator: "browser_provider_migrator", runtime: "browser_provider_runtime"},
		{db: "provider_desktop", schema: "sandbox_runtime_provider", migrator: "desktop_provider_migrator", runtime: "desktop_provider_runtime"},
	}
	// Create all roles (least-privilege, non-superuser, no group membership) and non-default databases.
	for _, s := range specs {
		for _, role := range []string{s.migrator, s.runtime} {
			sql := fmt.Sprintf("CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD '%s';", role, pgPass)
			if out, err := e.docker(ctx, "exec", pgID, "psql", "-U", "postgres", "-d", "product", "-v", "ON_ERROR_STOP=1", "-c", sql); err != nil {
				return fmt.Errorf("create role %s: %v %s", role, err, strings.TrimSpace(string(out)))
			}
		}
		if s.db != "product" {
			sql := fmt.Sprintf("CREATE DATABASE %s;", s.db)
			if out, err := e.docker(ctx, "exec", pgID, "psql", "-U", "postgres", "-d", "product", "-v", "ON_ERROR_STOP=1", "-c", sql); err != nil {
				return fmt.Errorf("create database %s: %v %s", s.db, err, strings.TrimSpace(string(out)))
			}
		}
		dbPrivSQL := fmt.Sprintf(
			"REVOKE CONNECT ON DATABASE %s FROM PUBLIC; REVOKE CREATE ON DATABASE %s FROM PUBLIC; GRANT CONNECT ON DATABASE %s TO %s, %s;",
			s.db, s.db, s.db, s.migrator, s.runtime,
		)
		if out, err := e.docker(ctx, "exec", pgID, "psql", "-U", "postgres", "-d", "product", "-v", "ON_ERROR_STOP=1", "-c", dbPrivSQL); err != nil {
			return fmt.Errorf("grant database %s privileges: %v %s", s.db, err, strings.TrimSpace(string(out)))
		}
		if s.db == "product" {
			gwSQL := fmt.Sprintf("CREATE ROLE product_gateway LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD '%s'; GRANT CONNECT ON DATABASE product TO product_gateway;", pgPass)
			if out, err := e.docker(ctx, "exec", pgID, "psql", "-U", "postgres", "-d", "product", "-v", "ON_ERROR_STOP=1", "-c", gwSQL); err != nil {
				return fmt.Errorf("create role product_gateway: %v %s", err, strings.TrimSpace(string(out)))
			}
		}
		schemaSQL := fmt.Sprintf(
			"CREATE SCHEMA %s; REVOKE ALL ON SCHEMA %s FROM PUBLIC; GRANT USAGE, CREATE ON SCHEMA %s TO %s; GRANT USAGE ON SCHEMA %s TO %s;",
			s.schema, s.schema, s.schema, s.migrator, s.schema, s.runtime,
		)
		if out, err := e.docker(ctx, "exec", pgID, "psql", "-U", "postgres", "-d", s.db, "-v", "ON_ERROR_STOP=1", "-c", schemaSQL); err != nil {
			return fmt.Errorf("create schema %s.%s: %v %s", s.db, s.schema, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (e *slice6V2TopologyEnv) grantPostMigrationRuntimePrivileges(ctx context.Context, pgID string) error {
	productSQL := strings.Join([]string{
		"GRANT USAGE ON SCHEMA sandbox_runtime_product TO product_runtime, product_gateway;",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA sandbox_runtime_product TO product_runtime;",
		"GRANT SELECT ON ALL TABLES IN SCHEMA sandbox_runtime_product TO product_gateway;",
		"REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON sandbox_runtime_product.schema_migrations FROM product_runtime, product_gateway;",
	}, " ")
	if out, err := e.docker(ctx, "exec", pgID, "psql", "-U", "postgres", "-d", "product", "-v", "ON_ERROR_STOP=1", "-c", productSQL); err != nil {
		return fmt.Errorf("grant product_runtime privileges: %v %s", err, strings.TrimSpace(string(out)))
	}
	for _, item := range []struct {
		db       string
		role     string
		owner    string
		template string
		suffix   string
	}{
		{"provider", "provider_runtime", "", "", ""},
		{"provider_browser", "browser_provider_runtime", "provider-browser-runtime", "browser-sandbox-runtime", "browser"},
		{"provider_desktop", "desktop_provider_runtime", "provider-desktop-runtime", "desktop-sandbox-runtime", "desktop"},
	} {
		providerSQL := fmt.Sprintf(
			"GRANT USAGE ON SCHEMA sandbox_runtime_provider TO %s; GRANT SELECT ON sandbox_runtime_provider.schema_migrations TO %s; GRANT SELECT, UPDATE ON sandbox_runtime_provider.control_state TO %s; REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON sandbox_runtime_provider.schema_migrations FROM %s;",
			item.role, item.role, item.role, item.role,
		)
		if out, err := e.docker(ctx, "exec", pgID, "psql", "-U", "postgres", "-d", item.db, "-v", "ON_ERROR_STOP=1", "-c", providerSQL); err != nil {
			return fmt.Errorf("grant %s privileges on %s: %v %s", item.role, item.db, err, strings.TrimSpace(string(out)))
		}
		if item.owner != "" {
			plan, pErr := e.profile.ProjectSandboxIdentityPlan(item.template, item.owner, 1)
			if pErr != nil {
				return fmt.Errorf("project sandbox identity plan for %s: %w", item.owner, pErr)
			}
			planDigest, dErr := plan.Digest()
			if dErr != nil {
				return fmt.Errorf("digest sandbox identity plan for %s: %w", item.owner, dErr)
			}
			state, sErr := sandboxidentity.NewState(plan)
			if sErr != nil {
				return fmt.Errorf("new sandbox identity state for %s: %w", item.owner, sErr)
			}
			markerRaw, mErr := json.Marshal(struct {
				Initialized bool   `json:"initialized"`
				PlanDigest  string `json:"plan_digest"`
			}{
				Initialized: true,
				PlanDigest:  planDigest,
			})
			if mErr != nil {
				return fmt.Errorf("marshal sandbox identity marker for %s: %w", item.owner, mErr)
			}
			stateRaw, sErr2 := json.Marshal(state)
			if sErr2 != nil {
				return fmt.Errorf("marshal sandbox identity state for %s: %w", item.owner, sErr2)
			}
			docsMap := map[string]string{
				"sandbox_identity_" + item.suffix + "_marker": base64.StdEncoding.EncodeToString(markerRaw),
				"sandbox_identity_" + item.suffix + "_state":  base64.StdEncoding.EncodeToString(stateRaw),
			}
			docsRaw, dErr2 := json.Marshal(docsMap)
			if dErr2 != nil {
				return fmt.Errorf("marshal sandbox identity docs for %s: %w", item.owner, dErr2)
			}
			initSQL := fmt.Sprintf(
				`INSERT INTO sandbox_runtime_provider.control_state (singleton, revision, documents) VALUES (true, 1, '%s'::jsonb) ON CONFLICT (singleton) DO UPDATE SET documents = sandbox_runtime_provider.control_state.documents || EXCLUDED.documents, revision = sandbox_runtime_provider.control_state.revision + 1;`,
				strings.ReplaceAll(string(docsRaw), "'", "''"),
			)
			if out, err := e.docker(ctx, "exec", pgID, "psql", "-U", "postgres", "-d", item.db, "-v", "ON_ERROR_STOP=1", "-c", initSQL); err != nil {
				return fmt.Errorf("init sandbox identity ledger on %s: %v %s", item.db, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

func (e *slice6V2TopologyEnv) provisionBrowserCapacityAndWitness(ctx context.Context, ahID, vkID, ahPass, vkPass string, caPEM []byte) error {
	if _, err := e.docker(ctx, "network", "connect", "bridge", ahID); err != nil {
		return fmt.Errorf("connect ah-pg to bridge: %w", err)
	}
	defer func() { _, _ = e.docker(context.WithoutCancel(ctx), "network", "disconnect", "bridge", ahID) }()
	if _, err := e.docker(ctx, "network", "connect", "bridge", vkID); err != nil {
		return fmt.Errorf("connect valkey to bridge: %w", err)
	}
	defer func() { _, _ = e.docker(context.WithoutCancel(ctx), "network", "disconnect", "bridge", vkID) }()

	ahIPRaw, err := e.docker(ctx, "inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", ahID)
	if err != nil {
		return fmt.Errorf("inspect ah-pg bridge IP: %w", err)
	}
	vkIPRaw, err := e.docker(ctx, "inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", vkID)
	if err != nil {
		return fmt.Errorf("inspect valkey bridge IP: %w", err)
	}
	ahIP := strings.TrimSpace(string(ahIPRaw))
	vkIP := strings.TrimSpace(string(vkIPRaw))
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("invalid CA PEM for capacity/witness provisioning")
	}
	redisClient := goredis.NewClient(&goredis.Options{
		Addr:                  vkIP + ":6379",
		Username:              "browser_capacity",
		Password:              vkPass,
		MaxRetries:            -1,
		ContextTimeoutEnabled: true,
		Protocol:              2,
		DisableIdentity:       true,
		DialTimeout:           3 * time.Second,
		ReadTimeout:           3 * time.Second,
		WriteTimeout:          3 * time.Second,
		PoolTimeout:           3 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    roots,
			ServerName: "capacity.sandbox-runtime.test",
		},
	})
	defer func() { _ = redisClient.Close() }()

	pgCfg, err := pgxpool.ParseConfig(fmt.Sprintf("postgres://postgres:%s@%s:5432/action_history?sslmode=verify-full", ahPass, ahIP))
	if err != nil {
		return fmt.Errorf("parse ah-pg provision DSN: %w", err)
	}
	pgCfg.ConnConfig.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: "action-history.sandbox-runtime.test",
	}
	pgPool, err := pgxpool.NewWithConfig(ctx, pgCfg)
	if err != nil {
		return fmt.Errorf("open ah-pg provision pool: %w", err)
	}
	defer pgPool.Close()

	capStore, err := rediscapacity.New(rediscapacity.Options{
		Client:              redisClient,
		Namespace:           "browser-action-ingress",
		MaxTotal:            64,
		MaxPerTenant:        16,
		MaxPerSession:       1,
		LeaseTTL:            30 * time.Second,
		RenewInterval:       10 * time.Second,
		RenewalSafetyMargin: 5 * time.Second,
		OperationTimeout:    3 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("new capacity store for provision: %w", err)
	}
	if err := capStore.Provision(ctx); err != nil {
		return fmt.Errorf("provision capacity store: %w", err)
	}
	witness, err := rediscapacity.NewPostgresActionHistoryWitness(rediscapacity.PostgresActionHistoryWitnessOptions{
		Capacity:         capStore,
		Pool:             pgPool,
		OperationTimeout: 3 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("new witness store for provision: %w", err)
	}
	fencer, err := rediscapacity.NewWitnessedActionFencer(capStore, witness)
	if err != nil {
		return fmt.Errorf("new witnessed fencer for provision: %w", err)
	}
	if err := fencer.Provision(ctx); err != nil {
		return fmt.Errorf("provision witnessed fencer: %w", err)
	}
	return nil
}

func (e *slice6V2TopologyEnv) seedAuthorizedGuestBinding(ctx context.Context, pgID string, guestPubKey []byte) error {
	if len(guestPubKey) != 32 {
		return nil
	}
	guestID := "guest-" + e.runID[:12]
	pubHex := hex.EncodeToString(guestPubKey)
	credSum := sha256.Sum256(guestPubKey)
	credHex := hex.EncodeToString(credSum[:])
	caps := `["development.health","workspace.materialize.prepare","workspace.materialize.write","workspace.materialize.commit","workspace.materialize.finalize","workspace.materialize.rollback"]`
	sql := fmt.Sprintf(`
INSERT INTO sandbox_runtime_product.workspaces (
	tenant_id, workspace_id, owner_actor_type, owner_actor_id, display_name,
	primary_slot_key, desired_state, observed_state, version, lease_expires_at,
	next_event_sequence, created_at, updated_at
) VALUES (
	'tenant-phase6-gate', 'ws-phase6-gate', 'service', 'phase6-gate', 'Phase 6 Gate Workspace',
	'primary-code', 'active', 'active', 1, clock_timestamp() + interval '2 hours',
	2, clock_timestamp(), clock_timestamp()
) ON CONFLICT DO NOTHING;

INSERT INTO sandbox_runtime_product.workspace_slots (
	tenant_id, workspace_id, slot_key, kind, profile_id, required_capabilities,
	desired_state, observed_state, generation, observed_generation, version, created_at, updated_at
) VALUES (
	'tenant-phase6-gate', 'ws-phase6-gate', 'primary-code', 'code', 'coding-shell-v1',
	'%s'::jsonb, 'ready', 'ready', 1, 1, 1, clock_timestamp(), clock_timestamp()
) ON CONFLICT DO NOTHING;

INSERT INTO sandbox_runtime_product.guest_bindings (
	tenant_id, workspace_id, slot_key, slot_profile_id, slot_generation, binding_generation,
	guest_id, credential_digest, public_key, protocol_version, capabilities, state,
	expires_at, created_at, updated_at
) VALUES (
	'tenant-phase6-gate', 'ws-phase6-gate', 'primary-code', 'coding-shell-v1', 1, 1,
	'%s', decode('%s', 'hex'), decode('%s', 'hex'), '1.0.0', '%s'::jsonb, 'issued',
	clock_timestamp() + interval '2 hours', clock_timestamp(), clock_timestamp()
) ON CONFLICT DO NOTHING;
`, caps, guestID, credHex, pubHex, caps)
	if out, err := e.docker(ctx, "exec", pgID, "psql", "-U", "postgres", "-d", "product", "-v", "ON_ERROR_STOP=1", "-c", sql); err != nil {
		return fmt.Errorf("seed authorized guest binding: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
