package egressproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

type stubResolver struct {
	answers map[string][]net.IPAddr
	err     error
}

func (r stubResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if r.err != nil {
		return nil, r.err
	}
	if ips, ok := r.answers[host]; ok {
		return ips, nil
	}
	return nil, errors.New("no such host")
}

func TestLoadCredentialsFileStrictPermissionsAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "proxy-creds.json")
	if err := os.WriteFile(good, []byte(`{"username":"svc-egress","password":"secret-value"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	creds, err := LoadCredentialsFile(good)
	if err != nil || creds.Username != "svc-egress" || creds.Password != "secret-value" {
		t.Fatalf("LoadCredentialsFile(good) = (%+v, %v)", creds, err)
	}

	// Group-readable file must be rejected.
	loose := filepath.Join(dir, "loose.txt")
	if err := os.WriteFile(loose, []byte("u:p"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredentialsFile(loose); err == nil {
		t.Fatal("expected group-readable credentials file to fail")
	}

	// Symlink must be rejected via O_NOFOLLOW.
	link := filepath.Join(dir, "creds-link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredentialsFile(link); err == nil {
		t.Fatal("expected symlink credentials file to fail")
	}
}

func TestDialerHTTPConnectIPPinAndAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	seenTarget := make(chan string, 1)
	seenAuth := make(chan string, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, readErr := http.ReadRequest(br)
		if readErr != nil {
			return
		}
		seenTarget <- req.Host
		seenAuth <- req.Header.Get("Proxy-Authorization")
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nhello-proxied")
	}()

	policy, err := egresscore.Compile(egresscore.PolicySpec{
		Ref:          "corp-p",
		Transport:    egresscore.TransportUDSProxy,
		Mode:         egresscore.ModeAllowlist,
		AllowedHosts: []string{"api.example.com"},
		AllowedPorts: []uint16{443},
	})
	if err != nil {
		t.Fatal(err)
	}

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	for _, ch := range portStr {
		port = port*10 + uint16(ch-'0')
	}
	dialer, err := NewDialer(Options{
		Spec: egresscore.UpstreamSpec{
			Placement:  egresscore.UpstreamHostUDS,
			Scheme:     "http",
			Host:       host,
			Port:       port,
			ResolveDNS: false,
		},
		Credentials: &Credentials{Username: "alice", Password: "pw"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Private DNS answer must fail closed before reaching proxy.
	badRes := stubResolver{answers: map[string][]net.IPAddr{"api.example.com": {{IP: net.ParseIP("10.0.0.5")}}}}
	if _, err := dialer.DialPolicy(context.Background(), policy, badRes, &net.Dialer{}, "api.example.com", 443); !errors.Is(err, egresscore.ErrDenied) {
		t.Fatalf("expected ErrDenied for RFC1918 answer, got %v", err)
	}

	// Public DNS answer must pin verified IP literal in CONNECT target + send Proxy-Authorization.
	goodRes := stubResolver{answers: map[string][]net.IPAddr{"api.example.com": {{IP: net.ParseIP("93.184.216.34")}}}}
	conn, err := dialer.DialPolicy(context.Background(), policy, goodRes, &net.Dialer{}, "api.example.com", 443)
	if err != nil {
		t.Fatalf("DialPolicy: %v", err)
	}
	defer conn.Close()
	body, _ := io.ReadAll(conn)
	if string(body) != "hello-proxied" {
		t.Fatalf("unexpected proxied body %q", string(body))
	}
	if got := <-seenTarget; got != "93.184.216.34:443" {
		t.Fatalf("expected IP-pinned CONNECT target 93.184.216.34:443, got %q", got)
	}
	if got := <-seenAuth; !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("expected Basic Proxy-Authorization, got %q", got)
	}
}

func TestSOCKS5RejectsNoAuthFallbackWhenCredentialsConfigured(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	offeredMethods := make(chan []byte, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		methods := make([]byte, hdr[1])
		if _, err := io.ReadFull(conn, methods); err != nil {
			return
		}
		offeredMethods <- methods
		// Attempt to force no-auth (0x00) -> client must reject!
		_, _ = conn.Write([]byte{0x05, 0x00})
	}()

	policy, err := egresscore.Compile(egresscore.PolicySpec{
		Ref:          "socks-p",
		Transport:    egresscore.TransportUDSProxy,
		Mode:         egresscore.ModeAllowlist,
		AllowedHosts: []string{"api.example.com"},
		AllowedPorts: []uint16{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	for _, ch := range portStr {
		port = port*10 + uint16(ch-'0')
	}
	dialer, err := NewDialer(Options{
		Spec: egresscore.UpstreamSpec{
			Placement:  egresscore.UpstreamHostUDS,
			Scheme:     "socks5",
			Host:       host,
			Port:       port,
			ResolveDNS: true,
		},
		Credentials: &Credentials{Username: "u", Password: "p"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialer.DialPolicy(context.Background(), policy, nil, &net.Dialer{}, "api.example.com", 443); !errors.Is(err, egresscore.ErrDial) {
		t.Fatalf("expected ErrDial when SOCKS5 proxy tries 0x00 fallback, got %v", err)
	}
	methods := <-offeredMethods
	if len(methods) != 1 || methods[0] != 0x02 {
		t.Fatalf("expected SOCKS5 client to offer ONLY 0x02 auth method, got %v", methods)
	}
}

func TestDialerBoundedHandshakeTimeoutAgainstSilentProxy(t *testing.T) {
	for _, scheme := range []string{"http", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			accepted := make(chan net.Conn, 1)
			go func() {
				c, err := ln.Accept()
				if err == nil {
					accepted <- c
				}
			}()

			host, portStr, _ := net.SplitHostPort(ln.Addr().String())
			var port uint16
			for _, ch := range portStr {
				port = port*10 + uint16(ch-'0')
			}
			dialer, err := NewDialer(Options{
				Spec: egresscore.UpstreamSpec{
					Placement:  egresscore.UpstreamHostUDS,
					Scheme:     scheme,
					Host:       host,
					Port:       port,
					ResolveDNS: true,
				},
				HandshakeTimeout: 150 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			policy, err := egresscore.Compile(egresscore.PolicySpec{
				Ref:          "silent-proxy",
				Transport:    egresscore.TransportUDSProxy,
				Mode:         egresscore.ModeAllowlist,
				AllowedHosts: []string{"api.example.com"},
				AllowedPorts: []uint16{443},
			})
			if err != nil {
				t.Fatal(err)
			}

			// Simulate Go 1.26 http.Transport stripping request deadline with context.WithoutCancel.
			start := time.Now()
			if _, err := dialer.DialPolicy(context.Background(), policy, nil, &net.Dialer{}, "api.example.com", 443); !errors.Is(err, egresscore.ErrDial) {
				t.Fatalf("expected ErrDial against silent %s proxy, got %v", scheme, err)
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("handshake took %v, expected bounded timeout near 150ms", elapsed)
			}
			select {
			case c := <-accepted:
				_ = c.Close()
			default:
			}
		})
	}
}

func TestStageCredentialsForGatewayAndReadabilityChecks(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "upstream.creds")
	if err := os.WriteFile(src, []byte("u:secret-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "staged", "gw-1.creds")

	// When chown fails for non-matching UID, staging MUST fail closed.
	if _, _, err := StageCredentialsForGatewayWithChown(src, dest, 65532, 65532, func(string, int, int) error {
		return errors.New("operation not permitted")
	}); err == nil {
		t.Fatal("expected StageCredentialsForGatewayWithChown to fail closed when chown fails")
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("failed staging must not leave destination file behind: %v", statErr)
	}

	// When chown succeeds, chmod(0400) MUST run BEFORE chown (so CAP_CHOWN without CAP_FOWNER works),
	// staged 0400 file is installed, and later cleaned up cleanly.
	var chownedUID, chownedGID int
	var modeAtChown os.FileMode
	mounted, staged, err := StageCredentialsForGatewayWithChown(src, dest, 65532, 65532, func(p string, uid, gid int) error {
		st, sErr := os.Stat(p)
		if sErr != nil {
			return sErr
		}
		modeAtChown = st.Mode().Perm()
		chownedUID, chownedGID = uid, gid
		return nil
	})
	if err != nil || !staged || mounted != dest || chownedUID != 65532 || chownedGID != 65532 {
		t.Fatalf("StageCredentialsForGatewayWithChown = (%q, %v, %v) chown=(%d,%d)", mounted, staged, err, chownedUID, chownedGID)
	}
	if modeAtChown != 0o400 {
		t.Fatalf("M7 regression: expected mode 0400 before chown (CAP_CHOWN-only safety), got %04o", modeAtChown)
	}
	info, err := os.Stat(dest)
	if err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("expected staged file mode 0400, got info=%v err=%v", info, err)
	}
	if err := RemoveStagedCredentials(""); err == nil {
		t.Fatal("expected error for empty staged credentials path")
	}
	if err := RemoveStagedCredentials("relative/creds"); err == nil {
		t.Fatal("expected error for relative staged credentials path")
	}
	if err := RemoveStagedCredentials(" " + dest); err == nil {
		t.Fatal("expected error for leading-whitespace staged credentials path")
	}
	if _, statErr := os.Stat(dest); statErr != nil {
		t.Fatalf("whitespace-padded invalid path must not delete real target: %v", statErr)
	}
	if err := RemoveStagedCredentials(dest); err != nil {
		t.Fatalf("RemoveStagedCredentials(dest): %v", err)
	}
	if err := RemoveStagedCredentials(dest); err != nil {
		t.Fatalf("idempotent RemoveStagedCredentials(absent): %v", err)
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("RemoveStagedCredentials did not delete staged file: %v", statErr)
	}

	// VerifyReadableBy rejects 0600 owned by another UID, enforces POSIX class precedence (0044 owned by target UID fails),
	// and accepts 0644 non-secret CA file for another UID.
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReadableBy(ca, 65532, 65532); err == nil {
		t.Fatal("expected 0600 file owned by current user to be rejected for UID 65532")
	}
	if err := os.Chmod(ca, 0o044); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReadableBy(ca, uint32(os.Geteuid()), uint32(os.Getegid())); err == nil {
		t.Fatal("L1 regression: owner with 0044 permissions must NOT fall through to group/other read bits")
	}
	if err := os.Chmod(ca, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReadableBy(ca, 65532, 65532); err != nil {
		t.Fatalf("expected 0644 CA file to be readable by UID 65532: %v", err)
	}
}
