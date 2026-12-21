//go:build integration

package docker

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable/egress"
)

type staticTestResolver struct {
	answers map[string][]net.IPAddr
}

func (r staticTestResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := r.answers[strings.ToLower(host)]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host}
}

type fixedTargetDialer struct {
	addr string
}

func (d fixedTargetDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.addr)
}

func TestComposableEgressBridge_RealDockerNetworkNoneTransparentProxy(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run against Docker Engine")
	}
	if runtime.GOOS != "linux" {
		t.Skip("bind-mounted host-to-container Unix domain sockets require a native Linux Docker host")
	}
	candidates := []string{"python:3.12-alpine", "sandbox/coding-dev:local", "sandbox-workbench:local", "sandbox-full:local"}
	if override := strings.TrimSpace(os.Getenv("SANDBOX_EGRESS_TEST_IMAGE")); override != "" {
		candidates = []string{override}
	}
	testImage := ""
	for _, candidate := range candidates {
		if hasLocalDockerImage(t, candidate) {
			testImage = candidate
			break
		}
	}
	if testImage == "" {
		t.Skipf("no local Docker test image present (%v); skipping real egress bridge integration test", candidates)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Cross-compile static Linux sandbox-egress-bridge matching container arch.
	// Use a short /tmp directory so Unix socket path stays within macOS SUN_LEN (104B).
	tmpDir, err := os.MkdirTemp("/tmp", "eg-it-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	bridgeBin := filepath.Join(tmpDir, "sandbox-egress-bridge")
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		arch = "amd64"
	}
	buildCmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", bridgeBin, "../../cmd/sandbox-egress-bridge")
	buildCmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("cross-compile sandbox-egress-bridge: %v\n%s", err, string(out))
	}
	if err := os.Chmod(bridgeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := egress.ValidateBridgeBinaryELF(bridgeBin); err != nil {
		t.Fatalf("ValidateBridgeBinaryELF: %v", err)
	}

	// Spin up host-side target + UDS egress.Proxy in public_web mode.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("REAL-DOCKER-EGRESS-OK"))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	cat, err := egress.CompileCatalog(map[string]config.ComposableNetworkPolicyConfig{
		"public-research": {
			Mode:        config.NetworkPolicyModePublicWeb,
			DeniedHosts: []string{"blocked.example.com"},
		},
	})
	if err != nil {
		t.Fatalf("CompileCatalog: %v", err)
	}
	pol, _ := cat.Get("public-research")
	sockDir := filepath.Join(tmpDir, "eg-slot")
	if err := os.MkdirAll(sockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	udsPath := filepath.Join(sockDir, egress.SocketFileName)
	udsLn, err := net.Listen("unix", udsPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = udsLn.Close() }()
	if err := os.Chmod(udsPath, 0o666); err != nil {
		t.Fatal(err)
	}
	proxy := egress.NewProxy(pol, staticTestResolver{
		answers: map[string][]net.IPAddr{
			"research.example.com": {{IP: net.ParseIP("93.184.216.34")}},
		},
	}, fixedTargetDialer{addr: upURL.Host})
	srv := &http.Server{Handler: proxy}
	go func() { _ = srv.Serve(udsLn) }()
	defer func() {
		_ = proxy.Close()
		_ = srv.Close()
	}()

	drv, err := New(ctx, Options{
		Host:                    os.Getenv("DOCKER_HOST"),
		Image:                   testImage,
		Namespace:               "it-egress-" + fmt.Sprint(time.Now().UnixNano()),
		ControllerID:            "it-egress-ctrl",
		PullPolicy:              PullNever,
		MemoryBytes:             256 << 20,
		NanoCPUs:                1_000_000_000,
		PidsLimit:               128,
		User:                    "1000:1000",
		Command:                 []string{"/bin/sh", "-c", "sleep 3600"},
		OperationTimeoutSeconds: 30,
		PullTimeoutSeconds:      60,
		StopTimeoutSeconds:      5,
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	defer drv.Close()

	slotID := fmt.Sprintf("slot-egress-it-%d", time.Now().UnixNano()%1_000_000)
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanCancel()
		_ = drv.StopAndRemoveComposableSlot(cleanCtx, slotID)
	})

	if err := drv.CreateComposableSlot(ctx, SlotCreatePlan{
		SlotID:               slotID,
		WorkspaceKeyHash:     "a1b2c3d4",
		SessionID:            "sess-eg-it",
		SlotGeneration:       1,
		CapabilityID:         "coding-dev",
		SpecDigest:           "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Image:                testImage,
		Command:              []string{"/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 60 & wait $!; done"},
		WorkingDirectory:     "/tmp",
		User:                 "1000:1000",
		MemoryBytes:          256 << 20,
		NanoCPUs:             1_000_000_000,
		PidsLimit:            128,
		EgressSocketHostDir:  sockDir,
		EgressBridgeHostPath: bridgeBin,
		EgressBridgePort:     18080,
		Env: []string{
			"SANDBOX_EGRESS_SOCKET=/run/sandbox-egress/egress.sock",
			"HTTP_PROXY=http://127.0.0.1:18080",
			"HTTPS_PROXY=http://127.0.0.1:18080",
			"http_proxy=http://127.0.0.1:18080",
			"https_proxy=http://127.0.0.1:18080",
			"NO_PROXY=localhost,127.0.0.1,::1",
			"no_proxy=localhost,127.0.0.1,::1",
		},
	}); err != nil {
		t.Fatalf("CreateComposableSlot: %v", err)
	}

	// Verify NetworkMode="none" (empty ip route) + transparent curl (if installed) & python3 urllib via HTTP_PROXY.
	script := `
set -eu
routes="$(ip route 2>/dev/null || true)"
if [ -n "$routes" ]; then echo "UNEXPECTED_ROUTES:$routes" >&2; exit 2; fi
python3 - <<'PY'
import socket, time
deadline = time.monotonic() + 3.0
while True:
    try:
        with socket.create_connection(("127.0.0.1", 18080), timeout=0.2):
            break
    except OSError as exc:
        if time.monotonic() >= deadline:
            raise RuntimeError(f"bridge 127.0.0.1:18080 not ready: {exc}")
        time.sleep(0.05)
PY
if command -v curl >/dev/null 2>&1; then
  body="$(curl -fsS --max-time 5 http://research.example.com/ok)"
  [ "$body" = "REAL-DOCKER-EGRESS-OK" ] || { echo "UNEXPECTED_CURL_BODY:$body" >&2; exit 3; }
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://169.254.169.254/latest/meta-data/)"
  [ "$code" = "403" ] || { echo "UNEXPECTED_CURL_META:$code" >&2; exit 4; }
fi
python3 - <<'PY'
import urllib.error, urllib.request
with urllib.request.urlopen("http://research.example.com/ok", timeout=5) as r:
    assert r.status == 200, r.status
    body = r.read().decode()
    assert body == "REAL-DOCKER-EGRESS-OK", body
try:
    urllib.request.urlopen("http://169.254.169.254/latest/meta-data/", timeout=5)
    raise AssertionError("metadata must be denied")
except urllib.error.HTTPError as e:
    assert e.code == 403, e.code
try:
    urllib.request.urlopen("http://blocked.example.com/secret", timeout=5)
    raise AssertionError("denied host must be blocked")
except urllib.error.HTTPError as e:
    assert e.code == 403, e.code
print("BRIDGE_E2E_VERIFIED")
PY
`
	res, err := drv.ExecComposableSlot(ctx, slotID, ResourceKindComposableSlot, instance.ExecRequest{
		Command:        script,
		Cwd:            "/tmp",
		TimeoutSeconds: 15,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "BRIDGE_E2E_VERIFIED") {
		t.Fatalf("container egress bridge exec failed: err=%v exit=%d stdout=%q stderr=%q", err, res.ExitCode, res.Stdout, res.Stderr)
	}
}
