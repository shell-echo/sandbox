package docker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shortTempHome(t *testing.T) string {
	t.Helper()
	// Keep temp HOME path short so macOS Unix socket sun_path (104-byte limit)
	// never rejects nested ~/.config/colima/default/docker.sock test sockets.
	dir, err := os.MkdirTemp("/tmp", "sbx-sd-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startUnixSocketListener(t *testing.T, sockPath string) net.Listener {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(sockPath), err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(unix, %s): %v", sockPath, err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func writeDockerContext(t *testing.T, homeDir, ctxName, host string) {
	t.Helper()
	dockerDir := filepath.Join(homeDir, ".docker")
	if err := os.MkdirAll(dockerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgBytes, err := json.Marshal(map[string]string{"currentContext": ctxName})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dockerDir, "config.json"), cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(ctxName))
	metaDir := filepath.Join(dockerDir, "contexts", "meta", hex.EncodeToString(sum[:]))
	if err := os.MkdirAll(metaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	metaBytes, err := json.Marshal(map[string]any{
		"Name": ctxName,
		"Endpoints": map[string]any{
			"docker": map[string]any{
				"Host": host,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(metaDir, "meta.json"), metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestResolveEffectiveDockerHostPrecedence(t *testing.T) {
	tmpHome := shortTempHome(t)
	t.Setenv("HOME", tmpHome)
	t.Setenv("DOCKER_HOST", "")

	// Start a live Colima socket AND a live active Docker context socket.
	colimaSock := filepath.Join(tmpHome, ".colima", "default", "docker.sock")
	startUnixSocketListener(t, colimaSock)

	ctxSock := filepath.Join(tmpHome, "custom-ctx.sock")
	startUnixSocketListener(t, ctxSock)
	writeDockerContext(t, tmpHome, "my-dev-ctx", "unix://"+ctxSock)

	// (1) Explicit cfgHost wins over DOCKER_HOST, context, and auto-socket.
	t.Setenv("DOCKER_HOST", "unix:///env/docker.sock")
	host, src := ResolveEffectiveDockerHost("tcp://127.0.0.1:2375", false)
	if host != "tcp://127.0.0.1:2375" || src != DockerHostSourceConfig {
		t.Fatalf("step 1 = (%q, %q), want (tcp://127.0.0.1:2375, %q)", host, src, DockerHostSourceConfig)
	}

	// (2) DOCKER_HOST wins over context and auto-socket when cfgHost is empty.
	host, src = ResolveEffectiveDockerHost("", false)
	if host != "unix:///env/docker.sock" || src != DockerHostSourceEnv {
		t.Fatalf("step 2 = (%q, %q), want (unix:///env/docker.sock, %q)", host, src, DockerHostSourceEnv)
	}

	// (3) Active Docker context wins over auto-socket probes in dev mode.
	t.Setenv("DOCKER_HOST", "")
	host, src = ResolveEffectiveDockerHost("", false)
	if host != "unix://"+ctxSock || src != DockerHostSourceDockerContext {
		t.Fatalf("step 3 = (%q, %q), want (%q, %q)", host, src, "unix://"+ctxSock, DockerHostSourceDockerContext)
	}

	// (4) If active context is "default", fall through to well-known auto_socket.
	writeDockerContext(t, tmpHome, "default", "unix://"+ctxSock)
	host, src = ResolveEffectiveDockerHost("", false)
	if host != "unix://"+colimaSock || src != DockerHostSourceAutoSocket {
		t.Fatalf("step 4 = (%q, %q), want (%q, %q)", host, src, "unix://"+colimaSock, DockerHostSourceAutoSocket)
	}
}

func TestResolveEffectiveDockerHostStaleContextFallsThroughToLiveAutoSocket(t *testing.T) {
	tmpHome := shortTempHome(t)
	t.Setenv("HOME", tmpHome)
	t.Setenv("DOCKER_HOST", "")

	// Active context points to a dead socket, while OrbStack is live.
	writeDockerContext(t, tmpHome, "desktop-linux", "unix://"+filepath.Join(tmpHome, "dead.sock"))
	orbSock := filepath.Join(tmpHome, ".orbstack", "run", "docker.sock")
	startUnixSocketListener(t, orbSock)

	host, src := ResolveEffectiveDockerHost("", false)
	if host != "unix://"+orbSock || src != DockerHostSourceAutoSocket {
		t.Fatalf("stale context + live orbstack = (%q, %q), want (%q, %q)", host, src, "unix://"+orbSock, DockerHostSourceAutoSocket)
	}
}

func TestResolveEffectiveDockerHostAllAutoSocketCandidatesAndFallback(t *testing.T) {
	candidates := []string{
		filepath.Join(".docker", "run", "docker.sock"),
		filepath.Join(".colima", "default", "docker.sock"),
		filepath.Join(".config", "colima", "default", "docker.sock"),
		filepath.Join(".orbstack", "run", "docker.sock"),
		filepath.Join(".rd", "docker.sock"),
	}

	for _, rel := range candidates {
		t.Run(rel, func(t *testing.T) {
			tmpHome := shortTempHome(t)
			t.Setenv("HOME", tmpHome)
			t.Setenv("DOCKER_HOST", "")

			sockPath := filepath.Join(tmpHome, rel)
			startUnixSocketListener(t, sockPath)

			host, src := ResolveEffectiveDockerHost("", false)
			if host != "unix://"+sockPath || src != DockerHostSourceAutoSocket {
				t.Fatalf("candidate %s = (%q, %q), want (%q, %q)", rel, host, src, "unix://"+sockPath, DockerHostSourceAutoSocket)
			}
		})
	}

	// Regular non-socket files and empty HOME must NOT match auto_socket; fall back to default.
	t.Run("ignores_non_socket_and_falls_back_to_default", func(t *testing.T) {
		tmpHome := shortTempHome(t)
		t.Setenv("HOME", tmpHome)
		t.Setenv("DOCKER_HOST", "")

		fakeFile := filepath.Join(tmpHome, ".docker", "run", "docker.sock")
		if err := os.MkdirAll(filepath.Dir(fakeFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fakeFile, []byte("not-a-socket"), 0o600); err != nil {
			t.Fatal(err)
		}

		host, src := ResolveEffectiveDockerHost("", false)
		if host != DefaultDockerSocketHost || src != DockerHostSourceDefault {
			t.Fatalf("fallback = (%q, %q), want (%q, %q)", host, src, DefaultDockerSocketHost, DockerHostSourceDefault)
		}
	})
}

func TestResolveEffectiveDockerHostFailClosedInProduction(t *testing.T) {
	tmpHome := shortTempHome(t)
	t.Setenv("HOME", tmpHome)
	t.Setenv("DOCKER_HOST", "")

	// Populate BOTH an active Docker context AND a live auto-socket in $HOME.
	ctxSock := filepath.Join(tmpHome, "prod-bypass-ctx.sock")
	startUnixSocketListener(t, ctxSock)
	writeDockerContext(t, tmpHome, "colima", "unix://"+ctxSock)

	colimaSock := filepath.Join(tmpHome, ".colima", "default", "docker.sock")
	startUnixSocketListener(t, colimaSock)

	// In productionMode=true, steps (3) and (4) MUST be completely skipped.
	host, src := ResolveEffectiveDockerHost("", true)
	if host != DefaultDockerSocketHost || src != DockerHostSourceDefault {
		t.Fatalf("production mode leaked dev socket: got (%q, %q), want (%q, %q)",
			host, src, DefaultDockerSocketHost, DockerHostSourceDefault)
	}

	// Production mode still honors explicit config and DOCKER_HOST.
	t.Setenv("DOCKER_HOST", "tcp://10.0.0.10:2376")
	host, src = ResolveEffectiveDockerHost("", true)
	if host != "tcp://10.0.0.10:2376" || src != DockerHostSourceEnv {
		t.Fatalf("production env = (%q, %q), want (tcp://10.0.0.10:2376, env)", host, src)
	}
	host, src = ResolveEffectiveDockerHost("ssh://ops@docker.internal", true)
	if host != "ssh://ops@docker.internal" || src != DockerHostSourceConfig {
		t.Fatalf("production config = (%q, %q), want (ssh://ops@docker.internal, config)", host, src)
	}
}

func TestNewAutoDetectsDevSocketAndSanitizesHomePathErrors(t *testing.T) {
	tmpHome := shortTempHome(t)
	t.Setenv("HOME", tmpHome)
	t.Setenv("DOCKER_HOST", "")

	// Serve a real Docker Engine HTTP mock over a real Unix socket at ~/.colima/default/docker.sock.
	colimaSock := filepath.Join(tmpHome, ".colima", "default", "docker.sock")
	if err := os.MkdirAll(filepath.Dir(colimaSock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", colimaSock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_ping" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("API-Version", "1.55")
		w.Header().Set("OSType", "linux")
		w.WriteHeader(http.StatusOK)
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	opts := testOptions()
	opts.Host = ""
	drv, err := New(context.Background(), opts)
	if err != nil {
		t.Fatalf("New(auto_socket): %v", err)
	}
	defer func() { _ = drv.Close() }()
	if got := drv.DockerHostSource(); got != DockerHostSourceAutoSocket {
		t.Fatalf("DockerHostSource = %q, want %q", got, DockerHostSourceAutoSocket)
	}

	// Sanitized error check: errors from docker_context or auto_socket must NEVER
	// leak $HOME or the underlying socket path.
	rawErr := errors.New("Cannot connect to the Docker daemon at unix://" + colimaSock + ". Is the docker daemon running?")
	sanitized := sanitizeDockerConnectError("connect to docker engine", DockerHostSourceAutoSocket, rawErr)
	if strings.Contains(sanitized.Error(), tmpHome) || strings.Contains(sanitized.Error(), "colima") {
		t.Fatalf("sanitized error leaked $HOME socket path: %q", sanitized.Error())
	}
	if !strings.Contains(sanitized.Error(), DockerHostSourceAutoSocket) {
		t.Fatalf("sanitized error missing source enum: %q", sanitized.Error())
	}

	// Non-live docker_context connect error also must NOT leak $HOME path.
	srv.Close()
	writeDockerContext(t, tmpHome, "broken-ctx", "unix://"+filepath.Join(tmpHome, "secret-home-dir", "docker.sock"))
	_, err = New(context.Background(), opts)
	if err == nil {
		t.Fatal("expected connect error for dead docker_context")
	}
	if strings.Contains(err.Error(), tmpHome) || strings.Contains(err.Error(), "secret-home-dir") {
		t.Fatalf("New() error leaked $HOME context path: %q", err.Error())
	}
	if !strings.Contains(err.Error(), DockerHostSourceDockerContext) {
		t.Fatalf("New() error missing docker_context source enum: %q", err.Error())
	}
}
