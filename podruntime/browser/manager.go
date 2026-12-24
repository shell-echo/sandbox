// Package browser implements a general-purpose, on-demand single-flight browser
// process supervisor and strictly scoped local CDP proxy.
//
// Design properties:
//   - Lazy startup with single-flight coalescing using a manager-owned launch
//     context so cancelling one caller does not abort startup for other callers.
//   - Crash resilience without business replay + optional idle shutdown.
//   - Strict route confinement: CDPProxyHandler serves ONLY /cdp/* routes with
//     Origin DNS-rebinding defense and HTTP method allowlisting.
package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"path"
	"strings"
	"sync"
	"time"
)

var (
	ErrBrowserStartFailed = errors.New("browser subprocess failed to become ready")
	ErrBrowserStopped     = errors.New("browser manager is closed")
)

// Launcher abstracts launching and probing a browser subprocess for testability.
type Launcher interface {
	Start(ctx context.Context) (Process, string, error)
}

// Process represents a running browser child process.
type Process interface {
	Wait() error
	Kill() error
}

// ExecLauncher launches a real headless browser subprocess and verifies that
// its /json/version endpoint returns a valid CDP JSON descriptor containing
// webSocketDebuggerUrl.
type ExecLauncher struct {
	Binary       string
	Args         []string
	EndpointURL  string // e.g. http://127.0.0.1:9222
	ReadyTimeout time.Duration
}

type execProcess struct {
	cmd *exec.Cmd
}

func (p *execProcess) Wait() error { return p.cmd.Wait() }
func (p *execProcess) Kill() error {
	if p.cmd.Process != nil {
		return p.cmd.Process.Kill()
	}
	return nil
}

func (l *ExecLauncher) Start(ctx context.Context) (Process, string, error) {
	if l.Binary == "" || l.EndpointURL == "" {
		return nil, "", errors.New("browser binary and endpoint URL are required")
	}
	timeout := l.ReadyTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	cmd := exec.Command(l.Binary, l.Args...)
	if err := cmd.Start(); err != nil {
		return nil, "", fmt.Errorf("start browser: %w", err)
	}
	proc := &execProcess{cmd: cmd}

	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	probeURL := strings.TrimRight(l.EndpointURL, "/") + "/json/version"
	client := &http.Client{Timeout: 1 * time.Second}
	for {
		req, _ := http.NewRequestWithContext(waitCtx, http.MethodGet, probeURL, nil)
		resp, err := client.Do(req)
		if err == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && isValidCDPVersion(raw) {
				return proc, strings.TrimRight(l.EndpointURL, "/"), nil
			}
		}
		select {
		case <-waitCtx.Done():
			_ = proc.Kill()
			_ = proc.Wait()
			return nil, "", fmt.Errorf("%w: %v", ErrBrowserStartFailed, waitCtx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func isValidCDPVersion(raw []byte) bool {
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return false
	}
	ws, _ := parsed["webSocketDebuggerUrl"].(string)
	return strings.HasPrefix(ws, "ws://") || strings.HasPrefix(ws, "wss://")
}

type startAttempt struct {
	done     chan struct{}
	endpoint string
	err      error
}

// ManagerConfig configures optional Manager policies such as IdleTimeout.
type ManagerConfig struct {
	Launcher    Launcher
	IdleTimeout time.Duration // when > 0, stops browser automatically after inactivity
}

// Manager supervises an on-demand browser child process with single-flight
// startup coalescing, crash cleanup, and optional idle shutdown.
type Manager struct {
	launcher    Launcher
	idleTimeout time.Duration
	mgrCtx      context.Context
	mgrCancel   context.CancelFunc

	mu         sync.Mutex
	closed     bool
	proc       Process
	procDone   chan struct{}
	endpoint   string
	launches   int
	attempt    *startAttempt
	lastActive time.Time
	idleTimer  *time.Timer
}

func NewManager(launcher Launcher) (*Manager, error) {
	return NewManagerWithConfig(ManagerConfig{Launcher: launcher})
}

func NewManagerWithConfig(cfg ManagerConfig) (*Manager, error) {
	if cfg.Launcher == nil {
		return nil, errors.New("browser launcher is required")
	}
	mgrCtx, mgrCancel := context.WithCancel(context.Background())
	return &Manager{
		launcher:    cfg.Launcher,
		idleTimeout: cfg.IdleTimeout,
		mgrCtx:      mgrCtx,
		mgrCancel:   mgrCancel,
	}, nil
}

// EnsureRunning returns the browser's upstream CDP HTTP endpoint, starting the
// browser at most once across concurrent callers. Cancelling one caller's ctx
// stops waiting for that caller without aborting shared startup for peers.
func (m *Manager) EnsureRunning(ctx context.Context) (string, error) {
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return "", ErrBrowserStopped
		}
		if m.proc != nil && m.endpoint != "" {
			ep := m.endpoint
			m.touchLocked()
			m.mu.Unlock()
			return ep, nil
		}
		if m.attempt != nil {
			att := m.attempt
			m.mu.Unlock()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-att.done:
				if att.err != nil {
					return "", att.err
				}
				return att.endpoint, nil
			}
		}

		// We are the single-flight leader. Launch uses mgrCtx so cancelling a
		// single caller does not abort startup for other waiting callers.
		att := &startAttempt{done: make(chan struct{})}
		m.attempt = att
		m.mu.Unlock()

		go func() {
			proc, endpoint, err := m.launcher.Start(m.mgrCtx)
			m.mu.Lock()
			m.attempt = nil
			if m.closed {
				att.err = ErrBrowserStopped
				close(att.done)
				m.mu.Unlock()
				if proc != nil {
					_ = proc.Kill()
					_ = proc.Wait()
				}
				return
			}
			if err != nil {
				att.err = err
				close(att.done)
				m.mu.Unlock()
				return
			}
			doneCh := make(chan struct{})
			m.proc = proc
			m.procDone = doneCh
			m.endpoint = strings.TrimRight(endpoint, "/")
			m.launches++
			m.touchLocked()
			att.endpoint = m.endpoint
			go m.watchExit(proc, doneCh)
			close(att.done)
			m.mu.Unlock()
		}()

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-att.done:
			if att.err != nil {
				return "", att.err
			}
			return att.endpoint, nil
		}
	}
}

func (m *Manager) touchLocked() {
	m.lastActive = time.Now()
	if m.idleTimeout <= 0 || m.proc == nil {
		return
	}
	if m.idleTimer != nil {
		m.idleTimer.Stop()
	}
	targetProc := m.proc
	m.idleTimer = time.AfterFunc(m.idleTimeout, func() {
		m.mu.Lock()
		if m.proc == targetProc && !m.closed && time.Since(m.lastActive) >= m.idleTimeout {
			proc := m.proc
			m.proc = nil
			m.endpoint = ""
			m.mu.Unlock()
			if proc != nil {
				_ = proc.Kill()
			}
			return
		}
		m.mu.Unlock()
	})
}

func (m *Manager) watchExit(proc Process, doneCh chan struct{}) {
	defer close(doneCh)
	_ = proc.Wait()
	m.mu.Lock()
	if m.proc == proc {
		m.proc = nil
		m.endpoint = ""
		if m.idleTimer != nil {
			m.idleTimer.Stop()
			m.idleTimer = nil
		}
	}
	m.mu.Unlock()
}

func (m *Manager) LaunchCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.launches
}

func (m *Manager) Close() error {
	m.mgrCancel()
	m.mu.Lock()
	m.closed = true
	if m.idleTimer != nil {
		m.idleTimer.Stop()
		m.idleTimer = nil
	}
	proc := m.proc
	doneCh := m.procDone
	att := m.attempt
	m.proc = nil
	m.endpoint = ""
	m.mu.Unlock()

	if att != nil {
		<-att.done
	}
	var err error
	if proc != nil {
		err = proc.Kill()
	}
	if doneCh != nil {
		<-doneCh
	}
	return err
}

// CDPProxyHandler exposes a strictly scoped /cdp/* HTTP/WebSocket proxy that
// rewrites webSocketDebuggerUrl, rejects non-/cdp/ paths with 403, enforces an
// HTTP method allowlist, and blocks cross-origin DNS-rebinding requests.
func CDPProxyHandler(mgr *Manager, publicWSBase string) http.Handler {
	wsBase := strings.TrimRight(publicWSBase, "/")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanPath := path.Clean(r.URL.Path)
		if !strings.HasPrefix(r.URL.Path, "/cdp/") || !strings.HasPrefix(cleanPath, "/cdp/") {
			http.Error(w, "forbidden: only /cdp/* routes are permitted on this listener", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !isLoopbackOrigin(origin) {
			http.Error(w, "forbidden: non-loopback origin rejected", http.StatusForbidden)
			return
		}
		endpoint, err := mgr.EnsureRunning(r.Context())
		if err != nil {
			http.Error(w, "browser unavailable", http.StatusServiceUnavailable)
			return
		}
		subPath := strings.TrimPrefix(cleanPath, "/cdp")
		if subPath == "/json/version" || subPath == "/json/list" || subPath == "/json" {
			handleRewrittenJSON(w, r, endpoint, subPath, wsBase)
			return
		}

		target, err := url.Parse(endpoint)
		if err != nil {
			http.Error(w, "invalid browser endpoint", http.StatusBadGateway)
			return
		}
		proxy := httputil.NewSingleHostReverseProxy(target)
		origDirector := proxy.Director
		proxy.Director = func(req *http.Request) {
			origDirector(req)
			req.URL.Path = subPath
			req.Host = target.Host
		}
		proxy.ServeHTTP(w, r)
	})
}

func isLoopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func handleRewrittenJSON(w http.ResponseWriter, r *http.Request, endpoint, subPath, wsBase string) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint+subPath, nil)
	if err != nil {
		http.Error(w, "bad upstream request", http.StatusBadGateway)
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "browser endpoint unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		http.Error(w, "failed reading browser discovery response", http.StatusBadGateway)
		return
	}
	rewritten := rewriteDebuggerURLs(body, wsBase)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(rewritten)
}

func rewriteDebuggerURLs(raw []byte, wsBase string) []byte {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return raw
	}
	rewriteNode(parsed, wsBase)
	out, err := json.Marshal(parsed)
	if err != nil {
		return raw
	}
	return out
}

func rewriteNode(node any, wsBase string) {
	switch v := node.(type) {
	case map[string]any:
		if wsURL, ok := v["webSocketDebuggerUrl"].(string); ok {
			if u, err := url.Parse(wsURL); err == nil && u.Path != "" {
				v["webSocketDebuggerUrl"] = wsBase + u.Path
			}
		}
		for _, child := range v {
			rewriteNode(child, wsBase)
		}
	case []any:
		for _, item := range v {
			rewriteNode(item, wsBase)
		}
	}
}
