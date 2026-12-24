package browser

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeProcess struct {
	exitCh chan error
	once   sync.Once
}

func newFakeProcess() *fakeProcess {
	return &fakeProcess{exitCh: make(chan error, 1)}
}

func (p *fakeProcess) Wait() error {
	return <-p.exitCh
}

func (p *fakeProcess) Kill() error {
	p.crash(nil)
	return nil
}

func (p *fakeProcess) crash(err error) {
	p.once.Do(func() {
		p.exitCh <- err
	})
}

type fakeLauncher struct {
	endpoint string
	delay    time.Duration
	starts   atomic.Int32
	mu       sync.Mutex
	lastProc *fakeProcess
}

func (l *fakeLauncher) Start(ctx context.Context) (Process, string, error) {
	if l.delay > 0 {
		select {
		case <-time.After(l.delay):
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	l.starts.Add(1)
	proc := newFakeProcess()
	l.mu.Lock()
	l.lastProc = proc
	l.mu.Unlock()
	return proc, l.endpoint, nil
}

func (l *fakeLauncher) crashCurrent() {
	l.mu.Lock()
	p := l.lastProc
	l.mu.Unlock()
	if p != nil {
		p.crash(context.Canceled)
	}
}

func TestManagerSingleFlightCoalescingAndCrashRecovery(t *testing.T) {
	launcher := &fakeLauncher{
		endpoint: "http://127.0.0.1:9222",
		delay:    80 * time.Millisecond,
	}
	mgr, err := NewManager(launcher)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	// 10 concurrent callers must coalesce into exactly 1 browser launch.
	const workers = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ep, err := mgr.EnsureRunning(context.Background())
			if err != nil {
				errs <- err
				return
			}
			if ep != "http://127.0.0.1:9222" {
				errs <- context.DeadlineExceeded
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent EnsureRunning error: %v", err)
	}
	if got := launcher.starts.Load(); got != 1 || mgr.LaunchCount() != 1 {
		t.Fatalf("expected exactly 1 launch, got starts=%d LaunchCount=%d", got, mgr.LaunchCount())
	}

	// Simulate browser subprocess crash: watcher reaps it so next caller launches cleanly.
	launcher.crashCurrent()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mgr.mu.Lock()
		procNil := mgr.proc == nil
		mgr.mu.Unlock()
		if procNil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, err := mgr.EnsureRunning(context.Background()); err != nil {
		t.Fatalf("EnsureRunning after crash: %v", err)
	}
	if got := launcher.starts.Load(); got != 2 || mgr.LaunchCount() != 2 {
		t.Fatalf("expected clean relaunch (#2), got starts=%d LaunchCount=%d", got, mgr.LaunchCount())
	}
}

func TestCDPProxyHandlerRouteConfinementAndURLRewrite(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/json/version":
			_, _ = w.Write([]byte(`{"Browser":"Chrome/130","webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/abc"}`))
		case "/json/list":
			_, _ = w.Write([]byte(`[{"id":"page1","webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/page/123"}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	launcher := &fakeLauncher{endpoint: upstream.URL}
	mgr, err := NewManager(launcher)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	proxy := CDPProxyHandler(mgr, "ws://127.0.0.1:8080/cdp")

	// Non-/cdp/ and traversal paths must be rejected with 403 Forbidden.
	for _, blocked := range []string{"/", "/v1/exec", "/cdp", "/cdp/../v1/exec"} {
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, blocked, nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s: expected 403, got %d", blocked, rec.Code)
		}
	}
	if launcher.starts.Load() != 0 {
		t.Fatalf("blocked requests must not trigger browser launch")
	}

	// /cdp/json/version rewrites webSocketDebuggerUrl.
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/cdp/json/version", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /cdp/json/version: expected 200, got %d", rec.Code)
	}
	var ver map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &ver); err != nil {
		t.Fatalf("decode /cdp/json/version: %v", err)
	}
	if ver["webSocketDebuggerUrl"] != "ws://127.0.0.1:8080/cdp/devtools/browser/abc" {
		t.Fatalf("unexpected rewritten version ws url: %q", ver["webSocketDebuggerUrl"])
	}

	// /cdp/json/list rewrites array entries.
	recList := httptest.NewRecorder()
	proxy.ServeHTTP(recList, httptest.NewRequest(http.MethodGet, "/cdp/json/list", nil))
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /cdp/json/list: expected 200, got %d", recList.Code)
	}
	var list []map[string]string
	if err := json.Unmarshal(recList.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode /cdp/json/list: %v", err)
	}
	if len(list) != 1 || list[0]["webSocketDebuggerUrl"] != "ws://127.0.0.1:8080/cdp/devtools/page/123" {
		t.Fatalf("unexpected rewritten list ws url: %+v", list)
	}

	// Cross-origin DNS-rebinding attempt must be rejected with 403.
	evilReq := httptest.NewRequest(http.MethodGet, "/cdp/json/version", nil)
	evilReq.Header.Set("Origin", "https://attacker.example")
	evilRec := httptest.NewRecorder()
	proxy.ServeHTTP(evilRec, evilReq)
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin CDP request, got %d", evilRec.Code)
	}
}

func TestManagerLeaderCancelDoesNotAbortPeerAndIdleTimeoutStops(t *testing.T) {
	launcher := &fakeLauncher{
		endpoint: "http://127.0.0.1:9222",
		delay:    120 * time.Millisecond,
	}
	mgr, err := NewManagerWithConfig(ManagerConfig{
		Launcher:    launcher,
		IdleTimeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewManagerWithConfig: %v", err)
	}
	defer mgr.Close()

	// Leader cancels early while peer stays waiting -> peer must still succeed!
	leaderCtx, leaderCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer leaderCancel()
	peerDone := make(chan error, 1)
	go func() {
		time.Sleep(10 * time.Millisecond)
		_, err := mgr.EnsureRunning(context.Background())
		peerDone <- err
	}()
	if _, err := mgr.EnsureRunning(leaderCtx); err == nil {
		t.Fatalf("expected leader ctx cancellation error")
	}
	if err := <-peerDone; err != nil {
		t.Fatalf("peer caller failed when leader cancelled: %v", err)
	}

	// Wait for IdleTimeout to shut down the idle browser subprocess.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mgr.mu.Lock()
		stopped := mgr.proc == nil
		mgr.mu.Unlock()
		if stopped {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mgr.mu.Lock()
	stopped := mgr.proc == nil
	mgr.mu.Unlock()
	if !stopped {
		t.Fatalf("expected idle browser to stop after IdleTimeout")
	}
}
