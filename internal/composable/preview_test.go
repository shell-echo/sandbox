package composable

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/storage/workspace"
	"github.com/shell-echo/sandbox/storage/workspace/dockervolume"
)

func TestPreviewBrokerHTTPAndDualEndInstantRevocation(t *testing.T) {
	// Spin up an upstream dev server simulating coding's 127.0.0.1:3000.
	var receivedHost atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHost.Store(r.Host)
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				_, _ = io.WriteString(w, "data: hello\n\n")
				fl.Flush()
			}
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "dev-server-ok")
	}))
	defer upstream.Close()

	var idleCalled atomic.Int32
	broker, err := NewPreviewBroker(PreviewBrokerConfig{
		DialTarget: func(ctx context.Context, _ PreviewGrant) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upstream.Listener.Addr().String())
		},
		OnTargetIdle: func(slotID string, slotGen uint64) {
			if slotID == "slot-coding-1" && slotGen == 2 {
				idleCalled.Add(1)
			}
		},
		MaxBytesPerGrant: 1 << 20,
	})
	if err != nil {
		t.Fatalf("NewPreviewBroker: %v", err)
	}
	defer broker.Close()

	// Reserved ports MUST fail closed.
	for _, port := range []int{80, 443, 5900, 5950, 5999, 8443, 8444, 9222, 9223, 18080, 70000} {
		if _, err := broker.IssueGrant(PreviewGrant{
			TenantID: "t1", WorkspaceID: "ws1", WorkspaceGeneration: 1,
			SourceSlotID: "slot-browser-1", SourceSlotGen: 1,
			TargetSlotID: "slot-coding-1", TargetSlotGen: 2,
			TargetPort: port, Protocol: PreviewProtocolHTTP,
		}, 5*time.Minute); !errors.Is(err, ErrPreviewPortForbidden) {
			t.Fatalf("port %d: expected ErrPreviewPortForbidden, got %v", port, err)
		}
	}

	// Valid HTTP grant mints non-localhost synthetic preview host.
	grant, err := broker.IssueGrant(PreviewGrant{
		TenantID: "t1", WorkspaceID: "ws1", WorkspaceGeneration: 1,
		SourceSlotID: "slot-browser-1", SourceSlotGen: 1,
		TargetSlotID: "slot-coding-1", TargetSlotGen: 2,
		TargetPort: 3000, Protocol: PreviewProtocolHTTP, PolicyRevision: 5,
	}, 5*time.Minute)
	if err != nil {
		t.Fatalf("IssueGrant: %v", err)
	}
	if !ValidatePreviewHost(grant.PreviewHost) || strings.HasSuffix(grant.PreviewHost, ".localhost") {
		t.Fatalf("invalid synthetic preview host: %q", grant.PreviewHost)
	}

	srv := httptest.NewServer(broker)
	defer srv.Close()

	// 1. *.localhost host MUST be rejected (RFC 6761 anti-bypass).
	reqBadHost, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	reqBadHost.Host = "p3000-12345678.localhost"
	respBad, err := http.DefaultClient.Do(reqBadHost)
	if err != nil {
		t.Fatalf("bad host request: %v", err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("*.localhost status = %d, want 403", respBad.StatusCode)
	}

	// 2. Cross-origin DNS-rebinding attempt MUST be rejected.
	reqCrossOrigin, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	reqCrossOrigin.Host = grant.PreviewHost
	reqCrossOrigin.Header.Set("Origin", "https://evil.example")
	respCross, err := http.DefaultClient.Do(reqCrossOrigin)
	if err != nil {
		t.Fatalf("cross origin request: %v", err)
	}
	_ = respCross.Body.Close()
	if respCross.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin status = %d, want 403", respCross.StatusCode)
	}

	// 3. Valid GET succeeds and rewrites upstream Host to localhost:3000.
	reqOK, _ := http.NewRequest(http.MethodGet, srv.URL+"/hello", nil)
	reqOK.Host = grant.PreviewHost
	reqOK.Header.Set("Origin", "http://"+grant.PreviewHost)
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatalf("valid GET: %v", err)
	}
	body, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || string(body) != "dev-server-ok" {
		t.Fatalf("unexpected GET response: %d %q", respOK.StatusCode, string(body))
	}
	if got, _ := receivedHost.Load().(string); got != "localhost:3000" {
		t.Fatalf("upstream Host = %q, want localhost:3000", got)
	}

	// 4. WebSocket upgrade rejected when AllowWebSocket == false.
	reqWSDenied, _ := http.NewRequest(http.MethodGet, srv.URL+"/hmr", nil)
	reqWSDenied.Host = grant.PreviewHost
	reqWSDenied.Header.Set("Connection", "Upgrade")
	reqWSDenied.Header.Set("Upgrade", "websocket")
	reqWSDenied.Header.Set("Origin", "http://"+grant.PreviewHost)
	respWSDenied, err := http.DefaultClient.Do(reqWSDenied)
	if err != nil {
		t.Fatalf("ws denied req: %v", err)
	}
	_ = respWSDenied.Body.Close()
	if respWSDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("ws upgrade without opt-in status = %d, want 403", respWSDenied.StatusCode)
	}

	// 5. Active streaming HTTP request is IMMEDIATELY aborted when SOURCE slot (browser) is revoked!
	reqStream, _ := http.NewRequest(http.MethodGet, srv.URL+"/stream", nil)
	reqStream.Host = grant.PreviewHost
	respStream, err := http.DefaultClient.Do(reqStream)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	br := bufio.NewReader(respStream.Body)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "hello") {
		t.Fatalf("initial stream chunk failed: %q err=%v", line, err)
	}
	streamEnded := make(chan error, 1)
	go func() {
		_, rErr := io.ReadAll(br)
		_ = respStream.Body.Close()
		streamEnded <- rErr
	}()

	if n := broker.RevokeSlot("slot-browser-1", 1); n != 1 {
		t.Fatalf("RevokeSlot(source) = %d, want 1", n)
	}
	select {
	case <-streamEnded:
	case <-time.After(2 * time.Second):
		t.Fatal("streaming preview HTTP response did not terminate promptly on source slot revocation")
	}
	if idleCalled.Load() != 1 {
		t.Fatalf("expected OnTargetIdle called once when last grant revoked, got %d", idleCalled.Load())
	}
}

func TestPreviewBrokerWebSocketRevocationOnTargetAndPolicyBump(t *testing.T) {
	// Raw TCP mock WebSocket echo upstream.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	var upWG sync.WaitGroup
	upWG.Add(1)
	go func() {
		defer upWG.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		upReq, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		sum := sha1.Sum([]byte(upReq.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")
		_, _ = io.Copy(c, br)
	}()

	broker, err := NewPreviewBroker(PreviewBrokerConfig{
		DialTarget: func(ctx context.Context, _ PreviewGrant) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewPreviewBroker: %v", err)
	}
	defer broker.Close()

	grant, err := broker.IssueGrant(PreviewGrant{
		TenantID: "t1", WorkspaceID: "ws1", WorkspaceGeneration: 1,
		SourceSlotID: "slot-browser-2", SourceSlotGen: 1,
		TargetSlotID: "slot-coding-2", TargetSlotGen: 4,
		TargetPort: 5173, Protocol: PreviewProtocolWS, PolicyRevision: 2,
	}, 5*time.Minute)
	if err != nil {
		t.Fatalf("IssueGrant WS: %v", err)
	}

	srv := httptest.NewServer(broker)
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial broker: %v", err)
	}
	defer conn.Close()

	wsKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	rawReq := "GET /ws HTTP/1.1\r\n" +
		"Host: " + grant.PreviewHost + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: " + wsKey + "\r\n" +
		"Origin: http://" + grant.PreviewHost + "\r\n\r\n"
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %v err=%v", resp, err)
	}

	// Echo payload through live tunnel.
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write ws payload: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("ws echo = %q err=%v", string(buf), err)
	}

	// Revoke TARGET slot (coding) -> live WS tunnel MUST close immediately!
	closed := make(chan error, 1)
	go func() {
		one := make([]byte, 1)
		_, rErr := br.Read(one)
		closed <- rErr
	}()
	if n := broker.RevokeSlot("slot-coding-2", 4); n != 1 {
		t.Fatalf("RevokeSlot(target) = %d, want 1", n)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("WS preview tunnel did not terminate immediately on target slot revocation")
	}

	// PolicyRevision bump revokes old grants and prevents issuing stale revisions.
	g2, err := broker.IssueGrant(PreviewGrant{
		TenantID: "t1", WorkspaceID: "ws1", WorkspaceGeneration: 1,
		SourceSlotID: "slot-b", SourceSlotGen: 1, TargetSlotID: "slot-c", TargetSlotGen: 1,
		TargetPort: 3000, Protocol: PreviewProtocolHTTP, PolicyRevision: 3,
	}, 5*time.Minute)
	if err != nil {
		t.Fatalf("IssueGrant g2: %v", err)
	}
	if n := broker.RevokeBelowPolicyRevision("t1", "ws1", 4); n != 1 {
		t.Fatalf("RevokeBelowPolicyRevision = %d, want 1", n)
	}
	if _, ok := broker.GetGrant(g2.GrantID); ok {
		t.Fatal("expected g2 revoked by policy revision bump")
	}
	if _, err := broker.IssueGrant(PreviewGrant{
		TenantID: "t1", WorkspaceID: "ws1", WorkspaceGeneration: 1,
		SourceSlotID: "slot-b", SourceSlotGen: 1, TargetSlotID: "slot-c", TargetSlotGen: 1,
		TargetPort: 3000, Protocol: PreviewProtocolHTTP, PolicyRevision: 3,
	}, 5*time.Minute); !errors.Is(err, ErrPreviewDenied) {
		t.Fatalf("expected ErrPreviewDenied for stale policy revision, got %v", err)
	}
}

func TestManagerIssuePreviewGrantEnforcesControlModeAndDetachRevocation(t *testing.T) {
	reg, err := Compile(CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			PresetCoding:  {Enabled: boolPtr(true)},
			PresetBrowser: {Enabled: boolPtr(true)},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	wsReg, _ := workspace.OpenRegistry("")
	wsMgr, err := workspace.NewManager("default", dockervolume.New(), wsReg)
	if err != nil {
		t.Fatalf("workspace.NewManager: %v", err)
	}
	direct := newFakeDirectDriver()
	alloc, err := NewDualSlotAllocator(DualSlotAllocatorConfig{
		Registry:       reg,
		DirectDriver:   direct,
		SessionMembers: wsMgr,
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}
	broker, err := NewPreviewBroker(PreviewBrokerConfig{
		DialTarget: func(context.Context, PreviewGrant) (net.Conn, error) {
			return nil, errors.New("unused")
		},
	})
	if err != nil {
		t.Fatalf("NewPreviewBroker: %v", err)
	}
	defer broker.Close()

	store, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	mgr, err := NewManager(nil,
		WithRegistry(reg),
		WithStore(store),
		WithRichAllocator(alloc),
		WithRuntimeReconciler(alloc),
		WithSessionHook(&allocatorTestSessionHook{mgr: wsMgr}),
		WithPreviewBroker(broker),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	ws, err := mgr.CreateWorkspace(ctx, WorkspaceSpec{
		ID:           "ws-preview",
		TenantID:     "tenant-a",
		OwnerSubject: "alice",
		Capabilities: []Capability{PresetCoding, PresetBrowser},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	// View-only caller MUST be rejected from minting PreviewGrant.
	if _, err := mgr.IssuePreviewGrantForTenant(ctx, "tenant-a", ws.ID, IssuePreviewGrantRequest{
		SourceCapability: PresetBrowser,
		TargetCapability: PresetCoding,
		TargetPort:       3000,
		CallerAccessMode: AccessModeView,
	}); !errors.Is(err, ErrPreviewDenied) {
		t.Fatalf("expected ErrPreviewDenied for view caller, got %v", err)
	}

	// Control caller mints grant cleanly.
	grant, err := mgr.IssuePreviewGrantForTenant(ctx, "tenant-a", ws.ID, IssuePreviewGrantRequest{
		SourceCapability: PresetBrowser,
		TargetCapability: PresetCoding,
		TargetPort:       3000,
		Protocol:         PreviewProtocolHTTP,
		CallerAccessMode: AccessModeControl,
	})
	if err != nil {
		t.Fatalf("IssuePreviewGrantForTenant: %v", err)
	}
	if _, ok := broker.GetGrant(grant.GrantID); !ok {
		t.Fatal("expected grant active in PreviewBroker")
	}

	// Detaching browser slot automatically revokes its PreviewGrant!
	if err := mgr.DetachSlotForTenant(ctx, "tenant-a", ws.ID, ws.Generation, PresetBrowser); err != nil {
		t.Fatalf("DetachSlotForTenant(browser): %v", err)
	}
	if _, ok := broker.GetGrant(grant.GrantID); ok {
		t.Fatal("expected PreviewGrant automatically revoked when source slot detached")
	}
}

func TestPreviewBrokerHardeningActiveExpiryCrossSiteAndTenantFailClosed(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	var clkMu sync.Mutex
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	var idleCalled atomic.Int32
	broker, err := NewPreviewBroker(PreviewBrokerConfig{
		Clock: clock,
		DialTarget: func(ctx context.Context, _ PreviewGrant) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upstream.Listener.Addr().String())
		},
		OnTargetIdle: func(slotID string, slotGen uint64) {
			idleCalled.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewPreviewBroker: %v", err)
	}
	defer broker.Close()

	grant, err := broker.IssueGrant(PreviewGrant{
		TenantID: "t1", WorkspaceID: "ws1", WorkspaceGeneration: 1,
		SourceSlotID: "src-1", SourceSlotGen: 1,
		TargetSlotID: "dst-1", TargetSlotGen: 1,
		TargetPort: 3000, Protocol: PreviewProtocolHTTP,
	}, 10*time.Second)
	if err != nil {
		t.Fatalf("IssueGrant: %v", err)
	}
	if !broker.HasActiveSlot("dst-1", 1) || !broker.HasActiveSlot("src-1", 1) {
		t.Fatal("expected HasActiveSlot true for both source and target slots while grant active")
	}

	// Empty tenantID MUST fail closed on RevokeGrantForTenant.
	if err := broker.RevokeGrantForTenant("", grant.GrantID); !errors.Is(err, ErrPreviewNotFound) {
		t.Fatalf("RevokeGrantForTenant with empty tenantID must fail closed, got %v", err)
	}
	if _, ok := broker.GetGrant(grant.GrantID); !ok {
		t.Fatal("grant must remain active after empty-tenant revoke attempt")
	}

	srv := httptest.NewServer(broker)
	defer srv.Close()

	// Sec-Fetch-Site: cross-site MUST be blocked.
	reqCrossSite, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	reqCrossSite.Host = grant.PreviewHost
	reqCrossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	respCrossSite, err := http.DefaultClient.Do(reqCrossSite)
	if err != nil {
		t.Fatalf("cross-site req: %v", err)
	}
	_ = respCrossSite.Body.Close()
	if respCrossSite.StatusCode != http.StatusForbidden {
		t.Fatalf("Sec-Fetch-Site cross-site status = %d, want 403", respCrossSite.StatusCode)
	}

	// Valid request strips upstream Access-Control-Allow-* headers.
	reqOK, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	reqOK.Host = grant.PreviewHost
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatalf("valid req: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected Access-Control-Allow-Origin stripped, got %q", respOK.Header.Get("Access-Control-Allow-Origin"))
	}

	// Advancing past TTL + SweepExpired evicts grant, fires OnTargetIdle once, and clears HasActiveSlot.
	advance(11 * time.Second)
	if swept := broker.SweepExpired(); swept != 1 {
		t.Fatalf("SweepExpired = %d, want 1", swept)
	}
	if idleCalled.Load() != 1 || broker.HasActiveSlot("dst-1", 1) {
		t.Fatalf("expected idleCalled=1 and HasActiveSlot=false, got idleCalled=%d active=%v", idleCalled.Load(), broker.HasActiveSlot("dst-1", 1))
	}
}
