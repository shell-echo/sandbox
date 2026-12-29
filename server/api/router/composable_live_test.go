package router

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/gin-gonic/gin"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/live"
	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/warmpool"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
)

type routerFakePTY struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func newRouterFakePTY() *routerFakePTY {
	r, w := io.Pipe()
	go func() {
		_, _ = w.Write([]byte("ready$ "))
	}()
	return &routerFakePTY{r: r, w: w}
}

func (p *routerFakePTY) Read(b []byte) (int, error)               { return p.r.Read(b) }
func (p *routerFakePTY) Write(b []byte) (int, error)              { return p.w.Write(append([]byte("OK:"), b...)) }
func (p *routerFakePTY) Resize(context.Context, uint, uint) error { return nil }
func (p *routerFakePTY) Close() error {
	_ = p.w.Close()
	return p.r.Close()
}

type routerFakePTYOpener struct{}

func (routerFakePTYOpener) OpenSlotPTY(context.Context, string, string, composable.SlotPTYOptions) (composable.SlotPTYProcess, error) {
	return newRouterFakePTY(), nil
}

type routerLiveVerifier struct {
	mgr *composable.Manager
}

func (v *routerLiveVerifier) VerifyLiveSlot(_ context.Context, tenantID, workspaceID string, wsGen uint64, capID composable.Capability, slotID string, slotGen uint64) (live.SlotBinding, error) {
	ws, err := v.mgr.SnapshotForTenant(tenantID, workspaceID)
	if err != nil || ws.State != composable.WorkspaceReady || ws.Generation != wsGen {
		return live.SlotBinding{}, live.ErrSlotUnavailable
	}
	slot, ok := ws.Slots[capID]
	if !ok || slot.State != composable.SlotReady || slot.SlotID != slotID || slot.SlotGeneration != slotGen {
		return live.SlotBinding{}, live.ErrSlotUnavailable
	}
	spec, err := v.mgr.Registry().GetEnabled(string(capID))
	if err != nil {
		return live.SlotBinding{}, live.ErrSlotUnavailable
	}
	return live.SlotBinding{
		TenantID:            ws.TenantID,
		WorkspaceID:         ws.ID,
		WorkspaceGeneration: ws.Generation,
		Capability:          capID,
		SlotID:              slot.SlotID,
		ResourceKind:        slot.ResourceKind,
		SlotGeneration:      slot.SlotGeneration,
		WorkingDir:          spec.WorkingDirectory,
		AdapterKind:         spec.Adapter,
		SupportsControl:     spec.SupportsAccessMode(composable.AccessModeControl) && slot.AccessMode != composable.AccessModeView,
	}, nil
}

func (v *routerLiveVerifier) TouchSlotActivity(tenantID, workspaceID string, capID composable.Capability) {
	v.mgr.TouchSlotActivity(tenantID, workspaceID, capID)
}

type routerLiveAllocator struct {
	mu  sync.Mutex
	seq int
}

func (a *routerLiveAllocator) Claim(_ context.Context, profile string, _ warmpool.TenantBinding) (warmpool.ClaimedSlot, error) {
	a.mu.Lock()
	a.seq++
	id := "slot-live-" + profile + "-" + string(rune('0'+a.seq))
	a.mu.Unlock()
	return warmpool.ClaimedSlot{ID: id, Profile: profile}, nil
}

func (a *routerLiveAllocator) Destroy(context.Context, string) error { return nil }

func TestComposableLiveRoutes_AuthzIDORGenerationLeaseAndDetachRevocation(t *testing.T) {
	reg, err := composable.Compile(composable.CompileInput{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	verifier := &routerLiveVerifier{}
	liveSrv, err := live.NewServer(live.ServerConfig{
		Host:            "127.0.0.1",
		Port:            0,
		TicketTTL:       60 * time.Second,
		ControlLeaseTTL: 30 * time.Second,
		Verifier:        verifier,
		PTYOpener:       routerFakePTYOpener{},
	})
	if err != nil {
		t.Fatalf("live.NewServer: %v", err)
	}
	if _, err := liveSrv.StartAsync(); err != nil {
		t.Fatalf("liveSrv.StartAsync: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = liveSrv.Stop(ctx)
	})

	mgr, err := composable.NewManager(&routerLiveAllocator{},
		composable.WithRegistry(reg),
		composable.WithSlotPTYOpener(routerFakePTYOpener{}),
		composable.WithLiveFeatureFlags(composable.LiveFeatureFlags{TerminalStream: true}),
		composable.WithOnSlotRevoke(liveSrv.RevokeSlot),
		composable.WithSlotActivityProbe(liveSrv.HasActiveSlot),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	verifier.mgr = mgr

	ws, err := mgr.CreateWorkspace(context.Background(), composable.WorkspaceSpec{
		ID:           "ws-live-1",
		OwnerSubject: "alice",
		TenantID:     "tenant-a",
		Capabilities: []composable.Capability{composable.CapabilityCoding},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	codingSlot := ws.Slots[composable.CapabilityCoding]

	creds := map[string]middleware.Principal{
		"tok-alice": {
			Subject:  "alice",
			TenantID: "tenant-a",
			Scopes: map[string]bool{
				middleware.ScopeComposableRd:  true,
				middleware.ScopeComposableRW:  true,
				middleware.ScopeComposableGrt: true,
			},
		},
		"tok-viewer": {
			Subject:  "viewer-a",
			TenantID: "tenant-a",
			Scopes: map[string]bool{
				middleware.ScopeComposableRd:      true,
				middleware.ScopeComposableGrtView: true,
			},
		},
		"tok-tenant-b": {
			Subject:  "mallory",
			TenantID: "tenant-b",
			Scopes: map[string]bool{
				middleware.ScopeComposableRd:  true,
				middleware.ScopeComposableRW:  true,
				middleware.ScopeComposableGrt: true,
			},
		},
	}

	gin.SetMode(gin.TestMode)
	engine := gonic.New()
	engine.Use(func(c *gin.Context) {
		tok := c.GetHeader("X-Test-Token")
		if p, ok := creds[tok]; ok {
			c.Set("sandbox.local.principal", p)
		}
		c.Next()
	})
	engine.Use(middleware.Response(false))
	InitWithComposable(engine, nil, &ComposableDeps{
		Manager: mgr,
		Live:    liveSrv,
	})

	doJSON := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("X-Test-Token", token)
		}
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. Capabilities endpoint honestly advertises terminal_stream=true, human_control=true, webrtc=false on coding.
	capRec := doJSON(http.MethodGet, "/composable/capabilities", "tok-alice", nil)
	if capRec.Code != http.StatusOK {
		t.Fatalf("GET capabilities = %d body=%s", capRec.Code, capRec.Body.String())
	}
	var capEnv struct {
		Data []capabilitySummaryDTO `json:"data"`
	}
	if err := json.Unmarshal(capRec.Body.Bytes(), &capEnv); err != nil {
		t.Fatalf("decode capabilities: %v", err)
	}
	foundCoding := false
	for _, c := range capEnv.Data {
		if c.ID == "coding" {
			foundCoding = true
			if !c.ObservationFeatures.TerminalStream || !c.ObservationFeatures.HumanControl || c.ObservationFeatures.WebRTC {
				t.Fatalf("unexpected coding observation_features: %+v", c.ObservationFeatures)
			}
		}
	}
	if !foundCoding {
		t.Fatal("coding capability missing")
	}

	// 2. View-only principal (composable:grant:view) CANNOT request access_mode=control (403)
	// and CANNOT acquire a ControlLease (403).
	if rec := doJSON(http.MethodPost, "/composable/workspaces/ws-live-1/slots/coding/connections", "tok-viewer", map[string]any{
		"expected_generation": ws.Generation,
		"access_mode":         "control",
		"protocol_profile":    live.ProtocolTerminal,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("view-only requesting control got %d, want 403 body=%s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(http.MethodPost, "/composable/workspaces/ws-live-1/slots/coding/control-leases", "tok-viewer", map[string]any{
		"expected_generation": ws.Generation,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("view-only acquiring control lease got %d, want 403", rec.Code)
	}

	// 3. Cross-tenant IDOR -> 404.
	if rec := doJSON(http.MethodPost, "/composable/workspaces/ws-live-1/slots/coding/connections", "tok-tenant-b", map[string]any{
		"expected_generation": ws.Generation,
		"access_mode":         "view",
		"protocol_profile":    live.ProtocolTerminal,
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant connection issue got %d, want 404", rec.Code)
	}

	// 4. Stale workspace generation or slot generation -> 409 Conflict.
	if rec := doJSON(http.MethodPost, "/composable/workspaces/ws-live-1/slots/coding/connections", "tok-alice", map[string]any{
		"expected_generation": ws.Generation + 99,
		"access_mode":         "view",
		"protocol_profile":    live.ProtocolTerminal,
	}); rec.Code != http.StatusConflict {
		t.Fatalf("stale workspace generation got %d, want 409", rec.Code)
	}
	if rec := doJSON(http.MethodPost, "/composable/workspaces/ws-live-1/slots/coding/connections", "tok-alice", map[string]any{
		"expected_generation":      ws.Generation,
		"expected_slot_generation": codingSlot.SlotGeneration + 5,
		"access_mode":              "view",
		"protocol_profile":         live.ProtocolTerminal,
	}); rec.Code != http.StatusConflict {
		t.Fatalf("stale slot generation got %d, want 409", rec.Code)
	}

	// 5. Unsupported WebRTC protocol returns 422.
	if rec := doJSON(http.MethodPost, "/composable/workspaces/ws-live-1/slots/coding/connections", "tok-alice", map[string]any{
		"expected_generation": ws.Generation,
		"access_mode":         "view",
		"protocol_profile":    live.ProtocolDesktop,
	}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsupported protocol_profile got %d, want 422 body=%s", rec.Code, rec.Body.String())
	}

	// 6. Alice issues control connection, connects live WS, view-only caller cannot revoke Alice's control conn (403).
	connRec := doJSON(http.MethodPost, "/composable/workspaces/ws-live-1/slots/coding/connections", "tok-alice", map[string]any{
		"expected_generation": ws.Generation,
		"access_mode":         "control",
		"protocol_profile":    live.ProtocolTerminal,
		"expires_in_seconds":  60,
	})
	if connRec.Code != http.StatusOK {
		t.Fatalf("issue control connection got %d body=%s", connRec.Code, connRec.Body.String())
	}
	if connRec.Header().Get("Cache-Control") != "no-store, private" {
		t.Fatalf("expected Cache-Control: no-store, private, got %q", connRec.Header().Get("Cache-Control"))
	}
	var connEnv struct {
		Data live.IssuedConnection `json:"data"`
	}
	if err := json.Unmarshal(connRec.Body.Bytes(), &connEnv); err != nil {
		t.Fatalf("decode issued connection: %v", err)
	}
	issued := connEnv.Data
	if issued.ConnectionID == "" || issued.ConnectionTicket == "" || issued.GatewayURI == "" || issued.ControlLeaseID == "" || issued.ControlFence != 1 {
		t.Fatalf("incomplete issued connection: %+v", issued)
	}

	if rec := doJSON(http.MethodDelete, "/composable/connections/"+issued.ConnectionID, "tok-viewer", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("view-only revoking control connection got %d, want 403", rec.Code)
	}
	if rec := doJSON(http.MethodDelete, "/composable/connections/"+issued.ConnectionID, "tok-tenant-b", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant revoking connection got %d, want 404", rec.Code)
	}

	// Renew ControlLease succeeds for Alice and fails for tenant-b.
	if rec := doJSON(http.MethodPost, "/composable/control-leases/"+issued.ControlLeaseID+"/renew", "tok-alice", map[string]any{"ttl_seconds": 30}); rec.Code != http.StatusOK {
		t.Fatalf("renew lease got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(http.MethodPost, "/composable/control-leases/"+issued.ControlLeaseID+"/renew", "tok-tenant-b", map[string]any{"ttl_seconds": 30}); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant renew got %d, want 404", rec.Code)
	}

	// Connect real WebSocket using exact SandboxViewer subprotocol convention.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(ctx, issued.GatewayURI, &websocket.DialOptions{
		Subprotocols: []string{live.ProtocolTerminal, live.TicketSubprotocolPrefix + issued.ConnectionTicket},
	})
	if err != nil {
		t.Fatalf("dial live terminal: %v", err)
	}
	defer func() { _ = wsConn.CloseNow() }()
	_, banner, err := wsConn.Read(ctx)
	if err != nil || string(banner) != "ready$ " {
		t.Fatalf("banner read = %q err=%v", string(banner), err)
	}

	// Detach slot -> Manager invokes onSlotRevoke -> live WebSocket MUST close with 1008 immediately!
	detachRec := doJSON(http.MethodDelete, "/composable/workspaces/ws-live-1/slots/coding", "tok-alice", nil)
	if detachRec.Code != http.StatusOK {
		t.Fatalf("detach slot got %d body=%s", detachRec.Code, detachRec.Body.String())
	}
	_, _, closeErr := wsConn.Read(ctx)
	if websocket.CloseStatus(closeErr) != websocket.StatusPolicyViolation {
		t.Fatalf("expected WS 1008 on slot detach, got %v (status=%v)", closeErr, websocket.CloseStatus(closeErr))
	}
}

func TestComposableNetworkPolicyRef_PredefinedAllowlistAndRejectDynamicDomains(t *testing.T) {
	reg, err := composable.Compile(composable.CompileInput{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	policies := []composable.NetworkPolicySummary{
		{
			Ref:            "dev-approved-web",
			Mode:           "allowlist",
			AllowedHosts:   []string{"docs.python.org", "pypi.org"},
			AllowedPorts:   []int{443},
			AllowRedirects: false,
		},
		{
			Ref:            "public-research",
			Mode:           "public_web",
			DeniedHosts:    []string{"internal.example.com", "*.restricted.example.org"},
			AllowedPorts:   []int{80, 443},
			AllowRedirects: true,
		},
	}
	egressEvents := composable.NewEgressEventStore()
	mgr, err := composable.NewManager(&routerLiveAllocator{},
		composable.WithRegistry(reg),
		composable.WithNetworkPolicies(policies, true),
		composable.WithEgressEvents(egressEvents),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	gin.SetMode(gin.TestMode)
	engine := gonic.New()
	engine.Use(func(c *gin.Context) {
		c.Set("sandbox.local.principal", middleware.Principal{
			Subject:  "alice",
			TenantID: "tenant-a",
			Scopes: map[string]bool{
				middleware.ScopeComposableRd: true,
				middleware.ScopeComposableRW: true,
			},
		})
		c.Next()
	})
	engine.Use(middleware.Response(false))
	InitWithComposable(engine, nil, &ComposableDeps{Manager: mgr})

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. Discovery lists operator-preconfigured policies with mode and denied_hosts preserved.
	listRec := doJSON(http.MethodGet, "/composable/network-policies", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /composable/network-policies = %d body=%s", listRec.Code, listRec.Body.String())
	}
	var listEnv struct {
		Data []composable.NetworkPolicySummary `json:"data"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listEnv); err != nil {
		t.Fatalf("decode network policies: %v body=%s", err, listRec.Body.String())
	}
	if len(listEnv.Data) != 2 {
		t.Fatalf("expected 2 network policies, got %d: %+v", len(listEnv.Data), listEnv.Data)
	}
	byRef := make(map[string]composable.NetworkPolicySummary, len(listEnv.Data))
	for _, p := range listEnv.Data {
		byRef[p.Ref] = p
	}
	allowPol, ok := byRef["dev-approved-web"]
	if !ok || allowPol.Mode != "allowlist" || !slices.Equal(allowPol.AllowedHosts, []string{"docs.python.org", "pypi.org"}) || !slices.Equal(allowPol.AllowedPorts, []int{443}) || allowPol.AllowRedirects {
		t.Fatalf("unexpected allowlist policy summary: %+v", allowPol)
	}
	pubPol, ok := byRef["public-research"]
	if !ok || pubPol.Mode != "public_web" || !slices.Equal(pubPol.DeniedHosts, []string{"internal.example.com", "*.restricted.example.org"}) || len(pubPol.AllowedHosts) != 0 || !slices.Equal(pubPol.AllowedPorts, []int{80, 443}) || !pubPol.AllowRedirects {
		t.Fatalf("unexpected public_web policy summary: %+v", pubPol)
	}

	// 2. Request attempting to supply arbitrary dynamic allowed_hosts MUST fail with 400!
	if rec := doJSON(http.MethodPost, "/composable/workspaces", map[string]any{
		"id":            "ws-dyn",
		"capabilities":  []string{"coding"},
		"allowed_hosts": []string{"evil.example.com"},
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("dynamic allowed_hosts in request got %d, want 400", rec.Code)
	}

	// 3. Unknown network_policy_ref fails closed with 400.
	if rec := doJSON(http.MethodPost, "/composable/workspaces", map[string]any{
		"id":                 "ws-unk",
		"capabilities":       []string{"coding"},
		"network_policy_ref": "unapproved-policy",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown network_policy_ref got %d, want 400", rec.Code)
	}

	// 4. Valid preconfigured network_policy_ref succeeds and persists on Workspace DTO.
	okRec := doJSON(http.MethodPost, "/composable/workspaces", map[string]any{
		"id":                 "ws-net-1",
		"capabilities":       []string{"coding"},
		"network_policy_ref": "dev-approved-web",
	})
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid network_policy_ref got %d body=%s", okRec.Code, okRec.Body.String())
	}
	var env struct {
		Data composableWorkspaceDTO `json:"data"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode workspace dto: %v", err)
	}
	if env.Data.NetworkPolicyRef != "dev-approved-web" {
		t.Fatalf("expected network_policy_ref=dev-approved-web, got %q", env.Data.NetworkPolicyRef)
	}

	// 5. Workspace egress events endpoint returns tenant-scoped sanitized audit trail and rejects invalid limits.
	_ = egressEvents.Emit(context.Background(), egresscore.AuditEvent{
		TenantID:    "tenant-a",
		WorkspaceID: "ws-net-1",
		PolicyRef:   "dev-approved-web",
		Proto:       "tls",
		Host:        "blocked.example.com",
		Port:        443,
		Decision:    egresscore.DecisionDeny,
		Reason:      "policy_host_or_port_denied",
	})
	_ = egressEvents.Emit(context.Background(), egresscore.AuditEvent{
		TenantID:    "tenant-other",
		WorkspaceID: "ws-net-1",
		PolicyRef:   "dev-approved-web",
		Proto:       "tls",
		Host:        "other-tenant.example.com",
		Port:        443,
		Decision:    egresscore.DecisionDeny,
		Reason:      "other_tenant",
	})
	evRec := doJSON(http.MethodGet, "/composable/workspaces/ws-net-1/egress/events?limit=10", nil)
	if evRec.Code != http.StatusOK {
		t.Fatalf("GET /composable/workspaces/ws-net-1/egress/events = %d body=%s", evRec.Code, evRec.Body.String())
	}
	var evEnv struct {
		Data composable.WorkspaceEgressEvents `json:"data"`
	}
	if err := json.Unmarshal(evRec.Body.Bytes(), &evEnv); err != nil {
		t.Fatalf("decode egress events: %v", err)
	}
	if len(evEnv.Data.Events) != 1 || evEnv.Data.Events[0].Host != "blocked.example.com" || evEnv.Data.Events[0].Decision != egresscore.DecisionDeny {
		t.Fatalf("unexpected workspace egress events: %+v", evEnv.Data)
	}
	if badLimit := doJSON(http.MethodGet, "/composable/workspaces/ws-net-1/egress/events?limit=999", nil); badLimit.Code != http.StatusBadRequest {
		t.Fatalf("oversized limit got %d, want 400", badLimit.Code)
	}
}

type routerFakeRFBOpener struct{}

func (routerFakeRFBOpener) OpenSlotRFB(_ context.Context, _, _ string, _ composable.SlotRFBOptions) (composable.SlotRFBStream, error) {
	c, s := net.Pipe()
	go func() {
		defer func() { _ = s.Close() }()
		_, _ = s.Write([]byte("RFB 003.008\n"))
		var ver [12]byte
		if _, err := io.ReadFull(s, ver[:]); err != nil {
			return
		}
		_, _ = s.Write([]byte{1, 1})
		var sec [1]byte
		if _, err := io.ReadFull(s, sec[:]); err != nil {
			return
		}
		_, _ = s.Write([]byte{0, 0, 0, 0})
		var initFlag [1]byte
		if _, err := io.ReadFull(s, initFlag[:]); err != nil {
			return
		}
		srvInit := make([]byte, 24)
		binary.BigEndian.PutUint16(srvInit[0:2], 1920)
		binary.BigEndian.PutUint16(srvInit[2:4], 1080)
		_, _ = s.Write(srvInit)
		_, _ = io.Copy(io.Discard, s)
	}()
	return c, nil
}

func TestComposableRFBLiveModeSwitchingAndDiscovery(t *testing.T) {
	enabledTrue := true
	reg, err := composable.Compile(composable.CompileInput{
		Overrides: map[string]config.CapabilityConfig{
			"desktop": {Enabled: &enabledTrue},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	store, err := composable.OpenStore(t.TempDir() + "/composable.json")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	verifier := &routerLiveVerifier{}
	liveSrv, err := live.NewServer(live.ServerConfig{
		Host:            "127.0.0.1",
		Port:            0,
		RFBEnabled:      true,
		TicketTTL:       60 * time.Second,
		ControlLeaseTTL: 30 * time.Second,
		Verifier:        verifier,
		PTYOpener:       routerFakePTYOpener{},
		RFBOpener:       routerFakeRFBOpener{},
	})
	if err != nil {
		t.Fatalf("live.NewServer: %v", err)
	}
	if _, err := liveSrv.StartAsync(); err != nil {
		t.Fatalf("StartAsync: %v", err)
	}
	defer func() { _ = liveSrv.Shutdown(context.Background()) }()

	mgr, err := composable.NewManager(&routerLiveAllocator{},
		composable.WithRegistry(reg),
		composable.WithStore(store),
		composable.WithSlotPTYOpener(routerFakePTYOpener{}),
		composable.WithSlotRFBOpener(routerFakeRFBOpener{}),
		composable.WithLiveFeatureFlags(composable.LiveFeatureFlags{
			TerminalStream: true,
			RFB:            true,
		}),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	verifier.mgr = mgr
	ws, err := mgr.CreateWorkspace(context.Background(), composable.WorkspaceSpec{
		ID:           "ws-rfb-router",
		TenantID:     "tenant-a",
		OwnerSubject: "alice",
		Capabilities: []composable.Capability{composable.CapabilityDesktop},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}

	creds := map[string]middleware.Principal{
		"tok-alice": {
			Subject:  "alice",
			TenantID: "tenant-a",
			Scopes: map[string]bool{
				middleware.ScopeComposableRd:  true,
				middleware.ScopeComposableRW:  true,
				middleware.ScopeComposableGrt: true,
			},
		},
		"tok-viewer": {
			Subject:  "viewer",
			TenantID: "tenant-a",
			Scopes: map[string]bool{
				middleware.ScopeComposableRd:      true,
				middleware.ScopeComposableGrtView: true,
			},
		},
		"tok-tenant-b": {
			Subject:  "mallory",
			TenantID: "tenant-b",
			Scopes: map[string]bool{
				middleware.ScopeComposableRd:  true,
				middleware.ScopeComposableGrt: true,
			},
		},
	}

	gin.SetMode(gin.TestMode)
	engine := gonic.New()
	engine.Use(func(c *gin.Context) {
		if p, ok := creds[c.GetHeader("X-Test-Token")]; ok {
			c.Set("sandbox.local.principal", p)
		}
		c.Next()
	})
	engine.Use(middleware.Response(false))
	InitWithComposable(engine, nil, &ComposableDeps{Manager: mgr, Live: liveSrv})

	doJSON := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-Token", token)
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. Capabilities endpoint advertises rfb=true and live_protocols=["product-rfb.v1", "product-terminal.v1"] for desktop.
	capRec := doJSON(http.MethodGet, "/composable/capabilities", "tok-alice", nil)
	if capRec.Code != http.StatusOK {
		t.Fatalf("GET capabilities = %d body=%s", capRec.Code, capRec.Body.String())
	}
	var capEnv struct {
		Data []capabilitySummaryDTO `json:"data"`
	}
	if err := json.Unmarshal(capRec.Body.Bytes(), &capEnv); err != nil {
		t.Fatalf("decode capabilities: %v", err)
	}
	foundDesktop := false
	for _, c := range capEnv.Data {
		if c.ID == "desktop" {
			foundDesktop = true
			if !c.ObservationFeatures.RFB || !c.ObservationFeatures.HumanControl {
				t.Fatalf("desktop observation_features missing RFB/HumanControl: %+v", c.ObservationFeatures)
			}
			wantProtos := []string{"product-rfb.v1", "product-terminal.v1"}
			if !slices.Equal(c.ObservationFeatures.LiveProtocols, wantProtos) {
				t.Fatalf("desktop live_protocols = %v, want %v", c.ObservationFeatures.LiveProtocols, wantProtos)
			}
		}
	}
	if !foundDesktop {
		t.Fatal("desktop capability missing")
	}

	// 2. Issue RFB view connection and dial live WebSocket.
	connRec := doJSON(http.MethodPost, "/composable/workspaces/ws-rfb-router/slots/desktop/connections", "tok-alice", map[string]any{
		"expected_generation": ws.Generation,
		"access_mode":         "view",
		"protocol_profile":    live.ProtocolRFB,
	})
	if connRec.Code != http.StatusOK {
		t.Fatalf("issue RFB connection = %d body=%s", connRec.Code, connRec.Body.String())
	}
	var connEnv struct {
		Data live.IssuedConnection `json:"data"`
	}
	if err := json.Unmarshal(connRec.Body.Bytes(), &connEnv); err != nil {
		t.Fatalf("decode connection: %v", err)
	}
	if !strings.HasSuffix(connEnv.Data.GatewayURI, "/live/rfb") {
		t.Fatalf("unexpected gateway_uri %q", connEnv.Data.GatewayURI)
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(dialCtx, connEnv.Data.GatewayURI, &websocket.DialOptions{
		Subprotocols: []string{live.ProtocolRFB, live.TicketSubprotocolPrefix + connEnv.Data.ConnectionTicket},
	})
	if err != nil {
		t.Fatalf("dial RFB WS: %v", err)
	}
	defer func() { _ = wsConn.CloseNow() }()

	// Wait briefly for server registration before hitting mode endpoint.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if liveSrv.Authority().IsConnectionActive(connEnv.Data.ConnectionID) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 3. View-only principal CANNOT escalate via POST /composable/connections/:id/mode (403).
	if rec := doJSON(http.MethodPost, "/composable/connections/"+connEnv.Data.ConnectionID+"/mode", "tok-viewer", map[string]any{
		"access_mode": "control",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("view-only mode upgrade got %d, want 403", rec.Code)
	}
	// Cross-tenant CANNOT touch connection mode (404).
	if rec := doJSON(http.MethodPost, "/composable/connections/"+connEnv.Data.ConnectionID+"/mode", "tok-tenant-b", map[string]any{
		"access_mode": "control",
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant mode upgrade got %d, want 404", rec.Code)
	}

	// 4. Owner Alice seamlessly upgrades view -> control and downgrades control -> view via HTTP!
	upRec := doJSON(http.MethodPost, "/composable/connections/"+connEnv.Data.ConnectionID+"/mode", "tok-alice", map[string]any{
		"access_mode": "control",
	})
	if upRec.Code != http.StatusOK {
		t.Fatalf("owner mode upgrade got %d body=%s", upRec.Code, upRec.Body.String())
	}
	downRec := doJSON(http.MethodPost, "/composable/connections/"+connEnv.Data.ConnectionID+"/mode", "tok-alice", map[string]any{
		"access_mode":   "view",
		"release_lease": true,
	})
	if downRec.Code != http.StatusOK {
		t.Fatalf("owner mode downgrade got %d body=%s", downRec.Code, downRec.Body.String())
	}
}
