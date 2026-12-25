//go:build integration && !nofleet

package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/shell-echo/sandbox/config"
	dockerdriver "github.com/shell-echo/sandbox/driver/docker"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/live"
	"github.com/shell-echo/sandbox/internal/composable/recording"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/option"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
)

func hasDockerImage(image string) bool {
	return exec.Command("docker", "image", "inspect", image).Run() == nil
}

func TestFleetConsoleRealDockerPhase2BEndToEnd(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run real Docker Fleet Phase 2B integration test")
	}
	img := strings.TrimSpace(os.Getenv("SANDBOX_FULL_TEST_IMAGE"))
	if img == "" {
		for _, candidate := range []string{"sandbox/full:local", "sandbox/full:veronica"} {
			if hasDockerImage(candidate) {
				img = candidate
				break
			}
		}
	}
	if img == "" || !hasDockerImage(img) {
		t.Skip("no local sandbox/full image present (set SANDBOX_FULL_TEST_IMAGE); skipping real Docker Fleet test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	dir := t.TempDir()
	localToken := "local-docker-fleet-it-token-0123456789"
	fleetToken := "fleet-docker-admin-it-token-9876543210"
	shaHex := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	localCreds := filepath.Join(dir, "local-auth.json")
	fleetCreds := filepath.Join(dir, "fleet-admins.json")
	auditPath := filepath.Join(dir, "fleet-audit.jsonl")
	recDir := filepath.Join(dir, "recordings")

	if err := os.WriteFile(localCreds, []byte(fmt.Sprintf(
		`{"version":1,"principals":[{"subject":"dev","tenant_id":"tenant-docker-it","token_sha256":%q,"scopes":["composable:read","composable:rw"]}]}`,
		shaHex(localToken),
	)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fleetCreds, []byte(fmt.Sprintf(
		`{"version":1,"admins":[{"subject":"ops-docker-it","role":"fleet_admin","token_sha256":%q,"scopes":["fleet:read","fleet:ops","fleet:frame","fleet:live","fleet:takeover","fleet:playback","fleet:breakglass"]}]}`,
		shaHex(fleetToken),
	)), 0o600); err != nil {
		t.Fatal(err)
	}

	drv, err := dockerdriver.New(ctx, dockerdriver.Options{
		Host:                    os.Getenv("DOCKER_HOST"),
		Image:                   img,
		Namespace:               "it-fleet-" + fmt.Sprint(time.Now().UnixNano()),
		ControllerID:            "it-fleet-ctrl",
		PullPolicy:              dockerdriver.PullNever,
		MemoryBytes:             2 << 30,
		NanoCPUs:                2_000_000_000,
		PidsLimit:               1024,
		User:                    "1000:1000",
		Command:                 []string{"/usr/local/bin/sandbox-full-entrypoint"},
		OperationTimeoutSeconds: 30,
		PullTimeoutSeconds:      60,
		StopTimeoutSeconds:      5,
	})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	// M8: Register cleanups strictly in LIFO order so workspace destruction ALWAYS
	// executes BEFORE drv.Close()!
	t.Cleanup(func() {
		if err := drv.Close(); err != nil {
			t.Errorf("drv.Close: %v", err)
		}
	})

	presets := composable.DefaultPresets("1000:1000")
	for _, k := range []string{composable.PresetCoding, composable.PresetBrowser, composable.PresetDesktop} {
		sp := presets[k]
		sp.Enabled = true
		sp.WorkspaceMountMode = composable.MountNone
		presets[k] = sp
	}
	fullSpec := presets[composable.PresetFull]
	fullSpec.Enabled = true
	fullSpec.Image = img
	fullSpec.WorkspaceMountMode = composable.MountNone
	fullSpec.Env = map[string]string{
		"DISPLAY":         ":99",
		"FULL_ENABLE_X11": "1",
		"FULL_SCREEN":     "1280x720x24",
		"FULL_ENABLE_CDP": "0",
	}
	presets[composable.PresetFull] = fullSpec

	reg, err := composable.Compile(composable.CompileInput{Presets: presets})
	if err != nil {
		t.Fatalf("composable.Compile: %v", err)
	}
	store, err := composable.OpenStore("")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	adapter := &dockerSlotExecutorAdapter{driver: drv}
	alloc, err := composable.NewDualSlotAllocator(composable.DualSlotAllocatorConfig{
		Registry:     reg,
		DirectDriver: &dockerSlotDriverAdapter{drv: drv},
		FrameProber:  adapter,
	})
	if err != nil {
		t.Fatalf("NewDualSlotAllocator: %v", err)
	}

	liveVerify := &managerLiveVerifier{}
	liveSrv, err := live.NewServer(live.ServerConfig{
		Host:            "127.0.0.1",
		Port:            18921,
		RFBEnabled:      true,
		AllowedOrigins:  []string{"http://127.0.0.1:18921"},
		TicketTTL:       30 * time.Second,
		ControlLeaseTTL: 60 * time.Second,
		MaxConnsPerSlot: 4,
		MaxTotalConns:   16,
		Verifier:        liveVerify,
		PTYOpener:       adapter,
		RFBOpener:       adapter,
	})
	if err != nil {
		t.Fatalf("live.NewServer: %v", err)
	}

	recStore, err := recording.OpenLocalStore(recDir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}
	recPolicy := recording.DefaultPolicy()
	recPolicy.Enabled = true
	recVerify := &managerRecordingVerifier{}
	recSvc, err := recording.NewService(recording.ServiceConfig{
		Policy:   recPolicy,
		Source:   adapter,
		Store:    recStore,
		Verifier: recVerify,
	})
	if err != nil {
		t.Fatalf("recording.NewService: %v", err)
	}
	t.Cleanup(func() { _ = recSvc.Close(context.Background()) })

	mgr, err := composable.NewManager(nil,
		composable.WithRegistry(reg),
		composable.WithStore(store),
		composable.WithRichAllocator(alloc),
		composable.WithSlotExecutor(adapter),
		composable.WithSlotFrameCapturer(adapter),
		composable.WithSlotPTYOpener(adapter),
		composable.WithSlotRFBOpener(adapter),
		composable.WithFrameCapturePolicy(composable.DefaultFrameCapturePolicy()),
		composable.WithLiveFeatureFlags(composable.LiveFeatureFlags{
			TerminalStream: liveSrv.SupportsTerminal(),
			RFB:            liveSrv.SupportsRFB(),
		}),
		composable.WithRecordingFeatures(recSvc.FeatureFlags()),
		composable.WithSlotActivityProbe(liveSrv.HasActiveSlot),
		composable.WithOnSlotRevoke(liveSrv.RevokeSlot),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	liveVerify.manager = mgr
	recVerify.manager = mgr

	// L3: Bind the listener directly without releasing the port before Startup.
	fleetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fleetPort := fleetLn.Addr().(*net.TCPAddr).Port
	fleetHost := fmt.Sprintf("127.0.0.1:%d", fleetPort)
	fleetOrigin := "http://" + fleetHost

	localAuth, err := middleware.LoadLocalAuthenticator(localCreds)
	if err != nil {
		_ = fleetLn.Close()
		t.Fatal(err)
	}
	fleetCfg := &config.FleetConfig{
		Enabled:         true,
		Host:            "127.0.0.1",
		Port:            fleetPort,
		AllowedOrigins:  []string{fleetOrigin},
		Auth:            config.FleetAuthConfig{Mode: config.FleetAuthBearerFile, CredentialsFile: fleetCreds},
		AuditMaxEntries: 128,
		AuditLogFile:    auditPath,
		Capabilities: config.FleetCapabilitiesConfig{
			Ops:          config.FleetOpsCapabilityConfig{Enabled: true},
			FramePreview: config.FleetFramePreviewCapabilityConfig{Enabled: true, RequireBreakGlassTicket: true},
			Live: config.FleetLiveCapabilityConfig{
				Enabled:                 true,
				AllowTakeover:           true,
				RequireBreakGlassTicket: true,
				MaxTicketTTLSeconds:     30,
				ControlLeaseTTLSeconds:  30,
			},
			Playback: config.FleetPlaybackCapabilityConfig{
				Enabled:                 true,
				AllowControl:            true,
				RequireBreakGlassTicket: true,
			},
		},
		SessionTTLSeconds:     1800,
		IdleTTLSeconds:        900,
		MaxSessions:           16,
		SyncIntervalSeconds:   1,
		MinSyncIntervalMs:     100,
		StaleAfterSeconds:     15,
		MaxWorkspaces:         64,
		MaxQuarantined:        32,
		MaxEventQueue:         64,
		MaxConcurrentRequests: 16,
	}
	appCfg := &config.ApplicationConfig{Mode: config.ApplicationDevelopmentMode}
	srvCfg := &config.ServerConfig{
		API:     option.HTTP{Host: "127.0.0.1", Port: 18920},
		APIAuth: config.LocalAPIAuthConfig{Mode: config.LocalAPIAuthBearerFile, CredentialsFile: localCreds},
	}
	compCfg := &config.ComposableConfig{Enabled: true}
	rtCfg := &config.RuntimeConfig{Driver: config.RuntimeDockerDriver}

	adminAuth, err := loadAndValidateFleetAuth(appCfg, srvCfg, compCfg, nil, fleetCfg)
	if err != nil {
		_ = fleetLn.Close()
		t.Fatalf("loadAndValidateFleetAuth: %v", err)
	}
	prepared := &fleetPreparedStartup{auth: adminAuth, listener: fleetLn}
	fleetSrv, closeFleet, err := newFleetServer(ctx, appCfg, srvCfg, rtCfg, compCfg, nil, fleetCfg, &composableAssembly{
		deps:         &router.ComposableDeps{Manager: mgr},
		auth:         localAuth,
		liveSrv:      liveSrv,
		recordingSvc: recSvc,
	}, prepared)
	if err != nil {
		_ = prepared.CloseUnused()
		t.Fatalf("newFleetServer: %v", err)
	}
	startupErrCh := make(chan error, 1)
	go func() {
		startupErrCh <- fleetSrv.Startup(ctx)
	}()
	t.Cleanup(func() {
		_ = fleetSrv.Shutdown(context.Background())
		_ = closeFleet()
	})

	// Create real Docker workspace with full graphical + terminal slot.
	wsState, err := mgr.CreateWorkspace(ctx, composable.WorkspaceSpec{
		ID:           "ws-docker-fleet-it",
		OwnerSubject: "dev",
		TenantID:     "tenant-docker-it",
		Capabilities: []composable.Capability{composable.CapabilityFull},
	})
	if err != nil {
		t.Fatalf("CreateWorkspace(full): %v", err)
	}
	wsDestroyed := false
	// M8: Registered AFTER drv.Close() / fleetSrv.Shutdown() so it executes FIRST on cleanup!
	t.Cleanup(func() {
		if wsDestroyed {
			return
		}
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanCancel()
		if err := mgr.DestroyWorkspaceForTenant(cleanCtx, "tenant-docker-it", "ws-docker-fleet-it", wsState.Generation); err != nil && !errors.Is(err, instance.ErrNotFound) {
			t.Errorf("cleanup DestroyWorkspaceForTenant failed: %v", err)
		}
	})

	client := &http.Client{Timeout: 30 * time.Second}
	tryFleet := func(method, path string, cookies []*http.Cookie, headers map[string]string, body string) (*http.Response, []byte, error) {
		var rBody io.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, fleetOrigin+path, rBody)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		raw, rErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw, rErr
	}
	doFleet := func(method, path string, cookies []*http.Cookie, headers map[string]string, body string) (*http.Response, []byte) {
		t.Helper()
		resp, raw, err := tryFleet(method, path, cookies, headers, body)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp, raw
	}

	// 1. Login to Fleet Console & verify all Phase 2A/2B capabilities are honestly available (L3).
	var cookies []*http.Cookie
	var csrf string
	for attempt := 0; attempt < 25; attempt++ {
		select {
		case sErr := <-startupErrCh:
			t.Fatalf("fleet server exited prematurely during startup: %v", sErr)
		default:
		}
		resp, raw, err := tryFleet(http.MethodPost, "/auth/session", nil, map[string]string{
			"Origin":        fleetOrigin,
			"Authorization": "Bearer " + fleetToken,
			"Content-Type":  "application/json",
		}, "{}")
		if err == nil && resp.StatusCode == http.StatusCreated {
			cookies = resp.Cookies()
			var doc struct {
				CSRFToken string `json:"csrf_token"`
			}
			_ = json.Unmarshal(raw, &doc)
			csrf = doc.CSRFToken
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if csrf == "" || len(cookies) == 0 {
		t.Fatal("failed to establish Fleet Console session")
	}
	mutHdrs := map[string]string{
		"Origin":       fleetOrigin,
		"X-CSRF-Token": csrf,
		"Content-Type": "application/json",
	}

	respCaps, rawCaps := doFleet(http.MethodGet, "/api/v1/capabilities", cookies, nil, "")
	if respCaps.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/capabilities: %d %s", respCaps.StatusCode, string(rawCaps))
	}
	var caps fleet.CapabilitiesSummary
	if err := json.Unmarshal(rawCaps, &caps); err != nil {
		t.Fatal(err)
	}
	if !caps.Ops.Available || !caps.FramePreview.Available || !caps.Live.Available || !caps.Live.TakeoverAuthorized || !caps.Playback.Available || !caps.Playback.ControlAuthorized {
		t.Fatalf("expected all Phase 2A/2B capabilities available on Docker full runtime, got %+v", caps)
	}

	// Wait for projection to observe the newly created workspace and its slot.
	var wsRef, slotRef string
	var wsGen, slotGen uint64
	for i := 0; i < 40; i++ {
		_, rawList := doFleet(http.MethodGet, "/api/v1/workspaces?limit=10", cookies, nil, "")
		var listResp fleet.WorkspaceListResponse
		if err := json.Unmarshal(rawList, &listResp); err == nil && len(listResp.Items) == 1 {
			wsRef = listResp.Items[0].ResourceRef
			wsGen = listResp.Items[0].WorkspaceGeneration
			_, rawDet := doFleet(http.MethodGet, "/api/v1/workspaces/"+wsRef, cookies, nil, "")
			var det fleet.WorkspaceDetailResponse
			if err := json.Unmarshal(rawDet, &det); err == nil && len(det.Workspace.Slots) == 1 {
				slotRef = det.Workspace.Slots[0].SlotRef
				slotGen = det.Workspace.Slots[0].SlotGeneration
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if wsRef == "" || slotRef == "" {
		t.Fatal("projection did not observe real Docker workspace/slot in time")
	}

	// 2. Real On-Demand Frame Preview: full PNG decode verifies complete pixel payload (L5).
	respFrame, rawFrame := doFleet(http.MethodPost, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/frame-preview", cookies, mutHdrs,
		`{"format":"png","max_width":640,"reason":"real docker frame preview verification","ticket_id":"INC-DOCKER-1"}`)
	if respFrame.StatusCode != http.StatusOK || respFrame.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("frame preview failed: status=%d ct=%q body=%s", respFrame.StatusCode, respFrame.Header.Get("Content-Type"), string(rawFrame))
	}
	decodedImg, err := png.Decode(bytes.NewReader(rawFrame))
	if err != nil {
		t.Fatalf("full png.Decode failed: %v", err)
	}
	b := decodedImg.Bounds()
	if b.Dx() <= 0 || b.Dy() <= 0 {
		t.Fatalf("decoded PNG has invalid dimensions: %v", b)
	}
	t.Logf("real Docker Frame Preview OK: %dx%d (%d bytes)", b.Dx(), b.Dy(), len(rawFrame))

	// 3. Real Live Interactive PTY Terminal (M10: computed output marker absent from input command; L4: defer close).
	respTerm, rawTerm := doFleet(http.MethodPost, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/live-sessions", cookies, mutHdrs,
		fmt.Sprintf(`{"protocol_profile":"product-terminal.v1","access_mode":"control","expected_workspace_generation":%d,"expected_slot_generation":%d,"reason":"real docker pty test","ticket_id":"INC-DOCKER-2"}`, wsGen, slotGen))
	if respTerm.StatusCode != http.StatusCreated {
		t.Fatalf("create terminal live session: %d %s", respTerm.StatusCode, string(rawTerm))
	}
	var termSess fleet.LiveSessionSummary
	if err := json.Unmarshal(rawTerm, &termSess); err != nil {
		t.Fatal(err)
	}
	wsHdrs := http.Header{"Origin": []string{fleetOrigin}}
	for _, c := range cookies {
		wsHdrs.Add("Cookie", c.Name+"="+c.Value)
	}
	termWS, _, err := websocket.Dial(ctx, "ws://"+fleetHost+termSess.WebSocketPath, &websocket.DialOptions{
		HTTPHeader:   wsHdrs,
		Subprotocols: []string{termSess.ProtocolProfile, termSess.ConnectSubprotocol},
	})
	if err != nil {
		t.Fatalf("dial Fleet live terminal WS: %v", err)
	}
	defer termWS.CloseNow()
	// M10: Output "FLEET_PTY_EXEC_42" is computed by the shell; line-discipline echo alone cannot produce it!
	if err := termWS.Write(ctx, websocket.MessageBinary, []byte("printf 'FLEET_PTY_EXEC_%s\\n' \"$((40+2))\"\n")); err != nil {
		t.Fatalf("write PTY stdin: %v", err)
	}
	var ptyOut strings.Builder
	readDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(readDeadline) && !strings.Contains(ptyOut.String(), "FLEET_PTY_EXEC_42") {
		rCtx, rCancel := context.WithTimeout(ctx, 2*time.Second)
		_, data, rErr := termWS.Read(rCtx)
		rCancel()
		if rErr != nil {
			break
		}
		ptyOut.Write(data)
	}
	_ = termWS.Close(websocket.StatusNormalClosure, "done")
	if !strings.Contains(ptyOut.String(), "FLEET_PTY_EXEC_42") {
		t.Fatalf("real Docker PTY did not execute shell expression; got %q", ptyOut.String())
	}
	respRevTerm, _ := doFleet(http.MethodDelete, "/api/v1/live-sessions/"+termSess.SessionID, cookies, mutHdrs, "")
	if respRevTerm.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke terminal session got %d want 204", respRevTerm.StatusCode)
	}
	t.Log("real Docker Live PTY Terminal OK")

	// 4. Real Live RFB 3.8 Desktop + Full Pixel Rect Verification + Dynamic Takeover & Downgrade (M9, L4).
	respRFB, rawRFB := doFleet(http.MethodPost, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/live-sessions", cookies, mutHdrs,
		fmt.Sprintf(`{"protocol_profile":"product-rfb.v1","access_mode":"view","expected_workspace_generation":%d,"expected_slot_generation":%d,"reason":"real docker rfb test","ticket_id":"INC-DOCKER-3"}`, wsGen, slotGen))
	if respRFB.StatusCode != http.StatusCreated {
		t.Fatalf("create RFB live session: %d %s", respRFB.StatusCode, string(rawRFB))
	}
	var rfbSess fleet.LiveSessionSummary
	if err := json.Unmarshal(rawRFB, &rfbSess); err != nil {
		t.Fatal(err)
	}
	if !rfbSess.SupportsDynamicMode {
		t.Fatal("expected RFB session SupportsDynamicMode=true")
	}
	rfbWS, _, err := websocket.Dial(ctx, "ws://"+fleetHost+rfbSess.WebSocketPath, &websocket.DialOptions{
		HTTPHeader:   wsHdrs,
		Subprotocols: []string{rfbSess.ProtocolProfile, rfbSess.ConnectSubprotocol},
	})
	if err != nil {
		t.Fatalf("dial Fleet live RFB WS: %v", err)
	}
	defer rfbWS.CloseNow()
	rfbWS.SetReadLimit(16 << 20)
	var rfbBuf bytes.Buffer
	writeRFB := func(payload []byte) {
		t.Helper()
		if err := rfbWS.Write(ctx, websocket.MessageBinary, payload); err != nil {
			t.Fatalf("write RFB WS: %v", err)
		}
	}
	readExactRFB := func(n int) []byte {
		t.Helper()
		for rfbBuf.Len() < n {
			rCtx, rCancel := context.WithTimeout(ctx, 10*time.Second)
			mt, chunk, rErr := rfbWS.Read(rCtx)
			rCancel()
			if rErr != nil {
				t.Fatalf("read RFB WS: %v", rErr)
			}
			if mt != websocket.MessageBinary {
				t.Fatalf("expected binary RFB WS frame, got %v", mt)
			}
			rfbBuf.Write(chunk)
		}
		out := make([]byte, n)
		_, _ = rfbBuf.Read(out)
		return out
	}
	if ver := string(readExactRFB(12)); ver != "RFB 003.008\n" {
		t.Fatalf("unexpected RFB server version: %q", ver)
	}
	writeRFB([]byte("RFB 003.008\n"))
	nSec := int(readExactRFB(1)[0])
	secTypes := readExactRFB(nSec)
	if !slices.Contains(secTypes, byte(1)) {
		t.Fatalf("RFB server did not offer SecurityType None (1): %v", secTypes)
	}
	writeRFB([]byte{1})
	if secRes := binary.BigEndian.Uint32(readExactRFB(4)); secRes != 0 {
		t.Fatalf("RFB security result=%d", secRes)
	}
	writeRFB([]byte{1}) // ClientInit shared=1
	srvInit := readExactRFB(24)
	fbW := binary.BigEndian.Uint16(srvInit[0:2])
	fbH := binary.BigEndian.Uint16(srvInit[2:4])
	nameLen := int(binary.BigEndian.Uint32(srvInit[20:24]))
	_ = readExactRFB(nameLen)
	if fbW == 0 || fbH == 0 {
		t.Fatalf("invalid RFB framebuffer geometry %dx%d", fbW, fbH)
	}
	// SetPixelFormat (32-bit LE RGBX) + SetEncodings (CopyRect, Raw, DesktopSize) + FramebufferUpdateRequest.
	writeRFB([]byte{0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0})
	se := make([]byte, 16)
	se[0] = 2
	binary.BigEndian.PutUint16(se[2:4], 3)
	binary.BigEndian.PutUint32(se[4:8], 1)
	binary.BigEndian.PutUint32(se[8:12], 0)
	desktopSizeEnc := int32(-223)
	binary.BigEndian.PutUint32(se[12:16], uint32(desktopSizeEnc))
	writeRFB(se)
	fbur := make([]byte, 10)
	fbur[0] = 3
	fbur[1] = 0
	binary.BigEndian.PutUint16(fbur[6:8], fbW)
	binary.BigEndian.PutUint16(fbur[8:10], fbH)
	writeRFB(fbur)
	// M9: Parse complete FramebufferUpdate rectangles & verify actual pixel bytes!
	fbuHdr := readExactRFB(4)
	numRects := int(binary.BigEndian.Uint16(fbuHdr[2:4]))
	if fbuHdr[0] != 0 || numRects == 0 {
		t.Fatalf("expected FramebufferUpdate with >=1 rect, got hdr=%v", fbuHdr)
	}
	totalPixels := 0
	for rIdx := 0; rIdx < numRects; rIdx++ {
		rh := readExactRFB(12)
		rw := int(binary.BigEndian.Uint16(rh[4:6]))
		rhH := int(binary.BigEndian.Uint16(rh[6:8]))
		enc := int32(binary.BigEndian.Uint32(rh[8:12]))
		switch enc {
		case 0: // Raw
			px := readExactRFB(rw * rhH * 4)
			totalPixels += len(px) / 4
		case 1: // CopyRect
			_ = readExactRFB(4)
		case -223: // DesktopSize
		default:
			t.Fatalf("unexpected RFB encoding %d", enc)
		}
	}
	if totalPixels == 0 {
		t.Fatal("expected non-zero decoded Raw framebuffer pixels from Xvnc")
	}

	// M9: Dynamic takeover view -> control -> send PointerEvent -> view (verify fence=0) -> re-elevate (proves monotonic fence & clean lease release!).
	respTake, rawTake := doFleet(http.MethodPost, "/api/v1/live-sessions/"+rfbSess.SessionID+"/mode", cookies, mutHdrs,
		`{"access_mode":"control","reason":"real docker rfb takeover test","ticket_id":"INC-DOCKER-3"}`)
	if respTake.StatusCode != http.StatusOK {
		t.Fatalf("RFB elevate to control: %d %s", respTake.StatusCode, string(rawTake))
	}
	var modeRes fleet.LiveModeResult
	if err := json.Unmarshal(rawTake, &modeRes); err != nil {
		t.Fatal(err)
	}
	if modeRes.AccessMode != fleet.AccessModeControl || modeRes.ControlFence == 0 {
		t.Fatalf("unexpected control mode result: %+v", modeRes)
	}
	// Send valid 6-byte PointerEvent while holding control fence.
	writeRFB([]byte{5, 0, 0, 10, 0, 10})

	respRel, rawRel := doFleet(http.MethodPost, "/api/v1/live-sessions/"+rfbSess.SessionID+"/mode", cookies, mutHdrs,
		`{"access_mode":"view","reason":"release rfb control back to view"}`)
	if respRel.StatusCode != http.StatusOK {
		t.Fatalf("RFB release to view: %d %s", respRel.StatusCode, string(rawRel))
	}
	var relRes fleet.LiveModeResult
	if err := json.Unmarshal(rawRel, &relRes); err != nil {
		t.Fatal(err)
	}
	if relRes.AccessMode != fleet.AccessModeView || relRes.ControlFence != 0 {
		t.Fatalf("expected view mode with control_fence=0 after downgrade, got %+v", relRes)
	}
	// Re-elevate and verify strictly greater monotonic ControlFence (proving lease release & re-acquisition!).
	respTake2, rawTake2 := doFleet(http.MethodPost, "/api/v1/live-sessions/"+rfbSess.SessionID+"/mode", cookies, mutHdrs,
		`{"access_mode":"control","reason":"real docker rfb second takeover","ticket_id":"INC-DOCKER-3"}`)
	if respTake2.StatusCode != http.StatusOK {
		t.Fatalf("second RFB elevate: %d %s", respTake2.StatusCode, string(rawTake2))
	}
	var modeRes2 fleet.LiveModeResult
	if err := json.Unmarshal(rawTake2, &modeRes2); err != nil {
		t.Fatal(err)
	}
	if modeRes2.ControlFence <= modeRes.ControlFence {
		t.Fatalf("expected strictly increasing control_fence across release/reacquire: first=%d second=%d", modeRes.ControlFence, modeRes2.ControlFence)
	}
	_ = rfbWS.Close(websocket.StatusNormalClosure, "done")
	respRevRFB, _ := doFleet(http.MethodDelete, "/api/v1/live-sessions/"+rfbSess.SessionID, cookies, mutHdrs, "")
	if respRevRFB.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke RFB session got %d want 204", respRevRFB.StatusCode)
	}
	t.Logf("real Docker Live RFB 3.8 (%dx%d, %d pixels) + Dynamic Takeover OK", fbW, fbH, totalPixels)

	// 5. Real Seekable VP8 WebM Recording Start -> Finalize -> Playback Grant -> HTTP 206 Range Playback.
	respRecStart, rawRecStart := doFleet(http.MethodPost, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/recordings/start", cookies, mutHdrs,
		fmt.Sprintf(`{"expected_workspace_generation":%d,"expected_slot_generation":%d,"reason":"real docker recording start","ticket_id":"INC-DOCKER-4"}`, wsGen, slotGen))
	if respRecStart.StatusCode != http.StatusCreated {
		t.Fatalf("start recording: %d %s", respRecStart.StatusCode, string(rawRecStart))
	}
	var startedRec fleet.RecordingSummary
	if err := json.Unmarshal(rawRecStart, &startedRec); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)

	respRecFin, rawRecFin := doFleet(http.MethodPost, "/api/v1/recordings/"+startedRec.RecordingRef+"/finalize", cookies, mutHdrs,
		`{"reason":"real docker recording finalize","ticket_id":"INC-DOCKER-4"}`)
	if respRecFin.StatusCode != http.StatusOK && respRecFin.StatusCode != http.StatusAccepted {
		t.Fatalf("finalize recording: %d %s", respRecFin.StatusCode, string(rawRecFin))
	}
	playable := false
	for i := 0; i < 40; i++ {
		_, rawRecs := doFleet(http.MethodGet, "/api/v1/workspaces/"+wsRef+"/slots/"+slotRef+"/recordings", cookies, nil, "")
		var rl fleet.RecordingListResponse
		if err := json.Unmarshal(rawRecs, &rl); err == nil {
			for _, it := range rl.Items {
				if it.RecordingRef == startedRec.RecordingRef && it.Playable {
					playable = true
					break
				}
			}
		}
		if playable {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !playable {
		t.Fatal("real Docker recording did not become playable in time")
	}

	// Direct /video without playback grant MUST return 403.
	respNoGrant, _ := doFleet(http.MethodGet, "/api/v1/recordings/"+startedRec.RecordingRef+"/video", cookies, map[string]string{"Range": "bytes=0-63"}, "")
	if respNoGrant.StatusCode != http.StatusForbidden {
		t.Fatalf("direct /video without grant got %d want 403", respNoGrant.StatusCode)
	}
	// Mint playback grant & fetch HTTP 206 Partial Content WebM header (EBML 0x1A45DFA3).
	respGrant, rawGrant := doFleet(http.MethodPost, "/api/v1/recordings/"+startedRec.RecordingRef+"/playback-grants", cookies, mutHdrs,
		`{"reason":"real docker playback grant","ticket_id":"INC-DOCKER-4"}`)
	if respGrant.StatusCode != http.StatusCreated {
		t.Fatalf("playback-grants: %d %s", respGrant.StatusCode, string(rawGrant))
	}
	respVid, rawVid := doFleet(http.MethodGet, "/api/v1/recordings/"+startedRec.RecordingRef+"/video", cookies, map[string]string{"Range": "bytes=0-63"}, "")
	if respVid.StatusCode != http.StatusPartialContent || len(rawVid) != 64 || !bytes.HasPrefix(rawVid, []byte{0x1a, 0x45, 0xdf, 0xa3}) {
		t.Fatalf("HTTP 206 WebM playback failed: status=%d len=%d prefix=%x", respVid.StatusCode, len(rawVid), rawVid[:min(4, len(rawVid))])
	}
	t.Log("real Docker Seekable WebM Recording + Audited HTTP 206 Playback OK")

	// 6. Verify structured Audit Ledger records (L5) + Fenced Emergency Destroy.
	_, rawOps := doFleet(http.MethodGet, "/api/v1/operations?limit=50", cookies, nil, "")
	var auditResp fleet.AuditListResponse
	if err := json.Unmarshal(rawOps, &auditResp); err != nil {
		t.Fatalf("decode audit ledger: %v", err)
	}
	seenSucceeded := make(map[string]bool)
	for _, entry := range auditResp.Items {
		if entry.ActorSubject != "ops-docker-it" {
			t.Errorf("unexpected audit actor_subject=%q", entry.ActorSubject)
		}
		if entry.Outcome == "succeeded" {
			seenSucceeded[entry.Action] = true
		}
	}
	for _, mustAudit := range []string{
		"slot.frame_preview",
		"slot.live_session.open",
		"slot.live_session.mode_control",
		"slot.live_session.mode_view",
		"slot.recording.start",
		"slot.recording.finalize",
		"slot.recording.playback_grant",
		"slot.recording.playback_stream",
	} {
		if !seenSucceeded[mustAudit] {
			t.Errorf("audit ledger missing succeeded action %q", mustAudit)
		}
	}
	if strings.Contains(string(rawOps), fleetToken) || strings.Contains(string(rawOps), wsState.ID) {
		t.Fatal("audit ledger leaked raw token or internal workspace ID")
	}

	respDestroy, rawDestroy := doFleet(http.MethodPost, "/api/v1/workspaces/"+wsRef+"/actions/destroy", cookies, mutHdrs,
		fmt.Sprintf(`{"expected_workspace_generation":%d,"confirm_resource_ref":%q,"reason":"cleanup real docker integration workspace"}`, wsGen, wsRef))
	if respDestroy.StatusCode != http.StatusOK {
		t.Fatalf("fenced destroy failed: %d %s", respDestroy.StatusCode, string(rawDestroy))
	}
	wsDestroyed = true
	t.Log("real Docker Fleet Console Phase 2A+2B End-to-End PASSED")
}
