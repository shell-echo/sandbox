package httptransport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"image"
	"image/png"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/federation"
)

type testPKI struct {
	caFile         string
	serverCert     tls.Certificate
	clientCertFile string
	clientKeyFile  string
	caPool         *x509.CertPool
}

func generateTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fleet-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	// Server cert for 127.0.0.1
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "fleet-peer-1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("srv cert: %v", err)
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})
	serverCert, err := tls.X509KeyPair(srvPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("srv keypair: %v", err)
	}

	// Client cert for Hub
	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "fleet-hub-main"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("cli cert: %v", err)
	}
	cliPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)
	cliKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER})
	cliCertFile := filepath.Join(dir, "hub.crt")
	cliKeyFile := filepath.Join(dir, "hub.key")
	if err := os.WriteFile(cliCertFile, cliPEM, 0o600); err != nil {
		t.Fatalf("write cli cert: %v", err)
	}
	if err := os.WriteFile(cliKeyFile, cliKeyPEM, 0o600); err != nil {
		t.Fatalf("write cli key: %v", err)
	}

	return testPKI{
		caFile:         caFile,
		serverCert:     serverCert,
		clientCertFile: cliCertFile,
		clientKeyFile:  cliKeyFile,
		caPool:         caPool,
	}
}

type localPeerSource struct {
	snap fleet.SourceSnapshot
}

func (s *localPeerSource) Descriptor() fleet.SourceDescriptor {
	return fleet.SourceDescriptor{Name: "local-peer"}
}
func (s *localPeerSource) Fetch(_ context.Context) (fleet.SourceSnapshot, error) {
	return s.snap, nil
}

type localPeerLiveEntry struct {
	wsRef   string
	slotRef string
	actor   string
	mode    fleet.AccessMode
	token   string
}

type localPeerControllers struct {
	mu                 sync.Mutex
	destroyedWS        []string
	recData            []byte
	recModTime         time.Time
	liveSessions       map[string]localPeerLiveEntry // sessionID -> binding
	modeUpdates        []fleet.AccessMode
	revokeErrOnce      error
	blockRevokeEntered chan struct{} // R3-02 test toggle: signals RevokeLiveSession entered
	blockRevokeRelease chan struct{} // R3-02 test toggle: ignores ctx completely until closed!
	revokeAllCount     atomic.Int32
	blockRevokeAllCh   chan struct{}
	revokeAllDone      chan struct{}
	issueEntered       chan struct{}
	blockIssueCh       chan struct{}
	stallPeerWS        bool
}

func (c *localPeerControllers) RevokeWorkspaceAccess(_ context.Context, _ string, _ uint64) error {
	return nil
}
func (c *localPeerControllers) RevokeSlotAccess(_ context.Context, _, _ string, _, _ uint64) error {
	return nil
}
func (c *localPeerControllers) DetachSlot(_ context.Context, _, _ string, _, _ uint64) error {
	return nil
}
func (c *localPeerControllers) DestroyWorkspace(_ context.Context, wsRef string, expectedWSGen uint64) error {
	if expectedWSGen != 4 {
		return fleet.ErrGenerationConflict
	}
	c.mu.Lock()
	c.destroyedWS = append(c.destroyedWS, wsRef)
	c.mu.Unlock()
	return nil
}

func (c *localPeerControllers) CaptureSlotFrame(_ context.Context, _ fleet.FramePreviewRequest) (fleet.FramePreviewResult, error) {
	var buf bytes.Buffer
	_ = png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 80, 60)))
	return fleet.FramePreviewResult{
		ContentType: "image/png",
		Data:        buf.Bytes(),
		Width:       80,
		Height:      60,
		Surface:     "desktop",
		CapturedAt:  time.Now().UTC(),
	}, nil
}

func (c *localPeerControllers) SupportedProtocols() []string {
	return []string{"product-rfb.v1", "product-terminal.v1"}
}

func (c *localPeerControllers) IssueLiveSession(_ context.Context, req fleet.LiveSessionRequest) (fleet.LiveSessionSummary, error) {
	if c.issueEntered != nil {
		select {
		case c.issueEntered <- struct{}{}:
		default:
		}
	}
	if c.blockIssueCh != nil {
		<-c.blockIssueCh
	}
	c.mu.Lock()
	if c.liveSessions == nil {
		c.liveSessions = make(map[string]localPeerLiveEntry)
	}
	id := "fsess_11223344556677889900aabb"
	tok := "local-peer-tok-xyz"
	c.liveSessions[id] = localPeerLiveEntry{
		wsRef:   req.WorkspaceRef,
		slotRef: req.SlotRef,
		actor:   req.ActorSubject,
		mode:    req.AccessMode,
		token:   tok,
	}
	c.mu.Unlock()
	return fleet.LiveSessionSummary{
		SessionID:           id,
		ResourceRef:         req.WorkspaceRef,
		SlotRef:             req.SlotRef,
		ProtocolProfile:     req.ProtocolProfile,
		AccessMode:          req.AccessMode,
		SupportsDynamicMode: req.ProtocolProfile == "product-rfb.v1",
		ControlFence:        1,
		ConnectSubprotocol:  "fleet-ticket." + tok,
		ExpiresAt:           time.Now().UTC().Add(30 * time.Second),
	}, nil
}

func (c *localPeerControllers) ResolveLiveSessionTarget(_, actorSubject, sessionID string) (string, string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.liveSessions[sessionID]
	if !ok || (ent.actor != "" && ent.actor != actorSubject) {
		return "", "", false
	}
	return ent.wsRef, ent.slotRef, true
}

func (c *localPeerControllers) UpdateLiveSessionMode(_ context.Context, _, _, sessionID string, mode fleet.AccessMode, _ bool, _ string) (fleet.LiveModeResult, error) {
	c.mu.Lock()
	c.modeUpdates = append(c.modeUpdates, mode)
	if ent, ok := c.liveSessions[sessionID]; ok {
		ent.mode = mode
		c.liveSessions[sessionID] = ent
	}
	c.mu.Unlock()
	return fleet.LiveModeResult{SessionID: sessionID, AccessMode: mode, ControlFence: 2}, nil
}

func (c *localPeerControllers) RevokeLiveSession(_ context.Context, _, _, sessionID string) error {
	c.mu.Lock()
	entered := c.blockRevokeEntered
	release := c.blockRevokeRelease
	c.blockRevokeEntered = nil
	c.blockRevokeRelease = nil
	errOnce := c.revokeErrOnce
	if errOnce != nil {
		c.revokeErrOnce = nil
	}
	c.mu.Unlock()
	if release != nil {
		if entered != nil {
			close(entered)
		}
		// Intentionally IGNORE ctx cancellation (mirrors solocontrol/live authority lock wait)!
		<-release
		return fleet.ErrUnavailable
	}
	if errOnce != nil {
		return errOnce
	}
	c.mu.Lock()
	delete(c.liveSessions, sessionID)
	c.mu.Unlock()
	return nil
}
func (c *localPeerControllers) RevokeFleetSession(_ string) {}
func (c *localPeerControllers) RevokeAllSessions() {
	c.revokeAllCount.Add(1)
	if c.blockRevokeAllCh != nil {
		<-c.blockRevokeAllCh
	}
	c.mu.Lock()
	c.liveSessions = make(map[string]localPeerLiveEntry)
	c.mu.Unlock()
	if c.revokeAllDone != nil {
		select {
		case c.revokeAllDone <- struct{}{}:
		default:
		}
	}
}

func (c *localPeerControllers) ServeLiveWebSocket(w http.ResponseWriter, r *http.Request, _, _, sessionID string) error {
	c.mu.Lock()
	ent, ok := c.liveSessions[sessionID]
	c.mu.Unlock()
	if !ok || ent.token == "" {
		return fleet.ErrLiveSessionNotFound
	}
	// Verify translated single-use fleet-ticket.<token> subprotocol!
	wantSub := "fleet-ticket." + ent.token
	foundTok := false
	for _, h := range r.Header.Values("Sec-WebSocket-Protocol") {
		if bytes.Contains([]byte(h), []byte(wantSub)) {
			foundTok = true
			break
		}
	}
	if !foundTok {
		return fleet.ErrTicketInvalid
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: []string{"product-rfb.v1"},
	})
	if err != nil {
		return nil
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")
	if c.stallPeerWS {
		// H13/R3-03 test mode: never read or reply to Close frames!
		<-r.Context().Done()
		return nil
	}
	for {
		mt, data, err := conn.Read(r.Context())
		if err != nil {
			return nil
		}
		if err := conn.Write(r.Context(), mt, append([]byte("peer-echo:"), data...)); err != nil {
			return nil
		}
	}
}

func (c *localPeerControllers) ListSlotRecordings(_ context.Context, wsRef, slotRef string, _ int) (fleet.RecordingListResponse, error) {
	c.mu.Lock()
	size := int64(len(c.recData))
	mt := c.recModTime
	c.mu.Unlock()
	// M11: Distinct CreatedAt vs FinalizedAt proves canonical version parity across
	// ListSlotRecordings, FinalizeRecording, and OpenRecordingVideo.
	createdAt := mt.Add(-5 * time.Minute)
	return fleet.RecordingListResponse{
		ResourceRef: wsRef,
		SlotRef:     slotRef,
		Items: []fleet.RecordingSummary{{
			RecordingRef: "rec_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ResourceRef:  wsRef,
			SlotRef:      slotRef,
			State:        "ready",
			BytesTotal:   size,
			Playable:     true,
			CreatedAt:    createdAt,
			FinalizedAt:  &mt,
		}},
	}, nil
}

func (c *localPeerControllers) StartSlotRecording(_ context.Context, wsRef, slotRef string, _, _ uint64) (fleet.RecordingSummary, error) {
	return fleet.RecordingSummary{RecordingRef: "rec_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", ResourceRef: wsRef, SlotRef: slotRef, State: "recording"}, nil
}

func (c *localPeerControllers) FinalizeRecording(_ context.Context, recRef string) (fleet.RecordingSummary, bool, error) {
	c.mu.Lock()
	size := int64(len(c.recData))
	mt := c.recModTime
	c.mu.Unlock()
	createdAt := mt.Add(-5 * time.Minute)
	return fleet.RecordingSummary{RecordingRef: recRef, State: "ready", BytesTotal: size, Playable: true, CreatedAt: createdAt, FinalizedAt: &mt}, false, nil
}

func (c *localPeerControllers) FinalizeRecordingIfVersion(_ context.Context, recRef, expectedVersion string) (fleet.RecordingSummary, bool, error) {
	c.mu.Lock()
	size := int64(len(c.recData))
	mt := c.recModTime
	c.mu.Unlock()
	createdAt := mt.Add(-5 * time.Minute)
	summary := fleet.RecordingSummary{RecordingRef: recRef, State: "ready", BytesTotal: size, Playable: true, CreatedAt: createdAt, FinalizedAt: &mt}
	if fleet.SummaryRecordingVersion(summary) != expectedVersion {
		return fleet.RecordingSummary{}, false, fleet.ErrGenerationConflict
	}
	return summary, false, nil
}

func (c *localPeerControllers) OpenRecordingVideo(_ context.Context, _ string) (fleet.RecordingVideoStream, error) {
	c.mu.Lock()
	data := make([]byte, len(c.recData))
	copy(data, c.recData)
	mt := c.recModTime
	c.mu.Unlock()
	return fleet.RecordingVideoStream{
		Reader:      bytes.NewReader(data),
		Close:       func() error { return nil },
		ContentType: "video/webm",
		ModTime:     mt,
		SizeBytes:   int64(len(data)),
	}, nil
}

func TestEndToEndMTLSFederationHubAndPeer(t *testing.T) {
	pki := generateTestPKI(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key: %v", err)
	}

	// Build Peer-side local projection + controllers.
	now := time.Now().UTC().Truncate(time.Second)
	peerRedactor, _ := fleet.NewRedactor(nil)
	peerProj, err := fleet.NewProjection(fleet.ProjectionConfig{
		StaleAfter: 30 * time.Second,
	}, []fleet.InventorySource{&localPeerSource{
		snap: fleet.SourceSnapshot{
			ObservedAt: now,
			Workspaces: []fleet.RawWorkspace{{
				TenantID:    "tenant-1",
				WorkspaceID: "ws-remote-1",
				Generation:  4,
				State:       "ready",
				CreatedAt:   now.Add(-time.Hour),
				UpdatedAt:   now,
				Slots: []fleet.RawSlot{{
					SlotID:         "slot-desktop-1",
					CapabilityID:   "desktop",
					SlotGeneration: 8,
					State:          "ready",
					CreatedAt:      now.Add(-time.Hour),
					LastActivity:   now,
				}},
			}},
		},
	}}, peerRedactor, nil)
	if err != nil {
		t.Fatalf("peer projection: %v", err)
	}
	peerProj.SyncOnce(context.Background())

	// Deterministic 600 KiB video payload (> 256 KiB chunk size to verify multi-chunk Range & Seek).
	videoPayload := make([]byte, 600<<10)
	for i := range videoPayload {
		videoPayload[i] = byte((i * 31) & 0xff)
	}
	localCtrls := &localPeerControllers{
		recData:    videoPayload,
		recModTime: now,
	}

	verifier, _ := federation.NewDelegationVerifier("hub-main", "us-east", pub, nil)
	bearerFile := filepath.Join(t.TempDir(), "peer.token")
	if err := os.WriteFile(bearerFile, []byte("super-secret-federation-bearer-token\n"), 0o600); err != nil {
		t.Fatalf("write bearer: %v", err)
	}

	peerSrv, err := NewPeerServer(PeerServerOptions{
		PeerID:           "us-east",
		SourceEpoch:      "epoch-live-1",
		Projection:       peerProj,
		Ops:              localCtrls,
		Frames:           localCtrls,
		Live:             localCtrls,
		Recordings:       localCtrls,
		Verifier:         verifier,
		RequireMTLS:      true,
		AllowedClientCNs: []string{"fleet-hub-main"},
		BearerTokenFile:  bearerFile,
	})
	if err != nil {
		t.Fatalf("NewPeerServer: %v", err)
	}

	// Start real mTLS HTTPS Peer server.
	ts := httptest.NewUnstartedServer(peerSrv)
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
	}
	ts.StartTLS()
	defer ts.Close()

	// Build Hub-side HTTPPeerClient -> PeerInventorySource -> Hub Projection -> Router.
	peerClient, err := NewHTTPPeerClient(ClientOptions{
		PeerID:             "us-east",
		ClusterAlias:       "us-east",
		Endpoint:           ts.URL,
		CAFile:             pki.caFile,
		ClientCertFile:     pki.clientCertFile,
		ClientKeyFile:      pki.clientKeyFile,
		BearerTokenFile:    bearerFile,
		EnableOps:          true,
		EnableFramePreview: true,
		EnableLive:         true,
		EnablePlayback:     true,
		LivenessInterval:   50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewHTTPPeerClient: %v", err)
	}

	invSrc, err := federation.NewPeerInventorySource(peerClient)
	if err != nil {
		t.Fatalf("NewPeerInventorySource: %v", err)
	}
	hubRedactor, _ := fleet.NewRedactor(nil)
	hubProj, err := fleet.NewProjection(fleet.ProjectionConfig{
		StaleAfter: 30 * time.Second,
	}, []fleet.InventorySource{invSrc}, hubRedactor, nil)
	if err != nil {
		t.Fatalf("hub projection: %v", err)
	}
	hubProj.SyncOnce(context.Background())

	page, err := hubProj.ListWorkspaces(fleet.WorkspaceFilter{ClusterAlias: "us-east", Limit: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("expected 1 federated workspace, got %+v err=%v", page, err)
	}
	wsRef := page.Items[0].ResourceRef
	detail, err := hubProj.GetWorkspace(wsRef)
	if err != nil || len(detail.Workspace.Slots) != 1 {
		t.Fatalf("GetWorkspace: %+v err=%v", detail, err)
	}
	// M05: Healthy federated workspace/slot must NOT be misclassified as Anomaly!
	if page.Items[0].Anomaly {
		t.Fatalf("healthy federated workspace wrongly marked anomaly=true: %+v", page.Items[0])
	}
	if detail.Workspace.Slots[0].ErrorCategory != fleet.ErrorNone {
		t.Fatalf("expected ErrorNone for healthy federated slot, got %q", detail.Workspace.Slots[0].ErrorCategory)
	}
	slotRef := detail.Workspace.Slots[0].SlotRef

	signer, _ := federation.NewDelegationSigner("hub-main", priv, 30*time.Second, nil)
	var sessionAlive atomic.Bool
	sessionAlive.Store(true)
	router, err := federation.NewRouter(federation.RouterOptions{
		Resolver:        hubProj,
		Redactor:        hubRedactor,
		Signer:          signer,
		Peers:           []federation.PeerClient{peerClient},
		SessionLiveness: func(_ context.Context, _ string) bool { return sessionAlive.Load() },
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	// Verify ADR 0065 C5: recursive *federation.Router rejected on PeerServer.
	if _, err := NewPeerServer(PeerServerOptions{
		PeerID:      "chained",
		Projection:  peerProj,
		Ops:         router,
		Verifier:    verifier,
		BearerToken: "token-0123456789abcdef",
	}); err == nil {
		t.Fatalf("expected recursive *federation.Router to be rejected by NewPeerServer")
	}

	// 1. Ops execution + atomic OperationID deduplication across HTTPS/mTLS.
	ctxOp := fleet.WithExecutionContext(context.Background(), fleet.ExecutionContext{
		OperationID:    "op-e2e-1",
		FleetSessionID: "fs-e2e",
		ActorSubject:   "ops-admin",
	})
	if err := router.DestroyWorkspace(ctxOp, wsRef, 4); err != nil {
		t.Fatalf("DestroyWorkspace e2e: %v", err)
	}
	// Replay of same OperationID must fail with ErrDuplicateOperation.
	if err := router.DestroyWorkspace(ctxOp, wsRef, 4); !errors.Is(err, federation.ErrDuplicateOperation) {
		t.Fatalf("expected ErrDuplicateOperation on replay, got %v", err)
	}

	// 2. Frame Preview over HTTPS/mTLS.
	frame, err := router.CaptureSlotFrame(context.Background(), fleet.FramePreviewRequest{
		WorkspaceRef: wsRef,
		SlotRef:      slotRef,
		Format:       "png",
	})
	if err != nil || frame.Width != 80 || frame.Height != 60 || frame.ContentType != "image/png" {
		t.Fatalf("CaptureSlotFrame e2e: %+v err=%v", frame, err)
	}

	// 3. Multi-chunk HTTP 206 Range Seekable WebM playback + H04 atomic versioned Finalize + If-Match 412.
	recList, err := router.ListSlotRecordings(context.Background(), wsRef, slotRef, 10)
	if err != nil || len(recList.Items) != 1 {
		t.Fatalf("ListSlotRecordings e2e: %+v err=%v", recList, err)
	}
	// H04: FinalizeRecording succeeds when version matches current recording.
	if finRec, _, err := router.FinalizeRecording(context.Background(), recList.Items[0].RecordingRef); err != nil || !finRec.Playable {
		t.Fatalf("FinalizeRecording matching version failed: %+v err=%v", finRec, err)
	}
	stream, err := router.OpenRecordingVideo(context.Background(), recList.Items[0].RecordingRef)
	if err != nil {
		t.Fatalf("OpenRecordingVideo e2e: %v", err)
	}
	// Seek past the first 256 KiB chunk to offset 300 KiB and verify exact bytes.
	if _, err := stream.Reader.Seek(300<<10, io.SeekStart); err != nil {
		t.Fatalf("seek: %v", err)
	}
	got := make([]byte, 4096)
	if _, err := io.ReadFull(stream.Reader, got); err != nil {
		t.Fatalf("read chunk 2: %v", err)
	}
	if !bytes.Equal(got, videoPayload[300<<10:(300<<10)+4096]) {
		t.Fatalf("range playback bytes mismatch")
	}
	// Mutate recording version mid-stream on Peer -> BOTH Stream Range AND FinalizeRecording MUST reject with 412!
	localCtrls.mu.Lock()
	localCtrls.recModTime = now.Add(10 * time.Second)
	localCtrls.mu.Unlock()
	if _, err := stream.Reader.Seek(580<<10, io.SeekStart); err != nil {
		t.Fatalf("seek near end: %v", err)
	}
	if _, err := io.ReadFull(stream.Reader, got[:64]); !errors.Is(err, federation.ErrRecordingVersion) {
		t.Fatalf("expected ErrRecordingVersion (412) after mid-stream mutation, got %v", err)
	}
	_ = stream.Close()
	if _, _, err := router.FinalizeRecording(context.Background(), recList.Items[0].RecordingRef); !errors.Is(err, federation.ErrRecordingVersion) {
		t.Fatalf("expected ErrRecordingVersion (412) on stale-version FinalizeRecording, got %v", err)
	}

	// 4. End-to-end Live WebSocket bridge + session revocation teardown.
	liveSummary, err := router.IssueLiveSession(context.Background(), fleet.LiveSessionRequest{
		FleetSessionID:  "fs-e2e",
		ActorSubject:    "ops-admin",
		WorkspaceRef:    wsRef,
		SlotRef:         slotRef,
		ProtocolProfile: "product-rfb.v1",
		AccessMode:      fleet.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueLiveSession e2e: %v", err)
	}

	hubWS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := router.ServeLiveWebSocket(w, r, "fs-e2e", "ops-admin", liveSummary.SessionID); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
		}
	}))
	defer hubWS.Close()

	wsURL := "ws" + hubWS.URL[len("http"):] + liveSummary.WebSocketPath
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	browserConn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		Subprotocols: []string{"product-rfb.v1", liveSummary.ConnectSubprotocol},
	})
	if err != nil {
		t.Fatalf("browser ws dial: %v", err)
	}
	defer browserConn.Close(websocket.StatusNormalClosure, "done")

	if err := browserConn.Write(dialCtx, websocket.MessageBinary, []byte("hello-rfb")); err != nil {
		t.Fatalf("browser ws write: %v", err)
	}
	_, reply, err := browserConn.Read(dialCtx)
	if err != nil {
		t.Fatalf("browser ws read: %v", err)
	}
	if string(reply) != "peer-echo:hello-rfb" {
		t.Fatalf("unexpected ws reply: %q", string(reply))
	}

	// Trigger Fleet session logout -> periodic liveness ticker must sever WS promptly
	// with explicit StatusPolicyViolation (not a test read timeout)!
	sessionAlive.Store(false)
	readCtx, readCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer readCancel()
	_, _, readErr := browserConn.Read(readCtx)
	if readErr == nil || errors.Is(readErr, context.DeadlineExceeded) {
		t.Fatalf("expected explicit WS close after session revocation, got err=%v", readErr)
	}
	if status := websocket.CloseStatus(readErr); status != websocket.StatusPolicyViolation {
		t.Fatalf("expected StatusPolicyViolation on revoked session, got status=%v err=%v", status, readErr)
	}
}

func TestPeerServerShutdownBarrierAndStaleLeaseTimer(t *testing.T) {
	pki := generateTestPKI(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	peerRedactor, _ := fleet.NewRedactor(nil)
	peerProj, err := fleet.NewProjection(fleet.ProjectionConfig{
		StaleAfter: 30 * time.Second,
	}, []fleet.InventorySource{&localPeerSource{
		snap: fleet.SourceSnapshot{
			ObservedAt: now,
			Workspaces: []fleet.RawWorkspace{{
				TenantID:    "tenant-a",
				WorkspaceID: "ws-1",
				Generation:  1,
				State:       "ready",
				CreatedAt:   now.Add(-time.Hour),
				UpdatedAt:   now,
				Slots:       []fleet.RawSlot{{SlotID: "sl-1", CapabilityID: "desktop", State: "ready", SlotGeneration: 1}},
			}},
		},
	}}, peerRedactor, fleet.NewMetrics())
	if err != nil {
		t.Fatalf("peer projection: %v", err)
	}
	peerProj.SyncOnce(context.Background())

	ctrl := &localPeerControllers{recData: []byte("webm"), recModTime: now}
	verifier, err := federation.NewDelegationVerifier("hub-main", "peer-shut", pub, nil)
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	peerSrv, err := NewPeerServer(PeerServerOptions{
		PeerID:           "peer-shut",
		Projection:       peerProj,
		Live:             ctrl,
		Verifier:         verifier,
		RequireMTLS:      true,
		AllowedClientCNs: []string{"fleet-hub-main"},
	})
	if err != nil {
		t.Fatalf("NewPeerServer: %v", err)
	}

	// R3-02 / M14: Deterministically prove a delayed stale lease-expiry callback
	// NEVER downgrades a renewed control lease (serialized under st.mu + seq).
	peerSrv.armControlLeaseTimer("fed-peer-shut:hub-main", "alice", "sess-1", 60)
	st := peerSrv.getOrCreateLeaseState("sess-1")
	st.mu.Lock()
	staleSeq := st.seq
	st.mu.Unlock()
	// Renew lease (bumps st.seq).
	peerSrv.armControlLeaseTimer("fed-peer-shut:hub-main", "alice", "sess-1", 60)
	st.mu.Lock()
	newSeq := st.seq
	st.mu.Unlock()
	if newSeq <= staleSeq {
		t.Fatalf("expected strictly increasing lease sequence, got %d -> %d", staleSeq, newSeq)
	}
	// Simulate delayed old callback executing after renewal -> MUST be a complete no-op!
	peerSrv.runControlLeaseExpiry(st, staleSeq, "fed-peer-shut:hub-main", "alice", "sess-1")
	ctrl.mu.Lock()
	updatesAfterStale := len(ctrl.modeUpdates)
	ctrl.mu.Unlock()
	if updatesAfterStale != 0 {
		t.Fatalf("stale lease expiry callback must not downgrade renewed lease, got %d mode updates", updatesAfterStale)
	}

	// R3-04 / N05: Verify shared Shutdown barrier honors caller ctx when controller
	// blocks, coordinates concurrent callers, sweeps an in-flight IssueLiveSession
	// that completes after the initial RevokeAllSessions, and rejects new requests with 503.
	ctrl.blockRevokeAllCh = make(chan struct{})
	ctrl.revokeAllDone = make(chan struct{}, 2)
	ctrl.issueEntered = make(chan struct{}, 1)
	ctrl.blockIssueCh = make(chan struct{})
	ts := httptest.NewUnstartedServer(peerSrv)
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
	}
	ts.StartTLS()
	defer ts.Close()

	client, err := NewHTTPPeerClient(ClientOptions{
		PeerID:         "peer-shut",
		ClusterAlias:   "shut",
		Endpoint:       ts.URL,
		CAFile:         pki.caFile,
		ClientCertFile: pki.clientCertFile,
		ClientKeyFile:  pki.clientKeyFile,
		EnableLive:     true,
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	signer, _ := federation.NewDelegationSigner("hub-main", priv, 30*time.Second, nil)
	page, _ := peerProj.ListWorkspaces(fleet.WorkspaceFilter{Limit: 10})
	wsH := page.Items[0].ResourceRef
	det, _ := peerProj.GetWorkspace(wsH)
	slH := det.Workspace.Slots[0].SlotRef
	inFlightIssueTok, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-shut",
		OperationID:     "op-inflight-issue",
		Action:          federation.ActionLiveIssue,
		ActorSubject:    "alice",
		SourceEpoch:     peerSrv.SourceEpoch(),
		WorkspaceHandle: wsH,
		SlotHandle:      slH,
		ExpectedWSGen:   1,
		ExpectedSlotGen: 1,
		AccessMode:      fleet.AccessModeView,
	})
	issueErrCh := make(chan error, 1)
	go func() {
		_, iErr := client.IssueLiveSession(context.Background(), inFlightIssueTok, federation.LiveSessionCreateRequest{
			WorkspaceHandle: wsH,
			SlotHandle:      slH,
			ExpectedWSGen:   1,
			ExpectedSlotGen: 1,
			ProtocolProfile: "product-rfb.v1",
			AccessMode:      fleet.AccessModeView,
		})
		issueErrCh <- iErr
	}()
	// Wait until the in-flight IssueLiveSession is past ServeHTTP's closing check!
	<-ctrl.issueEntered

	// First Shutdown with short ctx times out cleanly while RevokeAllSessions is blocked.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	errFirst := peerSrv.Shutdown(shortCtx)
	shortCancel()
	if !errors.Is(errFirst, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded when RevokeAllSessions blocks, got %v", errFirst)
	}
	// Second concurrent Shutdown waits for shared completion barrier rather than returning early!
	secondDone := make(chan error, 1)
	go func() {
		secondDone <- peerSrv.Shutdown(context.Background())
	}()
	select {
	case err := <-secondDone:
		t.Fatalf("second concurrent Shutdown returned before teardown finished: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	// R3-04: Unblock initial RevokeAllSessions and wait until its map clear COMPLETES
	// (<-ctrl.revokeAllDone) BEFORE releasing blockIssueCh so the late session is
	// guaranteed created strictly AFTER the first sweep, then prove the second post-drain
	// sweep clears it!
	close(ctrl.blockRevokeAllCh)
	<-ctrl.revokeAllDone
	close(ctrl.blockIssueCh)
	if iErr := <-issueErrCh; iErr != nil {
		t.Fatalf("expected in-flight IssueLiveSession to complete before drain, got %v", iErr)
	}
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatalf("second Shutdown failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for Shutdown completion")
	}
	if gotRevokes := ctrl.revokeAllCount.Load(); gotRevokes != 2 {
		t.Fatalf("expected initial + post-drain RevokeAllSessions sweep (2), got %d", gotRevokes)
	}
	ctrl.mu.Lock()
	leftoverLive := len(ctrl.liveSessions)
	ctrl.mu.Unlock()
	if leftoverLive != 0 {
		t.Fatalf("R3-04: expected post-drain sweep to clear late-created session, remaining=%d", leftoverLive)
	}
	if _, err := client.FetchInventory(context.Background()); !errors.Is(err, fleet.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable (503) after PeerServer.Shutdown, got %v", err)
	}
}

func TestPeerServerLiveDelegationTargetContract(t *testing.T) {
	// H01: Verify strict target-binding contract across ActionLiveMode (elevate/downgrade)
	// and ActionLiveRevoke (positive, missing fields, mismatched handles).
	pki := generateTestPKI(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	peerRedactor, _ := fleet.NewRedactor(nil)
	peerProj, err := fleet.NewProjection(fleet.ProjectionConfig{StaleAfter: 30 * time.Second}, []fleet.InventorySource{&localPeerSource{
		snap: fleet.SourceSnapshot{
			ObservedAt: now,
			Workspaces: []fleet.RawWorkspace{{
				TenantID:    "tenant-a",
				WorkspaceID: "ws-1",
				Generation:  4,
				State:       "ready",
				CreatedAt:   now.Add(-time.Hour),
				UpdatedAt:   now,
				Slots:       []fleet.RawSlot{{SlotID: "sl-1", CapabilityID: "desktop", State: "ready", SlotGeneration: 7}},
			}},
		},
	}}, peerRedactor, fleet.NewMetrics())
	if err != nil {
		t.Fatalf("peerProj: %v", err)
	}
	peerProj.SyncOnce(context.Background())

	page, _ := peerProj.ListWorkspaces(fleet.WorkspaceFilter{Limit: 10})
	wsHandle := page.Items[0].ResourceRef
	detail, _ := peerProj.GetWorkspace(wsHandle)
	slotHandle := detail.Workspace.Slots[0].SlotRef

	ctrl := &localPeerControllers{recData: []byte("webm"), recModTime: now}
	var clockMu sync.Mutex
	curNow := now
	testClock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
	}
	verifier, _ := federation.NewDelegationVerifier("hub-main", "peer-h01", pub, testClock)
	signer, _ := federation.NewDelegationSigner("hub-main", priv, 30*time.Second, testClock)
	peerSrv, err := NewPeerServer(PeerServerOptions{
		PeerID:           "peer-h01",
		SourceEpoch:      "ep-h01",
		Projection:       peerProj,
		Live:             ctrl,
		Verifier:         verifier,
		Clock:            testClock,
		RequireMTLS:      true,
		AllowedClientCNs: []string{"fleet-hub-main"},
	})
	if err != nil {
		t.Fatalf("NewPeerServer: %v", err)
	}
	defer peerSrv.Close()

	ts := httptest.NewUnstartedServer(peerSrv)
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
	}
	ts.StartTLS()
	defer ts.Close()

	client, err := NewHTTPPeerClient(ClientOptions{
		PeerID:         "peer-h01",
		ClusterAlias:   "h01",
		Endpoint:       ts.URL,
		CAFile:         pki.caFile,
		ClientCertFile: pki.clientCertFile,
		ClientKeyFile:  pki.clientKeyFile,
		EnableLive:     true,
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	// Issue a live session first.
	issueTok, err := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-issue-1",
		Action:          federation.ActionLiveIssue,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
		ExpectedWSGen:   4,
		ExpectedSlotGen: 7,
		AccessMode:      fleet.AccessModeView,
	})
	if err != nil {
		t.Fatalf("sign issue: %v", err)
	}
	issued, err := client.IssueLiveSession(context.Background(), issueTok, federation.LiveSessionCreateRequest{
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
		ExpectedWSGen:   4,
		ExpectedSlotGen: 7,
		ProtocolProfile: "product-rfb.v1",
		AccessMode:      fleet.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueLiveSession: %v", err)
	}

	// Missing WorkspaceHandle on revoke MUST fail with ErrForbiddenAction (403)!
	badRevokeMissing, _ := signer.Sign(federation.DelegationClaims{
		Audience:      "peer-h01",
		OperationID:   "op-rev-missing",
		Action:        federation.ActionLiveRevoke,
		ActorSubject:  "alice",
		SourceEpoch:   "ep-h01",
		PeerSessionID: issued.PeerSessionID,
	})
	if err := client.RevokeLiveSession(context.Background(), badRevokeMissing, issued.PeerSessionID); !errors.Is(err, federation.ErrDelegationInvalid) {
		t.Fatalf("expected ErrDelegationInvalid (403) on revoke delegation missing WorkspaceHandle/SlotHandle, got %v", err)
	}

	// Mismatched SlotHandle on revoke MUST fail with ErrForbiddenAction (403)!
	badRevokeMismatch, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-rev-mismatch",
		Action:          federation.ActionLiveRevoke,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      "sl_wrong_handle",
	})
	if err := client.RevokeLiveSession(context.Background(), badRevokeMismatch, issued.PeerSessionID); !errors.Is(err, federation.ErrDelegationInvalid) {
		t.Fatalf("expected ErrDelegationInvalid (403) on revoke delegation with mismatched SlotHandle, got %v", err)
	}

	// H01: Revoke with unknown session / wrong actor fails closed 404 at PeerServer
	// WITHOUT mutating the real session or canceling its active lease timer!
	peerSrv.armControlLeaseTimer("fed-peer-h01:hub-main", "alice", issued.PeerSessionID, 60)
	wrongActorRevoke, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-rev-wrong-actor",
		Action:          federation.ActionLiveRevoke,
		ActorSubject:    "mallory",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
	})
	rawReq, err := client.newRequest(context.Background(), http.MethodDelete, "/federation/v1/live-sessions/"+issued.PeerSessionID, wrongActorRevoke, nil)
	if err != nil {
		t.Fatalf("newRequest wrongActorRevoke: %v", err)
	}
	rawResp, err := client.httpClient.Do(rawReq)
	if err != nil {
		t.Fatalf("raw wrongActorRevoke: %v", err)
	}
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected PeerServer 404 on revoke with non-matching actor/target, got %d", rawResp.StatusCode)
	}
	stH01 := peerSrv.getOrCreateLeaseState(issued.PeerSessionID)
	stH01.mu.Lock()
	timerStillArmed := stH01.timer != nil
	stH01.mu.Unlock()
	if !timerStillArmed {
		t.Fatalf("H01: failed target resolution must NOT cancel active control lease timer")
	}
	ctrl.mu.Lock()
	_, sessionStillAlive := ctrl.liveSessions[issued.PeerSessionID]
	ctrl.mu.Unlock()
	if !sessionStillAlive {
		t.Fatalf("H01: failed target resolution must NOT revoke active live session")
	}

	// First elevate session to real AccessModeControl (gen 4/7), then verify stale
	// elevation fails 409 and real control -> view safety downgrade succeeds without gen fence!
	elevateOKTok, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-elev-ok",
		Action:          federation.ActionLiveMode,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
		ExpectedWSGen:   4,
		ExpectedSlotGen: 7,
		AccessMode:      fleet.AccessModeControl,
	})
	if res, err := client.UpdateLiveSessionMode(context.Background(), elevateOKTok, issued.PeerSessionID, federation.LiveModeUpdateRequest{
		AccessMode:             fleet.AccessModeControl,
		AllowControl:           true,
		ControlLeaseTTLSeconds: 60,
	}); err != nil || res.AccessMode != fleet.AccessModeControl {
		t.Fatalf("expected valid control elevation to succeed, got %+v err=%v", res, err)
	}
	ctrl.mu.Lock()
	if ctrl.liveSessions[issued.PeerSessionID].mode != fleet.AccessModeControl {
		ctrl.mu.Unlock()
		t.Fatalf("expected session in real AccessModeControl before downgrade test")
	}
	ctrl.mu.Unlock()

	staleElevateTok, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-elev-stale",
		Action:          federation.ActionLiveMode,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
		ExpectedWSGen:   999,
		ExpectedSlotGen: 7,
		AccessMode:      fleet.AccessModeControl,
	})
	if _, err := client.UpdateLiveSessionMode(context.Background(), staleElevateTok, issued.PeerSessionID, federation.LiveModeUpdateRequest{
		AccessMode:   fleet.AccessModeControl,
		AllowControl: true,
	}); !errors.Is(err, fleet.ErrGenerationConflict) {
		t.Fatalf("expected 409 on control elevation with stale gen, got %v", err)
	}
	downgradeViewTok, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-downgrade-view",
		Action:          federation.ActionLiveMode,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
		AccessMode:      fleet.AccessModeView,
	})
	if res, err := client.UpdateLiveSessionMode(context.Background(), downgradeViewTok, issued.PeerSessionID, federation.LiveModeUpdateRequest{
		AccessMode:   fleet.AccessModeView,
		AllowControl: false,
	}); err != nil || res.AccessMode != fleet.AccessModeView {
		t.Fatalf("expected safety downgrade to view without gen fence to succeed, got %+v err=%v", res, err)
	}
	ctrl.mu.Lock()
	if ctrl.liveSessions[issued.PeerSessionID].mode != fleet.AccessModeView {
		ctrl.mu.Unlock()
		t.Fatalf("H01: expected real control -> view transition in controller")
	}
	ctrl.mu.Unlock()

	// R3-02 / M14: Transient revoke failure preserves the ORIGINAL absolute lease
	// deadline (never extending past 60s), and if the deadline already elapsed it
	// immediately executes safety downgrade to view!
	peerSrv.armControlLeaseTimer("fed-peer-h01:hub-main", "alice", issued.PeerSessionID, 60)
	stH01.mu.Lock()
	origDeadline := stH01.leaseDeadline
	stH01.mu.Unlock()

	// Advance clock by 59s -> transient revoke failure must preserve origDeadline (only 1s left, NOT 60s!).
	advanceClock(59 * time.Second)
	ctrl.mu.Lock()
	ctrl.revokeErrOnce = fleet.ErrUnavailable
	ctrl.mu.Unlock()
	transientFailRevoke, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-rev-fail-once",
		Action:          federation.ActionLiveRevoke,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
	})
	if err := client.RevokeLiveSession(context.Background(), transientFailRevoke, issued.PeerSessionID); !errors.Is(err, fleet.ErrUnavailable) {
		t.Fatalf("expected transient ErrUnavailable on revoke, got %v", err)
	}
	stAfterFail := peerSrv.getOrCreateLeaseState(issued.PeerSessionID)
	if stAfterFail != stH01 {
		t.Fatalf("R3-02: sessionLeaseState must not be replaced while revoke fails")
	}
	stAfterFail.mu.Lock()
	rearmed := stAfterFail.timer != nil
	keptDeadline := stAfterFail.leaseDeadline
	stAfterFail.mu.Unlock()
	if !rearmed || !keptDeadline.Equal(origDeadline) {
		t.Fatalf("R3-02: transient revoke failure must preserve exact origDeadline (%v), got rearmed=%v deadline=%v", origDeadline, rearmed, keptDeadline)
	}

	// Advance clock past origDeadline (+2s) and fail revoke again -> MUST immediately downgrade to view!
	ctrl.mu.Lock()
	entNow := ctrl.liveSessions[issued.PeerSessionID]
	entNow.mode = fleet.AccessModeControl
	ctrl.liveSessions[issued.PeerSessionID] = entNow
	ctrl.revokeErrOnce = fleet.ErrUnavailable
	ctrl.mu.Unlock()
	advanceClock(2 * time.Second)
	transientFailPastDeadline, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-rev-fail-past",
		Action:          federation.ActionLiveRevoke,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
	})
	if err := client.RevokeLiveSession(context.Background(), transientFailPastDeadline, issued.PeerSessionID); !errors.Is(err, fleet.ErrUnavailable) {
		t.Fatalf("expected transient ErrUnavailable on revoke past deadline, got %v", err)
	}
	ctrl.mu.Lock()
	modeAfterExpired := ctrl.liveSessions[issued.PeerSessionID].mode
	ctrl.mu.Unlock()
	if modeAfterExpired != fleet.AccessModeView {
		t.Fatalf("R3-02: expected immediate safety downgrade to view when deadline already elapsed, got %q", modeAfterExpired)
	}

	// R3-02 / M14: Prove independent hard-deadline enforcement EVEN WHEN
	// RevokeLiveSession COMPLETELY IGNORES context cancellation AND a concurrent
	// handleLiveMode request arrives during the blocked revoke!
	ctrl.mu.Lock()
	entBlock := ctrl.liveSessions[issued.PeerSessionID]
	entBlock.mode = fleet.AccessModeControl
	ctrl.liveSessions[issued.PeerSessionID] = entBlock
	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	ctrl.blockRevokeEntered = enteredCh
	ctrl.blockRevokeRelease = releaseCh
	ctrl.mu.Unlock()
	stH01.mu.Lock()
	peerSrv.armControlLeaseTimerUntilLocked(stH01, "fed-peer-h01:hub-main", "alice", issued.PeerSessionID, testClock().Add(80*time.Millisecond))
	stH01.mu.Unlock()

	blockedRevokeTok, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-rev-blocked-ignore-ctx",
		Action:          federation.ActionLiveRevoke,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
	})
	revokeDone := make(chan error, 1)
	go func() {
		revokeDone <- client.RevokeLiveSession(context.Background(), blockedRevokeTok, issued.PeerSessionID)
	}()
	// Wait until ctx-ignoring RevokeLiveSession is actively blocked inside controller!
	<-enteredCh

	// 1) Concurrent handleLiveMode during blocked revoke MUST fail closed (409) without re-arming control!
	concurrentModeTok, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-mode-during-revoke",
		Action:          federation.ActionLiveMode,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
		ExpectedWSGen:   4,
		ExpectedSlotGen: 7,
		AccessMode:      fleet.AccessModeControl,
	})
	if _, err := client.UpdateLiveSessionMode(context.Background(), concurrentModeTok, issued.PeerSessionID, federation.LiveModeUpdateRequest{
		AccessMode:             fleet.AccessModeControl,
		AllowControl:           true,
		ControlLeaseTTLSeconds: 60,
	}); !errors.Is(err, fleet.ErrGenerationConflict) {
		close(releaseCh)
		t.Fatalf("R3-02: expected 409 conflict on concurrent mode transition during blocked revoke, got %v", err)
	}

	// 2) WHILE RevokeLiveSession is STILL blocked (releaseCh NOT closed yet!),
	//    the independent hard-deadline lease timer MUST fire at ~80ms and
	//    downgrade the session to AccessModeView WITHOUT waiting for revoke!
	downgraded := false
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		ctrl.mu.Lock()
		m := ctrl.liveSessions[issued.PeerSessionID].mode
		ctrl.mu.Unlock()
		if m == fleet.AccessModeView {
			downgraded = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(releaseCh)
	<-revokeDone
	if !downgraded {
		t.Fatalf("R3-02: independent lease timer failed to downgrade control session while ctx-ignoring RevokeLiveSession was blocked")
	}

	// H01: Valid fully-bound revoke returns exact raw HTTP 204 No Content AND deletes session!
	goodRevoke, _ := signer.Sign(federation.DelegationClaims{
		Audience:        "peer-h01",
		OperationID:     "op-rev-ok",
		Action:          federation.ActionLiveRevoke,
		ActorSubject:    "alice",
		SourceEpoch:     "ep-h01",
		PeerSessionID:   issued.PeerSessionID,
		WorkspaceHandle: wsHandle,
		SlotHandle:      slotHandle,
	})
	goodReq, err := client.newRequest(context.Background(), http.MethodDelete, "/federation/v1/live-sessions/"+issued.PeerSessionID, goodRevoke, nil)
	if err != nil {
		t.Fatalf("newRequest goodRevoke: %v", err)
	}
	goodResp, err := client.httpClient.Do(goodReq)
	if err != nil {
		t.Fatalf("raw goodRevoke: %v", err)
	}
	_ = goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusNoContent {
		t.Fatalf("H01: expected exact HTTP 204 No Content on valid revoke, got %d", goodResp.StatusCode)
	}
	ctrl.mu.Lock()
	_, stillExists := ctrl.liveSessions[issued.PeerSessionID]
	ctrl.mu.Unlock()
	if stillExists {
		t.Fatalf("H01: expected session removed after 204 revoke")
	}
}

func TestBridgeLiveWebSocketBoundedCloseOnStalledClient(t *testing.T) {
	pki := generateTestPKI(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	peerRedactor, _ := fleet.NewRedactor(nil)
	peerProj, err := fleet.NewProjection(fleet.ProjectionConfig{StaleAfter: 30 * time.Second}, []fleet.InventorySource{&localPeerSource{
		snap: fleet.SourceSnapshot{
			ObservedAt: now,
			Workspaces: []fleet.RawWorkspace{{
				TenantID:    "tenant-a",
				WorkspaceID: "ws-1",
				Generation:  1,
				State:       "ready",
				CreatedAt:   now.Add(-time.Hour),
				UpdatedAt:   now,
				Slots:       []fleet.RawSlot{{SlotID: "sl-1", CapabilityID: "desktop", State: "ready", SlotGeneration: 1}},
			}},
		},
	}}, peerRedactor, fleet.NewMetrics())
	if err != nil {
		t.Fatalf("peerProj: %v", err)
	}
	peerProj.SyncOnce(context.Background())
	ctrl := &localPeerControllers{recData: []byte("webm"), recModTime: now}
	verifier, err := federation.NewDelegationVerifier("hub-main", "peer-stall", pub, nil)
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	peerSrv, err := NewPeerServer(PeerServerOptions{
		PeerID:           "peer-stall",
		Projection:       peerProj,
		Live:             ctrl,
		Verifier:         verifier,
		RequireMTLS:      true,
		AllowedClientCNs: []string{"fleet-hub-main"},
	})
	if err != nil {
		t.Fatalf("NewPeerServer: %v", err)
	}
	defer peerSrv.Close()

	peerTS := httptest.NewUnstartedServer(peerSrv)
	peerTS.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
	}
	peerTS.StartTLS()
	defer peerTS.Close()

	client, err := NewHTTPPeerClient(ClientOptions{
		PeerID:           "peer-stall",
		ClusterAlias:     "stall",
		Endpoint:         peerTS.URL,
		CAFile:           pki.caFile,
		ClientCertFile:   pki.clientCertFile,
		ClientKeyFile:    pki.clientKeyFile,
		EnableLive:       true,
		LivenessInterval: 30 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewHTTPPeerClient: %v", err)
	}
	invSrc, err := federation.NewPeerInventorySource(client)
	if err != nil {
		t.Fatalf("NewPeerInventorySource: %v", err)
	}
	hubRedactor, _ := fleet.NewRedactor(nil)
	hubProj, err := fleet.NewProjection(fleet.ProjectionConfig{StaleAfter: 30 * time.Second}, []fleet.InventorySource{
		invSrc,
	}, hubRedactor, fleet.NewMetrics())
	if err != nil {
		t.Fatalf("hubProj: %v", err)
	}
	hubProj.SyncOnce(context.Background())
	signer, err := federation.NewDelegationSigner("hub-main", priv, 30*time.Second, nil)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	var alive atomic.Bool
	alive.Store(true)
	router, err := federation.NewRouter(federation.RouterOptions{
		Resolver:        hubProj,
		Redactor:        hubRedactor,
		Signer:          signer,
		Peers:           []federation.PeerClient{client},
		SessionLiveness: func(context.Context, string) bool { return alive.Load() },
	})
	if err != nil {
		t.Fatalf("router: %v", err)
	}
	page, err := hubProj.ListWorkspaces(fleet.WorkspaceFilter{ClusterAlias: "stall", Limit: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("ListWorkspaces: %+v err=%v", page, err)
	}
	wsRef := page.Items[0].ResourceRef
	detail, err := hubProj.GetWorkspace(wsRef)
	if err != nil || len(detail.Workspace.Slots) != 1 {
		t.Fatalf("GetWorkspace: %+v err=%v", detail, err)
	}
	slotRef := detail.Workspace.Slots[0].SlotRef
	liveSummary, err := router.IssueLiveSession(context.Background(), fleet.LiveSessionRequest{
		FleetSessionID:  "fs-stall",
		ActorSubject:    "alice",
		WorkspaceRef:    wsRef,
		SlotRef:         slotRef,
		ProtocolProfile: "product-rfb.v1",
		AccessMode:      fleet.AccessModeView,
	})
	if err != nil {
		t.Fatalf("IssueLiveSession: %v", err)
	}

	// H13 / R3-03: Test over real HTTPS/TLS with BOTH browser AND peer stalled (neither
	// reads or replies to Close frames), verifying the shared 500ms OS-socket abort!
	ctrl.stallPeerWS = true
	bridgeDone := make(chan time.Duration, 1)
	hubWS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		_ = router.ServeLiveWebSocket(w, r, "fs-stall", "alice", liveSummary.SessionID)
		bridgeDone <- time.Since(start)
	}))
	hubWS.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
	}
	hubWS.StartTLS()
	defer hubWS.Close()

	// Dial TLS browser WebSocket and NEVER read from it (simulates stalled TLS browser
	// AND stalled mTLS peer simultaneously!).
	wsURL := "wss" + strings.TrimPrefix(hubWS.URL, "https")
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	stalledBrowser, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient:   &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pki.caPool}}},
		Subprotocols: []string{"product-rfb.v1", liveSummary.ConnectSubprotocol},
	})
	if err != nil {
		t.Fatalf("dial stalled TLS browser: %v", err)
	}
	defer stalledBrowser.CloseNow()

	// Revoke session while BOTH TLS browser and mTLS peer never read/ack Close ->
	// R3-03 shared 500ms OS-socket abort (unwrapping *tls.Conn via NetConn()) must
	// return well under 750ms (never 5-15s)!
	revokeStart := time.Now()
	alive.Store(false)
	select {
	case <-bridgeDone:
		if elapsed := time.Since(revokeStart); elapsed > 750*time.Millisecond {
			t.Fatalf("expected bounded <= 750ms close on stalled TLS browser+peer, took %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("BridgeLiveWebSocket hung > 3s on stalled TLS close handshake")
	}

	// Direct deterministic verification of wsConnSlot.abort() unwrapping *tls.Conn via
	// NetConn() on a WRITE-BLOCKED socket: normal tls.Conn.Close() would block for 5s
	// attempting to write close_notify, whereas abort() tears down the raw NetConn in < 50ms!
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	wbc := &writeBlockedConn{Conn: c1, release: make(chan struct{})}
	defer close(wbc.release)
	srvTLSCh := make(chan *tls.Conn, 1)
	go func() {
		tc := tls.Server(wbc, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pki.serverCert}})
		_ = tc.Handshake()
		srvTLSCh <- tc
	}()
	cliTLS := tls.Client(c2, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1", RootCAs: pki.caPool})
	if err := cliTLS.Handshake(); err != nil {
		t.Fatalf("pipe tls handshake: %v", err)
	}
	defer cliTLS.Close()
	srvTLS := <-srvTLSCh
	// Block all future writes (simulates a full TCP send buffer / blackholed peer where
	// tls.Conn.Close()'s close_notify write would stall for 5s!).
	wbc.blockWrites.Store(true)
	slot := &wsConnSlot{}
	slot.set(srvTLS)
	abortStart := time.Now()
	slot.abort()
	if elapsed := time.Since(abortStart); elapsed >= 50*time.Millisecond {
		t.Fatalf("wsConnSlot.abort() on write-blocked *tls.Conn took %v (want < 50ms)", elapsed)
	}
}

type writeBlockedConn struct {
	net.Conn
	blockWrites atomic.Bool
	release     chan struct{}
}

func (w *writeBlockedConn) Write(p []byte) (int, error) {
	if w.blockWrites.Load() {
		<-w.release
		return 0, net.ErrClosed
	}
	return w.Conn.Write(p)
}

type extendedInventorySource struct {
	snap fleet.SourceSnapshot
}

func (s extendedInventorySource) Descriptor() fleet.SourceDescriptor {
	return fleet.SourceDescriptor{Name: "peer_extended_local"}
}

func (s extendedInventorySource) Fetch(_ context.Context) (fleet.SourceSnapshot, error) {
	return s.snap, nil
}

func TestPeerServerAtomicInventoryRoundTripIncludesInstancesRuntimesAndCatalog(t *testing.T) {
	now := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)
	peerProj, err := fleet.NewProjection(fleet.ProjectionConfig{
		StaleAfter: time.Minute,
		Clock:      func() time.Time { return now },
	}, []fleet.InventorySource{
		extendedInventorySource{
			snap: fleet.SourceSnapshot{
				ObservedAt: now,
				Runtime: &fleet.RawRuntimeSummary{
					RuntimeKind:      "docker",
					IsolationProfile: fleet.IsolationHardened,
					Healthy:          true,
					Version:          "29.10.0",
					Capabilities:     []string{"file_transfer", "exec_stream"},
					ObservedAt:       now,
				},
				Catalog: &fleet.RawCatalogSummary{
					Available:    true,
					Revision:     4,
					BuiltinTotal: 1,
					EnabledTotal: 1,
					Capabilities: []fleet.RawCatalogCapability{
						{ID: "coding", Source: "builtin", Version: "1.0.0", Category: "coding", AdapterKind: "exec", Enabled: true, WorkspaceMountMode: "rw"},
					},
				},
				Workspaces: []fleet.RawWorkspace{
					{
						WorkspaceID:      "ws-spoke-1",
						TenantID:         "ten-spoke",
						Generation:       1,
						State:            "ready",
						RuntimeKind:      "docker",
						IsolationProfile: fleet.IsolationHardened,
						Storage:          &fleet.RawStorageSummary{Backend: "docker_volume", SyncState: "local_only", Tier2Local: true},
						Slots: []fleet.RawSlot{
							{SlotID: "slot-spoke-1", CapabilityID: "coding", CapabilitySource: "builtin", SlotGeneration: 1, AccessMode: "control", State: "ready"},
						},
					},
				},
				Instances: []fleet.RawInstance{
					{InstanceID: "inst-spoke-1", RuntimeKind: "docker", IsolationProfile: fleet.IsolationHardened, WorkloadType: "shell", State: "running", StorageBackend: "ephemeral"},
				},
			},
		},
	}, nil, fleet.NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	peerProj.SyncOnce(context.Background())

	ps, err := NewPeerServer(PeerServerOptions{
		PeerID:      "spoke-1",
		SourceEpoch: "ep-spoke-1",
		Projection:  peerProj,
		BearerToken: "test-peer-token-123456",
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/federation/v1/inventory", nil)
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	req.Header.Set("Authorization", "Bearer test-peer-token-123456")
	ps.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /federation/v1/inventory status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload federation.InventoryPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode InventoryPayload: %v", err)
	}
	if len(payload.Runtimes) != 1 || payload.Runtimes[0].Version != "29.10.0" {
		t.Fatalf("missing peer runtimes in atomic inventory export: %+v", payload.Runtimes)
	}
	if len(payload.Instances) != 1 || !fleet.IsValidInstanceRef(payload.Instances[0].InstanceHandle) {
		t.Fatalf("missing peer instances in atomic inventory export: %+v", payload.Instances)
	}
	if payload.Catalog == nil || payload.Catalog.Revision != 4 || len(payload.Catalog.Capabilities) != 1 {
		t.Fatalf("missing peer catalog in atomic inventory export: %+v", payload.Catalog)
	}
}
