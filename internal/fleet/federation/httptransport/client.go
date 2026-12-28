// Package httptransport implements the hardened HTTPS/mTLS Hub<->Peer
// federation client, version-pinned HTTP 206 Range video streamer, WebSocket
// live session bridge, and PeerServer handler (ADR 0065).
//
// Containment invariant: this leaf package is the ONLY fleet package allowed
// to import github.com/coder/websocket. It never imports config, driver,
// composable, provider, product, or server packages.
package httptransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/federation"
	"github.com/shell-echo/sandbox/internal/secretfile"
)

const (
	// HeaderDelegation carries the Hub-signed Ed25519 delegation token.
	HeaderDelegation = "X-Fleet-Delegation"

	peerTicketSubprotoPrefix = "fleet-peer-ticket."
	defaultRequestTimeout    = 10 * time.Second
	defaultLivenessInterval  = 5 * time.Second // H13: 4s dial + 5s tick + 2s check = 11s < 15s SLA
	maxPeerErrorBodyBytes    = 4 << 10
)

// ClientOptions configures one hardened Hub->Peer HTTPS/mTLS federation client.
type ClientOptions struct {
	PeerID             string
	ClusterAlias       string
	Endpoint           string
	CAFile             string
	ClientCertFile     string
	ClientKeyFile      string
	BearerTokenFile    string
	TLSConfig          *tls.Config // optional prebuilt TLS config (primarily for tests)
	EnableOps          bool
	EnableFramePreview bool
	EnableLive         bool
	EnablePlayback     bool
	LiveProtocols      []string
	RequestTimeout     time.Duration
	LivenessInterval   time.Duration
}

// HTTPPeerClient is the hardened HTTPS/mTLS implementation of federation.PeerClient
// and all focused optional capability peer clients (ADR 0065).
type HTTPPeerClient struct {
	peerID           string
	clusterAlias     string
	baseURL          *url.URL
	bearerToken      string
	httpClient       *http.Client
	wsHTTPClient     *http.Client
	enableOps        bool
	enableFrame      bool
	enableLive       bool
	enablePlayback   bool
	liveProtocols    []string
	livenessInterval time.Duration
}

// Compile-time interface assertions.
var (
	_ federation.PeerClient          = (*HTTPPeerClient)(nil)
	_ federation.PeerOpsClient       = (*HTTPPeerClient)(nil)
	_ federation.PeerFrameClient     = (*HTTPPeerClient)(nil)
	_ federation.PeerLiveClient      = (*HTTPPeerClient)(nil)
	_ federation.PeerRecordingClient = (*HTTPPeerClient)(nil)
)

// NewHTTPPeerClient constructs a hardened HTTPS/mTLS federation peer client.
func NewHTTPPeerClient(opts ClientOptions) (*HTTPPeerClient, error) {
	peerID := strings.TrimSpace(opts.PeerID)
	if !fleet.IsValidClusterAlias(peerID) {
		return nil, fmt.Errorf("invalid federation peer id %q", peerID)
	}
	alias := strings.TrimSpace(opts.ClusterAlias)
	if alias == "" {
		alias = peerID
	}
	if !fleet.IsValidClusterAlias(alias) {
		return nil, fmt.Errorf("invalid federation cluster_alias %q", alias)
	}
	baseURL, err := validatePeerEndpoint(opts.Endpoint)
	if err != nil {
		return nil, err
	}

	tlsCfg, err := buildClientTLSConfig(opts)
	if err != nil {
		return nil, err
	}

	var bearer string
	if strings.TrimSpace(opts.BearerTokenFile) != "" {
		raw, err := readSecretTokenFile(opts.BearerTokenFile)
		if err != nil {
			return nil, fmt.Errorf("load federation peer bearer token: %w", err)
		}
		bearer = raw
	}
	// Require at least one strong peer authentication credential (mTLS cert or bearer token).
	if len(tlsCfg.Certificates) == 0 && tlsCfg.GetClientCertificate == nil && bearer == "" {
		return nil, errors.New("federation peer client requires mTLS client certificate and/or bearer_token_file")
	}

	timeout := opts.RequestTimeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	livenessInterval := opts.LivenessInterval
	if livenessInterval <= 0 {
		livenessInterval = defaultLivenessInterval
	}

	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	baseTransport := &http.Transport{
		Proxy:                 nil, // NEVER inherit HTTP_PROXY / HTTPS_PROXY (SSRF / hijack protection)
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	wsTransport := baseTransport.Clone()
	wsTransport.ResponseHeaderTimeout = 10 * time.Second
	wsDialer := &net.Dialer{Timeout: wsDialTimeout, KeepAlive: 30 * time.Second}
	wsTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := wsDialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if slot, ok := ctx.Value(wsConnSlotKey{}).(*wsConnSlot); ok && slot != nil {
			slot.set(conn)
		}
		return conn, nil
	}

	protocols := make([]string, 0, len(opts.LiveProtocols))
	for _, p := range opts.LiveProtocols {
		p = strings.TrimSpace(p)
		if p == "product-terminal.v1" || p == "product-rfb.v1" {
			protocols = append(protocols, p)
		}
	}
	if opts.EnableLive && len(protocols) == 0 {
		protocols = []string{"product-rfb.v1", "product-terminal.v1"}
	}

	return &HTTPPeerClient{
		peerID:       peerID,
		clusterAlias: alias,
		baseURL:      baseURL,
		bearerToken:  bearer,
		httpClient: &http.Client{
			Transport:     baseTransport,
			Timeout:       timeout,
			CheckRedirect: noRedirect,
		},
		wsHTTPClient: &http.Client{
			Transport:     wsTransport,
			Timeout:       0, // WebSocket stream lifetime governed by request context
			CheckRedirect: noRedirect,
		},
		enableOps:        opts.EnableOps,
		enableFrame:      opts.EnableFramePreview,
		enableLive:       opts.EnableLive,
		enablePlayback:   opts.EnablePlayback,
		liveProtocols:    protocols,
		livenessInterval: livenessInterval,
	}, nil
}

func (c *HTTPPeerClient) PeerID() string             { return c.peerID }
func (c *HTTPPeerClient) ClusterAlias() string       { return c.clusterAlias }
func (c *HTTPPeerClient) SupportsOps() bool          { return c.enableOps }
func (c *HTTPPeerClient) SupportsFramePreview() bool { return c.enableFrame }
func (c *HTTPPeerClient) SupportsLive() bool         { return c.enableLive }
func (c *HTTPPeerClient) SupportsRecording() bool    { return c.enablePlayback }

func (c *HTTPPeerClient) SupportedProtocols() []string {
	if !c.enableLive {
		return nil
	}
	out := make([]string, len(c.liveProtocols))
	copy(out, c.liveProtocols)
	return out
}

// FetchInventory pulls sanitized /federation/v1/inventory from the remote peer.
func (c *HTTPPeerClient) FetchInventory(ctx context.Context) (federation.InventoryPayload, error) {
	var payload federation.InventoryPayload
	if err := c.doJSON(ctx, http.MethodGet, "/federation/v1/inventory", "", nil, &payload, federation.MaxInventoryBodyBytes); err != nil {
		return federation.InventoryPayload{}, err
	}
	return payload, nil
}

// ExecuteOp forwards a signed, generation-fenced emergency op to the remote peer.
func (c *HTTPPeerClient) ExecuteOp(ctx context.Context, delegation string, req federation.OpsActionRequest) (federation.OpsActionResponse, error) {
	if !c.enableOps {
		return federation.OpsActionResponse{}, fleet.ErrCapabilityDisabled
	}
	var resp federation.OpsActionResponse
	if err := c.doJSON(ctx, http.MethodPost, "/federation/v1/ops", delegation, req, &resp, federation.MaxControlBodyBytes); err != nil {
		return federation.OpsActionResponse{}, err
	}
	return resp, nil
}

// CaptureFrame requests one bounded single-slot frame image from the remote peer.
func (c *HTTPPeerClient) CaptureFrame(ctx context.Context, delegation string, req federation.FramePreviewRequest) (fleet.FramePreviewResult, error) {
	if !c.enableFrame {
		return fleet.FramePreviewResult{}, fleet.ErrCapabilityDisabled
	}
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return fleet.FramePreviewResult{}, err
	}
	httpReq, err := c.newRequest(ctx, http.MethodPost, "/federation/v1/frames", delegation, bytes.NewReader(bodyBytes))
	if err != nil {
		return fleet.FramePreviewResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fleet.FramePreviewResult{}, mapTransportErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fleet.FramePreviewResult{}, mapHTTPStatusErr(resp)
	}
	ct := strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0])
	data, err := io.ReadAll(io.LimitReader(resp.Body, federation.MaxFramePayloadBytes+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return fleet.FramePreviewResult{}, err
		}
		return fleet.FramePreviewResult{}, federation.ErrPeerUnavailable
	}
	if len(data) == 0 || len(data) > federation.MaxFramePayloadBytes {
		return fleet.FramePreviewResult{}, federation.ErrPeerProtocol
	}
	w, h, err := federation.ValidateFrameImage(ct, data)
	if err != nil {
		return fleet.FramePreviewResult{}, err
	}
	capturedAt := time.Now().UTC()
	if ts := strings.TrimSpace(resp.Header.Get("X-Fleet-Captured-At")); ts != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			capturedAt = parsed.UTC()
		}
	}
	return fleet.FramePreviewResult{
		ContentType: ct,
		Data:        data,
		Width:       w,
		Height:      h,
		Surface:     federation.SanitizeFrameSurface(strings.TrimSpace(resp.Header.Get("X-Fleet-Surface"))),
		CapturedAt:  capturedAt,
	}, nil
}

// IssueLiveSession requests a short-lived live session on the remote peer.
func (c *HTTPPeerClient) IssueLiveSession(ctx context.Context, delegation string, req federation.LiveSessionCreateRequest) (federation.LiveSessionCreateResponse, error) {
	if !c.enableLive {
		return federation.LiveSessionCreateResponse{}, fleet.ErrCapabilityDisabled
	}
	var resp federation.LiveSessionCreateResponse
	if err := c.doJSON(ctx, http.MethodPost, "/federation/v1/live-sessions", delegation, req, &resp, federation.MaxControlBodyBytes); err != nil {
		return federation.LiveSessionCreateResponse{}, err
	}
	return resp, nil
}

// UpdateLiveSessionMode toggles RFB view/control mode on the remote peer.
func (c *HTTPPeerClient) UpdateLiveSessionMode(ctx context.Context, delegation, peerSessionID string, req federation.LiveModeUpdateRequest) (federation.LiveModeUpdateResponse, error) {
	if !c.enableLive {
		return federation.LiveModeUpdateResponse{}, fleet.ErrCapabilityDisabled
	}
	if !isSafePathSegment(peerSessionID) {
		return federation.LiveModeUpdateResponse{}, fleet.ErrLiveSessionNotFound
	}
	var resp federation.LiveModeUpdateResponse
	p := "/federation/v1/live-sessions/" + url.PathEscape(peerSessionID) + "/mode"
	if err := c.doJSON(ctx, http.MethodPatch, p, delegation, req, &resp, federation.MaxControlBodyBytes); err != nil {
		return federation.LiveModeUpdateResponse{}, err
	}
	return resp, nil
}

// RevokeLiveSession terminates a live session on the remote peer.
func (c *HTTPPeerClient) RevokeLiveSession(ctx context.Context, delegation, peerSessionID string) error {
	if !c.enableLive {
		return fleet.ErrCapabilityDisabled
	}
	if !isSafePathSegment(peerSessionID) {
		return fleet.ErrLiveSessionNotFound
	}
	p := "/federation/v1/live-sessions/" + url.PathEscape(peerSessionID)
	httpReq, err := c.newRequest(ctx, http.MethodDelete, p, delegation, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return mapTransportErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return nil
	}
	return mapHTTPStatusErr(resp)
}

// ListRecordings lists sanitized slot recordings on the remote peer.
func (c *HTTPPeerClient) ListRecordings(ctx context.Context, delegation, wsHandle, slotHandle string, limit int) (federation.RecordingListResponse, error) {
	if !c.enablePlayback {
		return federation.RecordingListResponse{}, fleet.ErrCapabilityDisabled
	}
	q := url.Values{}
	q.Set("workspace_handle", wsHandle)
	q.Set("slot_handle", slotHandle)
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var resp federation.RecordingListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/federation/v1/recordings?"+q.Encode(), delegation, nil, &resp, federation.MaxControlBodyBytes); err != nil {
		return federation.RecordingListResponse{}, err
	}
	return resp, nil
}

// StartRecording starts a new slot recording on the remote peer.
func (c *HTTPPeerClient) StartRecording(ctx context.Context, delegation string, req federation.RecordingStartRequest) (federation.PeerRecordingItem, error) {
	if !c.enablePlayback {
		return federation.PeerRecordingItem{}, fleet.ErrCapabilityDisabled
	}
	var resp federation.PeerRecordingItem
	if err := c.doJSON(ctx, http.MethodPost, "/federation/v1/recordings", delegation, req, &resp, federation.MaxControlBodyBytes); err != nil {
		return federation.PeerRecordingItem{}, err
	}
	return resp, nil
}

// FinalizeRecording finalizes an active recording on the remote peer.
func (c *HTTPPeerClient) FinalizeRecording(ctx context.Context, delegation, wsHandle, slotHandle, recHandle, recVersion string) (federation.RecordingFinalizeResponse, error) {
	if !c.enablePlayback {
		return federation.RecordingFinalizeResponse{}, fleet.ErrCapabilityDisabled
	}
	if !isSafePathSegment(recHandle) {
		return federation.RecordingFinalizeResponse{}, fleet.ErrNotFound
	}
	p := "/federation/v1/recordings/" + url.PathEscape(recHandle) + "/finalize"
	body := struct {
		WorkspaceHandle  string `json:"workspace_handle,omitempty"`
		SlotHandle       string `json:"slot_handle,omitempty"`
		RecordingVersion string `json:"recording_version,omitempty"`
	}{
		WorkspaceHandle:  wsHandle,
		SlotHandle:       slotHandle,
		RecordingVersion: recVersion,
	}
	var resp federation.RecordingFinalizeResponse
	if err := c.doJSON(ctx, http.MethodPost, p, delegation, body, &resp, federation.MaxControlBodyBytes); err != nil {
		return federation.RecordingFinalizeResponse{}, err
	}
	return resp, nil
}

func (c *HTTPPeerClient) buildEndpointURL(relPath string) string {
	u := *c.baseURL
	if idx := strings.IndexByte(relPath, '?'); idx >= 0 {
		u.Path = joinCleanURLPath(c.baseURL.Path, relPath[:idx])
		u.RawQuery = relPath[idx+1:]
	} else {
		u.Path = joinCleanURLPath(c.baseURL.Path, relPath)
		u.RawQuery = ""
	}
	u.Fragment = ""
	return u.String()
}

func (c *HTTPPeerClient) newRequest(ctx context.Context, method, relPath, delegation string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.buildEndpointURL(relPath), body)
	if err != nil {
		return nil, err
	}
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	if delegation != "" {
		req.Header.Set(HeaderDelegation, delegation)
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func (c *HTTPPeerClient) doJSON(ctx context.Context, method, relPath, delegation string, reqBody, out any, maxRespBytes int64) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := c.newRequest(ctx, method, relPath, delegation, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return mapTransportErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return mapHTTPStatusErr(resp)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return err
		}
		return federation.ErrPeerUnavailable
	}
	if int64(len(raw)) > maxRespBytes {
		return federation.ErrPeerProtocol
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return federation.ErrPeerProtocol
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return federation.ErrPeerProtocol
	}
	return nil
}

type peerErrorEnvelope struct {
	Error string `json:"error"`
}

func mapHTTPStatusErr(resp *http.Response) error {
	var env peerErrorEnvelope
	if resp.Body != nil {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxPeerErrorBodyBytes))
		_ = json.Unmarshal(raw, &env)
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		if env.Error == "delegation_invalid" {
			return federation.ErrDelegationInvalid
		}
		return fleet.ErrForbiddenAction
	case http.StatusNotFound:
		if env.Error == "live_session_not_found" {
			return fleet.ErrLiveSessionNotFound
		}
		return fleet.ErrNotFound
	case http.StatusConflict:
		switch env.Error {
		case "generation_conflict":
			return fleet.ErrGenerationConflict
		case "epoch_mismatch":
			return federation.ErrEpochMismatch
		case "duplicate_operation":
			return federation.ErrDuplicateOperation
		default:
			return fleet.ErrGenerationConflict
		}
	case http.StatusPreconditionFailed:
		return federation.ErrRecordingVersion
	case http.StatusTooManyRequests:
		return fleet.ErrRateLimited
	case http.StatusNotImplemented:
		if env.Error == "capability_disabled" {
			return fleet.ErrCapabilityDisabled
		}
		return fleet.ErrUnsupportedSlot
	case http.StatusBadRequest:
		if env.Error == "ticket_invalid" {
			return fleet.ErrTicketInvalid
		}
		return fleet.ErrInvalidFilter
	case http.StatusGatewayTimeout:
		// H10: Preserve upstream timeout ambiguity as DeadlineExceeded -> outcome_unknown.
		return context.DeadlineExceeded
	case http.StatusServiceUnavailable, http.StatusBadGateway:
		return fleet.ErrUnavailable
	default:
		return federation.ErrPeerUnavailable
	}
}

func mapTransportErr(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return federation.ErrPeerUnavailable
}

func validatePeerEndpoint(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("federation peer endpoint is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid federation peer endpoint: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("federation peer endpoint must use https://")
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("federation peer endpoint must have a host and no userinfo, query, or fragment")
	}
	if strings.Contains(u.Path, "..") {
		return nil, errors.New("federation peer endpoint path must not contain path traversal")
	}
	u.Scheme = "https"
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

func buildClientTLSConfig(opts ClientOptions) (*tls.Config, error) {
	if opts.TLSConfig != nil {
		cfg := opts.TLSConfig.Clone()
		cfg.InsecureSkipVerify = false
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}
		if len(cfg.CipherSuites) == 0 {
			cfg.CipherSuites = hardenedCipherSuites()
		}
		return cfg, nil
	}
	caPath := strings.TrimSpace(opts.CAFile)
	if caPath == "" {
		return nil, errors.New("federation peer requires a pinned ca_file")
	}
	if !filepath.IsAbs(caPath) || filepath.Clean(caPath) != caPath || caPath == "/" {
		return nil, errors.New("federation peer ca_file must be a clean absolute path")
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read federation peer ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("federation peer ca_file contains no valid CA certificates")
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      pool,
		CipherSuites: hardenedCipherSuites(),
	}
	certPath := strings.TrimSpace(opts.ClientCertFile)
	keyPath := strings.TrimSpace(opts.ClientKeyFile)
	if (certPath == "") != (keyPath == "") {
		return nil, errors.New("federation peer client_cert_file and client_key_file must be set together")
	}
	if certPath != "" {
		if !filepath.IsAbs(certPath) || filepath.Clean(certPath) != certPath || !filepath.IsAbs(keyPath) || filepath.Clean(keyPath) != keyPath {
			return nil, errors.New("federation peer client cert/key paths must be clean absolute paths")
		}
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return nil, fmt.Errorf("read federation client cert: %w", err)
		}
		keyPEM, err := secretfile.Read(keyPath, 64<<10)
		if err != nil {
			return nil, fmt.Errorf("read federation client key: %w", err)
		}
		defer clear(keyPEM)
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("parse federation client keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func hardenedCipherSuites() []uint16 {
	return []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	}
}

func readSecretTokenFile(p string) (string, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
		return "", errors.New("bearer token file path must be a clean absolute path")
	}
	raw, err := secretfile.Read(p, 8<<10)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	tok := strings.TrimSpace(string(raw))
	if len(tok) < 16 {
		return "", errors.New("bearer token must be at least 16 characters")
	}
	return tok, nil
}

func joinCleanURLPath(basePath, relPath string) string {
	if basePath == "" || basePath == "/" {
		return path.Clean("/" + strings.TrimLeft(relPath, "/"))
	}
	return strings.TrimRight(basePath, "/") + "/" + strings.TrimLeft(relPath, "/")
}

func isSafePathSegment(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isOK := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !isOK {
			return false
		}
	}
	return s != "." && s != ".." && !strings.Contains(s, "..")
}
