package composable

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // RFC 6455 Sec-WebSocket-Accept mandates SHA-1
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultPreviewMaxConnsPerGrant    = 32
	defaultPreviewMaxRequestBodyBytes = 16 << 20  // 16 MiB
	defaultPreviewMaxBytesPerGrant    = 256 << 20 // 256 MiB
	defaultPreviewIdleTimeout         = 60 * time.Second
	defaultPreviewMaxActiveGrants     = 1024
	previewWSHandshakeTimeout         = 10 * time.Second
	maxPreviewWSHandshakeBytes        = 64 << 10
	previewRFC6455GUID                = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	previewRevokedSlotRetention       = 15 * time.Minute
)

// PreviewDialFunc opens an upstream stream to grant.TargetSlotID on
// grant.TargetPort (for example via ExecMuxTransport -> sandbox-slot-shim
// port-mux on Docker, or PodMTLSTransport -> supervisor on Kubernetes).
type PreviewDialFunc func(ctx context.Context, grant PreviewGrant) (net.Conn, error)

// PreviewLiveChecker optionally verifies before every proxied request/upgrade
// that both source and target slots remain Ready at their exact generations.
type PreviewLiveChecker func(ctx context.Context, grant PreviewGrant) error

// PreviewBrokerConfig configures the L7 cross-slot PreviewBroker.
type PreviewBrokerConfig struct {
	DialTarget          PreviewDialFunc
	LiveChecker         PreviewLiveChecker
	OnTargetIdle        func(slotID string, slotGen uint64) // invoked when last active grant referencing target ends
	MaxConnsPerGrant    int
	MaxActiveGrants     int
	MaxRequestBodyBytes int64
	MaxBytesPerGrant    int64
	IdleTimeout         time.Duration
	Clock               func() time.Time
}

type previewTargetKey struct {
	slotID  string
	slotGen uint64
}

type previewStreamCancel struct {
	mu      sync.Mutex
	done    bool
	aborted bool
	cancel  context.CancelFunc
	onAbort func()
}

func (c *previewStreamCancel) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done || c.aborted {
		return nil
	}
	c.aborted = true
	if c.cancel != nil {
		c.cancel()
	}
	if c.onAbort != nil {
		c.onAbort()
	}
	return nil
}

func (c *previewStreamCancel) Finish() {
	c.mu.Lock()
	c.done = true
	c.mu.Unlock()
}

// meteredPreviewConn enforces aggregate per-grant byte quotas across both
// reads and writes, aborting the connection immediately when exceeded.
type meteredPreviewConn struct {
	net.Conn
	used  *atomic.Int64
	limit int64
}

func (m *meteredPreviewConn) account(n int) error {
	if n <= 0 || m.limit <= 0 {
		return nil
	}
	if m.used.Add(int64(n)) > m.limit {
		_ = m.Conn.Close()
		return ErrPreviewQuotaExceeded
	}
	return nil
}

func (m *meteredPreviewConn) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	if qErr := m.account(n); qErr != nil {
		return n, qErr
	}
	return n, err
}

func (m *meteredPreviewConn) Write(p []byte) (int, error) {
	if m.limit > 0 && m.used.Load()+int64(len(p)) > m.limit {
		_ = m.Conn.Close()
		return 0, ErrPreviewQuotaExceeded
	}
	n, err := m.Conn.Write(p)
	if qErr := m.account(n); qErr != nil {
		return n, qErr
	}
	return n, err
}

type activePreviewEntry struct {
	grant       PreviewGrant
	bytesUsed   atomic.Int64
	activeConn  int
	conns       map[io.Closer]struct{}
	transport   *http.Transport
	expiryTimer *time.Timer
}

// PreviewBroker is the L7 HTTP/1.1 + opt-in WebSocket reverse proxy mediating
// cross-slot local previews with synthetic non-localhost hostnames, anti-DNS-
// Rebinding checks, byte/connection metering, active TTL expiry, and instant
// dual-end revocation (ADR 0066).
type PreviewBroker struct {
	cfg PreviewBrokerConfig

	idleMu        sync.Mutex // serializes OnTargetIdle re-checks cleanly outside b.mu
	mu            sync.Mutex
	closed        bool
	grants        map[string]*activePreviewEntry // grantID -> entry
	byHost        map[string]string              // previewHost -> grantID
	minPolicyRevs map[string]uint64              // tenantID+"\x00"+wsID -> minRevision
	revokedSlots  map[previewTargetKey]time.Time // tombstones defeating IssueGrant vs RevokeSlot TOCTOU
}

// NewPreviewBroker constructs a validated L7 PreviewBroker.
func NewPreviewBroker(cfg PreviewBrokerConfig) (*PreviewBroker, error) {
	if cfg.DialTarget == nil {
		return nil, errors.New("preview broker DialTarget is required")
	}
	if cfg.MaxConnsPerGrant <= 0 {
		cfg.MaxConnsPerGrant = defaultPreviewMaxConnsPerGrant
	}
	if cfg.MaxActiveGrants <= 0 {
		cfg.MaxActiveGrants = defaultPreviewMaxActiveGrants
	}
	if cfg.MaxRequestBodyBytes <= 0 {
		cfg.MaxRequestBodyBytes = defaultPreviewMaxRequestBodyBytes
	}
	if cfg.MaxBytesPerGrant <= 0 {
		cfg.MaxBytesPerGrant = defaultPreviewMaxBytesPerGrant
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultPreviewIdleTimeout
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &PreviewBroker{
		cfg:           cfg,
		grants:        make(map[string]*activePreviewEntry),
		byHost:        make(map[string]string),
		minPolicyRevs: make(map[string]uint64),
		revokedSlots:  make(map[previewTargetKey]time.Time),
	}, nil
}

func (b *PreviewBroker) isSlotRevokedLocked(slotID string, slotGen uint64) bool {
	if _, ok := b.revokedSlots[previewTargetKey{slotID: slotID, slotGen: slotGen}]; ok {
		return true
	}
	if _, ok := b.revokedSlots[previewTargetKey{slotID: slotID, slotGen: 0}]; ok {
		return true
	}
	return false
}

func (b *PreviewBroker) pruneRevokedSlotsLocked(now time.Time) {
	if len(b.revokedSlots) < 512 {
		return
	}
	cutoff := now.Add(-previewRevokedSlotRetention)
	for k, ts := range b.revokedSlots {
		if ts.Before(cutoff) {
			delete(b.revokedSlots, k)
		}
	}
}

// IssueGrant validates and registers a new PreviewGrant, minting its unique
// GrantID and synthetic p<port>-<lease8>.preview.sandbox.internal hostname,
// and scheduling an active expiry timer so streams can never outlive ExpiresAt.
func (b *PreviewBroker) IssueGrant(g PreviewGrant, ttl time.Duration) (PreviewGrant, error) {
	if g.TenantID == "" || g.WorkspaceID == "" || g.WorkspaceGeneration == 0 {
		return PreviewGrant{}, fmt.Errorf("%w: tenant_id, workspace_id, and workspace_generation are required", ErrPreviewDenied)
	}
	if g.SourceSlotID == "" || g.SourceSlotGen == 0 || g.TargetSlotID == "" || g.TargetSlotGen == 0 {
		return PreviewGrant{}, fmt.Errorf("%w: source and target slot IDs and generations are required", ErrPreviewDenied)
	}
	if g.SourceSlotID == g.TargetSlotID {
		return PreviewGrant{}, fmt.Errorf("%w: source and target slot must differ", ErrPreviewDenied)
	}
	if IsReservedPreviewPort(g.TargetPort) {
		return PreviewGrant{}, fmt.Errorf("%w: port %d", ErrPreviewPortForbidden, g.TargetPort)
	}
	proto := strings.ToLower(strings.TrimSpace(g.Protocol))
	if proto == "" {
		proto = PreviewProtocolHTTP
	}
	if proto != PreviewProtocolHTTP && proto != PreviewProtocolWS {
		return PreviewGrant{}, fmt.Errorf("%w: protocol must be http or ws", ErrPreviewDenied)
	}
	if ttl <= 0 {
		ttl = defaultPreviewGrantTTL
	}
	if ttl < 10*time.Second || ttl > maxPreviewGrantTTL {
		return PreviewGrant{}, fmt.Errorf("%w: preview TTL must be between 10s and %s", ErrPreviewDenied, maxPreviewGrantTTL)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return PreviewGrant{}, ErrPreviewDisabled
	}
	if len(b.grants) >= b.cfg.MaxActiveGrants {
		return PreviewGrant{}, ErrPreviewQuotaExceeded
	}
	if b.isSlotRevokedLocked(g.SourceSlotID, g.SourceSlotGen) || b.isSlotRevokedLocked(g.TargetSlotID, g.TargetSlotGen) {
		return PreviewGrant{}, fmt.Errorf("%w: source or target slot generation already revoked", ErrPreviewDenied)
	}
	polKey := g.TenantID + "\x00" + g.WorkspaceID
	if minRev := b.minPolicyRevs[polKey]; g.PolicyRevision < minRev {
		return PreviewGrant{}, fmt.Errorf("%w: policy revision %d is below active minimum %d", ErrPreviewDenied, g.PolicyRevision, minRev)
	}

	var grantID, previewHost string
	for attempt := 0; attempt < 8; attempt++ {
		id, host, err := generatePreviewIdentifiers(g.TargetPort)
		if err != nil {
			return PreviewGrant{}, err
		}
		if _, dupID := b.grants[id]; dupID {
			continue
		}
		if _, dupHost := b.byHost[host]; dupHost {
			continue
		}
		grantID, previewHost = id, host
		break
	}
	if grantID == "" {
		return PreviewGrant{}, errors.New("failed to allocate unique preview host identifier")
	}

	now := b.cfg.Clock()
	g.GrantID = grantID
	g.Protocol = proto
	g.AllowWebSocket = g.AllowWebSocket || proto == PreviewProtocolWS
	g.PreviewHost = previewHost
	g.CreatedAt = now
	g.ExpiresAt = now.Add(ttl)

	ent := &activePreviewEntry{
		grant: g,
		conns: make(map[io.Closer]struct{}),
	}
	ent.expiryTimer = time.AfterFunc(ttl, func() {
		b.RevokeGrant(g.GrantID)
	})
	b.grants[g.GrantID] = ent
	b.byHost[g.PreviewHost] = g.GrantID
	return g, nil
}

// GetGrant returns an active, non-expired grant by ID.
func (b *PreviewBroker) GetGrant(grantID string) (PreviewGrant, bool) {
	now := b.cfg.Clock()
	b.mu.Lock()
	ent, ok := b.grants[grantID]
	if !ok {
		b.mu.Unlock()
		return PreviewGrant{}, false
	}
	if !now.Before(ent.grant.ExpiresAt) {
		b.mu.Unlock()
		b.RevokeGrant(grantID)
		return PreviewGrant{}, false
	}
	g := ent.grant
	b.mu.Unlock()
	return g, true
}

// HasActiveSlot reports whether any non-expired preview grant or active
// HTTP/WebSocket preview connection references (slotID, slotGen) as either
// source or target so the idle reaper does not tear down an active preview.
func (b *PreviewBroker) HasActiveSlot(slotID string, slotGen uint64) bool {
	if b == nil || slotID == "" {
		return false
	}
	now := b.cfg.Clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ent := range b.grants {
		if ent.activeConn <= 0 && !now.Before(ent.grant.ExpiresAt) {
			continue
		}
		g := ent.grant
		if (g.SourceSlotID == slotID && (slotGen == 0 || g.SourceSlotGen == slotGen)) ||
			(g.TargetSlotID == slotID && (slotGen == 0 || g.TargetSlotGen == slotGen)) {
			return true
		}
	}
	return false
}

// SweepExpired actively evicts any grants past ExpiresAt (useful for manual or
// fake-clock testing in addition to per-grant expiry timers).
func (b *PreviewBroker) SweepExpired() int {
	now := b.cfg.Clock()
	return b.revokeMatching(func(g PreviewGrant) bool {
		return !now.Before(g.ExpiresAt)
	})
}

// ActiveGrantCount reports the number of currently registered non-expired grants.
func (b *PreviewBroker) ActiveGrantCount() int {
	now := b.cfg.Clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, ent := range b.grants {
		if now.Before(ent.grant.ExpiresAt) {
			n++
		}
	}
	return n
}

// RevokeGrantForTenant revokes grantID after verifying non-empty tenant ownership.
func (b *PreviewBroker) RevokeGrantForTenant(tenantID, grantID string) error {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(grantID) == "" {
		return ErrPreviewNotFound
	}
	b.mu.Lock()
	ent, ok := b.grants[grantID]
	if !ok || ent.grant.TenantID != tenantID {
		b.mu.Unlock()
		return ErrPreviewNotFound
	}
	b.mu.Unlock()
	b.RevokeGrant(grantID)
	return nil
}

// RevokeGrant immediately invalidates grantID and closes all active HTTP
// streams, WebSocket tunnels, and pooled upstream connections bound to it.
func (b *PreviewBroker) RevokeGrant(grantID string) int {
	return b.revokeMatching(func(g PreviewGrant) bool {
		return g.GrantID == grantID
	})
}

// RevokeSlot records a revoked-slot tombstone and immediately revokes EVERY
// PreviewGrant where (slotID, slotGen) is EITHER source or target.
func (b *PreviewBroker) RevokeSlot(slotID string, slotGen uint64) int {
	if slotID == "" {
		return 0
	}
	now := b.cfg.Clock()
	b.mu.Lock()
	b.pruneRevokedSlotsLocked(now)
	b.revokedSlots[previewTargetKey{slotID: slotID, slotGen: slotGen}] = now
	b.mu.Unlock()

	return b.revokeMatching(func(g PreviewGrant) bool {
		srcMatch := g.SourceSlotID == slotID && (slotGen == 0 || g.SourceSlotGen == slotGen)
		dstMatch := g.TargetSlotID == slotID && (slotGen == 0 || g.TargetSlotGen == slotGen)
		return srcMatch || dstMatch
	})
}

// RevokeWorkspace immediately revokes all PreviewGrants for (tenantID, workspaceID)
// (scoped to wsGen when wsGen != 0).
func (b *PreviewBroker) RevokeWorkspace(tenantID, workspaceID string, wsGen uint64) int {
	return b.revokeMatching(func(g PreviewGrant) bool {
		return (tenantID == "" || g.TenantID == tenantID) && g.WorkspaceID == workspaceID &&
			(wsGen == 0 || g.WorkspaceGeneration == wsGen)
	})
}

// RevokeBelowPolicyRevision raises the minimum policy revision for
// (tenantID, workspaceID) and immediately terminates all active PreviewGrants
// carrying an older PolicyRevision.
func (b *PreviewBroker) RevokeBelowPolicyRevision(tenantID, workspaceID string, minRevision uint64) int {
	b.mu.Lock()
	if len(b.minPolicyRevs) >= 4096 {
		clear(b.minPolicyRevs)
	}
	polKey := tenantID + "\x00" + workspaceID
	if minRevision > b.minPolicyRevs[polKey] {
		b.minPolicyRevs[polKey] = minRevision
	}
	b.mu.Unlock()
	return b.revokeMatching(func(g PreviewGrant) bool {
		return g.TenantID == tenantID && g.WorkspaceID == workspaceID && g.PolicyRevision < minRevision
	})
}

// Close shuts down the PreviewBroker and terminates all active grants and streams.
func (b *PreviewBroker) Close() error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	b.revokeMatching(func(PreviewGrant) bool { return true })
	return nil
}

func (b *PreviewBroker) revokeMatching(match func(PreviewGrant) bool) int {
	var (
		toClose         []io.Closer
		transports      []*http.Transport
		affectedTargets []previewTargetKey
		revoked         int
	)

	b.mu.Lock()
	seenTargets := make(map[previewTargetKey]struct{})
	for id, ent := range b.grants {
		if !match(ent.grant) {
			continue
		}
		revoked++
		if ent.expiryTimer != nil {
			ent.expiryTimer.Stop()
		}
		delete(b.grants, id)
		delete(b.byHost, ent.grant.PreviewHost)
		tk := previewTargetKey{slotID: ent.grant.TargetSlotID, slotGen: ent.grant.TargetSlotGen}
		if _, seen := seenTargets[tk]; !seen {
			seenTargets[tk] = struct{}{}
			affectedTargets = append(affectedTargets, tk)
		}
		for c := range ent.conns {
			toClose = append(toClose, c)
		}
		ent.conns = nil
		if ent.transport != nil {
			transports = append(transports, ent.transport)
			ent.transport = nil
		}
	}
	b.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	for _, tr := range transports {
		tr.CloseIdleConnections()
	}
	if b.cfg.OnTargetIdle != nil && len(affectedTargets) > 0 {
		// Serialize OnTargetIdle notifications and re-verify under b.mu that no
		// sibling grant was concurrently issued for tk before invoking callback.
		b.idleMu.Lock()
		for _, tk := range affectedTargets {
			b.mu.Lock()
			stillUsed := false
			for _, ent := range b.grants {
				if ent.grant.TargetSlotID == tk.slotID && ent.grant.TargetSlotGen == tk.slotGen {
					stillUsed = true
					break
				}
			}
			b.mu.Unlock()
			if !stillUsed {
				b.cfg.OnTargetIdle(tk.slotID, tk.slotGen)
			}
		}
		b.idleMu.Unlock()
	}
	return revoked
}

func stripHostPortLower(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func isPreviewWSUpgrade(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

func isPreviewMutatingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func previewOriginMatchesRequest(rawOrigin string, r *http.Request, expectedHost string) bool {
	if rawOrigin == "" || rawOrigin == "null" {
		return false
	}
	u, err := url.Parse(rawOrigin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !strings.EqualFold(u.Hostname(), expectedHost) {
		return false
	}
	// Require exact RFC 6454 port parity against r.Host when port is present.
	reqPort := ""
	if _, p, err := net.SplitHostPort(strings.TrimSpace(r.Host)); err == nil {
		reqPort = p
	}
	origPort := u.Port()
	if reqPort != "" && origPort != "" && reqPort != origPort {
		return false
	}
	if reqPort == "" && origPort != "" && !((u.Scheme == "http" && origPort == "80") || (u.Scheme == "https" && origPort == "443")) {
		return false
	}
	return true
}

func computePreviewWSAccept(key string) string {
	h := sha1.New() //nolint:gosec // RFC 6455 Sec-WebSocket-Accept
	_, _ = h.Write([]byte(key))
	_, _ = h.Write([]byte(previewRFC6455GUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func validPreviewWSKey(key string) bool {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	return err == nil && len(raw) == 16
}

func setPreviewSecurityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
}

// ServeHTTP handles L7 HTTP/1.1 and opt-in WebSocket preview requests routed
// to a synthetic p<port>-<lease8>.preview.sandbox.internal host.
func (b *PreviewBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setPreviewSecurityHeaders(w.Header())

	host := stripHostPortLower(r.Host)
	if !ValidatePreviewHost(host) {
		http.Error(w, "invalid preview host", http.StatusForbidden)
		return
	}

	now := b.cfg.Clock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		http.Error(w, "preview broker closed", http.StatusServiceUnavailable)
		return
	}
	grantID, ok := b.byHost[host]
	if !ok {
		b.mu.Unlock()
		http.Error(w, "preview grant unavailable", http.StatusForbidden)
		return
	}
	ent, ok := b.grants[grantID]
	if !ok || !now.Before(ent.grant.ExpiresAt) {
		b.mu.Unlock()
		if ok {
			b.RevokeGrant(grantID)
		}
		http.Error(w, "preview grant expired", http.StatusForbidden)
		return
	}
	grant := ent.grant
	if ent.bytesUsed.Load() >= b.cfg.MaxBytesPerGrant {
		b.mu.Unlock()
		http.Error(w, "preview byte quota exceeded", http.StatusTooManyRequests)
		return
	}
	b.mu.Unlock()

	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		http.Error(w, "forbidden cross-site preview request", http.StatusForbidden)
		return
	}

	isWS := isPreviewWSUpgrade(r)
	if isWS {
		if !grant.AllowWebSocket {
			http.Error(w, "websocket preview forbidden by grant", http.StatusForbidden)
			return
		}
		if !previewOriginMatchesRequest(r.Header.Get("Origin"), r, grant.PreviewHost) {
			http.Error(w, "forbidden preview websocket origin", http.StatusForbidden)
			return
		}
	} else {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if !previewOriginMatchesRequest(origin, r, grant.PreviewHost) {
				http.Error(w, "forbidden cross-origin preview request", http.StatusForbidden)
				return
			}
		} else if isPreviewMutatingMethod(r.Method) && r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			http.Error(w, "forbidden preview request missing origin proof", http.StatusForbidden)
			return
		}
	}

	if b.cfg.LiveChecker != nil {
		if err := b.cfg.LiveChecker(r.Context(), grant); err != nil {
			http.Error(w, "preview slot unavailable", http.StatusForbidden)
			return
		}
	}

	if isWS {
		b.proxyPreviewWS(w, r, grant)
		return
	}
	b.proxyPreviewHTTP(w, r, grant)
}

func (b *PreviewBroker) registerGrantCloser(grantID string, c io.Closer) (unregister func(), ent *activePreviewEntry, ok bool) {
	now := b.cfg.Clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return func() {}, nil, false
	}
	e, exists := b.grants[grantID]
	if !exists || e.conns == nil || !now.Before(e.grant.ExpiresAt) {
		return func() {}, nil, false
	}
	if e.activeConn >= b.cfg.MaxConnsPerGrant {
		return func() {}, nil, false
	}
	e.conns[c] = struct{}{}
	e.activeConn++

	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			if cur, exists := b.grants[grantID]; exists && cur == e {
				if cur.conns != nil {
					delete(cur.conns, c)
				}
				if cur.activeConn > 0 {
					cur.activeConn--
				}
			}
			b.mu.Unlock()
		})
	}, e, true
}

func (b *PreviewBroker) transportForGrant(grant PreviewGrant) (*http.Transport, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrPreviewDisabled
	}
	ent, ok := b.grants[grant.GrantID]
	if !ok {
		return nil, ErrPreviewNotFound
	}
	if ent.transport != nil {
		return ent.transport, nil
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, err := b.cfg.DialTarget(ctx, grant)
			if err != nil {
				return nil, err
			}
			return &meteredPreviewConn{
				Conn:  raw,
				used:  &ent.bytesUsed,
				limit: b.cfg.MaxBytesPerGrant,
			}, nil
		},
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       b.cfg.IdleTimeout,
		ResponseHeaderTimeout: 30 * time.Second,
		DisableCompression:    true,
	}
	ent.transport = tr
	return tr, nil
}

func (b *PreviewBroker) proxyPreviewHTTP(w http.ResponseWriter, r *http.Request, grant PreviewGrant) {
	tr, err := b.transportForGrant(grant)
	if err != nil {
		http.Error(w, "preview grant unavailable", http.StatusForbidden)
		return
	}

	reqCtx, cancel := context.WithDeadline(r.Context(), grant.ExpiresAt)
	rc := http.NewResponseController(w)
	closer := &previewStreamCancel{
		cancel: cancel,
		onAbort: func() {
			past := time.Now().Add(-time.Second)
			_ = rc.SetWriteDeadline(past)
			_ = rc.SetReadDeadline(past)
		},
	}
	unreg, _, allowed := b.registerGrantCloser(grant.GrantID, closer)
	if !allowed {
		cancel()
		http.Error(w, "preview connection limit or revoked", http.StatusTooManyRequests)
		return
	}
	defer func() {
		closer.Finish()
		unreg()
		cancel()
		// Close any connection returned to tr's idle pool if the grant was
		// concurrently revoked while this request was finishing.
		b.mu.Lock()
		_, stillActive := b.grants[grant.GrantID]
		b.mu.Unlock()
		if !stillActive {
			tr.CloseIdleConnections()
		}
	}()

	r.Body = http.MaxBytesReader(w, r.Body, b.cfg.MaxRequestBodyBytes)
	targetHost := "localhost:" + strconv.Itoa(grant.TargetPort)

	proxy := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = targetHost
			pr.Out.Host = targetHost
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Forwarded-Host")
			pr.Out.Header.Del("X-Forwarded-Proto")
			pr.Out.Header.Del("Forwarded")
			pr.Out.Header.Del("Proxy-Authorization")
			pr.Out.Header.Del("Proxy-Connection")
		},
		ModifyResponse: func(resp *http.Response) error {
			// Strip permissive dev-server CORS headers and enforce security headers.
			resp.Header.Del("Access-Control-Allow-Origin")
			resp.Header.Del("Access-Control-Allow-Credentials")
			resp.Header.Del("Access-Control-Allow-Headers")
			resp.Header.Del("Access-Control-Allow-Methods")
			setPreviewSecurityHeaders(resp.Header)
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			if errors.Is(proxyErr, ErrPreviewQuotaExceeded) {
				http.Error(rw, "preview byte quota exceeded", http.StatusTooManyRequests)
				return
			}
			http.Error(rw, "preview target unreachable", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r.WithContext(reqCtx))
}

func (b *PreviewBroker) proxyPreviewWS(w http.ResponseWriter, r *http.Request, grant PreviewGrant) {
	// Strict RFC 6455 pre-upgrade validation preventing HTTP request smuggling
	// and arbitrary non-WebSocket 101 protocol switching.
	if r.Method != http.MethodGet {
		http.Error(w, "websocket upgrade requires GET", http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "websocket upgrade must not carry a request body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		http.Error(w, "unsupported websocket version", http.StatusBadRequest)
		return
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if !validPreviewWSKey(wsKey) {
		http.Error(w, "invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}
	expectedAccept := computePreviewWSAccept(wsKey)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return
	}

	hsCtx, hsCancel := context.WithTimeout(r.Context(), previewWSHandshakeTimeout)
	rawUp, err := b.cfg.DialTarget(hsCtx, grant)
	hsCancel()
	if err != nil {
		http.Error(w, "preview target unreachable", http.StatusBadGateway)
		return
	}

	dc := &previewDualCloser{a: rawUp}
	unreg, ent, allowed := b.registerGrantCloser(grant.GrantID, dc)
	if !allowed {
		_ = rawUp.Close()
		http.Error(w, "preview connection limit or revoked", http.StatusTooManyRequests)
		return
	}
	defer func() {
		unreg()
		_ = dc.Close()
	}()

	upConn := &meteredPreviewConn{
		Conn:  rawUp,
		used:  &ent.bytesUsed,
		limit: b.cfg.MaxBytesPerGrant,
	}

	hsDeadline := time.Now().Add(previewWSHandshakeTimeout)
	if grant.ExpiresAt.Before(hsDeadline) {
		hsDeadline = grant.ExpiresAt
	}
	_ = upConn.SetDeadline(hsDeadline)

	outReq := r.Clone(r.Context())
	outReq.URL.Scheme = ""
	outReq.URL.Host = ""
	outReq.RequestURI = ""
	outReq.Body = http.NoBody
	outReq.ContentLength = 0
	outReq.TransferEncoding = nil
	outReq.Host = "localhost:" + strconv.Itoa(grant.TargetPort)
	outReq.Header.Del("X-Forwarded-For")
	outReq.Header.Del("X-Forwarded-Host")
	outReq.Header.Del("X-Forwarded-Proto")
	outReq.Header.Del("Forwarded")
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")
	if err := outReq.Write(upConn); err != nil {
		http.Error(w, "preview websocket handshake failed", http.StatusBadGateway)
		return
	}

	limitedUp := &io.LimitedReader{R: upConn, N: maxPreviewWSHandshakeBytes}
	upReader := bufio.NewReaderSize(limitedUp, 16<<10)
	resp, err := http.ReadResponse(upReader, outReq)
	if err != nil {
		http.Error(w, "preview websocket handshake failed", http.StatusBadGateway)
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.CopyN(w, resp.Body, maxPreviewWSHandshakeBytes)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket") ||
		!strings.Contains(strings.ToLower(resp.Header.Get("Connection")), "upgrade") ||
		subtle.ConstantTimeCompare([]byte(strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept"))), []byte(expectedAccept)) != 1 {
		_ = resp.Body.Close()
		http.Error(w, "invalid upstream websocket handshake", http.StatusBadGateway)
		return
	}
	resp.Body = http.NoBody

	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		return
	}
	if !dc.SetSecond(clientConn) {
		return
	}

	// Enforce hard grant expiry deadline on BOTH sides of the hijacked tunnel.
	_ = upConn.SetDeadline(grant.ExpiresAt)
	_ = clientConn.SetDeadline(grant.ExpiresAt)

	if err := resp.Write(clientRW); err != nil {
		return
	}
	if err := clientRW.Flush(); err != nil {
		return
	}

	// Drain any bytes buffered inside upReader before switching to direct upConn reads.
	bufferedUp := io.MultiReader(upReader, upConn)
	limitedUp.N = 0

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientRW)
		_ = dc.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, bufferedUp)
		_ = dc.Close()
	}()
	wg.Wait()
}

type previewDualCloser struct {
	mu     sync.Mutex
	closed bool
	a, b   io.Closer
}

func (d *previewDualCloser) SetSecond(c io.Closer) bool {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = c.Close()
		return false
	}
	d.b = c
	d.mu.Unlock()
	return true
}

func (d *previewDualCloser) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	a, b := d.a, d.b
	d.mu.Unlock()
	if a != nil {
		_ = a.Close()
	}
	if b != nil {
		_ = b.Close()
	}
	return nil
}
