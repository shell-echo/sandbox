package egressrelay

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shell-echo/sandbox/internal/egresscore"
)

const (
	protoAPIRelay    = "api_relay"
	streamBufferSize = 32 * 1024
)

// Options configures runtime dependencies for a relay Handler or RelayMux.
type Options struct {
	// Resolver overrides DNS resolution inside egresscore.CompiledPolicy.DialContext.
	// Defaults to net.DefaultResolver.
	Resolver egresscore.Resolver
	// Dialer overrides the underlying TCP dialer used by egresscore.CompiledPolicy.DialContext.
	// Defaults to &net.Dialer{Timeout: 10s, KeepAlive: 30s}.
	Dialer egresscore.Dialer
	// TLSConfig optionally customizes outbound TLS (e.g., custom RootCAs in tests).
	// MinVersion >= TLS 1.2 and ServerName == UpstreamHost are always enforced.
	TLSConfig *tls.Config
	// Audit receives sanitized structured audit events (never containing query
	// strings, request headers, cookies, or secret values).
	Audit egresscore.AuditSink
	// Metrics receives strictly low-cardinality operational metrics.
	Metrics egresscore.MetricsRecorder
	// LocalPrefix is prepended to rewritten same-origin 3xx Location headers
	// (e.g., "/relays/github" when mounted in RelayMux).
	LocalPrefix string
}

// Handler is an http.Handler implementing one fixed-origin Scoped API Relay.
type Handler struct {
	relay       *CompiledRelay
	localPrefix string
	client      *http.Client
	transport   *http.Transport
	sem         chan struct{}
	qps         *egresscore.QPSLimiter
	auditQueue  *egresscore.BoundedAuditQueue
	ownsAudit   bool
	metrics     egresscore.MetricsRecorder
}

// NewHandler builds a fail-closed Scoped API Relay handler for compiled relay.
func NewHandler(relay *CompiledRelay, opts Options) (*Handler, error) {
	if relay == nil {
		return nil, fmt.Errorf("%w: compiled relay is required", ErrInvalidRelaySpec)
	}
	return newHandlerWithAuditQueue(relay, opts, nil)
}

func newHandlerWithAuditQueue(relay *CompiledRelay, opts Options, sharedQueue *egresscore.BoundedAuditQueue) (*Handler, error) {
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dialer := opts.Dialer
	if dialer == nil {
		dialer = &net.Dialer{
			Timeout:   defaultDialTimeout,
			KeepAlive: 30 * time.Second,
		}
	}

	var tlsCfg *tls.Config
	if opts.TLSConfig != nil {
		tlsCfg = opts.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	// Always pin TLS verification, SNI, and HTTP/1.1 ALPN to the compiled origin host.
	tlsCfg.InsecureSkipVerify = false
	tlsCfg.ServerName = relay.UpstreamHost
	tlsCfg.NextProtos = []string{"http/1.1"}
	if tlsCfg.RootCAs == nil && relay.rootCAs != nil {
		tlsCfg.RootCAs = relay.rootCAs
	}

	// Explicit outbound HTTP/1.1 in P3: unambiguous framing, no H2 trailers or
	// server push, strict single-resolution DNS dialer via egresscore (or
	// operator-pinned private IPv4 / corporate upstream proxy).
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, fmt.Errorf("%w: unsupported network %q", egresscore.ErrDenied, network)
			}
			dialCtx := ctx
			var dialCancel context.CancelFunc
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				dialCtx, dialCancel = context.WithTimeout(ctx, defaultDialTimeout)
				defer dialCancel()
			}
			if relay.PinnedPrivateIP != "" {
				return dialer.DialContext(dialCtx, "tcp4", net.JoinHostPort(relay.PinnedPrivateIP, strconv.Itoa(int(relay.UpstreamPort))))
			}
			if relay.upstreamDialer != nil {
				return relay.upstreamDialer.DialFixedOrigin(dialCtx, resolver, dialer, relay.UpstreamHost, relay.UpstreamPort)
			}
			return relay.policy.DialContext(dialCtx, resolver, dialer, relay.UpstreamHost, relay.UpstreamPort)
		},
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   defaultDialTimeout,
		ResponseHeaderTimeout: relay.Limits.ResponseHeaderTimeout,
		IdleConnTimeout:       relay.Limits.IdleTimeout,
		ExpectContinueTimeout: 0,
		MaxIdleConns:          relay.Limits.MaxConcurrent,
		MaxIdleConnsPerHost:   relay.Limits.MaxConcurrent,
		MaxConnsPerHost:       relay.Limits.MaxConcurrent,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		DisableCompression:    true,
	}

	client := &http.Client{
		Transport: transport,
		// CRITICAL: never follow redirects automatically — injected credentials
		// must never be replayed to another host or unvalidated target.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var auditQ *egresscore.BoundedAuditQueue
	ownsAudit := false
	if sharedQueue != nil {
		auditQ = sharedQueue
	} else if opts.Audit != nil {
		auditQ = egresscore.NewBoundedAuditQueue(opts.Audit, 256, 1024)
		ownsAudit = true
	}

	return &Handler{
		relay:       relay,
		localPrefix: strings.TrimRight(opts.LocalPrefix, "/"),
		client:      client,
		transport:   transport,
		sem:         make(chan struct{}, relay.Limits.MaxConcurrent),
		qps:         egresscore.NewQPSLimiter(relay.Limits.MaxQPS),
		auditQueue:  auditQ,
		ownsAudit:   ownsAudit,
		metrics:     opts.Metrics,
	}, nil
}

// Relay returns the immutable compiled relay specification.
func (h *Handler) Relay() *CompiledRelay {
	return h.relay
}

// Close closes idle outbound connections and flushes the owned audit queue.
func (h *Handler) Close(ctx context.Context) error {
	if h == nil {
		return nil
	}
	if h.transport != nil {
		h.transport.CloseIdleConnections()
	}
	if h.ownsAudit && h.auditQueue != nil {
		return h.auditQueue.FlushAndClose(ctx)
	}
	return nil
}

// ServeHTTP handles a standalone per-relay request (without /relays/<name> prefix).
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := validateInboundProtocol(r); err != nil {
		h.denyAndRespond(w, http.StatusBadRequest, "invalid_request", "invalid request")
		return
	}
	rawURI := extractRawRequestURI(r)
	target, err := ValidateRawRequestURI(rawURI, h.relay.Limits.MaxQueryBytes)
	if err != nil {
		h.denyAndRespond(w, http.StatusBadRequest, "invalid_path", "invalid request target")
		return
	}
	h.serveValidated(w, r, target)
}

func (h *Handler) serveValidated(w http.ResponseWriter, r *http.Request, target ValidatedTarget) {
	start := time.Now()

	// 1. Method & protocol gate.
	if r.Method == http.MethodConnect || r.Method == http.MethodTrace {
		h.denyAndRespond(w, http.StatusMethodNotAllowed, "method_denied", "method not allowed")
		return
	}
	if !h.relay.AllowsMethod(r.Method) {
		h.denyAndRespond(w, http.StatusMethodNotAllowed, "method_denied", "method not allowed")
		return
	}
	if hasHeader(r.Header, "Upgrade") {
		h.denyAndRespond(w, http.StatusUpgradeRequired, "upgrade_denied", "protocol upgrade forbidden")
		return
	}
	if hasHeader(r.Header, "Expect") {
		h.denyAndRespond(w, http.StatusExpectationFailed, "expect_denied", "expect header not supported")
		return
	}

	// 2. Strict segment-boundary path prefix gate.
	if !h.relay.AllowsPath(target.RawPath) {
		h.denyAndRespond(w, http.StatusForbidden, "path_denied", "path not permitted by relay policy")
		return
	}

	// 3. Upfront request body ceiling check before touching secrets or upstream.
	if r.ContentLength > h.relay.Limits.MaxRequestBytes {
		h.quotaAndRespond(w, http.StatusRequestEntityTooLarge, "request_limit_exceeded", "request body exceeds relay limit")
		return
	}

	// 4. QPS & concurrency quota enforcement.
	if !h.qps.Allow() {
		h.quotaAndRespond(w, http.StatusTooManyRequests, "qps_exceeded", "relay rate limit exceeded")
		return
	}
	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	default:
		h.quotaAndRespond(w, http.StatusTooManyRequests, "concurrency_exceeded", "relay concurrency limit exceeded")
		return
	}

	h.recordMetric(egresscore.MetricEvent{
		Kind:  egresscore.MetricActiveTunnel,
		Mode:  egresscore.ModeAllowlist,
		Proto: protoAPIRelay,
		Value: 1,
	})
	defer h.recordMetric(egresscore.MetricEvent{
		Kind:  egresscore.MetricActiveTunnel,
		Mode:  egresscore.ModeAllowlist,
		Proto: protoAPIRelay,
		Value: -1,
	})

	reqCtx, cancel := context.WithTimeout(r.Context(), h.relay.Limits.RequestTimeout)
	defer cancel()

	// 5. Load an immutable secret snapshot per request (fail closed on error).
	var secretVal string
	if h.relay.AuthType != AuthTypeSigV4 {
		var secretErr error
		secretVal, secretErr = h.relay.secret.Load(reqCtx)
		if secretErr != nil {
			h.errorAndRespond(w, http.StatusServiceUnavailable, "secret_unavailable", "relay credential unavailable")
			return
		}
	}

	// 6. Build fixed-origin outbound request preserving exact validated raw path
	// and opaque raw query bytes.
	unescapedPath, err := url.PathUnescape(target.RawPath)
	if err != nil {
		h.denyAndRespond(w, http.StatusBadRequest, "invalid_path", "invalid request path")
		return
	}
	authority := h.relay.UpstreamHost
	if h.relay.UpstreamPort != 443 {
		authority = fmt.Sprintf("%s:%d", h.relay.UpstreamHost, h.relay.UpstreamPort)
	}
	outURL := &url.URL{
		Scheme:   "https",
		Host:     authority,
		Path:     unescapedPath,
		RawPath:  target.RawPath,
		RawQuery: target.RawQuery,
	}

	var outBody io.Reader
	var reqCounter *limitedCountingReader
	var sigv4Body []byte
	if h.relay.AuthType == AuthTypeSigV4 {
		if r.Body != nil && r.Body != http.NoBody {
			rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, h.relay.Limits.MaxRequestBytes+1))
			if readErr != nil {
				h.errorAndRespond(w, http.StatusBadRequest, "invalid_request_body", "failed to read request body")
				return
			}
			if int64(len(rawBody)) > h.relay.Limits.MaxRequestBytes {
				h.quotaAndRespond(w, http.StatusRequestEntityTooLarge, "request_limit_exceeded", "request body exceeds relay limit")
				return
			}
			sigv4Body = rawBody
			outBody = bytes.NewReader(sigv4Body)
		}
	} else if r.Body != nil && r.Body != http.NoBody {
		reqCounter = &limitedCountingReader{
			r:      r.Body,
			limit:  h.relay.Limits.MaxRequestBytes,
			cancel: cancel,
		}
		outBody = reqCounter
	}

	outReq, err := http.NewRequestWithContext(reqCtx, r.Method, outURL.String(), outBody)
	if err != nil {
		h.errorAndRespond(w, http.StatusBadGateway, "upstream_request_error", "failed to construct upstream request")
		return
	}
	// Preserve exact validated URL fields and Host header.
	outReq.URL = outURL
	outReq.Host = authority
	if h.relay.AuthType == AuthTypeSigV4 {
		outReq.ContentLength = int64(len(sigv4Body))
	} else if r.ContentLength >= 0 {
		outReq.ContentLength = r.ContentLength
	} else {
		outReq.ContentLength = -1
	}

	// Scrub client headers and inject authoritative credential or SigV4 signature.
	copySanitizedRequestHeaders(outReq.Header, r.Header, h.relay.AuthHeader)
	outReq.Header.Del(h.relay.AuthHeader)
	if h.relay.AuthType == AuthTypeSigV4 {
		for k := range outReq.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-amz-") {
				outReq.Header.Del(k)
			}
		}
		if signErr := h.relay.sigv4Signer.ReSignRequest(reqCtx, outReq, sigv4Body); signErr != nil {
			if errors.Is(signErr, ErrSessionPolicyDenied) {
				h.denyAndRespond(w, http.StatusForbidden, "session_policy_denied", "request denied by relay signing policy")
				return
			}
			h.errorAndRespond(w, http.StatusServiceUnavailable, "secret_unavailable", "relay signing credential unavailable")
			return
		}
	} else {
		outReq.Header.Set(h.relay.AuthHeader, h.relay.AuthPrefix+secretVal)
	}

	// 7. Execute outbound request through single-resolution DNS dialer.
	resp, err := h.client.Do(outReq)
	bytesTx := int64(len(sigv4Body))
	if reqCounter != nil {
		bytesTx = reqCounter.read.Load()
	}
	if err != nil {
		if reqCounter != nil && reqCounter.exceeded.Load() {
			h.quotaAndRespond(w, http.StatusRequestEntityTooLarge, "request_limit_exceeded", "request body exceeds relay limit")
			return
		}
		if errors.Is(err, egresscore.ErrDenied) {
			h.denyAndRespond(w, http.StatusForbidden, "upstream_denied", "upstream destination denied by policy")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			h.errorAndRespond(w, http.StatusGatewayTimeout, "upstream_timeout", "upstream request timed out")
			return
		}
		h.errorAndRespond(w, http.StatusBadGateway, "upstream_error", "upstream request failed")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// 8. Check declared response Content-Length BEFORE writing headers.
	if resp.ContentLength > h.relay.Limits.MaxResponseBytes {
		h.emitAudit(egresscore.DecisionQuotaExceeded, "response_limit_exceeded", bytesTx, 0, time.Since(start))
		h.recordMetric(egresscore.MetricEvent{
			Kind:   egresscore.MetricQuotaExhaustion,
			Mode:   egresscore.ModeAllowlist,
			Proto:  protoAPIRelay,
			Reason: "response_limit_exceeded",
			Scope:  "tunnel",
			Value:  1,
		})
		writeJSONError(w, http.StatusBadGateway, "response_limit_exceeded", "upstream response exceeds relay limit")
		return
	}

	// 9. Strict same-origin redirect validation & rewriting for 3xx responses
	// (and best-effort same-origin rewrite for 201 Created Location).
	var rewrittenLocation string
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		locValues := resp.Header.Values("Location")
		if len(locValues) > 1 {
			h.denyAndRespond(w, http.StatusBadGateway, "redirect_blocked", "multiple redirect locations forbidden")
			return
		}
		if len(locValues) == 1 && strings.TrimSpace(locValues[0]) != "" {
			rewritten, locErr := ValidateAndRewriteLocation(locValues[0], h.relay, h.localPrefix)
			if locErr != nil {
				h.denyAndRespond(w, http.StatusBadGateway, "redirect_blocked", "upstream redirect blocked by relay policy")
				return
			}
			rewrittenLocation = rewritten
		}
	} else if resp.StatusCode == http.StatusCreated {
		if locValues := resp.Header.Values("Location"); len(locValues) == 1 && strings.TrimSpace(locValues[0]) != "" {
			if rewritten, locErr := ValidateAndRewriteLocation(locValues[0], h.relay, h.localPrefix); locErr == nil {
				rewrittenLocation = rewritten
			}
		}
	}

	// 10. Copy scrubbed response headers (explicitly omitting Content-Length and
	// hop-by-hop/cookie/alt-svc/trailer headers so mid-stream truncation can
	// never look like a valid complete Content-Length response).
	copySanitizedResponseHeaders(w.Header(), resp.Header)
	if rewrittenLocation != "" {
		w.Header().Set("Location", rewrittenLocation)
	}

	isStream := isStreamingContentType(resp.Header.Get("Content-Type"))
	if isStream {
		w.Header().Set("Cache-Control", "no-cache, no-store")
		w.Header().Set("X-Accel-Buffering", "no")
	}

	w.WriteHeader(resp.StatusCode)
	flusher, canFlush := w.(http.Flusher)
	if isStream && canFlush {
		flusher.Flush()
	}

	// 11. Stream response body with sliding IdleTimeout and strict byte ceiling.
	var idleTimedOut atomic.Bool
	idleTimer := time.AfterFunc(h.relay.Limits.IdleTimeout, func() {
		idleTimedOut.Store(true)
		cancel()
		_ = resp.Body.Close()
	})
	defer idleTimer.Stop()

	buf := make([]byte, streamBufferSize)
	var bytesRx int64
	limitExceeded := false
	var streamErr error

	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			idleTimer.Reset(h.relay.Limits.IdleTimeout)
			remaining := h.relay.Limits.MaxResponseBytes - bytesRx
			if int64(n) > remaining {
				limitExceeded = true
				break
			}
			wn, wErr := w.Write(buf[:n])
			bytesRx += int64(wn)
			if isStream && canFlush {
				flusher.Flush()
			}
			if wErr != nil {
				streamErr = wErr
				break
			}
		}
		if rErr != nil {
			if !errors.Is(rErr, io.EOF) {
				streamErr = rErr
			}
			break
		}
	}

	if bytesTx > 0 {
		h.recordMetric(egresscore.MetricEvent{
			Kind:      egresscore.MetricBytes,
			Mode:      egresscore.ModeAllowlist,
			Proto:     protoAPIRelay,
			Direction: "tx",
			Value:     bytesTx,
		})
	}
	if bytesRx > 0 {
		h.recordMetric(egresscore.MetricEvent{
			Kind:      egresscore.MetricBytes,
			Mode:      egresscore.ModeAllowlist,
			Proto:     protoAPIRelay,
			Direction: "rx",
			Value:     bytesRx,
		})
	}

	if limitExceeded {
		_ = resp.Body.Close()
		h.emitAudit(egresscore.DecisionQuotaExceeded, "response_limit_exceeded", bytesTx, bytesRx, time.Since(start))
		h.recordMetric(egresscore.MetricEvent{
			Kind:   egresscore.MetricQuotaExhaustion,
			Mode:   egresscore.ModeAllowlist,
			Proto:  protoAPIRelay,
			Reason: "response_limit_exceeded",
			Scope:  "tunnel",
			Value:  1,
		})
		// Abort the HTTP response stream so the client never sees a clean EOF
		// on a truncated body.
		panic(http.ErrAbortHandler)
	}

	if idleTimedOut.Load() {
		h.emitAudit(egresscore.DecisionError, "idle_timeout", bytesTx, bytesRx, time.Since(start))
		h.recordMetric(egresscore.MetricEvent{
			Kind:     egresscore.MetricConnection,
			Mode:     egresscore.ModeAllowlist,
			Proto:    protoAPIRelay,
			Decision: egresscore.DecisionError,
			Reason:   "idle_timeout",
			Value:    1,
		})
		panic(http.ErrAbortHandler)
	}

	if streamErr != nil {
		reason := "stream_error"
		if errors.Is(r.Context().Err(), context.Canceled) {
			reason = "client_canceled"
		} else if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			reason = "upstream_timeout"
		}
		h.emitAudit(egresscore.DecisionError, reason, bytesTx, bytesRx, time.Since(start))
		h.recordMetric(egresscore.MetricEvent{
			Kind:     egresscore.MetricConnection,
			Mode:     egresscore.ModeAllowlist,
			Proto:    protoAPIRelay,
			Decision: egresscore.DecisionError,
			Reason:   reason,
			Value:    1,
		})
		if reason != "client_canceled" {
			panic(http.ErrAbortHandler)
		}
		return
	}

	h.emitAudit(egresscore.DecisionAllow, "ok", bytesTx, bytesRx, time.Since(start))
	h.recordMetric(egresscore.MetricEvent{
		Kind:     egresscore.MetricConnection,
		Mode:     egresscore.ModeAllowlist,
		Proto:    protoAPIRelay,
		Decision: egresscore.DecisionAllow,
		Reason:   "ok",
		Value:    1,
	})
}

func (h *Handler) denyAndRespond(w http.ResponseWriter, status int, reason, msg string) {
	h.emitAudit(egresscore.DecisionDeny, reason, 0, 0, 0)
	h.recordMetric(egresscore.MetricEvent{
		Kind:     egresscore.MetricConnection,
		Mode:     egresscore.ModeAllowlist,
		Proto:    protoAPIRelay,
		Decision: egresscore.DecisionDeny,
		Reason:   reason,
		Value:    1,
	})
	writeJSONError(w, status, reason, msg)
}

func (h *Handler) quotaAndRespond(w http.ResponseWriter, status int, reason, msg string) {
	h.emitAudit(egresscore.DecisionQuotaExceeded, reason, 0, 0, 0)
	h.recordMetric(egresscore.MetricEvent{
		Kind:   egresscore.MetricQuotaExhaustion,
		Mode:   egresscore.ModeAllowlist,
		Proto:  protoAPIRelay,
		Reason: reason,
		Scope:  "slot",
		Value:  1,
	})
	writeJSONError(w, status, reason, msg)
}

func (h *Handler) errorAndRespond(w http.ResponseWriter, status int, reason, msg string) {
	h.emitAudit(egresscore.DecisionError, reason, 0, 0, 0)
	h.recordMetric(egresscore.MetricEvent{
		Kind:     egresscore.MetricConnection,
		Mode:     egresscore.ModeAllowlist,
		Proto:    protoAPIRelay,
		Decision: egresscore.DecisionError,
		Reason:   reason,
		Value:    1,
	})
	writeJSONError(w, status, reason, msg)
}

func (h *Handler) emitAudit(decision egresscore.Decision, reason string, bytesTx, bytesRx int64, dur time.Duration) {
	if h.auditQueue == nil {
		return
	}
	h.auditQueue.Enqueue(egresscore.AuditEvent{
		Timestamp:    time.Now().UTC(),
		PolicyRef:    h.relay.Name,
		PolicyDigest: h.relay.Digest(),
		Mode:         egresscore.ModeAllowlist,
		Proto:        protoAPIRelay,
		Host:         h.relay.UpstreamHost,
		Port:         h.relay.UpstreamPort,
		Decision:     decision,
		Reason:       reason,
		BytesTx:      bytesTx,
		BytesRx:      bytesRx,
		DurationMs:   dur.Milliseconds(),
	})
}

func (h *Handler) recordMetric(ev egresscore.MetricEvent) {
	if h.metrics != nil {
		h.metrics.Record(ev)
	}
}

// RelayMux routes "/relays/<name>/..." to static operator-configured Handlers
// with full raw-path safety validation prior to route lookup, plus GET /healthz.
type RelayMux struct {
	mu         sync.RWMutex
	handlers   map[string]*Handler
	maxQuery   int
	auditQueue *egresscore.BoundedAuditQueue
}

// NewRelayMux compiles a static multi-relay router. Relay names must be unique
// and operator-configured; dynamic runtime registration is intentionally absent.
func NewRelayMux(relays []*CompiledRelay, opts Options) (*RelayMux, error) {
	if len(relays) == 0 {
		return nil, fmt.Errorf("%w: at least one compiled relay is required", ErrInvalidRelaySpec)
	}
	var sharedAudit *egresscore.BoundedAuditQueue
	if opts.Audit != nil {
		sharedAudit = egresscore.NewBoundedAuditQueue(opts.Audit, 256, 1024)
	}
	handlers := make(map[string]*Handler, len(relays))
	maxQuery := 0
	for _, r := range relays {
		if r == nil {
			return nil, fmt.Errorf("%w: nil compiled relay", ErrInvalidRelaySpec)
		}
		if _, dup := handlers[r.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate relay name %q", ErrInvalidRelaySpec, r.Name)
		}
		hOpts := opts
		hOpts.LocalPrefix = "/relays/" + r.Name
		h, err := newHandlerWithAuditQueue(r, hOpts, sharedAudit)
		if err != nil {
			return nil, err
		}
		handlers[r.Name] = h
		if r.Limits.MaxQueryBytes > maxQuery {
			maxQuery = r.Limits.MaxQueryBytes
		}
	}
	return &RelayMux{
		handlers:   handlers,
		maxQuery:   maxQuery,
		auditQueue: sharedAudit,
	}, nil
}

// Summaries returns deterministic, secret-free metadata for all mounted relays.
func (m *RelayMux) Summaries() []Summary {
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := make([]string, 0, len(m.handlers))
	for name := range m.handlers {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]Summary, 0, len(names))
	for _, name := range names {
		out = append(out, m.handlers[name].Relay().Summary())
	}
	return out
}

// Close closes all outbound transports and flushes the shared audit queue.
func (m *RelayMux) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	for _, h := range m.handlers {
		if h.transport != nil {
			h.transport.CloseIdleConnections()
		}
	}
	m.mu.RUnlock()
	if m.auditQueue != nil {
		return m.auditQueue.FlushAndClose(ctx)
	}
	return nil
}

// ServeHTTP validates inbound protocol/raw URI first, handles GET /healthz,
// and dispatches "/relays/<name>/..." strictly on segment boundaries.
func (m *RelayMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := validateInboundProtocol(r); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid request")
		return
	}
	rawURI := extractRawRequestURI(r)
	target, err := ValidateRawRequestURI(rawURI, m.maxQuery)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_path", "invalid request target")
		return
	}

	if target.RawPath == "/healthz" && target.RawQuery == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
		}
		return
	}

	relayName, upstreamRawPath, ok := SplitMuxPath(target.RawPath)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "relay_not_found", "unknown relay route")
		return
	}

	m.mu.RLock()
	h := m.handlers[relayName]
	m.mu.RUnlock()
	if h == nil {
		writeJSONError(w, http.StatusNotFound, "relay_not_found", "unknown relay route")
		return
	}

	// Re-enforce target relay's own MaxQueryBytes (which may be tighter than maxQuery).
	if err := validateStrictRawQuery(target.RawQuery, h.relay.Limits.MaxQueryBytes); err != nil {
		h.denyAndRespond(w, http.StatusBadRequest, "invalid_query", "query exceeds relay limit")
		return
	}

	h.serveValidated(w, r, ValidatedTarget{
		RawPath:  upstreamRawPath,
		RawQuery: target.RawQuery,
	})
}

type limitedCountingReader struct {
	r        io.ReadCloser
	limit    int64
	read     atomic.Int64
	exceeded atomic.Bool
	cancel   context.CancelFunc
}

func (l *limitedCountingReader) Read(p []byte) (int, error) {
	already := l.read.Load()
	remaining := l.limit - already
	if remaining < 0 {
		l.exceeded.Store(true)
		if l.cancel != nil {
			l.cancel()
		}
		return 0, errors.New("request body exceeded relay limit")
	}
	maxRead := remaining + 1
	if int64(len(p)) > maxRead {
		p = p[:maxRead]
	}
	n, err := l.r.Read(p)
	if n > 0 {
		total := l.read.Add(int64(n))
		if total > l.limit {
			l.exceeded.Store(true)
			if l.cancel != nil {
				l.cancel()
			}
			return 0, errors.New("request body exceeded relay limit")
		}
	}
	return n, err
}

func validateInboundProtocol(r *http.Request) error {
	if r == nil || r.URL == nil {
		return errors.New("nil request")
	}
	// Reject absolute-form proxy requests (e.g. GET https://evil.test/foo HTTP/1.1).
	if r.URL.Scheme != "" || r.URL.Host != "" || r.URL.Opaque != "" {
		return errors.New("absolute-form URI is forbidden")
	}
	// Reject duplicate/conflicting Content-Length headers.
	clVals := r.Header.Values("Content-Length")
	if len(clVals) > 1 {
		return errors.New("multiple Content-Length headers forbidden")
	}
	// Reject simultaneous Content-Length + Transfer-Encoding smuggling attempts.
	if len(r.TransferEncoding) > 0 && len(clVals) > 0 {
		return errors.New("conflicting Transfer-Encoding and Content-Length")
	}
	if hasHeader(r.Header, "Transfer-Encoding") && len(clVals) > 0 {
		return errors.New("conflicting Transfer-Encoding and Content-Length headers")
	}
	return nil
}

func extractRawRequestURI(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

func hasHeader(h http.Header, canonical string) bool {
	for k, vals := range h {
		if strings.EqualFold(k, canonical) {
			for _, v := range vals {
				if strings.TrimSpace(v) != "" {
					return true
				}
			}
		}
	}
	return false
}

// collectConnectionHopHeaders extracts all header names nominated by
// RFC 7230 Connection header tokens (case-insensitively across all keys).
func collectConnectionHopHeaders(h http.Header) map[string]struct{} {
	out := make(map[string]struct{})
	for k, vals := range h {
		if !strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vals {
			for _, tok := range strings.Split(v, ",") {
				tok = strings.TrimSpace(tok)
				if tok != "" {
					out[textproto.CanonicalMIMEHeaderKey(tok)] = struct{}{}
				}
			}
		}
	}
	return out
}

func isStrippedRequestHeader(canonical string, targetAuthHeader string, connTokens map[string]struct{}) bool {
	if _, ok := connTokens[canonical]; ok {
		return true
	}
	if strings.EqualFold(canonical, targetAuthHeader) {
		return true
	}
	lower := strings.ToLower(canonical)
	if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "proxy-") {
		return true
	}
	switch lower {
	case "authorization", "cookie", "set-cookie", "host",
		"connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
		"forwarded", "via", "alt-svc", "expect", "accept-encoding", "content-length":
		return true
	default:
		return false
	}
}

func copySanitizedRequestHeaders(dst, src http.Header, targetAuthHeader string) {
	connTokens := collectConnectionHopHeaders(src)
	for k, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if isStrippedRequestHeader(canon, targetAuthHeader, connTokens) {
			continue
		}
		for _, v := range vals {
			dst.Add(canon, v)
		}
	}
}

func isStrippedResponseHeader(canonical string, connTokens map[string]struct{}) bool {
	if _, ok := connTokens[canonical]; ok {
		return true
	}
	lower := strings.ToLower(canonical)
	if strings.HasPrefix(lower, "proxy-") {
		return true
	}
	switch lower {
	case "connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
		"set-cookie", "alt-svc", "content-length", "location":
		return true
	default:
		return false
	}
}

func copySanitizedResponseHeaders(dst, src http.Header) {
	connTokens := collectConnectionHopHeaders(src)
	for k, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if isStrippedResponseHeader(canon, connTokens) {
			continue
		}
		for _, v := range vals {
			dst.Add(canon, v)
		}
	}
}

func isStreamingContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	switch strings.ToLower(mt) {
	case "text/event-stream", "application/x-ndjson", "application/ndjson":
		return true
	default:
		return false
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "{\"error\":%q,\"message\":%q}\n", code, msg)
}
