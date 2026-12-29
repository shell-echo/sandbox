// Package bootstrap implements the general-purpose control-plane security
// primitives for multi-container in-pod runtimes:
//   - One-time Unix Domain Socket (UDS) bootstrap handshake that unlinks and
//     closes the listener immediately after binding the single worker-agent.
//   - Mutual Ed25519 request authentication and response integrity signing
//     covering method, RequestURI, Range/chunk metadata, instance/pod/boot
//     identity, timestamp, nonce, and body digest with an O(1)-expiry bounded
//     replay cache.
//   - Separated three-state health probes (/livez, /restore-ready, /readyz).
package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	HeaderInstanceID     = "X-Sandbox-Instance-Id"
	HeaderPodUID         = "X-Sandbox-Pod-Uid"
	HeaderBootGeneration = "X-Sandbox-Boot-Generation"
	HeaderTimestamp      = "X-Sandbox-Timestamp"
	HeaderNonce          = "X-Sandbox-Nonce"
	HeaderSignature      = "X-Sandbox-Signature"
	HeaderRespSignature  = "X-Sandbox-Response-Signature"

	DefaultMaxClockSkew = 60 * time.Second
	DefaultMaxReplay    = 65536
	DefaultMaxBodyBytes = 16 << 20
)

var (
	ErrUnauthorized            = errors.New("request authentication failed")
	ErrReplayDetected          = errors.New("replayed request nonce")
	ErrReplayCapacityExhausted = errors.New("replay cache capacity exhausted")
	ErrHandshakeMismatch       = errors.New("bootstrap handshake boot_generation mismatch")
	ErrAlreadyBootstrapped     = errors.New("bootstrap socket already consumed")
)

type handshakeFrame struct {
	BootGeneration string `json:"boot_generation"`
	Token          string `json:"token"`
}

// ListenOnce binds a Unix domain socket at socketPath, accepts exactly ONE
// connection matching expectedBootGen and expectedToken, and immediately closes
// and unlinks the listening socket so later untrusted same-UID processes can
// never reconnect or impersonate the worker-agent.
func ListenOnce(ctx context.Context, socketPath, expectedBootGen, expectedToken string) (net.Conn, error) {
	if socketPath == "" || expectedBootGen == "" || expectedToken == "" {
		return nil, errors.New("socketPath, expectedBootGen, and expectedToken are required")
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen bootstrap uds: %w", err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod bootstrap uds: %w", err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(socketPath)
	}()

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	ch := make(chan acceptResult, 1)
	go func() {
		conn, aErr := ln.Accept()
		ch <- acceptResult{conn: conn, err: aErr}
	}()

	var conn net.Conn
	select {
	case <-ctx.Done():
		_ = ln.Close()
		return nil, ctx.Err()
	case res := <-ch:
		if res.err != nil {
			return nil, fmt.Errorf("accept bootstrap uds: %w", res.err)
		}
		conn = res.conn
	}

	_ = ln.Close()
	_ = os.Remove(socketPath)

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var frame handshakeFrame
	if err := json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&frame); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read bootstrap handshake: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if subtle.ConstantTimeCompare([]byte(frame.BootGeneration), []byte(expectedBootGen)) != 1 ||
		subtle.ConstantTimeCompare([]byte(frame.Token), []byte(expectedToken)) != 1 {
		_ = conn.Close()
		return nil, ErrHandshakeMismatch
	}
	return conn, nil
}

// DialOnce connects to the supervisor's one-time bootstrap UDS and sends the
// boot_generation handshake frame.
func DialOnce(ctx context.Context, socketPath, bootGen, token string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(handshakeFrame{BootGeneration: bootGen, Token: token})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	raw = append(raw, '\n')
	if _, err := conn.Write(raw); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

type nonceEntry struct {
	nonce string
	seen  time.Time
}

// Authenticator enforces Ed25519 request verification, bounded O(1)-expiry
// replay rejection, and response integrity signing for both success and error
// responses of authenticated endpoints.
const defaultMaxConcurrentBodyBytes = 32 << 20 // 32 MiB total concurrent unauthenticated RPC body budget (H-11)

type Authenticator struct {
	instanceID       string
	podUID           string
	bootGeneration   string
	callerPubKey     ed25519.PublicKey
	serverPrivKey    ed25519.PrivateKey
	maxClockSkew     time.Duration
	maxBodyBytes     int64
	maxReplayEntries int
	now              func() time.Time

	bodyBudgetMu       sync.Mutex
	inFlightBodyBytes  int64
	maxConcurrentBytes int64

	mu     sync.Mutex
	nonces map[string]time.Time
	queue  []nonceEntry
}

type AuthConfig struct {
	InstanceID       string
	PodUID           string // optional; when set, every request must match X-Sandbox-Pod-Uid
	BootGeneration   string
	CallerPubKey     ed25519.PublicKey
	ServerPrivKey    ed25519.PrivateKey
	MaxClockSkew     time.Duration
	MaxBodyBytes     int64
	MaxReplayEntries int
	Now              func() time.Time
}

func NewAuthenticator(cfg AuthConfig) (*Authenticator, error) {
	if cfg.InstanceID == "" || cfg.BootGeneration == "" {
		return nil, errors.New("instance_id and boot_generation are required")
	}
	if len(cfg.CallerPubKey) != ed25519.PublicKeySize {
		return nil, errors.New("valid caller ed25519 public key is required")
	}
	if len(cfg.ServerPrivKey) != ed25519.PrivateKeySize {
		return nil, errors.New("valid server ed25519 private key is required")
	}
	if cfg.MaxClockSkew <= 0 {
		cfg.MaxClockSkew = DefaultMaxClockSkew
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxReplayEntries <= 0 {
		cfg.MaxReplayEntries = DefaultMaxReplay
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Authenticator{
		instanceID:         cfg.InstanceID,
		podUID:             cfg.PodUID,
		bootGeneration:     cfg.BootGeneration,
		callerPubKey:       cfg.CallerPubKey,
		serverPrivKey:      cfg.ServerPrivKey,
		maxClockSkew:       cfg.MaxClockSkew,
		maxBodyBytes:       cfg.MaxBodyBytes,
		maxConcurrentBytes: max(defaultMaxConcurrentBodyBytes, cfg.MaxBodyBytes*2),
		maxReplayEntries:   cfg.MaxReplayEntries,
		now:                cfg.Now,
		nonces:             make(map[string]time.Time),
	}, nil
}

func (a *Authenticator) reserveBodyBudget(n int64) bool {
	if n <= 0 {
		return true
	}
	a.bodyBudgetMu.Lock()
	defer a.bodyBudgetMu.Unlock()
	if a.inFlightBodyBytes+n > a.maxConcurrentBytes {
		return false
	}
	a.inFlightBodyBytes += n
	return true
}

func (a *Authenticator) releaseBodyBudget(n int64) {
	if n <= 0 {
		return
	}
	a.bodyBudgetMu.Lock()
	a.inFlightBodyBytes -= n
	if a.inFlightBodyBytes < 0 {
		a.inFlightBodyBytes = 0
	}
	a.bodyBudgetMu.Unlock()
}

func canonicalRequestPayload(method, requestURI, instanceID, podUID, bootGen, ts, nonce, rng, expectedSHA, chunkSHA, bodySHA string) []byte {
	return []byte(strings.Join([]string{
		"req-v2", method, requestURI, instanceID, podUID, bootGen, ts, nonce, rng, expectedSHA, chunkSHA, bodySHA,
	}, "\n"))
}

func canonicalResponsePayload(nonce, instanceID, podUID, bootGen string, status int, contentRange, totalSize, chunkSHA, bodySHA string) []byte {
	return []byte(strings.Join([]string{
		"resp-v2", nonce, instanceID, podUID, bootGen, strconv.Itoa(status), contentRange, totalSize, chunkSHA, bodySHA,
	}, "\n"))
}

// SignRequest attaches Ed25519 authentication headers covering method,
// RequestURI, Range/chunk headers, identity, timestamp, nonce, and body SHA-256.
func SignRequest(req *http.Request, body []byte, instanceID, bootGen string, privKey ed25519.PrivateKey, now time.Time) (string, error) {
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	ts := strconv.FormatInt(now.Unix(), 10)
	sum := sha256.Sum256(body)
	bodySHA := hex.EncodeToString(sum[:])
	podUID := req.Header.Get(HeaderPodUID)
	payload := canonicalRequestPayload(
		req.Method,
		req.URL.RequestURI(),
		instanceID,
		podUID,
		bootGen,
		ts,
		nonce,
		req.Header.Get("Range"),
		req.Header.Get("X-Expected-SHA256"),
		req.Header.Get("X-Chunk-SHA256"),
		bodySHA,
	)
	sig := ed25519.Sign(privKey, payload)

	req.Header.Set(HeaderInstanceID, instanceID)
	req.Header.Set(HeaderBootGeneration, bootGen)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, base64.RawStdEncoding.EncodeToString(sig))
	return nonce, nil
}

// VerifyResponse validates the supervisor's Ed25519 response signature covering
// status, Range/size/chunk metadata headers, and response body SHA-256.
func VerifyResponse(resp *http.Response, body []byte, requestNonce, instanceID, bootGen string, serverPubKey ed25519.PublicKey) error {
	sigB64 := resp.Header.Get(HeaderRespSignature)
	if sigB64 == "" {
		return ErrUnauthorized
	}
	sig, err := base64.RawStdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrUnauthorized
	}
	sum := sha256.Sum256(body)
	payload := canonicalResponsePayload(
		requestNonce,
		instanceID,
		resp.Header.Get(HeaderPodUID),
		bootGen,
		resp.StatusCode,
		resp.Header.Get("Content-Range"),
		resp.Header.Get("X-Total-Size"),
		resp.Header.Get("X-Chunk-SHA256"),
		hex.EncodeToString(sum[:]),
	)
	if !ed25519.Verify(serverPubKey, payload, sig) {
		return ErrUnauthorized
	}
	return nil
}

// Wrap protects next with mutual Ed25519 request verification and response
// integrity signing (signing both success and error responses from next).
func (a *Authenticator) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inst := r.Header.Get(HeaderInstanceID)
		podUID := r.Header.Get(HeaderPodUID)
		boot := r.Header.Get(HeaderBootGeneration)
		tsStr := r.Header.Get(HeaderTimestamp)
		nonce := r.Header.Get(HeaderNonce)
		sigB64 := r.Header.Get(HeaderSignature)

		if inst != a.instanceID || boot != a.bootGeneration || (a.podUID != "" && podUID != a.podUID) ||
			nonce == "" || len(nonce) > 128 || sigB64 == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		tsSec, err := strconv.ParseInt(tsStr, 10, 64)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		now := a.now()
		diff := now.Sub(time.Unix(tsSec, 0))
		if diff < -a.maxClockSkew || diff > a.maxClockSkew {
			http.Error(w, "unauthorized: expired timestamp", http.StatusUnauthorized)
			return
		}
		sig, err := base64.RawStdEncoding.DecodeString(sigB64)
		if err != nil || len(sig) != ed25519.SignatureSize {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if r.ContentLength > a.maxBodyBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		budgetReserve := a.maxBodyBytes
		if r.ContentLength >= 0 && r.ContentLength < budgetReserve {
			budgetReserve = r.ContentLength
		}
		if !a.reserveBodyBudget(budgetReserve) {
			http.Error(w, "server body buffer busy", http.StatusTooManyRequests)
			return
		}
		defer a.releaseBodyBudget(budgetReserve)

		body, err := io.ReadAll(io.LimitReader(r.Body, a.maxBodyBytes+1))
		if err != nil {
			http.Error(w, "request body read failed", http.StatusRequestTimeout)
			return
		}
		if int64(len(body)) > a.maxBodyBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		sum := sha256.Sum256(body)
		payload := canonicalRequestPayload(
			r.Method,
			r.URL.RequestURI(),
			inst,
			podUID,
			boot,
			tsStr,
			nonce,
			r.Header.Get("Range"),
			r.Header.Get("X-Expected-SHA256"),
			r.Header.Get("X-Chunk-SHA256"),
			hex.EncodeToString(sum[:]),
		)
		if !ed25519.Verify(a.callerPubKey, payload, sig) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if err := a.recordNonce(nonce, now); err != nil {
			if errors.Is(err, ErrReplayCapacityExhausted) {
				http.Error(w, "replay cache full", http.StatusTooManyRequests)
				return
			}
			http.Error(w, "replay detected", http.StatusConflict)
			return
		}

		r.Body = io.NopCloser(bytes.NewReader(body))
		if r.Method == http.MethodGet && isAuthenticatedWebSocketUpgrade(r) {
			// Authenticated WebSocket upgrade (for example /v1/ext/cdp/devtools/*):
			// clear per-request server ReadTimeout deadline and pass the raw
			// http.ResponseWriter through so http.Hijacker succeeds without
			// responseRecorder breaking protocol switching (ADR 0066).
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(time.Time{})
			_ = rc.SetWriteDeadline(time.Time{})
			next.ServeHTTP(w, r)
			return
		}
		rec := &responseRecorder{header: make(http.Header), status: http.StatusOK}
		next.ServeHTTP(rec, r)

		respBytes := rec.buf.Bytes()
		respSum := sha256.Sum256(respBytes)
		respPayload := canonicalResponsePayload(
			nonce,
			a.instanceID,
			a.podUID,
			a.bootGeneration,
			rec.status,
			rec.header.Get("Content-Range"),
			rec.header.Get("X-Total-Size"),
			rec.header.Get("X-Chunk-SHA256"),
			hex.EncodeToString(respSum[:]),
		)
		respSig := ed25519.Sign(a.serverPrivKey, respPayload)

		for k, vals := range rec.header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set(HeaderInstanceID, a.instanceID)
		if a.podUID != "" {
			w.Header().Set(HeaderPodUID, a.podUID)
		}
		w.Header().Set(HeaderBootGeneration, a.bootGeneration)
		w.Header().Set(HeaderRespSignature, base64.RawStdEncoding.EncodeToString(respSig))
		w.WriteHeader(rec.status)
		_, _ = w.Write(respBytes)
	})
}

func (a *Authenticator) recordNonce(nonce string, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	cutoff := now.Add(-2 * a.maxClockSkew)
	// Evict only expired nonces from the front of the FIFO queue (amortized O(1)).
	trim := 0
	for trim < len(a.queue) && a.queue[trim].seen.Before(cutoff) {
		delete(a.nonces, a.queue[trim].nonce)
		trim++
	}
	if trim > 0 {
		a.queue = append(a.queue[:0], a.queue[trim:]...)
	}
	if _, exists := a.nonces[nonce]; exists {
		return ErrReplayDetected
	}
	if len(a.nonces) >= a.maxReplayEntries {
		return ErrReplayCapacityExhausted
	}
	a.nonces[nonce] = now
	a.queue = append(a.queue, nonceEntry{nonce: nonce, seen: now})
	return nil
}

type responseRecorder struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func (r *responseRecorder) Header() http.Header         { return r.header }
func (r *responseRecorder) WriteHeader(statusCode int)  { r.status = statusCode }
func (r *responseRecorder) Write(p []byte) (int, error) { return r.buf.Write(p) }

// PodState models the lifecycle phase exposed via separated health probes.
type PodState string

const (
	StateInitializing PodState = "initializing"
	StateRestoreReady PodState = "restore_ready"
	StateHydrating    PodState = "hydrating"
	StateReady        PodState = "ready"
	StateDraining     PodState = "draining"
	StateQuarantined  PodState = "quarantined"
)

// ProbeController serves /livez, /restore-ready, and /readyz independently so
// long workspace restores or lazy browser starts never cause liveness kills or
// readiness deadlocks.
type ProbeController struct {
	bootGeneration string
	mu             sync.RWMutex
	state          PodState
}

func NewProbeController(bootGeneration string) *ProbeController {
	return &ProbeController{
		bootGeneration: bootGeneration,
		state:          StateInitializing,
	}
}

func (p *ProbeController) SetState(s PodState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.state = s
}

func (p *ProbeController) State() PodState {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.state
}

func (p *ProbeController) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		writeProbeJSON(w, http.StatusOK, map[string]string{"status": "alive"})
	})
	mux.HandleFunc("GET /restore-ready", func(w http.ResponseWriter, _ *http.Request) {
		st := p.State()
		code := http.StatusServiceUnavailable
		if st == StateRestoreReady || st == StateReady {
			code = http.StatusOK
		}
		writeProbeJSON(w, code, map[string]string{
			"state":           string(st),
			"boot_generation": p.bootGeneration,
		})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		st := p.State()
		code := http.StatusServiceUnavailable
		if st == StateReady {
			code = http.StatusOK
		}
		writeProbeJSON(w, code, map[string]string{
			"state": string(st),
		})
	})
	return mux
}

func writeProbeJSON(w http.ResponseWriter, code int, body map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func isAuthenticatedWebSocketUpgrade(r *http.Request) bool {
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
