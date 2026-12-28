package redissession

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/secretfile"
	fleethttp "github.com/shell-echo/sandbox/server/fleet"
)

const (
	defaultKeyPrefix   = "default"
	defaultMaxSessions = 64
	defaultIdleTTL     = 15 * time.Minute
	defaultSessionTTL  = 30 * time.Minute
	defaultDialTimeout = 3 * time.Second
	defaultOpTimeout   = 2 * time.Second
)

// Options configures a Redis/Valkey-backed Fleet HA SessionRepository.
type Options struct {
	Address        string
	Username       string
	PasswordFile   string
	DB             int
	KeyPrefix      string
	TLSRequired    bool
	CAFile         string
	ClientCertFile string
	ClientKeyFile  string
	TLSConfig      *tls.Config // optional prebuilt TLS config (tests)
	MaxSessions    int
	IdleTTL        time.Duration
	SessionTTL     time.Duration
	DialTimeout    time.Duration
	OpTimeout      time.Duration
	Clock          func() time.Time
	Client         redis.UniversalClient // optional injected client (tests)
	OnError        func(category string)
	OnReconnect    func() // optional hook fired after Pub/Sub reconnects
}

// Store implements fleethttp.SessionRepository and fleethttp.SessionRevocationNotifier
// on top of Redis/Valkey (ADR 0065).
type Store struct {
	client         redis.UniversalClient
	ownsClient     bool
	sessionsKey    string
	deadlinesKey   string
	revChannel     string
	maxSessions    int
	idleTTL        time.Duration
	sessionTTL     time.Duration
	opTimeout      time.Duration
	clock          func() time.Time
	useServerClock bool // M23: true in production so Lua uses authoritative Redis TIME
	onError        func(category string)
	onReconnect    func()

	subMu     sync.Mutex
	nextSubID uint64
	listeners map[uint64]func(sessionKey string)
	activePS  *redis.PubSub
	closed    bool
	cancelSub context.CancelFunc
	subDone   chan struct{}
	closeOnce sync.Once
}

var (
	_ fleethttp.SessionRepository         = (*Store)(nil)
	_ fleethttp.SessionRevocationNotifier = (*Store)(nil)
)

// New constructs and validates a Redis/Valkey HA Fleet session store and starts
// its background Pub/Sub revocation listener.
func New(opts Options) (*Store, error) {
	prefix := strings.TrimSpace(opts.KeyPrefix)
	if prefix == "" {
		prefix = defaultKeyPrefix
	}
	if !isValidKeyPrefix(prefix) {
		return nil, fmt.Errorf("invalid redis session key_prefix %q", prefix)
	}
	maxSess := opts.MaxSessions
	if maxSess <= 0 {
		maxSess = defaultMaxSessions
	}
	if maxSess > 1024 {
		return nil, errors.New("redis session max_sessions must be <= 1024")
	}
	idleTTL := opts.IdleTTL
	if idleTTL <= 0 {
		idleTTL = defaultIdleTTL
	}
	sessionTTL := opts.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	if idleTTL > sessionTTL {
		return nil, errors.New("redis session idle_ttl must not exceed session_ttl")
	}
	opTimeout := opts.OpTimeout
	if opTimeout <= 0 {
		opTimeout = defaultOpTimeout
	}
	clock := opts.Clock
	useServerClock := clock == nil
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	var (
		client     redis.UniversalClient
		ownsClient bool
	)
	if opts.Client != nil {
		client = opts.Client
	} else {
		addr := strings.TrimSpace(opts.Address)
		if addr == "" {
			return nil, errors.New("redis session store requires address")
		}
		var password string
		if strings.TrimSpace(opts.PasswordFile) != "" {
			p := strings.TrimSpace(opts.PasswordFile)
			if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
				return nil, errors.New("redis password_file must be a clean absolute path")
			}
			raw, err := secretfile.Read(p, 8<<10)
			if err != nil {
				return nil, fmt.Errorf("read redis password_file: %w", err)
			}
			password = strings.TrimSpace(string(raw))
			clear(raw)
			if password == "" {
				return nil, errors.New("redis password_file is empty")
			}
		}
		var tlsCfg *tls.Config
		if opts.TLSRequired || opts.TLSConfig != nil || strings.TrimSpace(opts.CAFile) != "" {
			var err error
			tlsCfg, err = buildRedisTLSConfig(opts)
			if err != nil {
				return nil, err
			}
		}
		dialTimeout := opts.DialTimeout
		if dialTimeout <= 0 {
			dialTimeout = defaultDialTimeout
		}
		client = redis.NewClient(&redis.Options{
			Addr:                  addr,
			Username:              strings.TrimSpace(opts.Username),
			Password:              password,
			DB:                    opts.DB,
			TLSConfig:             tlsCfg,
			DialTimeout:           dialTimeout,
			ReadTimeout:           opTimeout,
			WriteTimeout:          opTimeout,
			ContextTimeoutEnabled: true, // M22: strictly enforce caller context deadlines
			MaxRetries:            -1,   // M22: disable implicit retries beyond deadline
			PoolSize:              16,
		})
		ownsClient = true
	}

	subCtx, cancelSub := context.WithCancel(context.Background())
	s := &Store{
		client:         client,
		ownsClient:     ownsClient,
		sessionsKey:    fmt.Sprintf("fleet:{%s}:sessions", prefix),
		deadlinesKey:   fmt.Sprintf("fleet:{%s}:deadlines", prefix),
		revChannel:     fmt.Sprintf("fleet:{%s}:revocations", prefix),
		maxSessions:    maxSess,
		idleTTL:        idleTTL,
		sessionTTL:     sessionTTL,
		opTimeout:      opTimeout,
		clock:          clock,
		useServerClock: useServerClock,
		onError:        opts.OnError,
		onReconnect:    opts.OnReconnect,
		listeners:      make(map[uint64]func(sessionKey string)),
		cancelSub:      cancelSub,
		subDone:        make(chan struct{}),
	}
	go s.runRevocationSubscriber(subCtx)
	return s, nil
}

// Ping verifies Redis connectivity at startup (fail-closed readiness check).
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := s.withOpTimeout(ctx)
	defer cancel()
	if err := s.client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("%w: %v", fleethttp.ErrSessionStoreFault, err)
	}
	return nil
}

// Close stops the Pub/Sub subscriber goroutine cleanly and closes the Redis
// client if owned by this Store (H14: race-free closed flag + activePS teardown).
func (s *Store) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.subMu.Lock()
		s.closed = true
		ps := s.activePS
		s.activePS = nil
		s.subMu.Unlock()
		s.cancelSub()
		if ps != nil {
			_ = ps.Close()
		}
		<-s.subDone
		if s.ownsClient {
			closeErr = s.client.Close()
		}
	})
	return closeErr
}

// SetOnReconnect sets or updates the callback invoked after Pub/Sub reconnects
// so callers can re-verify active local streams against Redis (H13).
func (s *Store) SetOnReconnect(fn func()) {
	if s == nil {
		return
	}
	s.subMu.Lock()
	s.onReconnect = fn
	s.subMu.Unlock()
}

func (s *Store) scriptNowMs() int64 {
	if s.useServerClock {
		return 0 // signals Lua script to use authoritative Redis server TIME (M23)
	}
	return s.clock().UTC().UnixMilli()
}

// Create atomically stores a hashed session record enforcing max_sessions capacity.
func (s *Store) Create(ctx context.Context, sessionID string, sess fleethttp.SessionRecord) error {
	if sessionID == "" {
		return fleethttp.ErrSessionStoreFault
	}
	skey := hashSessionID(sessionID)
	sess.SessionKey = skey
	now := s.clock().UTC()
	expMs := sess.ExpiresAt.UTC().UnixMilli()
	if expMs <= now.UnixMilli() {
		return fleethttp.ErrSessionStoreFault
	}
	payload, err := encodeSessionPayload(sess)
	if err != nil {
		return fmt.Errorf("%w: %v", fleethttp.ErrSessionStoreFault, err)
	}
	safetyTTLMs := (s.sessionTTL + 5*time.Minute).Milliseconds()

	opCtx, cancel := s.withOpTimeout(ctx)
	defer cancel()
	res, err := createSessionScript.Run(opCtx, s.client, []string{s.sessionsKey, s.deadlinesKey},
		skey, payload, s.scriptNowMs(), s.idleTTL.Milliseconds(), s.maxSessions, safetyTTLMs,
	).Int()
	if err != nil {
		return fmt.Errorf("%w: %v", fleethttp.ErrSessionStoreFault, err)
	}
	if res == 0 {
		return fleethttp.ErrSessionCapacity
	}
	return nil
}

// GetAndTouch atomically validates session expiry/idle bounds and slides the
// idle deadline forward monotonically up to ExpiresAt.
func (s *Store) GetAndTouch(ctx context.Context, sessionID string) (fleethttp.SessionRecord, bool, error) {
	if sessionID == "" {
		return fleethttp.SessionRecord{}, false, nil
	}
	skey := hashSessionID(sessionID)
	now := s.clock().UTC()
	safetyTTLMs := (s.sessionTTL + 5*time.Minute).Milliseconds()

	opCtx, cancel := s.withOpTimeout(ctx)
	defer cancel()
	raw, err := getAndTouchScript.Run(opCtx, s.client, []string{s.sessionsKey, s.deadlinesKey},
		skey, s.scriptNowMs(), s.idleTTL.Milliseconds(), safetyTTLMs,
	).Slice()
	if err != nil {
		return fleethttp.SessionRecord{}, false, fmt.Errorf("%w: %v", fleethttp.ErrSessionStoreFault, err)
	}
	if len(raw) < 2 {
		return fleethttp.SessionRecord{}, false, fleethttp.ErrSessionStoreFault
	}
	found, _ := raw[0].(int64)
	if found != 1 {
		return fleethttp.SessionRecord{}, false, nil
	}
	encoded, _ := raw[1].(string)
	sess, err := decodeSessionPayload(encoded)
	if err != nil {
		return fleethttp.SessionRecord{}, false, nil
	}
	sess.SessionKey = skey
	sess.LastSeenAt = now
	return sess, true, nil
}

// IsActive checks whether an already-hashed sessionKey is live WITHOUT
// double-hashing or extending its idle deadline (ADR 0065 C4).
func (s *Store) IsActive(ctx context.Context, sessionKey string) (bool, error) {
	if !isHexSHA256(sessionKey) {
		return false, nil
	}
	opCtx, cancel := s.withOpTimeout(ctx)
	defer cancel()
	res, err := isActiveScript.Run(opCtx, s.client, []string{s.sessionsKey, s.deadlinesKey},
		sessionKey, s.scriptNowMs(),
	).Int()
	if err != nil {
		return false, fmt.Errorf("%w: %v", fleethttp.ErrSessionStoreFault, err)
	}
	return res == 1, nil
}

// Revoke atomically removes the session and fans out revocation to all Hub replicas.
func (s *Store) Revoke(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	return s.revokeBySessionKey(ctx, hashSessionID(sessionID))
}

func (s *Store) revokeBySessionKey(ctx context.Context, skey string) error {
	opCtx, cancel := s.withOpTimeout(ctx)
	defer cancel()
	if err := revokeSessionScript.Run(opCtx, s.client, []string{s.sessionsKey, s.deadlinesKey},
		skey, s.revChannel,
	).Err(); err != nil {
		return fmt.Errorf("%w: %v", fleethttp.ErrSessionStoreFault, err)
	}
	return nil
}

// PurgeInvalid scans the bounded session hash (<= 1024 entries) and revokes
// any session whose principal is no longer valid after credential reload.
func (s *Store) PurgeInvalid(ctx context.Context, isValid func(fleethttp.SessionRecord) bool) error {
	if isValid == nil {
		return nil
	}
	opCtx, cancel := s.withOpTimeout(ctx)
	defer cancel()
	entries, err := s.client.HGetAll(opCtx, s.sessionsKey).Result()
	if err != nil {
		return fmt.Errorf("%w: %v", fleethttp.ErrSessionStoreFault, err)
	}
	now := s.clock().UTC()
	var firstErr error
	for skey, encoded := range entries {
		sess, err := decodeSessionPayload(encoded)
		if err != nil || !now.Before(sess.ExpiresAt) || !isValid(sess) {
			if revErr := s.revokeBySessionKey(ctx, skey); revErr != nil && firstErr == nil {
				firstErr = revErr
			}
		}
	}
	return firstErr
}

// Count prunes expired sessions and returns the active session count.
func (s *Store) Count(ctx context.Context) (int, error) {
	opCtx, cancel := s.withOpTimeout(ctx)
	defer cancel()
	n, err := countActiveScript.Run(opCtx, s.client, []string{s.sessionsKey, s.deadlinesKey},
		s.scriptNowMs(),
	).Int()
	if err != nil {
		return 0, fmt.Errorf("%w: %v", fleethttp.ErrSessionStoreFault, err)
	}
	return n, nil
}

func (s *Store) withOpTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, s.opTimeout)
}

// wireSessionRecord is the sanitized JSON schema stored inside Redis HASH values.
type wireSessionRecord struct {
	SessionKey    string    `json:"sk"`
	Subject       string    `json:"sub"`
	Role          string    `json:"role"`
	Scopes        []string  `json:"scopes"`
	TokenHashHex  string    `json:"th"`
	CredGen       uint64    `json:"cg"`
	PrincipalExp  time.Time `json:"pe,omitempty"`
	LeafCertHex   string    `json:"lc,omitempty"`
	HasLeafCert   bool      `json:"hlc,omitempty"`
	CSRFToken     string    `json:"ct"`
	CSRFDigestHex string    `json:"cd"`
	CreatedAt     time.Time `json:"cat"`
	LastSeenAt    time.Time `json:"lat"`
	ExpiresAt     time.Time `json:"eat"`
}

func encodeSessionPayload(sess fleethttp.SessionRecord) (string, error) {
	w := wireSessionRecord{
		SessionKey:    sess.SessionKey,
		Subject:       sess.Principal.Subject,
		Role:          sess.Principal.Role,
		Scopes:        sess.Principal.Scopes,
		TokenHashHex:  hex.EncodeToString(sess.Principal.TokenHash[:]),
		CredGen:       sess.Principal.CredentialGeneration,
		PrincipalExp:  sess.Principal.ExpiresAt,
		HasLeafCert:   sess.HasLeafCert,
		CSRFToken:     sess.CSRFToken,
		CSRFDigestHex: hex.EncodeToString(sess.CSRFDigest[:]),
		CreatedAt:     sess.CreatedAt.UTC(),
		LastSeenAt:    sess.LastSeenAt.UTC(),
		ExpiresAt:     sess.ExpiresAt.UTC(),
	}
	if sess.HasLeafCert {
		w.LeafCertHex = hex.EncodeToString(sess.LeafCertSHA256[:])
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(sess.ExpiresAt.UTC().UnixMilli(), 10) + "|" + string(raw), nil
}

func decodeSessionPayload(encoded string) (fleethttp.SessionRecord, error) {
	idx := strings.IndexByte(encoded, '|')
	if idx <= 0 || idx+1 >= len(encoded) {
		return fleethttp.SessionRecord{}, errors.New("corrupt session payload")
	}
	var w wireSessionRecord
	if err := json.Unmarshal([]byte(encoded[idx+1:]), &w); err != nil {
		return fleethttp.SessionRecord{}, err
	}
	var th, cd, lc [32]byte
	if b, err := hex.DecodeString(w.TokenHashHex); err == nil && len(b) == 32 {
		copy(th[:], b)
	} else {
		return fleethttp.SessionRecord{}, errors.New("invalid token hash")
	}
	if b, err := hex.DecodeString(w.CSRFDigestHex); err == nil && len(b) == 32 {
		copy(cd[:], b)
	} else {
		return fleethttp.SessionRecord{}, errors.New("invalid csrf digest")
	}
	if w.HasLeafCert {
		if b, err := hex.DecodeString(w.LeafCertHex); err == nil && len(b) == 32 {
			copy(lc[:], b)
		} else {
			return fleethttp.SessionRecord{}, errors.New("invalid leaf cert digest")
		}
	}
	return fleethttp.SessionRecord{
		SessionKey: w.SessionKey,
		Principal: fleetcore.AdminPrincipal{
			Subject:              w.Subject,
			Role:                 w.Role,
			Scopes:               w.Scopes,
			TokenHash:            th,
			CredentialGeneration: w.CredGen,
			ExpiresAt:            w.PrincipalExp,
		},
		LeafCertSHA256: lc,
		HasLeafCert:    w.HasLeafCert,
		CSRFToken:      w.CSRFToken,
		CSRFDigest:     cd,
		CreatedAt:      w.CreatedAt,
		LastSeenAt:     w.LastSeenAt,
		ExpiresAt:      w.ExpiresAt,
	}, nil
}

func hashSessionID(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidKeyPrefix(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLow := c >= 'a' && c <= 'z'
		isDig := c >= '0' && c <= '9'
		if i == 0 && !isLow && !isDig {
			return false
		}
		if !isLow && !isDig && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func buildRedisTLSConfig(opts Options) (*tls.Config, error) {
	if opts.TLSConfig != nil {
		cfg := opts.TLSConfig.Clone()
		cfg.InsecureSkipVerify = false
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}
		return cfg, nil
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
	if caPath := strings.TrimSpace(opts.CAFile); caPath != "" {
		if !filepath.IsAbs(caPath) || filepath.Clean(caPath) != caPath || caPath == "/" {
			return nil, errors.New("redis ca_file must be a clean absolute path")
		}
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read redis ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("redis ca_file contains no valid certificates")
		}
		cfg.RootCAs = pool
	}
	certPath := strings.TrimSpace(opts.ClientCertFile)
	keyPath := strings.TrimSpace(opts.ClientKeyFile)
	if (certPath == "") != (keyPath == "") {
		return nil, errors.New("redis client_cert_file and client_key_file must be set together")
	}
	if certPath != "" {
		if !filepath.IsAbs(certPath) || filepath.Clean(certPath) != certPath || !filepath.IsAbs(keyPath) || filepath.Clean(keyPath) != keyPath {
			return nil, errors.New("redis client cert/key paths must be clean absolute paths")
		}
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return nil, fmt.Errorf("read redis client_cert_file: %w", err)
		}
		keyPEM, err := secretfile.Read(keyPath, 64<<10)
		if err != nil {
			return nil, fmt.Errorf("read redis client_key_file: %w", err)
		}
		defer clear(keyPEM)
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("parse redis client keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}
