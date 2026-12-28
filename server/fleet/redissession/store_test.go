package redissession

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
	fleethttp "github.com/shell-echo/sandbox/server/fleet"
)

// fakeRedisServer is a minimal RESP2 TCP server implementing the exact Redis
// operations and script semantics exercised by Store so go-redis/v9 runs over
// real sockets with zero external binary dependency.
type fakeRedisServer struct {
	ln       net.Listener
	mu       sync.Mutex
	hashes   map[string]map[string]string
	zsets    map[string]map[string]int64
	subs     map[string][]net.Conn
	failNext bool
	closed   bool
}

func newFakeRedisServer(t *testing.T) *fakeRedisServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake redis: %v", err)
	}
	s := &fakeRedisServer{
		ln:     ln,
		hashes: make(map[string]map[string]string),
		zsets:  make(map[string]map[string]int64),
		subs:   make(map[string][]net.Conn),
	}
	go s.acceptLoop()
	t.Cleanup(func() { s.Close() })
	return s
}

func (s *fakeRedisServer) Addr() string { return s.ln.Addr().String() }

func (s *fakeRedisServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for _, conns := range s.subs {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	s.mu.Unlock()
	_ = s.ln.Close()
}

func (s *fakeRedisServer) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

func (s *fakeRedisServer) handleConn(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		args, err := readRESPArray(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "HELLO":
			_, _ = io.WriteString(c, "-ERR unknown command HELLO\r\n")
		case "CLIENT":
			_, _ = io.WriteString(c, "+OK\r\n")
		case "PING":
			_, _ = io.WriteString(c, "+PONG\r\n")
		case "SUBSCRIBE":
			if len(args) < 2 {
				_, _ = io.WriteString(c, "-ERR bad subscribe\r\n")
				continue
			}
			ch := args[1]
			s.mu.Lock()
			s.subs[ch] = append(s.subs[ch], c)
			s.mu.Unlock()
			_, _ = fmt.Fprintf(c, "*3\r\n$9\r\nsubscribe\r\n$%d\r\n%s\r\n:1\r\n", len(ch), ch)
		case "HGETALL":
			s.mu.Lock()
			if s.failNext {
				s.failNext = false
				s.mu.Unlock()
				_, _ = io.WriteString(c, "-ERR injected fault\r\n")
				continue
			}
			h := s.hashes[args[1]]
			var b strings.Builder
			fmt.Fprintf(&b, "*%d\r\n", len(h)*2)
			for k, v := range h {
				fmt.Fprintf(&b, "$%d\r\n%s\r\n$%d\r\n%s\r\n", len(k), k, len(v), v)
			}
			s.mu.Unlock()
			_, _ = io.WriteString(c, b.String())
		case "EVALSHA":
			_, _ = io.WriteString(c, "-NOSCRIPT No matching script\r\n")
		case "EVAL":
			s.handleEval(c, args)
		default:
			_, _ = io.WriteString(c, "+OK\r\n")
		}
	}
}

func (s *fakeRedisServer) handleEval(c net.Conn, args []string) {
	if len(args) < 4 {
		_, _ = io.WriteString(c, "-ERR bad eval\r\n")
		return
	}
	script := args[1]
	numKeys, _ := strconv.Atoi(args[2])
	keys := args[3 : 3+numKeys]
	argv := args[3+numKeys:]

	s.mu.Lock()
	if s.failNext {
		s.failNext = false
		s.mu.Unlock()
		_, _ = io.WriteString(c, "-ERR injected fault\r\n")
		return
	}
	sessKey, deadKey := keys[0], keys[1]
	if s.hashes[sessKey] == nil {
		s.hashes[sessKey] = make(map[string]string)
	}
	if s.zsets[deadKey] == nil {
		s.zsets[deadKey] = make(map[string]int64)
	}

	switch {
	case strings.Contains(script, "local maxSessions = tonumber(ARGV[5])"):
		// createSessionScript (M23: computes deadline from idleTTLMs & expiresAtMs)
		skey := argv[0]
		payload := argv[1]
		nowMs, _ := strconv.ParseInt(argv[2], 10, 64)
		if nowMs <= 0 {
			nowMs = time.Now().UTC().UnixMilli()
		}
		idleTTLMs, _ := strconv.ParseInt(argv[3], 10, 64)
		maxSess, _ := strconv.Atoi(argv[4])
		sep := strings.IndexByte(payload, '|')
		if sep <= 0 {
			s.mu.Unlock()
			_, _ = io.WriteString(c, ":0\r\n")
			return
		}
		expMs, _ := strconv.ParseInt(payload[:sep], 10, 64)
		if nowMs >= expMs {
			s.mu.Unlock()
			_, _ = io.WriteString(c, ":0\r\n")
			return
		}
		deadlineMs := nowMs + idleTTLMs
		if expMs < deadlineMs {
			deadlineMs = expMs
		}
		for k, sc := range s.zsets[deadKey] {
			if sc <= nowMs {
				delete(s.zsets[deadKey], k)
				delete(s.hashes[sessKey], k)
			}
		}
		if _, exists := s.hashes[sessKey][skey]; !exists && len(s.zsets[deadKey]) >= maxSess {
			s.mu.Unlock()
			_, _ = io.WriteString(c, ":0\r\n")
			return
		}
		s.hashes[sessKey][skey] = payload
		s.zsets[deadKey][skey] = deadlineMs
		s.mu.Unlock()
		_, _ = io.WriteString(c, ":1\r\n")

	case strings.Contains(script, "local idleTTLMs = tonumber(ARGV[3])"):
		// getAndTouchScript (M23: monotonic deadline extension only)
		skey := argv[0]
		nowMs, _ := strconv.ParseInt(argv[1], 10, 64)
		if nowMs <= 0 {
			nowMs = time.Now().UTC().UnixMilli()
		}
		idleMs, _ := strconv.ParseInt(argv[2], 10, 64)
		dl, ok := s.zsets[deadKey][skey]
		if !ok || nowMs >= dl {
			delete(s.hashes[sessKey], skey)
			delete(s.zsets[deadKey], skey)
			s.mu.Unlock()
			_, _ = io.WriteString(c, "*2\r\n:0\r\n$0\r\n\r\n")
			return
		}
		payload, ok := s.hashes[sessKey][skey]
		if !ok {
			delete(s.zsets[deadKey], skey)
			s.mu.Unlock()
			_, _ = io.WriteString(c, "*2\r\n:0\r\n$0\r\n\r\n")
			return
		}
		sep := strings.IndexByte(payload, '|')
		expMs, _ := strconv.ParseInt(payload[:sep], 10, 64)
		if nowMs >= expMs {
			delete(s.hashes[sessKey], skey)
			delete(s.zsets[deadKey], skey)
			s.mu.Unlock()
			_, _ = io.WriteString(c, "*2\r\n:0\r\n$0\r\n\r\n")
			return
		}
		newDL := nowMs + idleMs
		if expMs < newDL {
			newDL = expMs
		}
		if newDL > dl {
			s.zsets[deadKey][skey] = newDL
		}
		s.mu.Unlock()
		_, _ = fmt.Fprintf(c, "*2\r\n:1\r\n$%d\r\n%s\r\n", len(payload), payload)

	case strings.Contains(script, "HEXISTS"):
		// isActiveScript (R3-05: honor nowMs <= 0 server time sentinel identically to Redis TIME)
		skey := argv[0]
		nowMs, _ := strconv.ParseInt(argv[1], 10, 64)
		if nowMs <= 0 {
			nowMs = time.Now().UTC().UnixMilli()
		}
		dl, ok := s.zsets[deadKey][skey]
		_, hasH := s.hashes[sessKey][skey]
		s.mu.Unlock()
		if ok && hasH && nowMs < dl {
			_, _ = io.WriteString(c, ":1\r\n")
		} else {
			_, _ = io.WriteString(c, ":0\r\n")
		}

	case strings.Contains(script, "PUBLISH"):
		// revokeSessionScript
		skey := argv[0]
		ch := argv[1]
		_, existed := s.hashes[sessKey][skey]
		delete(s.hashes[sessKey], skey)
		delete(s.zsets[deadKey], skey)
		subConns := append([]net.Conn(nil), s.subs[ch]...)
		s.mu.Unlock()
		for _, sc := range subConns {
			_, _ = fmt.Fprintf(sc, "*3\r\n$7\r\nmessage\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n", len(ch), ch, len(skey), skey)
		}
		if existed {
			_, _ = io.WriteString(c, ":1\r\n")
		} else {
			_, _ = io.WriteString(c, ":0\r\n")
		}

	default:
		// countActiveScript (R3-05: honor nowMs <= 0 server time sentinel identically to Redis TIME)
		nowMs, _ := strconv.ParseInt(argv[0], 10, 64)
		if nowMs <= 0 {
			nowMs = time.Now().UTC().UnixMilli()
		}
		for k, sc := range s.zsets[deadKey] {
			if sc <= nowMs {
				delete(s.zsets[deadKey], k)
				delete(s.hashes[sessKey], k)
			}
		}
		n := len(s.zsets[deadKey])
		s.mu.Unlock()
		_, _ = fmt.Fprintf(c, ":%d\r\n", n)
	}
}

func readRESPArray(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, errors.New("expected RESP array")
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n < 0 {
		return nil, errors.New("invalid RESP length")
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hdr = strings.TrimRight(hdr, "\r\n")
		if !strings.HasPrefix(hdr, "$") {
			return nil, errors.New("expected bulk string")
		}
		blen, err := strconv.Atoi(hdr[1:])
		if err != nil || blen < 0 {
			return nil, errors.New("invalid bulk length")
		}
		buf := make([]byte, blen+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out = append(out, string(buf[:blen]))
	}
	return out, nil
}

func TestRedisSessionStoreMultiReplicaLifecycleAndRevocation(t *testing.T) {
	srv := newFakeRedisServer(t)

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	makeStore := func() *Store {
		cli := redis.NewClient(&redis.Options{Addr: srv.Addr(), Protocol: 2})
		t.Cleanup(func() { _ = cli.Close() })
		st, err := New(Options{
			KeyPrefix:   "prod-hub",
			MaxSessions: 2,
			IdleTTL:     5 * time.Minute,
			SessionTTL:  20 * time.Minute,
			Clock:       clock,
			Client:      cli,
		})
		if err != nil {
			t.Fatalf("New store: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}

	replicaA := makeStore()
	replicaB := makeStore()

	revokedCh := make(chan string, 4)
	unsub := replicaB.OnRevoke(func(sk string) {
		revokedCh <- sk
	})
	defer unsub()
	// Give Pub/Sub subscriber a brief moment to complete SUBSCRIBE.
	time.Sleep(50 * time.Millisecond)

	ctx := context.Background()
	sess1 := fleethttp.SessionRecord{
		Principal: fleetcore.AdminPrincipal{
			Subject:              "alice",
			Role:                 fleetcore.RoleFleetAdmin,
			Scopes:               []string{fleetcore.ScopeFleetRead, fleetcore.ScopeFleetOps},
			TokenHash:            sha256.Sum256([]byte("tok-1")),
			CredentialGeneration: 42,
		},
		CSRFToken:  "csrf-token-1",
		CSRFDigest: sha256.Sum256([]byte("csrf-token-1")),
		CreatedAt:  clock(),
		LastSeenAt: clock(),
		ExpiresAt:  clock().Add(20 * time.Minute),
	}

	// Create on Replica A -> read seamlessly on Replica B.
	if err := replicaA.Create(ctx, "raw-cookie-session-id-1", sess1); err != nil {
		t.Fatalf("Create sess1: %v", err)
	}
	got, ok, err := replicaB.GetAndTouch(ctx, "raw-cookie-session-id-1")
	if err != nil || !ok || got.Principal.Subject != "alice" || got.Principal.CredentialGeneration != 42 {
		t.Fatalf("GetAndTouch replicaB: got=%+v ok=%v err=%v", got, ok, err)
	}

	// IsActive uses already-hashed SessionKey WITHOUT extending idle deadline (ADR 0065 C4).
	active, err := replicaB.IsActive(ctx, got.SessionKey)
	if err != nil || !active {
		t.Fatalf("IsActive expected true, got %v err=%v", active, err)
	}
	// Passing raw cookie ID to IsActive returns false (never double-hashed).
	activeRaw, err := replicaB.IsActive(ctx, "raw-cookie-session-id-1")
	if err != nil || activeRaw {
		t.Fatalf("IsActive with raw ID must be false, got %v err=%v", activeRaw, err)
	}

	// Capacity limit (max_sessions = 2).
	if err := replicaA.Create(ctx, "raw-cookie-session-id-2", sess1); err != nil {
		t.Fatalf("Create sess2: %v", err)
	}
	if err := replicaA.Create(ctx, "raw-cookie-session-id-3", sess1); !errors.Is(err, fleethttp.ErrSessionCapacity) {
		t.Fatalf("expected ErrSessionCapacity, got %v", err)
	}

	// Revoke on Replica A -> Pub/Sub immediately notifies Replica B!
	if err := replicaA.Revoke(ctx, "raw-cookie-session-id-1"); err != nil {
		t.Fatalf("Revoke sess1: %v", err)
	}
	select {
	case gotKey := <-revokedCh:
		if gotKey != got.SessionKey {
			t.Fatalf("unexpected revoked key %q vs %q", gotKey, got.SessionKey)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for cross-replica Pub/Sub revocation")
	}

	// Idle expiry at exact idleTTL boundary (now >= deadline).
	advance(5 * time.Minute)
	active2, err := replicaB.IsActive(ctx, hashSessionID("raw-cookie-session-id-2"))
	if err != nil || active2 {
		t.Fatalf("expected sess2 expired at idle boundary, got active=%v err=%v", active2, err)
	}

	// Injected Redis fault fails closed with ErrSessionStoreFault!
	srv.mu.Lock()
	srv.failNext = true
	srv.mu.Unlock()
	if err := replicaA.Revoke(ctx, "raw-cookie-session-id-2"); !errors.Is(err, fleethttp.ErrSessionStoreFault) {
		t.Fatalf("expected ErrSessionStoreFault on Redis error, got %v", err)
	}
}

func TestRedisSessionStoreDefaultServerTime(t *testing.T) {
	// R3-05: Verify default production path (Clock == nil -> nowMs == 0 -> Redis server TIME).
	srv := newFakeRedisServer(t)
	cli := redis.NewClient(&redis.Options{Addr: srv.Addr(), Protocol: 2})
	t.Cleanup(func() { _ = cli.Close() })
	st, err := New(Options{
		KeyPrefix:   "prod-default-time",
		MaxSessions: 4,
		IdleTTL:     5 * time.Minute,
		SessionTTL:  20 * time.Minute,
		Client:      cli,
	})
	if err != nil {
		t.Fatalf("New store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	rec := fleethttp.SessionRecord{
		Principal: fleetcore.AdminPrincipal{
			Subject:              "bob",
			Role:                 fleetcore.RoleFleetAdmin,
			Scopes:               []string{fleetcore.ScopeFleetRead},
			TokenHash:            sha256.Sum256([]byte("tok-bob")),
			CredentialGeneration: 1,
		},
		CSRFToken:  "csrf-bob",
		CSRFDigest: sha256.Sum256([]byte("csrf-bob")),
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(10 * time.Minute),
	}
	if err := st.Create(ctx, "raw-default-clock-sess", rec); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, ok, err := st.GetAndTouch(ctx, "raw-default-clock-sess")
	if err != nil || !ok || got.Principal.Subject != "bob" {
		t.Fatalf("GetAndTouch: got=%+v ok=%v err=%v", got, ok, err)
	}
	active, err := st.IsActive(ctx, got.SessionKey)
	if err != nil || !active {
		t.Fatalf("IsActive: active=%v err=%v", active, err)
	}
	count, err := st.Count(ctx)
	if err != nil || count != 1 {
		t.Fatalf("Count: count=%d err=%v", count, err)
	}
}
