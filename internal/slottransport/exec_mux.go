package slottransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// ExecSessionOpener establishes one persistent non-TTY Docker ContainerExecAttach
// stdin/stdout stream (already stdcopy-demultiplexed so stderr cannot pollute
// mux frames) pinned to an immutable container ID and exact SlotGeneration.
type ExecSessionOpener func(ctx context.Context, ep Target) (io.ReadWriteCloser, error)

// ExecMuxConfig configures ExecMuxTransport.
type ExecMuxConfig struct {
	Opener            ExecSessionOpener
	MaxStreamsPerSlot int
	OpenTimeout       time.Duration
	RevokedRetention  time.Duration
	Clock             func() time.Time
}

type slotGenKey struct {
	slotID  string
	slotGen uint64
}

type execSessionKey struct {
	slotID        string
	slotGen       uint64
	serviceTarget string
}

type muxFlight struct {
	done chan struct{}
	sess *MuxSession
	err  error
}

// ExecMuxTransport implements KindDockerExecMux (ADR 0066): a universal,
// zero-host-port, cross-kernel Docker transport working identically on macOS
// Docker Desktop, remote Docker engines, gVisor (runsc), and Kata-on-Docker.
//
// Security anchor: Docker Engine immutable container.ID ownership + NetworkMode=none
// + host Gateway policy/origin/revocation enforcement (intentionally omitting
// false-security in-container TLS keys sharing UID 1000 with workload code).
type ExecMuxTransport struct {
	opener           ExecSessionOpener
	muxCfg           MuxConfig
	revokedRetention time.Duration
	clock            func() time.Time

	baseCtx    context.Context
	baseCancel context.CancelFunc

	mu       sync.Mutex
	closed   bool
	sessions map[execSessionKey]*MuxSession
	inflight map[execSessionKey]*muxFlight
	revoked  map[slotGenKey]time.Time
}

// NewExecMuxTransport constructs a validated ExecMuxTransport.
func NewExecMuxTransport(cfg ExecMuxConfig) (*ExecMuxTransport, error) {
	if cfg.Opener == nil {
		return nil, errors.New("exec mux session opener is required")
	}
	ret := cfg.RevokedRetention
	if ret <= 0 {
		ret = 15 * time.Minute
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &ExecMuxTransport{
		opener: cfg.Opener,
		muxCfg: normalizeMuxConfig(MuxConfig{
			MaxStreams:  cfg.MaxStreamsPerSlot,
			OpenTimeout: cfg.OpenTimeout,
		}),
		revokedRetention: ret,
		clock:            clk,
		baseCtx:          baseCtx,
		baseCancel:       baseCancel,
		sessions:         make(map[execSessionKey]*MuxSession),
		inflight:         make(map[execSessionKey]*muxFlight),
		revoked:          make(map[slotGenKey]time.Time),
	}, nil
}

func (t *ExecMuxTransport) Kind() TransportKind { return KindDockerExecMux }

// DialStream opens a new generation-tagged logical stream over the slot's
// pooled persistent ContainerExecAttach mux session.
func (t *ExecMuxTransport) DialStream(ctx context.Context, ep Target) (net.Conn, error) {
	if ep.SlotID == "" || ep.SlotGeneration == 0 {
		return nil, fmt.Errorf("%w: slot_id and positive slot_generation are required", ErrGenerationMismatch)
	}
	if ep.ServiceTarget == "" {
		ep.ServiceTarget = DefaultContainerWebSocketPath
	}

	sess, err := t.getOrCreateSession(ctx, ep)
	if err != nil {
		return nil, err
	}
	stream, err := sess.OpenStream(ctx, ep.SlotGeneration, ep.ServiceTarget)
	if err == nil {
		return stream, nil
	}
	// If the cached session closed concurrently (and this generation was not
	// revoked), evict it and retry once cleanly.
	if errors.Is(err, ErrTransportClosed) {
		key := execSessionKey{slotID: ep.SlotID, slotGen: ep.SlotGeneration, serviceTarget: ep.ServiceTarget}
		t.evictSessionIfSame(key, sess)
		sess2, err2 := t.getOrCreateSession(ctx, ep)
		if err2 != nil {
			return nil, err2
		}
		return sess2.OpenStream(ctx, ep.SlotGeneration, ep.ServiceTarget)
	}
	return nil, err
}

// ProbeReady verifies both mux shim liveness and that the target container-local
// application socket accepts connections cleanly before promoting the slot Ready.
func (t *ExecMuxTransport) ProbeReady(ctx context.Context, ep Target) error {
	conn, err := t.DialStream(ctx, ep)
	if err != nil {
		return err
	}
	return conn.Close()
}

// EvictIdleSlot closes any pooled mux sessions for (slotID, slotGen) WITHOUT
// permanently tainting the slot generation in the revoked tombstone set (used
// when a PreviewBroker's last active grant on a still-running target expires).
func (t *ExecMuxTransport) EvictIdleSlot(slotID string, slotGen uint64) {
	if slotID == "" {
		return
	}
	var toClose []*MuxSession
	t.mu.Lock()
	for k, s := range t.sessions {
		if k.slotID == slotID && (slotGen == 0 || k.slotGen == slotGen) {
			toClose = append(toClose, s)
			delete(t.sessions, k)
		}
	}
	t.mu.Unlock()
	for _, s := range toClose {
		_ = s.Close()
	}
}

// RevokeSlot permanently taints (slotID, slotGen) (or all generations when
// slotGen == 0) and immediately closes every underlying exec mux session across
// all service targets, sending instant stdin EOF to the in-container shim.
func (t *ExecMuxTransport) RevokeSlot(slotID string, slotGen uint64) {
	if slotID == "" {
		return
	}
	now := t.clock()
	var toClose []*MuxSession

	t.mu.Lock()
	t.pruneRevokedLocked(now)
	if slotGen != 0 {
		rk := slotGenKey{slotID: slotID, slotGen: slotGen}
		t.revoked[rk] = now
		for k, s := range t.sessions {
			if k.slotID == slotID && k.slotGen == slotGen {
				toClose = append(toClose, s)
				delete(t.sessions, k)
			}
		}
	} else {
		t.revoked[slotGenKey{slotID: slotID, slotGen: 0}] = now
		for k, s := range t.sessions {
			if k.slotID == slotID {
				t.revoked[slotGenKey{slotID: k.slotID, slotGen: k.slotGen}] = now
				toClose = append(toClose, s)
				delete(t.sessions, k)
			}
		}
	}
	t.mu.Unlock()

	for _, s := range toClose {
		_ = s.Close()
	}
}

// Close shuts down the transport, cancels its base context, and closes all
// pooled mux sessions.
func (t *ExecMuxTransport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	toClose := make([]*MuxSession, 0, len(t.sessions))
	for k, s := range t.sessions {
		toClose = append(toClose, s)
		delete(t.sessions, k)
	}
	t.mu.Unlock()

	t.baseCancel()

	var errs []error
	for _, s := range toClose {
		if err := s.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (t *ExecMuxTransport) isRevokedLocked(key slotGenKey) bool {
	if _, ok := t.revoked[key]; ok {
		return true
	}
	if _, ok := t.revoked[slotGenKey{slotID: key.slotID, slotGen: 0}]; ok {
		return true
	}
	return false
}

func (t *ExecMuxTransport) pruneRevokedLocked(now time.Time) {
	if len(t.revoked) < 512 {
		return
	}
	cutoff := now.Add(-t.revokedRetention)
	for k, ts := range t.revoked {
		if ts.Before(cutoff) {
			delete(t.revoked, k)
		}
	}
}

func (t *ExecMuxTransport) evictSessionIfSame(key execSessionKey, sess *MuxSession) {
	t.mu.Lock()
	if cur, ok := t.sessions[key]; ok && cur == sess {
		delete(t.sessions, key)
	}
	t.mu.Unlock()
}

func (t *ExecMuxTransport) getOrCreateSession(ctx context.Context, ep Target) (*MuxSession, error) {
	sKey := execSessionKey{slotID: ep.SlotID, slotGen: ep.SlotGeneration, serviceTarget: ep.ServiceTarget}
	rKey := slotGenKey{slotID: ep.SlotID, slotGen: ep.SlotGeneration}

	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, ErrTransportClosed
		}
		if t.isRevokedLocked(rKey) {
			t.mu.Unlock()
			return nil, ErrSlotRevoked
		}
		if s, ok := t.sessions[sKey]; ok && !s.IsClosed() {
			t.mu.Unlock()
			return s, nil
		}
		if fl, busy := t.inflight[sKey]; busy {
			t.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-fl.done:
				if fl.err != nil {
					return nil, fl.err
				}
				if fl.sess != nil && !fl.sess.IsClosed() {
					return fl.sess, nil
				}
				continue
			}
		}
		fl := &muxFlight{done: make(chan struct{})}
		t.inflight[sKey] = fl
		t.mu.Unlock()

		// CRITICAL: Decouple the shared persistent mux session's lifetime from
		// the initiating caller's transient request ctx (H06). Use t.baseCtx
		// for the long-lived opener so completing HTTP Request #1 or a short
		// readiness probe NEVER cancels/kills the shared shim while other
		// streams are active! The caller still respects its own ctx via select.
		go func(flight *muxFlight) {
			rw, openErr := t.opener(t.baseCtx, ep)
			var (
				sess *MuxSession
				err  error
			)
			if openErr != nil {
				err = openErr
			} else {
				sess, err = NewMuxClient(rw, t.muxCfg)
				if err != nil {
					_ = rw.Close()
				}
			}

			var closeAfterUnlock bool
			t.mu.Lock()
			delete(t.inflight, sKey)
			if err == nil {
				if t.closed || t.isRevokedLocked(rKey) {
					err = ErrSlotRevoked
					if t.closed {
						err = ErrTransportClosed
					}
					closeAfterUnlock = true
				} else {
					t.sessions[sKey] = sess
				}
			}
			flight.sess = sess
			flight.err = err
			close(flight.done)
			t.mu.Unlock()

			if closeAfterUnlock && sess != nil {
				_ = sess.Close()
				return
			}
			if err == nil && sess != nil {
				go func(k execSessionKey, s *MuxSession) {
					<-s.Done()
					t.evictSessionIfSame(k, s)
				}(sKey, sess)
			}
		}(fl)

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-fl.done:
			if fl.err != nil {
				return nil, fl.err
			}
			if fl.sess != nil && !fl.sess.IsClosed() {
				return fl.sess, nil
			}
		}
	}
}

var _ SlotTransport = (*ExecMuxTransport)(nil)
