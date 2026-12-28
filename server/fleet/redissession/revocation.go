package redissession

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const pubSubReceiveStepTimeout = 2 * time.Second

// OnRevoke registers a listener invoked whenever any Hub replica revokes a
// session (broadcast via Redis Pub/Sub).
func (s *Store) OnRevoke(fn func(sessionKey string)) func() {
	if s == nil || fn == nil {
		return func() {}
	}
	s.subMu.Lock()
	s.nextSubID++
	id := s.nextSubID
	s.listeners[id] = fn
	s.subMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			s.subMu.Lock()
			delete(s.listeners, id)
			s.subMu.Unlock()
		})
	}
}

func (s *Store) dispatchRevocation(sessionKey string) {
	sessionKey = strings.TrimSpace(sessionKey)
	if !isHexSHA256(sessionKey) {
		return
	}
	s.subMu.Lock()
	fns := make([]func(string), 0, len(s.listeners))
	for _, fn := range s.listeners {
		fns = append(fns, fn)
	}
	s.subMu.Unlock()
	for _, fn := range fns {
		fn(sessionKey)
	}
}

func (s *Store) fireReconnect() {
	s.subMu.Lock()
	fn := s.onReconnect
	s.subMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *Store) runRevocationSubscriber(ctx context.Context) {
	defer close(s.subDone)

	connectedOnce := false
	backoff := 100 * time.Millisecond
	const maxBackoff = 3 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		s.subMu.Lock()
		if s.closed {
			s.subMu.Unlock()
			return
		}
		s.subMu.Unlock()

		ps := s.client.Subscribe(ctx, s.revChannel)
		s.subMu.Lock()
		if s.closed {
			s.subMu.Unlock()
			_ = ps.Close()
			return
		}
		s.activePS = ps
		s.subMu.Unlock()

		// H14: Bound initial subscribe ACK with explicit ReceiveTimeout so a
		// blackholed socket can never block Close() indefinitely.
		if _, err := ps.ReceiveTimeout(ctx, pubSubReceiveStepTimeout); err != nil {
			s.clearActivePS(ps)
			if ctx.Err() != nil {
				return
			}
			if s.onError != nil {
				s.onError("fleet_redis_pubsub_error")
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < maxBackoff {
					backoff *= 2
				}
			}
			continue
		}

		backoff = 100 * time.Millisecond
		if connectedOnce {
			// H13: Re-subscribed after a disconnect — re-verify all active local streams!
			s.fireReconnect()
		}
		connectedOnce = true

		// H13: Use ReceiveTimeout directly (instead of Channel(), which hides
		// go-redis internal reconnects) so every disconnect triggers reconnect
		// + full local session re-verification!
		for {
			if ctx.Err() != nil {
				s.clearActivePS(ps)
				return
			}
			rawMsg, err := ps.ReceiveTimeout(ctx, pubSubReceiveStepTimeout)
			if err != nil {
				if isNetTimeout(err) {
					continue
				}
				if ctx.Err() != nil {
					s.clearActivePS(ps)
					return
				}
				if s.onError != nil {
					s.onError("fleet_redis_pubsub_error")
				}
				break
			}
			if msg, ok := rawMsg.(*redis.Message); ok && msg != nil {
				s.dispatchRevocation(msg.Payload)
			}
		}
		s.clearActivePS(ps)
	}
}

func (s *Store) clearActivePS(ps *redis.PubSub) {
	s.subMu.Lock()
	if s.activePS == ps {
		s.activePS = nil
	}
	s.subMu.Unlock()
	_ = ps.Close()
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return err != nil && errorsAsNet(err, &ne) && ne.Timeout()
}

func errorsAsNet(err error, target *net.Error) bool {
	for err != nil {
		if ne, ok := err.(net.Error); ok {
			*target = ne
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
