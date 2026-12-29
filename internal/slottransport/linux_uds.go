package slottransport

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// DialUDSFunc opens a verified Linux host UDS connection (wired to uds.SafeDial).
type DialUDSFunc func(ctx context.Context, ep Target) (net.Conn, error)

// ProbeUDSFunc checks readiness of a Linux host UDS endpoint.
type ProbeUDSFunc func(ctx context.Context, ep Target) error

// LinuxUDSTransport wraps the native Linux runc host-UDS fast path under the
// unified SlotTransport interface without altering its kernel verification,
// while enforcing fail-closed RevokeSlot and Close tombstones.
type LinuxUDSTransport struct {
	dial  DialUDSFunc
	probe ProbeUDSFunc

	mu      sync.Mutex
	closed  bool
	revoked map[slotGenKey]time.Time
}

// NewLinuxUDSTransport creates a SlotTransport backed by dial (and optional probe).
func NewLinuxUDSTransport(dial DialUDSFunc, probe ProbeUDSFunc) (*LinuxUDSTransport, error) {
	if dial == nil {
		return nil, errors.New("linux UDS dial function is required")
	}
	return &LinuxUDSTransport{
		dial:    dial,
		probe:   probe,
		revoked: make(map[slotGenKey]time.Time),
	}, nil
}

func (t *LinuxUDSTransport) Kind() TransportKind { return KindLinuxUDS }

func (t *LinuxUDSTransport) checkAllowed(ep Target) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrTransportClosed
	}
	if ep.SlotID != "" {
		if _, rev := t.revoked[slotGenKey{slotID: ep.SlotID, slotGen: ep.SlotGeneration}]; rev {
			return ErrSlotRevoked
		}
		if _, rev := t.revoked[slotGenKey{slotID: ep.SlotID, slotGen: 0}]; rev {
			return ErrSlotRevoked
		}
	}
	return nil
}

func (t *LinuxUDSTransport) DialStream(ctx context.Context, ep Target) (net.Conn, error) {
	if err := t.checkAllowed(ep); err != nil {
		return nil, err
	}
	return t.dial(ctx, ep)
}

func (t *LinuxUDSTransport) ProbeReady(ctx context.Context, ep Target) error {
	if err := t.checkAllowed(ep); err != nil {
		return err
	}
	if t.probe != nil {
		return t.probe(ctx, ep)
	}
	c, err := t.dial(ctx, ep)
	if err != nil {
		return err
	}
	return c.Close()
}

func (t *LinuxUDSTransport) RevokeSlot(slotID string, slotGen uint64) {
	if slotID == "" {
		return
	}
	now := time.Now().UTC()
	t.mu.Lock()
	if len(t.revoked) >= 512 {
		cutoff := now.Add(-15 * time.Minute)
		for k, ts := range t.revoked {
			if ts.Before(cutoff) {
				delete(t.revoked, k)
			}
		}
	}
	t.revoked[slotGenKey{slotID: slotID, slotGen: slotGen}] = now
	t.mu.Unlock()
}

func (t *LinuxUDSTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	return nil
}

var _ SlotTransport = (*LinuxUDSTransport)(nil)
