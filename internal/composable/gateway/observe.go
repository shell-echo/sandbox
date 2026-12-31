package gateway

import (
	"time"

	"github.com/shell-echo/sandbox/internal/composable"
)

// ObservedState is a strictly read-only snapshot of active Web IDE grants,
// redeemed browser sessions, and open HTTP/WebSocket streams.
type ObservedState struct {
	ActiveGrants         int
	ActiveSessions       int
	ActiveConns          int
	ConnsBySlot          map[string]int
	GrantsByWorkspaceKey map[string]int
	ObservedAt           time.Time
}

// ObserveState returns a read-only point-in-time snapshot of active Web Gateway
// grants, browser sessions, and open streams without ever holding grant and
// connection locks simultaneously.
func (s *Server) ObserveState() ObservedState {
	out := ObservedState{
		ConnsBySlot:          make(map[string]int),
		GrantsByWorkspaceKey: make(map[string]int),
	}
	if s == nil {
		return out
	}
	now := time.Now().UTC()
	if s.cfg.Clock != nil {
		now = s.cfg.Clock().UTC()
	}
	out.ObservedAt = now

	if s.grants != nil {
		s.grants.mu.Lock()
		for _, g := range s.grants.grantsByID {
			if g == nil || g.revoked || g.consumed || !g.expiresAt.After(now) {
				continue
			}
			out.ActiveGrants++
			if g.workspaceID != "" {
				out.GrantsByWorkspaceKey[composable.WorkspaceStoreKey(g.tenantID, g.workspaceID)]++
			}
		}
		for _, sess := range s.grants.sessions {
			if sess == nil || sess.revoked || !sess.session.ExpiresAt.After(now) {
				continue
			}
			out.ActiveSessions++
			if sess.session.WorkspaceID != "" {
				out.GrantsByWorkspaceKey[composable.WorkspaceStoreKey(sess.session.TenantID, sess.session.WorkspaceID)]++
			}
		}
		s.grants.mu.Unlock()
	}

	if s.conns != nil {
		s.conns.mu.Lock()
		for sk, set := range s.conns.bySlot {
			n := len(set)
			if n <= 0 {
				continue
			}
			out.ActiveConns += n
			if sk.slotID != "" {
				out.ConnsBySlot[sk.slotID] += n
			}
		}
		s.conns.mu.Unlock()
	}
	return out
}
