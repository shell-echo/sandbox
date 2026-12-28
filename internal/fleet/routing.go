package fleet

import (
	"context"
	"fmt"
	"time"
)

// ResourceBinding is the internal, immutable target-routing tuple published
// atomically alongside visible inventory inside Projection (ADR 0065).
// It MUST NEVER be serialized into browser-facing wire DTOs.
type ResourceBinding struct {
	SourceID        string
	SourceEpoch     string
	ClusterAlias    string
	WorkspaceRef    string
	SlotRef         string
	WorkspaceHandle string
	SlotHandle      string
	WorkspaceGen    uint64
	SlotGen         uint64
	ObservedAt      time.Time
}

// TargetResolver provides atomic, lock-free-I/O target resolution strictly
// against the currently published Projection snapshot (ADR 0065 D1).
type TargetResolver interface {
	ResolveWorkspaceTarget(wsRef string) (ResourceBinding, error)
	ResolveSlotTarget(wsRef, slotRef string) (ResourceBinding, error)
}

// ExecutionContext carries central Hub governance metadata across narrow
// controller ports via context.Context without altering existing interfaces
// (ADR 0065 D3).
type ExecutionContext struct {
	OperationID     string
	FleetSessionID  string
	ActorSubject    string
	ApproverSubject string
	ApprovalDigest  string
	Action          string
	Reason          string
	Target          ResourceBinding
}

type execContextKey struct{}

// WithExecutionContext attaches an immutable ExecutionContext to ctx.
func WithExecutionContext(ctx context.Context, ec ExecutionContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, execContextKey{}, ec)
}

// ExecutionContextFromContext retrieves the ExecutionContext attached to ctx.
func ExecutionContextFromContext(ctx context.Context) (ExecutionContext, bool) {
	if ctx == nil {
		return ExecutionContext{}, false
	}
	ec, ok := ctx.Value(execContextKey{}).(ExecutionContext)
	return ec, ok
}

// IsValidClusterAlias reports whether s is a strictly validated Hub-configured
// logical cluster display slug matching ^[a-z0-9][a-z0-9-]{0,31}$.
func IsValidClusterAlias(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower && !isDigit {
			return false
		}
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func slotRouteKey(wsRef, slotRef string) string {
	return wsRef + ":" + slotRef
}

// ValidateTargetBindingFreshness verifies that a resolved binding came from an
// available, non-stale snapshot before allowing new sensitive operations.
func ValidateTargetBindingFreshness(now, observedAt time.Time, staleAfter time.Duration) error {
	if observedAt.IsZero() {
		return fmt.Errorf("%w: target source has no valid observation", ErrUnavailable)
	}
	if staleAfter > 0 && now.Sub(observedAt) > staleAfter {
		return fmt.Errorf("%w: target source observation is stale", ErrUnavailable)
	}
	return nil
}
