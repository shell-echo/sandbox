package fleet

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

var (
	// ErrSessionCapacity indicates the bounded session store has reached its max_sessions limit.
	ErrSessionCapacity = errors.New("fleet session capacity exceeded")
	// ErrSessionStoreFault indicates a distributed session store failed and requests must fail closed.
	ErrSessionStoreFault = errors.New("fleet session store unavailable")
)

// InventoryReader is the narrow read-only projection port consumed by the
// Fleet HTTP layer, decoupling HTTP delivery from concrete projection storage
// for future Enterprise adapters (R3).
type InventoryReader interface {
	Overview() fleetcore.OverviewResponse
	ListWorkspaces(filter fleetcore.WorkspaceFilter) (fleetcore.WorkspaceListResponse, error)
	GetWorkspace(ref string) (fleetcore.WorkspaceDetailResponse, error)
}

// ExtendedInventoryReader is an optional read-only projection extension
// supplying standalone /instances inventory and runtime/catalog metadata while
// keeping InventoryReader 100% backward-compatible.
type ExtendedInventoryReader interface {
	ListInstances(filter fleetcore.InstanceFilter) (fleetcore.InstanceListResponse, error)
	GetInstance(ref string) (fleetcore.InstanceDetailResponse, error)
	Runtimes() fleetcore.RuntimesResponse
}

var _ ExtendedInventoryReader = (*fleetcore.Projection)(nil)

// AdminIdentityVerifier is the narrow authentication and session-revalidation
// port consumed by the Fleet HTTP layer (R3).
type AdminIdentityVerifier interface {
	Authenticate(token string) (fleetcore.AdminPrincipal, bool)
	ValidateSessionPrincipal(tokenHash [32]byte, subject string, credGen uint64) (fleetcore.AdminPrincipal, bool)
	AddReloadHook(fn func()) func()
}

// ClientCertAuthenticator is an optional focused interface implemented by mTLS
// Enterprise authenticators to authenticate verified TLS peer certificates (ADR 0064).
type ClientCertAuthenticator interface {
	AuthenticateClientCert(cert *x509.Certificate) (fleetcore.AdminPrincipal, bool)
}

// HTTPMetrics records closed-enum HTTP outcome counters (R3).
type HTTPMetrics interface {
	ObserveHTTPOutcome(outcome string)
}

// SessionRecord is the sanitized, server-side session payload stored by a
// SessionStore/SessionRepository implementation (never contains the raw session cookie value, L-01).
type SessionRecord struct {
	SessionKey     string // hex sha256(sessionID) for binding live/playback grants without leaking cookie value
	Principal      fleetcore.AdminPrincipal
	LeafCertSHA256 [32]byte // pinned TLS client leaf certificate digest when logged in via mTLS
	HasLeafCert    bool
	CSRFToken      string
	CSRFDigest     [32]byte
	CreatedAt      time.Time
	LastSeenAt     time.Time
	ExpiresAt      time.Time
}

// SessionStore is the legacy in-process browser session interface retained for
// backward compatibility with Solo and existing unit tests.
type SessionStore interface {
	Create(sessionID string, sess SessionRecord) bool
	Get(sessionID string) (SessionRecord, bool)
	HasSessionKey(sessionKey string) bool
	Delete(sessionID string)
	PurgeInvalid(isValid func(SessionRecord) bool)
	Len() int
}

// SessionRepository is the context-aware, fail-closed browser session port for
// single-replica (in-memory) and multi-replica HA (Redis/Valkey) Hub deployments (ADR 0065).
type SessionRepository interface {
	Create(ctx context.Context, sessionID string, sess SessionRecord) error
	GetAndTouch(ctx context.Context, sessionID string) (SessionRecord, bool, error)
	IsActive(ctx context.Context, sessionKey string) (bool, error)
	Revoke(ctx context.Context, sessionID string) error
	PurgeInvalid(ctx context.Context, isValid func(SessionRecord) bool) error
	Count(ctx context.Context) (int, error)
}

// SessionRevocationNotifier is an optional focused interface implemented by
// distributed SessionRepository backends (e.g. Redis Pub/Sub) to push session
// revocations across Hub replicas so active Live/Playback streams sever immediately.
type SessionRevocationNotifier interface {
	OnRevoke(fn func(sessionKey string)) (unsubscribe func())
}
