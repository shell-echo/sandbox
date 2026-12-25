package fleet

import (
	"crypto/x509"
	"time"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

// InventoryReader is the narrow read-only projection port consumed by the
// Fleet HTTP layer, decoupling HTTP delivery from concrete projection storage
// for future Enterprise adapters (R3).
type InventoryReader interface {
	Overview() fleetcore.OverviewResponse
	ListWorkspaces(filter fleetcore.WorkspaceFilter) (fleetcore.WorkspaceListResponse, error)
	GetWorkspace(ref string) (fleetcore.WorkspaceDetailResponse, error)
}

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
// SessionStore implementation (never contains the raw session cookie value, L-01).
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

// SessionStore abstracts bounded server-side browser sessions so Solo uses an
// in-memory store while Enterprise deployments can plug in Valkey/Redis (R3, L-01).
type SessionStore interface {
	Create(sessionID string, sess SessionRecord) bool
	Get(sessionID string) (SessionRecord, bool)
	HasSessionKey(sessionKey string) bool
	Delete(sessionID string)
	PurgeInvalid(isValid func(SessionRecord) bool)
	Len() int
}
