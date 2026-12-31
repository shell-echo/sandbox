package httptransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/federation"
)

// PeerServerOptions configures a Spoke/Peer federation HTTP handler serving
// /federation/v1/* strictly to an authorized central Fleet Hub (ADR 0065).
type PeerServerOptions struct {
	PeerID           string
	SourceEpoch      string
	Projection       *fleet.Projection
	Ops              fleet.OpsController
	Frames           fleet.FramePreviewer
	Live             fleet.LiveController
	Recordings       fleet.RecordingController
	Verifier         *federation.DelegationVerifier
	Deduplicator     *federation.OperationDeduplicator
	RequireMTLS      bool
	AllowedClientCNs []string
	BearerTokenFile  string
	BearerToken      string // optional in-memory token for tests when BearerTokenFile is empty
	Clock            func() time.Time
}

// PeerServer exposes a remote cluster/node's read-only sanitized inventory and
// optional local execution controllers over /federation/v1/* (ADR 0065).
//
// Recursive peer chaining (wiring a *federation.Router into PeerServer) is
// explicitly rejected at construction time (C5).
type PeerServer struct {
	peerID        string
	sourceEpoch   string
	projection    *fleet.Projection
	ops           fleet.OpsController
	frames        fleet.FramePreviewer
	live          fleet.LiveController
	recordings    fleet.RecordingController
	verifier      *federation.DelegationVerifier
	dedup         *federation.OperationDeduplicator
	requireMTLS   bool
	allowedCNs    map[string]struct{}
	bearerToken   string
	clock         func() time.Time
	mux           *http.ServeMux
	fleetSessHint string

	leaseMu     sync.Mutex
	leaseStates map[string]*sessionLeaseState // R3-02 / M14: per-session serialized lease + mode transitions

	closeMu        sync.RWMutex // R3-04 / N05: unified shutdown lifecycle barrier
	closing        bool
	shutdownOnce   sync.Once
	shutdownDone   chan struct{}
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
	inflightWG     sync.WaitGroup
}

type sessionLeaseState struct {
	mu            sync.Mutex // serializes state transitions (mode, revoking flag, seq, timer) for one sessionID
	seq           uint64
	revoking      bool // R3-02: blocks concurrent mode elevation while revoke is in flight without holding mu across I/O
	timer         *time.Timer
	leaseDeadline time.Time // R3-02 / M14: absolute original hard lease ceiling
	fleetSessKey  string
	actorSubject  string
}

// NewPeerServer constructs a validated federation PeerServer.
func NewPeerServer(opts PeerServerOptions) (*PeerServer, error) {
	peerID := strings.TrimSpace(opts.PeerID)
	if !fleet.IsValidClusterAlias(peerID) {
		return nil, fmt.Errorf("invalid federation peer_id %q", peerID)
	}
	if opts.Projection == nil {
		return nil, errors.New("federation peer server requires a local Projection")
	}
	// ADR 0065 C5: Strictly forbid recursive Peer->Peer federation chaining.
	if _, chained := opts.Ops.(*federation.Router); chained {
		return nil, errors.New("recursive federation router is forbidden on peer server")
	}
	if _, chained := opts.Frames.(*federation.Router); chained {
		return nil, errors.New("recursive federation router is forbidden on peer server")
	}
	if _, chained := opts.Live.(*federation.Router); chained {
		return nil, errors.New("recursive federation router is forbidden on peer server")
	}
	if _, chained := opts.Recordings.(*federation.Router); chained {
		return nil, errors.New("recursive federation router is forbidden on peer server")
	}

	hasController := opts.Ops != nil || opts.Frames != nil || opts.Live != nil || opts.Recordings != nil
	if hasController && opts.Verifier == nil {
		return nil, errors.New("federation peer server with execution controllers requires a DelegationVerifier")
	}

	var bearer string
	if strings.TrimSpace(opts.BearerTokenFile) != "" {
		tok, err := readSecretTokenFile(opts.BearerTokenFile)
		if err != nil {
			return nil, fmt.Errorf("load peer server bearer token: %w", err)
		}
		bearer = tok
	} else if strings.TrimSpace(opts.BearerToken) != "" {
		bearer = strings.TrimSpace(opts.BearerToken)
	}
	if !opts.RequireMTLS && bearer == "" {
		return nil, errors.New("federation peer server requires RequireMTLS and/or bearer token")
	}

	epoch := strings.TrimSpace(opts.SourceEpoch)
	if epoch == "" {
		buf := make([]byte, 12)
		_, _ = rand.Read(buf)
		epoch = "pe_" + hex.EncodeToString(buf)
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	dedup := opts.Deduplicator
	if dedup == nil {
		dedup = federation.NewOperationDeduplicator(0, 0, clock)
	}
	allowedCNs := make(map[string]struct{}, len(opts.AllowedClientCNs))
	for _, cn := range opts.AllowedClientCNs {
		cn = strings.TrimSpace(cn)
		if cn != "" {
			allowedCNs[cn] = struct{}{}
		}
	}

	shutCtx, shutCancel := context.WithCancel(context.Background())
	s := &PeerServer{
		peerID:         peerID,
		sourceEpoch:    epoch,
		projection:     opts.Projection,
		ops:            opts.Ops,
		frames:         opts.Frames,
		live:           opts.Live,
		recordings:     opts.Recordings,
		verifier:       opts.Verifier,
		dedup:          dedup,
		requireMTLS:    opts.RequireMTLS,
		allowedCNs:     allowedCNs,
		bearerToken:    bearer,
		clock:          clock,
		mux:            http.NewServeMux(),
		fleetSessHint:  "fed-" + peerID,
		leaseStates:    make(map[string]*sessionLeaseState),
		shutdownDone:   make(chan struct{}),
		shutdownCtx:    shutCtx,
		shutdownCancel: shutCancel,
	}
	s.registerRoutes()
	return s, nil
}

// Shutdown transitions PeerServer into a closed state idempotently, rejects new
// requests with 503, cancels in-flight request/WS contexts, stops all control
// lease timers, revokes active local Live sessions, drains in-flight handlers
// and timer callbacks, and runs a final post-drain revocation sweep (catching
// any in-flight session creation that completed during teardown). Every
// concurrent Shutdown caller shares the same completion barrier bounded by its
// own ctx (R3-04 / N05).
func (s *PeerServer) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.shutdownOnce.Do(func() {
		s.closeMu.Lock()
		s.closing = true
		s.closeMu.Unlock()
		s.shutdownCancel()

		go func() {
			defer close(s.shutdownDone)
			s.stopAllLeaseTimers()
			if s.live != nil {
				s.live.RevokeAllSessions()
			}
			s.inflightWG.Wait()
			// Final post-drain sweep: guarantees any IssueLiveSession or lease
			// timer that was already past the closing barrier is revoked too!
			s.stopAllLeaseTimers()
			if s.live != nil {
				s.live.RevokeAllSessions()
			}
		}()
	})

	if ctx == nil {
		<-s.shutdownDone
		return nil
	}
	select {
	case <-s.shutdownDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *PeerServer) stopAllLeaseTimers() {
	s.leaseMu.Lock()
	states := make([]*sessionLeaseState, 0, len(s.leaseStates))
	for id, st := range s.leaseStates {
		states = append(states, st)
		delete(s.leaseStates, id)
	}
	s.leaseMu.Unlock()
	for _, st := range states {
		st.mu.Lock()
		st.seq++
		if st.timer != nil {
			st.timer.Stop()
			st.timer = nil
		}
		st.mu.Unlock()
	}
}

// Close shuts down PeerServer with a bounded 5-second drain deadline (N05).
func (s *PeerServer) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.Shutdown(ctx)
}

func (s *PeerServer) getOrCreateLeaseState(sessionID string) *sessionLeaseState {
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	st, ok := s.leaseStates[sessionID]
	if !ok {
		st = &sessionLeaseState{}
		s.leaseStates[sessionID] = st
	}
	return st
}

// armControlLeaseTimerLocked arms or replaces the per-session hard <= 60s
// control lease timer while the caller holds st.mu (R3-02 / M14).
func (s *PeerServer) armControlLeaseTimerLocked(st *sessionLeaseState, fleetSessKey, actorSubject, sessionID string, leaseSec int) {
	if leaseSec <= 0 || leaseSec > federation.MaxPeerControlLeaseSec {
		leaseSec = federation.MaxPeerControlLeaseSec
	}
	deadline := s.clock().UTC().Add(time.Duration(leaseSec) * time.Second)
	s.armControlLeaseTimerUntilLocked(st, fleetSessKey, actorSubject, sessionID, deadline)
}

// armControlLeaseTimerUntilLocked arms a timer strictly bounded by an absolute
// deadline (never extending past the original 60s hard ceiling on transient
// revoke failure). If the deadline has already elapsed, it immediately performs
// the safety downgrade/revoke synchronously under st.mu (R3-02 / M14).
func (s *PeerServer) armControlLeaseTimerUntilLocked(st *sessionLeaseState, fleetSessKey, actorSubject, sessionID string, deadline time.Time) {
	if st.timer != nil {
		st.timer.Stop()
		st.timer = nil
	}
	s.closeMu.RLock()
	if s.closing {
		s.closeMu.RUnlock()
		return
	}
	remaining := deadline.Sub(s.clock().UTC())
	st.seq++
	st.leaseDeadline = deadline
	st.fleetSessKey = fleetSessKey
	st.actorSubject = actorSubject
	if remaining <= 0 {
		s.closeMu.RUnlock()
		if s.live != nil {
			ctx, cancel := context.WithTimeout(s.shutdownCtx, 3*time.Second)
			defer cancel()
			if _, err := s.live.UpdateLiveSessionMode(ctx, fleetSessKey, actorSubject, sessionID, fleet.AccessModeView, false, ""); err != nil {
				_ = s.live.RevokeLiveSession(ctx, fleetSessKey, actorSubject, sessionID)
			}
		}
		return
	}
	mySeq := st.seq
	st.timer = time.AfterFunc(remaining, func() {
		s.runControlLeaseExpiry(st, mySeq, fleetSessKey, actorSubject, sessionID)
	})
	s.closeMu.RUnlock()
}

func (s *PeerServer) runControlLeaseExpiry(st *sessionLeaseState, expectedSeq uint64, fleetSessKey, actorSubject, sessionID string) {
	s.closeMu.RLock()
	if s.closing {
		s.closeMu.RUnlock()
		return
	}
	s.inflightWG.Add(1)
	s.closeMu.RUnlock()
	defer s.inflightWG.Done()

	// R3-02 / M14: Hold per-session st.mu across BOTH sequence verification AND
	// controller downgrade so a renewed control lease can NEVER be downgraded
	// by an older callback — while handleLiveRevoke releases st.mu during I/O so
	// this hard-deadline expiry ALWAYS fires on time even if RevokeLiveSession
	// ignores context cancellation!
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.seq != expectedSeq {
		return
	}
	st.timer = nil
	if s.live == nil {
		return
	}
	ctx, cancel := context.WithTimeout(s.shutdownCtx, 3*time.Second)
	defer cancel()
	if _, err := s.live.UpdateLiveSessionMode(ctx, fleetSessKey, actorSubject, sessionID, fleet.AccessModeView, false, ""); err != nil {
		_ = s.live.RevokeLiveSession(ctx, fleetSessKey, actorSubject, sessionID)
	}
}

func (s *PeerServer) armControlLeaseTimer(fleetSessKey, actorSubject, sessionID string, leaseSec int) {
	st := s.getOrCreateLeaseState(sessionID)
	st.mu.Lock()
	defer st.mu.Unlock()
	s.armControlLeaseTimerLocked(st, fleetSessKey, actorSubject, sessionID, leaseSec)
}

func (s *PeerServer) cancelControlLeaseTimerLocked(st *sessionLeaseState, sessionID string, removeState bool) {
	st.seq++
	if st.timer != nil {
		st.timer.Stop()
		st.timer = nil
	}
	if removeState {
		s.leaseMu.Lock()
		if cur, ok := s.leaseStates[sessionID]; ok && cur == st {
			delete(s.leaseStates, sessionID)
		}
		s.leaseMu.Unlock()
	}
}

// SourceEpoch returns this peer instance's immutable incarnation epoch.
func (s *PeerServer) SourceEpoch() string { return s.sourceEpoch }

func (s *PeerServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	s.closeMu.RLock()
	if s.closing {
		s.closeMu.RUnlock()
		writePeerError(w, http.StatusServiceUnavailable, "peer_shutting_down")
		return
	}
	s.inflightWG.Add(1)
	s.closeMu.RUnlock()
	defer s.inflightWG.Done()

	if !s.authenticateHub(r) {
		writePeerError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	reqCtx, cancel := context.WithCancel(r.Context())
	stopCancel := context.AfterFunc(s.shutdownCtx, cancel)
	defer stopCancel()
	defer cancel()
	s.mux.ServeHTTP(w, r.WithContext(reqCtx))
}

func (s *PeerServer) authenticateHub(r *http.Request) bool {
	// M25: PeerServer ALWAYS requires TLS transport (never plaintext HTTP).
	if r.TLS == nil {
		return false
	}
	// If mTLS is required, enforce verified peer TLS client certificate.
	if s.requireMTLS {
		if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			return false
		}
		if len(s.allowedCNs) > 0 {
			cn := strings.TrimSpace(r.TLS.PeerCertificates[0].Subject.CommonName)
			if _, ok := s.allowedCNs[cn]; !ok {
				return false
			}
		}
	}
	// If bearer token is configured, enforce constant-time Bearer header match
	// (when BOTH mTLS and bearer are configured, BOTH are enforced).
	if s.bearerToken != "" {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			return false
		}
		presented := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(presented), []byte(s.bearerToken)) != 1 {
			return false
		}
	}
	return true
}

func (s *PeerServer) registerRoutes() {
	s.mux.HandleFunc("GET /federation/v1/inventory", s.handleInventory)
	s.mux.HandleFunc("POST /federation/v1/ops", s.handleOps)
	s.mux.HandleFunc("POST /federation/v1/frames", s.handleFramePreview)
	s.mux.HandleFunc("POST /federation/v1/live-sessions", s.handleLiveCreate)
	s.mux.HandleFunc("PATCH /federation/v1/live-sessions/{id}/mode", s.handleLiveMode)
	s.mux.HandleFunc("DELETE /federation/v1/live-sessions/{id}", s.handleLiveRevoke)
	s.mux.HandleFunc("GET /federation/v1/live-sessions/{id}/ws", s.handleLiveWS)
	s.mux.HandleFunc("GET /federation/v1/recordings", s.handleRecordingsList)
	s.mux.HandleFunc("POST /federation/v1/recordings", s.handleRecordingsStart)
	s.mux.HandleFunc("POST /federation/v1/recordings/{handle}/finalize", s.handleRecordingsFinalize)
	s.mux.HandleFunc("GET /federation/v1/recordings/{handle}/video", s.handleRecordingsVideo)
}

func (s *PeerServer) verifyDelegation(w http.ResponseWriter, r *http.Request, action string) (federation.DelegationClaims, bool) {
	if s.verifier == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return federation.DelegationClaims{}, false
	}
	raw := strings.TrimSpace(r.Header.Get(HeaderDelegation))
	claims, err := s.verifier.Verify(raw, action, s.sourceEpoch)
	if err != nil {
		if errors.Is(err, federation.ErrEpochMismatch) {
			writePeerError(w, http.StatusConflict, "epoch_mismatch")
		} else {
			writePeerError(w, http.StatusForbidden, "delegation_invalid")
		}
		return federation.DelegationClaims{}, false
	}
	return claims, true
}

func (s *PeerServer) handleInventory(w http.ResponseWriter, _ *http.Request) {
	// M04 + M06: Export overview, workspaces, standalone instances, runtimes,
	// catalog, and quarantined slots from ONE single read-locked Projection
	// snapshot to prevent cross-revision tearing.
	full := s.projection.ExportFullAtomicSnapshot()
	overview := full.Overview
	details := full.Workspaces
	instDetails := full.Instances
	qItems := full.Quarantined

	degraded := overview.Projection.Completeness != fleet.CompletenessComplete || overview.Projection.Freshness != fleet.FreshnessFresh
	if len(details) > federation.MaxWorkspacesPerPeer {
		details = details[:federation.MaxWorkspacesPerPeer]
		degraded = true
	}
	if len(instDetails) > federation.MaxInstancesPerPeer {
		instDetails = instDetails[:federation.MaxInstancesPerPeer]
		degraded = true
	}

	runtimes := make([]federation.PeerRuntimeSummary, 0, len(full.Runtimes))
	for _, rt := range full.Runtimes {
		prt := federation.PeerRuntimeSummary{
			RuntimeKind:      string(rt.RuntimeKind),
			IsolationProfile: rt.IsolationProfile,
			Healthy:          rt.Healthy,
			Version:          rt.Version,
			Capabilities:     append([]string(nil), rt.Capabilities...),
		}
		if rt.ObservedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, rt.ObservedAt); err == nil {
				prt.ObservedAt = t
			}
		}
		runtimes = append(runtimes, prt)
	}

	workspaces := make([]federation.PeerWorkspace, 0, len(details))
	for _, detail := range details {
		pw := federation.PeerWorkspace{
			WorkspaceHandle:   detail.ResourceRef,
			TenantHandle:      detail.TenantAlias,
			Generation:        detail.WorkspaceGeneration,
			State:             string(detail.State),
			RuntimeKind:       string(detail.RuntimeKind),
			IsolationProfile:  detail.IsolationProfile,
			EgressPolicyAlias: detail.EgressPolicyAlias,
			Quarantined:       detail.Quarantined,
			Slots:             make([]federation.PeerSlot, 0, len(detail.Slots)),
			Storage:           detail.Storage,
			Network:           detail.Network,
			ProjectedMount:    detail.ProjectedMount,
			FileSecurity:      detail.FileSecurity,
			ActiveExecJobs:    detail.ActiveExecJobs,
			RecentExecJobs:    exportPeerExecJobs(detail.RecentExecJobs),
			ActiveGrants:      detail.ActiveGrants,
			ActiveLiveConns:   detail.ActiveLiveConns,
			ActiveRecordings:  detail.ActiveRecordings,
		}
		if detail.CreatedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, detail.CreatedAt); err == nil {
				pw.CreatedAt = t
			}
		}
		if detail.UpdatedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, detail.UpdatedAt); err == nil {
				pw.UpdatedAt = t
			}
		}
		for _, sl := range detail.Slots {
			ps := federation.PeerSlot{
				SlotHandle:         sl.SlotRef,
				CapabilityID:       sl.CapabilityType,
				CapabilitySource:   string(sl.CapabilitySource),
				CapabilityVersion:  sl.CapabilityVersion,
				Category:           sl.Category,
				AdapterKind:        sl.AdapterKind,
				WorkspaceMountMode: sl.WorkspaceMountMode,
				SpecDigestShort:    sl.SpecDigestShort,
				SlotGeneration:     sl.SlotGeneration,
				AccessMode:         string(sl.AccessMode),
				State:              string(sl.State),
				WarmHit:            sl.WarmHit,
				MemoryLimitBytes:   sl.MemoryLimitBytes,
				NanoCPUs:           sl.NanoCPUs,
				PidsLimit:          sl.PidsLimit,
				IdleTTLSeconds:     sl.IdleTTLSeconds,
				MaxLifetimeSeconds: sl.MaxLifetimeSeconds,
				UptimeSeconds:      sl.UptimeSeconds,
				EgressPolicyAlias:  sl.EgressPolicyAlias,
				ErrorCategory:      string(sl.ErrorCategory),
				Pinned:             sl.Pinned,
				ActiveStream:       sl.ActiveStream,
				ProjectedMount:     sl.ProjectedMount,
				Resources:          sl.Resources,
				ActiveExecJobs:     sl.ActiveExecJobs,
				ActiveLiveConns:    sl.ActiveLiveConns,
				ActiveGatewayConns: sl.ActiveGatewayConns,
				ActiveRecordings:   sl.ActiveRecordings,
				ControlLease:       sl.ControlLease,
			}
			if sl.CreatedAt != "" {
				if t, err := time.Parse(time.RFC3339Nano, sl.CreatedAt); err == nil {
					ps.CreatedAt = t
				}
			}
			if sl.UpdatedAt != "" {
				if t, err := time.Parse(time.RFC3339Nano, sl.UpdatedAt); err == nil {
					ps.UpdatedAt = t
				}
			}
			if sl.IdleSeconds >= 0 {
				ps.LastActivity = s.clock().UTC().Add(-time.Duration(sl.IdleSeconds) * time.Second)
			} else {
				ps.LastActivityUnknown = true
			}
			pw.Slots = append(pw.Slots, ps)
		}
		workspaces = append(workspaces, pw)
	}

	instances := make([]federation.PeerInstance, 0, len(instDetails))
	for _, inst := range instDetails {
		pi := federation.PeerInstance{
			InstanceHandle:   inst.InstanceRef,
			RuntimeKind:      string(inst.RuntimeKind),
			IsolationProfile: inst.IsolationProfile,
			WorkloadType:     inst.WorkloadType,
			State:            string(inst.State),
			StorageBackend:   string(inst.StorageBackend),
			NetworkMode:      string(inst.NetworkMode),
			ProjectedMount:   inst.ProjectedMount,
			Resources:        inst.Resources,
			ActiveExecJobs:   inst.ActiveExecJobs,
			RecentExecJobs:   exportPeerExecJobs(inst.RecentExecJobs),
			FileSecurity:     inst.FileSecurity,
		}
		if inst.CreatedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, inst.CreatedAt); err == nil {
				pi.CreatedAt = t
			}
		}
		if inst.UpdatedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, inst.UpdatedAt); err == nil {
				pi.UpdatedAt = t
			}
		}
		instances = append(instances, pi)
	}

	quarantined := make([]federation.PeerQuarantined, 0, len(qItems))
	for _, qi := range qItems {
		quarantined = append(quarantined, federation.PeerQuarantined{
			SlotHandle:      qi.SlotRef,
			WorkspaceHandle: qi.WorkspaceRef,
			Running:         qi.Running,
			CapabilityID:    qi.CapabilityType,
			ObservedAt:      qi.ObservedAt,
		})
	}

	observedAt := s.clock().UTC()
	if overview.Projection.AsOf != "" {
		if t, err := time.Parse(time.RFC3339Nano, overview.Projection.AsOf); err == nil {
			observedAt = t
		}
	}

	var peerCatalog *federation.PeerCatalogSummary
	if full.Catalog != nil && full.Catalog.Available {
		pc := &federation.PeerCatalogSummary{
			Available:    true,
			Revision:     full.Catalog.Revision,
			BuiltinTotal: full.Catalog.BuiltinTotal,
			PluginTotal:  full.Catalog.PluginTotal,
			EnabledTotal: full.Catalog.EnabledTotal,
			Capabilities: full.Catalog.Capabilities,
		}
		if full.Catalog.LastReloadAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, full.Catalog.LastReloadAt); err == nil {
				pc.LastReloadAt = t
			}
		}
		peerCatalog = pc
	}

	payload := federation.InventoryPayload{
		ProtocolVersion: federation.ProtocolVersion,
		SourceEpoch:     s.sourceEpoch,
		ObservedAt:      observedAt,
		Degraded:        degraded,
		Runtimes:        runtimes,
		Workspaces:      workspaces,
		Instances:       instances,
		Quarantined:     quarantined,
		WarmPool: fleet.WarmPoolSnapshot{
			Available:       overview.WarmPool.Available,
			ReadyByProfile:  overview.WarmPool.ReadyByCapability,
			ClaimHits:       overview.WarmPool.ClaimHits,
			ColdFallbacks:   overview.WarmPool.ColdFallbacks,
			ExpiredRecycled: overview.WarmPool.ExpiredRecycled,
			CreateErrors:    overview.WarmPool.CreateErrors,
		},
		Catalog:      peerCatalog,
		Sessions:     overview.Sessions,
		ExecJobs:     overview.ExecJobs,
		FileSecurity: overview.FileSecurity,
		Snapshots:    overview.Snapshots,
	}
	if overview.Quota != nil {
		payload.Quota = *overview.Quota
	}
	if overview.Hibernation != nil {
		payload.Hibernation = *overview.Hibernation
	}
	if overview.Erasure != nil {
		payload.Erasure = *overview.Erasure
	}
	writePeerJSON(w, http.StatusOK, payload)
}

func exportPeerExecJobs(jobs []fleet.ExecJobSummary) []federation.PeerExecJobSummary {
	if len(jobs) == 0 {
		return nil
	}
	if len(jobs) > federation.MaxRecentJobsPerWS {
		jobs = jobs[:federation.MaxRecentJobsPerWS]
	}
	out := make([]federation.PeerExecJobSummary, 0, len(jobs))
	for _, j := range jobs {
		pj := federation.PeerExecJobSummary{
			JobHandle:      j.JobRef,
			SlotHandle:     j.SlotRef,
			CapabilityType: j.CapabilityType,
			State:          string(j.State),
			ExitCode:       j.ExitCode,
			OutputBytes:    j.OutputBytes,
		}
		if j.StartedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, j.StartedAt); err == nil {
				pj.StartedAt = t
			}
		}
		if j.FinishedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, j.FinishedAt); err == nil {
				ft := t
				pj.FinishedAt = &ft
			}
		}
		out = append(out, pj)
	}
	return out
}

func (s *PeerServer) handleOps(w http.ResponseWriter, r *http.Request) {
	if s.ops == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	var req federation.OpsActionRequest
	if !decodeStrictJSON(w, r, &req, federation.MaxControlBodyBytes) {
		return
	}
	claims, ok := s.verifyDelegation(w, r, req.Action)
	if !ok {
		return
	}
	if claims.WorkspaceHandle != req.WorkspaceHandle || claims.SlotHandle != req.SlotHandle ||
		claims.ExpectedWSGen != req.ExpectedWSGen || claims.ExpectedSlotGen != req.ExpectedSlotGen {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	if err := s.dedup.Claim(claims.Issuer, claims.OperationID); err != nil {
		writeMappedDomainError(w, err)
		return
	}
	defer s.dedup.Finish(claims.Issuer, claims.OperationID)

	var err error
	switch req.Action {
	case federation.ActionOpsRevokeWorkspace:
		err = s.ops.RevokeWorkspaceAccess(r.Context(), req.WorkspaceHandle, req.ExpectedWSGen)
	case federation.ActionOpsDestroyWS:
		err = s.ops.DestroyWorkspace(r.Context(), req.WorkspaceHandle, req.ExpectedWSGen)
	case federation.ActionOpsRevokeSlot:
		err = s.ops.RevokeSlotAccess(r.Context(), req.WorkspaceHandle, req.SlotHandle, req.ExpectedWSGen, req.ExpectedSlotGen)
	case federation.ActionOpsDetachSlot:
		err = s.ops.DetachSlot(r.Context(), req.WorkspaceHandle, req.SlotHandle, req.ExpectedWSGen, req.ExpectedSlotGen)
	default:
		writePeerError(w, http.StatusBadRequest, "invalid_action")
		return
	}
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	writePeerJSON(w, http.StatusOK, federation.OpsActionResponse{
		OperationID: claims.OperationID,
		Outcome:     "succeeded",
		CompletedAt: s.clock().UTC(),
	})
}

func (s *PeerServer) handleFramePreview(w http.ResponseWriter, r *http.Request) {
	if s.frames == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	var req federation.FramePreviewRequest
	if !decodeStrictJSON(w, r, &req, federation.MaxControlBodyBytes) {
		return
	}
	claims, ok := s.verifyDelegation(w, r, federation.ActionFramePreview)
	if !ok {
		return
	}
	if claims.WorkspaceHandle != req.WorkspaceHandle || claims.SlotHandle != req.SlotHandle ||
		claims.ExpectedWSGen != req.ExpectedWSGen || claims.ExpectedSlotGen != req.ExpectedSlotGen ||
		req.ExpectedWSGen == 0 || req.ExpectedSlotGen == 0 {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	// M16: Deduplicate frame capture delegations so a signed token cannot be replayed.
	if err := s.dedup.Claim(claims.Issuer, claims.OperationID); err != nil {
		writeMappedDomainError(w, err)
		return
	}
	defer s.dedup.Finish(claims.Issuer, claims.OperationID)

	// H11: Atomically verify source availability, freshness, AND exact workspace/slot
	// generations via ResolveSlotTarget BEFORE invoking FramePreviewer, and forward
	// expected generations into FramePreviewRequest for controller-side enforcement!
	bind, err := s.projection.ResolveSlotTarget(req.WorkspaceHandle, req.SlotHandle)
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	if bind.WorkspaceGen != req.ExpectedWSGen || bind.SlotGen != req.ExpectedSlotGen {
		writePeerError(w, http.StatusConflict, "generation_conflict")
		return
	}

	res, err := s.frames.CaptureSlotFrame(r.Context(), fleet.FramePreviewRequest{
		WorkspaceRef:         req.WorkspaceHandle,
		SlotRef:              req.SlotHandle,
		ExpectedWorkspaceGen: req.ExpectedWSGen,
		ExpectedSlotGen:      req.ExpectedSlotGen,
		Format:               req.Format,
		MaxWidth:             req.MaxWidth,
	})
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	if _, _, err := federation.ValidateFrameImage(res.ContentType, res.Data); err != nil {
		writePeerError(w, http.StatusServiceUnavailable, "invalid_frame")
		return
	}
	w.Header().Set("Content-Type", res.ContentType)
	if surf := federation.SanitizeFrameSurface(res.Surface); surf != "" {
		w.Header().Set("X-Fleet-Surface", surf)
	}
	if !res.CapturedAt.IsZero() {
		w.Header().Set("X-Fleet-Captured-At", res.CapturedAt.UTC().Format(time.RFC3339Nano))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Data)
}

func (s *PeerServer) handleLiveCreate(w http.ResponseWriter, r *http.Request) {
	if s.live == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	var req federation.LiveSessionCreateRequest
	if !decodeStrictJSON(w, r, &req, federation.MaxControlBodyBytes) {
		return
	}
	claims, ok := s.verifyDelegation(w, r, federation.ActionLiveIssue)
	if !ok {
		return
	}
	if claims.WorkspaceHandle != req.WorkspaceHandle || claims.SlotHandle != req.SlotHandle ||
		claims.ExpectedWSGen != req.ExpectedWSGen || claims.ExpectedSlotGen != req.ExpectedSlotGen ||
		claims.AccessMode != req.AccessMode {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	if req.AccessMode == fleet.AccessModeControl && !req.AllowControl {
		writePeerError(w, http.StatusForbidden, "control_not_allowed")
		return
	}
	if err := s.dedup.Claim(claims.Issuer, claims.OperationID); err != nil {
		writeMappedDomainError(w, err)
		return
	}
	defer s.dedup.Finish(claims.Issuer, claims.OperationID)

	leaseTTL := req.ControlLeaseTTLSeconds
	if leaseTTL <= 0 || leaseTTL > federation.MaxPeerControlLeaseSec {
		leaseTTL = federation.MaxPeerControlLeaseSec
	}
	ticketTTL := req.TicketTTLSeconds
	if ticketTTL <= 0 || ticketTTL > 60 {
		ticketTTL = 60
	}

	summary, err := s.live.IssueLiveSession(r.Context(), fleet.LiveSessionRequest{
		FleetSessionID:         s.fleetSessHint + ":" + claims.Issuer,
		WorkspaceRef:           req.WorkspaceHandle,
		SlotRef:                req.SlotHandle,
		ActorSubject:           claims.ActorSubject,
		ProtocolProfile:        req.ProtocolProfile,
		AccessMode:             req.AccessMode,
		AllowControl:           req.AllowControl,
		ExpectedWorkspaceGen:   req.ExpectedWSGen,
		ExpectedSlotGen:        req.ExpectedSlotGen,
		TicketTTLSeconds:       ticketTTL,
		ControlLeaseTTLSeconds: leaseTTL,
	})
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	peerToken := strings.TrimPrefix(summary.ConnectSubprotocol, "fleet-ticket.")
	if peerToken == "" || peerToken == summary.ConnectSubprotocol {
		writePeerError(w, http.StatusServiceUnavailable, "invalid_session_ticket")
		return
	}
	if summary.AccessMode == fleet.AccessModeControl {
		s.armControlLeaseTimer(s.fleetSessHint+":"+claims.Issuer, claims.ActorSubject, summary.SessionID, leaseTTL)
	}
	writePeerJSON(w, http.StatusOK, federation.LiveSessionCreateResponse{
		PeerSessionID:       summary.SessionID,
		ProtocolProfile:     summary.ProtocolProfile,
		AccessMode:          summary.AccessMode,
		SupportsDynamicMode: summary.SupportsDynamicMode,
		ControlFence:        summary.ControlFence,
		PeerConnectToken:    peerToken,
		ExpiresAt:           summary.ExpiresAt,
		IdleReclaimPaused:   summary.IdleReclaimPaused,
	})
}

func (s *PeerServer) handleLiveMode(w http.ResponseWriter, r *http.Request) {
	if s.live == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	sessionID := r.PathValue("id")
	if !isSafePathSegment(sessionID) {
		writePeerError(w, http.StatusNotFound, "live_session_not_found")
		return
	}
	var req federation.LiveModeUpdateRequest
	if !decodeStrictJSON(w, r, &req, federation.MaxControlBodyBytes) {
		return
	}
	claims, ok := s.verifyDelegation(w, r, federation.ActionLiveMode)
	if !ok {
		return
	}
	// H01: Bind live mode delegation strictly to exact PeerSessionID + non-empty
	// target handles + requested access mode. Elevation to "control" additionally
	// requires current projection WorkspaceGen/SlotGen to match; safety downgrade
	// to "view" is always permitted even if the slot rotated.
	if claims.PeerSessionID != sessionID ||
		claims.WorkspaceHandle == "" ||
		claims.SlotHandle == "" ||
		claims.AccessMode != req.AccessMode {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	if req.AccessMode == fleet.AccessModeControl && !req.AllowControl {
		writePeerError(w, http.StatusForbidden, "control_not_allowed")
		return
	}
	// M14: Enforce hard <= 60s control lease ceiling on PeerServer itself.
	leaseTTL := req.ControlLeaseTTLSeconds
	if leaseTTL > federation.MaxPeerControlLeaseSec {
		writePeerError(w, http.StatusBadRequest, "invalid_lease_ttl")
		return
	}
	if leaseTTL <= 0 {
		leaseTTL = federation.MaxPeerControlLeaseSec
	}
	fleetSessKey := s.fleetSessHint + ":" + claims.Issuer
	targetWS, targetSlot, found := s.live.ResolveLiveSessionTarget(fleetSessKey, claims.ActorSubject, sessionID)
	if !found {
		writePeerError(w, http.StatusNotFound, "live_session_not_found")
		return
	}
	if targetWS != claims.WorkspaceHandle || targetSlot != claims.SlotHandle {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	// H01: Verify workspace and slot generation fences on elevation to control.
	if req.AccessMode == fleet.AccessModeControl {
		bind, err := s.projection.ResolveSlotTarget(targetWS, targetSlot)
		if err != nil {
			writeMappedDomainError(w, err)
			return
		}
		if claims.ExpectedWSGen == 0 || claims.ExpectedSlotGen == 0 ||
			bind.WorkspaceGen != claims.ExpectedWSGen || bind.SlotGen != claims.ExpectedSlotGen {
			writePeerError(w, http.StatusConflict, "generation_conflict")
			return
		}
	}
	// H02: Deduplicate mode transitions so a signed takeover delegation can NEVER be replayed!
	if err := s.dedup.Claim(claims.Issuer, claims.OperationID); err != nil {
		writeMappedDomainError(w, err)
		return
	}
	defer s.dedup.Finish(claims.Issuer, claims.OperationID)

	// R3-02 / M14: Serialize mode update + lease timer arm/cancel per sessionID,
	// rejecting concurrent mode transitions while a revoke is in flight.
	st := s.getOrCreateLeaseState(sessionID)
	st.mu.Lock()
	if st.revoking {
		st.mu.Unlock()
		writePeerError(w, http.StatusConflict, "live_session_revoking")
		return
	}
	res, err := s.live.UpdateLiveSessionMode(r.Context(), fleetSessKey, claims.ActorSubject, sessionID, req.AccessMode, req.AllowControl, "")
	if err != nil {
		st.mu.Unlock()
		writeMappedDomainError(w, err)
		return
	}
	if res.AccessMode == fleet.AccessModeControl {
		s.armControlLeaseTimerLocked(st, fleetSessKey, claims.ActorSubject, sessionID, leaseTTL)
	} else {
		s.cancelControlLeaseTimerLocked(st, sessionID, false)
	}
	st.mu.Unlock()
	writePeerJSON(w, http.StatusOK, federation.LiveModeUpdateResponse{
		AccessMode:   res.AccessMode,
		ControlFence: res.ControlFence,
	})
}

func (s *PeerServer) handleLiveRevoke(w http.ResponseWriter, r *http.Request) {
	if s.live == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	sessionID := r.PathValue("id")
	if !isSafePathSegment(sessionID) {
		writePeerError(w, http.StatusNotFound, "live_session_not_found")
		return
	}
	claims, ok := s.verifyDelegation(w, r, federation.ActionLiveRevoke)
	if !ok {
		return
	}
	// H01 + H02: Bind revoke delegation strictly to exact PeerSessionID AND
	// non-empty WorkspaceHandle + SlotHandle (projection generation is
	// intentionally NOT required to still match so revoking a session on a
	// rotated/destroyed slot always succeeds).
	if claims.PeerSessionID != sessionID || claims.WorkspaceHandle == "" || claims.SlotHandle == "" {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	fleetSessKey := s.fleetSessHint + ":" + claims.Issuer
	targetWS, targetSlot, found := s.live.ResolveLiveSessionTarget(fleetSessKey, claims.ActorSubject, sessionID)
	if !found {
		// H01: Fail closed when target session does not exist or belongs to another
		// actor — never mutate lease timers or invoke controller revoke blindly!
		writePeerError(w, http.StatusNotFound, "live_session_not_found")
		return
	}
	if targetWS != claims.WorkspaceHandle || targetSlot != claims.SlotHandle {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	if err := s.dedup.Claim(claims.Issuer, claims.OperationID); err != nil {
		writeMappedDomainError(w, err)
		return
	}
	defer s.dedup.Finish(claims.Issuer, claims.OperationID)

	// R3-02 / M14: Keep the single sessionLeaseState in s.leaseStates AND keep
	// its hard-deadline lease timer actively running while RevokeLiveSession
	// executes WITHOUT holding st.mu across the controller call!
	// - Concurrent handleLiveMode sees st.revoking==true and fails closed 409.
	// - Even if the underlying controller ignores context cancellation and
	//   blocks past prevDeadline, runControlLeaseExpiry still acquires st.mu
	//   independently right at prevDeadline and enforces safety downgrade to view!
	// - If revoke succeeds (or session is gone), st is cleaned up and deleted;
	//   if revoke fails transiently, st.timer remains bound strictly to the
	//   original absolute prevDeadline (or immediately downgrades if elapsed).
	st := s.getOrCreateLeaseState(sessionID)
	st.mu.Lock()
	if st.revoking {
		st.mu.Unlock()
		writePeerError(w, http.StatusConflict, "live_session_revoking")
		return
	}
	st.revoking = true
	hadControlLease := st.timer != nil
	prevDeadline := st.leaseDeadline
	prevFleetKey := st.fleetSessKey
	prevActor := st.actorSubject
	revokeCtx := r.Context()
	var revokeCancel context.CancelFunc
	if hadControlLease && !prevDeadline.IsZero() {
		rem := prevDeadline.Sub(s.clock().UTC())
		if rem <= 0 {
			// Original hard deadline already elapsed before revoke started:
			// downgrade immediately under st.mu before invoking revoke!
			s.armControlLeaseTimerUntilLocked(st, prevFleetKey, prevActor, sessionID, prevDeadline)
		} else {
			revokeCtx, revokeCancel = context.WithTimeout(r.Context(), rem)
		}
	}
	st.mu.Unlock()

	err := s.live.RevokeLiveSession(revokeCtx, fleetSessKey, claims.ActorSubject, sessionID)
	hitHardLeaseTimeout := revokeCancel != nil && errors.Is(revokeCtx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil
	if revokeCancel != nil {
		revokeCancel()
	}

	st.mu.Lock()
	st.revoking = false
	if err == nil || errors.Is(err, fleet.ErrLiveSessionNotFound) {
		s.cancelControlLeaseTimerLocked(st, sessionID, true)
	} else if hadControlLease {
		// If the original timer is still armed, leave it untouched (preserving
		// exact remaining time); if deadline elapsed or hit timeout without the
		// timer firing yet, enforce immediate safety downgrade now.
		if hitHardLeaseTimeout || (!prevDeadline.IsZero() && !prevDeadline.After(s.clock().UTC())) {
			if st.timer != nil {
				s.armControlLeaseTimerUntilLocked(st, prevFleetKey, prevActor, sessionID, s.clock().UTC().Add(-time.Second))
			}
		}
	}
	st.mu.Unlock()
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *PeerServer) handleLiveWS(w http.ResponseWriter, r *http.Request) {
	if s.live == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	sessionID := r.PathValue("id")
	if !isSafePathSegment(sessionID) {
		writePeerError(w, http.StatusNotFound, "live_session_not_found")
		return
	}
	claims, ok := s.verifyDelegation(w, r, federation.ActionLiveConnect)
	if !ok {
		return
	}
	// H01 + M16: Bind WS connect delegation strictly to PeerSessionID + target handles + generations + atomic dedup.
	if claims.PeerSessionID != sessionID {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	fleetSessKey := s.fleetSessHint + ":" + claims.Issuer
	targetWS, targetSlot, found := s.live.ResolveLiveSessionTarget(fleetSessKey, claims.ActorSubject, sessionID)
	if !found {
		writePeerError(w, http.StatusNotFound, "live_session_not_found")
		return
	}
	if targetWS != claims.WorkspaceHandle || targetSlot != claims.SlotHandle {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	bind, err := s.projection.ResolveSlotTarget(targetWS, targetSlot)
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	if claims.ExpectedWSGen == 0 || claims.ExpectedSlotGen == 0 ||
		bind.WorkspaceGen != claims.ExpectedWSGen || bind.SlotGen != claims.ExpectedSlotGen {
		writePeerError(w, http.StatusConflict, "generation_conflict")
		return
	}
	if err := s.dedup.Claim(claims.Issuer, claims.OperationID); err != nil {
		writeMappedDomainError(w, err)
		return
	}
	defer s.dedup.Finish(claims.Issuer, claims.OperationID)

	// Translate fleet-peer-ticket.<tok> -> fleet-ticket.<tok> for local LiveController.
	rewritten := r.Clone(r.Context())
	var translated []string
	for _, h := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(h, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, peerTicketSubprotoPrefix) {
				translated = append(translated, "fleet-ticket."+strings.TrimPrefix(p, peerTicketSubprotoPrefix))
			} else if p != "" {
				translated = append(translated, p)
			}
		}
	}
	rewritten.Header = r.Header.Clone()
	rewritten.Header.Set("Sec-WebSocket-Protocol", strings.Join(translated, ", "))

	if err := s.live.ServeLiveWebSocket(w, rewritten, fleetSessKey, claims.ActorSubject, sessionID); err != nil {
		writeMappedDomainError(w, err)
	}
}

func (s *PeerServer) handleRecordingsList(w http.ResponseWriter, r *http.Request) {
	if s.recordings == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	wsHandle := strings.TrimSpace(r.URL.Query().Get("workspace_handle"))
	slotHandle := strings.TrimSpace(r.URL.Query().Get("slot_handle"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	claims, ok := s.verifyDelegation(w, r, federation.ActionRecordingList)
	if !ok {
		return
	}
	if claims.WorkspaceHandle != wsHandle || claims.SlotHandle != slotHandle {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	// M16: Deduplicate recording list delegations.
	if err := s.dedup.Claim(claims.Issuer, claims.OperationID); err != nil {
		writeMappedDomainError(w, err)
		return
	}
	defer s.dedup.Finish(claims.Issuer, claims.OperationID)

	res, err := s.recordings.ListSlotRecordings(r.Context(), wsHandle, slotHandle, limit)
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	items := make([]federation.PeerRecordingItem, 0, len(res.Items))
	for _, it := range res.Items {
		items = append(items, toPeerRecordingItem(it))
	}
	writePeerJSON(w, http.StatusOK, federation.RecordingListResponse{Items: items})
}

func (s *PeerServer) handleRecordingsStart(w http.ResponseWriter, r *http.Request) {
	if s.recordings == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	var req federation.RecordingStartRequest
	if !decodeStrictJSON(w, r, &req, federation.MaxControlBodyBytes) {
		return
	}
	claims, ok := s.verifyDelegation(w, r, federation.ActionRecordingStart)
	if !ok {
		return
	}
	if claims.WorkspaceHandle != req.WorkspaceHandle || claims.SlotHandle != req.SlotHandle ||
		claims.ExpectedWSGen != req.ExpectedWSGen || claims.ExpectedSlotGen != req.ExpectedSlotGen {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	if err := s.dedup.Claim(claims.Issuer, claims.OperationID); err != nil {
		writeMappedDomainError(w, err)
		return
	}
	defer s.dedup.Finish(claims.Issuer, claims.OperationID)

	rec, err := s.recordings.StartSlotRecording(r.Context(), req.WorkspaceHandle, req.SlotHandle, req.ExpectedWSGen, req.ExpectedSlotGen)
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	writePeerJSON(w, http.StatusOK, toPeerRecordingItem(rec))
}

func (s *PeerServer) handleRecordingsFinalize(w http.ResponseWriter, r *http.Request) {
	if s.recordings == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	handle := r.PathValue("handle")
	if !isSafePathSegment(handle) {
		writePeerError(w, http.StatusNotFound, "not_found")
		return
	}
	var body struct {
		WorkspaceHandle  string `json:"workspace_handle,omitempty"`
		SlotHandle       string `json:"slot_handle,omitempty"`
		RecordingVersion string `json:"recording_version,omitempty"`
	}
	if !decodeStrictJSON(w, r, &body, federation.MaxControlBodyBytes) {
		return
	}
	claims, ok := s.verifyDelegation(w, r, federation.ActionRecordingFinalize)
	if !ok {
		return
	}
	// H04: Bind finalize request strictly to signed RecordingHandle, WorkspaceHandle,
	// SlotHandle, and non-empty RecordingVersion!
	if claims.RecordingHandle != handle ||
		strings.TrimSpace(claims.RecordingVersion) == "" ||
		claims.RecordingVersion != body.RecordingVersion ||
		claims.WorkspaceHandle != body.WorkspaceHandle ||
		claims.SlotHandle != body.SlotHandle {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}
	if err := s.dedup.Claim(claims.Issuer, claims.OperationID); err != nil {
		writeMappedDomainError(w, err)
		return
	}
	defer s.dedup.Finish(claims.Issuer, claims.OperationID)

	// H04: Strictly require atomic storage-level version-checked finalization
	// via fleet.VersionedRecordingFinalizer (fail-closed; no non-atomic fallback).
	versioned, ok := s.recordings.(fleet.VersionedRecordingFinalizer)
	if !ok {
		writePeerError(w, http.StatusNotImplemented, "versioned_finalize_unsupported")
		return
	}
	rec, async, err := versioned.FinalizeRecordingIfVersion(r.Context(), handle, claims.RecordingVersion)
	if errors.Is(err, fleet.ErrGenerationConflict) {
		writePeerError(w, http.StatusPreconditionFailed, "recording_version_changed")
		return
	}
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	writePeerJSON(w, http.StatusOK, federation.RecordingFinalizeResponse{
		Recording:     toPeerRecordingItem(rec),
		AcceptedAsync: async,
	})
}

func (s *PeerServer) handleRecordingsVideo(w http.ResponseWriter, r *http.Request) {
	if s.recordings == nil {
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
		return
	}
	handle := r.PathValue("handle")
	if !isSafePathSegment(handle) {
		writePeerError(w, http.StatusNotFound, "not_found")
		return
	}
	claims, ok := s.verifyDelegation(w, r, federation.ActionRecordingPlay)
	if !ok {
		return
	}
	// H04: Require exact RecordingHandle and non-empty signed RecordingVersion!
	// N04: Idempotent read-only Range GETs intentionally bypass the mutating
	// OperationDeduplicator so long playback streams can NEVER starve emergency ops or live.revoke!
	if claims.RecordingHandle != handle || strings.TrimSpace(claims.RecordingVersion) == "" {
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
		return
	}

	stream, err := s.recordings.OpenRecordingVideo(r.Context(), handle)
	if err != nil {
		writeMappedDomainError(w, err)
		return
	}
	if stream.Close != nil {
		defer stream.Close()
	}

	// M08: Strictly require underlying controller to report ContentType == "video/webm".
	if stream.ContentType != "video/webm" {
		writePeerError(w, http.StatusServiceUnavailable, "invalid_recording_media")
		return
	}

	etag := streamVersionETag(stream.SizeBytes, stream.ModTime)
	wantETag := formatETag(claims.RecordingVersion)
	// H04: Enforce signed claims.RecordingVersion against actual stream ETag ALWAYS,
	// and also verify If-Match when supplied!
	if etag != wantETag {
		writePeerError(w, http.StatusPreconditionFailed, "recording_version_changed")
		return
	}
	if ifMatch := strings.TrimSpace(r.Header.Get("If-Match")); ifMatch != "" && ifMatch != etag {
		writePeerError(w, http.StatusPreconditionFailed, "recording_version_changed")
		return
	}
	w.Header().Set("Content-Type", "video/webm")
	w.Header().Set("ETag", etag)
	w.Header().Set("Accept-Ranges", "bytes")
	http.ServeContent(w, r, handle+".webm", stream.ModTime, stream.Reader)
}

func toPeerRecordingItem(rec fleet.RecordingSummary) federation.PeerRecordingItem {
	return federation.PeerRecordingItem{
		RecordingHandle:  rec.RecordingRef,
		RecordingVersion: fleet.SummaryRecordingVersion(rec),
		State:            federation.SanitizeRecordingState(rec.State),
		Width:            rec.Width,
		Height:           rec.Height,
		FPS:              rec.FPS,
		DurationMS:       rec.DurationMS,
		BytesTotal:       rec.BytesTotal,
		Playable:         rec.Playable,
		ContentType:      "video/webm",
		CreatedAt:        rec.CreatedAt,
		FinalizedAt:      rec.FinalizedAt,
	}
}

func streamVersionRaw(sizeBytes int64, modTime time.Time) string {
	return fleet.RecordingVersion(sizeBytes, modTime)
}

func streamVersionETag(sizeBytes int64, modTime time.Time) string {
	return "\"" + streamVersionRaw(sizeBytes, modTime) + "\""
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, out any, maxBytes int64) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		writePeerError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		writePeerError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		writePeerError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}

func writeMappedDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, federation.ErrDuplicateOperation):
		writePeerError(w, http.StatusConflict, "duplicate_operation")
	case errors.Is(err, federation.ErrEpochMismatch):
		writePeerError(w, http.StatusConflict, "epoch_mismatch")
	case errors.Is(err, federation.ErrDelegationInvalid):
		writePeerError(w, http.StatusForbidden, "delegation_invalid")
	case errors.Is(err, fleet.ErrGenerationConflict):
		writePeerError(w, http.StatusConflict, "generation_conflict")
	case errors.Is(err, fleet.ErrLiveSessionNotFound):
		writePeerError(w, http.StatusNotFound, "live_session_not_found")
	case errors.Is(err, fleet.ErrNotFound):
		writePeerError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, fleet.ErrForbiddenAction):
		writePeerError(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, fleet.ErrTicketInvalid):
		writePeerError(w, http.StatusBadRequest, "ticket_invalid")
	case errors.Is(err, fleet.ErrRateLimited):
		writePeerError(w, http.StatusTooManyRequests, "rate_limited")
	case errors.Is(err, fleet.ErrCapabilityDisabled):
		writePeerError(w, http.StatusNotImplemented, "capability_disabled")
	case errors.Is(err, fleet.ErrUnsupportedSlot):
		writePeerError(w, http.StatusNotImplemented, "unsupported_slot")
	case errors.Is(err, fleet.ErrUnavailable):
		writePeerError(w, http.StatusServiceUnavailable, "unavailable")
	default:
		writePeerError(w, http.StatusServiceUnavailable, "peer_error")
	}
}

func writePeerJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writePeerError(w http.ResponseWriter, status int, code string) {
	writePeerJSON(w, status, peerErrorEnvelope{Error: code})
}
