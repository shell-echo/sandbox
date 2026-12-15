package repository

import (
	"fmt"
	"reflect"
	"sort"
	"time"

	"github.com/shell-echo/sandbox/provider/session"
)

const (
	legacySnapshotVersion     = 1
	allocationSnapshotVersion = 2
	snapshotVersion           = 3
)

// State is the adapter-independent mutable snapshot. Adapters must hold their
// own lock while calling its methods.
type State struct {
	Sessions         map[string]session.Record
	Closes           map[string]session.CloseRecord
	Idempotency      map[string]IdempotencyRecord
	CloseIdempotency map[string]IdempotencyRecord
	Authorities      map[string]session.SandboxAuthority
}

type IdempotencyRecord struct {
	Scope         string `json:"scope"`
	Key           string `json:"key"`
	RequestDigest string `json:"request_digest"`
	OperationID   string `json:"operation_id"`
}

type PersistedState struct {
	Version          int                        `json:"version"`
	Sessions         []session.Record           `json:"sessions"`
	Closes           []session.CloseRecord      `json:"closes,omitempty"`
	Idempotency      []IdempotencyRecord        `json:"idempotency"`
	CloseIdempotency []IdempotencyRecord        `json:"close_idempotency,omitempty"`
	Authorities      []session.SandboxAuthority `json:"authorities"`
}

func NewState() State {
	return State{
		Sessions:         make(map[string]session.Record),
		Closes:           make(map[string]session.CloseRecord),
		Idempotency:      make(map[string]IdempotencyRecord),
		CloseIdempotency: make(map[string]IdempotencyRecord),
		Authorities:      make(map[string]session.SandboxAuthority),
	}
}

func (s *State) ensureMaps() {
	if s.Sessions == nil {
		s.Sessions = make(map[string]session.Record)
	}
	if s.Closes == nil {
		s.Closes = make(map[string]session.CloseRecord)
	}
	if s.Idempotency == nil {
		s.Idempotency = make(map[string]IdempotencyRecord)
	}
	if s.CloseIdempotency == nil {
		s.CloseIdempotency = make(map[string]IdempotencyRecord)
	}
	if s.Authorities == nil {
		s.Authorities = make(map[string]session.SandboxAuthority)
	}
}

func (s *State) PutSandboxAuthority(authority session.SandboxAuthority) error {
	s.ensureMaps()
	if err := authority.Validate(); err != nil {
		return err
	}
	if existing, ok := s.Authorities[authority.SandboxID]; ok {
		if existing == authority {
			return nil
		}
		return ErrAuthorityConflict
	}
	s.Authorities[authority.SandboxID] = authority.Clone()
	return nil
}

// ReplaceSandboxAuthority updates a trusted observation with compare-and-set
// generation and fencing checks. The incoming generation may stay the same
// for a readiness or lease observation, or advance by one for a new state
// generation. A higher fencing token advances the high-water mark.
func (s *State) ReplaceSandboxAuthority(authority session.SandboxAuthority, expectedGeneration, fencingToken int64) error {
	s.ensureMaps()
	if err := authority.Validate(); err != nil {
		return err
	}
	current, ok := s.Authorities[authority.SandboxID]
	if !ok {
		return fmt.Errorf("%w: sandbox authority %s", ErrNotFound, authority.SandboxID)
	}
	if current.Generation != expectedGeneration || authority.Generation < current.Generation || authority.Generation > current.Generation+1 {
		return session.ErrGenerationConflict
	}
	if fencingToken != current.FencingToken {
		return session.ErrStaleFencingToken
	}
	if authority.FencingToken < current.FencingToken {
		return session.ErrStaleFencingToken
	}
	if authority.ProviderRevisionID != current.ProviderRevisionID {
		return session.ErrProviderRevisionConflict
	}
	s.Authorities[authority.SandboxID] = authority.Clone()
	return nil
}

func (s *State) GetSandboxAuthority(sandboxID string) (session.SandboxAuthority, error) {
	s.ensureMaps()
	authority, ok := s.Authorities[sandboxID]
	if !ok {
		return session.SandboxAuthority{}, fmt.Errorf("%w: sandbox authority %s", ErrNotFound, sandboxID)
	}
	return authority.Clone(), nil
}

// SynchronizeSandboxAuthority upserts a trusted lifecycle projection while
// preserving monotonic generation and session-local fencing high-water marks.
// It is atomic only with respect to this session repository.
func (s *State) SynchronizeSandboxAuthority(authority session.SandboxAuthority) error {
	s.ensureMaps()
	if err := authority.Validate(); err != nil {
		return err
	}
	current, ok := s.Authorities[authority.SandboxID]
	if !ok {
		s.Authorities[authority.SandboxID] = authority.Clone()
		return nil
	}
	if current.ProviderRevisionID != authority.ProviderRevisionID {
		return session.ErrProviderRevisionConflict
	}
	if current.CapabilityProfileID != authority.CapabilityProfileID {
		return session.ErrCapabilityUnsupported
	}
	if authority.Generation < current.Generation {
		return session.ErrGenerationConflict
	}
	if authority.FencingToken < current.FencingToken {
		return session.ErrStaleFencingToken
	}
	s.Authorities[authority.SandboxID] = authority.Clone()
	return nil
}

func (s *State) ReserveOpenAt(request session.OpenRequest, acceptedAt time.Time) (session.Reservation, error) {
	s.ensureMaps()
	acceptedAt = acceptedAt.UTC()
	if acceptedAt.IsZero() {
		return session.Reservation{}, fmt.Errorf("%w: acceptance time", session.ErrInvalidRequest)
	}
	if err := request.Validate(acceptedAt); err != nil {
		return session.Reservation{}, err
	}
	authority, err := s.GetSandboxAuthority(request.SandboxID)
	if err != nil {
		return session.Reservation{}, err
	}
	if err := checkAuthority(authority, request, acceptedAt); err != nil {
		return session.Reservation{}, err
	}
	scope := idempotencyScope(request)
	if _, exists := s.CloseIdempotency[scope]; exists {
		return session.Reservation{}, ErrIdempotencyConflict
	}
	if existing, ok := s.Idempotency[scope]; ok {
		if existing.RequestDigest != request.RequestDigest {
			return session.Reservation{}, ErrIdempotencyConflict
		}
		record, ok := s.Sessions[existing.OperationID]
		if !ok {
			return session.Reservation{}, fmt.Errorf("%w: idempotency references missing operation", ErrCorrupt)
		}
		if !sameOpenRequest(record.Request, request) {
			return session.Reservation{}, ErrConflict
		}
		return session.Reservation{Record: record.Clone(), Replayed: true}, nil
	}
	if _, exists := s.Sessions[request.OperationID]; exists {
		return session.Reservation{}, ErrAlreadyExists
	}
	if _, exists := s.Closes[request.OperationID]; exists {
		return session.Reservation{}, ErrAlreadyExists
	}
	record, err := session.NewRecord(request, acceptedAt)
	if err != nil {
		return session.Reservation{}, err
	}
	s.Sessions[request.OperationID] = record.Clone()
	s.Idempotency[scope] = IdempotencyRecord{
		Scope: scope, Key: request.IdempotencyKey, RequestDigest: request.RequestDigest, OperationID: request.OperationID,
	}
	return session.Reservation{Record: record.Clone()}, nil
}

func (s *State) GetOpen(operationID string) (session.Record, error) {
	return s.GetOpenAt(operationID, nowUTC())
}

func (s *State) GetOpenAt(operationID string, now time.Time) (session.Record, error) {
	s.ensureMaps()
	record, ok := s.Sessions[operationID]
	if !ok {
		return session.Record{}, fmt.Errorf("%w: operation %s", ErrNotFound, operationID)
	}
	if err := record.Validate(); err != nil {
		return session.Record{}, fmt.Errorf("%w: persisted operation: %v", ErrCorrupt, err)
	}
	if now.IsZero() {
		return session.Record{}, fmt.Errorf("%w: current time", session.ErrInvalidRecord)
	}
	if record.Status == session.StatusSucceeded && !now.Before(record.Request.ExpiresAt) {
		return session.Record{}, ErrExpired
	}
	return record.Clone(), nil
}

func (s *State) ListOpen() []session.Record {
	s.ensureMaps()
	operationIDs := make([]string, 0, len(s.Sessions))
	for operationID := range s.Sessions {
		operationIDs = append(operationIDs, operationID)
	}
	sort.Strings(operationIDs)
	result := make([]session.Record, 0, len(operationIDs))
	for _, operationID := range operationIDs {
		result = append(result, s.Sessions[operationID].Clone())
	}
	return result
}

func (s *State) AttachAllocation(receipt session.AllocationReceipt) (session.Reservation, error) {
	s.ensureMaps()
	if err := receipt.Validate(); err != nil {
		return session.Reservation{}, err
	}
	current, ok := s.Sessions[receipt.OperationID]
	if !ok {
		return session.Reservation{}, fmt.Errorf("%w: operation %s", ErrNotFound, receipt.OperationID)
	}
	for operationID, record := range s.Sessions {
		if operationID != receipt.OperationID && record.Allocation != nil && record.Allocation.Receipt.Reference == receipt.Reference {
			return session.Reservation{}, session.ErrAllocationConflict
		}
	}
	if current.Allocation == nil {
		authority, err := s.GetSandboxAuthority(current.Request.SandboxID)
		if err != nil {
			return session.Reservation{}, err
		}
		if err := checkAuthority(authority, current.Request, receipt.AllocatedAt); err != nil {
			return session.Reservation{}, err
		}
	}
	updated, err := session.AttachAllocation(current, receipt)
	if err != nil {
		return session.Reservation{}, err
	}
	replayed := current.Allocation != nil
	s.Sessions[receipt.OperationID] = updated.Clone()
	return session.Reservation{Record: updated.Clone(), Replayed: replayed}, nil
}

func (s *State) ObserveAllocation(operationID string, observation session.AllocationEvidence) (session.Record, error) {
	s.ensureMaps()
	current, ok := s.Sessions[operationID]
	if !ok {
		return session.Record{}, fmt.Errorf("%w: operation %s", ErrNotFound, operationID)
	}
	updated, err := session.ObserveAllocation(current, observation)
	if err != nil {
		return session.Record{}, err
	}
	s.Sessions[operationID] = updated.Clone()
	return updated.Clone(), nil
}

func (s *State) UpdateOpenAt(record session.Record, expectedStatus session.Status, now time.Time) error {
	s.ensureMaps()
	if now.IsZero() {
		return fmt.Errorf("%w: current time", session.ErrInvalidRecord)
	}
	current, ok := s.Sessions[record.Request.OperationID]
	if !ok {
		return fmt.Errorf("%w: operation %s", ErrNotFound, record.Request.OperationID)
	}
	if current.Status != expectedStatus {
		return ErrConflict
	}
	if !sameOpenRequest(current.Request, record.Request) || !sameTime(current.AcceptedAt, record.AcceptedAt) {
		return ErrConflict
	}
	if !reflect.DeepEqual(current.Allocation, record.Allocation) || current.Status == session.StatusAccepted && record.Status == session.StatusRunning {
		return ErrConflict
	}
	if record.Status == session.StatusSucceeded && current.Allocation == nil {
		return session.ErrInvalidAllocation
	}
	if err := record.Validate(); err != nil {
		return err
	}
	var evidence *session.EndpointEvidence
	if record.Handoff != nil {
		evidence = &session.EndpointEvidence{
			InternalEndpointReference: record.Handoff.InternalEndpointReference,
			ConnectionGeneration:      record.Handoff.ConnectionGeneration,
		}
	}
	updated, err := session.Transition(current, record.Status, record.ObservedAt, evidence)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(updated, record) {
		return ErrConflict
	}
	if record.Status == session.StatusSucceeded && current.Status != session.StatusSucceeded {
		authority, err := s.GetSandboxAuthority(record.Request.SandboxID)
		if err != nil {
			return err
		}
		if err := checkAuthority(authority, record.Request, now); err != nil {
			return err
		}
	}
	s.Sessions[record.Request.OperationID] = record.Clone()
	return nil
}

func (s *State) ReserveCloseAt(request session.CloseRequest, acceptedAt time.Time) (session.CloseReservation, error) {
	s.ensureMaps()
	acceptedAt = acceptedAt.UTC()
	if err := request.Validate(acceptedAt); err != nil {
		return session.CloseReservation{}, err
	}
	authority, err := s.GetSandboxAuthority(request.SandboxID)
	if err != nil {
		return session.CloseReservation{}, err
	}
	if err := checkCloseAuthority(authority, request); err != nil {
		return session.CloseReservation{}, err
	}
	scope := closeIdempotencyScope(request)
	if _, exists := s.Idempotency[scope]; exists {
		return session.CloseReservation{}, ErrIdempotencyConflict
	}
	if existing, ok := s.CloseIdempotency[scope]; ok {
		if existing.RequestDigest != request.RequestDigest || existing.OperationID != request.OperationID {
			return session.CloseReservation{}, ErrIdempotencyConflict
		}
		record, ok := s.Closes[existing.OperationID]
		if !ok {
			return session.CloseReservation{}, fmt.Errorf("%w: close idempotency references missing operation", ErrCorrupt)
		}
		if !sameCloseRequest(record.Request, request) {
			return session.CloseReservation{}, ErrConflict
		}
		return session.CloseReservation{Record: record.Clone(), Replayed: true}, nil
	}
	if _, exists := s.Sessions[request.OperationID]; exists {
		return session.CloseReservation{}, ErrAlreadyExists
	}
	if _, exists := s.Closes[request.OperationID]; exists {
		return session.CloseReservation{}, ErrAlreadyExists
	}
	var source *session.Record
	for _, candidate := range s.Sessions {
		if candidate.Request.SandboxID == request.SandboxID && candidate.Request.RuntimeSessionID == request.RuntimeSessionID {
			if source != nil {
				return session.CloseReservation{}, ErrConflict
			}
			copy := candidate.Clone()
			source = &copy
		}
	}
	if source == nil {
		return session.CloseReservation{}, fmt.Errorf("%w: runtime session %s", ErrNotFound, request.RuntimeSessionID)
	}
	record, err := session.NewCloseRecord(request, *source, acceptedAt)
	if err != nil {
		return session.CloseReservation{}, err
	}
	s.Closes[request.OperationID] = record.Clone()
	s.CloseIdempotency[scope] = IdempotencyRecord{Scope: scope, Key: request.IdempotencyKey, RequestDigest: request.RequestDigest, OperationID: request.OperationID}
	return session.CloseReservation{Record: record.Clone()}, nil
}

func (s *State) GetClose(operationID string) (session.CloseRecord, error) {
	s.ensureMaps()
	record, ok := s.Closes[operationID]
	if !ok {
		return session.CloseRecord{}, fmt.Errorf("%w: close operation %s", ErrNotFound, operationID)
	}
	if err := record.Validate(); err != nil {
		return session.CloseRecord{}, fmt.Errorf("%w: persisted close operation: %v", ErrCorrupt, err)
	}
	return record.Clone(), nil
}

func (s *State) ListClose() []session.CloseRecord {
	s.ensureMaps()
	operationIDs := make([]string, 0, len(s.Closes))
	for operationID := range s.Closes {
		operationIDs = append(operationIDs, operationID)
	}
	sort.Strings(operationIDs)
	result := make([]session.CloseRecord, 0, len(operationIDs))
	for _, operationID := range operationIDs {
		result = append(result, s.Closes[operationID].Clone())
	}
	return result
}

func (s *State) UpdateCloseAt(record session.CloseRecord, expectedStatus session.Status) error {
	s.ensureMaps()
	current, ok := s.Closes[record.Request.OperationID]
	if !ok {
		return fmt.Errorf("%w: close operation %s", ErrNotFound, record.Request.OperationID)
	}
	if current.Status != expectedStatus || !sameCloseRequest(current.Request, record.Request) ||
		current.SourceOpenOperationID != record.SourceOpenOperationID || current.Receipt != record.Receipt ||
		!current.AcceptedAt.Equal(record.AcceptedAt) {
		return ErrConflict
	}
	updated, err := session.TransitionClose(current, record.Status, record.ObservedAt)
	if err != nil {
		return err
	}
	if updated != record {
		return ErrConflict
	}
	s.Closes[record.Request.OperationID] = record.Clone()
	return nil
}

func checkAuthority(authority session.SandboxAuthority, request session.OpenRequest, now time.Time) error {
	if err := authority.Validate(); err != nil {
		return fmt.Errorf("%w: authority: %v", ErrCorrupt, err)
	}
	if authority.ProviderRevisionID != request.ProviderRevisionID {
		return session.ErrProviderRevisionConflict
	}
	if !authority.Ready {
		return session.ErrSandboxNotReady
	}
	if authority.Generation != request.ExpectedGeneration {
		return session.ErrGenerationConflict
	}
	if !authority.LeaseExpiresAt.After(now) || request.ExpiresAt.After(authority.LeaseExpiresAt) {
		return session.ErrLeaseExpired
	}
	if authority.FencingToken != request.FencingToken {
		return session.ErrStaleFencingToken
	}
	if authority.CapabilityProfileID != request.CapabilityProfileID {
		return session.ErrCapabilityUnsupported
	}
	return nil
}

func checkCloseAuthority(authority session.SandboxAuthority, request session.CloseRequest) error {
	if err := authority.Validate(); err != nil {
		return fmt.Errorf("%w: authority: %v", ErrCorrupt, err)
	}
	if authority.ProviderRevisionID != request.ProviderRevisionID {
		return session.ErrProviderRevisionConflict
	}
	if authority.Generation != request.ExpectedGeneration {
		return session.ErrGenerationConflict
	}
	if authority.FencingToken != request.FencingToken {
		return session.ErrStaleFencingToken
	}
	return nil
}

func idempotencyScope(request session.OpenRequest) string {
	return request.SandboxID + "\x00" + request.ProviderRevisionID + "\x00" + request.IdempotencyKey
}

func closeIdempotencyScope(request session.CloseRequest) string {
	return request.SandboxID + "\x00" + request.ProviderRevisionID + "\x00" + request.IdempotencyKey
}

func sameCloseRequest(left, right session.CloseRequest) bool {
	return left.SandboxID == right.SandboxID && left.ProviderRevisionID == right.ProviderRevisionID &&
		left.OperationID == right.OperationID && left.AttemptID == right.AttemptID && left.FencingToken == right.FencingToken &&
		left.IdempotencyKey == right.IdempotencyKey && left.RequestDigest == right.RequestDigest && left.Deadline.Equal(right.Deadline) &&
		left.ExpectedGeneration == right.ExpectedGeneration && left.RuntimeSessionID == right.RuntimeSessionID &&
		left.ConnectionGeneration == right.ConnectionGeneration && left.Reason == right.Reason
}

func sameOpenRequest(left, right session.OpenRequest) bool {
	return left.SandboxID == right.SandboxID &&
		left.ProviderRevisionID == right.ProviderRevisionID &&
		left.OperationID == right.OperationID &&
		left.AttemptID == right.AttemptID &&
		left.FencingToken == right.FencingToken &&
		left.IdempotencyKey == right.IdempotencyKey &&
		left.RequestDigest == right.RequestDigest &&
		sameTime(left.Deadline, right.Deadline) &&
		left.ExpectedGeneration == right.ExpectedGeneration &&
		left.RuntimeSessionID == right.RuntimeSessionID &&
		left.RuntimeType == right.RuntimeType &&
		left.CapabilityProfileID == right.CapabilityProfileID &&
		sameTime(left.ExpiresAt, right.ExpiresAt)
}

func sameTime(left, right time.Time) bool { return left.Equal(right) }

func (s State) Export() PersistedState {
	result := PersistedState{Version: snapshotVersion}
	for _, record := range s.Sessions {
		result.Sessions = append(result.Sessions, record.Clone())
	}
	for _, record := range s.Closes {
		result.Closes = append(result.Closes, record.Clone())
	}
	for _, record := range s.Idempotency {
		result.Idempotency = append(result.Idempotency, record)
	}
	for _, record := range s.CloseIdempotency {
		result.CloseIdempotency = append(result.CloseIdempotency, record)
	}
	for _, authority := range s.Authorities {
		result.Authorities = append(result.Authorities, authority.Clone())
	}
	sort.Slice(result.Sessions, func(i, j int) bool {
		return result.Sessions[i].Request.OperationID < result.Sessions[j].Request.OperationID
	})
	sort.Slice(result.Closes, func(i, j int) bool {
		return result.Closes[i].Request.OperationID < result.Closes[j].Request.OperationID
	})
	sort.Slice(result.Idempotency, func(i, j int) bool { return result.Idempotency[i].Scope < result.Idempotency[j].Scope })
	sort.Slice(result.CloseIdempotency, func(i, j int) bool { return result.CloseIdempotency[i].Scope < result.CloseIdempotency[j].Scope })
	sort.Slice(result.Authorities, func(i, j int) bool { return result.Authorities[i].SandboxID < result.Authorities[j].SandboxID })
	return result
}

func (s *State) Import(snapshot PersistedState) error {
	if snapshot.Version != legacySnapshotVersion && snapshot.Version != allocationSnapshotVersion && snapshot.Version != snapshotVersion {
		return fmt.Errorf("%w: unsupported state version %d", ErrCorrupt, snapshot.Version)
	}
	loaded := NewState()
	for _, authority := range snapshot.Authorities {
		if err := authority.Validate(); err != nil {
			return fmt.Errorf("%w: authority: %v", ErrCorrupt, err)
		}
		if _, exists := loaded.Authorities[authority.SandboxID]; exists {
			return fmt.Errorf("%w: duplicate authority %q", ErrCorrupt, authority.SandboxID)
		}
		loaded.Authorities[authority.SandboxID] = authority.Clone()
	}
	for _, record := range snapshot.Sessions {
		if snapshot.Version == legacySnapshotVersion {
			if record.Allocation != nil {
				return fmt.Errorf("%w: version 1 session contains allocation evidence", ErrCorrupt)
			}
			// Version 1 had no allocator. A retained running state therefore
			// cannot be reconciled without risking replacement allocation.
			if record.Status == session.StatusRunning {
				record.Status = session.StatusOutcomeUnknown
			}
		}
		if err := record.Validate(); err != nil {
			return fmt.Errorf("%w: session: %v", ErrCorrupt, err)
		}
		if err := validatePersistedRecord(record); err != nil {
			return err
		}
		operationID := record.Request.OperationID
		if _, exists := loaded.Sessions[operationID]; exists {
			return fmt.Errorf("%w: duplicate operation %q", ErrCorrupt, operationID)
		}
		authority, exists := loaded.Authorities[record.Request.SandboxID]
		if !exists || authority.ProviderRevisionID != record.Request.ProviderRevisionID {
			return fmt.Errorf("%w: session %q references missing authority", ErrCorrupt, operationID)
		}
		if record.Allocation != nil {
			for otherID, other := range loaded.Sessions {
				if other.Allocation != nil && other.Allocation.Receipt.Reference == record.Allocation.Receipt.Reference {
					return fmt.Errorf("%w: sessions %q and %q share allocation reference", ErrCorrupt, otherID, operationID)
				}
			}
		}
		loaded.Sessions[operationID] = record.Clone()
	}
	for _, record := range snapshot.Closes {
		if snapshot.Version != snapshotVersion || record.Validate() != nil {
			return fmt.Errorf("%w: invalid close operation", ErrCorrupt)
		}
		operationID := record.Request.OperationID
		if _, exists := loaded.Sessions[operationID]; exists {
			return fmt.Errorf("%w: operation identity reused by open and close", ErrCorrupt)
		}
		if _, exists := loaded.Closes[operationID]; exists {
			return fmt.Errorf("%w: duplicate close operation %q", ErrCorrupt, operationID)
		}
		source, exists := loaded.Sessions[record.SourceOpenOperationID]
		if !exists || source.Allocation == nil || source.Allocation.Receipt != record.Receipt ||
			source.Request.SandboxID != record.Request.SandboxID || source.Request.RuntimeSessionID != record.Request.RuntimeSessionID {
			return fmt.Errorf("%w: close operation %q references invalid open operation", ErrCorrupt, operationID)
		}
		authority, exists := loaded.Authorities[record.Request.SandboxID]
		if !exists || authority.ProviderRevisionID != record.Request.ProviderRevisionID {
			return fmt.Errorf("%w: close operation %q references missing authority", ErrCorrupt, operationID)
		}
		loaded.Closes[operationID] = record.Clone()
	}
	for _, record := range snapshot.Idempotency {
		if record.Scope == "" || record.Key == "" || record.RequestDigest == "" || record.OperationID == "" {
			return fmt.Errorf("%w: invalid idempotency record", ErrCorrupt)
		}
		sessionRecord, exists := loaded.Sessions[record.OperationID]
		if !exists {
			return fmt.Errorf("%w: idempotency references missing operation %q", ErrCorrupt, record.OperationID)
		}
		if record.RequestDigest != sessionRecord.Request.RequestDigest || record.Key != sessionRecord.Request.IdempotencyKey || record.Scope != idempotencyScope(sessionRecord.Request) {
			return fmt.Errorf("%w: invalid idempotency binding", ErrCorrupt)
		}
		if _, exists := loaded.Idempotency[record.Scope]; exists {
			return fmt.Errorf("%w: duplicate idempotency scope %q", ErrCorrupt, record.Scope)
		}
		loaded.Idempotency[record.Scope] = record
	}
	for _, record := range snapshot.CloseIdempotency {
		if record.Scope == "" || record.Key == "" || record.RequestDigest == "" || record.OperationID == "" {
			return fmt.Errorf("%w: invalid close idempotency record", ErrCorrupt)
		}
		closeRecord, exists := loaded.Closes[record.OperationID]
		if !exists || record.RequestDigest != closeRecord.Request.RequestDigest || record.Key != closeRecord.Request.IdempotencyKey ||
			record.Scope != closeIdempotencyScope(closeRecord.Request) {
			return fmt.Errorf("%w: invalid close idempotency binding", ErrCorrupt)
		}
		if _, exists := loaded.Idempotency[record.Scope]; exists {
			return fmt.Errorf("%w: idempotency scope reused by open and close", ErrCorrupt)
		}
		if _, exists := loaded.CloseIdempotency[record.Scope]; exists {
			return fmt.Errorf("%w: duplicate close idempotency scope %q", ErrCorrupt, record.Scope)
		}
		loaded.CloseIdempotency[record.Scope] = record
	}
	for operationID, record := range loaded.Sessions {
		if _, exists := loaded.Idempotency[idempotencyScope(record.Request)]; !exists {
			return fmt.Errorf("%w: session %q has no idempotency record", ErrCorrupt, operationID)
		}
	}
	for operationID, record := range loaded.Closes {
		if _, exists := loaded.CloseIdempotency[closeIdempotencyScope(record.Request)]; !exists {
			return fmt.Errorf("%w: close operation %q has no idempotency record", ErrCorrupt, operationID)
		}
	}
	*s = loaded
	return nil
}

func validatePersistedRecord(record session.Record) error {
	switch record.Status {
	case session.StatusAccepted:
		if record.Allocation != nil {
			return fmt.Errorf("%w: accepted session contains allocation evidence", ErrCorrupt)
		}
	case session.StatusRunning:
		if record.Allocation == nil || record.Allocation.State != session.AllocationRunning {
			return fmt.Errorf("%w: running session lacks running allocation evidence", ErrCorrupt)
		}
	case session.StatusSucceeded:
		// A missing receipt is retained only for a valid version-1 handoff.
		// New success transitions are rejected without an attached receipt.
		if record.Allocation != nil && record.Allocation.State != session.AllocationRunning {
			return fmt.Errorf("%w: successful session has non-running allocation evidence", ErrCorrupt)
		}
	}
	return nil
}
