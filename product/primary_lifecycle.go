package product

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"time"
)

const (
	// PrimaryUnknownGrace bounds how long the reconciler retries ambiguous or
	// transient observation errors past the persisted attempt deadline before
	// escalating to manual_review.
	PrimaryUnknownGrace = 30 * time.Second

	preparedResendSafetyMargin  = 2 * time.Second
	unpreparedCreateExpirySlack = 5 * time.Second
)

// PreparedDispatch is the immutable, pre-serialized Provider request persisted
// inside outbox.payload alongside the prepared attempt before the first HTTP
// transmission so retries resend the exact original request bytes and digest.
type PreparedDispatch struct {
	TenantID           string    `json:"tenant_id"`
	Action             string    `json:"action"`
	SandboxID          string    `json:"sandbox_id"`
	RuntimeProfileID   string    `json:"runtime_profile_id"`
	ProviderRevisionID string    `json:"provider_revision_id"`
	WorkOrderID        string    `json:"work_order_id"`
	OperationID        string    `json:"operation_id"`
	AttemptID          string    `json:"attempt_id"`
	FencingToken       int64     `json:"fencing_token"`
	ExpectedGeneration int64     `json:"expected_generation,omitempty"`
	PolicyDigest       string    `json:"policy_digest"`
	RequestContractID  string    `json:"request_contract_id"`
	RequestDigest      string    `json:"request_digest"`
	Method             string    `json:"method"`
	Path               string    `json:"path"`
	RequestBodyBase64  string    `json:"request_body_base64"`
	DeadlineAt         time.Time `json:"deadline_at"`
}

// PrimarySandboxStatus is the verified projection of Provider GET /v1/sandboxes/{id}.
type PrimarySandboxStatus struct {
	SandboxID          string
	TenantID           string
	WorkOrderID        string
	WorkspaceID        string
	ProviderRevisionID string
	RuntimeProfileID   string
	DesiredState       string
	ObservedState      string
	Generation         int64
	ObservedGeneration int64
	ObservedAt         time.Time
}

// PrimaryTerminateConflictResolution captures the atomic §4.3 SQL outcome when
// a prepared Terminate attempt receives (409, SANDBOX_GENERATION_CONFLICT, false).
type PrimaryTerminateConflictOutcome string

const (
	TerminateConflictObservedTerminated PrimaryTerminateConflictOutcome = "observed_terminated"
	TerminateConflictSyncAndRetry       PrimaryTerminateConflictOutcome = "sync_and_retry"
	TerminateConflictEscalate           PrimaryTerminateConflictOutcome = "escalate"
)

type PrimaryTerminateConflictDecision struct {
	Outcome                PrimaryTerminateConflictOutcome
	SyncProviderGeneration int64
	ErrorCode              string
	ObservedAt             time.Time
}

type PrimaryObservationOutcome string

const (
	PrimaryObservationCreateSucceeded           PrimaryObservationOutcome = "create_succeeded"
	PrimaryObservationCreateFailedRetireBinding PrimaryObservationOutcome = "create_failed_retire_binding"
	PrimaryObservationTerminateSucceeded        PrimaryObservationOutcome = "terminate_succeeded"
	PrimaryObservationEscalateManualReview      PrimaryObservationOutcome = "escalate_manual_review"
)

type PrimaryObservationDecision struct {
	Outcome                PrimaryObservationOutcome
	OperationState         string
	AttemptState           string
	AttemptOutcome         string
	ProviderOperationID    string
	SyncProviderGeneration int64
	ErrorCode              string
	ObservedAt             time.Time
}

type PrimaryDispatchStore interface {
	LeasePrimaryCreateWork(context.Context, string, time.Duration, int) ([]ReconcileWork, error)
	LeasePrimaryLifecycleWork(context.Context, string, time.Duration, int) ([]ReconcileWork, error)
	PreparePrimaryCreateAttempt(context.Context, ReconcileWork, PreparedDispatch) error
	PreparePrimaryTerminateAttempt(context.Context, ReconcileWork, PreparedDispatch, int64) error
	RecordPreparedDispatchEvidence(context.Context, ReconcileWork, ProviderOperationEvidence, bool, string) error
	RecordPreparedTerminateGenerationConflict(context.Context, ReconcileWork, PrimaryTerminateConflictDecision, string) error
	FailUnpreparedPrimaryCreate(context.Context, ReconcileWork, string, string) error
	CompleteUnpreparedPrimaryTermination(context.Context, ReconcileWork, int64, time.Time, string) error
	EscalateUnpreparedPrimaryTerminate(context.Context, ReconcileWork, string, string) error
	RetryPrimaryWork(context.Context, ReconcileWork, string, time.Duration, int, string) error
}

type PrimaryObservationStore interface {
	LeasePrimaryObservations(context.Context, string, time.Duration, int) ([]ProviderObservationWork, error)
	RecordPrimaryObservation(context.Context, ProviderObservationWork, PrimaryObservationDecision, string) error
	RetryPrimaryObservation(context.Context, ProviderObservationWork, time.Duration) error
}

type PrimaryProviderClient interface {
	AuthorizePrimaryLifecycle(context.Context) error
	BuildPreparedCreateRequest(context.Context, ReconcileWork) (PreparedDispatch, error)
	BuildPreparedTerminateRequest(context.Context, ReconcileWork, int64) (PreparedDispatch, error)
	DispatchPreparedRequest(context.Context, PreparedDispatch) (ProviderOperationEvidence, error)
	ObserveOperation(context.Context, ProviderObservationWork) (ProviderOperationEvidence, error)
	ObserveSandbox(context.Context, ProviderObservationWork) (PrimarySandboxStatus, error)
}

type ClockFunc func() time.Time

func (f ClockFunc) Now() time.Time {
	if f == nil {
		return time.Now()
	}
	return f()
}

type PrimaryCreateDispatcher struct {
	store       PrimaryDispatchStore
	provider    PrimaryProviderClient
	ids         IDGenerator
	workerID    string
	lease       time.Duration
	retryBase   time.Duration
	maxAttempts int
	batchSize   int
	now         func() time.Time
}

func NewPrimaryCreateDispatcher(
	store PrimaryDispatchStore,
	provider PrimaryProviderClient,
	ids IDGenerator,
	workerID string,
	lease, retryBase time.Duration,
	maxAttempts, batchSize int,
	now func() time.Time,
) (*PrimaryCreateDispatcher, error) {
	if nilInterface(store) || nilInterface(provider) || nilInterface(ids) || !validIdentifier(workerID) ||
		lease < time.Second || lease > time.Minute || retryBase < time.Millisecond || retryBase > time.Minute ||
		maxAttempts < 1 || maxAttempts > 100 || batchSize < 1 || batchSize > 100 {
		return nil, ErrInvalid
	}
	if now == nil {
		now = time.Now
	}
	return &PrimaryCreateDispatcher{
		store: store, provider: provider, ids: ids, workerID: workerID,
		lease: lease, retryBase: retryBase, maxAttempts: maxAttempts, batchSize: batchSize, now: now,
	}, nil
}

func (d *PrimaryCreateDispatcher) DispatchOnce(ctx context.Context) (int, error) {
	if d == nil || ctx == nil {
		return 0, ErrInvalid
	}
	leaseOwner, err := uniqueLeaseOwner(d.workerID)
	if err != nil {
		return 0, ErrStoreUnavailable
	}
	work, err := d.store.LeasePrimaryCreateWork(ctx, leaseOwner, d.lease, d.batchSize)
	if err != nil {
		return 0, err
	}
	processed := 0
	for _, item := range work {
		if item.Prepared != nil {
			ok, err := d.dispatchPreparedCreate(ctx, item)
			if err != nil {
				return processed, err
			}
			if ok {
				processed++
			}
			continue
		}
		now := d.now().UTC()
		if !item.WorkspaceExpiry.After(now.Add(unpreparedCreateExpirySlack)) {
			eventID, err := d.ids.NewID("evt")
			if err != nil {
				return processed, ErrStoreUnavailable
			}
			if err := d.store.FailUnpreparedPrimaryCreate(ctx, item, "workspace_lease_expired", eventID); err != nil {
				return processed, err
			}
			processed++
			continue
		}
		prepared, buildErr := d.provider.BuildPreparedCreateRequest(ctx, item)
		if buildErr != nil {
			if errors.Is(buildErr, ErrCapabilityUnsupported) || errors.Is(buildErr, ErrInvalid) {
				eventID, err := d.ids.NewID("evt")
				if err != nil {
					return processed, ErrStoreUnavailable
				}
				if err := d.store.FailUnpreparedPrimaryCreate(ctx, item, "capability_unsupported", eventID); err != nil {
					return processed, err
				}
				processed++
				continue
			}
			eventID, err := d.ids.NewID("evt")
			if err != nil {
				return processed, ErrStoreUnavailable
			}
			if err := d.store.RetryPrimaryWork(ctx, item, "provider_unavailable", d.retryBase, d.maxAttempts, eventID); err != nil {
				return processed, err
			}
			continue
		}
		if err := d.store.PreparePrimaryCreateAttempt(ctx, item, prepared); err != nil {
			if errors.Is(err, ErrInvalid) {
				eventID, idErr := d.ids.NewID("evt")
				if idErr != nil {
					return processed, ErrStoreUnavailable
				}
				if failErr := d.store.FailUnpreparedPrimaryCreate(ctx, item, "workspace_lease_expired", eventID); failErr != nil {
					return processed, failErr
				}
				processed++
				continue
			}
			return processed, err
		}
		item.Prepared = &prepared
		item.SandboxID = prepared.SandboxID
		item.RuntimeProfileID = prepared.RuntimeProfileID
		item.ProviderRevisionID = prepared.ProviderRevisionID
		item.AttemptRequestDigest = prepared.RequestDigest
		item.AttemptDeadlineAt = prepared.DeadlineAt
		ok, err := d.dispatchPreparedCreate(ctx, item)
		if err != nil {
			return processed, err
		}
		if ok {
			processed++
		}
	}
	return processed, nil
}

func (d *PrimaryCreateDispatcher) dispatchPreparedCreate(ctx context.Context, item ReconcileWork) (bool, error) {
	prepared := item.Prepared
	now := d.now().UTC()
	eventID, err := d.ids.NewID("evt")
	if err != nil {
		return false, ErrStoreUnavailable
	}
	if prepared == nil || prepared.TenantID != item.TenantID || prepared.Action != "create" || prepared.OperationID != item.OperationID ||
		prepared.AttemptID != item.AttemptID || prepared.FencingToken != item.SlotGeneration ||
		prepared.WorkOrderID != item.OperationID || prepared.Path != "/v1/sandboxes" ||
		prepared.RequestBodyBase64 == "" || prepared.RequestDigest == "" ||
		(item.AttemptRequestDigest != "" && prepared.RequestDigest != item.AttemptRequestDigest) ||
		(!item.AttemptDeadlineAt.IsZero() && !prepared.DeadlineAt.Equal(item.AttemptDeadlineAt)) ||
		(item.SandboxID != "" && prepared.SandboxID != item.SandboxID) ||
		(item.RuntimeProfileID != "" && prepared.RuntimeProfileID != item.RuntimeProfileID) ||
		(item.ProviderRevisionID != "" && prepared.ProviderRevisionID != item.ProviderRevisionID) {
		evidence := ProviderOperationEvidence{
			State: "outcome_unknown", ErrorCode: "invalid_prepared_dispatch", OutcomeUnknown: true, ObservedAt: now,
		}
		if prepared != nil {
			evidence.ProviderRevisionID = prepared.ProviderRevisionID
			evidence.RuntimeProfileID = prepared.RuntimeProfileID
			evidence.SandboxID = prepared.SandboxID
			evidence.RequestDigest = prepared.RequestDigest
		}
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, false, eventID); err != nil {
			return false, err
		}
		return true, nil
	}
	if !now.Before(prepared.DeadlineAt.Add(-preparedResendSafetyMargin)) {
		evidence := ProviderOperationEvidence{
			ProviderRevisionID: prepared.ProviderRevisionID,
			RuntimeProfileID:   prepared.RuntimeProfileID,
			SandboxID:          prepared.SandboxID,
			RequestDigest:      prepared.RequestDigest,
			State:              "outcome_unknown",
			ErrorCode:          "dispatch_deadline_expired",
			OutcomeUnknown:     true,
			ObservedAt:         now,
		}
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, false, eventID); err != nil {
			return false, err
		}
		return true, nil
	}
	evidence, dispatchErr := d.provider.DispatchPreparedRequest(ctx, *prepared)
	evidence.ProviderRevisionID = prepared.ProviderRevisionID
	evidence.RuntimeProfileID = prepared.RuntimeProfileID
	evidence.SandboxID = prepared.SandboxID
	evidence.RequestDigest = prepared.RequestDigest
	if evidence.ObservedAt.IsZero() {
		evidence.ObservedAt = d.now().UTC()
	}
	switch {
	case dispatchErr == nil:
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, false, eventID); err != nil {
			return false, err
		}
		return true, nil
	case errors.Is(dispatchErr, ErrStoreUnavailable):
		if err := d.store.RetryPrimaryWork(ctx, item, safeOutboxCode(evidence.ErrorCode), d.retryBase, d.maxAttempts, eventID); err != nil {
			return false, err
		}
		return false, nil
	case errors.Is(dispatchErr, ErrProviderFencingConflict):
		evidence.State = "failed"
		evidence.OutcomeUnknown = false
		evidence.Retryable = false
		if evidence.ErrorCode == "" {
			evidence.ErrorCode = "stale_fencing_token"
		}
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, true, eventID); err != nil {
			return false, err
		}
		return true, nil
	case errors.Is(dispatchErr, ErrDispatchRejected):
		evidence.State = "failed"
		evidence.OutcomeUnknown = false
		evidence.Retryable = false
		if evidence.ErrorCode == "" {
			evidence.ErrorCode = "provider_rejected"
		}
		// Binding already exists (current=true); never retire binding on local failed.
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, true, eventID); err != nil {
			return false, err
		}
		return true, nil
	default:
		evidence.State = "outcome_unknown"
		evidence.OutcomeUnknown = true
		if evidence.ErrorCode == "" {
			evidence.ErrorCode = "dispatch_outcome_unknown"
		}
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, false, eventID); err != nil {
			return false, err
		}
		return true, nil
	}
}

type PrimaryLifecycleDispatcher struct {
	store       PrimaryDispatchStore
	provider    PrimaryProviderClient
	ids         IDGenerator
	workerID    string
	lease       time.Duration
	retryBase   time.Duration
	maxAttempts int
	batchSize   int
	now         func() time.Time
}

func NewPrimaryLifecycleDispatcher(
	store PrimaryDispatchStore,
	provider PrimaryProviderClient,
	ids IDGenerator,
	workerID string,
	lease, retryBase time.Duration,
	maxAttempts, batchSize int,
	now func() time.Time,
) (*PrimaryLifecycleDispatcher, error) {
	if nilInterface(store) || nilInterface(provider) || nilInterface(ids) || !validIdentifier(workerID) ||
		lease < time.Second || lease > time.Minute || retryBase < time.Millisecond || retryBase > time.Minute ||
		maxAttempts < 1 || maxAttempts > 100 || batchSize < 1 || batchSize > 100 {
		return nil, ErrInvalid
	}
	if now == nil {
		now = time.Now
	}
	return &PrimaryLifecycleDispatcher{
		store: store, provider: provider, ids: ids, workerID: workerID,
		lease: lease, retryBase: retryBase, maxAttempts: maxAttempts, batchSize: batchSize, now: now,
	}, nil
}

func (d *PrimaryLifecycleDispatcher) DispatchOnce(ctx context.Context) (int, error) {
	if d == nil || ctx == nil {
		return 0, ErrInvalid
	}
	leaseOwner, err := uniqueLeaseOwner(d.workerID)
	if err != nil {
		return 0, ErrStoreUnavailable
	}
	work, err := d.store.LeasePrimaryLifecycleWork(ctx, leaseOwner, d.lease, d.batchSize)
	if err != nil {
		return 0, err
	}
	processed := 0
	for _, item := range work {
		if item.Prepared != nil {
			ok, err := d.dispatchPreparedTerminate(ctx, item)
			if err != nil {
				return processed, err
			}
			if ok {
				processed++
			}
			continue
		}
		eventID, err := d.ids.NewID("evt")
		if err != nil {
			return processed, ErrStoreUnavailable
		}
		// Step 1: Discovery for sandbox.lifecycle-control.
		if authErr := d.provider.AuthorizePrimaryLifecycle(ctx); authErr != nil {
			if errors.Is(authErr, ErrCapabilityUnsupported) || errors.Is(authErr, ErrInvalid) {
				if err := d.store.EscalateUnpreparedPrimaryTerminate(ctx, item, "capability_unsupported", eventID); err != nil {
					return processed, err
				}
				processed++
				continue
			}
			if err := d.store.RetryPrimaryWork(ctx, item, "provider_unavailable", d.retryBase, d.maxAttempts, eventID); err != nil {
				return processed, err
			}
			continue
		}
		// Step 2: Pre-prepare ObserveSandbox to reconcile generation & already-terminated states.
		obsWork := observationWorkFromReconcile(item)
		status, obsErr := d.provider.ObserveSandbox(ctx, obsWork)
		if obsErr != nil {
			switch {
			case errors.Is(obsErr, ErrProviderNotFound):
				if err := d.store.EscalateUnpreparedPrimaryTerminate(ctx, item, "sandbox_not_found", eventID); err != nil {
					return processed, err
				}
				processed++
			case errors.Is(obsErr, ErrInvalid), errors.Is(obsErr, ErrCapabilityUnsupported):
				if err := d.store.EscalateUnpreparedPrimaryTerminate(ctx, item, "capability_unsupported", eventID); err != nil {
					return processed, err
				}
				processed++
			default:
				if err := d.store.RetryPrimaryWork(ctx, item, "provider_unavailable", d.retryBase, d.maxAttempts, eventID); err != nil {
					return processed, err
				}
			}
			continue
		}
		switch {
		case status.ObservedState == "terminated":
			observedAt := status.ObservedAt
			if observedAt.IsZero() {
				observedAt = d.now().UTC()
			}
			if err := d.store.CompleteUnpreparedPrimaryTermination(ctx, item, status.Generation, observedAt, eventID); err != nil {
				return processed, err
			}
			processed++
		case status.ObservedState == "terminating":
			if err := d.store.RetryPrimaryWork(ctx, item, "sandbox_terminating", d.retryBase, d.maxAttempts, eventID); err != nil {
				return processed, err
			}
		case status.ObservedState == "expired":
			if err := d.store.EscalateUnpreparedPrimaryTerminate(ctx, item, "sandbox_expired", eventID); err != nil {
				return processed, err
			}
			processed++
		case isLiveProviderObservedState(status.ObservedState):
			prepared, buildErr := d.provider.BuildPreparedTerminateRequest(ctx, item, status.Generation)
			if buildErr != nil {
				if errors.Is(buildErr, ErrInvalid) || errors.Is(buildErr, ErrCapabilityUnsupported) {
					if err := d.store.EscalateUnpreparedPrimaryTerminate(ctx, item, "capability_unsupported", eventID); err != nil {
						return processed, err
					}
					processed++
					continue
				}
				if err := d.store.RetryPrimaryWork(ctx, item, "provider_unavailable", d.retryBase, d.maxAttempts, eventID); err != nil {
					return processed, err
				}
				continue
			}
			if err := d.store.PreparePrimaryTerminateAttempt(ctx, item, prepared, status.Generation); err != nil {
				return processed, err
			}
			item.ProviderGeneration = status.Generation
			item.Prepared = &prepared
			item.AttemptRequestDigest = prepared.RequestDigest
			item.AttemptDeadlineAt = prepared.DeadlineAt
			ok, err := d.dispatchPreparedTerminate(ctx, item)
			if err != nil {
				return processed, err
			}
			if ok {
				processed++
			}
		default:
			if err := d.store.RetryPrimaryWork(ctx, item, "provider_unavailable", d.retryBase, d.maxAttempts, eventID); err != nil {
				return processed, err
			}
		}
	}
	return processed, nil
}

func (d *PrimaryLifecycleDispatcher) dispatchPreparedTerminate(ctx context.Context, item ReconcileWork) (bool, error) {
	prepared := item.Prepared
	now := d.now().UTC()
	eventID, err := d.ids.NewID("evt")
	if err != nil {
		return false, ErrStoreUnavailable
	}
	expectedTerminatePath := "/v1/sandboxes/" + url.PathEscape(item.SandboxID) + ":terminate"
	if prepared == nil || prepared.TenantID != item.TenantID || prepared.Action != "terminate" || prepared.OperationID != item.OperationID ||
		prepared.AttemptID != item.AttemptID || prepared.FencingToken != item.FencingToken ||
		prepared.WorkOrderID == "" || prepared.WorkOrderID != item.WorkOrderID ||
		prepared.SandboxID != item.SandboxID || prepared.RuntimeProfileID != item.RuntimeProfileID ||
		prepared.ProviderRevisionID != item.ProviderRevisionID || prepared.Path != expectedTerminatePath ||
		prepared.RequestBodyBase64 == "" || prepared.RequestDigest == "" ||
		(item.AttemptRequestDigest != "" && prepared.RequestDigest != item.AttemptRequestDigest) ||
		(!item.AttemptDeadlineAt.IsZero() && !prepared.DeadlineAt.Equal(item.AttemptDeadlineAt)) {
		evidence := ProviderOperationEvidence{
			State: "outcome_unknown", ErrorCode: "invalid_prepared_dispatch", OutcomeUnknown: true, ObservedAt: now,
		}
		if prepared != nil {
			evidence.ProviderRevisionID = prepared.ProviderRevisionID
			evidence.RuntimeProfileID = prepared.RuntimeProfileID
			evidence.SandboxID = prepared.SandboxID
			evidence.RequestDigest = prepared.RequestDigest
		}
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, false, eventID); err != nil {
			return false, err
		}
		return true, nil
	}
	if !now.Before(prepared.DeadlineAt.Add(-preparedResendSafetyMargin)) {
		evidence := ProviderOperationEvidence{
			ProviderRevisionID: prepared.ProviderRevisionID,
			RuntimeProfileID:   prepared.RuntimeProfileID,
			SandboxID:          prepared.SandboxID,
			RequestDigest:      prepared.RequestDigest,
			State:              "outcome_unknown",
			ErrorCode:          "dispatch_deadline_expired",
			OutcomeUnknown:     true,
			ObservedAt:         now,
		}
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, false, eventID); err != nil {
			return false, err
		}
		return true, nil
	}
	evidence, dispatchErr := d.provider.DispatchPreparedRequest(ctx, *prepared)
	evidence.ProviderRevisionID = prepared.ProviderRevisionID
	evidence.RuntimeProfileID = prepared.RuntimeProfileID
	evidence.SandboxID = prepared.SandboxID
	evidence.RequestDigest = prepared.RequestDigest
	if evidence.ObservedAt.IsZero() {
		evidence.ObservedAt = d.now().UTC()
	}
	switch {
	case dispatchErr == nil:
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, false, eventID); err != nil {
			return false, err
		}
		return true, nil
	case errors.Is(dispatchErr, ErrStoreUnavailable):
		if err := d.store.RetryPrimaryWork(ctx, item, safeOutboxCode(evidence.ErrorCode), d.retryBase, d.maxAttempts, eventID); err != nil {
			return false, err
		}
		return false, nil
	case errors.Is(dispatchErr, ErrProviderGenerationConflict):
		decision := d.resolveTerminateGenerationConflict(ctx, item)
		if err := d.store.RecordPreparedTerminateGenerationConflict(ctx, item, decision, eventID); err != nil {
			return false, err
		}
		return true, nil
	case errors.Is(dispatchErr, ErrProviderFencingConflict):
		evidence.State = "failed"
		evidence.OutcomeUnknown = false
		evidence.Retryable = false
		if evidence.ErrorCode == "" {
			evidence.ErrorCode = "stale_fencing_token"
		}
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, true, eventID); err != nil {
			return false, err
		}
		return true, nil
	case errors.Is(dispatchErr, ErrDispatchRejected):
		evidence.State = "failed"
		evidence.OutcomeUnknown = false
		evidence.Retryable = false
		if evidence.ErrorCode == "" {
			evidence.ErrorCode = "provider_rejected"
		}
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, true, eventID); err != nil {
			return false, err
		}
		return true, nil
	default:
		evidence.State = "outcome_unknown"
		evidence.OutcomeUnknown = true
		if evidence.ErrorCode == "" {
			evidence.ErrorCode = "dispatch_outcome_unknown"
		}
		if err := d.store.RecordPreparedDispatchEvidence(ctx, item, evidence, false, eventID); err != nil {
			return false, err
		}
		return true, nil
	}
}

func (d *PrimaryLifecycleDispatcher) resolveTerminateGenerationConflict(ctx context.Context, item ReconcileWork) PrimaryTerminateConflictDecision {
	now := d.now().UTC()
	obsWork := observationWorkFromReconcile(item)
	status, err := d.provider.ObserveSandbox(ctx, obsWork)
	if err != nil {
		return PrimaryTerminateConflictDecision{
			Outcome:    TerminateConflictEscalate,
			ErrorCode:  "generation_conflict_observe_failed",
			ObservedAt: now,
		}
	}
	observedAt := status.ObservedAt
	if observedAt.IsZero() {
		observedAt = now
	}
	switch {
	case status.ObservedState == "terminated":
		return PrimaryTerminateConflictDecision{
			Outcome:                TerminateConflictObservedTerminated,
			SyncProviderGeneration: status.Generation,
			ErrorCode:              "sandbox_generation_conflict",
			ObservedAt:             observedAt,
		}
	case isLiveProviderObservedState(status.ObservedState):
		return PrimaryTerminateConflictDecision{
			Outcome:                TerminateConflictSyncAndRetry,
			SyncProviderGeneration: status.Generation,
			ErrorCode:              "sandbox_generation_conflict",
			ObservedAt:             observedAt,
		}
	case status.ObservedState == "terminating":
		return PrimaryTerminateConflictDecision{
			Outcome:                TerminateConflictEscalate,
			SyncProviderGeneration: status.Generation,
			ErrorCode:              "generation_conflict_terminating",
			ObservedAt:             observedAt,
		}
	default: // expired or unrecognized
		return PrimaryTerminateConflictDecision{
			Outcome:                TerminateConflictEscalate,
			SyncProviderGeneration: status.Generation,
			ErrorCode:              "generation_conflict_" + safeOutboxCode(status.ObservedState),
			ObservedAt:             observedAt,
		}
	}
}

type PrimaryReconciler struct {
	store     PrimaryObservationStore
	provider  PrimaryProviderClient
	ids       IDGenerator
	workerID  string
	lease     time.Duration
	retry     time.Duration
	batchSize int
	now       func() time.Time
}

func NewPrimaryReconciler(
	store PrimaryObservationStore,
	provider PrimaryProviderClient,
	ids IDGenerator,
	workerID string,
	lease, retry time.Duration,
	batchSize int,
	now func() time.Time,
) (*PrimaryReconciler, error) {
	if nilInterface(store) || nilInterface(provider) || nilInterface(ids) || !validIdentifier(workerID) ||
		lease < time.Second || lease > time.Minute || retry < time.Millisecond || retry > time.Minute ||
		batchSize < 1 || batchSize > 100 {
		return nil, ErrInvalid
	}
	if now == nil {
		now = time.Now
	}
	return &PrimaryReconciler{
		store: store, provider: provider, ids: ids, workerID: workerID,
		lease: lease, retry: retry, batchSize: batchSize, now: now,
	}, nil
}

func (r *PrimaryReconciler) ReconcileOnce(ctx context.Context) (int, error) {
	if r == nil || ctx == nil {
		return 0, ErrInvalid
	}
	leaseOwner, err := uniqueLeaseOwner(r.workerID)
	if err != nil {
		return 0, ErrStoreUnavailable
	}
	work, err := r.store.LeasePrimaryObservations(ctx, leaseOwner, r.lease, r.batchSize)
	if err != nil {
		return 0, err
	}
	completed := 0
	for _, item := range work {
		settled, err := r.reconcileItem(ctx, item)
		if err != nil {
			return completed, err
		}
		if settled {
			completed++
		}
	}
	return completed, nil
}

func (r *PrimaryReconciler) reconcileItem(ctx context.Context, item ProviderObservationWork) (bool, error) {
	now := r.now().UTC()
	expired := item.DeadlineAt.IsZero() || now.After(item.DeadlineAt.Add(PrimaryUnknownGrace))

	handleObserveErr := func(observeErr error) (bool, error) {
		if errors.Is(observeErr, ErrInvalid) || errors.Is(observeErr, ErrCapabilityUnsupported) || expired {
			eventID, err := r.ids.NewID("evt")
			if err != nil {
				return false, ErrStoreUnavailable
			}
			decision := PrimaryObservationDecision{
				Outcome:        PrimaryObservationEscalateManualReview,
				OperationState: "outcome_unknown",
				AttemptState:   "outcome_unknown",
				AttemptOutcome: "unknown",
				ErrorCode:      safeObserveErrorCode(observeErr, expired),
				ObservedAt:     now,
			}
			if err := r.store.RecordPrimaryObservation(ctx, item, decision, eventID); err != nil {
				return false, err
			}
			return true, nil
		}
		if err := r.store.RetryPrimaryObservation(ctx, item, r.retry); err != nil {
			return false, err
		}
		return false, nil
	}

	opEv, opErr := r.provider.ObserveOperation(ctx, item)
	opState := opEv.State
	if opErr != nil {
		if !errors.Is(opErr, ErrProviderNotFound) {
			return handleObserveErr(opErr)
		}
		opState = "not_found"
	}

	switch item.ProviderAction {
	case "create":
		return r.reconcileCreate(ctx, item, opState, opEv, now, expired, handleObserveErr)
	case "terminate":
		return r.reconcileTerminate(ctx, item, opState, opEv, now, expired, handleObserveErr)
	default:
		return handleObserveErr(ErrInvalid)
	}
}

func (r *PrimaryReconciler) reconcileCreate(
	ctx context.Context,
	item ProviderObservationWork,
	opState string,
	opEv ProviderOperationEvidence,
	now time.Time,
	expired bool,
	handleObserveErr func(error) (bool, error),
) (bool, error) {
	record := func(decision PrimaryObservationDecision) (bool, error) {
		eventID, err := r.ids.NewID("evt")
		if err != nil {
			return false, ErrStoreUnavailable
		}
		if err := r.store.RecordPrimaryObservation(ctx, item, decision, eventID); err != nil {
			return false, err
		}
		return true, nil
	}

	if opState == "succeeded" {
		observedAt := opEv.ObservedAt
		if observedAt.IsZero() {
			observedAt = now
		}
		return record(PrimaryObservationDecision{
			Outcome:             PrimaryObservationCreateSucceeded,
			OperationState:      "succeeded",
			AttemptState:        "succeeded",
			AttemptOutcome:      "known",
			ProviderOperationID: opEv.ProviderOperationID,
			ObservedAt:          observedAt,
		})
	}
	if (opState == "accepted" || opState == "running") && !expired {
		if err := r.store.RetryPrimaryObservation(ctx, item, r.retry); err != nil {
			return false, err
		}
		return false, nil
	}
	if opState != "outcome_unknown" && opState != "not_found" && opState != "failed" && opState != "cancelled" &&
		opState != "accepted" && opState != "running" {
		return handleObserveErr(ErrStoreUnavailable)
	}

	sb, sbErr := r.provider.ObserveSandbox(ctx, item)
	sbState := sb.ObservedState
	if sbErr != nil {
		if !errors.Is(sbErr, ErrProviderNotFound) {
			return handleObserveErr(sbErr)
		}
		sbState = "not_found"
	}
	observedAt := sb.ObservedAt
	if observedAt.IsZero() {
		observedAt = now
	}

	switch sbState {
	case "ready":
		if opState == "failed" || opState == "cancelled" {
			return record(PrimaryObservationDecision{
				Outcome:                PrimaryObservationEscalateManualReview,
				OperationState:         "failed",
				AttemptState:           opState,
				AttemptOutcome:         "known",
				ProviderOperationID:    opEv.ProviderOperationID,
				SyncProviderGeneration: sb.Generation,
				ErrorCode:              "create_failed_sandbox_ready",
				ObservedAt:             observedAt,
			})
		}
		return record(PrimaryObservationDecision{
			Outcome:                PrimaryObservationCreateSucceeded,
			OperationState:         "succeeded",
			AttemptState:           "outcome_unknown",
			AttemptOutcome:         "unknown",
			ProviderOperationID:    opEv.ProviderOperationID,
			SyncProviderGeneration: sb.Generation,
			ObservedAt:             observedAt,
		})
	case "terminated":
		attState := "failed"
		if opState == "cancelled" {
			attState = "cancelled"
		}
		return record(PrimaryObservationDecision{
			Outcome:             PrimaryObservationCreateFailedRetireBinding,
			OperationState:      "failed",
			AttemptState:        attState,
			AttemptOutcome:      "known",
			ProviderOperationID: opEv.ProviderOperationID,
			ErrorCode:           "sandbox_terminated",
			ObservedAt:          observedAt,
		})
	case "expired", "failed":
		opFinal, attFinal, attOutcome := "outcome_unknown", "outcome_unknown", "unknown"
		if opState == "failed" || opState == "cancelled" {
			opFinal, attFinal, attOutcome = "failed", opState, "known"
		}
		return record(PrimaryObservationDecision{
			Outcome:                PrimaryObservationEscalateManualReview,
			OperationState:         opFinal,
			AttemptState:           attFinal,
			AttemptOutcome:         attOutcome,
			ProviderOperationID:    opEv.ProviderOperationID,
			SyncProviderGeneration: sb.Generation,
			ErrorCode:              "sandbox_" + sbState,
			ObservedAt:             observedAt,
		})
	case "requested", "provisioning", "suspending", "suspended", "resuming", "terminating", "not_found":
		if !expired {
			if err := r.store.RetryPrimaryObservation(ctx, item, r.retry); err != nil {
				return false, err
			}
			return false, nil
		}
		syncGen := int64(0)
		if sbErr == nil {
			syncGen = sb.Generation
		}
		return record(PrimaryObservationDecision{
			Outcome:                PrimaryObservationEscalateManualReview,
			OperationState:         "outcome_unknown",
			AttemptState:           "outcome_unknown",
			AttemptOutcome:         "unknown",
			ProviderOperationID:    opEv.ProviderOperationID,
			SyncProviderGeneration: syncGen,
			ErrorCode:              "reconcile_timeout",
			ObservedAt:             now,
		})
	default:
		return handleObserveErr(ErrStoreUnavailable)
	}
}

func (r *PrimaryReconciler) reconcileTerminate(
	ctx context.Context,
	item ProviderObservationWork,
	opState string,
	opEv ProviderOperationEvidence,
	now time.Time,
	expired bool,
	handleObserveErr func(error) (bool, error),
) (bool, error) {
	record := func(decision PrimaryObservationDecision) (bool, error) {
		eventID, err := r.ids.NewID("evt")
		if err != nil {
			return false, ErrStoreUnavailable
		}
		if err := r.store.RecordPrimaryObservation(ctx, item, decision, eventID); err != nil {
			return false, err
		}
		return true, nil
	}

	if opState == "succeeded" {
		observedAt := opEv.ObservedAt
		if observedAt.IsZero() {
			observedAt = now
		}
		return record(PrimaryObservationDecision{
			Outcome:             PrimaryObservationTerminateSucceeded,
			OperationState:      "succeeded",
			AttemptState:        "succeeded",
			AttemptOutcome:      "known",
			ProviderOperationID: opEv.ProviderOperationID,
			ObservedAt:          observedAt,
		})
	}
	if opState == "accepted" || opState == "running" {
		if !expired {
			if err := r.store.RetryPrimaryObservation(ctx, item, r.retry); err != nil {
				return false, err
			}
			return false, nil
		}
		sb, sbErr := r.provider.ObserveSandbox(ctx, item)
		if sbErr != nil && !errors.Is(sbErr, ErrProviderNotFound) {
			return handleObserveErr(sbErr)
		}
		if sbErr == nil && sb.ObservedState == "terminated" {
			observedAt := sb.ObservedAt
			if observedAt.IsZero() {
				observedAt = now
			}
			return record(PrimaryObservationDecision{
				Outcome:                PrimaryObservationTerminateSucceeded,
				OperationState:         "succeeded",
				AttemptState:           "outcome_unknown",
				AttemptOutcome:         "unknown",
				ProviderOperationID:    opEv.ProviderOperationID,
				SyncProviderGeneration: sb.Generation,
				ObservedAt:             observedAt,
			})
		}
		syncGen := int64(0)
		if sbErr == nil {
			syncGen = sb.Generation
		}
		return record(PrimaryObservationDecision{
			Outcome:                PrimaryObservationEscalateManualReview,
			OperationState:         "outcome_unknown",
			AttemptState:           "outcome_unknown",
			AttemptOutcome:         "unknown",
			ProviderOperationID:    opEv.ProviderOperationID,
			SyncProviderGeneration: syncGen,
			ErrorCode:              "terminate_reconcile_timeout",
			ObservedAt:             now,
		})
	}
	if opState != "outcome_unknown" && opState != "not_found" && opState != "failed" && opState != "cancelled" {
		return handleObserveErr(ErrStoreUnavailable)
	}

	sb, sbErr := r.provider.ObserveSandbox(ctx, item)
	sbState := sb.ObservedState
	if sbErr != nil {
		if !errors.Is(sbErr, ErrProviderNotFound) {
			return handleObserveErr(sbErr)
		}
		sbState = "not_found"
	}
	observedAt := sb.ObservedAt
	if observedAt.IsZero() {
		observedAt = now
	}
	attState, attOutcome := terminateAttemptState(opState)

	switch sbState {
	case "terminated":
		return record(PrimaryObservationDecision{
			Outcome:                PrimaryObservationTerminateSucceeded,
			OperationState:         "succeeded",
			AttemptState:           attState,
			AttemptOutcome:         attOutcome,
			ProviderOperationID:    opEv.ProviderOperationID,
			SyncProviderGeneration: sb.Generation,
			ObservedAt:             observedAt,
		})
	case "terminating":
		if opState == "outcome_unknown" {
			return record(PrimaryObservationDecision{
				Outcome:                PrimaryObservationEscalateManualReview,
				OperationState:         "failed",
				AttemptState:           "outcome_unknown",
				AttemptOutcome:         "unknown",
				ProviderOperationID:    opEv.ProviderOperationID,
				SyncProviderGeneration: sb.Generation,
				ErrorCode:              "terminate_stuck_terminating",
				ObservedAt:             observedAt,
			})
		}
		if !expired {
			if err := r.store.RetryPrimaryObservation(ctx, item, r.retry); err != nil {
				return false, err
			}
			return false, nil
		}
		return record(PrimaryObservationDecision{
			Outcome:                PrimaryObservationEscalateManualReview,
			OperationState:         "failed",
			AttemptState:           attState,
			AttemptOutcome:         attOutcome,
			ProviderOperationID:    opEv.ProviderOperationID,
			SyncProviderGeneration: sb.Generation,
			ErrorCode:              "terminate_timeout_terminating",
			ObservedAt:             observedAt,
		})
	case "requested", "provisioning", "ready", "suspending", "suspended", "resuming", "expired", "failed", "not_found":
		syncGen := int64(0)
		if sbErr == nil {
			syncGen = sb.Generation
		}
		return record(PrimaryObservationDecision{
			Outcome:                PrimaryObservationEscalateManualReview,
			OperationState:         "failed",
			AttemptState:           attState,
			AttemptOutcome:         attOutcome,
			ProviderOperationID:    opEv.ProviderOperationID,
			SyncProviderGeneration: syncGen,
			ErrorCode:              "terminate_not_converged",
			ObservedAt:             now,
		})
	default:
		return handleObserveErr(ErrStoreUnavailable)
	}
}

func terminateAttemptState(opState string) (string, string) {
	switch opState {
	case "failed":
		return "failed", "known"
	case "cancelled":
		return "cancelled", "known"
	default:
		return "outcome_unknown", "unknown"
	}
}

func observationWorkFromReconcile(item ReconcileWork) ProviderObservationWork {
	// Never allow prepared_dispatch payload fields to overwrite DB-projected
	// binding identity columns.
	fencingToken := item.FencingToken
	if fencingToken < 1 {
		fencingToken = item.SlotGeneration
	}
	return ProviderObservationWork{
		TenantID:           item.TenantID,
		WorkspaceID:        item.WorkspaceID,
		OperationID:        item.OperationID,
		AttemptID:          item.AttemptID,
		WorkOrderID:        item.WorkOrderID,
		SlotKey:            item.SlotKey,
		SlotGeneration:     item.SlotGeneration,
		FencingToken:       fencingToken,
		ProviderAction:     item.Action,
		RuntimeProfileID:   item.RuntimeProfileID,
		SandboxID:          item.SandboxID,
		ProviderRevisionID: item.ProviderRevisionID,
		ProviderGeneration: item.ProviderGeneration,
	}
}

func isLiveProviderObservedState(state string) bool {
	switch state {
	case "requested", "provisioning", "ready", "suspending", "suspended", "resuming", "failed":
		return true
	default:
		return false
	}
}

func uniqueLeaseOwner(prefix string) (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	owner := prefix + "-" + hex.EncodeToString(raw)
	if !validIdentifier(owner) {
		return "", ErrInvalid
	}
	return owner, nil
}

func safeOutboxCode(value string) string {
	normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), "-", "_"))
	if normalized == "" || len(normalized) > 128 || normalized[0] < 'a' || normalized[0] > 'z' {
		return "provider_unavailable"
	}
	for i := 1; i < len(normalized); i++ {
		c := normalized[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return "provider_unavailable"
		}
	}
	return normalized
}

func safeObserveErrorCode(err error, expired bool) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "observation_invalid"
	case errors.Is(err, ErrCapabilityUnsupported):
		return "observation_capability_unsupported"
	case expired:
		return "observation_timeout"
	default:
		return "observation_unavailable"
	}
}
