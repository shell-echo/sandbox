package product

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

type testSeqIDs struct{ n atomic.Int64 }

func (s *testSeqIDs) NewID(prefix string) (string, error) {
	return prefix + "-" + strconv.FormatInt(s.n.Add(1), 10), nil
}

type fakeObsStore struct {
	work      []ProviderObservationWork
	decisions []PrimaryObservationDecision
	retries   int
}

func (s *fakeObsStore) LeasePrimaryObservations(context.Context, string, time.Duration, int) ([]ProviderObservationWork, error) {
	out := append([]ProviderObservationWork(nil), s.work...)
	s.work = nil
	return out, nil
}
func (s *fakeObsStore) RecordPrimaryObservation(_ context.Context, _ ProviderObservationWork, d PrimaryObservationDecision, _ string) error {
	s.decisions = append(s.decisions, d)
	return nil
}
func (s *fakeObsStore) RetryPrimaryObservation(context.Context, ProviderObservationWork, time.Duration) error {
	s.retries++
	return nil
}

type fakePrimaryProvider struct {
	authLifecycleErr error
	buildCreateFn    func(ReconcileWork) (PreparedDispatch, error)
	buildTermFn      func(ReconcileWork, int64) (PreparedDispatch, error)
	dispatchFn       func(PreparedDispatch) (ProviderOperationEvidence, error)
	obsOpFn          func(ProviderObservationWork) (ProviderOperationEvidence, error)
	obsSandboxFn     func(ProviderObservationWork) (PrimarySandboxStatus, error)
}

func (p *fakePrimaryProvider) AuthorizePrimaryLifecycle(context.Context) error {
	return p.authLifecycleErr
}
func (p *fakePrimaryProvider) BuildPreparedCreateRequest(_ context.Context, w ReconcileWork) (PreparedDispatch, error) {
	return p.buildCreateFn(w)
}
func (p *fakePrimaryProvider) BuildPreparedTerminateRequest(_ context.Context, w ReconcileWork, g int64) (PreparedDispatch, error) {
	return p.buildTermFn(w, g)
}
func (p *fakePrimaryProvider) DispatchPreparedRequest(_ context.Context, d PreparedDispatch) (ProviderOperationEvidence, error) {
	return p.dispatchFn(d)
}
func (p *fakePrimaryProvider) ObserveOperation(_ context.Context, w ProviderObservationWork) (ProviderOperationEvidence, error) {
	return p.obsOpFn(w)
}
func (p *fakePrimaryProvider) ObserveSandbox(_ context.Context, w ProviderObservationWork) (PrimarySandboxStatus, error) {
	return p.obsSandboxFn(w)
}

func TestPrimaryReconcilerCompleteObservationMatrix(t *testing.T) {
	baseNow := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	type matrixCase struct {
		name        string
		action      string
		now         time.Time
		deadlineAt  time.Time
		opEv        ProviderOperationEvidence
		opErr       error
		sb          PrimarySandboxStatus
		sbErr       error
		wantRetry   bool
		wantOutcome PrimaryObservationOutcome
		wantOpState string
		wantSyncGen int64
	}

	cases := []matrixCase{
		// R6-M1: Deterministic local errors escalate IMMEDIATELY (0 retries) even when !expired!
		{
			name:   "R6-M1_ObserveOperation_ErrInvalid_immediate_escalation_0_retries",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opErr: ErrInvalid, wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "outcome_unknown",
		},
		{
			name:   "R6-M1_ObserveOperation_ErrCapabilityUnsupported_immediate_escalation_0_retries",
			action: "terminate", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opErr: ErrCapabilityUnsupported, wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "outcome_unknown",
		},
		{
			name:   "R6-M1_ObserveSandbox_ErrInvalid_immediate_escalation_0_retries",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opErr: ErrProviderNotFound, sbErr: ErrInvalid,
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "outcome_unknown",
		},
		{
			name:   "R6-M1_ObserveSandbox_ErrCapabilityUnsupported_immediate_escalation_0_retries",
			action: "terminate", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opErr: ErrProviderNotFound, sbErr: ErrCapabilityUnsupported,
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "outcome_unknown",
		},
		{
			name:   "R6-M1_ObserveOperation_ErrStoreUnavailable_retries_before_expiry",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opErr: ErrStoreUnavailable, wantRetry: true,
		},
		{
			name:   "R6-M1_ObserveOperation_ErrStoreUnavailable_escalates_after_expiry",
			action: "create", now: baseNow.Add(2 * time.Minute), deadlineAt: baseNow,
			opErr: ErrStoreUnavailable, wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "outcome_unknown",
		},
		{
			name:   "R6-M1_ObserveSandbox_ErrStoreUnavailable_escalates_after_expiry",
			action: "terminate", now: baseNow.Add(2 * time.Minute), deadlineAt: baseNow,
			opErr: ErrProviderNotFound, sbErr: ErrStoreUnavailable,
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "outcome_unknown",
		},
		// Create flow rows
		{
			name:   "create_op_succeeded",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opEv:        ProviderOperationEvidence{State: "succeeded", ProviderOperationID: "pop-1", ObservedAt: baseNow},
			wantOutcome: PrimaryObservationCreateSucceeded, wantOpState: "succeeded",
		},
		{
			name:   "create_op_running_before_expiry_retries",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opEv: ProviderOperationEvidence{State: "running"}, wantRetry: true,
		},
		{
			name:   "create_op_running_after_expiry_sandbox_ready_succeeds",
			action: "create", now: baseNow.Add(2 * time.Minute), deadlineAt: baseNow,
			opEv:        ProviderOperationEvidence{State: "running"},
			sb:          PrimarySandboxStatus{ObservedState: "ready", Generation: 2, ObservedAt: baseNow},
			wantOutcome: PrimaryObservationCreateSucceeded, wantOpState: "succeeded", wantSyncGen: 2,
		},
		{
			name:   "create_outcome_unknown_sandbox_ready_succeeds",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opEv:        ProviderOperationEvidence{State: "outcome_unknown"},
			sb:          PrimarySandboxStatus{ObservedState: "ready", Generation: 1, ObservedAt: baseNow},
			wantOutcome: PrimaryObservationCreateSucceeded, wantOpState: "succeeded", wantSyncGen: 1,
		},
		{
			name:   "create_op_failed_sandbox_ready_anomaly_escalates",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opEv:        ProviderOperationEvidence{State: "failed"},
			sb:          PrimarySandboxStatus{ObservedState: "ready", Generation: 1, ObservedAt: baseNow},
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "failed", wantSyncGen: 1,
		},
		{
			name:   "create_404_sandbox_terminated_retires_binding",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opErr:       ErrProviderNotFound,
			sb:          PrimarySandboxStatus{ObservedState: "terminated", Generation: 2, ObservedAt: baseNow},
			wantOutcome: PrimaryObservationCreateFailedRetireBinding, wantOpState: "failed",
		},
		{
			name:   "create_outcome_unknown_sandbox_expired_escalates",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opEv:        ProviderOperationEvidence{State: "outcome_unknown"},
			sb:          PrimarySandboxStatus{ObservedState: "expired", Generation: 2, ObservedAt: baseNow},
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "outcome_unknown", wantSyncGen: 2,
		},
		{
			name:   "create_404_sandbox_404_retries_before_expiry",
			action: "create", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opErr: ErrProviderNotFound, sbErr: ErrProviderNotFound, wantRetry: true,
		},
		{
			name:   "create_404_sandbox_404_escalates_after_expiry_retaining_binding",
			action: "create", now: baseNow.Add(2 * time.Minute), deadlineAt: baseNow,
			opErr: ErrProviderNotFound, sbErr: ErrProviderNotFound,
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "outcome_unknown",
		},
		// Terminate flow rows
		{
			name:   "terminate_op_succeeded",
			action: "terminate", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opEv:        ProviderOperationEvidence{State: "succeeded", ProviderOperationID: "pop-2", ObservedAt: baseNow},
			wantOutcome: PrimaryObservationTerminateSucceeded, wantOpState: "succeeded",
		},
		{
			name:   "terminate_op_running_after_expiry_sandbox_terminated_succeeds",
			action: "terminate", now: baseNow.Add(2 * time.Minute), deadlineAt: baseNow,
			opEv:        ProviderOperationEvidence{State: "running"},
			sb:          PrimarySandboxStatus{ObservedState: "terminated", Generation: 2, ObservedAt: baseNow},
			wantOutcome: PrimaryObservationTerminateSucceeded, wantOpState: "succeeded", wantSyncGen: 2,
		},
		{
			name:   "terminate_outcome_unknown_sandbox_terminating_immediate_escalate",
			action: "terminate", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opEv:        ProviderOperationEvidence{State: "outcome_unknown"},
			sb:          PrimarySandboxStatus{ObservedState: "terminating", Generation: 2, ObservedAt: baseNow},
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "failed", wantSyncGen: 2,
		},
		{
			name:   "terminate_failed_sandbox_terminating_retries_before_expiry",
			action: "terminate", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opEv:      ProviderOperationEvidence{State: "failed"},
			sb:        PrimarySandboxStatus{ObservedState: "terminating", Generation: 2, ObservedAt: baseNow},
			wantRetry: true,
		},
		{
			name:   "terminate_failed_sandbox_terminating_escalates_after_expiry",
			action: "terminate", now: baseNow.Add(2 * time.Minute), deadlineAt: baseNow,
			opEv:        ProviderOperationEvidence{State: "failed"},
			sb:          PrimarySandboxStatus{ObservedState: "terminating", Generation: 2, ObservedAt: baseNow},
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "failed", wantSyncGen: 2,
		},
		{
			name:   "terminate_404_sandbox_404_escalates_retaining_binding",
			action: "terminate", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opErr: ErrProviderNotFound, sbErr: ErrProviderNotFound,
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "failed",
		},
		{
			name:   "terminate_outcome_unknown_sandbox_ready_escalates",
			action: "terminate", now: baseNow, deadlineAt: baseNow.Add(time.Minute),
			opEv:        ProviderOperationEvidence{State: "outcome_unknown"},
			sb:          PrimarySandboxStatus{ObservedState: "ready", Generation: 1, ObservedAt: baseNow},
			wantOutcome: PrimaryObservationEscalateManualReview, wantOpState: "failed", wantSyncGen: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeObsStore{
				work: []ProviderObservationWork{{
					TenantID: "tenant-1", WorkspaceID: "wrk-1", OperationID: "op-1", AttemptID: "out-1",
					WorkOrderID: "op-create-1", SlotKey: PrimarySlotKey, SlotGeneration: 1, FencingToken: 1,
					ProviderAction: tc.action, RuntimeProfileID: PrimaryCodingRuntimeProfile,
					SandboxID: "psb-1", ProviderRevisionID: "rev-1", DeadlineAt: tc.deadlineAt,
				}},
			}
			prov := &fakePrimaryProvider{
				obsOpFn:      func(ProviderObservationWork) (ProviderOperationEvidence, error) { return tc.opEv, tc.opErr },
				obsSandboxFn: func(ProviderObservationWork) (PrimarySandboxStatus, error) { return tc.sb, tc.sbErr },
			}
			rec, err := NewPrimaryReconciler(store, prov, &testSeqIDs{}, "rec-worker", 10*time.Second, 50*time.Millisecond, 1, func() time.Time { return tc.now })
			if err != nil {
				t.Fatal(err)
			}
			settled, err := rec.ReconcileOnce(context.Background())
			if err != nil {
				t.Fatalf("ReconcileOnce: %v", err)
			}
			if tc.wantRetry {
				if store.retries != 1 || len(store.decisions) != 0 || settled != 0 {
					t.Fatalf("expected retry, got retries=%d decisions=%+v settled=%d", store.retries, store.decisions, settled)
				}
				return
			}
			if store.retries != 0 || len(store.decisions) != 1 || settled != 1 {
				t.Fatalf("expected 1 decision with 0 retries, got retries=%d decisions=%+v settled=%d", store.retries, store.decisions, settled)
			}
			got := store.decisions[0]
			if got.Outcome != tc.wantOutcome || got.OperationState != tc.wantOpState || got.SyncProviderGeneration != tc.wantSyncGen {
				t.Fatalf("got decision %+v, want outcome=%s opState=%s syncGen=%d", got, tc.wantOutcome, tc.wantOpState, tc.wantSyncGen)
			}
		})
	}
}

type mockCreateLifecycleStore struct {
	lookupResult CreateWorkspaceResult
	lookupFound  bool
	lookupErr    error
	createCalled bool
	desiredCmd   SetWorkspaceDesiredStateCommand
}

func (m *mockCreateLifecycleStore) LookupCreateWorkspaceIdempotency(context.Context, string, ActorRef, string, string, string, [32]byte) (CreateWorkspaceResult, bool, error) {
	return m.lookupResult, m.lookupFound, m.lookupErr
}
func (m *mockCreateLifecycleStore) CreateWorkspace(context.Context, CreateWorkspaceCommand) (CreateWorkspaceResult, error) {
	m.createCalled = true
	return CreateWorkspaceResult{}, nil
}
func (m *mockCreateLifecycleStore) ListWorkspaces(context.Context, string, ActorRef, string, int) ([]Workspace, string, error) {
	return nil, "", nil
}
func (m *mockCreateLifecycleStore) GetWorkspace(context.Context, string, string) (Workspace, error) {
	return Workspace{}, nil
}
func (m *mockCreateLifecycleStore) GetOperation(context.Context, string, string) (Operation, error) {
	return Operation{}, nil
}
func (m *mockCreateLifecycleStore) SetWorkspaceDesiredState(_ context.Context, cmd SetWorkspaceDesiredStateCommand) (CreateWorkspaceResult, error) {
	m.desiredCmd = cmd
	return CreateWorkspaceResult{Operation: Operation{ID: cmd.OperationID, Type: "set_workspace_desired_state", WorkspaceID: cmd.WorkspaceID, State: "accepted", ReconciliationStatus: "pending"}}, nil
}

type failingLifetimePolicy struct {
	called   bool
	lifetime time.Duration
	err      error
}

func (p *failingLifetimePolicy) AuthorizePrimarySlot(context.Context, SlotSpec) error {
	p.called = true
	return p.err
}
func (p *failingLifetimePolicy) AuthorizePrimarySlotWithLifetime(_ context.Context, _ SlotSpec, d time.Duration) error {
	p.called = true
	p.lifetime = d
	return p.err
}

func TestApplicationCreateIdempotencyBeforePolicyAndDesiredState(t *testing.T) {
	actor := ActorRef{Type: ActorHuman, ID: "user-1"}
	req := CreateWorkspaceRequest{
		DisplayName:     "coding-ws",
		LifetimeSeconds: 1800,
		PrimarySlot: SlotSpec{
			SlotKey: PrimarySlotKey, Kind: "code", ProfileID: "coding-shell-v1", DesiredState: "ready",
			RequiredCapabilities: []CapabilityRequirement{{CapabilityID: "sandbox.exec", Version: "1.0.0", ProfileID: "exec-v1"}},
		},
	}

	// H1: Default disabled (prePolicyIdempotency=false) MUST evaluate policy BEFORE
	// querying idempotency so disabled deployments return 422 unconditionally (never 202/409/503).
	disabledStore := &mockCreateLifecycleStore{
		lookupFound:  true,
		lookupResult: CreateWorkspaceResult{Operation: Operation{ID: "op-stale-replay"}, Replay: true},
	}
	disabledPolicy := &failingLifetimePolicy{err: ErrCapabilityUnsupported}
	disabledApp, err := NewApplication(disabledStore, disabledPolicy, &testSeqIDs{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disabledApp.CreateWorkspace(context.Background(), "tenant-1", actor, "idem-disabled", req); !errors.Is(err, ErrCapabilityUnsupported) || !disabledPolicy.called {
		t.Fatalf("H1: disabled app must hit policy (422) before idempotency lookup, got err=%v policyCalled=%v", err, disabledPolicy.called)
	}
	disabledStore.lookupErr = ErrStoreUnavailable
	disabledPolicy.called = false
	if _, err := disabledApp.CreateWorkspace(context.Background(), "tenant-1", actor, "idem-disabled-err", req); !errors.Is(err, ErrCapabilityUnsupported) || !disabledPolicy.called {
		t.Fatalf("H1: disabled app must ignore lookup store error and return 422, got err=%v policyCalled=%v", err, disabledPolicy.called)
	}

	// Enabled mode: replay succeeds BEFORE Policy is consulted (even when Provider is down).
	store := &mockCreateLifecycleStore{
		lookupFound:  true,
		lookupResult: CreateWorkspaceResult{Operation: Operation{ID: "op-replayed"}, Replay: true},
	}
	policy := &failingLifetimePolicy{err: ErrStoreUnavailable}
	app, err := NewApplication(store, policy, &testSeqIDs{})
	if err != nil {
		t.Fatal(err)
	}
	app.EnablePrePolicyIdempotencyLookup()
	res, err := app.CreateWorkspace(context.Background(), "tenant-1", actor, "idem-1", req)
	if err != nil || !res.Replay || res.Operation.ID != "op-replayed" || policy.called || store.createCalled {
		t.Fatalf("unexpected replay result=%+v err=%v policyCalled=%v createCalled=%v", res, err, policy.called, store.createCalled)
	}

	// Non-replay forwards exact lifetime to AuthorizePrimarySlotWithLifetime.
	store.lookupFound = false
	policy.err = nil
	if _, err := app.CreateWorkspace(context.Background(), "tenant-1", actor, "idem-2", req); err != nil {
		t.Fatal(err)
	}
	if !policy.called || policy.lifetime != 1800*time.Second || !store.createCalled {
		t.Fatalf("expected policy called with 1800s and store CreateWorkspace called, got called=%v lifetime=%v", policy.called, policy.lifetime)
	}

	// SetWorkspaceDesiredState rejects non-terminated desired_state and forwards valid terminate.
	if _, err := app.SetWorkspaceDesiredState(context.Background(), "tenant-1", actor, "wrk-1", "idem-3", SetWorkspaceDesiredStateRequest{
		ExpectedVersion: 1, DesiredState: "suspended", Reason: "pause",
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for suspended, got %v", err)
	}
	termRes, err := app.SetWorkspaceDesiredState(context.Background(), "tenant-1", actor, "wrk-1", "idem-4", SetWorkspaceDesiredStateRequest{
		ExpectedVersion: 2, DesiredState: "terminated", Reason: "done",
	})
	if err != nil || termRes.Operation.Type != "set_workspace_desired_state" || store.desiredCmd.Path != "/api/v1/workspaces/wrk-1/desired-state" {
		t.Fatalf("unexpected desired-state result=%+v cmd=%+v err=%v", termRes, store.desiredCmd, err)
	}
}

type m9DispatchStore struct {
	createWork    []ReconcileWork
	lifecycleWork []ReconcileWork
	recorded      []ProviderOperationEvidence
}

func (s *m9DispatchStore) LeasePrimaryCreateWork(context.Context, string, time.Duration, int) ([]ReconcileWork, error) {
	out := append([]ReconcileWork(nil), s.createWork...)
	s.createWork = nil
	return out, nil
}
func (s *m9DispatchStore) LeasePrimaryLifecycleWork(context.Context, string, time.Duration, int) ([]ReconcileWork, error) {
	out := append([]ReconcileWork(nil), s.lifecycleWork...)
	s.lifecycleWork = nil
	return out, nil
}
func (s *m9DispatchStore) PreparePrimaryCreateAttempt(context.Context, ReconcileWork, PreparedDispatch) error {
	return nil
}
func (s *m9DispatchStore) PreparePrimaryTerminateAttempt(context.Context, ReconcileWork, PreparedDispatch, int64) error {
	return nil
}
func (s *m9DispatchStore) RecordPreparedDispatchEvidence(_ context.Context, _ ReconcileWork, ev ProviderOperationEvidence, _ bool, _ string) error {
	s.recorded = append(s.recorded, ev)
	return nil
}
func (s *m9DispatchStore) RecordPreparedTerminateGenerationConflict(context.Context, ReconcileWork, PrimaryTerminateConflictDecision, string) error {
	return nil
}
func (s *m9DispatchStore) FailUnpreparedPrimaryCreate(context.Context, ReconcileWork, string, string) error {
	return nil
}
func (s *m9DispatchStore) CompleteUnpreparedPrimaryTermination(context.Context, ReconcileWork, int64, time.Time, string) error {
	return nil
}
func (s *m9DispatchStore) EscalateUnpreparedPrimaryTerminate(context.Context, ReconcileWork, string, string) error {
	return nil
}
func (s *m9DispatchStore) RetryPrimaryWork(context.Context, ReconcileWork, string, time.Duration, int, string) error {
	return nil
}

func TestPrimaryDispatchersRejectPersistedPreparedMismatchM9(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	deadline := now.Add(2 * time.Minute)
	validCreatePrepared := func() *PreparedDispatch {
		return &PreparedDispatch{
			TenantID: "tenant-1", Action: "create", SandboxID: "psb-1",
			RuntimeProfileID: PrimaryCodingRuntimeProfile, ProviderRevisionID: "rev-1",
			WorkOrderID: "op-create-1", OperationID: "op-create-1", AttemptID: "out-create-1",
			FencingToken: 1, RequestDigest: "sha256:aaa", Method: "POST", Path: "/v1/sandboxes",
			RequestBodyBase64: "e30=", DeadlineAt: deadline,
		}
	}
	createCases := []struct {
		name   string
		mutate func(*PreparedDispatch)
	}{
		{"digest_mismatch", func(p *PreparedDispatch) { p.RequestDigest = "sha256:tampered" }},
		{"deadline_mismatch", func(p *PreparedDispatch) { p.DeadlineAt = deadline.Add(time.Minute) }},
		{"sandbox_mismatch", func(p *PreparedDispatch) { p.SandboxID = "psb-other" }},
		{"path_mismatch", func(p *PreparedDispatch) { p.Path = "/v1/sandboxes/other" }},
		{"revision_mismatch", func(p *PreparedDispatch) { p.ProviderRevisionID = "rev-other" }},
	}
	for _, tc := range createCases {
		t.Run("create_"+tc.name, func(t *testing.T) {
			prep := validCreatePrepared()
			tc.mutate(prep)
			dispatchCalls := 0
			prov := &fakePrimaryProvider{
				dispatchFn: func(PreparedDispatch) (ProviderOperationEvidence, error) {
					dispatchCalls++
					return ProviderOperationEvidence{}, nil
				},
			}
			store := &m9DispatchStore{
				createWork: []ReconcileWork{{
					TenantID: "tenant-1", OutboxID: "out-create-1", WorkspaceID: "wrk-1",
					OperationID: "op-create-1", AttemptID: "out-create-1", WorkOrderID: "op-create-1",
					SlotKey: PrimarySlotKey, SlotGeneration: 1, FencingToken: 1, Action: "create",
					SandboxID: "psb-1", RuntimeProfileID: PrimaryCodingRuntimeProfile, ProviderRevisionID: "rev-1",
					AttemptRequestDigest: "sha256:aaa", AttemptDeadlineAt: deadline, Prepared: prep,
				}},
			}
			disp, err := NewPrimaryCreateDispatcher(store, prov, &testSeqIDs{}, "w-m9-create", 10*time.Second, 50*time.Millisecond, 3, 1, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			if _, err := disp.DispatchOnce(context.Background()); err != nil {
				t.Fatalf("DispatchOnce: %v", err)
			}
			if dispatchCalls != 0 || len(store.recorded) != 1 || store.recorded[0].State != "outcome_unknown" || store.recorded[0].ErrorCode != "invalid_prepared_dispatch" {
				t.Fatalf("M9 create(%s): dispatchCalls=%d recorded=%+v", tc.name, dispatchCalls, store.recorded)
			}
		})
	}

	validTermPrepared := func() *PreparedDispatch {
		return &PreparedDispatch{
			TenantID: "tenant-1", Action: "terminate", SandboxID: "psb-1",
			RuntimeProfileID: PrimaryCodingRuntimeProfile, ProviderRevisionID: "rev-1",
			WorkOrderID: "op-create-1", OperationID: "op-term-1", AttemptID: "out-term-1",
			FencingToken: 2, RequestDigest: "sha256:bbb", Method: "POST", Path: "/v1/sandboxes/psb-1:terminate",
			RequestBodyBase64: "e30=", DeadlineAt: deadline,
		}
	}
	termCases := []struct {
		name   string
		mutate func(*PreparedDispatch)
	}{
		{"work_order_mismatch", func(p *PreparedDispatch) { p.WorkOrderID = "op-wrong" }},
		{"sandbox_mismatch", func(p *PreparedDispatch) { p.SandboxID = "psb-other" }},
		{"runtime_profile_mismatch", func(p *PreparedDispatch) { p.RuntimeProfileID = "other-profile" }},
		{"path_mismatch", func(p *PreparedDispatch) { p.Path = "/v1/sandboxes/psb-other:terminate" }},
		{"digest_mismatch", func(p *PreparedDispatch) { p.RequestDigest = "sha256:tampered" }},
		{"deadline_mismatch", func(p *PreparedDispatch) { p.DeadlineAt = deadline.Add(time.Minute) }},
	}
	for _, tc := range termCases {
		t.Run("terminate_"+tc.name, func(t *testing.T) {
			prep := validTermPrepared()
			tc.mutate(prep)
			dispatchCalls := 0
			prov := &fakePrimaryProvider{
				dispatchFn: func(PreparedDispatch) (ProviderOperationEvidence, error) {
					dispatchCalls++
					return ProviderOperationEvidence{}, nil
				},
			}
			store := &m9DispatchStore{
				lifecycleWork: []ReconcileWork{{
					TenantID: "tenant-1", OutboxID: "out-term-1", WorkspaceID: "wrk-1",
					OperationID: "op-term-1", AttemptID: "out-term-1", WorkOrderID: "op-create-1",
					SlotKey: PrimarySlotKey, SlotGeneration: 2, PreviousGeneration: 1, FencingToken: 2, Action: "terminate",
					SandboxID: "psb-1", RuntimeProfileID: PrimaryCodingRuntimeProfile, ProviderRevisionID: "rev-1",
					AttemptRequestDigest: "sha256:bbb", AttemptDeadlineAt: deadline, Prepared: prep,
				}},
			}
			disp, err := NewPrimaryLifecycleDispatcher(store, prov, &testSeqIDs{}, "w-m9-term", 10*time.Second, 50*time.Millisecond, 3, 1, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			if _, err := disp.DispatchOnce(context.Background()); err != nil {
				t.Fatalf("DispatchOnce: %v", err)
			}
			if dispatchCalls != 0 || len(store.recorded) != 1 || store.recorded[0].State != "outcome_unknown" || store.recorded[0].ErrorCode != "invalid_prepared_dispatch" {
				t.Fatalf("M9 terminate(%s): dispatchCalls=%d recorded=%+v", tc.name, dispatchCalls, store.recorded)
			}
		})
	}
}
