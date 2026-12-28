//go:build integration

package productpostgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shell-echo/sandbox/product"
	productprovider "github.com/shell-echo/sandbox/product/adapter/provider"
	providerv1 "github.com/shell-echo/sandbox/providerapi/v1"
)

type shiftedTestClock struct{ t time.Time }

func (c shiftedTestClock) Now() time.Time { return c.t }

func primaryCodingSlotSpec() product.SlotSpec {
	return product.SlotSpec{
		SlotKey:      product.PrimarySlotKey,
		Kind:         "code",
		ProfileID:    "coding-shell-v1",
		DesiredState: "ready",
		RequiredCapabilities: []product.CapabilityRequirement{
			{CapabilityID: "sandbox.exec", Version: "1.0.0", ProfileID: "exec-v1"},
		},
	}
}

func TestIntegrationPrimaryLifecyclePreparedChecksQuotaAndHandover(t *testing.T) {
	ctx := context.Background()
	pool := integrationProductPool(t)
	applyProductMigrations(t, pool)
	const tenantID = "tenant-primary-lifecycle-b5"
	cleanupProductTenant(t, pool, tenantID)
	t.Cleanup(func() { cleanupProductTenant(t, pool, tenantID) })

	store, err := New(pool, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ids := product.CryptoIDGenerator{}
	actor := product.ActorRef{Type: product.ActorHuman, ID: "primary-owner"}
	digest := sha256.Sum256([]byte("req-1"))

	// Enforce tight quota max_workspaces = 1 to verify observed_state <> 'terminated'.
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.tenant_quotas (tenant_id, max_workspaces, max_sessions, max_active_transfers, updated_at)
VALUES ($1, 1, 10, 10, clock_timestamp())
ON CONFLICT (tenant_id) DO UPDATE SET max_workspaces = 1, updated_at = clock_timestamp()`, tenantID); err != nil {
		t.Fatal(err)
	}

	wsID, _ := ids.NewID("wrk")
	opID, _ := ids.NewID("op")
	evID, _ := ids.NewID("evt")
	outID, _ := ids.NewID("out")
	if _, err := store.CreateWorkspace(ctx, product.CreateWorkspaceCommand{
		TenantID: tenantID, Actor: actor, Method: product.CreateWorkspaceMethod, Path: product.CreateWorkspacePath,
		IdempotencyKey: "idem-primary-1", RequestDigest: digest,
		WorkspaceID: wsID, OperationID: opID, EventID: evID, OutboxID: outID,
		DisplayName: "primary-test", Lifetime: time.Hour, PrimarySlot: primaryCodingSlotSpec(),
	}); err != nil {
		t.Fatalf("CreateWorkspace #1: %v", err)
	}

	// Verify LookupCreateWorkspaceIdempotency replay & conflict.
	replayed, found, err := store.LookupCreateWorkspaceIdempotency(ctx, tenantID, actor, product.CreateWorkspaceMethod, product.CreateWorkspacePath, "idem-primary-1", digest)
	if err != nil || !found || !replayed.Replay || replayed.Operation.ID != opID {
		t.Fatalf("LookupCreateWorkspaceIdempotency replay: res=%+v found=%v err=%v", replayed, found, err)
	}
	badDigest := sha256.Sum256([]byte("different"))
	if _, _, err := store.LookupCreateWorkspaceIdempotency(ctx, tenantID, actor, product.CreateWorkspaceMethod, product.CreateWorkspacePath, "idem-primary-1", badDigest); !errors.Is(err, product.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}

	// Quota must block #2 while #1 is not observed terminated.
	wsID2, _ := ids.NewID("wrk")
	opID2, _ := ids.NewID("op")
	evID2, _ := ids.NewID("evt")
	outID2, _ := ids.NewID("out")
	if _, err := store.CreateWorkspace(ctx, product.CreateWorkspaceCommand{
		TenantID: tenantID, Actor: actor, Method: product.CreateWorkspaceMethod, Path: product.CreateWorkspacePath,
		IdempotencyKey: "idem-primary-2", RequestDigest: badDigest,
		WorkspaceID: wsID2, OperationID: opID2, EventID: evID2, OutboxID: outID2,
		DisplayName: "primary-test-2", Lifetime: time.Hour, PrimarySlot: primaryCodingSlotSpec(),
	}); !errors.Is(err, product.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded while #1 active, got %v", err)
	}

	// B11: Lease token A acquires, expires, token B acquires -> token A gets ErrLeaseLost.
	workA, err := store.LeasePrimaryCreateWork(ctx, "worker-token-A", 30*time.Second, 1)
	if err != nil || len(workA) != 1 || workA[0].WorkspaceID != wsID {
		t.Fatalf("LeasePrimaryCreateWork A: work=%+v err=%v", workA, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.outbox SET lease_expires_at = clock_timestamp() - interval '5 seconds' WHERE tenant_id=$1 AND outbox_id=$2`, tenantID, outID); err != nil {
		t.Fatal(err)
	}
	workB, err := store.LeasePrimaryCreateWork(ctx, "worker-token-B", 30*time.Second, 1)
	if err != nil || len(workB) != 1 || workB[0].LeaseOwner != "worker-token-B" {
		t.Fatalf("LeasePrimaryCreateWork B: work=%+v err=%v", workB, err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	prep := product.PreparedDispatch{
		TenantID:           tenantID,
		Action:             "create",
		SandboxID:          "psb-" + wsID,
		RuntimeProfileID:   product.PrimaryCodingRuntimeProfile,
		ProviderRevisionID: "rev-test-primary-1",
		WorkOrderID:        opID,
		OperationID:        opID,
		AttemptID:          outID,
		FencingToken:       1,
		PolicyDigest:       "sha256:" + strings.Repeat("c", 64),
		RequestContractID:  "urn:shell-echo:sandbox:request:create:v1",
		RequestDigest:      "sha256:" + strings.Repeat("a", 64),
		Method:             "POST",
		Path:               "/v1/sandboxes",
		RequestBodyBase64:  base64.StdEncoding.EncodeToString([]byte(`{}`)),
		DeadlineAt:         now.Add(2 * time.Minute),
	}
	if err := store.PreparePrimaryCreateAttempt(ctx, workA[0], prep); !errors.Is(err, product.ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost for stale token A, got %v", err)
	}
	// H5: First-time Prepare with already-expired deadline MUST fail closed with ErrInvalid and ZERO rows inserted!
	expiredPrep := prep
	expiredPrep.DeadlineAt = now.Add(-time.Minute)
	if err := store.PreparePrimaryCreateAttempt(ctx, workB[0], expiredPrep); !errors.Is(err, product.ErrInvalid) {
		t.Fatalf("H5: expected ErrInvalid for expired first-time Create prepare, got %v", err)
	}
	var attCount, bindCount int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM sandbox_product.product_operation_attempts WHERE tenant_id=$1 AND operation_id=$2),
		(SELECT count(*) FROM sandbox_product.provider_bindings WHERE tenant_id=$1 AND workspace_id=$3)`,
		tenantID, opID, wsID).Scan(&attCount, &bindCount); err != nil {
		t.Fatal(err)
	}
	if attCount != 0 || bindCount != 0 {
		t.Fatalf("H5: expired first-time Create prepare leaked rows: attempts=%d bindings=%d", attCount, bindCount)
	}

	if err := store.PreparePrimaryCreateAttempt(ctx, workB[0], prep); err != nil {
		t.Fatalf("PreparePrimaryCreateAttempt B: %v", err)
	}

	// B2/B3: Backdate BOTH prepared attempt (created_at & deadline_at in past) AND workspaces.lease_expires_at in past ->
	// UPDATE via RecordPreparedDispatchEvidence MUST pass CHECK & preserve deadline_at!
	backdatedCreated := now.Add(-10 * time.Minute)
	backdatedDeadline := now.Add(-5 * time.Minute)
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.product_operation_attempts
SET created_at=$1, updated_at=$1, deadline_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND attempt_id=$5`, backdatedCreated, backdatedDeadline, tenantID, opID, outID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.workspaces
SET created_at=$1, lease_expires_at=$2
WHERE tenant_id=$3 AND workspace_id=$4`, backdatedCreated, backdatedDeadline, tenantID, wsID); err != nil {
		t.Fatal(err)
	}

	// Re-lease prepared Create to verify M9 DB-projected AttemptRequestDigest, AttemptDeadlineAt & SandboxID.
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.outbox SET lease_expires_at = clock_timestamp() - interval '5 seconds' WHERE tenant_id=$1 AND outbox_id=$2`, tenantID, outID); err != nil {
		t.Fatal(err)
	}
	workB2, err := store.LeasePrimaryCreateWork(ctx, "worker-token-B2", 30*time.Second, 1)
	if err != nil || len(workB2) != 1 || workB2[0].AttemptRequestDigest != prep.RequestDigest ||
		!workB2[0].AttemptDeadlineAt.Equal(backdatedDeadline) || workB2[0].SandboxID != prep.SandboxID {
		t.Fatalf("M9 prepared create projection mismatch: work=%+v err=%v", workB2, err)
	}

	evtB2, _ := ids.NewID("evt")
	if err := store.RecordPreparedDispatchEvidence(ctx, workB2[0], product.ProviderOperationEvidence{
		ProviderRevisionID: prep.ProviderRevisionID, RuntimeProfileID: prep.RuntimeProfileID,
		SandboxID: prep.SandboxID, RequestDigest: prep.RequestDigest,
		State: "outcome_unknown", ErrorCode: "dispatch_deadline_expired", OutcomeUnknown: true, ObservedAt: now,
	}, false, evtB2); err != nil {
		t.Fatalf("B2/B3 RecordPreparedDispatchEvidence UPDATE on expired prepared attempt failed: %v", err)
	}
	var preservedDeadline time.Time
	var b2AttState string
	if err := pool.QueryRow(ctx, `SELECT deadline_at, state FROM sandbox_product.product_operation_attempts WHERE tenant_id=$1 AND operation_id=$2 AND attempt_id=$3`,
		tenantID, opID, outID).Scan(&preservedDeadline, &b2AttState); err != nil {
		t.Fatal(err)
	}
	if !preservedDeadline.Equal(backdatedDeadline) || b2AttState != "outcome_unknown" {
		t.Fatalf("B2/B3 expected preserved deadline=%v state=outcome_unknown, got %v %s", backdatedDeadline, preservedDeadline, b2AttState)
	}

	// LeasePrimaryObservations must claim the handed-off attempt AND project persisted backdatedDeadline & WorkOrderID.
	obsWork, err := store.LeasePrimaryObservations(ctx, "rec-token-1", 30*time.Second, 1)
	if err != nil || len(obsWork) != 1 {
		t.Fatalf("LeasePrimaryObservations(B2/B3): work=%+v err=%v", obsWork, err)
	}
	if obsWork[0].WorkOrderID != opID || !obsWork[0].DeadlineAt.Equal(backdatedDeadline) || obsWork[0].RuntimeProfileID != product.PrimaryCodingRuntimeProfile {
		t.Fatalf("unexpected obsWork projection: %+v (want deadline=%v)", obsWork[0], backdatedDeadline)
	}

	// H6: Mismatched SandboxID or stale LeaseOwner must return ErrLeaseLost and roll back all tables!
	badSandboxObs := obsWork[0]
	badSandboxObs.SandboxID = "psb-wrong-sandbox"
	evtBad, _ := ids.NewID("evt")
	if err := store.RecordPrimaryObservation(ctx, badSandboxObs, product.PrimaryObservationDecision{
		Outcome: product.PrimaryObservationCreateFailedRetireBinding, OperationState: "failed",
		AttemptState: "failed", AttemptOutcome: "known", ErrorCode: "sandbox_terminated", ObservedAt: now,
	}, evtBad); !errors.Is(err, product.ErrLeaseLost) {
		t.Fatalf("H6: expected ErrLeaseLost for mismatched SandboxID, got %v", err)
	}

	// B5: ObserveSandbox == terminated -> PrimaryObservationCreateFailedRetireBinding retires binding -> Case 2 frees quota!
	evtB5, _ := ids.NewID("evt")
	if err := store.RecordPrimaryObservation(ctx, obsWork[0], product.PrimaryObservationDecision{
		Outcome:        product.PrimaryObservationCreateFailedRetireBinding,
		OperationState: "failed",
		AttemptState:   "failed",
		AttemptOutcome: "known",
		ErrorCode:      "sandbox_terminated",
		ObservedAt:     now,
	}, evtB5); err != nil {
		t.Fatalf("RecordPrimaryObservation(B5): %v", err)
	}
	// Verify both reconcile lease cols cleared AND binding retired AND workspace=failed.
	var leaseOwner *string
	var leaseExp *time.Time
	var bindingCurrent bool
	if err := pool.QueryRow(ctx, `SELECT a.reconcile_lease_owner, a.reconcile_lease_expires_at, b.current
FROM sandbox_product.product_operation_attempts a
JOIN sandbox_product.provider_bindings b ON b.tenant_id=a.tenant_id AND b.create_operation_id=a.operation_id
WHERE a.tenant_id=$1 AND a.operation_id=$2`, tenantID, opID).Scan(&leaseOwner, &leaseExp, &bindingCurrent); err != nil {
		t.Fatal(err)
	}
	if leaseOwner != nil || leaseExp != nil || bindingCurrent {
		t.Fatalf("expected cleared lease cols & retired binding, got owner=%v exp=%v current=%v", leaseOwner, leaseExp, bindingCurrent)
	}

	// Case 2 Terminate on failed workspace with retired binding -> immediately terminates & frees quota!
	wsNow, err := store.GetWorkspace(ctx, tenantID, wsID)
	if err != nil || wsNow.ObservedState != "failed" {
		t.Fatalf("expected workspace failed, got %+v err=%v", wsNow, err)
	}
	termOpID, _ := ids.NewID("op")
	termEvID, _ := ids.NewID("evt")
	termOutID, _ := ids.NewID("out")
	termAudID, _ := ids.NewID("aud")
	termRes, err := store.SetWorkspaceDesiredState(ctx, product.SetWorkspaceDesiredStateCommand{
		TenantID: tenantID, Actor: actor, Method: "POST", Path: "/api/v1/workspaces/" + wsID + "/desired-state",
		IdempotencyKey: "idem-term-case2", RequestDigest: sha256.Sum256([]byte("term-case2")),
		WorkspaceID: wsID, OperationID: termOpID, EventID: termEvID, OutboxID: termOutID, AuditID: termAudID,
		ExpectedVersion: wsNow.Version, DesiredState: "terminated", Reason: "cleanup_raw_user_reason",
	})
	if err != nil || termRes.Operation.State != "succeeded" || termRes.Operation.ReconciliationStatus != "complete" {
		t.Fatalf("Case 2 Terminate failed: res=%+v err=%v", termRes, err)
	}
	// Verify security_audit uses fixed safe reason_code (NEVER raw caller reason!).
	var auditReason string
	if err := pool.QueryRow(ctx, `SELECT reason_code FROM sandbox_product.security_audit WHERE event_id=$1`, termAudID).Scan(&auditReason); err != nil {
		t.Fatal(err)
	}
	if auditReason != primaryTerminationAuditReason {
		t.Fatalf("expected fixed audit reason %q, got %q", primaryTerminationAuditReason, auditReason)
	}

	// Quota is NOW freed -> CreateWorkspace #2 succeeds!
	if _, err := store.CreateWorkspace(ctx, product.CreateWorkspaceCommand{
		TenantID: tenantID, Actor: actor, Method: product.CreateWorkspaceMethod, Path: product.CreateWorkspacePath,
		IdempotencyKey: "idem-primary-2-after-free", RequestDigest: badDigest,
		WorkspaceID: wsID2, OperationID: opID2, EventID: evID2, OutboxID: outID2,
		DisplayName: "primary-test-2", Lifetime: time.Hour, PrimarySlot: primaryCodingSlotSpec(),
	}); err != nil {
		t.Fatalf("CreateWorkspace #2 after quota freed failed: %v", err)
	}

	// Verify sync 202 + succeeded (H2) -> workspace becomes active, then Case 1 Terminate + Unprepared Terminate dead-letter exits terminating -> degraded!
	w2, err := store.LeasePrimaryCreateWork(ctx, "worker-2", 30*time.Second, 1)
	if err != nil || len(w2) != 1 || w2[0].WorkspaceID != wsID2 {
		t.Fatalf("LeasePrimaryCreateWork #2: %+v err=%v", w2, err)
	}
	prep2 := prep
	prep2.SandboxID = "psb-" + wsID2
	prep2.WorkOrderID = opID2
	prep2.OperationID = opID2
	prep2.AttemptID = outID2
	if err := store.PreparePrimaryCreateAttempt(ctx, w2[0], prep2); err != nil {
		t.Fatal(err)
	}
	evSync, _ := ids.NewID("evt")
	if err := store.RecordPreparedDispatchEvidence(ctx, w2[0], product.ProviderOperationEvidence{
		ProviderRevisionID: prep2.ProviderRevisionID, RuntimeProfileID: prep2.RuntimeProfileID,
		SandboxID: prep2.SandboxID, ProviderOperationID: "pop-sync-2", RequestDigest: prep2.RequestDigest,
		State: "succeeded", ObservedAt: now,
	}, false, evSync); err != nil {
		t.Fatalf("sync succeeded create failed: %v", err)
	}
	ws2, err := store.GetWorkspace(ctx, tenantID, wsID2)
	if err != nil || ws2.ObservedState != "active" {
		t.Fatalf("expected ws2 active after sync succeeded, got %+v err=%v", ws2, err)
	}

	// Case 1 Terminate -> enqueue workspace.lifecycle -> exhaust maxAttempts=1 unprepared -> workspace=degraded, binding still current!
	tOp2, _ := ids.NewID("op")
	tEv2, _ := ids.NewID("evt")
	tOut2, _ := ids.NewID("out")
	tAud2, _ := ids.NewID("aud")
	if _, err := store.SetWorkspaceDesiredState(ctx, product.SetWorkspaceDesiredStateCommand{
		TenantID: tenantID, Actor: actor, Method: "POST", Path: "/api/v1/workspaces/" + wsID2 + "/desired-state",
		IdempotencyKey: "idem-term-ws2-1", RequestDigest: sha256.Sum256([]byte("t2-1")),
		WorkspaceID: wsID2, OperationID: tOp2, EventID: tEv2, OutboxID: tOut2, AuditID: tAud2,
		ExpectedVersion: ws2.Version, DesiredState: "terminated", Reason: "done",
	}); err != nil {
		t.Fatalf("Case 1 Terminate ws2: %v", err)
	}
	lcWork, err := store.LeasePrimaryLifecycleWork(ctx, "lc-w1", 30*time.Second, 1)
	if err != nil || len(lcWork) != 1 || lcWork[0].WorkOrderID != opID2 || lcWork[0].PreviousGeneration != 1 || lcWork[0].SlotGeneration != 2 {
		t.Fatalf("LeasePrimaryLifecycleWork: %+v err=%v", lcWork, err)
	}
	evTermDL, _ := ids.NewID("evt")
	if err := store.RetryPrimaryWork(ctx, lcWork[0], "provider_unavailable", 10*time.Millisecond, 1, evTermDL); err != nil {
		t.Fatalf("unprepared terminate dead-letter: %v", err)
	}
	ws2AfterDL, err := store.GetWorkspace(ctx, tenantID, wsID2)
	if err != nil || ws2AfterDL.ObservedState != "degraded" {
		t.Fatalf("expected degraded after unprepared terminate dead-letter, got %+v err=%v", ws2AfterDL, err)
	}
	var termAttemptCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox_product.product_operation_attempts WHERE tenant_id=$1 AND operation_id=$2`, tenantID, tOp2).Scan(&termAttemptCount); err != nil {
		t.Fatal(err)
	}
	if termAttemptCount != 0 {
		t.Fatalf("expected 0 fake terminate attempt rows on unprepared dead-letter, got %d", termAttemptCount)
	}

	// B10 + H5 + B12 + B7/B8 in real PostgreSQL:
	// Step A: Re-issue Case 1 Terminate on degraded ws2 (still holds current binding & quota).
	tOp3, _ := ids.NewID("op")
	tEv3, _ := ids.NewID("evt")
	tOut3, _ := ids.NewID("out")
	tAud3, _ := ids.NewID("aud")
	if _, err := store.SetWorkspaceDesiredState(ctx, product.SetWorkspaceDesiredStateCommand{
		TenantID: tenantID, Actor: actor, Method: "POST", Path: "/api/v1/workspaces/" + wsID2 + "/desired-state",
		IdempotencyKey: "idem-term-ws2-b12", RequestDigest: sha256.Sum256([]byte("t2-b12")),
		WorkspaceID: wsID2, OperationID: tOp3, EventID: tEv3, OutboxID: tOut3, AuditID: tAud3,
		ExpectedVersion: ws2AfterDL.Version, DesiredState: "terminated", Reason: "retry",
	}); err != nil {
		t.Fatalf("Case 1 Terminate ws2 #2: %v", err)
	}
	lcWork2, err := store.LeasePrimaryLifecycleWork(ctx, "lc-w2", 30*time.Second, 1)
	if err != nil || len(lcWork2) != 1 || lcWork2[0].DBNow.IsZero() {
		t.Fatalf("LeasePrimaryLifecycleWork #2 (H5 DBNow): %+v err=%v", lcWork2, err)
	}
	// H5: Prove Terminate deadline_at derives from DB clock_timestamp() (dbNow + 2m) even when app clock is shifted +30m!
	_, shiftedPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shiftedDigest := "sha256:" + strings.Repeat("a", 64)
	shiftedClient, err := productprovider.New(productprovider.Config{
		Origin:               "https://provider.example.test:8443",
		HTTPClient:           http.DefaultClient,
		ExpectedRevisionID:   productprovider.LockedProviderRevision,
		ExpectedTree:         productprovider.LockedProviderTree,
		ProviderResolutionID: "prod-h5",
		Clock:                shiftedTestClock{t: time.Now().UTC().Add(30 * time.Minute)},
		Authority: productprovider.Authority{
			Issuer: "https://product.test", Subject: "spiffe://product/client",
			Audience: "urn:shell-echo:sandbox:provider-instance:h5", KeyID: "k1", PrivateKey: shiftedPriv,
		},
		Profiles: []productprovider.Profile{{
			ProductProfileID: "coding-shell-v1", RuntimeProfileID: product.PrimaryCodingRuntimeProfile,
			ImageReference: "127.0.0.1:5000/img@" + shiftedDigest, ImageDigest: shiftedDigest,
			Architecture: providerv1.ArchitectureAMD64, CPUMillis: 1000, MemoryBytes: 512 << 20, EphemeralBytes: 1 << 30, PIDsLimit: 128,
			BaseRevisionID: "base-v1", BaseRevisionDigest: "sha256:" + strings.Repeat("b", 64), PolicyDigest: "sha256:" + strings.Repeat("c", 64),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shiftedClient.Close() }()
	dbDerivedTerm, err := shiftedClient.BuildPreparedTerminateRequest(ctx, lcWork2[0], 2)
	if err != nil {
		t.Fatalf("H5 BuildPreparedTerminateRequest: %v", err)
	}
	wantDBDeadline := lcWork2[0].DBNow.UTC().Truncate(time.Second).Add(2 * time.Minute)
	if !dbDerivedTerm.DeadlineAt.Equal(wantDBDeadline) {
		t.Fatalf("H5: Terminate deadline must equal dbNow+2m (%v), got %v", wantDBDeadline, dbDerivedTerm.DeadlineAt)
	}

	prepTerm := product.PreparedDispatch{
		TenantID: tenantID, Action: "terminate", SandboxID: lcWork2[0].SandboxID,
		RuntimeProfileID: lcWork2[0].RuntimeProfileID, ProviderRevisionID: lcWork2[0].ProviderRevisionID,
		WorkOrderID: lcWork2[0].WorkOrderID, OperationID: lcWork2[0].OperationID, AttemptID: lcWork2[0].AttemptID,
		FencingToken: lcWork2[0].FencingToken, ExpectedGeneration: 2, PolicyDigest: prep.PolicyDigest,
		RequestContractID: "urn:shell-echo:sandbox:request:terminate:v1",
		RequestDigest:     "sha256:" + strings.Repeat("d", 64),
		Method:            "POST", Path: "/v1/sandboxes/" + lcWork2[0].SandboxID + ":terminate",
		RequestBodyBase64: base64.StdEncoding.EncodeToString([]byte(`{}`)),
		DeadlineAt:        now.Add(-time.Minute),
	}
	// H5: Expired first-time Terminate prepare MUST fail closed with ErrInvalid!
	if err := store.PreparePrimaryTerminateAttempt(ctx, lcWork2[0], prepTerm, 2); !errors.Is(err, product.ErrInvalid) {
		t.Fatalf("H5: expected ErrInvalid for expired Terminate prepare, got %v", err)
	}
	prepTerm.DeadlineAt = now.Add(2 * time.Minute)
	if err := store.PreparePrimaryTerminateAttempt(ctx, lcWork2[0], prepTerm, 2); err != nil {
		t.Fatalf("PreparePrimaryTerminateAttempt: %v", err)
	}
	// B12: Prepared dead-letter handover on Terminate -> outcome_unknown/reconciling!
	evtTermB12, _ := ids.NewID("evt")
	if err := store.RetryPrimaryWork(ctx, lcWork2[0], "provider_unavailable", 10*time.Millisecond, 1, evtTermB12); err != nil {
		t.Fatalf("B12 prepared terminate dead-letter handover failed: %v", err)
	}
	// B7/B8 in real Postgres: LeasePrimaryObservations -> EscalateManualReview clears BOTH reconcile lease cols,
	// retains binding.current=true & quota (CreateWorkspace #3 fails ErrQuotaExceeded), and is NEVER re-leased!
	obsTerm, err := store.LeasePrimaryObservations(ctx, "rec-b7", 30*time.Second, 1)
	if err != nil || len(obsTerm) != 1 || obsTerm[0].OperationID != tOp3 || obsTerm[0].BindingSlotGeneration != 1 {
		t.Fatalf("B7/B8 LeasePrimaryObservations (H6 BindingSlotGeneration): %+v err=%v", obsTerm, err)
	}
	// H6: Mismatched BindingSlotGeneration AND stale LeaseOwner on Terminate observation MUST return ErrLeaseLost and roll back!
	badGenObs := obsTerm[0]
	badGenObs.BindingSlotGeneration = 999
	evtBadGen, _ := ids.NewID("evt")
	if err := store.RecordPrimaryObservation(ctx, badGenObs, product.PrimaryObservationDecision{
		Outcome: product.PrimaryObservationTerminateSucceeded, OperationState: "succeeded",
		AttemptState: "succeeded", AttemptOutcome: "known", ObservedAt: now,
	}, evtBadGen); !errors.Is(err, product.ErrLeaseLost) {
		t.Fatalf("H6: expected ErrLeaseLost for mismatched BindingSlotGeneration, got %v", err)
	}
	staleOwnerObs := obsTerm[0]
	staleOwnerObs.LeaseOwner = "wrong-lease-owner"
	evtBadOwner, _ := ids.NewID("evt")
	if err := store.RecordPrimaryObservation(ctx, staleOwnerObs, product.PrimaryObservationDecision{
		Outcome: product.PrimaryObservationTerminateSucceeded, OperationState: "succeeded",
		AttemptState: "succeeded", AttemptOutcome: "known", ObservedAt: now,
	}, evtBadOwner); !errors.Is(err, product.ErrLeaseLost) {
		t.Fatalf("H6: expected ErrLeaseLost for stale LeaseOwner, got %v", err)
	}
	evtB7, _ := ids.NewID("evt")
	if err := store.RecordPrimaryObservation(ctx, obsTerm[0], product.PrimaryObservationDecision{
		Outcome: product.PrimaryObservationEscalateManualReview, OperationState: "outcome_unknown",
		AttemptState: "outcome_unknown", AttemptOutcome: "unknown", ErrorCode: "reconcile_deadline_exceeded", ObservedAt: now,
	}, evtB7); err != nil {
		t.Fatalf("B7/B8 RecordPrimaryObservation(EscalateManualReview): %v", err)
	}
	var b7Owner *string
	var b7Exp *time.Time
	var b7Current bool
	if err := pool.QueryRow(ctx, `SELECT a.reconcile_lease_owner, a.reconcile_lease_expires_at, b.current
FROM sandbox_product.product_operation_attempts a
JOIN sandbox_product.provider_bindings b ON b.tenant_id=a.tenant_id AND b.workspace_id=a.workspace_id AND b.slot_key='primary-code'
WHERE a.tenant_id=$1 AND a.operation_id=$2`, tenantID, tOp3).Scan(&b7Owner, &b7Exp, &b7Current); err != nil {
		t.Fatal(err)
	}
	if b7Owner != nil || b7Exp != nil || !b7Current {
		t.Fatalf("B7/B8 expected cleared lease cols and retained current binding, got owner=%v exp=%v current=%v", b7Owner, b7Exp, b7Current)
	}
	if nextObs, err := store.LeasePrimaryObservations(ctx, "rec-b7-again", 30*time.Second, 1); err != nil || len(nextObs) != 0 {
		t.Fatalf("B7/B8 escalated manual_review attempt must NOT be re-leased, got %+v err=%v", nextObs, err)
	}
	// Quota still held while binding current=true.
	wsID3, _ := ids.NewID("wrk")
	opID3, _ := ids.NewID("op")
	evID3, _ := ids.NewID("evt")
	outID3, _ := ids.NewID("out")
	if _, err := store.CreateWorkspace(ctx, product.CreateWorkspaceCommand{
		TenantID: tenantID, Actor: actor, Method: product.CreateWorkspaceMethod, Path: product.CreateWorkspacePath,
		IdempotencyKey: "idem-quota-still-held", RequestDigest: sha256.Sum256([]byte("ws3-held")),
		WorkspaceID: wsID3, OperationID: opID3, EventID: evID3, OutboxID: outID3,
		DisplayName: "ws3-held", Lifetime: time.Hour, PrimarySlot: primaryCodingSlotSpec(),
	}); !errors.Is(err, product.ErrQuotaExceeded) {
		t.Fatalf("B7/B8 expected quota still held (ErrQuotaExceeded), got %v", err)
	}

	// B9 SQL readback: TerminateConflictSyncAndRetry persists SyncProviderGeneration=4 on provider_bindings,
	// and the subsequent LeasePrimaryLifecycleWork reads back ProviderGeneration == 4 from PostgreSQL!
	ws2BeforeB9, err := store.GetWorkspace(ctx, tenantID, wsID2)
	if err != nil || ws2BeforeB9.ObservedState != "degraded" {
		t.Fatalf("expected ws2 degraded before B9 SQL test, got %+v err=%v", ws2BeforeB9, err)
	}
	tOpB9, _ := ids.NewID("op")
	tEvB9, _ := ids.NewID("evt")
	tOutB9, _ := ids.NewID("out")
	tAudB9, _ := ids.NewID("aud")
	if _, err := store.SetWorkspaceDesiredState(ctx, product.SetWorkspaceDesiredStateCommand{
		TenantID: tenantID, Actor: actor, Method: "POST", Path: "/api/v1/workspaces/" + wsID2 + "/desired-state",
		IdempotencyKey: "idem-term-ws2-b9", RequestDigest: sha256.Sum256([]byte("t2-b9")),
		WorkspaceID: wsID2, OperationID: tOpB9, EventID: tEvB9, OutboxID: tOutB9, AuditID: tAudB9,
		ExpectedVersion: ws2BeforeB9.Version, DesiredState: "terminated", Reason: "b9-sql",
	}); err != nil {
		t.Fatalf("Case 1 Terminate ws2 B9: %v", err)
	}
	lcWorkB9, err := store.LeasePrimaryLifecycleWork(ctx, "lc-b9", 30*time.Second, 1)
	if err != nil || len(lcWorkB9) != 1 {
		t.Fatalf("LeasePrimaryLifecycleWork B9: %+v err=%v", lcWorkB9, err)
	}
	prepTermB9 := prepTerm
	prepTermB9.OperationID = lcWorkB9[0].OperationID
	prepTermB9.AttemptID = lcWorkB9[0].AttemptID
	prepTermB9.FencingToken = lcWorkB9[0].FencingToken
	if err := store.PreparePrimaryTerminateAttempt(ctx, lcWorkB9[0], prepTermB9, 2); err != nil {
		t.Fatalf("PreparePrimaryTerminateAttempt B9: %v", err)
	}
	evtB9SQL, _ := ids.NewID("evt")
	if err := store.RecordPreparedTerminateGenerationConflict(ctx, lcWorkB9[0], product.PrimaryTerminateConflictDecision{
		Outcome: product.TerminateConflictSyncAndRetry, SyncProviderGeneration: 4,
		ErrorCode: "sandbox-generation-conflict", ObservedAt: now,
	}, evtB9SQL); err != nil {
		t.Fatalf("B9 RecordPreparedTerminateGenerationConflict(SyncAndRetry) SQL failed: %v", err)
	}

	// B10 real SQL termination via RecordPreparedTerminateGenerationConflict(TerminateConflictObservedTerminated) retires binding & frees quota!
	ws2Degraded, err := store.GetWorkspace(ctx, tenantID, wsID2)
	if err != nil || ws2Degraded.ObservedState != "degraded" {
		t.Fatalf("expected ws2 degraded before B10 SQL test, got %+v err=%v", ws2Degraded, err)
	}
	tOp4, _ := ids.NewID("op")
	tEv4, _ := ids.NewID("evt")
	tOut4, _ := ids.NewID("out")
	tAud4, _ := ids.NewID("aud")
	if _, err := store.SetWorkspaceDesiredState(ctx, product.SetWorkspaceDesiredStateCommand{
		TenantID: tenantID, Actor: actor, Method: "POST", Path: "/api/v1/workspaces/" + wsID2 + "/desired-state",
		IdempotencyKey: "idem-term-ws2-b10", RequestDigest: sha256.Sum256([]byte("t2-b10")),
		WorkspaceID: wsID2, OperationID: tOp4, EventID: tEv4, OutboxID: tOut4, AuditID: tAud4,
		ExpectedVersion: ws2Degraded.Version, DesiredState: "terminated", Reason: "b10-sql",
	}); err != nil {
		t.Fatalf("Case 1 Terminate ws2 B10: %v", err)
	}
	lcWork3, err := store.LeasePrimaryLifecycleWork(ctx, "lc-b10", 30*time.Second, 1)
	if err != nil || len(lcWork3) != 1 || lcWork3[0].ProviderGeneration != 4 {
		t.Fatalf("LeasePrimaryLifecycleWork B10 (expected B9 persisted ProviderGeneration=4): %+v err=%v", lcWork3, err)
	}
	prepTermB10 := prepTerm
	prepTermB10.OperationID = lcWork3[0].OperationID
	prepTermB10.AttemptID = lcWork3[0].AttemptID
	prepTermB10.FencingToken = lcWork3[0].FencingToken
	if err := store.PreparePrimaryTerminateAttempt(ctx, lcWork3[0], prepTermB10, 2); err != nil {
		t.Fatalf("PreparePrimaryTerminateAttempt B10: %v", err)
	}
	evtB10, _ := ids.NewID("evt")
	if err := store.RecordPreparedTerminateGenerationConflict(ctx, lcWork3[0], product.PrimaryTerminateConflictDecision{
		Outcome: product.TerminateConflictObservedTerminated, SyncProviderGeneration: 3,
		ErrorCode: "sandbox-generation-conflict", ObservedAt: now,
	}, evtB10); err != nil {
		t.Fatalf("B10 RecordPreparedTerminateGenerationConflict SQL failed: %v", err)
	}
	ws2Term, err := store.GetWorkspace(ctx, tenantID, wsID2)
	if err != nil || ws2Term.ObservedState != "terminated" {
		t.Fatalf("B10 expected ws2 terminated, got %+v err=%v", ws2Term, err)
	}
	// Quota is now freed -> CreateWorkspace #3 succeeds!
	if _, err := store.CreateWorkspace(ctx, product.CreateWorkspaceCommand{
		TenantID: tenantID, Actor: actor, Method: product.CreateWorkspaceMethod, Path: product.CreateWorkspacePath,
		IdempotencyKey: "idem-quota-freed-b10", RequestDigest: sha256.Sum256([]byte("ws3-freed")),
		WorkspaceID: wsID3, OperationID: opID3, EventID: evID3, OutboxID: outID3,
		DisplayName: "ws3-freed", Lifetime: time.Hour, PrimarySlot: primaryCodingSlotSpec(),
	}); err != nil {
		t.Fatalf("B10 expected quota freed for ws3, got %v", err)
	}
}

func TestIntegrationPrimaryLeaseQueriesCTEIsolation(t *testing.T) {
	ctx := context.Background()
	pool := integrationProductPool(t)
	applyProductMigrations(t, pool)
	const tenantID = "tenant-primary-cte-iso"
	cleanupProductTenant(t, pool, tenantID)
	t.Cleanup(func() { cleanupProductTenant(t, pool, tenantID) })

	store, err := New(pool, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ids := product.CryptoIDGenerator{}
	actor := product.ActorRef{Type: product.ActorHuman, ID: "cte-owner"}

	createWS := func(tag string) (wsID, opID, outID string) {
		wsID, _ = ids.NewID("wrk")
		opID, _ = ids.NewID("op")
		evID, _ := ids.NewID("evt")
		outID, _ = ids.NewID("out")
		if _, err := store.CreateWorkspace(ctx, product.CreateWorkspaceCommand{
			TenantID: tenantID, Actor: actor, Method: product.CreateWorkspaceMethod, Path: product.CreateWorkspacePath,
			IdempotencyKey: "idem-" + tag, RequestDigest: sha256.Sum256([]byte(tag)),
			WorkspaceID: wsID, OperationID: opID, EventID: evID, OutboxID: outID,
			DisplayName: "ws-" + tag, Lifetime: time.Hour, PrimarySlot: primaryCodingSlotSpec(),
		}); err != nil {
			t.Fatalf("createWS %s: %v", tag, err)
		}
		return wsID, opID, outID
	}

	// 1. Valid Create outbox (should be the ONLY row returned by LeasePrimaryCreateWork).
	validCreateWS, validCreateOp, validCreateOut := createWS("valid-create")

	// 2. Corrupt Create outbox: detached prepared_dispatch whose binding has current=false (R5-H2!).
	detachedWS, detachedOp, detachedOut := createWS("detached-prep")
	now := time.Now().UTC()
	prepDetached, _ := json.Marshal(map[string]any{"action": "create"})
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.product_operation_attempts
    (tenant_id, operation_id, attempt_id, workspace_id, slot_key, slot_generation, fencing_token,
     idempotency_key, request_digest, provider_revision_id, state, outcome, deadline_at, created_at, updated_at, provider_action)
VALUES ($1,$2,$3,$4,'primary-code',1,1,'product-'||$3,'sha256:'||repeat('a',64),'rev-1','prepared','pending',$5,$6,$6,'create')`,
		tenantID, detachedOp, detachedOut, detachedWS, now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.provider_bindings
    (tenant_id,workspace_id,slot_key,slot_generation,binding_generation,provider_revision_id,
     runtime_profile_id,sandbox_id,create_operation_id,create_attempt_id,observed_state,current,created_at,updated_at,provider_generation)
VALUES ($1,$2,'primary-code',1,1,'rev-1','sandbox-coding-shell-v1','psb-detached',$3,$4,'terminated',false,$5,$5,1)`,
		tenantID, detachedWS, detachedOp, detachedOut, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.outbox SET payload=jsonb_set(payload,'{prepared_dispatch}',$1::jsonb,true) WHERE tenant_id=$2 AND outbox_id=$3`,
		prepDetached, tenantID, detachedOut); err != nil {
		t.Fatal(err)
	}

	// 3. Corrupt Create outbox: stale generation in payload (generation=99 != slot.generation=1).
	_, _, staleGenOut := createWS("stale-gen")
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.outbox SET payload=jsonb_set(payload,'{generation}','99'::jsonb,true) WHERE tenant_id=$1 AND outbox_id=$2`,
		tenantID, staleGenOut); err != nil {
		t.Fatal(err)
	}

	// 3b. A19 extra isolation fixtures:
	// - Browser slot.reconcile, Desktop slot.reconcile, and session.control outbox rows
	// - Mismatched payload.operation_id on workspace.reconcile
	// - Prepared Create with wrong attempt_id (attempt_id != outbox_id) and non-prepared (state='accepted') attempt
	_, opMismatch, outMismatch := createWS("op-mismatch")
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.outbox SET payload=jsonb_set(payload,'{operation_id}',to_jsonb('op-wrong'::text),true) WHERE tenant_id=$1 AND outbox_id=$2`,
		tenantID, outMismatch); err != nil {
		t.Fatal(err)
	}
	_ = opMismatch
	wsWrongAtt, opWrongAtt, outWrongAtt := createWS("wrong-attempt-id")
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.product_operation_attempts
    (tenant_id, operation_id, attempt_id, workspace_id, slot_key, slot_generation, fencing_token,
     idempotency_key, request_digest, provider_revision_id, state, outcome, deadline_at, created_at, updated_at, provider_action)
VALUES ($1,$2,'att-different-id',$3,'primary-code',1,1,'product-different','sha256:'||repeat('a',64),'rev-1','prepared','pending',$4,$5,$5,'create')`,
		tenantID, opWrongAtt, wsWrongAtt, now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.outbox SET payload=jsonb_set(payload,'{prepared_dispatch}',$1::jsonb,true) WHERE tenant_id=$2 AND outbox_id=$3`,
		prepDetached, tenantID, outWrongAtt); err != nil {
		t.Fatal(err)
	}
	wsNonPrep, opNonPrep, outNonPrep := createWS("non-prepared-state")
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.product_operation_attempts
    (tenant_id, operation_id, attempt_id, workspace_id, slot_key, slot_generation, fencing_token,
     idempotency_key, request_digest, provider_revision_id, state, outcome, deadline_at, created_at, updated_at, provider_action)
VALUES ($1,$2,$3,$4,'primary-code',1,1,'product-'||$3,'sha256:'||repeat('a',64),'rev-1','accepted','pending',$5,$6,$6,'create')`,
		tenantID, opNonPrep, outNonPrep, wsNonPrep, now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.provider_bindings
    (tenant_id,workspace_id,slot_key,slot_generation,binding_generation,provider_revision_id,
     runtime_profile_id,sandbox_id,create_operation_id,create_attempt_id,observed_state,current,created_at,updated_at,provider_generation)
VALUES ($1,$2,'primary-code',1,1,'rev-1','sandbox-coding-shell-v1','psb-nonprep',$3,$4,'provisioning',true,$5,$5,1)`,
		tenantID, wsNonPrep, opNonPrep, outNonPrep, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.outbox SET payload=jsonb_set(payload,'{prepared_dispatch}',$1::jsonb,true) WHERE tenant_id=$2 AND outbox_id=$3`,
		prepDetached, tenantID, outNonPrep); err != nil {
		t.Fatal(err)
	}
	// Mark wsNonPrep op complete so LeasePrimaryObservations ignores it too while verifying LeasePrimaryCreateWork excludes non-prepared!
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.product_operations SET state='succeeded', reconciliation_status='complete' WHERE tenant_id=$1 AND operation_id=$2`, tenantID, opNonPrep); err != nil {
		t.Fatal(err)
	}

	// Non-primary message types: Browser slot.reconcile, Desktop slot.reconcile, Session session.control.
	browserOutID, _ := ids.NewID("out")
	desktopOutID, _ := ids.NewID("out")
	sessionOutID, _ := ids.NewID("out")
	for _, nonPrimary := range []struct {
		id, msgType, slotKey string
	}{
		{browserOutID, "slot.reconcile", "browser-main"},
		{desktopOutID, "slot.reconcile", "desktop-main"},
		{sessionOutID, "session.control", "primary-code"},
	} {
		p, _ := json.Marshal(map[string]any{
			"workspace_id": validCreateWS, "operation_id": validCreateOp, "slot_key": nonPrimary.slotKey, "generation": 1,
		})
		if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.outbox
    (tenant_id,outbox_id,workspace_id,operation_id,message_type,payload,state,attempt_count,available_at,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,'pending',0,$7,$7,$7)`,
			tenantID, nonPrimary.id, validCreateWS, validCreateOp, nonPrimary.msgType, p, now); err != nil {
			t.Fatal(err)
		}
	}

	// 4. Cross-workspace binding negative case (R5-H2): Workspace A's binding points to Workspace B's Create attempt!
	wsB, opB, outB := createWS("ws-b-source")
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.product_operation_attempts
    (tenant_id, operation_id, attempt_id, workspace_id, slot_key, slot_generation, fencing_token,
     idempotency_key, request_digest, provider_revision_id, state, outcome, deadline_at, created_at, updated_at, provider_action)
VALUES ($1,$2,$3,$4,'primary-code',1,1,'product-'||$3,'sha256:'||repeat('a',64),'rev-1','succeeded','known',$5,$6,$6,'create')`,
		tenantID, opB, outB, wsB, now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.outbox SET state='delivered' WHERE tenant_id=$1 AND outbox_id=$2`, tenantID, outB); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.product_operations SET state='succeeded', reconciliation_status='complete' WHERE tenant_id=$1 AND operation_id=$2`, tenantID, opB); err != nil {
		t.Fatal(err)
	}

	wsA, opA, outA := createWS("ws-a-cross")
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.outbox SET state='delivered' WHERE tenant_id=$1 AND outbox_id=$2`, tenantID, outA); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.product_operations SET state='succeeded', reconciliation_status='complete' WHERE tenant_id=$1 AND operation_id=$2`, tenantID, opA); err != nil {
		t.Fatal(err)
	}
	// Corrupt binding on wsA referencing wsB's create_operation_id & create_attempt_id!
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.provider_bindings
    (tenant_id,workspace_id,slot_key,slot_generation,binding_generation,provider_revision_id,
     runtime_profile_id,sandbox_id,create_operation_id,create_attempt_id,observed_state,current,created_at,updated_at,provider_generation)
VALUES ($1,$2,'primary-code',1,1,'rev-1','sandbox-coding-shell-v1','psb-cross',$3,$4,'ready',true,$5,$5,1)`,
		tenantID, wsA, opB, outB, now); err != nil {
		t.Fatal(err)
	}
	// Enqueue Terminate lifecycle outbox & observation attempt for wsA (both MUST be excluded by ca.workspace_id = b.workspace_id!).
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.workspaces SET desired_state='terminated', observed_state='terminating' WHERE tenant_id=$1 AND workspace_id=$2`, tenantID, wsA); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sandbox_product.workspace_slots SET generation=2, observed_state='terminating' WHERE tenant_id=$1 AND workspace_id=$2 AND slot_key='primary-code'`, tenantID, wsA); err != nil {
		t.Fatal(err)
	}
	crossTermOp, _ := ids.NewID("op")
	crossTermOut, _ := ids.NewID("out")
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.product_operations
    (tenant_id,operation_id,operation_type,workspace_id,slot_key,submitted_actor_type,submitted_actor_id,state,reconciliation_status,version,accepted_at,updated_at)
VALUES ($1,$2,'set_workspace_desired_state',$3,'primary-code','human','cte-owner','accepted','pending',1,$4,$4)`,
		tenantID, crossTermOp, wsA, now); err != nil {
		t.Fatal(err)
	}
	crossPayload, _ := json.Marshal(map[string]any{
		"workspace_id": wsA, "operation_id": crossTermOp, "slot_key": "primary-code",
		"action": "terminate", "generation": 2, "previous_generation": 1, "work_order_id": opB,
	})
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.outbox
    (tenant_id,outbox_id,workspace_id,operation_id,message_type,payload,state,attempt_count,available_at,created_at,updated_at)
VALUES ($1,$2,$3,$4,'workspace.lifecycle',$5,'pending',0,$6,$6,$6)`,
		tenantID, crossTermOut, wsA, crossTermOp, crossPayload, now); err != nil {
		t.Fatal(err)
	}

	// LeasePrimaryCreateWork MUST return ONLY validCreateWS!
	createLeased, err := store.LeasePrimaryCreateWork(ctx, "iso-create-w", 30*time.Second, 10)
	if err != nil {
		t.Fatalf("LeasePrimaryCreateWork: %v", err)
	}
	if len(createLeased) != 1 || createLeased[0].WorkspaceID != validCreateWS || createLeased[0].OperationID != validCreateOp || createLeased[0].OutboxID != validCreateOut {
		t.Fatalf("LeasePrimaryCreateWork leaked invalid rows: %+v", createLeased)
	}

	// LeasePrimaryLifecycleWork MUST exclude cross-workspace binding wsA!
	lcLeased, err := store.LeasePrimaryLifecycleWork(ctx, "iso-lc-w", 30*time.Second, 10)
	if err != nil {
		t.Fatalf("LeasePrimaryLifecycleWork: %v", err)
	}
	if len(lcLeased) != 0 {
		t.Fatalf("LeasePrimaryLifecycleWork leaked cross-workspace binding row: %+v", lcLeased)
	}

	// Also insert an outcome_unknown terminate attempt on wsA -> LeasePrimaryObservations MUST exclude it!
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_product.product_operation_attempts
    (tenant_id, operation_id, attempt_id, workspace_id, slot_key, slot_generation, fencing_token,
     idempotency_key, request_digest, provider_revision_id, state, outcome, deadline_at, created_at, updated_at, provider_action)
VALUES ($1,$2,$3,$4,'primary-code',2,2,'product-'||$3,'sha256:'||repeat('b',64),'rev-1','outcome_unknown','unknown',$5,$6,$6,'terminate')`,
		tenantID, crossTermOp, crossTermOut, wsA, now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
	obsLeased, err := store.LeasePrimaryObservations(ctx, "iso-obs-w", 30*time.Second, 10)
	if err != nil {
		t.Fatalf("LeasePrimaryObservations: %v", err)
	}
	if len(obsLeased) != 0 {
		t.Fatalf("LeasePrimaryObservations leaked cross-workspace binding row: %+v", obsLeased)
	}

	// Verify none of the excluded corrupt or non-primary outbox rows were mutated to 'leased'!
	var leasedBad int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sandbox_product.outbox
WHERE tenant_id=$1 AND outbox_id IN ($2, $3, $4, $5, $6, $7, $8, $9, $10) AND state='leased'`,
		tenantID, detachedOut, staleGenOut, crossTermOut, outMismatch, outWrongAtt, outNonPrep, browserOutID, desktopOutID, sessionOutID).Scan(&leasedBad); err != nil {
		t.Fatal(err)
	}
	if leasedBad != 0 {
		t.Fatalf("expected 0 excluded outbox rows leased, got %d", leasedBad)
	}
}
