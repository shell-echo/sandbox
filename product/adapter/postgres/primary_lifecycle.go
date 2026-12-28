package productpostgres

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shell-echo/sandbox/product"
)

const primaryTerminationAuditReason = "workspace_termination_requested"

// SetWorkspaceDesiredState implements the 3-case primary workspace termination
// state machine with transactional idempotency and fixed-code security audit.
func (s *Store) SetWorkspaceDesiredState(ctx context.Context, command product.SetWorkspaceDesiredStateCommand) (product.CreateWorkspaceResult, error) {
	if s == nil || s.pool == nil || s.operationTimeout == 0 {
		return product.CreateWorkspaceResult{}, product.ErrStoreUnavailable
	}
	if ctx == nil || command.DesiredState != "terminated" || command.ExpectedVersion < 1 ||
		command.WorkspaceID == "" || command.OperationID == "" || command.EventID == "" ||
		command.OutboxID == "" || command.AuditID == "" {
		return product.CreateWorkspaceResult{}, product.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return product.CreateWorkspaceResult{}, err
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var now time.Time
	if err := tx.QueryRow(opCtx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
	}
	tag, err := tx.Exec(opCtx, `INSERT INTO sandbox_product.idempotency_records
    (tenant_id, actor_type, actor_id, method, normalized_path, idempotency_key, request_digest,
     result_workspace_id, result_operation_id, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
ON CONFLICT (tenant_id, actor_type, actor_id, method, normalized_path, idempotency_key) DO NOTHING`,
		command.TenantID, string(command.Actor.Type), command.Actor.ID, command.Method, command.Path,
		command.IdempotencyKey, command.RequestDigest[:], command.WorkspaceID, command.OperationID,
		now, now.Add(idempotencyRetention))
	if err != nil {
		return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
	}
	if tag.RowsAffected() == 0 {
		res, err := loadDesiredStateIdempotentResult(opCtx, tx, command)
		if err != nil {
			return product.CreateWorkspaceResult{}, err
		}
		if err := tx.Rollback(opCtx); err != nil {
			return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
		}
		res.Replay = true
		return res, nil
	}

	var ownerType, ownerID, desiredState, observedState string
	var version, nextSeq int64
	err = tx.QueryRow(opCtx, `SELECT owner_actor_type, owner_actor_id, desired_state, observed_state, version, next_event_sequence
FROM sandbox_product.workspaces
WHERE tenant_id=$1 AND workspace_id=$2
FOR UPDATE`, command.TenantID, command.WorkspaceID).Scan(&ownerType, &ownerID, &desiredState, &observedState, &version, &nextSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.CreateWorkspaceResult{}, product.ErrNotFound
	}
	if err != nil {
		return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
	}
	if product.ActorType(ownerType) != command.Actor.Type || ownerID != command.Actor.ID {
		return product.CreateWorkspaceResult{}, product.ErrNotFound
	}
	if version != command.ExpectedVersion {
		return product.CreateWorkspaceResult{}, product.ErrVersionConflict
	}

	var slotGen int64
	if err := tx.QueryRow(opCtx, `SELECT generation
FROM sandbox_product.workspace_slots
WHERE tenant_id=$1 AND workspace_id=$2 AND slot_key='primary-code'
FOR UPDATE`, command.TenantID, command.WorkspaceID).Scan(&slotGen); err != nil {
		return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
	}

	var bindingSlotGen int64
	var bindingCreateOpID string
	hasCurrentBinding := true
	err = tx.QueryRow(opCtx, `SELECT slot_generation, create_operation_id
FROM sandbox_product.provider_bindings
WHERE tenant_id=$1 AND workspace_id=$2 AND slot_key='primary-code' AND current
FOR UPDATE`, command.TenantID, command.WorkspaceID).Scan(&bindingSlotGen, &bindingCreateOpID)
	if errors.Is(err, pgx.ErrNoRows) {
		hasCurrentBinding = false
	} else if err != nil {
		return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
	}

	var operation product.Operation
	if hasCurrentBinding {
		// Case 1: current Provider binding exists -> enqueue asynchronous Provider termination.
		if observedState != "active" && observedState != "failed" && observedState != "degraded" {
			return product.CreateWorkspaceResult{}, product.ErrWorkspaceStateConflict
		}
		var hasActiveReconciling bool
		if err := tx.QueryRow(opCtx, `SELECT EXISTS (
  SELECT 1
  FROM sandbox_product.product_operation_attempts a
  JOIN sandbox_product.product_operations o
    ON o.tenant_id = a.tenant_id AND o.operation_id = a.operation_id
  WHERE a.tenant_id = $1 AND a.workspace_id = $2
    AND a.slot_key = 'primary-code'
    AND a.state IN ('prepared', 'dispatched', 'accepted', 'running', 'outcome_unknown')
    AND o.reconciliation_status IN ('pending', 'reconciling')
)`, command.TenantID, command.WorkspaceID).Scan(&hasActiveReconciling); err != nil {
			return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
		}
		if hasActiveReconciling {
			return product.CreateWorkspaceResult{}, product.ErrWorkspaceStateConflict
		}
		newGen := slotGen + 1
		if err := execExactlyOne(opCtx, tx, product.ErrVersionConflict, `UPDATE sandbox_product.workspaces
SET desired_state='terminated', observed_state='terminating', version=version+1,
    next_event_sequence=next_event_sequence+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND version=$4`, now, command.TenantID, command.WorkspaceID, version); err != nil {
			return product.CreateWorkspaceResult{}, primaryStoreError(ctx, opCtx, err, false)
		}
		// Keep primary-code desired_state='ready' to honor workspace_slots_primary_shape CHECK.
		if err := execExactlyOne(opCtx, tx, product.ErrStoreUnavailable, `UPDATE sandbox_product.workspace_slots
SET observed_state='terminating', generation=$1, version=version+1, updated_at=$2
WHERE tenant_id=$3 AND workspace_id=$4 AND slot_key='primary-code' AND generation=$5`, newGen, now, command.TenantID, command.WorkspaceID, slotGen); err != nil {
			return product.CreateWorkspaceResult{}, primaryStoreError(ctx, opCtx, err, false)
		}
		if _, err := tx.Exec(opCtx, `INSERT INTO sandbox_product.product_operations
    (tenant_id, operation_id, operation_type, workspace_id, slot_key, submitted_actor_type, submitted_actor_id,
     state, reconciliation_status, version, accepted_at, updated_at)
VALUES ($1, $2, 'set_workspace_desired_state', $3, 'primary-code', $4, $5, 'accepted', 'pending', 1, $6, $6)`,
			command.TenantID, command.OperationID, command.WorkspaceID, string(command.Actor.Type), command.Actor.ID, now); err != nil {
			return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
		}
		attrs, _ := json.Marshal(map[string]any{
			"desired_state": "terminated",
			"generation":    newGen,
		})
		if _, err := tx.Exec(opCtx, `INSERT INTO sandbox_product.workspace_events
    (tenant_id, workspace_id, sequence, event_id, event_type, subject_type, subject_id,
     operation_id, actor_type, actor_id, occurred_at, attributes)
VALUES ($1, $2, $3, $4, 'workspace.terminate_accepted', 'workspace', $2, $5, $6, $7, $8, $9)`,
			command.TenantID, command.WorkspaceID, nextSeq, command.EventID, command.OperationID,
			string(command.Actor.Type), command.Actor.ID, now, attrs); err != nil {
			return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
		}
		outboxPayload, _ := json.Marshal(map[string]any{
			"workspace_id":        command.WorkspaceID,
			"operation_id":        command.OperationID,
			"slot_key":            product.PrimarySlotKey,
			"action":              "terminate",
			"generation":          newGen,
			"previous_generation": bindingSlotGen,
			"work_order_id":       bindingCreateOpID,
		})
		if _, err := tx.Exec(opCtx, `INSERT INTO sandbox_product.outbox
    (tenant_id, outbox_id, workspace_id, operation_id, message_type, payload, state,
     attempt_count, available_at, created_at, updated_at)
VALUES ($1, $2, $3, $4, 'workspace.lifecycle', $5, 'pending', 0, $6, $6, $6)`,
			command.TenantID, command.OutboxID, command.WorkspaceID, command.OperationID, outboxPayload, now); err != nil {
			return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
		}
		operation = product.Operation{
			ID: command.OperationID, Type: "set_workspace_desired_state", WorkspaceID: command.WorkspaceID,
			SlotKey: product.PrimarySlotKey, SubmittedBy: command.Actor, State: "accepted",
			ReconciliationStatus: "pending", Version: 1, AcceptedAt: now, UpdatedAt: now,
		}
	} else {
		// Case 2 / Case 3: NO current Provider binding exists.
		if observedState != "failed" && observedState != "degraded" {
			return product.CreateWorkspaceResult{}, product.ErrWorkspaceStateConflict
		}
		var hasUnresolved bool
		if err := tx.QueryRow(opCtx, `SELECT EXISTS (
  SELECT 1
  FROM sandbox_product.product_operation_attempts a
  JOIN sandbox_product.product_operations o
    ON o.tenant_id = a.tenant_id AND o.operation_id = a.operation_id
  WHERE a.tenant_id = $1 AND a.workspace_id = $2
    AND a.slot_key = 'primary-code'
    AND a.state IN ('prepared', 'dispatched', 'accepted', 'running', 'outcome_unknown')
    AND o.reconciliation_status <> 'complete'
)`, command.TenantID, command.WorkspaceID).Scan(&hasUnresolved); err != nil {
			return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
		}
		if hasUnresolved {
			// Case 3: unresolved attempt exists -> fail closed with 409 PRODUCT_CONTROL_CONFLICT.
			return product.CreateWorkspaceResult{}, product.ErrWorkspaceStateConflict
		}
		// Case 2: safe local finalization -> terminated, quota immediately freed.
		if err := execExactlyOne(opCtx, tx, product.ErrVersionConflict, `UPDATE sandbox_product.workspaces
SET desired_state='terminated', observed_state='terminated', version=version+1,
    next_event_sequence=next_event_sequence+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND version=$4`, now, command.TenantID, command.WorkspaceID, version); err != nil {
			return product.CreateWorkspaceResult{}, primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrStoreUnavailable, `UPDATE sandbox_product.workspace_slots
SET observed_state='terminated', observed_generation=generation, version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`, now, command.TenantID, command.WorkspaceID, slotGen); err != nil {
			return product.CreateWorkspaceResult{}, primaryStoreError(ctx, opCtx, err, false)
		}
		if err := revokeWorkspaceRuntimeAccess(opCtx, tx, command.TenantID, command.WorkspaceID, now); err != nil {
			return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
		}
		if _, err := tx.Exec(opCtx, `INSERT INTO sandbox_product.product_operations
    (tenant_id, operation_id, operation_type, workspace_id, slot_key, submitted_actor_type, submitted_actor_id,
     state, reconciliation_status, version, accepted_at, updated_at)
VALUES ($1, $2, 'set_workspace_desired_state', $3, 'primary-code', $4, $5, 'succeeded', 'complete', 1, $6, $6)`,
			command.TenantID, command.OperationID, command.WorkspaceID, string(command.Actor.Type), command.Actor.ID, now); err != nil {
			return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
		}
		attrs, _ := json.Marshal(map[string]any{"desired_state": "terminated", "finalized_without_binding": true})
		if _, err := tx.Exec(opCtx, `INSERT INTO sandbox_product.workspace_events
    (tenant_id, workspace_id, sequence, event_id, event_type, subject_type, subject_id,
     operation_id, actor_type, actor_id, occurred_at, attributes)
VALUES ($1, $2, $3, $4, 'workspace.terminated', 'workspace', $2, $5, $6, $7, $8, $9)`,
			command.TenantID, command.WorkspaceID, nextSeq, command.EventID, command.OperationID,
			string(command.Actor.Type), command.Actor.ID, now, attrs); err != nil {
			return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
		}
		operation = product.Operation{
			ID: command.OperationID, Type: "set_workspace_desired_state", WorkspaceID: command.WorkspaceID,
			SlotKey: product.PrimarySlotKey, SubmittedBy: command.Actor, State: "succeeded",
			ReconciliationStatus: "complete", Version: 1, AcceptedAt: now, UpdatedAt: now,
		}
	}

	if err := insertAudit(opCtx, tx, command.AuditID, command.TenantID, command.Actor,
		"workspace.set_desired_state", "workspace", command.WorkspaceID, "allowed", primaryTerminationAuditReason, now); err != nil {
		return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, false)
	}
	if err := tx.Commit(opCtx); err != nil {
		return product.CreateWorkspaceResult{}, storeError(ctx, opCtx, err, true)
	}
	return product.CreateWorkspaceResult{Operation: operation}, nil
}

func loadDesiredStateIdempotentResult(ctx context.Context, tx pgx.Tx, command product.SetWorkspaceDesiredStateCommand) (product.CreateWorkspaceResult, error) {
	var digest []byte
	var workspaceID, actorType string
	var operation product.Operation
	err := tx.QueryRow(ctx, `SELECT i.request_digest, i.result_workspace_id,
       o.operation_id, o.operation_type, o.workspace_id, COALESCE(o.slot_key,''), COALESCE(o.session_id,''), COALESCE(o.agent_run_id,''),
       o.submitted_actor_type, o.submitted_actor_id, o.state, o.reconciliation_status, o.version, o.accepted_at, o.updated_at
FROM sandbox_product.idempotency_records AS i
JOIN sandbox_product.product_operations AS o
  ON o.tenant_id = i.tenant_id AND o.operation_id = i.result_operation_id
WHERE i.tenant_id = $1 AND i.actor_type = $2 AND i.actor_id = $3 AND i.method = $4
  AND i.normalized_path = $5 AND i.idempotency_key = $6`,
		command.TenantID, string(command.Actor.Type), command.Actor.ID, command.Method, command.Path,
		command.IdempotencyKey).Scan(
		&digest, &workspaceID, &operation.ID, &operation.Type, &operation.WorkspaceID,
		&operation.SlotKey, &operation.SessionID, &operation.AgentRunID,
		&actorType, &operation.SubmittedBy.ID, &operation.State,
		&operation.ReconciliationStatus, &operation.Version, &operation.AcceptedAt, &operation.UpdatedAt,
	)
	if err != nil {
		return product.CreateWorkspaceResult{}, product.ErrStoreUnavailable
	}
	if len(digest) != len(command.RequestDigest) || subtle.ConstantTimeCompare(digest, command.RequestDigest[:]) != 1 ||
		workspaceID != operation.WorkspaceID {
		return product.CreateWorkspaceResult{}, product.ErrIdempotencyConflict
	}
	operation.SubmittedBy.Type = product.ActorType(actorType)
	return product.CreateWorkspaceResult{Operation: operation}, nil
}

// LeasePrimaryCreateWork claims primary-code Create outbox rows using exact
// identity predicates inside the candidates CTE (distinguishing unprepared vs
// prepared Create rows).
func (s *Store) LeasePrimaryCreateWork(ctx context.Context, workerID string, lease time.Duration, limit int) ([]product.ReconcileWork, error) {
	if s == nil || s.pool == nil || ctx == nil || workerID == "" || lease < time.Second || lease > time.Minute || limit < 1 || limit > 100 {
		return nil, product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return nil, storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	rows, err := tx.Query(opCtx, `WITH candidates AS (
  SELECT o.tenant_id, o.outbox_id
  FROM sandbox_product.outbox o
  JOIN sandbox_product.workspaces w
    ON w.tenant_id = o.tenant_id AND w.workspace_id = o.workspace_id
  JOIN sandbox_product.workspace_slots s
    ON s.tenant_id = o.tenant_id AND s.workspace_id = o.workspace_id
   AND s.slot_key = 'primary-code' AND s.kind = 'code'
  JOIN sandbox_product.product_operations op
    ON op.tenant_id = o.tenant_id AND op.operation_id = o.operation_id
   AND op.workspace_id = o.workspace_id
  WHERE o.message_type = 'workspace.reconcile'
    AND o.payload->>'workspace_id' = o.workspace_id
    AND o.payload->>'operation_id' = o.operation_id
    AND o.payload->>'slot_key' = 'primary-code'
    AND (o.payload->>'generation')::bigint = s.generation
    AND w.desired_state <> 'terminated'
    AND op.operation_type = 'create_workspace'
    AND op.reconciliation_status IN ('pending', 'reconciling')
    AND o.available_at <= clock_timestamp()
    AND (o.state = 'pending' OR (o.state = 'leased' AND o.lease_expires_at <= clock_timestamp()))
    AND (
      (NOT (o.payload ? 'prepared_dispatch')
       AND NOT EXISTS (
         SELECT 1 FROM sandbox_product.product_operation_attempts a
         WHERE a.tenant_id = o.tenant_id AND a.operation_id = o.operation_id AND a.attempt_id = o.outbox_id
       )
       AND NOT EXISTS (
         SELECT 1 FROM sandbox_product.provider_bindings b
         WHERE b.tenant_id = o.tenant_id AND b.workspace_id = o.workspace_id
           AND b.slot_key = 'primary-code' AND b.current
       ))
      OR
      ((o.payload ? 'prepared_dispatch')
       AND EXISTS (
         SELECT 1
         FROM sandbox_product.product_operation_attempts a
         JOIN sandbox_product.provider_bindings b
           ON b.tenant_id = a.tenant_id AND b.workspace_id = a.workspace_id
          AND b.slot_key = 'primary-code' AND b.current
          AND b.slot_generation = a.slot_generation
          AND b.create_operation_id = a.operation_id
          AND b.create_attempt_id = a.attempt_id
         WHERE a.tenant_id = o.tenant_id AND a.workspace_id = o.workspace_id
           AND a.operation_id = o.operation_id AND a.attempt_id = o.outbox_id
           AND a.slot_key = 'primary-code' AND a.slot_generation = s.generation
           AND a.provider_action = 'create' AND a.state = 'prepared'
       ))
    )
  ORDER BY o.created_at, o.outbox_id
  FOR UPDATE OF o SKIP LOCKED
  LIMIT $1
), leased AS (
  UPDATE sandbox_product.outbox o
  SET state = 'leased', lease_owner = $2, lease_expires_at = clock_timestamp() + $3::interval,
      attempt_count = o.attempt_count + 1, updated_at = clock_timestamp()
  FROM candidates c
  WHERE o.tenant_id = c.tenant_id AND o.outbox_id = c.outbox_id
  RETURNING o.tenant_id, o.outbox_id, o.workspace_id, o.operation_id, o.lease_owner, o.payload
)
SELECT l.tenant_id, l.outbox_id, l.workspace_id, l.operation_id, l.lease_owner,
       s.slot_key, s.kind, s.profile_id, s.required_capabilities, s.desired_state,
       s.generation, w.lease_expires_at, clock_timestamp(), l.payload->'prepared_dispatch',
       COALESCE(a.request_digest,''), a.deadline_at,
       COALESCE(b.provider_revision_id,''), COALESCE(b.runtime_profile_id,''), COALESCE(b.sandbox_id,'')
FROM leased l
JOIN sandbox_product.workspaces w
  ON w.tenant_id = l.tenant_id AND w.workspace_id = l.workspace_id
JOIN sandbox_product.workspace_slots s
  ON s.tenant_id = l.tenant_id AND s.workspace_id = l.workspace_id
 AND s.slot_key = 'primary-code'
LEFT JOIN sandbox_product.product_operation_attempts a
  ON a.tenant_id = l.tenant_id AND a.operation_id = l.operation_id AND a.attempt_id = l.outbox_id
LEFT JOIN sandbox_product.provider_bindings b
  ON b.tenant_id = l.tenant_id AND b.workspace_id = l.workspace_id
 AND b.slot_key = 'primary-code' AND b.current
ORDER BY l.outbox_id`, limit, workerID, lease.String())
	if err != nil {
		return nil, storeError(ctx, opCtx, err, false)
	}
	defer rows.Close()

	var result []product.ReconcileWork
	for rows.Next() {
		var item product.ReconcileWork
		var capabilities, preparedRaw []byte
		var attemptDeadline *time.Time
		if err := rows.Scan(&item.TenantID, &item.OutboxID, &item.WorkspaceID, &item.OperationID, &item.LeaseOwner,
			&item.Slot.SlotKey, &item.Slot.Kind, &item.Slot.ProfileID, &capabilities, &item.Slot.DesiredState,
			&item.SlotGeneration, &item.WorkspaceExpiry, &item.DBNow, &preparedRaw,
			&item.AttemptRequestDigest, &attemptDeadline,
			&item.ProviderRevisionID, &item.RuntimeProfileID, &item.SandboxID); err != nil {
			return nil, storeError(ctx, opCtx, err, false)
		}
		if err := json.Unmarshal(capabilities, &item.Slot.RequiredCapabilities); err != nil {
			return nil, product.ErrStoreUnavailable
		}
		if attemptDeadline != nil {
			item.AttemptDeadlineAt = *attemptDeadline
		}
		if len(preparedRaw) > 0 {
			var prep product.PreparedDispatch
			if err := json.Unmarshal(preparedRaw, &prep); err != nil {
				return nil, product.ErrStoreUnavailable
			}
			item.Prepared = &prep
		}
		item.SlotKey = product.PrimarySlotKey
		item.AttemptID = item.OutboxID
		item.WorkOrderID = item.OperationID
		item.FencingToken = item.SlotGeneration
		item.Action = "create"
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, storeError(ctx, opCtx, err, false)
	}
	if err := tx.Commit(opCtx); err != nil {
		return nil, storeError(ctx, opCtx, err, true)
	}
	return result, nil
}

// LeasePrimaryLifecycleWork claims primary-code Terminate outbox rows using
// exact identity predicates inside the candidates CTE (joining original Create
// attempt ca and distinguishing unprepared vs prepared Terminate rows).
func (s *Store) LeasePrimaryLifecycleWork(ctx context.Context, workerID string, lease time.Duration, limit int) ([]product.ReconcileWork, error) {
	if s == nil || s.pool == nil || ctx == nil || workerID == "" || lease < time.Second || lease > time.Minute || limit < 1 || limit > 100 {
		return nil, product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return nil, storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	rows, err := tx.Query(opCtx, `WITH candidates AS (
  SELECT o.tenant_id, o.outbox_id
  FROM sandbox_product.outbox o
  JOIN sandbox_product.workspaces w
    ON w.tenant_id = o.tenant_id AND w.workspace_id = o.workspace_id
  JOIN sandbox_product.workspace_slots s
    ON s.tenant_id = o.tenant_id AND s.workspace_id = o.workspace_id
   AND s.slot_key = 'primary-code' AND s.kind = 'code'
  JOIN sandbox_product.product_operations op
    ON op.tenant_id = o.tenant_id AND op.operation_id = o.operation_id
   AND op.workspace_id = o.workspace_id
  JOIN sandbox_product.provider_bindings b
    ON b.tenant_id = o.tenant_id AND b.workspace_id = o.workspace_id
   AND b.slot_key = 'primary-code' AND b.current
  JOIN sandbox_product.product_operation_attempts ca
    ON ca.tenant_id = b.tenant_id AND ca.operation_id = b.create_operation_id
   AND ca.attempt_id = b.create_attempt_id
   AND ca.workspace_id = b.workspace_id AND ca.slot_key = 'primary-code'
   AND ca.slot_generation = b.slot_generation AND ca.provider_action = 'create'
  WHERE o.message_type = 'workspace.lifecycle'
    AND o.payload->>'workspace_id' = o.workspace_id
    AND o.payload->>'operation_id' = o.operation_id
    AND o.payload->>'slot_key' = 'primary-code'
    AND o.payload->>'action' = 'terminate'
    AND (o.payload->>'generation')::bigint = s.generation
    AND b.slot_generation = (o.payload->>'previous_generation')::bigint
    AND b.create_operation_id = o.payload->>'work_order_id'
    AND w.desired_state = 'terminated'
    AND op.operation_type = 'set_workspace_desired_state'
    AND op.reconciliation_status IN ('pending', 'reconciling')
    AND o.available_at <= clock_timestamp()
    AND (o.state = 'pending' OR (o.state = 'leased' AND o.lease_expires_at <= clock_timestamp()))
    AND (
      (NOT (o.payload ? 'prepared_dispatch')
       AND NOT EXISTS (
         SELECT 1 FROM sandbox_product.product_operation_attempts ta
         WHERE ta.tenant_id = o.tenant_id AND ta.operation_id = o.operation_id AND ta.attempt_id = o.outbox_id
       ))
      OR
      ((o.payload ? 'prepared_dispatch')
       AND EXISTS (
         SELECT 1 FROM sandbox_product.product_operation_attempts ta
         WHERE ta.tenant_id = o.tenant_id AND ta.workspace_id = o.workspace_id
           AND ta.operation_id = o.operation_id AND ta.attempt_id = o.outbox_id
           AND ta.slot_key = 'primary-code' AND ta.slot_generation = s.generation
           AND ta.provider_action = 'terminate' AND ta.state = 'prepared'
       ))
    )
  ORDER BY o.created_at, o.outbox_id
  FOR UPDATE OF o SKIP LOCKED
  LIMIT $1
), leased AS (
  UPDATE sandbox_product.outbox o
  SET state = 'leased', lease_owner = $2, lease_expires_at = clock_timestamp() + $3::interval,
      attempt_count = o.attempt_count + 1, updated_at = clock_timestamp()
  FROM candidates c
  WHERE o.tenant_id = c.tenant_id AND o.outbox_id = c.outbox_id
  RETURNING o.tenant_id, o.outbox_id, o.workspace_id, o.operation_id, o.lease_owner, o.payload
)
SELECT l.tenant_id, l.outbox_id, l.workspace_id, l.operation_id, l.lease_owner,
       s.slot_key, s.kind, s.profile_id, s.required_capabilities, s.desired_state,
       s.generation, (l.payload->>'previous_generation')::bigint,
       b.create_operation_id, b.provider_revision_id, b.runtime_profile_id, b.sandbox_id,
       b.provider_generation, w.lease_expires_at, clock_timestamp(), l.payload->'prepared_dispatch',
       COALESCE(ta.request_digest,''), ta.deadline_at
FROM leased l
JOIN sandbox_product.workspaces w
  ON w.tenant_id = l.tenant_id AND w.workspace_id = l.workspace_id
JOIN sandbox_product.workspace_slots s
  ON s.tenant_id = l.tenant_id AND s.workspace_id = l.workspace_id
 AND s.slot_key = 'primary-code'
JOIN sandbox_product.provider_bindings b
  ON b.tenant_id = l.tenant_id AND b.workspace_id = l.workspace_id
 AND b.slot_key = 'primary-code' AND b.current
LEFT JOIN sandbox_product.product_operation_attempts ta
  ON ta.tenant_id = l.tenant_id AND ta.operation_id = l.operation_id AND ta.attempt_id = l.outbox_id
ORDER BY l.outbox_id`, limit, workerID, lease.String())
	if err != nil {
		return nil, storeError(ctx, opCtx, err, false)
	}
	defer rows.Close()

	var result []product.ReconcileWork
	for rows.Next() {
		var item product.ReconcileWork
		var capabilities, preparedRaw []byte
		var attemptDeadline *time.Time
		if err := rows.Scan(&item.TenantID, &item.OutboxID, &item.WorkspaceID, &item.OperationID, &item.LeaseOwner,
			&item.Slot.SlotKey, &item.Slot.Kind, &item.Slot.ProfileID, &capabilities, &item.Slot.DesiredState,
			&item.SlotGeneration, &item.PreviousGeneration,
			&item.WorkOrderID, &item.ProviderRevisionID, &item.RuntimeProfileID, &item.SandboxID,
			&item.ProviderGeneration, &item.WorkspaceExpiry, &item.DBNow, &preparedRaw,
			&item.AttemptRequestDigest, &attemptDeadline); err != nil {
			return nil, storeError(ctx, opCtx, err, false)
		}
		if err := json.Unmarshal(capabilities, &item.Slot.RequiredCapabilities); err != nil {
			return nil, product.ErrStoreUnavailable
		}
		if attemptDeadline != nil {
			item.AttemptDeadlineAt = *attemptDeadline
		}
		if len(preparedRaw) > 0 {
			var prep product.PreparedDispatch
			if err := json.Unmarshal(preparedRaw, &prep); err != nil {
				return nil, product.ErrStoreUnavailable
			}
			item.Prepared = &prep
		}
		item.SlotKey = product.PrimarySlotKey
		item.AttemptID = item.OutboxID
		item.FencingToken = item.SlotGeneration
		item.Action = "terminate"
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, storeError(ctx, opCtx, err, false)
	}
	if err := tx.Commit(opCtx); err != nil {
		return nil, storeError(ctx, opCtx, err, true)
	}
	return result, nil
}

// LeasePrimaryObservations claims primary-code Create/Terminate attempts for
// dual-evidence reconciliation, joining original Create attempt ca and
// projecting persisted a.deadline_at and b.create_operation_id.
func (s *Store) LeasePrimaryObservations(ctx context.Context, workerID string, lease time.Duration, limit int) ([]product.ProviderObservationWork, error) {
	if s == nil || s.pool == nil || ctx == nil || workerID == "" || lease < time.Second || lease > time.Minute || limit < 1 || limit > 100 {
		return nil, product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return nil, storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	rows, err := tx.Query(opCtx, `WITH candidates AS (
  SELECT a.tenant_id, a.operation_id, a.attempt_id
  FROM sandbox_product.product_operation_attempts a
  JOIN sandbox_product.workspaces w
    ON w.tenant_id = a.tenant_id AND w.workspace_id = a.workspace_id
  JOIN sandbox_product.workspace_slots s
    ON s.tenant_id = a.tenant_id AND s.workspace_id = a.workspace_id
   AND s.slot_key = 'primary-code' AND s.kind = 'code'
  JOIN sandbox_product.product_operations op
    ON op.tenant_id = a.tenant_id AND op.operation_id = a.operation_id
   AND op.workspace_id = a.workspace_id
  JOIN sandbox_product.outbox ob
    ON ob.tenant_id = a.tenant_id AND ob.workspace_id = a.workspace_id
   AND ob.operation_id = a.operation_id AND ob.outbox_id = a.attempt_id
  JOIN sandbox_product.provider_bindings b
    ON b.tenant_id = a.tenant_id AND b.workspace_id = a.workspace_id
   AND b.slot_key = 'primary-code' AND b.current
  JOIN sandbox_product.product_operation_attempts ca
    ON ca.tenant_id = b.tenant_id AND ca.operation_id = b.create_operation_id
   AND ca.attempt_id = b.create_attempt_id
   AND ca.workspace_id = b.workspace_id AND ca.slot_key = 'primary-code'
   AND ca.slot_generation = b.slot_generation AND ca.provider_action = 'create'
  WHERE a.slot_key = 'primary-code'
    AND a.session_id IS NULL
    AND a.state IN ('dispatched', 'accepted', 'running', 'outcome_unknown')
    AND op.reconciliation_status IN ('pending', 'reconciling')
    AND a.slot_generation = s.generation
    AND a.updated_at <= clock_timestamp()
    AND (a.reconcile_lease_owner IS NULL OR a.reconcile_lease_expires_at <= clock_timestamp())
    AND (
      (a.provider_action = 'create'
       AND op.operation_type = 'create_workspace'
       AND ob.message_type = 'workspace.reconcile'
       AND ob.payload->>'workspace_id' = a.workspace_id
       AND ob.payload->>'operation_id' = a.operation_id
       AND ob.payload->>'slot_key' = 'primary-code'
       AND (ob.payload->>'generation')::bigint = a.slot_generation
       AND b.slot_generation = a.slot_generation
       AND b.create_operation_id = a.operation_id
       AND b.create_attempt_id = a.attempt_id)
      OR
      (a.provider_action = 'terminate'
       AND op.operation_type = 'set_workspace_desired_state'
       AND ob.message_type = 'workspace.lifecycle'
       AND ob.payload->>'workspace_id' = a.workspace_id
       AND ob.payload->>'operation_id' = a.operation_id
       AND ob.payload->>'slot_key' = 'primary-code'
       AND ob.payload->>'action' = 'terminate'
       AND (ob.payload->>'generation')::bigint = a.slot_generation
       AND b.slot_generation = (ob.payload->>'previous_generation')::bigint
       AND b.create_operation_id = ob.payload->>'work_order_id')
    )
  ORDER BY a.updated_at, a.operation_id, a.attempt_id
  FOR UPDATE OF a SKIP LOCKED
  LIMIT $1
), leased AS (
  UPDATE sandbox_product.product_operation_attempts a
  SET reconcile_lease_owner = $2,
      reconcile_lease_expires_at = clock_timestamp() + $3::interval,
      updated_at = GREATEST(a.created_at, clock_timestamp())
  FROM candidates c
  WHERE a.tenant_id = c.tenant_id AND a.operation_id = c.operation_id AND a.attempt_id = c.attempt_id
  RETURNING a.*
)
SELECT l.tenant_id, l.workspace_id, l.operation_id, l.attempt_id, b.create_operation_id,
       l.slot_key, l.slot_generation, b.slot_generation, l.fencing_token, l.provider_action,
       b.runtime_profile_id, b.sandbox_id, COALESCE(l.provider_operation_id,''),
       b.provider_revision_id, b.provider_generation, l.deadline_at,
       op.operation_type, l.reconcile_lease_owner
FROM leased l
JOIN sandbox_product.provider_bindings b
  ON b.tenant_id = l.tenant_id AND b.workspace_id = l.workspace_id
 AND b.slot_key = 'primary-code' AND b.current
JOIN sandbox_product.product_operations op
  ON op.tenant_id = l.tenant_id AND op.operation_id = l.operation_id
ORDER BY l.operation_id, l.attempt_id`, limit, workerID, lease.String())
	if err != nil {
		return nil, storeError(ctx, opCtx, err, false)
	}
	defer rows.Close()

	var result []product.ProviderObservationWork
	for rows.Next() {
		var item product.ProviderObservationWork
		if err := rows.Scan(&item.TenantID, &item.WorkspaceID, &item.OperationID, &item.AttemptID, &item.WorkOrderID,
			&item.SlotKey, &item.SlotGeneration, &item.BindingSlotGeneration, &item.FencingToken, &item.ProviderAction,
			&item.RuntimeProfileID, &item.SandboxID, &item.ProviderOperationID,
			&item.ProviderRevisionID, &item.ProviderGeneration, &item.DeadlineAt,
			&item.OperationType, &item.LeaseOwner); err != nil {
			return nil, storeError(ctx, opCtx, err, false)
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, storeError(ctx, opCtx, err, false)
	}
	if err := tx.Commit(opCtx); err != nil {
		return nil, storeError(ctx, opCtx, err, true)
	}
	return result, nil
}

// PreparePrimaryCreateAttempt atomically persists the prepared Create attempt,
// the current Provider binding, and outbox.payload.prepared_dispatch BEFORE the
// first HTTP POST /v1/sandboxes leaves the process.
func (s *Store) PreparePrimaryCreateAttempt(ctx context.Context, work product.ReconcileWork, prepared product.PreparedDispatch) error {
	if s == nil || s.pool == nil || ctx == nil || prepared.Action != "create" || prepared.DeadlineAt.IsZero() {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var hasPrepared bool
	var now time.Time
	err = tx.QueryRow(opCtx, `SELECT (payload ? 'prepared_dispatch'), clock_timestamp()
FROM sandbox_product.outbox
WHERE tenant_id=$1 AND outbox_id=$2 AND state='leased' AND lease_owner=$3 AND lease_expires_at > clock_timestamp()
FOR UPDATE`, work.TenantID, work.OutboxID, work.LeaseOwner).Scan(&hasPrepared, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.ErrLeaseLost
	}
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	if hasPrepared {
		return product.ErrInvalid
	}

	// H5: Validate first-time prepared deadline against DB clock_timestamp();
	// never fabricate created_at to force an already-expired Create into prepared.
	if !prepared.DeadlineAt.After(now.Add(time.Second)) || prepared.DeadlineAt.After(now.Add(3*time.Minute)) {
		return product.ErrInvalid
	}
	if _, err := tx.Exec(opCtx, `INSERT INTO sandbox_product.product_operation_attempts
    (tenant_id, operation_id, attempt_id, workspace_id, slot_key, slot_generation, fencing_token,
     idempotency_key, request_digest, provider_revision_id, state, outcome, deadline_at,
     created_at, updated_at, provider_action)
VALUES ($1, $2, $3, $4, 'primary-code', $5, $6, $7, $8, $9, 'prepared', 'pending', $10, $11, $11, 'create')`,
		work.TenantID, work.OperationID, work.AttemptID, work.WorkspaceID,
		work.SlotGeneration, work.SlotGeneration, "product-"+work.AttemptID,
		prepared.RequestDigest, prepared.ProviderRevisionID, prepared.DeadlineAt, now); err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	if _, err := tx.Exec(opCtx, `INSERT INTO sandbox_product.provider_bindings
    (tenant_id, workspace_id, slot_key, slot_generation, binding_generation, provider_revision_id,
     runtime_profile_id, sandbox_id, create_operation_id, create_attempt_id, observed_state,
     current, created_at, updated_at, provider_generation)
VALUES ($1, $2, 'primary-code', $3, $3, $4, $5, $6, $7, $8, 'requested', true, $9, $9, 1)`,
		work.TenantID, work.WorkspaceID, work.SlotGeneration,
		prepared.ProviderRevisionID, prepared.RuntimeProfileID, prepared.SandboxID,
		work.OperationID, work.AttemptID, now); err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	prepJSON, err := json.Marshal(prepared)
	if err != nil {
		return product.ErrInvalid
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.outbox
SET payload = jsonb_set(payload, '{prepared_dispatch}', $1::jsonb, true), updated_at = $2
WHERE tenant_id=$3 AND outbox_id=$4 AND state='leased' AND lease_owner=$5
  AND lease_expires_at > clock_timestamp() AND NOT (payload ? 'prepared_dispatch')`,
		prepJSON, now, work.TenantID, work.OutboxID, work.LeaseOwner); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := tx.Commit(opCtx); err != nil {
		return storeError(ctx, opCtx, err, true)
	}
	return nil
}

// PreparePrimaryTerminateAttempt atomically syncs provider_generation on the
// current binding, inserts the prepared Terminate attempt, and records
// outbox.payload.prepared_dispatch BEFORE sending POST :terminate.
func (s *Store) PreparePrimaryTerminateAttempt(ctx context.Context, work product.ReconcileWork, prepared product.PreparedDispatch, syncedProviderGen int64) error {
	if s == nil || s.pool == nil || ctx == nil || prepared.Action != "terminate" || prepared.DeadlineAt.IsZero() || syncedProviderGen < 1 {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var hasPrepared bool
	var now time.Time
	err = tx.QueryRow(opCtx, `SELECT (payload ? 'prepared_dispatch'), clock_timestamp()
FROM sandbox_product.outbox
WHERE tenant_id=$1 AND outbox_id=$2 AND state='leased' AND lease_owner=$3 AND lease_expires_at > clock_timestamp()
FOR UPDATE`, work.TenantID, work.OutboxID, work.LeaseOwner).Scan(&hasPrepared, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.ErrLeaseLost
	}
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	if hasPrepared {
		return product.ErrInvalid
	}
	// H5: Validate first-time prepared Terminate deadline against DB clock_timestamp().
	if !prepared.DeadlineAt.After(now.Add(time.Second)) || prepared.DeadlineAt.After(now.Add(3*time.Minute)) {
		return product.ErrInvalid
	}

	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET provider_generation=$1, updated_at=$2
WHERE tenant_id=$3 AND workspace_id=$4 AND slot_key='primary-code'
  AND slot_generation=$5 AND sandbox_id=$6 AND create_operation_id=$7 AND current`,
		syncedProviderGen, now, work.TenantID, work.WorkspaceID, work.PreviousGeneration, work.SandboxID, work.WorkOrderID); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}

	if _, err := tx.Exec(opCtx, `INSERT INTO sandbox_product.product_operation_attempts
    (tenant_id, operation_id, attempt_id, workspace_id, slot_key, slot_generation, fencing_token,
     idempotency_key, request_digest, provider_revision_id, state, outcome, deadline_at,
     created_at, updated_at, provider_action)
VALUES ($1, $2, $3, $4, 'primary-code', $5, $6, $7, $8, $9, 'prepared', 'pending', $10, $11, $11, 'terminate')`,
		work.TenantID, work.OperationID, work.AttemptID, work.WorkspaceID,
		work.SlotGeneration, work.FencingToken, "product-"+work.AttemptID,
		prepared.RequestDigest, prepared.ProviderRevisionID, prepared.DeadlineAt, now); err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	prepJSON, err := json.Marshal(prepared)
	if err != nil {
		return product.ErrInvalid
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.outbox
SET payload = jsonb_set(payload, '{prepared_dispatch}', $1::jsonb, true), updated_at = $2
WHERE tenant_id=$3 AND outbox_id=$4 AND state='leased' AND lease_owner=$5
  AND lease_expires_at > clock_timestamp() AND NOT (payload ? 'prepared_dispatch')`,
		prepJSON, now, work.TenantID, work.OutboxID, work.LeaseOwner); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := tx.Commit(opCtx); err != nil {
		return storeError(ctx, opCtx, err, true)
	}
	return nil
}

// RecordPreparedDispatchEvidence writes dispatch evidence exclusively via
// UPDATE WHERE state='prepared' (preserving created_at & deadline_at so backdated
// expired prepared attempts pass CHECK), handles synchronous succeeded atomically,
// and never retires a current binding on local failure.
func (s *Store) RecordPreparedDispatchEvidence(ctx context.Context, work product.ReconcileWork, evidence product.ProviderOperationEvidence, manualReview bool, eventID string) error {
	if s == nil || s.pool == nil || ctx == nil || eventID == "" {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var now time.Time
	err = tx.QueryRow(opCtx, `SELECT clock_timestamp()
FROM sandbox_product.outbox
WHERE tenant_id=$1 AND outbox_id=$2 AND state='leased' AND lease_owner=$3 AND lease_expires_at > clock_timestamp()
FOR UPDATE`, work.TenantID, work.OutboxID, work.LeaseOwner).Scan(&now)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.ErrLeaseLost
	}
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}

	attemptState := evidence.State
	if attemptState == "" {
		attemptState = "outcome_unknown"
	}
	outcome := "pending"
	switch attemptState {
	case "succeeded", "failed", "cancelled":
		outcome = "known"
	case "outcome_unknown":
		outcome = "unknown"
	case "accepted", "running":
	default:
		attemptState = "outcome_unknown"
		outcome = "unknown"
	}
	obsAt := evidence.ObservedAt
	if obsAt.IsZero() {
		obsAt = now
	}

	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operation_attempts
SET provider_operation_id = COALESCE(NULLIF($1,''), provider_operation_id),
    state = $2, outcome = $3, error_code = NULLIF($4,''),
    dispatched_at = COALESCE(dispatched_at, $5),
    observed_at = $6,
    updated_at = GREATEST(created_at, $5)
WHERE tenant_id=$7 AND operation_id=$8 AND attempt_id=$9
  AND workspace_id=$10 AND slot_key='primary-code' AND slot_generation=$11 AND state='prepared'`,
		evidence.ProviderOperationID, attemptState, outcome, evidence.ErrorCode,
		now, obsAt, work.TenantID, work.OperationID, work.AttemptID, work.WorkspaceID, work.SlotGeneration); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}

	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.outbox
SET state='delivered', lease_owner=NULL, lease_expires_at=NULL, last_error_code=NULL, updated_at=$1
WHERE tenant_id=$2 AND outbox_id=$3 AND state='leased' AND lease_owner=$4 AND lease_expires_at > clock_timestamp()`,
		now, work.TenantID, work.OutboxID, work.LeaseOwner); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}

	targetSandboxID := work.SandboxID
	if targetSandboxID == "" {
		targetSandboxID = evidence.SandboxID
	}

	switch {
	case attemptState == "succeeded":
		if work.Action == "terminate" {
			if err := applyPrimaryTerminateSucceeded(opCtx, tx, work.TenantID, work.WorkspaceID, work.OperationID, work.SlotGeneration, work.PreviousGeneration, targetSandboxID, evidence.ProviderOperationID, 0, obsAt, now, eventID); err != nil {
				return primaryStoreError(ctx, opCtx, err, false)
			}
		} else {
			if err := applyPrimaryCreateSucceeded(opCtx, tx, work.TenantID, work.WorkspaceID, work.OperationID, work.SlotGeneration, targetSandboxID, evidence.ProviderOperationID, 0, obsAt, now, eventID); err != nil {
				return primaryStoreError(ctx, opCtx, err, false)
			}
		}
	case attemptState == "accepted" || attemptState == "running":
		bindingState, slotState, wsState, eventType := "provisioning", "provisioning", "provisioning", "slot.dispatch_accepted"
		bindingGen := work.SlotGeneration
		if work.Action == "terminate" {
			bindingState, slotState, wsState, eventType = "terminating", "terminating", "terminating", "slot.terminate_dispatch_accepted"
			bindingGen = work.PreviousGeneration
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET provider_operation_id = COALESCE(NULLIF($1,''), provider_operation_id),
    observed_state = $2, last_observed_at = $3, updated_at = $4
WHERE tenant_id=$5 AND workspace_id=$6 AND slot_key='primary-code' AND current
  AND ($7 = '' OR sandbox_id = $7) AND ($8 <= 0 OR slot_generation = $8)`,
			evidence.ProviderOperationID, bindingState, obsAt, now, work.TenantID, work.WorkspaceID, targetSandboxID, bindingGen); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='running', reconciliation_status='reconciling', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND operation_id=$3 AND workspace_id=$4`, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state=$1, version=version+1, updated_at=$2
WHERE tenant_id=$3 AND workspace_id=$4 AND slot_key='primary-code' AND generation=$5`,
			slotState, now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, wsState, now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, eventType, work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "outcome": outcome,
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	case attemptState == "outcome_unknown":
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='outcome_unknown', reconciliation_status='reconciling', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND operation_id=$3 AND workspace_id=$4`, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "", now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.dispatch_outcome_unknown", work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "outcome": "unknown",
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	default:
		// Single Binding Retirement Rule: once a binding exists (current=true),
		// any local dispatch failure unconditionally escalates to manual_review
		// without retiring the binding or releasing quota.
		_ = manualReview
		slotState := "degraded"
		if work.Action == "terminate" {
			slotState = "failed"
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='failed', reconciliation_status='manual_review', error_code=NULLIF($1,''), version=version+1, updated_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND workspace_id=$5`, evidence.ErrorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state=$1, version=version+1, updated_at=$2
WHERE tenant_id=$3 AND workspace_id=$4 AND slot_key='primary-code' AND generation=$5`,
			slotState, now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "degraded", now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.dispatch_failed", work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "outcome": "known",
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	}

	if err := tx.Commit(opCtx); err != nil {
		return storeError(ctx, opCtx, err, true)
	}
	return nil
}

// RecordPreparedTerminateGenerationConflict executes the atomic §4.3 SQL
// resolution after a prepared Terminate receives (409, SANDBOX_GENERATION_CONFLICT).
func (s *Store) RecordPreparedTerminateGenerationConflict(ctx context.Context, work product.ReconcileWork, decision product.PrimaryTerminateConflictDecision, eventID string) error {
	if s == nil || s.pool == nil || ctx == nil || eventID == "" {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var now time.Time
	err = tx.QueryRow(opCtx, `SELECT clock_timestamp()
FROM sandbox_product.outbox
WHERE tenant_id=$1 AND outbox_id=$2 AND state='leased' AND lease_owner=$3 AND lease_expires_at > clock_timestamp()
FOR UPDATE`, work.TenantID, work.OutboxID, work.LeaseOwner).Scan(&now)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.ErrLeaseLost
	}
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}

	obsAt := decision.ObservedAt
	if obsAt.IsZero() {
		obsAt = now
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operation_attempts
SET state='failed', outcome='known', error_code=NULLIF($1,''),
    dispatched_at=COALESCE(dispatched_at, $2), observed_at=$3,
    updated_at=GREATEST(created_at, $2)
WHERE tenant_id=$4 AND operation_id=$5 AND attempt_id=$6
  AND workspace_id=$7 AND slot_key='primary-code' AND slot_generation=$8 AND state='prepared'`,
		decision.ErrorCode, now, obsAt, work.TenantID, work.OperationID, work.AttemptID, work.WorkspaceID, work.SlotGeneration); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.outbox
SET state='delivered', lease_owner=NULL, lease_expires_at=NULL, last_error_code=NULL, updated_at=$1
WHERE tenant_id=$2 AND outbox_id=$3 AND state='leased' AND lease_owner=$4 AND lease_expires_at > clock_timestamp()`,
		now, work.TenantID, work.OutboxID, work.LeaseOwner); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}

	switch decision.Outcome {
	case product.TerminateConflictObservedTerminated:
		if err := applyPrimaryTerminateSucceeded(opCtx, tx, work.TenantID, work.WorkspaceID, work.OperationID, work.SlotGeneration, work.PreviousGeneration, work.SandboxID, "", decision.SyncProviderGeneration, obsAt, now, eventID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
	case product.TerminateConflictSyncAndRetry:
		if decision.SyncProviderGeneration > 0 {
			if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET provider_generation=$1, last_observed_at=$2, updated_at=$3
WHERE tenant_id=$4 AND workspace_id=$5 AND slot_key='primary-code' AND current
  AND ($6 = '' OR sandbox_id = $6) AND ($7 <= 0 OR slot_generation = $7)`,
				decision.SyncProviderGeneration, obsAt, now, work.TenantID, work.WorkspaceID, work.SandboxID, work.PreviousGeneration); err != nil {
				return primaryStoreError(ctx, opCtx, err, false)
			}
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='failed', reconciliation_status='complete', error_code=NULLIF($1,''), version=version+1, updated_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND workspace_id=$5`, decision.ErrorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state='failed', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`,
			now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "degraded", now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.terminate_generation_synced", work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "provider_generation": decision.SyncProviderGeneration,
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	default: // TerminateConflictEscalate
		if decision.SyncProviderGeneration > 0 {
			if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET provider_generation=$1, last_observed_at=$2, updated_at=$3
WHERE tenant_id=$4 AND workspace_id=$5 AND slot_key='primary-code' AND current
  AND ($6 = '' OR sandbox_id = $6) AND ($7 <= 0 OR slot_generation = $7)`,
				decision.SyncProviderGeneration, obsAt, now, work.TenantID, work.WorkspaceID, work.SandboxID, work.PreviousGeneration); err != nil {
				return primaryStoreError(ctx, opCtx, err, false)
			}
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='failed', reconciliation_status='manual_review', error_code=NULLIF($1,''), version=version+1, updated_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND workspace_id=$5`, decision.ErrorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state='failed', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`,
			now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "degraded", now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.dispatch_failed", work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration,
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	}

	if err := tx.Commit(opCtx); err != nil {
		return storeError(ctx, opCtx, err, true)
	}
	return nil
}

// FailUnpreparedPrimaryCreate settles an unprepared Create outbox item without
// inserting any attempt or binding row, allowing Case 2 Terminate to free quota.
func (s *Store) FailUnpreparedPrimaryCreate(ctx context.Context, work product.ReconcileWork, errorCode, eventID string) error {
	if s == nil || s.pool == nil || ctx == nil || eventID == "" {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var hasPrepared bool
	var now time.Time
	err = tx.QueryRow(opCtx, `SELECT (payload ? 'prepared_dispatch'), clock_timestamp()
FROM sandbox_product.outbox
WHERE tenant_id=$1 AND outbox_id=$2 AND state='leased' AND lease_owner=$3 AND lease_expires_at > clock_timestamp()
FOR UPDATE`, work.TenantID, work.OutboxID, work.LeaseOwner).Scan(&hasPrepared, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.ErrLeaseLost
	}
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	if hasPrepared {
		return product.ErrInvalid
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.outbox
SET state='delivered', lease_owner=NULL, lease_expires_at=NULL, last_error_code=NULLIF($1,''), updated_at=$2
WHERE tenant_id=$3 AND outbox_id=$4 AND state='leased' AND lease_owner=$5
  AND lease_expires_at > clock_timestamp() AND NOT (payload ? 'prepared_dispatch')`,
		errorCode, now, work.TenantID, work.OutboxID, work.LeaseOwner); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='failed', reconciliation_status='complete', error_code=NULLIF($1,''), version=version+1, updated_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND workspace_id=$5`, errorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state='failed', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`,
		now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "failed", now)
	if err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.dispatch_failed", work.OperationID, now, map[string]any{
		"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "unprepared": true,
	}); err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	if err := tx.Commit(opCtx); err != nil {
		return storeError(ctx, opCtx, err, true)
	}
	return nil
}

// CompleteUnpreparedPrimaryTermination settles an unprepared Terminate outbox
// item when pre-prepare ObserveSandbox already proved ObservedState==terminated,
// without inserting any fake Provider dispatch attempt.
func (s *Store) CompleteUnpreparedPrimaryTermination(ctx context.Context, work product.ReconcileWork, syncedGen int64, observedAt time.Time, eventID string) error {
	if s == nil || s.pool == nil || ctx == nil || eventID == "" {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var hasPrepared bool
	var now time.Time
	err = tx.QueryRow(opCtx, `SELECT (payload ? 'prepared_dispatch'), clock_timestamp()
FROM sandbox_product.outbox
WHERE tenant_id=$1 AND outbox_id=$2 AND state='leased' AND lease_owner=$3 AND lease_expires_at > clock_timestamp()
FOR UPDATE`, work.TenantID, work.OutboxID, work.LeaseOwner).Scan(&hasPrepared, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.ErrLeaseLost
	}
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	if hasPrepared {
		return product.ErrInvalid
	}
	if observedAt.IsZero() {
		observedAt = now
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.outbox
SET state='delivered', lease_owner=NULL, lease_expires_at=NULL, last_error_code=NULL, updated_at=$1
WHERE tenant_id=$2 AND outbox_id=$3 AND state='leased' AND lease_owner=$4
  AND lease_expires_at > clock_timestamp() AND NOT (payload ? 'prepared_dispatch')`,
		now, work.TenantID, work.OutboxID, work.LeaseOwner); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := applyPrimaryTerminateSucceeded(opCtx, tx, work.TenantID, work.WorkspaceID, work.OperationID, work.SlotGeneration, work.PreviousGeneration, work.SandboxID, "", syncedGen, observedAt, now, eventID); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := tx.Commit(opCtx); err != nil {
		return storeError(ctx, opCtx, err, true)
	}
	return nil
}

// EscalateUnpreparedPrimaryTerminate settles an unprepared Terminate outbox
// item to manual_review / degraded while keeping binding.current=true & quota
// held and inserting ZERO fake dispatch attempt rows.
func (s *Store) EscalateUnpreparedPrimaryTerminate(ctx context.Context, work product.ReconcileWork, errorCode, eventID string) error {
	if s == nil || s.pool == nil || ctx == nil || eventID == "" {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var hasPrepared bool
	var now time.Time
	err = tx.QueryRow(opCtx, `SELECT (payload ? 'prepared_dispatch'), clock_timestamp()
FROM sandbox_product.outbox
WHERE tenant_id=$1 AND outbox_id=$2 AND state='leased' AND lease_owner=$3 AND lease_expires_at > clock_timestamp()
FOR UPDATE`, work.TenantID, work.OutboxID, work.LeaseOwner).Scan(&hasPrepared, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.ErrLeaseLost
	}
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	if hasPrepared {
		return product.ErrInvalid
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.outbox
SET state='delivered', lease_owner=NULL, lease_expires_at=NULL, last_error_code=NULLIF($1,''), updated_at=$2
WHERE tenant_id=$3 AND outbox_id=$4 AND state='leased' AND lease_owner=$5
  AND lease_expires_at > clock_timestamp() AND NOT (payload ? 'prepared_dispatch')`,
		errorCode, now, work.TenantID, work.OutboxID, work.LeaseOwner); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='failed', reconciliation_status='manual_review', error_code=NULLIF($1,''), version=version+1, updated_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND workspace_id=$5`, errorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state='failed', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`,
		now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "degraded", now)
	if err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}
	if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.dispatch_failed", work.OperationID, now, map[string]any{
		"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "unprepared": true,
	}); err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	if err := tx.Commit(opCtx); err != nil {
		return storeError(ctx, opCtx, err, true)
	}
	return nil
}

// RetryPrimaryWork applies exponential backoff for primary outbox rows, and on
// maxAttempts exhaustion performs exact dead-letter handling:
//   - Prepared (Create or Terminate): hands off attempt to outcome_unknown + op outcome_unknown/reconciling
//   - Unprepared Create: failed/complete, workspace=failed, slot=failed (ZERO attempt/binding)
//   - Unprepared Terminate: failed/manual_review, workspace=degraded, slot=failed (keeps binding & quota, ZERO fake attempt)
func (s *Store) RetryPrimaryWork(ctx context.Context, work product.ReconcileWork, errorCode string, retryBase time.Duration, maxAttempts int, eventID string) error {
	if s == nil || s.pool == nil || ctx == nil || retryBase < time.Millisecond || maxAttempts < 1 || eventID == "" {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var attempts int
	var hasPrepared bool
	var messageType string
	var now time.Time
	err = tx.QueryRow(opCtx, `SELECT attempt_count, (payload ? 'prepared_dispatch'), message_type, clock_timestamp()
FROM sandbox_product.outbox
WHERE tenant_id=$1 AND outbox_id=$2 AND state='leased' AND lease_owner=$3 AND lease_expires_at > clock_timestamp()
FOR UPDATE`, work.TenantID, work.OutboxID, work.LeaseOwner).Scan(&attempts, &hasPrepared, &messageType, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.ErrLeaseLost
	}
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}

	if attempts < maxAttempts {
		delay := retryBase
		for i := 1; i < attempts && delay < time.Minute/2; i++ {
			delay *= 2
		}
		if delay > time.Minute {
			delay = time.Minute
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.outbox
SET state='pending', lease_owner=NULL, lease_expires_at=NULL, last_error_code=$1,
    available_at=$2, updated_at=$3
WHERE tenant_id=$4 AND outbox_id=$5 AND state='leased' AND lease_owner=$6 AND lease_expires_at > clock_timestamp()`,
			errorCode, now.Add(delay), now, work.TenantID, work.OutboxID, work.LeaseOwner); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := tx.Commit(opCtx); err != nil {
			return storeError(ctx, opCtx, err, true)
		}
		return nil
	}

	// Dead-letter path.
	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.outbox
SET state='dead_letter', lease_owner=NULL, lease_expires_at=NULL, last_error_code=$1, updated_at=$2
WHERE tenant_id=$3 AND outbox_id=$4 AND state='leased' AND lease_owner=$5 AND lease_expires_at > clock_timestamp()`,
		errorCode, now, work.TenantID, work.OutboxID, work.LeaseOwner); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}

	switch {
	case hasPrepared:
		// B12: Prepared dead-letter handover to dual-evidence reconciler.
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operation_attempts
SET state='outcome_unknown', outcome='unknown', error_code=NULLIF($1,''),
    updated_at=GREATEST(created_at, $2)
WHERE tenant_id=$3 AND operation_id=$4 AND attempt_id=$5
  AND workspace_id=$6 AND slot_key='primary-code' AND slot_generation=$7 AND state='prepared'`,
			errorCode, now, work.TenantID, work.OperationID, work.AttemptID, work.WorkspaceID, work.SlotGeneration); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='outcome_unknown', reconciliation_status='reconciling', error_code=NULLIF($1,''), version=version+1, updated_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND workspace_id=$5`, errorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "", now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.dispatch_outcome_unknown", work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "dead_letter_handover": true,
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	case messageType == "workspace.reconcile":
		// Unprepared Create dead-letter: ZERO attempt/binding, workspace=failed -> Case 2 cleans up.
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='failed', reconciliation_status='complete', error_code=NULLIF($1,''), version=version+1, updated_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND workspace_id=$5`, errorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state='failed', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`,
			now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "failed", now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.dispatch_failed", work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "unprepared": true,
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	default:
		// Unprepared Terminate dead-letter (R4-H2): exit 'terminating' -> 'degraded', manual_review, retain binding & quota.
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='failed', reconciliation_status='manual_review', error_code=NULLIF($1,''), version=version+1, updated_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND workspace_id=$5`, errorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state='failed', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`,
			now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "degraded", now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.dispatch_failed", work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "unprepared": true,
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	}

	if err := tx.Commit(opCtx); err != nil {
		return storeError(ctx, opCtx, err, true)
	}
	return nil
}

// RecordPrimaryObservation atomically applies a PrimaryObservationDecision while
// checking lease ownership and clearing BOTH reconcile_lease_owner and
// reconcile_lease_expires_at.
func (s *Store) RecordPrimaryObservation(ctx context.Context, work product.ProviderObservationWork, decision product.PrimaryObservationDecision, eventID string) error {
	if s == nil || s.pool == nil || ctx == nil || eventID == "" {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	defer rollbackBounded(tx, s.operationTimeout)

	var now time.Time
	err = tx.QueryRow(opCtx, `SELECT clock_timestamp()
FROM sandbox_product.product_operation_attempts
WHERE tenant_id=$1 AND operation_id=$2 AND attempt_id=$3
  AND reconcile_lease_owner=$4 AND reconcile_lease_expires_at > clock_timestamp()
FOR UPDATE`, work.TenantID, work.OperationID, work.AttemptID, work.LeaseOwner).Scan(&now)
	if errors.Is(err, pgx.ErrNoRows) {
		return product.ErrLeaseLost
	}
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}

	obsAt := decision.ObservedAt
	if obsAt.IsZero() {
		obsAt = now
	}
	attState := decision.AttemptState
	if attState == "" {
		attState = "outcome_unknown"
	}
	attOutcome := decision.AttemptOutcome
	if attOutcome == "" {
		attOutcome = "unknown"
	}

	if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operation_attempts
SET state=$1, outcome=$2,
    provider_operation_id = COALESCE(NULLIF($3,''), provider_operation_id),
    error_code = COALESCE(NULLIF($4,''), error_code),
    observed_at = $5,
    reconcile_lease_owner = NULL,
    reconcile_lease_expires_at = NULL,
    updated_at = GREATEST(created_at, $6)
WHERE tenant_id=$7 AND operation_id=$8 AND attempt_id=$9
  AND workspace_id=$10 AND slot_key='primary-code' AND slot_generation=$11
  AND reconcile_lease_owner=$12 AND reconcile_lease_expires_at > clock_timestamp()`,
		attState, attOutcome, decision.ProviderOperationID, decision.ErrorCode,
		obsAt, now, work.TenantID, work.OperationID, work.AttemptID, work.WorkspaceID, work.SlotGeneration, work.LeaseOwner); err != nil {
		return primaryStoreError(ctx, opCtx, err, false)
	}

	switch decision.Outcome {
	case product.PrimaryObservationCreateSucceeded:
		if err := applyPrimaryCreateSucceeded(opCtx, tx, work.TenantID, work.WorkspaceID, work.OperationID, work.SlotGeneration, work.SandboxID, decision.ProviderOperationID, decision.SyncProviderGeneration, obsAt, now, eventID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
	case product.PrimaryObservationCreateFailedRetireBinding:
		// ObserveSandbox == terminated -> retire binding so Case 2 Terminate can free quota (B5).
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET observed_state='terminated', current=false, last_observed_at=$1, updated_at=$2
WHERE tenant_id=$3 AND workspace_id=$4 AND slot_key='primary-code' AND current
  AND slot_generation=$5 AND ($6 = '' OR sandbox_id = $6)`,
			obsAt, now, work.TenantID, work.WorkspaceID, work.SlotGeneration, work.SandboxID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='failed', reconciliation_status='complete', error_code=NULLIF($1,''), version=version+1, updated_at=$2
WHERE tenant_id=$3 AND operation_id=$4 AND workspace_id=$5`, decision.ErrorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state='failed', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`,
			now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "failed", now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.failed", work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "binding_retired": true,
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	case product.PrimaryObservationTerminateSucceeded:
		if work.BindingSlotGeneration < 1 {
			return product.ErrInvalid
		}
		if err := applyPrimaryTerminateSucceeded(opCtx, tx, work.TenantID, work.WorkspaceID, work.OperationID, work.SlotGeneration, work.BindingSlotGeneration, work.SandboxID, decision.ProviderOperationID, decision.SyncProviderGeneration, obsAt, now, eventID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
	case product.PrimaryObservationEscalateManualReview:
		if decision.SyncProviderGeneration > 0 {
			bindingGen := work.BindingSlotGeneration
			if bindingGen < 1 && work.ProviderAction == "create" {
				bindingGen = work.SlotGeneration
			}
			if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET provider_generation=$1, last_observed_at=$2, updated_at=$3
WHERE tenant_id=$4 AND workspace_id=$5 AND slot_key='primary-code' AND current
  AND ($6 = '' OR sandbox_id = $6) AND ($7 <= 0 OR slot_generation = $7)`,
				decision.SyncProviderGeneration, obsAt, now, work.TenantID, work.WorkspaceID, work.SandboxID, bindingGen); err != nil {
				return primaryStoreError(ctx, opCtx, err, false)
			}
		}
		opState := decision.OperationState
		if opState != "failed" && opState != "outcome_unknown" {
			opState = "outcome_unknown"
		}
		slotState := "degraded"
		if work.ProviderAction == "terminate" {
			slotState = "failed"
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state=$1, reconciliation_status='manual_review', error_code=NULLIF($2,''), version=version+1, updated_at=$3
WHERE tenant_id=$4 AND operation_id=$5 AND workspace_id=$6`, opState, decision.ErrorCode, now, work.TenantID, work.OperationID, work.WorkspaceID); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := execExactlyOne(opCtx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state=$1, version=version+1, updated_at=$2
WHERE tenant_id=$3 AND workspace_id=$4 AND slot_key='primary-code' AND generation=$5`,
			slotState, now, work.TenantID, work.WorkspaceID, work.SlotGeneration); err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		seq, err := lockWorkspaceAndAdvancePrimary(opCtx, tx, work.TenantID, work.WorkspaceID, "degraded", now)
		if err != nil {
			return primaryStoreError(ctx, opCtx, err, false)
		}
		if err := insertPrimaryEvent(opCtx, tx, work.TenantID, work.WorkspaceID, seq, eventID, "slot.reconcile_manual_review", work.OperationID, now, map[string]any{
			"slot_key": product.PrimarySlotKey, "generation": work.SlotGeneration, "error_code": decision.ErrorCode,
		}); err != nil {
			return storeError(ctx, opCtx, err, false)
		}
	default:
		return product.ErrInvalid
	}

	if err := tx.Commit(opCtx); err != nil {
		return storeError(ctx, opCtx, err, true)
	}
	return nil
}

// RetryPrimaryObservation releases the attempt reconciliation lease and backs
// off updated_at while preserving persisted deadline_at untouched.
func (s *Store) RetryPrimaryObservation(ctx context.Context, work product.ProviderObservationWork, retryDelay time.Duration) error {
	if s == nil || s.pool == nil || ctx == nil || retryDelay < time.Millisecond {
		return product.ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	tag, err := s.pool.Exec(opCtx, `UPDATE sandbox_product.product_operation_attempts
SET reconcile_lease_owner = NULL,
    reconcile_lease_expires_at = NULL,
    updated_at = GREATEST(created_at, clock_timestamp() + $1::interval)
WHERE tenant_id=$2 AND operation_id=$3 AND attempt_id=$4
  AND reconcile_lease_owner=$5 AND reconcile_lease_expires_at > clock_timestamp()`,
		retryDelay.String(), work.TenantID, work.OperationID, work.AttemptID, work.LeaseOwner)
	if err != nil {
		return storeError(ctx, opCtx, err, false)
	}
	if tag.RowsAffected() != 1 {
		return product.ErrLeaseLost
	}
	return nil
}

func applyPrimaryCreateSucceeded(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, workspaceID, operationID string,
	slotGeneration int64,
	sandboxID string,
	providerOpID string,
	syncProviderGen int64,
	observedAt, now time.Time,
	eventID string,
) error {
	if syncProviderGen > 0 {
		if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET provider_operation_id = COALESCE(NULLIF($1,''), provider_operation_id),
    provider_generation = $2, observed_state = 'ready', last_observed_at = $3, updated_at = $4
WHERE tenant_id=$5 AND workspace_id=$6 AND slot_key='primary-code' AND current
  AND slot_generation=$7 AND ($8 = '' OR sandbox_id = $8)`,
			providerOpID, syncProviderGen, observedAt, now, tenantID, workspaceID, slotGeneration, sandboxID); err != nil {
			return err
		}
	} else {
		if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET provider_operation_id = COALESCE(NULLIF($1,''), provider_operation_id),
    observed_state = 'ready', last_observed_at = $2, updated_at = $3
WHERE tenant_id=$4 AND workspace_id=$5 AND slot_key='primary-code' AND current
  AND slot_generation=$6 AND ($7 = '' OR sandbox_id = $7)`,
			providerOpID, observedAt, now, tenantID, workspaceID, slotGeneration, sandboxID); err != nil {
			return err
		}
	}
	if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='succeeded', reconciliation_status='complete', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND operation_id=$3 AND workspace_id=$4`, now, tenantID, operationID, workspaceID); err != nil {
		return err
	}
	if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state='ready', observed_generation=generation, version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`,
		now, tenantID, workspaceID, slotGeneration); err != nil {
		return err
	}
	seq, err := lockWorkspaceAndAdvancePrimary(ctx, tx, tenantID, workspaceID, "active", now)
	if err != nil {
		return err
	}
	return insertPrimaryEvent(ctx, tx, tenantID, workspaceID, seq, eventID, "workspace.ready", operationID, now, map[string]any{
		"slot_key": product.PrimarySlotKey, "generation": slotGeneration,
	})
}

func applyPrimaryTerminateSucceeded(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, workspaceID, operationID string,
	slotGeneration int64,
	bindingSlotGeneration int64,
	sandboxID string,
	providerOpID string,
	syncProviderGen int64,
	observedAt, now time.Time,
	eventID string,
) error {
	if syncProviderGen > 0 {
		if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET provider_operation_id = COALESCE(NULLIF($1,''), provider_operation_id),
    provider_generation = $2, observed_state = 'terminated', current = false,
    last_observed_at = $3, updated_at = $4
WHERE tenant_id=$5 AND workspace_id=$6 AND slot_key='primary-code' AND current
  AND ($7 <= 0 OR slot_generation = $7) AND ($8 = '' OR sandbox_id = $8)`,
			providerOpID, syncProviderGen, observedAt, now, tenantID, workspaceID, bindingSlotGeneration, sandboxID); err != nil {
			return err
		}
	} else {
		if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.provider_bindings
SET provider_operation_id = COALESCE(NULLIF($1,''), provider_operation_id),
    observed_state = 'terminated', current = false,
    last_observed_at = $2, updated_at = $3
WHERE tenant_id=$4 AND workspace_id=$5 AND slot_key='primary-code' AND current
  AND ($6 <= 0 OR slot_generation = $6) AND ($7 = '' OR sandbox_id = $7)`,
			providerOpID, observedAt, now, tenantID, workspaceID, bindingSlotGeneration, sandboxID); err != nil {
			return err
		}
	}
	if err := revokeWorkspaceRuntimeAccess(ctx, tx, tenantID, workspaceID, now); err != nil {
		return err
	}
	if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.product_operations
SET state='succeeded', reconciliation_status='complete', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND operation_id=$3 AND workspace_id=$4`, now, tenantID, operationID, workspaceID); err != nil {
		return err
	}
	if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspace_slots
SET observed_state='terminated', observed_generation=generation, version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND slot_key='primary-code' AND generation=$4`,
		now, tenantID, workspaceID, slotGeneration); err != nil {
		return err
	}
	seq, err := lockWorkspaceAndAdvancePrimary(ctx, tx, tenantID, workspaceID, "terminated", now)
	if err != nil {
		return err
	}
	return insertPrimaryEvent(ctx, tx, tenantID, workspaceID, seq, eventID, "workspace.terminated", operationID, now, map[string]any{
		"slot_key": product.PrimarySlotKey, "generation": slotGeneration,
	})
}

func execExactlyOne(ctx context.Context, tx pgx.Tx, missingErr error, query string, args ...any) error {
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return missingErr
	}
	return nil
}

func primaryStoreError(parent, op context.Context, err error, commit bool) error {
	if errors.Is(err, product.ErrLeaseLost) || errors.Is(err, product.ErrVersionConflict) || errors.Is(err, product.ErrInvalid) {
		return err
	}
	return storeError(parent, op, err, commit)
}

func lockWorkspaceAndAdvancePrimary(ctx context.Context, tx pgx.Tx, tenantID, workspaceID, observedState string, now time.Time) (int64, error) {
	var sequence int64
	if err := tx.QueryRow(ctx, `SELECT next_event_sequence FROM sandbox_product.workspaces
WHERE tenant_id=$1 AND workspace_id=$2 FOR UPDATE`, tenantID, workspaceID).Scan(&sequence); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, product.ErrLeaseLost
		}
		return 0, err
	}
	if observedState == "" {
		if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspaces SET version=version+1,
next_event_sequence=next_event_sequence+1,updated_at=$1 WHERE tenant_id=$2 AND workspace_id=$3`, now, tenantID, workspaceID); err != nil {
			return 0, err
		}
		return sequence, nil
	}
	if err := execExactlyOne(ctx, tx, product.ErrLeaseLost, `UPDATE sandbox_product.workspaces SET observed_state=$1,version=version+1,
next_event_sequence=next_event_sequence+1,updated_at=$2 WHERE tenant_id=$3 AND workspace_id=$4`, observedState, now, tenantID, workspaceID); err != nil {
		return 0, err
	}
	return sequence, nil
}

func revokeWorkspaceRuntimeAccess(ctx context.Context, tx pgx.Tx, tenantID, workspaceID string, now time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE sandbox_product.connection_grants
SET state='revoked'
WHERE tenant_id=$1 AND workspace_id=$2 AND state='issued'`, tenantID, workspaceID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE sandbox_product.runtime_sessions
SET state='closed', version=version+1, updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND state IN ('requested','provisioning','ready','active','draining')`,
		now, tenantID, workspaceID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE sandbox_product.control_leases
SET state='revoked', updated_at=$1
WHERE tenant_id=$2 AND workspace_id=$3 AND state='active'`, now, tenantID, workspaceID); err != nil {
		return err
	}
	return nil
}

func insertPrimaryEvent(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, workspaceID string,
	sequence int64,
	eventID, eventType, operationID string,
	now time.Time,
	attributes map[string]any,
) error {
	encoded, _ := json.Marshal(attributes)
	_, err := tx.Exec(ctx, `INSERT INTO sandbox_product.workspace_events
    (tenant_id, workspace_id, sequence, event_id, event_type, subject_type, subject_id,
     operation_id, actor_type, actor_id, occurred_at, attributes)
VALUES ($1, $2, $3, $4, $5, 'workspace', $2, $6, 'service', 'product-reconciler', $7, $8)`,
		tenantID, workspaceID, sequence, eventID, eventType, operationID, now, encoded)
	return err
}
