package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	pgAdvisoryLockSalt       int64 = 5829401731
	pgSchemaAdvisoryLockSalt int64 = 5829401733
	pgRollbackTimeout              = 5 * time.Second
)

func rollbackTx(tx pgx.Tx) {
	rbCtx, cancel := context.WithTimeout(context.Background(), pgRollbackTimeout)
	defer cancel()
	_ = tx.Rollback(rbCtx)
}

func ttlMicros(ttl time.Duration) int64 {
	us := ttl.Microseconds()
	if us <= 0 {
		return 1
	}
	return us
}

// PGXBackend executes Store's authoritative transactions directly against
// PostgreSQL 16 via pgxpool.Pool.
type PGXBackend struct {
	pool *pgxpool.Pool
}

// New constructs a production PostgreSQL-backed Store using pool.
func New(pool *pgxpool.Pool, cfg Config) (*Store, error) {
	if pool == nil {
		return nil, errors.New("pgxpool.Pool is required")
	}
	return NewWithBackend(&PGXBackend{pool: pool}, cfg)
}

// EnsureSchema serializes concurrent multi-replica startup DDL with a
// PostgreSQL advisory transaction lock to prevent catalog race errors (H-8).
func (b *PGXBackend) EnsureSchema(ctx context.Context) error {
	tx, err := b.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('sandbox_composable_schema_init', $1))`, pgSchemaAdvisoryLockSalt); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, SchemaSQL); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (b *PGXBackend) LoadSnapshot(ctx context.Context, storeKey string) (PersistedSnapshot, int64, error) {
	var (
		rev int64
		raw []byte
	)
	err := b.pool.QueryRow(ctx,
		`SELECT revision, payload FROM sandbox_composable.state_store WHERE store_key = $1`,
		storeKey,
	).Scan(&rev, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		var empty PersistedSnapshot
		normalizeSnapshot(&empty)
		return empty, 0, nil
	}
	if err != nil {
		return PersistedSnapshot{}, 0, err
	}
	var snap PersistedSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return PersistedSnapshot{}, 0, fmt.Errorf("decode pgstore snapshot: %w", err)
	}
	normalizeSnapshot(&snap)
	return snap, rev, nil
}

func (b *PGXBackend) TransactSnapshot(ctx context.Context, storeKey string, fn func(snap *PersistedSnapshot) error) (PersistedSnapshot, int64, error) {
	tx, err := b.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return PersistedSnapshot{}, 0, err
	}
	defer rollbackTx(tx)

	// Serialize concurrent replicas mutating the same store_key via advisory xact lock.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, $2))`, storeKey, pgAdvisoryLockSalt); err != nil {
		return PersistedSnapshot{}, 0, err
	}

	var (
		rev int64
		raw []byte
	)
	var snap PersistedSnapshot
	err = tx.QueryRow(ctx,
		`SELECT revision, payload FROM sandbox_composable.state_store WHERE store_key = $1 FOR UPDATE`,
		storeKey,
	).Scan(&rev, &raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return PersistedSnapshot{}, 0, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &snap); err != nil {
			return PersistedSnapshot{}, 0, fmt.Errorf("decode pgstore snapshot: %w", err)
		}
	}
	normalizeSnapshot(&snap)

	if err := fn(&snap); err != nil {
		return PersistedSnapshot{}, 0, err
	}

	encoded, err := json.Marshal(snap)
	if err != nil {
		return PersistedSnapshot{}, 0, fmt.Errorf("encode pgstore snapshot: %w", err)
	}
	nextRev := rev + 1
	_, err = tx.Exec(ctx, `
INSERT INTO sandbox_composable.state_store (store_key, revision, payload, updated_at)
VALUES ($1, $2, $3::jsonb, clock_timestamp())
ON CONFLICT (store_key) DO UPDATE
SET revision = EXCLUDED.revision,
    payload = EXCLUDED.payload,
    updated_at = clock_timestamp()`,
		storeKey, nextRev, string(encoded),
	)
	if err != nil {
		return PersistedSnapshot{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return PersistedSnapshot{}, 0, err
	}
	return snap, nextRev, nil
}

// AcquireWorkspaceLease uses PostgreSQL clock_timestamp() exclusively and only
// acquires when no unexpired lease exists, preserving strict monotonic fences
// across release/reacquire cycles (C-6, C-7, H01).
func (b *PGXBackend) AcquireWorkspaceLease(ctx context.Context, tenantID, wsID, ownerToken string, ttl time.Duration, _ time.Time) (WorkspaceLease, error) {
	var (
		fence int64
		until time.Time
	)
	err := b.pool.QueryRow(ctx, `
INSERT INTO sandbox_composable.workspace_leases (tenant_id, workspace_id, lifecycle_owner_token, lifecycle_fence, lifecycle_lease_until, updated_at)
VALUES ($1, $2, $3, 1, clock_timestamp() + ($4 * interval '1 microsecond'), clock_timestamp())
ON CONFLICT (tenant_id, workspace_id) DO UPDATE
SET lifecycle_owner_token = EXCLUDED.lifecycle_owner_token,
    lifecycle_fence = sandbox_composable.workspace_leases.lifecycle_fence + 1,
    lifecycle_lease_until = clock_timestamp() + ($4 * interval '1 microsecond'),
    updated_at = clock_timestamp()
WHERE sandbox_composable.workspace_leases.lifecycle_lease_until <= clock_timestamp()
RETURNING lifecycle_fence, lifecycle_lease_until`,
		tenantID, wsID, ownerToken, ttlMicros(ttl),
	).Scan(&fence, &until)
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkspaceLease{}, ErrLeaseConflict
	}
	if err != nil {
		return WorkspaceLease{}, err
	}
	return WorkspaceLease{
		TenantID:    tenantID,
		WorkspaceID: wsID,
		OwnerToken:  ownerToken,
		Fence:       fence,
		LeaseUntil:  until.UTC(),
	}, nil
}

func (b *PGXBackend) RenewWorkspaceLease(ctx context.Context, lease WorkspaceLease, ttl time.Duration, _ time.Time) (WorkspaceLease, error) {
	var until time.Time
	err := b.pool.QueryRow(ctx, `
UPDATE sandbox_composable.workspace_leases
SET lifecycle_lease_until = clock_timestamp() + ($1 * interval '1 microsecond'),
    updated_at = clock_timestamp()
WHERE tenant_id = $2 AND workspace_id = $3
  AND lifecycle_owner_token = $4 AND lifecycle_fence = $5
  AND lifecycle_lease_until > clock_timestamp()
RETURNING lifecycle_lease_until`,
		ttlMicros(ttl), lease.TenantID, lease.WorkspaceID, lease.OwnerToken, lease.Fence,
	).Scan(&until)
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkspaceLease{}, ErrStaleFence
	}
	if err != nil {
		return WorkspaceLease{}, err
	}
	lease.LeaseUntil = until.UTC()
	return lease, nil
}

// ReleaseWorkspaceLease expires the lease row in place rather than deleting it
// so lifecycle_fence stays strictly monotonic across release/re-acquire (C-6).
func (b *PGXBackend) ReleaseWorkspaceLease(ctx context.Context, lease WorkspaceLease) error {
	_, err := b.pool.Exec(ctx, `
UPDATE sandbox_composable.workspace_leases
SET lifecycle_lease_until = '-infinity'::timestamptz,
    updated_at = clock_timestamp()
WHERE tenant_id = $1 AND workspace_id = $2 AND lifecycle_owner_token = $3 AND lifecycle_fence = $4`,
		lease.TenantID, lease.WorkspaceID, lease.OwnerToken, lease.Fence,
	)
	return err
}

func (b *PGXBackend) StartOperation(ctx context.Context, op OperationRecord, ttl time.Duration, _ time.Time) (OperationRecord, error) {
	tx, err := b.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return OperationRecord{}, err
	}
	defer rollbackTx(tx)

	// Atomically expire timed-out running operations for this single-flight key
	// before attempting insert (H-9).
	if _, err := tx.Exec(ctx, `
UPDATE sandbox_composable.operations
SET status = 'aborted', updated_at = clock_timestamp()
WHERE tenant_id = $1 AND workspace_id = $2 AND workspace_generation = $3 AND capability_id = $4
  AND status = 'running' AND lease_until <= clock_timestamp()`,
		op.TenantID, op.WorkspaceID, op.WorkspaceGeneration, op.CapabilityID,
	); err != nil {
		return OperationRecord{}, err
	}

	if op.Fence <= 0 {
		op.Fence = 1
	}
	op.Status = "running"
	var until time.Time
	err = tx.QueryRow(ctx, `
INSERT INTO sandbox_composable.operations
    (operation_id, tenant_id, workspace_id, workspace_generation, capability_id, idempotency_key, owner_id, fence, status, cancel_requested, lease_until, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'running', FALSE, clock_timestamp() + ($9 * interval '1 microsecond'), clock_timestamp(), clock_timestamp())
RETURNING lease_until`,
		op.OperationID, op.TenantID, op.WorkspaceID, op.WorkspaceGeneration, op.CapabilityID,
		op.IdempotencyKey, op.OwnerID, op.Fence, ttlMicros(ttl),
	).Scan(&until)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			if pgErr.ConstraintName == "idx_composable_ops_singleflight_running" {
				return OperationRecord{}, ErrOperationInFlight
			}
			return OperationRecord{}, fmt.Errorf("%w: %s", ErrDuplicateOperationID, op.OperationID)
		}
		return OperationRecord{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return OperationRecord{}, err
	}
	op.LeaseUntil = until.UTC()
	return op, nil
}

func (b *PGXBackend) CompleteOperation(ctx context.Context, operationID, ownerID string, fence int64, finalStatus string, _ time.Time) error {
	if finalStatus != "completed" && finalStatus != "aborted" {
		finalStatus = "completed"
	}
	tag, err := b.pool.Exec(ctx, `
UPDATE sandbox_composable.operations
SET status = $1, updated_at = clock_timestamp()
WHERE operation_id = $2 AND owner_id = $3 AND fence = $4
  AND status = 'running' AND lease_until > clock_timestamp()`,
		finalStatus, operationID, ownerID, fence,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrStaleFence
	}
	return nil
}

func (b *PGXBackend) RequestCancelWorkspaceOps(ctx context.Context, tenantID, wsID string, wsGen uint64, _ time.Time) (int, error) {
	tag, err := b.pool.Exec(ctx, `
UPDATE sandbox_composable.operations
SET cancel_requested = TRUE, updated_at = clock_timestamp()
WHERE tenant_id = $1 AND workspace_id = $2 AND ($3 = 0 OR workspace_generation = $3)
  AND status = 'running'`,
		tenantID, wsID, wsGen,
	)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (b *PGXBackend) CountActiveWorkspaceOps(ctx context.Context, tenantID, wsID string, wsGen uint64, _ time.Time) (int, error) {
	var count int
	err := b.pool.QueryRow(ctx, `
SELECT count(*) FROM sandbox_composable.operations
WHERE tenant_id = $1 AND workspace_id = $2 AND ($3 = 0 OR workspace_generation = $3)
  AND status = 'running' AND lease_until > clock_timestamp()`,
		tenantID, wsID, wsGen,
	).Scan(&count)
	return count, err
}

func (b *PGXBackend) IsOperationCancelRequested(ctx context.Context, operationID string) (bool, error) {
	var canceled bool
	err := b.pool.QueryRow(ctx,
		`SELECT cancel_requested FROM sandbox_composable.operations WHERE operation_id = $1`,
		operationID,
	).Scan(&canceled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return canceled, err
}

func (b *PGXBackend) AcquireSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string, ttl time.Duration, _ time.Time) error {
	_, err := b.pool.Exec(ctx, `
INSERT INTO sandbox_composable.slot_pins (slot_id, slot_generation, holder_id, lease_until, updated_at)
VALUES ($1, $2, $3, clock_timestamp() + ($4 * interval '1 microsecond'), clock_timestamp())
ON CONFLICT (slot_id, slot_generation, holder_id) DO UPDATE
SET lease_until = EXCLUDED.lease_until, updated_at = clock_timestamp()`,
		slotID, slotGen, holderID, ttlMicros(ttl),
	)
	return err
}

func (b *PGXBackend) ReleaseSlotPin(ctx context.Context, slotID string, slotGen uint64, holderID string) error {
	_, err := b.pool.Exec(ctx, `
DELETE FROM sandbox_composable.slot_pins
WHERE slot_id = $1 AND slot_generation = $2 AND holder_id = $3`,
		slotID, slotGen, holderID,
	)
	return err
}

func (b *PGXBackend) HasActiveSlotPins(ctx context.Context, slotID string, slotGen uint64, _ time.Time) (bool, error) {
	var exists bool
	err := b.pool.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM sandbox_composable.slot_pins
    WHERE slot_id = $1 AND slot_generation = $2 AND lease_until > clock_timestamp()
)`,
		slotID, slotGen,
	).Scan(&exists)
	return exists, err
}

func (b *PGXBackend) EnqueueOutbox(ctx context.Context, kind, dedupeKey string, payload json.RawMessage, _ time.Time) error {
	_, err := b.pool.Exec(ctx, `
INSERT INTO sandbox_composable.outbox (kind, dedupe_key, payload, available_at, created_at)
VALUES ($1, $2, $3::jsonb, clock_timestamp(), clock_timestamp())
ON CONFLICT (dedupe_key) DO NOTHING`,
		kind, dedupeKey, string(payload),
	)
	return err
}

func (b *PGXBackend) ClaimOutboxBatch(ctx context.Context, limit int, lease time.Duration, _ time.Time) ([]OutboxItem, error) {
	tx, err := b.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return nil, err
	}
	defer rollbackTx(tx)

	rows, err := tx.Query(ctx, `
SELECT id, kind, dedupe_key, payload, attempts, available_at
FROM sandbox_composable.outbox
WHERE completed_at IS NULL AND available_at <= clock_timestamp()
ORDER BY available_at ASC, id ASC
LIMIT $1
FOR UPDATE SKIP LOCKED`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	var items []OutboxItem
	for rows.Next() {
		var it OutboxItem
		var raw []byte
		if err := rows.Scan(&it.ID, &it.Kind, &it.DedupeKey, &raw, &it.Attempts, &it.AvailableAt); err != nil {
			rows.Close()
			return nil, err
		}
		it.Payload = append(json.RawMessage(nil), raw...)
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	leaseUS := ttlMicros(lease)
	for i := range items {
		var nextAvail time.Time
		if err := tx.QueryRow(ctx, `
UPDATE sandbox_composable.outbox
SET attempts = attempts + 1,
    available_at = clock_timestamp() + ($1 * interval '1 microsecond')
WHERE id = $2
RETURNING attempts, available_at`,
			leaseUS, items[i].ID,
		).Scan(&items[i].Attempts, &nextAvail); err != nil {
			return nil, err
		}
		items[i].AvailableAt = nextAvail.UTC()
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return items, nil
}

func (b *PGXBackend) CompleteOutboxItem(ctx context.Context, id int64, claimAttempts int, _ time.Time) error {
	tag, err := b.pool.Exec(ctx, `
UPDATE sandbox_composable.outbox
SET completed_at = clock_timestamp()
WHERE id = $1 AND attempts = $2 AND completed_at IS NULL AND available_at > clock_timestamp()`,
		id, claimAttempts,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrStaleFence
	}
	return nil
}

func (b *PGXBackend) Close() error {
	// Caller owns the shared pgxpool.Pool lifecycle.
	return nil
}

var _ Backend = (*PGXBackend)(nil)
