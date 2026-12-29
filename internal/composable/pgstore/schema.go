// Package pgstore implements the PostgreSQL 16 single-authority HA StateStore
// and coordination layer for internal/composable (ADR 0066 Pillar E).
//
// All correctness-critical HA state lives in PostgreSQL:
//   - Authoritative Workspace/Slot state & 5-tuple fenced CAS transitions
//   - Single-flight operation uniqueness & in-flight allocation barriers
//   - Workspace lifecycle owner leases with monotonic fencing tokens
//   - Active slot pin leases (atomic NOT EXISTS idle-reaper verification)
//   - Transactional compensation outbox (FOR UPDATE SKIP LOCKED)
//
// Valkey/Redis is NEVER required for correctness; optional soft-state fan-out
// lives separately in internal/composable/valkeynotify.
package pgstore

// SchemaSQL defines the idempotent PostgreSQL 16 schema for single-authority
// multi-replica Composable orchestration.
const SchemaSQL = `
CREATE SCHEMA IF NOT EXISTS sandbox_composable;

CREATE TABLE IF NOT EXISTS sandbox_composable.state_store (
    store_key   TEXT PRIMARY KEY,
    revision    BIGINT NOT NULL DEFAULT 1,
    payload     JSONB  NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS sandbox_composable.workspace_leases (
    tenant_id             TEXT NOT NULL,
    workspace_id          TEXT NOT NULL,
    lifecycle_owner_token TEXT NOT NULL,
    lifecycle_fence       BIGINT NOT NULL DEFAULT 1,
    lifecycle_lease_until TIMESTAMPTZ NOT NULL,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, workspace_id)
);

CREATE TABLE IF NOT EXISTS sandbox_composable.operations (
    operation_id         TEXT PRIMARY KEY,
    tenant_id            TEXT NOT NULL,
    workspace_id         TEXT NOT NULL,
    workspace_generation BIGINT NOT NULL,
    capability_id        TEXT NOT NULL,
    idempotency_key      TEXT NOT NULL DEFAULT '',
    owner_id             TEXT NOT NULL,
    fence                BIGINT NOT NULL DEFAULT 1,
    status               TEXT NOT NULL, -- 'running' | 'completed' | 'aborted'
    cancel_requested     BOOLEAN NOT NULL DEFAULT FALSE,
    lease_until          TIMESTAMPTZ NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_composable_ops_singleflight_running
    ON sandbox_composable.operations (tenant_id, workspace_id, workspace_generation, capability_id)
    WHERE status = 'running';

CREATE TABLE IF NOT EXISTS sandbox_composable.slot_pins (
    slot_id         TEXT NOT NULL,
    slot_generation BIGINT NOT NULL,
    holder_id       TEXT NOT NULL,
    lease_until     TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (slot_id, slot_generation, holder_id)
);

CREATE INDEX IF NOT EXISTS idx_composable_slot_pins_expiry
    ON sandbox_composable.slot_pins (slot_id, slot_generation, lease_until);

CREATE TABLE IF NOT EXISTS sandbox_composable.outbox (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT NOT NULL,
    dedupe_key   TEXT NOT NULL UNIQUE,
    payload      JSONB NOT NULL,
    attempts     INTEGER NOT NULL DEFAULT 0,
    available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completed_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS idx_composable_outbox_pending
    ON sandbox_composable.outbox (available_at, id)
    WHERE completed_at IS NULL;
`
