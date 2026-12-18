# Operations & Supported Scope

[简体中文](operations.zh-CN.md)

## Supported Scope

This release is validated for:

1. **Authenticated, trusted multi-tenant Linux deployments** (`linux/amd64` and `linux/arm64/v8`) using hardened Docker containers or Kubernetes (`deploy/kubernetes/production`), backed by PostgreSQL 16, Redis/Valkey 8, and S3-compatible object storage.
2. **Bounded single-host macOS development** using the Apple Container CLI app-image smoke workflow (`./scripts/apple-container-smoke.sh`).

### Explicit Non-Claims

- **No hostile-kernel isolation**: Shared-kernel container isolation does not claim VM/microVM-grade `hostile_workload_isolation`.
- **Production SLO attainment requires live observation**: Built-in telemetry/SLO models provide deterministic burn-rate alerting and non-claiming window receipts; sustained production SLO attainment is established only over live production observation windows.

---

## Startup, Drain & Restore Order

### Startup Order

1. Core data stores: PostgreSQL, Redis/Valkey, S3-compatible object storage, and Vault/KMS.
2. Schema migrations: `sandbox product migrate`.
3. PKI & policy authorities: `certificate-controller`, `workload-credential-controller`, `egress-policy-state-authority`.
4. Workload agents: `workload-tls-agent`, `workload-material-agent`.
5. Execution & routing roles: `provider serve`, `gateway serve`, `browser-action-ingress`, `product serve`.

### Graceful Drain Order

Drain in reverse order: stop accepting external traffic at `product serve` / `gateway serve` / `browser-action-ingress`, allow active sessions and witness writes to flush within drain budgets, quiesce `provider serve`, then stop workload agents and control-plane controllers.

---

## Backup, PITR & Disaster Recovery

- **PostgreSQL Backups**: Take consistent base backups (`pg_basebackup`) with continuous WAL archiving.
- **Isolated PITR Drills**: Validate backups into an isolated restore target (never over live primaries), verify artifact checksums and tamper rejection, and measure RTO/RPO before promoting (`internal/backup`).
- **Offline Recording Key Migration**: When rotating legacy recording keys to KMS-managed handles, run offline migration with verified checksums before switching write keys.

---

## Observability & Rollout

- **Metrics & Tracing (`internal/telemetry`)**: Low-cardinality Prometheus metric definitions, log field sanitization, W3C `traceparent` propagation helpers, and multi-window SLO burn-rate alerting.
- **Upgrades & Canary Rollouts (`internal/rollout`)**: Follow expand/migrate/contract database migration discipline to preserve N/N-1 version skew compatibility, gate canary promotion on error/latency budgets, and enforce bounded drain on rollback.
