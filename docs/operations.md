# Operations & Supported Scope

[简体中文](operations.zh-CN.md)

This guide defines the validated deployment targets for `sandbox`, explicit security and SLO non-claims, startup and graceful drain order, PostgreSQL PITR drills, and rollout governance.

## Supported Scope

This release is validated for:

1. **Authenticated, trusted multi-tenant Linux deployments** (`linux/amd64` and `linux/arm64/v8`):
   - **Compact Production** (`deploy/docker-compose.prod.yml`): 2–4 GiB control-plane footprint suited for 4C8G / 8C16G hosts and small-to-medium clusters.
   - **Strict Multi-Role & Kubernetes Production** (`deploy/kubernetes/production`): backed by PostgreSQL 18, Redis/Valkey 9, and S3-compatible object storage.
2. **Bounded single-host macOS development**: Apple Container CLI app-image smoke workflow (`./scripts/apple-container-smoke.sh`) and local `sandbox serve` development.

> **Explicit Non-Claims**
>
> - **No hostile-kernel isolation**: Shared-kernel container hardening does **not** claim VM/microVM-grade `hostile_workload_isolation`. Pair untrusted hostile workloads with gVisor or Kata / Firecracker on verified nodes.
> - **Production SLO attainment requires live observation**: Built-in telemetry and SLO models provide deterministic burn-rate alerting and non-claiming window receipts; sustained production SLO attainment is established only over live production observation windows.

---

## Startup & Graceful Drain Order

### Startup Order

1. **Core data stores**: PostgreSQL, Redis/Valkey, S3-compatible object storage, and Vault/KMS.
2. **PKI & policy authorities**: `certificate-controller`, `workload-credential-controller`, and `egress-policy-state-authority`.
3. **Workload agents & preflight gate**: Start `workload-tls-agent` and per-role `workload-material-agent` sockets, then run `sandbox doctor --strict` against every role config before launch (see [`examples/production-coding/README.md`](../examples/production-coding/README.md)).
4. **One-shot schema migrations**: Run `sandbox provider migrate` and `sandbox product migrate`.
5. **Execution & routing roles**: Start `provider serve`, `gateway serve`, `browser-action-ingress`, and `product serve`.

### Graceful Drain Order

Drain strictly in reverse order:

1. Stop accepting new external traffic at `product serve`, `gateway serve`, and `browser-action-ingress`.
2. Allow active sessions and action-history witness writes to flush within drain budgets.
3. Quiesce `provider serve`.
4. Stop workload agents and control-plane controllers last.

---

## Backup, PITR & Disaster Recovery

- **PostgreSQL Backups**: Capture consistent physical base backups (`pg_basebackup`) paired with continuous WAL archiving.
- **Isolated PITR Drills (`internal/backup`)**: Always restore into an isolated target (never over live primaries). Verify artifact checksums, tamper rejection, and named-point PITR, and measure RTO/RPO before promoting.
- **Offline Recording Key Migration**: When rotating legacy recording keys to KMS-managed handles, complete offline migration with verified checksums before switching active write keys.

---

## Observability, WebRTC & Rollout

- **Metrics & Tracing (`internal/telemetry`)**: Every HTTP entrypoint exposes low-cardinality Prometheus `/metrics`, W3C `traceparent` propagation, sanitized log fields, and multi-window SLO burn-rate alerting.
- **WebRTC NAT Traversal (`[webrtc]`)**: When serving BrowserLive or DesktopLive across public networks or strict firewalls, configure STUN/TURN (`credential_file` mode `0600`), `ice_lite`, a fixed UDP port range, and `max_fps` / `max_bitrate_kbps` caps in `config.toml`.
- **Upgrades & Canary Rollouts (`internal/rollout`)**: Follow expand / migrate / contract database migration discipline to preserve N/N-1 version skew compatibility, gate canary promotion on error and latency budgets, and enforce bounded drain on rollback.
