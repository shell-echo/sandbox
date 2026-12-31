# Production Coding Onboarding (`prod-coding`)

[简体中文](README.zh-CN.md)

Turnkey, fail-closed 4-role onboarding bundle for the production **Product v2 ↔ Provider v2 (`coding_shell`)** vertical—scaffolded with `sandbox init --profile prod-coding` and verified by role-aware `sandbox doctor`.

## Quick Run

```bash
# 1. Zero-Docker check: build, scaffold in temp dir, verify 0600/0700 perms & doctor --strict gate
./examples/production-coding/run.sh --check

# 2. Scaffold a persistent deployment directory
./examples/production-coding/run.sh --init ./prod-coding
# Or directly: ./sandbox init --profile prod-coding --out ./prod-coding

# 3. Real-binary PostgreSQL + Docker vertical E2E (requires Docker)
./examples/production-coding/run.sh --live
```

---

## Role Separation (4 Independent OS Processes)

Production coding splits migration authority from runtime authority and isolates Product from Provider into four OS processes, each with its own config file and `unix-workload-material.v1` socket:

| Role Command | Config File | Material-Agent Socket (Container) | Purpose |
| :--- | :--- | :--- | :--- |
| `sandbox provider migrate` | `provider-migrate.toml` | `/run/sandbox/secrets/provider-migration/material-agent.sock` | One-shot Provider PostgreSQL DDL (`provider_migrator`, `cache_seconds = 0`) |
| `sandbox product migrate` | `product-migrate.toml` | `/run/sandbox/secrets/product-migration/material-agent.sock` | One-shot Product PostgreSQL DDL (`product_migrator`, `cache_seconds = 0`) |
| `sandbox provider serve` | `provider.toml` | `/run/sandbox/secrets/provider/material-agent.sock` | Provider v2 `coding_shell` execution plane (5 `RoleProvider` bindings, `migration_max_connections = 0`) |
| `sandbox product serve` | `product.toml` | `/run/sandbox/secrets/product/material-agent.sock` | Product v2 control plane with `provider_execution` (8 `RoleProduct` bindings) |

---

## Mandatory Pre-Launch Operator Checklist

Starter configs are structurally valid (`healthy = true`) yet explicitly **not production-ready** (`ready = false`) until you complete all six steps:

### 1. Replace Placeholder Digests & Match Host Architecture

- Update `image_reference`, `image_digest`, `base_revision_digest`, and `policy_digest` in `product.toml`.
- Update matching `image`, `architecture` (`amd64` or `arm64`), and `snapshot_restore_profiles.suite_digest` in `provider.toml`.

### 2. Install Real Fail-Closed Artifact Scanners

- Replace `active_content_command` and `malware_command` in `provider.toml` with clean absolute paths to non-world-writable scanner binaries (exit `0` = pass, exit `1` = reject). Starter paths intentionally do not exist so `sandbox provider serve` fails closed.
- Both `sandbox provider serve` and `sandbox doctor` enforce the same static admission boundary:
  - Clean absolute, non-world-writable runnable file with component-by-component POSIX symlink resolution.
  - Rejects common shell interpreters, generic command wrappers, and known no-op binaries (including distribution-prefixed coreutils variants such as `gnutrue`) directly or at any symlink hop.
- Static admission cannot prove arbitrary executable behavior—independently verify real scanner detection semantics before launch (or use Phase 6 v3 private scanner service isolation).

### 3. Align Provider Container Runtime User (`coding.lifecycle.user`)

- The starter sets non-root `user = "1000:1000"` matching `expected_uid`/`expected_gid`.
- Because Provider runs `os.Chown` on per-sandbox mount directories under `data_root`, an unprivileged `sandbox provider serve` process without `CAP_CHOWN` must run with the same UID:GID as `coding.lifecycle.user` (verified by `sandbox doctor`'s `provider_runtime_user` check).

### 4. Provision Per-Role Material Agents & PostgreSQL Grants

- Mount each host `secrets/<role>/` (`0700`) to `/run/sandbox/secrets/<role>/` and align `expected_uid` / `expected_gid`.
- Run each role's `workload-material-agent` with mode-`0600` sockets. No raw passwords are stored in `.env`.

### 5. Gate Deployment with `--strict`

```bash
./sandbox doctor --strict --config ./prod-coding/provider-migrate.toml
./sandbox doctor --strict --config ./prod-coding/product-migrate.toml
./sandbox doctor --strict --config ./prod-coding/provider.toml
./sandbox doctor --strict --config ./prod-coding/product.toml
```

### 6. Run Migrations Before Long-Running Services

```bash
./sandbox provider migrate --config ./prod-coding/provider-migrate.toml
./sandbox product migrate  --config ./prod-coding/product-migrate.toml
./sandbox provider serve   --config ./prod-coding/provider.toml
./sandbox product serve    --config ./prod-coding/product.toml
```

---

## Real-Binary Verification (`--live`)

`./examples/production-coding/run.sh --live` runs `TestProductProductionCodingExecutionEndToEnd` against real PostgreSQL 18 + Docker binaries, verifying container hardening, exec, concurrent idempotency, outage replay, mid-flight restart recovery, and container teardown.

> [!NOTE]
> `--live` uses isolated ephemeral test PKI, material agents, DB roles, and container fixtures; it validates the real binary runtime path rather than executing the unconfigured starter placeholders.

---

## Optional Restricted Outbound Network (v2 Only)

Every Production Coding container defaults to air-gapped (`NetworkMode = "none"`).
On Provider v2 (`sandbox.provider-process.v2`), operators needing controlled outbound access (such as pinned registries or corporate proxies while blocking RFC1918 and cloud metadata) can opt in:

1. Configure `[provider_process.coding.restricted_network]` and `[[provider_process.coding.restricted_network.policies]]` in `provider.toml` (matching `coding.lifecycle`'s `host`, `namespace`, and `controller_id`, with a digest-pinned gateway image and operator-owned `uplink_network`).
2. Set matching `network_policy_reference = "<ref>"` under `[product_process.provider_execution.coding_profile]` in `product.toml`.
3. Re-run `sandbox doctor --strict` on `provider.toml` to verify the gateway image, uplink network, and policies.

> [!CAUTION]
> **Security Boundary**: Phase 6 v3 Coding (`sandbox.provider-process.v3`) unconditionally rejects `[provider_process.coding.restricted_network]` fail-closed and remains strictly `NetworkMode = "none"`.
