# Local Workspace Storage

[简体中文](workspace-storage.zh-CN.md)

**Local Workspace Storage v1** provides pluggable persistent `/mnt/user-data` storage for the single-controller Local `/instances` Docker runtime (`sandbox serve`), while keeping the public `workspace_volume` HTTP API unchanged and keeping all storage credentials strictly outside sandbox workloads.

## Scope & Architectural Boundaries

`sandbox` strictly separates three workspace layers:

| Surface | Authority & Scope | Affected by Local Workspace Storage v1? |
| :--- | :--- | :--- |
| **Local `/instances`** | Single-controller Docker runtime & `/mnt/user-data` persistence | **Yes** (`docker_volume`, `posix`, `s3`) |
| **Product** | Multi-tenant workspace aggregation, PostgreSQL authority, revision CAS, Guest Agent commit (ADR 0044) | **Protocol only**: `product_process.object_storage` gains `addressing_style` (`path` \| `virtual-hosted`) via shared `internal/s3client` |
| **Provider** | Contract-locked Provider execution & temporary mounts (`contract/`) | **No** — contracts and Provider lifecycle are untouched |

### Core Engineering Invariants

1. **Container stopped $\neq$ workspace committed**: `Stop` confirms `RuntimeStopped` and validates mount evidence first, then commits the workspace. If commit fails or conflicts on remote CAS, `Stop` returns an error and marks the instance `failed`.
2. **Materialization and commit separation**: A workspace may only commit when `MaterializationComplete && WritePossible` hold under active single-writer ownership and confirmed `RuntimeStopped`. An interrupted or failed `Hydrate` can never be promoted into a compensating commit.
3. **Persistence barrier on removal & recovery**: `Remove` and startup `Recover` (including interrupted `removing` states) validate runtime ownership and mount evidence, refusing to destroy an instance, managed orphan container, or scratch copy while uncommitted (`commit_pending`), conflicted (`conflict`), fenced, or quarantined data exists (`409 instance.workspace_protected`).
4. **Single-writer ownership**: At most one active binding may attach to a given logical workspace per controller (including adopted legacy Named Volume containers). Concurrent attachment returns `409 instance.workspace_busy`. Note that sharing a single Docker daemon across multiple independent controllers does not isolate physical Docker Named Volume namespaces automatically.
5. **Logical volume name $\neq$ tenant authorization**: `workspace_volume` is scoped inside the trusted server-side `namespace`; SHA-256 directory/key derivation prevents path traversal and delimiter ambiguity, not cross-tenant access.
6. **Immutable storage profile bindings**: Bindings persist a non-sensitive `storage_profile_id` fingerprint (backend kind, namespace, endpoint/bucket/region/key prefix or POSIX root/storage ID; excluding secret keys so credential rotation works). Changing backend, bucket, prefix, or POSIX storage identity fails closed as configuration drift and requires explicit migration.

---

## Backend Selection Matrix

| Workload Profile | Recommended Mode | Durability & RPO | Symlinks / Hardlinks | Current Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| Local development, single-host DeerFlow | `docker_volume` (default) | Retained on local Docker storage domain | Supported by Docker volume FS | Unit tests + local Docker integration tests |
| Production Linux host with pre-mounted CFS / NAS / EFS / NFS | `posix` | Direct writes to shared FS; follows underlying FS durability | Supported by underlying FS | Unit tests (mount check, `os.OpenRoot`, UID/GID preflight, symlink guards) + local Docker bind integration test; certify target cloud FS permissions & locks before production |
| Small-file / heavy-I/O engineering trees (Python venv, `node_modules/.bin`, `pnpm`) | `posix` (e.g., JuiceFS / CephFS / CFS Turbo) | Follows underlying FS & writeback config | Supported by underlying FS | Pre-mounted POSIX candidate; certify target FS in staging |
| Infrequent start, short sessions, cost-sensitive object storage | `s3` | Last confirmed committed snapshot (worst-case RPO = full session length) | **Rejected in v1** (fails closed; never silently skipped) | Unit & fault-injection tests against local HTTPS TLS 1.3 mock server; real cloud & end-to-end crash certification required per target provider (see matrix below) |
| Multi-controller Active-Active or cross-node automatic failover | *Non-goal in v1* | Requires distributed fencing & coordination authority | N/A | Planned for Phase 2+ |
| Product multi-tenant user workspaces | Product Revision Store | PostgreSQL + immutable blobs + CAS branch head | Per ADR 0044 | Governed separately |

---

## Configuration Reference

Configure `[runtime.docker.workspace_storage]` in `config.toml` (environment variables with `SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_*` override file values as usual). Unknown keys under this section fail startup closed.

### 1. Docker Named Volume (Default)

```toml
[runtime.docker.workspace_storage]
mode = "docker_volume"
```

Omitting the section selects `docker_volume` and supports pre-provisioned named Docker volume plugins. Note that v1 tracks exclusive single-writer bindings per controller in `<repository.file.path>.workspace-bindings.json` (so two instances on the same controller can no longer attach the same `workspace_volume` concurrently).

### 2. Pre-Mounted POSIX Shared Directory (`posix`)

```toml
[runtime.docker.workspace_storage]
mode = "posix"
namespace = "deerflow-prod"

[runtime.docker.workspace_storage.posix]
root = "/srv/sandbox/workspaces"
require_mount = true
storage_id = "cfs-prod-01"
```

Operational requirements:
- **Local Docker daemon required**: Controller and Docker daemon must share a local host filesystem view (remote `tcp://`/`https://`/`ssh://` Docker hosts are rejected for `posix` and `s3`).
- **Mount & storage identity verification**: `require_mount = true` (mandatory in `application.mode = "production"`) verifies that `root` is an active mount point on startup and before mount/hydrate/commit. To detect a different filesystem mounted at the same path, configure `storage_id` AND pre-create an administrator-owned regular file `<posix.root>/.sandbox-storage-id` containing the exact matching `storage_id` (verified via `os.OpenRoot` on startup and before every mount, hydrate, and commit). Without `storage_id`, `require_mount = true` proves a mount is active but cannot distinguish two different filesystems at the same path.
- **UID alignment & `root_squash`**: Workloads run as `runtime.docker.user` (default `65532:65532`). In v1, startup preflight requires the numeric UID in `runtime.docker.user` to match the controller process's effective UID so `0750` leaf directories are genuinely readable and writable by the workload; mismatched UIDs fail closed at startup. `sandbox` never sets `0777` or runs recursive `chown`.
- **Directory mapping & retention**: Workspaces map to `<root>/v1/<scope-hash>/<workspace-hash>`. `Remove(instance)` preserves the persistent directory; `<repository.file.path>.workspace-bindings.json` records `last_attached_at` / `last_detached_at` for audited operator garbage collection.

### 3. S3 Snapshot Mode (`s3`)

```toml
[runtime.docker.workspace_storage]
mode = "s3"
namespace = "deerflow-prod"

[runtime.docker.workspace_storage.s3]
endpoint = "https://cos.ap-guangzhou.myqcloud.com"
bucket = "sandbox-workspaces-1250000000"
region = "ap-guangzhou"
addressing_style = "virtual-hosted"     # "path" (default) | "virtual-hosted"
key_prefix = "local-workspaces/v1"
credentials_file = "/run/sandbox/private/workspace-s3.json"
ca_file = ""
allowed_hosts = []
scratch_root = "/var/lib/sandbox/workspace-scratch"

request_timeout_seconds = 60
hydrate_timeout_seconds = 300
flush_timeout_seconds = 300

max_archive_bytes = 536870912           # 512 MiB
max_expanded_bytes = 1073741824         # 1 GiB
max_file_bytes = 268435456              # 256 MiB
max_entries = 50000
max_path_depth = 64
max_path_bytes = 4096
max_concurrent_transfers = 2
```

Private credentials file (`chmod 0600`, non-symlink regular file):

```json
{
  "access_key_id": "<provided-at-runtime>",
  "secret_key": "<provided-at-runtime>"
}
```

(Optional `"session_token"` is supported for STS credentials.)

#### Remote Object Layout & Consistency
- `HEAD` — JSON pointer updated conditionally with `If-None-Match: *` (first commit) or `If-Match: <strong-etag>` (subsequent commits), with durable `PendingCommit` identity persisted locally before updating `HEAD` so restarts can idempotently recognize completed commits.
- `manifests/<commit-id>.json` — Immutable commit manifest (`If-None-Match: *`) with archive SHA-256, byte bounds, and entry count.
- `snapshots/<sha256>.tar` — Immutable uncompressed tar archive created with `If-None-Match: *`; if an object already exists at that key, its full SHA-256 is verified through EOF before reuse.

#### S3 Mode Constraints & Capacity Planning
- **RPO / Failure semantics**:
  - **Control-process crash / `SIGKILL` on a persistent host**: Local `scratch_root` and binding metadata typically remain on host disk for recovery (`Recover` transitions interrupted active/committing bindings to `commit_pending` so compensating commit can run).
  - **Pod eviction (ephemeral `emptyDir`) or host/node loss**: Uncommitted edits since the last confirmed `Stop` commit are lost (worst-case RPO = full session length).
- **Peak local disk & runtime scratch quota**: Hydrate/Commit temporarily holds mount contents, staged tar, and unpacked staging simultaneously. Budget at least **3× `max_expanded_bytes` per concurrent active transfer** on `scratch_root`, and back `scratch_root` with an isolated filesystem or project quota so a running container cannot exhaust host disk before commit.
- **Permissions & unsupported file types in v1**: Read-only file/directory modes (e.g., `0400`, `0500`) are preserved across archive/restore while stripping SUID/SGID/sticky and group/world write bits (`0022`). Symlinks, hardlinks, device nodes, FIFOs, sockets, and unconstrained PAX/xattr extensions are rejected on both archive and restore. Workloads relying on symlinks (`venv`, `node_modules/.bin`, `pnpm`) should use `posix` mode.
- **First-create vs remote loss**: Once a workspace has committed or observed a remote `HEAD`, a subsequent remote `404` fails closed (`409 instance.workspace_protected`) rather than initializing an empty workspace.

---

## S3-Compatible Provider Certification Levels

Virtual-hosted addressing solves URL/Host syntax differences; production readiness also depends on TLS 1.3, SigV4 canonicalization, strong ETags, and conditional writes (`If-Match` / `If-None-Match`).

Certification levels:
- **L0**: AWS SigV4 vectors, URL/Host/SNI addressing, and strict configuration validation tests.
- **L1**: HTTPS `GET` / `PUT` / `HEAD` / `DELETE` protocol operations verified against a real target endpoint.
- **L2**: Full EOF SHA-256 integrity, strong ETag handling, and conditional `If-Match` / `If-None-Match` conflict verified against a real target endpoint.
- **L3**: Concurrent attachment, process crash recovery, and multi-stage fault injection verified end-to-end with real Docker + real storage backend.

| Provider / Backend | Preferred `addressing_style` | Current Evidence in This Repo | Required Before Production |
| :--- | :--- | :--- | :--- |
| Local HTTPS TLS 1.3 mock test server | `path` & `virtual-hosted` | **L0 unit verified; L1/L2 protocol & partial L3 fault-injection simulated in unit tests** | Real Docker + real S3 endpoint end-to-end L3 test |
| AWS S3 | `virtual-hosted` | **L0 unit verified; L1–L3 candidate** | Live L1–L3 verification with target region & IAM policy |
| Tencent Cloud COS | `virtual-hosted` | **L0 unit verified; L1–L3 candidate** | Use `<bucket>-<appid>` and regional COS endpoint; live L1–L3 verification (TLS 1.3 + conditional PUT) |
| Aliyun OSS | `virtual-hosted` | **L0 unit verified; L1–L3 candidate** | Use S3-compatible endpoint; live L1–L3 verification (SigV4 + conditional PUT) |
| Cloudflare R2 | `path` | **L0 unit verified; L1–L3 candidate** | Use account endpoint + `region = "auto"`; live L1–L3 verification |
| MinIO / Ceph RGW | `path` | **L0 unit verified; L1–L3 candidate** | Provide `ca_file` for private PKI; live L1–L3 verification (TLS 1.3 + conditional PUT) |
| Huawei OBS / Volcengine TOS / GCS Interop | Endpoint-dependent | **L0 unit verified; L1–L3 candidate** | Live L1–L3 verification before enabling `s3` mode |

### Product Object Storage `addressing_style`

`[product_process.object_storage]` also supports `addressing_style = "virtual-hosted"` (default remains `"path"`):

```toml
[product_process.object_storage]
enabled = true
endpoint = "https://s3.ap-southeast-1.amazonaws.com"
bucket = "example-product-blobs"
region = "ap-southeast-1"
addressing_style = "virtual-hosted"
credentials_file = "/run/sandbox/private/product-s3.json"
```

---

## Mode Switching, Migration & Explicit Non-Goals

- **Switching modes or storage profiles**: Existing named volumes, POSIX directories, and S3 snapshots are never auto-migrated when changing `mode`, `namespace`, S3 endpoint/bucket/region/addressing_style/key_prefix/`scratch_root`, or POSIX `root`/`storage_id` (each is bound into the immutable `storage_profile_id`; rotating `secret_key` does not change `storage_profile_id`). Stop and detach all active instances first, explicitly migrate data to the target backend layout, and archive the previous binding registry rather than blindly wiping active/initialized ownership evidence.
- **Explicit Non-Goals in v1**:
  - Multi-controller Active-Active scheduling or automatic cross-node failover.
  - Concurrent multi-instance write sharing of a single workspace on `/instances` (multi-slot sharing within a single Local Composable `WorkspaceSession` is supported for `docker_volume` and `posix` with reserved `sbx-ws-*` volume ownership, while `s3` remains single-instance exclusive — see [Composable Optional Capabilities](composable-capabilities.md)).
  - Live/online point-in-time snapshots while containers are running.
  - Zero-data-loss guarantees for `s3` scratch mode on node/Pod loss.
  - Public `/workspaces/*` deletion or revision management APIs.
  - Kubernetes-native workload execution driver (see [`deploy/kubernetes/storage/README.md`](../deploy/kubernetes/storage/README.md) for storage component references and boundaries).
