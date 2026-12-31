# Local Workspace Storage

[简体中文](workspace-storage.zh-CN.md)

**Local Workspace Storage v1** adds pluggable persistent `/mnt/user-data` backends (`docker_volume`, `posix`, and `s3`) to the single-controller Local `/instances` Docker runtime (`sandbox serve`). It preserves the public `workspace_volume` HTTP API unchanged and keeps all storage credentials strictly outside sandbox containers.

**On this page:**
- [Scope & Architectural Boundaries](#scope--architectural-boundaries)
- [Backend Selection Matrix](#backend-selection-matrix)
- [Configuration Reference](#configuration-reference)
- [S3-Compatible Provider Certification Levels](#s3-compatible-provider-certification-levels)
- [Mode Switching, Migration & Explicit Non-Goals](#mode-switching-migration--explicit-non-goals)

---

## Scope & Architectural Boundaries

`sandbox` strictly separates three workspace layers:

| Surface | Authority & Scope | Affected by Local Workspace Storage v1? |
| :--- | :--- | :--- |
| **Local `/instances`** | Single-controller Docker runtime & `/mnt/user-data` persistence | **Yes** (`docker_volume`, `posix`, `s3`) |
| **Product** | Multi-tenant workspace aggregation, PostgreSQL authority, revision CAS, Guest Agent commit (ADR 0044) | **Protocol only**: `product_process.object_storage` gains `addressing_style` (`path` \| `virtual-hosted`) via `internal/s3client` |
| **Provider** | Contract-locked Provider execution & temporary mounts (`contract/`) | **No** — contracts and Provider lifecycle are untouched |

### Core Engineering Invariants

1. **Container stopped != workspace committed**: `Stop` confirms `RuntimeStopped` and validates mount evidence before committing. If commit fails or hits a remote CAS conflict, `Stop` returns an error and marks the instance `failed`.
2. **Materialization and commit separation**: Commits are allowed only when `MaterializationComplete && WritePossible` hold under active single-writer ownership and confirmed `RuntimeStopped`. An interrupted or failed `Hydrate` is never promoted to a compensating commit.
3. **Persistence barrier on removal & recovery**: `Remove` and startup `Recover` (including interrupted `removing` states) verify runtime ownership and mount evidence. They refuse to destroy an instance, managed orphan container, or scratch copy when `commit_pending`, `conflict`, fenced, or quarantined data exists (`409 instance.workspace_protected`).
4. **Single-writer ownership**: At most one active binding per controller may attach to a logical workspace (including adopted legacy Named Volume containers); concurrent attachment returns `409 instance.workspace_busy`. Sharing one Docker daemon across independent controllers does not isolate physical Named Volume namespaces automatically.
5. **Logical volume name != tenant authorization**: `workspace_volume` is scoped inside the trusted server-side `namespace`. SHA-256 directory/key derivation prevents path traversal and delimiter ambiguity, not cross-tenant access.
6. **Immutable storage profile bindings**: Bindings store a non-sensitive `storage_profile_id` fingerprint (backend kind, namespace, endpoint/bucket/region/key prefix, or POSIX root/storage ID; secret keys are excluded so rotation works). Changing backend, bucket, prefix, or POSIX identity fails closed as drift and requires explicit migration.

---

## Backend Selection Matrix

| Workload Profile | Recommended Mode | Durability & RPO | Symlinks / Hardlinks | Current Verification Evidence |
| :--- | :--- | :--- | :--- | :--- |
| Local development, single-host DeerFlow | `docker_volume` (default) | Local Docker storage domain | Supported by Docker volume FS | Unit + local Docker integration tests |
| Production Linux host with pre-mounted CFS / NAS / EFS / NFS | `posix` | Direct writes to shared FS; follows underlying FS | Supported by underlying FS | Unit + local Docker bind integration tests *(certify target cloud FS locks/permissions before prod)* |
| Small-file / heavy-I/O trees (Python `venv`, `node_modules/.bin`, `pnpm`) | `posix` (JuiceFS / CephFS / CFS Turbo) | Follows underlying FS & writeback config | Supported by underlying FS | Pre-mounted POSIX candidate *(certify target FS in staging)* |
| Infrequent start, short sessions, cost-sensitive object storage | `s3` | Last confirmed snapshot (worst-case RPO = full session) | **Rejected in v1** (fails closed; never skipped) | Unit & fault-injection tests against local HTTPS TLS 1.3 mock *(requires per-provider L1–L3 certification)* |
| Multi-controller Active-Active or cross-node automatic failover | *Non-goal in v1* | Needs distributed fencing & coordination | N/A | Planned for Phase 2+ |
| Product multi-tenant user workspaces | Product Revision Store | PostgreSQL + immutable blobs + CAS branch head | Per ADR 0044 | Governed separately |

> [!NOTE]
> `posix` unit tests verify mount-point checks, `os.OpenRoot` confinement, UID/GID preflight, and symlink guards; `s3` tests verify SigV4, strong ETag CAS, and fault injection against a local TLS 1.3 mock server. Certify your target cloud filesystem or S3 endpoint in staging before production rollout.

---

## Configuration Reference

Configure `[runtime.docker.workspace_storage]` in `config.toml` (or override with `SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_*` environment variables). Unknown keys under this section fail startup closed.

### 1. Docker Named Volume (Default)

```toml
[runtime.docker.workspace_storage]
mode = "docker_volume"
```

Omitting this section selects `docker_volume` and supports pre-provisioned named Docker volume plugins. In v1, exclusive single-writer bindings per controller are persisted in `<repository.file.path>.workspace-bindings.json`, preventing two instances on the same controller from attaching the same `workspace_volume` concurrently.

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

**Operational requirements:**

- **Local Docker daemon required**: Controller and Docker daemon must share a local host filesystem view. Remote `tcp://`, `https://`, and `ssh://` Docker hosts are rejected for `posix` and `s3`.
- **Mount verification**: `require_mount = true` (mandatory in `application.mode = "production"`) confirms `root` is an active mount point at startup and before every mount, hydrate, and commit.
- **Storage identity verification**: Configure `storage_id` and pre-create an admin-owned regular file `<posix.root>/.sandbox-storage-id` with matching contents (checked via `os.OpenRoot` on startup and before each mount/hydrate/commit). Without `storage_id`, `require_mount = true` proves a mount exists but cannot detect a different filesystem mounted at the same path.
- **UID alignment & `root_squash`**: Workloads run as `runtime.docker.user` (default `65532:65532`). Startup preflight requires that numeric UID to match the controller's effective UID so `0750` leaf directories are writable; mismatches fail closed. `sandbox` never sets `0777` or runs recursive `chown`.
- **Directory mapping & retention**: Workspaces map to `<root>/v1/<scope-hash>/<workspace-hash>`. `Remove(instance)` keeps the persistent directory, while `<repository.file.path>.workspace-bindings.json` records `last_attached_at` / `last_detached_at` for audited operator garbage collection.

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

Private credentials file (`chmod 0600`, non-symlink regular file; optional `"session_token"` supported for STS):

```json
{
  "access_key_id": "<provided-at-runtime>",
  "secret_key": "<provided-at-runtime>"
}
```

#### Remote Object Layout & Consistency

- **`HEAD`**: JSON pointer updated conditionally with `If-None-Match: *` (first commit) or `If-Match: <strong-etag>` (subsequent commits). A durable local `PendingCommit` record is written before updating `HEAD` so restarts can idempotently recognize completed commits.
- **`manifests/<commit-id>.json`**: Immutable commit manifest (`If-None-Match: *`) storing archive SHA-256, byte bounds, and entry count.
- **`snapshots/<sha256>.tar`**: Immutable uncompressed tar archive created with `If-None-Match: *`. If the key already exists, its full SHA-256 is verified through EOF before reuse.

#### S3 Mode Constraints & Capacity Planning

- **RPO & failure semantics**:
  - **Controller crash / `SIGKILL` on a persistent host**: Local `scratch_root` and binding metadata usually survive on host disk; `Recover` marks interrupted active/committing bindings `commit_pending` for compensating commit.
  - **Pod eviction (ephemeral `emptyDir`) or node loss**: Uncommitted edits since the last confirmed `Stop` commit are lost (worst-case RPO = full session length).
- **Peak local disk & scratch quota**: Hydrate and Commit temporarily hold mount contents, staged tar, and unpacked staging simultaneously. Budget at least **3× `max_expanded_bytes` per concurrent active transfer** on `scratch_root`, backed by an isolated filesystem or project quota so a running container cannot exhaust host disk.
- **Permissions & unsupported file types (v1)**:
  - Preserves read-only modes (e.g. `0400`, `0500`) across archive/restore while stripping SUID/SGID/sticky and group/world write bits (`0022`).
  - Rejects symlinks, hardlinks, device nodes, FIFOs, sockets, and unconstrained PAX/xattr extensions on both archive and restore. Use `posix` mode for symlink-heavy trees (`venv`, `node_modules/.bin`, `pnpm`).
- **First-create vs. remote loss**: Once a workspace has committed or observed a remote `HEAD`, a subsequent remote `404` fails closed (`409 instance.workspace_protected`) instead of initializing an empty workspace.

---

## S3-Compatible Provider Certification Levels

Virtual-hosted addressing resolves URL/Host syntax differences; production readiness also requires TLS 1.3, SigV4 canonicalization, strong ETags, and conditional writes (`If-Match` / `If-None-Match`).

- **L0**: AWS SigV4 vectors, URL/Host/SNI addressing, and strict config validation tests.
- **L1**: Live HTTPS `GET` / `PUT` / `HEAD` / `DELETE` operations verified against a real target endpoint.
- **L2**: Full EOF SHA-256 integrity, strong ETag handling, and `If-Match` / `If-None-Match` conflict verified against a real target endpoint.
- **L3**: Concurrent attachment, process crash recovery, and multi-stage fault injection verified end-to-end with real Docker + real storage.

| Provider / Backend | Preferred `addressing_style` | Current Repo Evidence | Required Before Production |
| :--- | :--- | :--- | :--- |
| Local HTTPS TLS 1.3 mock server | `path` & `virtual-hosted` | **L0 unit verified; L1/L2 & partial L3 fault-injection simulated** | Real Docker + real S3 endpoint end-to-end L3 |
| AWS S3 | `virtual-hosted` | **L0 unit verified; L1–L3 candidate** | Live L1–L3 with target region & IAM policy |
| Tencent Cloud COS | `virtual-hosted` | **L0 unit verified; L1–L3 candidate** | `<bucket>-<appid>` + regional endpoint; live L1–L3 (TLS 1.3 + conditional PUT) |
| Aliyun OSS | `virtual-hosted` | **L0 unit verified; L1–L3 candidate** | S3-compatible endpoint; live L1–L3 (SigV4 + conditional PUT) |
| Cloudflare R2 | `path` | **L0 unit verified; L1–L3 candidate** | Account endpoint + `region = "auto"`; live L1–L3 |
| MinIO / Ceph RGW | `path` | **L0 unit verified; L1–L3 candidate** | Set `ca_file` for private PKI; live L1–L3 (TLS 1.3 + conditional PUT) |
| Huawei OBS / Volcengine TOS / GCS Interop | Endpoint-dependent | **L0 unit verified; L1–L3 candidate** | Live L1–L3 before enabling `s3` mode |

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

### Switching Modes or Storage Profiles

Changing `mode`, `namespace`, S3 settings (`endpoint`, `bucket`, `region`, `addressing_style`, `key_prefix`, `scratch_root`), or POSIX settings (`root`, `storage_id`) alters the immutable `storage_profile_id` fingerprint and **never auto-migrates** existing data (rotating `secret_key` alone does not change `storage_profile_id`).

1. Stop and detach all active instances.
2. Explicitly migrate existing volume, POSIX, or snapshot data to the target backend layout.
3. Archive the previous binding registry instead of blindly wiping active or initialized ownership evidence.

### Explicit Non-Goals in v1

- Multi-controller Active-Active scheduling or automatic cross-node failover.
- Concurrent multi-instance write sharing of one workspace on `/instances` (within a single Local Composable `WorkspaceSession`, `docker_volume` and `posix` support multi-slot sharing using reserved `sbx-ws-*` ownership, while `s3` remains single-instance exclusive — see [Composable Optional Capabilities](composable-capabilities.md)).
- Live/online point-in-time snapshots while containers are running.
- Zero-data-loss guarantees for `s3` scratch mode on node or Pod loss.
- Public `/workspaces/*` deletion or revision management APIs.
- Kubernetes-native workload execution driver (see [`deploy/kubernetes/storage/README.md`](../deploy/kubernetes/storage/README.md) for storage component references and boundaries).
