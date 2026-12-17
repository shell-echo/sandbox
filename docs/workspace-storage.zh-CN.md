# 本地工作区持久化存储（Local Workspace Storage）

[English](workspace-storage.md)

**Local Workspace Storage v1** 为单控制器、可信调用域中的 Local `/instances`（Docker runtime，`sandbox serve`）提供可插拔的 `/mnt/user-data` 持久化存储方案；保持公开 `workspace_volume` HTTP API 不变，且所有存储凭据严格留在沙箱工作负载外部。

## 定位与三层架构边界

`sandbox` 严格区分三层工作区职责：

| 层次 | 职责与权威 | 是否受 Local Workspace Storage v1 影响 |
| :--- | :--- | :--- |
| **Local `/instances`** | 单控制器 Docker 实例生命周期与 `/mnt/user-data` 持久化 | **是**（支持 `docker_volume`、`posix`、`s3`） |
| **Product** | 多租户工作区聚合、PostgreSQL 权威、revision CAS 与 Guest Agent 提交（ADR 0044） | **仅协议层增强**：通过公共 `internal/s3client` 为 `product_process.object_storage` 增加 `addressing_style`（`path` \| `virtual-hosted`） |
| **Provider** | 受契约锁约束的 Provider 执行与临时挂载（`contract/`） | **否** — 契约与 Provider 生命周期完全不变 |

### 核心工程不变量

1. **容器停止成功 $\neq$ 工作区持久化成功**：`Stop` 先确认容器进入 `RuntimeStopped` 并核验挂载证据，再执行工作区提交；提交失败或发生远端 CAS 冲突时，`Stop` 必定返回错误并将实例置为 `failed`。
2. **物化完整与可写资格分离**：仅当满足 `MaterializationComplete && WritePossible`、当前绑定仍持有单写所有权且容器确认静止时才允许提交；中断或失败的 `Hydrate` 永不允许进入补偿提交。
3. **删除与恢复的持久化屏障**：`Remove` 及启动 `Recover`（含中断的 `removing` 状态）都会校验运行时所有权与真实挂载证据，拒绝在存在未提交（`commit_pending`）、冲突（`conflict`）、被隔离（`fenced` / `quarantined`）数据或丢失 Binding 的受管孤儿容器时自动删除唯一副本（返回 `409 instance.workspace_protected`）。
4. **单写排他所有权**：同一控制器下，同一逻辑工作区同时最多只能绑定一个活跃实例（包含启动恢复接管的旧版 Named Volume 容器）；并发附着返回 `409 instance.workspace_busy`。注意：共享同一 Docker daemon 的多个独立控制器不会自动隔离物理 Docker Named Volume 命名空间。
5. **逻辑卷标识 $\neq$ 租户鉴权**：`workspace_volume` 仅在服务端可信 `namespace` 调用域内生效；SHA-256 映射用于防路径穿越与消除分隔符歧义，不替代多租户访问控制。
6. **存储配置身份不可变**：持久化记录保存非敏感的 `storage_profile_id` 指纹（后端类型、namespace、规范化 endpoint/bucket/region/key_prefix 或 POSIX 根路径/storage_id，不含 SecretKey 以支持凭据轮换）；变更后端、bucket、前缀或 POSIX 存储身份将触发配置漂移并拒绝自动接管，需显式迁移。

---

## 后端选型矩阵

| 工作负载场景 | 推荐模式 | 持久性与 RPO | 符号链接 / 硬链接 | 当前验证证据 |
| :--- | :--- | :--- | :--- | :--- |
| 本地开发、单机 DeerFlow | `docker_volume`（默认） | 保留在本地 Docker 存储域 | 由 Docker 卷文件系统支持 | 单元测试 + 本地 Docker 集成测试 |
| 已有宿主机预挂载 CFS / NAS / EFS / NFS 的 Linux 生产节点 | `posix` | 直接写入共享文件系统，遵循底层持久性语义 | 由底层文件系统支持 | 单元测试（挂载点检查、`os.OpenRoot`、UID/GID 预检、防符号链接）+ 本地 Docker bind 集成测试；生产上线前须在目标云文件系统实测权限与锁语义 |
| 大量小文件、频繁修改的工程目录（Python `venv`、`node_modules/.bin`、`pnpm`） | `posix`（如 JuiceFS / CephFS / CFS Turbo） | 依赖底层文件系统与回写策略 | 由底层文件系统支持 | 预挂载 POSIX 候选，需在目标环境实测认证 |
| 低频启动、短会话、成本敏感的对象存储场景 | `s3` | 最后一次确认提交的快照（最坏 RPO = 整个会话长度） | **一期明确拒绝**（显式报错，绝不静默跳过） | 本地 HTTPS TLS 1.3 模拟端单元测试与故障注入测试；真实云端与端到端崩溃恢复需按目标云厂商完成认证（见下表） |
| 多控制器 Active-Active 或跨节点自动故障接管 | *一期非目标* | 需要分布式 fencing 与协调权威 | N/A | 规划至 Phase 2+ |
| Product 多租户用户工作区 | Product Revision Store | PostgreSQL + 不可变 Blob + CAS 分支 HEAD | 遵循 ADR 0044 | 独立治理 |

---

## 配置参考

在 `config.toml` 中配置 `[runtime.docker.workspace_storage]`（同样支持 `SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_*` 环境变量覆盖文件配置）。该配置段拒绝任何未知字段（fail closed）。

### 1. Docker Named Volume（默认）

```toml
[runtime.docker.workspace_storage]
mode = "docker_volume"
```

不配置该段时默认选用 `docker_volume`，兼容管理员预先通过第三方 Docker Volume Plugin 创建的命名卷。需注意：v1 会在 `<repository.file.path>.workspace-bindings.json` 中为每个工作区维护单写排他绑定，因此同一控制器下不再允许两个实例同时挂载同一个 `workspace_volume`。

### 2. 宿主机预挂载共享目录（`posix`）

```toml
[runtime.docker.workspace_storage]
mode = "posix"
namespace = "deerflow-prod"

[runtime.docker.workspace_storage.posix]
root = "/srv/sandbox/workspaces"
require_mount = true
storage_id = "cfs-prod-01"
```

运维约束：
- **要求本地 Docker daemon**：控制器与 Docker daemon 必须共享一致的宿主机文件系统视图（`posix` 与 `s3` 模式拒绝远程 `tcp://`/`https://`/`ssh://` Docker Host）。
- **真实挂载点与存储身份校验**：`require_mount = true`（`application.mode = "production"` 强制要求开启）在启动预检及每次挂载/恢复/提交前核验 `root` 为活跃挂载点。如需检测同路径被替换为另一份文件系统，请同时配置 `storage_id` 并在导出根预置管理员普通文件 `<posix.root>/.sandbox-storage-id`（内容须与 `storage_id` 完全一致，启动及每次操作前通过 `os.OpenRoot` 实时校验）；未配置 `storage_id` 时，`require_mount = true` 仅能验证存在活跃挂载，无法区分同路径下的不同文件系统。
- **UID 对齐与 `root_squash`**：工作负载运行身份沿用 `runtime.docker.user`（默认 `65532:65532`）。一期启动预检强制要求 `runtime.docker.user` 的数值 UID 与控制进程有效 UID 一致（使 `0750` 叶目录对工作负载真实可读写），UID 不匹配时直接 fail closed，不承诺未验证的共享 GID 继承，也绝不会自动 `chmod 0777` 或特权递归 `chown`。
- **目录映射与保留**：工作区映射到 `<root>/v1/<scope-hash>/<workspace-hash>`。`Remove(instance)` 保留持久化目录；`<repository.file.path>.workspace-bindings.json` 维护 `last_attached_at` / `last_detached_at` 供人工审批 GC 使用。

### 3. S3 快照模式（`s3`）

```toml
[runtime.docker.workspace_storage]
mode = "s3"
namespace = "deerflow-prod"

[runtime.docker.workspace_storage.s3]
endpoint = "https://cos.ap-guangzhou.myqcloud.com"
bucket = "sandbox-workspaces-1250000000"
region = "ap-guangzhou"
addressing_style = "virtual-hosted"     # "path"（默认）| "virtual-hosted"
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

私密凭据文件要求 `chmod 0600` 普通文件（非符号链接）：

```json
{
  "access_key_id": "<provided-at-runtime>",
  "secret_key": "<provided-at-runtime>"
}
```

（亦可选支持 `"session_token"` 用于短期 STS 凭据。）

#### 远端对象布局与一致性
- `HEAD`：JSON 指针对象，首次提交使用 `If-None-Match: *`，后续提交使用 `If-Match: <strong-etag>`；更新 `HEAD` 前先在本地持久化 `PendingCommit`（CommitID/摘要/ManifestKey/期望 ETag），确保崩溃重启后可幂等确认已落地的提交而不误判为冲突。
- `manifests/<commit-id>.json`：不可变提交清单（`If-None-Match: *`），记录归档 SHA-256、字节大小与条目数。
- `snapshots/<sha256>.tar`：不可变未压缩 tar 快照，使用 `If-None-Match: *` 创建；若同名对象已存在，复用前必经 EOF 全量 SHA-256 完整性核验。

#### S3 模式边界与容量规划
- **RPO / 故障语义区分**：
  - **持久化宿主机上的控制进程崩溃 / `SIGKILL`**：宿主机磁盘上的 `scratch_root` 与 binding 注册表通常仍保留，重启 `Recover` 会将中断中的活跃/提交绑定转为 `commit_pending` 供补偿提交恢复。
  - **易失 `emptyDir` Pod 驱逐或节点销毁**：自上次已确认 `Stop` 提交之后的本地修改将丢失（最坏 RPO = 整个会话长度）。
- **峰值磁盘与运行期配额**：Hydrate/Commit 期间可能同时存在挂载目录、临时归档与解压 staging 目录，建议为 `scratch_root` 按**每个并发传输至少 3× `max_expanded_bytes`** 规划空间，并使用独立文件系统或项目配额约束运行中容器的实时写入上限。
- **权限保留与一期不支持的文件类型**：归档/恢复保留普通只读文件与目录权限（如 `0400`、`0500`），同时清除 SUID/SGID/sticky 与组/其他写位（`0022`）。双向拒绝符号链接（symlink）、硬链接（hardlink）、设备文件、FIFO、Socket 与不可约束的 PAX/xattr 扩展；重度依赖 symlink 的工程（`venv`、`node_modules/.bin`、`pnpm`）请选择 `posix` 模式。
- **首次创建 vs 远端丢失**：一旦工作区完成过提交或观测过远端 `HEAD`，后续远端 `404` 将直接 fail closed（`409 instance.workspace_protected`），绝不静默初始化为空工作区。

---

## S3 兼容云厂商认证分级

`virtual-hosted` 解决寻址格式差异，生产可用还依赖 TLS 1.3、SigV4 规范化、强 ETag 与条件写（`If-Match` / `If-None-Match`）。

认证等级定义：
- **L0**：AWS SigV4 已知向量、URL/Host/SNI 寻址及严格配置校验测试。
- **L1**：针对真实目标端点的 HTTPS `GET` / `PUT` / `HEAD` / `DELETE` 协议操作实测。
- **L2**：针对真实目标端点的 EOF 全量 SHA-256 校验、强 ETag 及条件写冲突（`If-Match` / `If-None-Match`）实测。
- **L3**：真实 Docker + 真实存储后端上的并发附着、进程崩溃恢复与多阶段故障注入端到端实测。

| 后端 / 云厂商 | 推荐 `addressing_style` | 当前仓库证据 | 生产上线前必需步骤 |
| :--- | :--- | :--- | :--- |
| 本地 HTTPS TLS 1.3 模拟测试服务端 | `path` 与 `virtual-hosted` | **L0 单元测试已覆盖；L1/L2 协议及部分 L3 故障注入已在单测模拟覆盖** | 仍需在真实 Docker + 真实目标端点执行端到端 L3 验证 |
| AWS S3 | `virtual-hosted` | **L0 单测覆盖；L1–L3 协议兼容候选** | 目标区域与 IAM 策略实测 L1–L3 |
| 腾讯云 COS | `virtual-hosted` | **L0 单测覆盖；L1–L3 协议兼容候选** | `bucket` 填写 `<bucket>-<appid>` 与区域 Endpoint，实测 TLS 1.3 与条件写 L1–L3 |
| 阿里云 OSS | `virtual-hosted` | **L0 单测覆盖；L1–L3 协议兼容候选** | 使用 S3 兼容 Endpoint，实测 SigV4 与条件写 L1–L3 |
| Cloudflare R2 | `path` | **L0 单测覆盖；L1–L3 协议兼容候选** | 使用 Account Endpoint + `region = "auto"`，实测 L1–L3 |
| MinIO / Ceph RGW | `path` | **L0 单测覆盖；L1–L3 协议兼容候选** | 私有 CA 通过 `ca_file` 传入，实测 TLS 1.3 与条件写 L1–L3 |
| 华为云 OBS / 火山引擎 TOS / GCS Interop | 按端点选择 | **L0 单测覆盖；L1–L3 协议兼容候选** | 启用 `s3` 模式前须完成真实环境 L1–L3 实测 |

### Product 对象存储 `addressing_style`

`[product_process.object_storage]` 同步支持 `addressing_style = "virtual-hosted"`（不配置时默认保持 `"path"`）：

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

## 模式切换、迁移与显式非目标（Non-Goals）

- **模式或存储身份切换**：更改 `mode`、`namespace`、S3 的 endpoint/bucket/region/addressing_style/key_prefix/`scratch_root` 或 POSIX 的 `root`/`storage_id` 均会改变不可变存储指纹 `storage_profile_id`（仅轮换 `secret_key` 不会改变指纹），系统不会自动迁移原有数据。请先停止并解绑全部活跃实例，显式迁移数据至目标后端布局，并归档保留旧版 binding 注册表（禁止以直接清空注册表作为通用迁移手段，避免丢失初始化与所有权证据）。
- **一期明确非目标**：
  - 多控制器 Active-Active 调度与跨节点自动故障接管；
  - `/instances` 多实例并发共享写同一工作区（Local Composable 多槽位 `WorkspaceSession` 已在 `docker_volume` 与 `posix` 后端上支持同 Session 共享并保留 `sbx-ws-*` 卷前缀，`s3` 继续保持单实例排他，详见 [Composable 可选能力指南](composable-capabilities.zh-CN.md)）；
  - 容器运行中的在线定时一致性快照；
  - `s3` 本地 scratch 模式在节点/Pod 丢失时的零数据丢失承诺；
  - 对外开放 `/workspaces/*` 删除或版本管理公开 API；
  - Kubernetes 原生工作负载执行驱动（存储组件与合规 Secret 投递参考见 [`deploy/kubernetes/storage/README.zh-CN.md`](../deploy/kubernetes/storage/README.zh-CN.md)）。
