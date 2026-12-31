# 本地工作区持久化存储（Local Workspace Storage）

[English](workspace-storage.md)

**Local Workspace Storage v1** 为单控制器、可信调用域中的 Local `/instances`（Docker 运行时，`sandbox serve`）提供可插拔的 `/mnt/user-data` 持久化后端（`docker_volume`、`posix`、`s3`）。它在保持公开 `workspace_volume` HTTP API 不变的同时，将所有存储凭据严格留在沙箱容器之外。

**本文导航：**
- [定位与三层架构边界](#定位与三层架构边界)
- [后端选型矩阵](#后端选型矩阵)
- [配置参考](#配置参考)
- [S3 兼容云厂商认证分级](#s3-兼容云厂商认证分级)
- [模式切换、迁移与显式非目标（Non-Goals）](#模式切换迁移与显式非目标non-goals)

---

## 定位与三层架构边界

`sandbox` 严格区分三层工作区职责：

| 层次 | 职责与权威 | 是否受 Local Workspace Storage v1 影响 |
| :--- | :--- | :--- |
| **Local `/instances`** | 单控制器 Docker 实例生命周期与 `/mnt/user-data` 持久化 | **是**（支持 `docker_volume`、`posix`、`s3`） |
| **Product** | 多租户工作区聚合、PostgreSQL 权威、revision CAS 与 Guest Agent 提交（ADR 0044） | **仅协议层增强**：通过公共 `internal/s3client` 为 `product_process.object_storage` 增加 `addressing_style`（`path` \| `virtual-hosted`） |
| **Provider** | 受契约锁约束的 Provider 执行与临时挂载（`contract/`） | **否** — 契约与 Provider 生命周期完全不变 |

### 核心工程不变量

1. **容器停止成功 != 工作区持久化成功**：`Stop` 先确认容器进入 `RuntimeStopped` 并核验挂载证据，再执行工作区提交；提交失败或触发远端 CAS 冲突时，`Stop` 必定返回错误并将实例置为 `failed`。
2. **物化完整与可写资格分离**：仅当 `MaterializationComplete && WritePossible` 成立、当前绑定持有单写所有权且容器确认静止时才允许提交；中断或失败的 `Hydrate` 永不允许进入补偿提交。
3. **删除与恢复的持久化屏障**：`Remove` 与启动 `Recover`（含中断的 `removing` 状态）都会校验运行时所有权与真实挂载证据。当存在 `commit_pending`、`conflict`、`fenced` / `quarantined` 数据或丢失 Binding 的受管孤儿容器时，拒绝删除唯一副本（返回 `409 instance.workspace_protected`）。
4. **单写排他所有权**：同一控制器下，同一逻辑工作区同时最多只能绑定一个活跃实例（含启动恢复接管的旧版 Named Volume 容器），并发附着返回 `409 instance.workspace_busy`。共享同一 Docker daemon 的多个独立控制器不会自动隔离物理 Docker Named Volume 命名空间。
5. **逻辑卷标识 != 租户鉴权**：`workspace_volume` 仅在服务端可信 `namespace` 调用域内生效；SHA-256 映射用于防路径穿越与消除分隔符歧义，不替代多租户访问控制。
6. **存储配置身份不可变**：绑定记录保存非敏感 `storage_profile_id` 指纹（后端类型、namespace、规范化 endpoint/bucket/region/key_prefix 或 POSIX 根路径/storage_id，不含 SecretKey 以支持凭据轮换）。变更后端、bucket、前缀或 POSIX 存储身份将触发配置漂移并 fail closed，需显式迁移。

---

## 后端选型矩阵

| 工作负载场景 | 推荐模式 | 持久性与 RPO | 符号链接 / 硬链接 | 当前验证证据 |
| :--- | :--- | :--- | :--- | :--- |
| 本地开发、单机 DeerFlow | `docker_volume`（默认） | 保留在本地 Docker 存储域 | 由 Docker 卷文件系统支持 | 单元测试 + 本地 Docker 集成测试 |
| 宿主机预挂载 CFS / NAS / EFS / NFS 的 Linux 生产节点 | `posix` | 直接写入共享 FS，遵循底层持久性 | 由底层文件系统支持 | 单元测试 + 本地 Docker bind 集成测试 *（生产前须实测目标云 FS 权限与锁）* |
| 大量小文件工程目录（Python `venv`、`node_modules/.bin`、`pnpm`） | `posix`（JuiceFS / CephFS / CFS Turbo） | 依赖底层 FS 与回写策略 | 由底层文件系统支持 | 预挂载 POSIX 候选 *（需在目标环境实测认证）* |
| 低频启动、短会话、成本敏感的对象存储场景 | `s3` | 最后一次确认提交快照（最坏 RPO = 整个会话） | **一期明确拒绝**（fail closed，绝不跳过） | 本地 HTTPS TLS 1.3 模拟端单测与故障注入 *（需按目标云厂商完成 L1–L3 认证）* |
| 多控制器 Active-Active 或跨节点自动故障接管 | *一期非目标* | 需要分布式 fencing 与协调权威 | N/A | 规划至 Phase 2+ |
| Product 多租户用户工作区 | Product Revision Store | PostgreSQL + 不可变 Blob + CAS 分支 HEAD | 遵循 ADR 0044 | 独立治理 |

> [!NOTE]
> `posix` 单测覆盖挂载点校验、`os.OpenRoot` 路径禁闭、UID/GID 预检与符号链接防护；`s3` 单测在本地 TLS 1.3 模拟服务端上覆盖 SigV4、强 ETag CAS 与多阶段故障注入。生产上线前，务必在目标云文件系统或对象存储端点完成实测认证。

---

## 配置参考

在 `config.toml` 中配置 `[runtime.docker.workspace_storage]`（也可用 `SANDBOX_RUNTIME_DOCKER_WORKSPACE_STORAGE_*` 环境变量覆盖）。该配置段拒绝任何未知字段（fail closed）。

### 1. Docker Named Volume（默认）

```toml
[runtime.docker.workspace_storage]
mode = "docker_volume"
```

不配置该段时默认选用 `docker_volume`，兼容管理员通过第三方 Docker Volume Plugin 预先创建的命名卷。v1 在 `<repository.file.path>.workspace-bindings.json` 中为每个工作区维护单写排他绑定，阻止同一控制器下两个实例并发挂载同一个 `workspace_volume`。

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

**运维约束：**

- **要求本地 Docker daemon**：控制器与 Docker daemon 必须共享一致的宿主机文件系统视图；`posix` 与 `s3` 模式均拒绝远程 `tcp://`、`https://`、`ssh://` Docker Host。
- **活跃挂载点校验**：`require_mount = true`（`application.mode = "production"` 强制开启）在启动预检及每次挂载/恢复/提交前核验 `root` 为活跃挂载点。
- **存储身份校验**：配置 `storage_id` 并在导出根预置管理员普通文件 `<posix.root>/.sandbox-storage-id`（内容须完全一致，启动及每次操作前经 `os.OpenRoot` 校验）。未配置 `storage_id` 时，`require_mount = true` 仅证明存在挂载，无法区分同路径被替换为另一份文件系统。
- **UID 对齐与 `root_squash`**：工作负载沿用 `runtime.docker.user`（默认 `65532:65532`）。一期启动预检要求其数值 UID 与控制进程有效 UID 一致，使 `0750` 叶目录真实可读写；UID 不匹配直接 fail closed，不承诺未验证的共享 GID 继承，也绝不执行 `chmod 0777` 或特权递归 `chown`。
- **目录映射与保留**：工作区映射到 `<root>/v1/<scope-hash>/<workspace-hash>`。`Remove(instance)` 保留持久化目录；`<repository.file.path>.workspace-bindings.json` 记录 `last_attached_at` / `last_detached_at` 供人工审批 GC 使用。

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

私密凭据文件要求 `chmod 0600` 普通文件（非符号链接；亦可选支持 `"session_token"` 用于短期 STS 凭据）：

```json
{
  "access_key_id": "<provided-at-runtime>",
  "secret_key": "<provided-at-runtime>"
}
```

#### 远端对象布局与一致性

- **`HEAD`**：JSON 指针对象，首次提交使用 `If-None-Match: *`，后续提交使用 `If-Match: <strong-etag>`。更新 `HEAD` 前先在本地持久化 `PendingCommit`（CommitID/摘要/ManifestKey/期望 ETag），确保崩溃重启后可幂等确认已落地的提交而不误判冲突。
- **`manifests/<commit-id>.json`**：不可变提交清单（`If-None-Match: *`），记录归档 SHA-256、字节大小与条目数。
- **`snapshots/<sha256>.tar`**：不可变未压缩 tar 快照（`If-None-Match: *`）。若同名对象已存在，复用前必经 EOF 全量 SHA-256 校验。

#### S3 模式边界与容量规划

- **RPO 与故障语义**：
  - **持久化宿主机上的控制进程崩溃 / `SIGKILL`**：宿主机磁盘上的 `scratch_root` 与 binding 注册表通常仍保留，重启 `Recover` 会将中断中的活跃/提交绑定转为 `commit_pending` 以执行补偿提交。
  - **易失 `emptyDir` Pod 驱逐或节点销毁**：自上次已确认 `Stop` 提交之后的本地修改将丢失（最坏 RPO = 整个会话长度）。
- **峰值磁盘与运行期配额**：Hydrate/Commit 期间可能同时存在挂载目录、临时归档与解压 staging 目录。请为 `scratch_root` 按**每个并发传输至少 3× `max_expanded_bytes`** 规划空间，并使用独立文件系统或项目配额约束运行中容器的写入上限。
- **权限保留与一期不支持的文件类型**：
  - 归档/恢复保留普通只读权限（如 `0400`、`0500`），同时清除 SUID/SGID/sticky 与组/其他写位（`0022`）。
  - 双向拒绝符号链接（symlink）、硬链接（hardlink）、设备文件、FIFO、Socket 与不可约束的 PAX/xattr 扩展；重度依赖 symlink 的工程（`venv`、`node_modules/.bin`、`pnpm`）请选择 `posix` 模式。
- **首次创建 vs 远端丢失**：一旦工作区完成过提交或观测过远端 `HEAD`，后续远端 `404` 将直接 fail closed（`409 instance.workspace_protected`），绝不静默初始化为空工作区。

---

## S3 兼容云厂商认证分级

`virtual-hosted` 解决寻址格式差异；生产可用还依赖 TLS 1.3、SigV4 规范化、强 ETag 与条件写（`If-Match` / `If-None-Match`）。

- **L0**：AWS SigV4 已知向量、URL/Host/SNI 寻址与严格配置校验测试。
- **L1**：针对真实目标端点的 HTTPS `GET` / `PUT` / `HEAD` / `DELETE` 协议实测。
- **L2**：针对真实目标端点的 EOF 全量 SHA-256 校验、强 ETag 与条件写冲突（`If-Match` / `If-None-Match`）实测。
- **L3**：真实 Docker + 真实存储后端上的并发附着、崩溃恢复与多阶段故障注入端到端实测。

| 后端 / 云厂商 | 推荐 `addressing_style` | 当前仓库证据 | 生产上线前必需步骤 |
| :--- | :--- | :--- | :--- |
| 本地 HTTPS TLS 1.3 模拟服务端 | `path` 与 `virtual-hosted` | **L0 单测覆盖；L1/L2 协议及部分 L3 故障注入已模拟覆盖** | 真实 Docker + 真实目标端点端到端 L3 |
| AWS S3 | `virtual-hosted` | **L0 单测覆盖；L1–L3 协议兼容候选** | 目标区域与 IAM 策略实测 L1–L3 |
| 腾讯云 COS | `virtual-hosted` | **L0 单测覆盖；L1–L3 协议兼容候选** | `bucket` 填 `<bucket>-<appid>` + 区域 Endpoint，实测 TLS 1.3 与条件写 L1–L3 |
| 阿里云 OSS | `virtual-hosted` | **L0 单测覆盖；L1–L3 协议兼容候选** | 使用 S3 兼容 Endpoint，实测 SigV4 与条件写 L1–L3 |
| Cloudflare R2 | `path` | **L0 单测覆盖；L1–L3 协议兼容候选** | Account Endpoint + `region = "auto"`，实测 L1–L3 |
| MinIO / Ceph RGW | `path` | **L0 单测覆盖；L1–L3 协议兼容候选** | 私有 CA 经 `ca_file` 传入，实测 TLS 1.3 与条件写 L1–L3 |
| 华为云 OBS / 火山引擎 TOS / GCS Interop | 按端点选择 | **L0 单测覆盖；L1–L3 协议兼容候选** | 启用 `s3` 模式前完成真实环境 L1–L3 实测 |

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

### 模式或存储身份切换

更改 `mode`、`namespace`、S3 参数（`endpoint`、`bucket`、`region`、`addressing_style`、`key_prefix`、`scratch_root`）或 POSIX 参数（`root`、`storage_id`）均会改变不可变指纹 `storage_profile_id`，系统**不会自动迁移**原有数据（仅轮换 `secret_key` 不改变指纹）。

1. 停止并解绑全部活跃实例。
2. 显式将原有数据迁移至目标后端布局。
3. 归档保留旧版 binding 注册表，避免直接清空而丢失初始化与所有权证据。

### 一期明确非目标

- 多控制器 Active-Active 调度与跨节点自动故障接管。
- `/instances` 多实例并发共享写同一工作区（Local Composable 多槽位 `WorkspaceSession` 已在 `docker_volume` 与 `posix` 上支持同 Session 共享并保留 `sbx-ws-*` 卷前缀，`s3` 继续保持单实例排他，详见 [Composable 可选能力指南](composable-capabilities.zh-CN.md)）。
- 容器运行中的在线定时一致性快照。
- `s3` 本地 scratch 模式在节点或 Pod 丢失时的零数据丢失承诺。
- 对外开放 `/workspaces/*` 删除或版本管理公开 API。
- Kubernetes 原生工作负载执行驱动（存储组件与合规 Secret 投递参考见 [`deploy/kubernetes/storage/README.zh-CN.md`](../deploy/kubernetes/storage/README.zh-CN.md)）。
