# 生产 Coding 开箱即用引导（`prod-coding`）

[English](README.md)

本示例将生产级 **Product v2 ↔ Provider v2（`coding_shell`）** 垂直执行闭环封装为开箱即用、默认 fail-closed 的四角色配置引导包：通过 `sandbox init --profile prod-coding` 一键生成四份隔离角色配置，并通过角色感知的 `sandbox doctor` 进行启动前合规诊断。

## 四角色进程隔离模型

生产 Coding 执行严格分离**数据库迁移权限**与**长期运行权限**，并将 Product 与 Provider 拆分为四个独立操作系统进程，各自持有独立配置文件与隔离的 `unix-workload-material.v1` 套接字：

| 角色命令 | 配置文件 | 容器内材料代理套接字路径 | 职责 |
| :--- | :--- | :--- | :--- |
| `sandbox provider migrate` | `provider-migrate.toml` | `/run/sandbox/secrets/provider-migration/material-agent.sock` | 一次性 Provider PostgreSQL 表结构迁移（`provider_migrator`，`cache_seconds = 0`） |
| `sandbox product migrate` | `product-migrate.toml` | `/run/sandbox/secrets/product-migration/material-agent.sock` | 一次性 Product PostgreSQL 表结构迁移（`product_migrator`，`cache_seconds = 0`） |
| `sandbox provider serve` | `provider.toml` | `/run/sandbox/secrets/provider/material-agent.sock` | Provider v2 `coding_shell` 执行面（5 项 `RoleProvider` 材料绑定，`migration_max_connections = 0`） |
| `sandbox product serve` | `product.toml` | `/run/sandbox/secrets/product/material-agent.sock` | Product v2 控制面，开启 `provider_execution`（8 项 `RoleProduct` 材料绑定） |

## 零 Docker 一键校验（`--check`）

运行内置自检脚本：自动编译 `sandbox`、在临时目录生成 `prod-coding` 四角色配置、校验 `0600`/`0700` 权限、对四份配置执行 `sandbox doctor --json` 角色诊断，并验证 `--strict` 因预期的未就绪占位告警而拒绝放行：

```bash
./examples/production-coding/run.sh --check
```

## 生成持久部署配置目录（`--init`）

```bash
./examples/production-coding/run.sh --init ./prod-coding
# 或直接使用编译好的二进制：
./sandbox init --profile prod-coding --out ./prod-coding
```

### 上线前必做检查清单

生成的起步配置保证结构与跨角色契约合法（`healthy = true`），但在完成以下项之前会明确标记为**未达到生产就绪（`ready = false`）**：

1. **替换镜像、策略与套件摘要并匹配宿主架构**：更新 `product.toml` 中的 `image_reference`、`image_digest`、`base_revision_digest`、`policy_digest`，以及 `provider.toml` 中对应的 `image`、`architecture`（`amd64` 或 `arm64`）与 `snapshot_restore_profiles.suite_digest`。
2. **部署真实 fail-closed 制品扫描器**：将 `provider.toml` 中的 `active_content_command` 与 `malware_command` 替换为规范绝对路径、非全局可写的真实扫描可执行文件（退出码 `0` 放行，`1` 拦截）。默认占位路径刻意不存在以确保启动拒绝；`sandbox provider serve` 与 `sandbox doctor` 共用同一静态可执行准入边界（要求规范绝对、非全局可写的可执行文件，按逐组件 POSIX 语义检查符号链接每一跳，不区分大小写地拒绝常见 Shell 解释器、通用命令包装器与无条件放行命令及其发行版变体，例如 Ubuntu 26.04 的 `gnutrue`），但静态检查无法证明任意可执行文件的检出逻辑，上线前仍需独立验证真实扫描器的退出码行为（或使用 Phase 6 v3 私有扫描服务隔离）。
3. **对齐 Provider 容器运行身份（`coding.lifecycle.user`）**：起步模板默认采用非 root `user = "1000:1000"`（与 `expected_uid`/`expected_gid` 一致）。Provider 在 `data_root` 下为每个沙箱准备挂载目录时会执行 `os.Chown`，未赋予 `CAP_CHOWN` 的非特权 `sandbox provider serve` 进程需与 `coding.lifecycle.user` 保持相同 UID:GID（`sandbox doctor` 的 `provider_runtime_user` 检查项会自动校验该前提）。
4. **挂载隔离材料代理并配置数据库最小权限**：将宿主机 `secrets/<role>/`（`0700`）分别挂载到 `/run/sandbox/secrets/<role>/`，对齐 `expected_uid` / `expected_gid`，启动各角色专属的 `workload-material-agent`（套接字权限 `0600`）。`.env` 中不含任何明文或占位密码。
5. **使用 `--strict` 作为上线门禁**：

```bash
./sandbox doctor --strict --config ./prod-coding/provider-migrate.toml
./sandbox doctor --strict --config ./prod-coding/product-migrate.toml
./sandbox doctor --strict --config ./prod-coding/provider.toml
./sandbox doctor --strict --config ./prod-coding/product.toml
```

6. **先执行一次性迁移，再启动长驻进程**：

```bash
./sandbox provider migrate --config ./prod-coding/provider-migrate.toml
./sandbox product migrate  --config ./prod-coding/product-migrate.toml
./sandbox provider serve   --config ./prod-coding/provider.toml
./sandbox product serve    --config ./prod-coding/product.toml
```

## 真实双进程二进制 + PostgreSQL + Docker 端到端验证（`--live`）

在具备 Docker 的环境中，可一键运行真实二进制 Product v2 ↔ Provider v2 CodingShell 端到端垂直集成测试（涵盖 PostgreSQL 16 迁移与最小权限、容器安全加固核验、命令执行、并发幂等、断网恢复、中途重启恢复与容器干净销毁）：

```bash
./examples/production-coding/run.sh --live
```

> **说明**：`--live` 调用 `TestProductProductionCodingExecutionEndToEnd`，在隔离临时环境中动态生成测试 PKI、材料代理、数据库角色与容器夹具以验证真实二进制链路，不会直接运行上述未配置的起步占位文件。

## 可选按需开启受限出站网络（仅限 v2）

默认情况下，全部生产 Coding 容器均处于完全断网隔离态（`NetworkMode = "none"`）。在 Provider v2（`sandbox.provider-process.v2`）下，若业务确实需要受控出站（例如拉取白名单依赖源或经企业上游代理访问公网，同时严禁访问 RFC1918 私网与云元数据），可显式按需开启：

1. 在 `provider.toml` 中配置 `[provider_process.coding.restricted_network]` 及一条或多条 `[[provider_process.coding.restricted_network.policies]]`（其 `host`、`namespace`、`controller_id` 必须与 `coding.lifecycle` 严格一致，并指定摘要锁定的网关镜像与运维自建 `uplink_network`）。
2. 在 `product.toml` 的 `[product_process.provider_execution.coding_profile]` 下配置对应的 `network_policy_reference = "<ref>"`。
3. 上线前对 `provider.toml` 运行 `sandbox doctor --strict`，自动核验网关镜像、上行网络与策略配置。

> **安全边界**：Phase 6 v3 Coding（`sandbox.provider-process.v3`）无条件 fail-closed 拒绝 `[provider_process.coding.restricted_network]`，始终保持严格 `NetworkMode = "none"`。
