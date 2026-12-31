# 生产 Coding 开箱即用引导（`prod-coding`）

[English](README.md)

面向生产级 **Product v2 ↔ Provider v2（`coding_shell`）** 垂直闭环的默认 fail-closed 四角色引导包：通过 `sandbox init --profile prod-coding` 一键生成隔离配置，并由角色感知的 `sandbox doctor` 把关上线前诊断。

## 快速运行

```bash
# 1. 零 Docker 自检：编译、在临时目录生成四角色配置、校验 0600/0700 权限与 doctor --strict 门禁
./examples/production-coding/run.sh --check

# 2. 生成持久部署配置目录
./examples/production-coding/run.sh --init ./prod-coding
# 或直接执行：./sandbox init --profile prod-coding --out ./prod-coding

# 3. 真实双进程 PostgreSQL + Docker 端到端验证（需 Docker）
./examples/production-coding/run.sh --live
```

---

## 四角色进程隔离模型

生产 Coding 严格分离**数据库迁移权限**与**长驻运行权限**，并将 Product 与 Provider 拆分为四个独立操作系统进程，各自持有独立配置文件与 `unix-workload-material.v1` 套接字：

| 角色命令 | 配置文件 | 容器内材料代理套接字路径 | 职责 |
| :--- | :--- | :--- | :--- |
| `sandbox provider migrate` | `provider-migrate.toml` | `/run/sandbox/secrets/provider-migration/material-agent.sock` | 一次性 Provider PostgreSQL DDL（`provider_migrator`，`cache_seconds = 0`） |
| `sandbox product migrate` | `product-migrate.toml` | `/run/sandbox/secrets/product-migration/material-agent.sock` | 一次性 Product PostgreSQL DDL（`product_migrator`，`cache_seconds = 0`） |
| `sandbox provider serve` | `provider.toml` | `/run/sandbox/secrets/provider/material-agent.sock` | Provider v2 `coding_shell` 执行面（5 项 `RoleProvider` 绑定，`migration_max_connections = 0`） |
| `sandbox product serve` | `product.toml` | `/run/sandbox/secrets/product/material-agent.sock` | Product v2 控制面，开启 `provider_execution`（8 项 `RoleProduct` 绑定） |

---

## 上线前必做检查清单

起步配置结构与跨角色契约合法（`healthy = true`），但完成以下六步前始终标记为**未达到生产就绪（`ready = false`）**：

### 1. 替换占位摘要并匹配宿主架构

- 更新 `product.toml` 中的 `image_reference`、`image_digest`、`base_revision_digest` 与 `policy_digest`。
- 更新 `provider.toml` 中对应的 `image`、`architecture`（`amd64` 或 `arm64`）与 `snapshot_restore_profiles.suite_digest`。

### 2. 部署真实 fail-closed 制品扫描器

- 将 `provider.toml` 的 `active_content_command` 与 `malware_command` 替换为规范绝对路径、非全局可写的扫描可执行文件（退出码 `0` 放行，`1` 拦截）。默认占位路径刻意不存在以确保启动拒绝。
- `sandbox provider serve` 与 `sandbox doctor` 共用同一静态准入边界：
  - 要求规范绝对、非全局可写的可执行文件，按逐组件 POSIX 语义校验符号链接每一跳。
  - 不区分大小写地拒绝常见 Shell 解释器、通用命令包装器与无条件放行命令及其发行版变体（如 Ubuntu 26.04 的 `gnutrue`）。
- 静态检查无法证明任意可执行文件的真实检出语义，上线前需独立验证扫描器退出码行为（或使用 Phase 6 v3 私有扫描服务隔离）。

### 3. 对齐 Provider 容器运行身份（`coding.lifecycle.user`）

- 起步模板默认采用非 root `user = "1000:1000"`（与 `expected_uid`/`expected_gid` 一致）。
- Provider 为沙箱准备 `data_root` 挂载目录时会执行 `os.Chown`，未赋予 `CAP_CHOWN` 的非特权 `sandbox provider serve` 进程须与 `coding.lifecycle.user` 保持相同 UID:GID（由 `sandbox doctor` 的 `provider_runtime_user` 自动校验）。

### 4. 挂载隔离材料代理与数据库最小权限

- 将宿主机 `secrets/<role>/`（`0700`）分别挂载至 `/run/sandbox/secrets/<role>/` 并对齐 `expected_uid` / `expected_gid`。
- 启动各角色专属的 `workload-material-agent`（套接字权限 `0600`）。`.env` 不包含任何明文或占位密码。

### 5. 使用 `--strict` 作为上线门禁

```bash
./sandbox doctor --strict --config ./prod-coding/provider-migrate.toml
./sandbox doctor --strict --config ./prod-coding/product-migrate.toml
./sandbox doctor --strict --config ./prod-coding/provider.toml
./sandbox doctor --strict --config ./prod-coding/product.toml
```

### 6. 先执行迁移，再启动长驻服务

```bash
./sandbox provider migrate --config ./prod-coding/provider-migrate.toml
./sandbox product migrate  --config ./prod-coding/product-migrate.toml
./sandbox provider serve   --config ./prod-coding/provider.toml
./sandbox product serve    --config ./prod-coding/product.toml
```

---

## 真实双进程验证（`--live`）

`./examples/production-coding/run.sh --live` 调用 `TestProductProductionCodingExecutionEndToEnd`，在真实 PostgreSQL 18 + Docker 上验证容器安全加固、命令执行、并发幂等、断网重放、中途重启恢复与容器销毁。

> [!NOTE]
> `--live` 在隔离临时环境中动态生成测试 PKI、材料代理、数据库角色与容器夹具以验证真实二进制链路，不会运行上述未配置的起步占位文件。

---

## 可选受限出站网络（仅限 v2）

生产 Coding 容器默认完全断网（`NetworkMode = "none"`）。
在 Provider v2（`sandbox.provider-process.v2`）下，若需受控出站（如拉取白名单依赖源或经企业上游代理访问，同时阻断 RFC1918 与云元数据），可显式开启：

1. 在 `provider.toml` 中配置 `[provider_process.coding.restricted_network]` 与 `[[provider_process.coding.restricted_network.policies]]`（`host`、`namespace`、`controller_id` 须与 `coding.lifecycle` 一致，并配置摘要锁定的网关镜像与运维自建 `uplink_network`）。
2. 在 `product.toml` 的 `[product_process.provider_execution.coding_profile]` 下配置对应的 `network_policy_reference = "<ref>"`。
3. 上线前对 `provider.toml` 运行 `sandbox doctor --strict` 核验网关镜像、上行网络与策略配置。

> [!CAUTION]
> **安全边界**：Phase 6 v3 Coding（`sandbox.provider-process.v3`）无条件 fail-closed 拒绝 `[provider_process.coding.restricted_network]`，始终保持严格 `NetworkMode = "none"`。
