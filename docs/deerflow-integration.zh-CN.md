# DeerFlow 沙箱接入指南

[English](deerflow-integration.md)

`sandbox` 可直接作为 **[DeerFlow](https://github.com/bytedance/deer-flow)** 的零信任容器沙箱后端使用，**无需修改 DeerFlow 源码**。DeerFlow 的 `SandboxConfig` 支持通过 `sandbox.use` 动态加载自定义 `SandboxProvider`，本项目 Python SDK（`sandbox-sdk`）已内置开箱即用的适配器 `sandbox.deerflow:DeerFlowSandboxProvider`。

---

## 架构与能力映射

| DeerFlow 沙箱抽象 | `sandbox` 实现 |
| :--- | :--- |
| `SandboxProvider.acquire` / `release` | `POST /instances` + `start` / `stop` + `DELETE /instances/:id` |
| 线程工作区（`/mnt/user-data/{workspace,uploads,outputs}`） | 按 `(user_id, thread_id)` 派生的 Docker 命名卷（`workspace_volume`）挂载至 `/mnt/user-data` |
| `Sandbox.execute_command(..., env=..., timeout=...)` | `POST /instances/:id/exec`，通过结构化 `env` 字段直传 Docker `ExecCreateOptions.Env`（无 Shell 字符串拼接风险），并返回携带真实 `exit_code` 的 `CommandOutput` |
| `Sandbox.write_file` / `update_file` / `read_file` / `download_file` | 自动分片 base64/`dd` 传输，平滑突破单次 `exec` 上限（命令 `32 KiB` / 输出 `256 KiB`），严格遵循 `FileNotFoundError`、`PermissionError` 与 `errno.EFBIG` 契约 |
| `Sandbox.list_dir` / `glob` / `grep` | 直接复用 DeerFlow 官方 `remote_list_dir_command` 与 `remote_search_command` 协议 |
| 零信任隔离基线 | 非 root 用户（`1000:1000`）、只读根文件系统、`--cap-drop ALL`、`no-new-privileges`、`NetworkMode=none`（`sandbox_network_mode() == "isolated"`） |

---

## 快速上手

### 1. 构建 `sandbox-full:local` 运行时镜像

DeerFlow Agent 依赖 `bash`、`python3`、GNU `find`/`grep` 以及非 root 用户可写的 `/mnt/user-data/{workspace,uploads,outputs}` 目录。先构建内置复合镜像：

```bash
docker build -t sandbox-full:local profiles/full
```

> [!IMPORTANT]
> `profiles/full` 内置 DeerFlow Agent 依赖的 `bash`、`python3` 与 GNU `find`/`grep`。本地 Docker 驱动挂载 `workspace_volume` 时固定启用 `NoCopy=true`，并在新建命名卷时通过无启动 carrier 容器自动初始化目录属主（`1000:1000` 或配置的容器 UID/GID），确保非 root 写入 `/mnt/user-data` 无需依赖 Docker copy-up。

### 2. 使用 Docker 驱动启动 `sandbox serve`

```bash
go build -o sandbox .
./sandbox serve --config examples/deerflow/sandbox-config.toml
```

若在 macOS Docker Desktop 环境下没有 `/var/run/docker.sock`，请显式传入用户态 Docker Socket：

```bash
DOCKER_HOST="unix://$HOME/.docker/run/docker.sock" \
  ./sandbox serve --config examples/deerflow/sandbox-config.toml
```

检查服务健康状态：

```bash
curl http://127.0.0.1:8080/health
```

### 3. 在 DeerFlow 的 Python 环境中安装 `sandbox-sdk`

在运行 DeerFlow 的同一个虚拟环境中安装零依赖 Python SDK：

```bash
pip install -e ./sdk/python
```

### 4. 配置 DeerFlow（`config.yaml`）

将 [`examples/deerflow/deerflow-config.yaml`](../examples/deerflow/deerflow-config.yaml) 合并到 DeerFlow 的 `config.yaml`：

```yaml
sandbox:
  use: sandbox.deerflow:DeerFlowSandboxProvider
  endpoint: http://127.0.0.1:8080
  request_timeout: 150
  bash_command_timeout: 120
  use_workspace_volume: true
  volume_prefix: df-ws-
  prefer_bash: true
  replicas: 8
  environment:
    PYTHONUNBUFFERED: "1"
```

---

## 配置项说明

以下字段均位于 DeerFlow `config.yaml` 的 `sandbox:` 节点下：

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `use` | — | 设为 `sandbox.deerflow:DeerFlowSandboxProvider`（或别名 `sandbox.deerflow:ShellEchoSandboxProvider`）。 |
| `endpoint` | `$SANDBOX_URL` 或 `http://127.0.0.1:8080` | `sandbox serve` 的 HTTP 地址。 |
| `api_token` | `$SANDBOX_TOKEN` 或空 | 可选 Bearer Token（通过 `Authorization: Bearer ...` 传递），适用于 `sandbox serve` 启用 `[server.api_auth] mode = "bearer_file"` 或前置鉴权反向代理的场景。 |
| `request_timeout` | `60` | 基础 HTTP 请求超时（秒）；建议保持 `>= bash_command_timeout + 15`（SDK 也会在 `exec_command` 时自动拉高单次 HTTP 超时）。 |
| `bash_command_timeout` | `120` | 单条命令超时（秒），自动收敛至 `/instances/:id/exec` 最大上限 `300`。 |
| `environment` | `{}` | 注入到每次命令执行的默认 POSIX 环境变量。 |
| `use_workspace_volume` | `true` | 为每个 `(user_id, thread_id)` 挂载确定性 Docker 命名卷至 `/mnt/user-data`，容器释放后重建仍保留线程文件。 |
| `volume_prefix` | `df-ws-` | 线程工作区命名卷前缀（须匹配 `[A-Za-z0-9._-]{1,32}`）。 |
| `volume_key_version` | `v1` | `v1` 保持旧版 64 位 `user_id:thread_id` 卷名向后兼容（标识可能含 `:` 时不推荐）；`v2` 采用长度前缀编码加 128 位截断摘要消除分隔符歧义（新部署推荐，存量环境请勿未迁移直接切换）。匿名会话（无 `thread_id`）始终使用完整 UUIDv4（122 位随机熵）而非 6 位显示后缀作为哈希输入（`v1` 输出 64 位、`v2` 输出 128 位摘要）。 |
| `workspace_busy_retries` | `3` | 遇到服务端 `409 instance.workspace_busy`（如前序释放仍在 Flush）时的有界重试次数。 |
| `workspace_busy_backoff` | `0.5` | `workspace_busy` 重试基础退避时间（秒）。 |
| `prefer_bash` | `true` | 镜像存在 `/bin/bash` 时优先使用 `bash -c`，否则自动回退到 `/bin/sh -c`。 |
| `replicas` | 不限 | 可选单进程最大并发活跃沙箱上限，超限时抛出 `SandboxCapacityExceededError`。 |

---

## 边界说明与运维提示

- **默认断网隔离（`NetworkMode=none`）**：本地 Docker 驱动强制启用 `NetworkMode=none`，`DeerFlowSandboxProvider.sandbox_network_mode()` 返回 `"isolated"`。容器内无法直接访问公网（例如在线 `pip install` 或外部 HTTP 请求）；若需受控联网，请部署完整 Product/Provider 控制面并启用 Egress Gateway。
- **单次执行边界与超时语义**：`/instances/:id/exec` 限制单次命令 `32 KiB`、捕获 stdout/stderr 各 `256 KiB`、最多 `64` 个环境变量（总计 `32 KiB`）、最长超时 `300s`。`write_file`/`update_file`/`read_file`/`download_file` 在 SDK 层自动分片处理：读操作对照初始 `wc -c` 长度逐块校验精确字节数（前提为无外部并发修改同一路径）；非追加写先写入同目录临时文件、检查目标非已有目录（前提为无外部并发目录替换），非空写校验总字节数后执行 `mv -f` 原子替换（替换 inode，文件权限按容器默认 umask 生成）。命令超时时服务端会立即结束调用方等待并分离附加流；容器内残留子进程仍受容器 `PidsLimit`/CPU/内存配额约束，并在容器停止/释放时一并回收。
- **本地 `/instances` 信任边界**：本地管理面（`sandbox serve`）默认绑定 `127.0.0.1:8080` 面向本机可信调用方，并支持通过 `[server.api_auth] mode = "bearer_file"` 开启内置分域 Bearer 鉴权（支持 `SIGHUP` 热重载）。如需跨机暴露，请结合 TLS/mTLS 反向代理或直接部署完整鉴权的 Product/Provider 控制面。
- **工作区清理与多后端持久化存储**：`release()` 会停止并删除容器，但会按服务端配置的后端（`docker_volume`、`posix` 或 `s3`）保留 `/mnt/user-data` 数据。使用 `s3` 快照模式时请适当调高 `request_timeout` 以覆盖 hydrate/flush 耗时，并参阅[本地工作区持久化存储](workspace-storage.zh-CN.md)了解符号链接限制、CAS 冲突删除保护（`409 instance.workspace_protected`）与数据回收策略。
- **本地单元测试**（无需安装第三方依赖即可执行）：

```bash
PYTHONPATH=sdk/python python3 -m unittest discover -v -s sdk/python/tests
```
