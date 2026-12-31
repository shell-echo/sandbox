# 通用多容器 Pod 运行时与扩展指南（`podruntime/`）

[English](pod-runtime.md)

`podruntime/` 与 [`cmd/sandbox-pod-runtime/`](../cmd/sandbox-pod-runtime/) 为 `sandbox` 提供了一套独立、通用、零外部运行时依赖的**多容器 Pod 内运行时基础设施**，适用于非特权 Kubernetes Pod 与独立容器集群场景（无 Docker Socket、无特权 cgroup 委派、兼容 `readOnlyRootFilesystem: true`）。

> **契约边界**
> 本能力是面向运行态执行、文件安全、跨节点工作区迁移与自定义能力扩展的内部基础设施库与可执行组件，不改变锁定的 [Provider 契约](../contract/) 与 [Product 契约](../product-contract/)。

## TL;DR 与快速导航

单一静态二进制 `sandbox-pod-runtime` 在同一个加固 Pod 内以全 UID `1000` 驱动三个隔离容器：`supervisor` 持有签名密钥与控制面状态，`worker` 以零监听端口执行命令，`browser` 按需提供受限无头浏览器。

| 章节 | 核心内容 |
| :--- | :--- |
| [1. 核心架构](#1-核心架构同镜像三容器全-uid-1000-隔离) | 三容器 Pod 拓扑、隔离边界与各容器职责 |
| [2. 包组织结构](#2-包组织结构) | `podruntime/*` 与 `driver/kubernetes/` 各包分工 |
| [3. 核心 HTTP 控制面](#3-核心-http-控制面经-ed25519-双向鉴权) | 非鉴权三态探针与 Ed25519 双向鉴权 `/v1/*` 路由 |
| [4. 四种扩展方式](#4-如何引入用户自定义脚本代码工具与能力) | 动态只读扩展包、Go 编译期扩展、K8s Sidecar 与派生镜像 |
| [5. 可运行示例](#5-可运行示例) | 单命令 `go run` 端到端演练 |

---

## 1. 核心架构：同镜像三容器、全 UID 1000 隔离

在单个加固 Pod 内（`restartPolicy: Never`、`shareProcessNamespace: false`、`runAsUser: 1000`、`runAsGroup: 1000`、`cap-drop ALL`、`allowPrivilegeEscalation: false`、`readOnlyRootFilesystem: true`），单一可执行文件 `sandbox-pod-runtime` 以三种角色协作运行：

```text
调用方 / Gateway（podruntime/client，Ed25519 双向验签）
        │  HTTP + Ed25519 双向签名与防重放
        ▼
┌────────────────────────────────────────────────────────────────────┐
│ supervisor (UID 1000)                                              │
│  • 私有 Secret 卷（caller.pub / server.priv）与可选 TLS/mTLS 卷    │
│  • 三态探针：/livez、/restore-ready、/readyz（mTLS 可独立探针端口）│
│  • 一次性 UDS 引导握手（建连后立即关闭并 unlink 监听 socket）      │
│  • 权威执行账本与取消墓碑、目录 FD 受限文件读写与搜索              │
│  • 工作区协调器、代际增量存储、断点续传会话、只读扩展包管理        │
├────────────────────────────────────────────────────────────────────┤
│ worker (UID 1000 · 独立 PID / Mount 命名空间 · worker-seccomp)     │
│  • 启动即执行 PR_SET_DUMPABLE=0（阻断同 UID 子进程读取 /proc/1）   │
│  • PID 1 PIDNamespaceSweeper（SIGSTOP → SIGKILL → wait4 → 双扫描） │
│  • 0600 临时脚本非交互执行、最小显式 BaseEnv、无监听端口           │
│  • /uploads 与 /extensions 内核级只读（ReadOnly: true）            │
├────────────────────────────────────────────────────────────────────┤
│ browser (UID 1000 · 独立 PID / Mount 命名空间 · chromium-seccomp)  │
│  • 按需单飞懒启无头 Chromium、空闲自动回收、崩溃自恢复（不重放）   │
│  • 严格受限 /cdp/* 代理（非 /cdp/ 与非回环 Origin 一律 403）       │
└────────────────────────────────────────────────────────────────────┘
```

### 三容器角色与加固要点

- **`supervisor`（UID 1000）**：
  - 唯一挂载 Ed25519 私钥（`caller.pub`、`server.priv`）与可选 TLS/mTLS 证书（`--tls-cert-file`、`--tls-key-file`、`--tls-client-ca-file`）的容器。
  - 暴露 `/livez`、`/restore-ready`、`/readyz`（启用 mTLS 时可配置独立 HTTP `--probe-listen` 端口）。
  - 接受一次性 worker 引导 UDS 握手后关闭并 unlink 监听套接字，统一维护执行回执、取消墓碑、目录 FD 受限文件、工作区同步与动态扩展包。
- **`worker`（UID 1000，独立 PID/Mount NS，`worker-seccomp.json`）**：
  - 启动即调用 `PR_SET_DUMPABLE=0`，阻止同 UID 子进程访问 `/proc/1`。
  - 以 `PIDNamespaceSweeper` 作为 Linux PID 1（`SIGSTOP → SIGKILL → wait4` + 双次 `/proc` 核查）。
  - 以最小显式 `BaseEnv` 执行非交互 `0600` 临时脚本，不监听任何网络端口，`/uploads` 与 `/extensions` 均为内核级只读挂载（`ReadOnly: true`）。
- **`browser`（UID 1000，独立 PID/Mount NS，`chromium-seccomp.json`）**：
  - 按需单飞懒启无头 Chromium，支持空闲自动回收与崩溃清理（不做业务重放）。
  - 提供严格受限 `/cdp/*` 代理：非 `/cdp/` 路径与非回环 `Origin` 一律返回 `403`。

---

## 2. 包组织结构

| 包路径 | 核心定位 | 关键能力 |
| :--- | :--- | :--- |
| [`podruntime/bootstrap/`](../podruntime/bootstrap/) | 引导与鉴权 | 一次性 UDS 握手（`ListenOnce`/`DialOnce`）、覆盖 `Range`/`Content-Range`/`X-Total-Size`/`X-Chunk-SHA256` 的 Ed25519 双向验签、O(1) FIFO 防重放、三态探针 `ProbeController`。 |
| [`podruntime/rpc/`](../podruntime/rpc/) | Pod 内 RPC | 基于单条引导 UDS 的有界异步发送队列、单次写超时、严格 JSON（`DisallowUnknownFields`）并发帧式 RPC。 |
| [`podruntime/exec/`](../podruntime/exec/) | 命令执行 | 非交互脚本执行、硬超时 + 无输出超时（`NoOutputTimeout`）、`WaitDelay` 残留管道处理、`ExecHook`、单锁清理线性化与 fail-closed 隔离。 |
| [`podruntime/files/`](../podruntime/files/) | 受限文件 | 目录 FD（`openat`/`unlinkat`/`renameat`/`mkdirat` + `O_NOFOLLOW`）原子读写删、路径级写锁、精确字节 `Range` 校验、glob `Find` 与正则 `Search`。 |
| [`podruntime/workspace/`](../podruntime/workspace/) | 工作区同步 | `GenerationalStore`、`DiffManifests`、`Coordinator` 与断点续传 `TransferManager`（详见下方拆解）。 |
| [`podruntime/extensions/`](../podruntime/extensions/) | 动态扩展包 | 内容寻址、SHA-256 校验的只读用户扩展包管理（`Install`/`List`/`Remove`）。 |
| [`podruntime/browser/`](../podruntime/browser/) | 按需浏览器 | 单飞懒启监管（独立启动上下文、`IdleTimeout`、`Close` 回收等待）与严格 `/cdp/*` 代理。 |
| [`podruntime/supervisor/`](../podruntime/supervisor/) | 控制面服务 | 可嵌入控制面服务器，编排探针、鉴权、执行租约、文件、工作区、扩展包与自定义 Go 扩展路由。 |
| [`podruntime/client/`](../podruntime/client/) | Go 客户端 SDK | 双向验签、非重放 `Lookup`、流式分块下载、文件读写搜索、扩展管理与跨节点增量同步（`SyncWorkspaceCrossNode`）。 |
| [`podruntime/seccomp/`](../podruntime/seccomp/) | 系统调用策略 | Worker 专用收紧 Seccomp 配置（[`worker-seccomp.json`](../podruntime/seccomp/worker-seccomp.json)）。 |
| [`driver/kubernetes/`](../driver/kubernetes/) | K8s Pod 驱动 | `BuildRuntimePodSpec`（仅向 supervisor 挂载 TLS/mTLS Secret、命名 `rpc`/`probe` 端口及 HTTPS/专用 HTTP 探针）、零依赖 `RESTClient`、原子 `preconditions.uid` 删除与世代校验替换。 |

**`podruntime/workspace/` 子组件分工**：
- **`GenerationalStore`**：工作区隔离代际增量存储，支持小文件打包、0 字节文件、流式 `WriteGenerationFromDir`、可回滚挂载点 `Materialize` 与 pin-aware GC。
- **`DiffManifests`**：祖先安全的代际清单差异计算。
- **`Coordinator`**：单调递增 epoch、写/物化租约与封存检查点回执校验。
- **`TransferManager`**：断点续传上传会话与载荷绑定幂等性。

---

## 3. 核心 HTTP 控制面（经 Ed25519 双向鉴权）

非鉴权健康探针：`GET /livez`、`GET /restore-ready`、`GET /readyz`。

所有 `/v1/*` 路由统一经 `bootstrap.Authenticator` 双向验签，成功与业务错误响应均携带 `X-Sandbox-Response-Signature`：

| 功能域 | 接口列表 |
| :--- | :--- |
| **生命周期与执行** | `POST /v1/state`、`POST /v1/exec`、`POST /v1/exec/cancel`、`GET /v1/exec/lookup`、`GET /v1/worker/status` |
| **受限文件操作** | `POST /v1/files/{list,stat,snapshot,find,search}`、`GET /v1/files/stream`（支持 `Range`）、`PUT /v1/files/write`（原子替换/追加）、`DELETE /v1/files/delete` |
| **工作区同步** | `POST /v1/workspace/{epoch,receipt,export/manifest,commit,materialize}`、`GET /v1/workspace/state`、`PUT /v1/workspace/import/chunk`、`GET /v1/workspace/import/progress`、`DELETE /v1/workspace/import/abort`、`POST /v1/workspace/import/commit` |
| **动态用户扩展** | `POST /v1/extensions/install`、`GET /v1/extensions`、`DELETE /v1/extensions/remove`、`ANY /v1/ext/<name>/*` |

---

## 4. 如何引入用户自定义脚本、代码、工具与能力

`podruntime` 提供 **4 种正交的扩展方式**，按是否重建镜像与信任边界选型：

| 扩展方式 | 需重建镜像？ | 信任边界 | 推荐场景 |
| :--- | :---: | :--- | :--- |
| **1. 运行时只读扩展包**（`podruntime/extensions`） | 否 | 内核只读 `/extensions` | 自定义脚本、Skill、轻量库与 CLI |
| **2. Go 编译期扩展路由与 Hook**（`supervisor` / `exec`） | 宿主二进制 | 受信任 `supervisor` 进程 | 平台定制认证 RPC、审计/计费钩子 |
| **3. K8s 加固 Sidecar**（`ExtraContainers`） | 独立镜像 | 隔离容器、零私钥访问 | 独立编译器、渲染器、工具服务 |
| **4. 5 行派生镜像**（`Dockerfile`） | 是（5 行） | 标准容器隔离 | 系统级软件包、字体、完整工具链 |

### 4.1 运行时只读扩展包热注入（`podruntime/extensions`）

通过 `POST /v1/extensions/install`（或 `cli.InstallExtension`）将自定义脚本、Python/JS 库或 CLI 下发到运行中 Pod 的 `/extensions/<name>`，无需重建镜像：

- `supervisor` 校验包名、路径规范、环境变量白名单（复用 `capabilities.ValidateEnvMap`）与每文件 SHA-256，并以只读权限（可执行脚本 `0555`、数据/代码 `0444`）原子发布。
- `worker` 与 `browser` 通过内核级 `ReadOnly: true` 挂载读取 `/extensions`，业务命令可直接执行 `/extensions/<name>/...` 且无法篡改。

```go
info, err := cli.InstallExtension(ctx, extensions.InstallRequest{
    Name:        "my-scripts",
    Version:     "1.0.0",
    Entrypoints: map[string]string{"analyze": "bin/analyze.sh"},
    Env:         map[string]string{"TOOL_MODE": "strict"},
    Files: []extensions.BundleFile{
        {Path: "bin/analyze.sh", Executable: true, Content: []byte("#!/bin/sh\necho ready\n")},
        {Path: "lib/rules.json", Content: []byte(`{"strict":true}`)},
    },
})
```

### 4.2 Go 编译期可信扩展路由与执行 Hook（`supervisor` / `exec`）

下游 Go 服务可直接嵌入 `podruntime/supervisor.Server`：

- 通过 `sup.RegisterExtensionHandler("mytool", handler)` 在 `/v1/ext/mytool/*` 注册自定义 HTTP 端点，自动继承 Ed25519 双向验签与防重放，且不与核心 `/v1/*` 路由冲突。
- 通过 `exec.Config.Hooks`（实现 `exec.ExecHook`）注入命令前后的审计、计费、策略拦截或指标上报。

> **安全边界**：`RegisterExtensionHandler` 运行在 `supervisor` 进程空间内，仅适用于编译期审计过的可信平台插件；不可信用户代码应通过方式 1 或方式 3 在隔离容器内运行。

### 4.3 Kubernetes 自定义软件 Sidecar（`driver/kubernetes`）

在 `driver/kubernetes.RuntimePodPlan` 中配置 `ExtraContainers`，自动继承非 root `1000:1000`、`ReadOnlyRootFilesystem: true`、`AllowPrivilegeEscalation: false`、`CapabilitiesDrop: ["ALL"]` 与 Seccomp 基线，且**禁止挂载 `supervisor` 私有签名密钥卷**：

```go
plan.ExtraContainers = []kubernetes.ExtraContainerPlan{
    {
        Name:             "custom-renderer",
        Image:            "registry.example.com/team/renderer:1.2.0",
        Command:          []string{"/usr/local/bin/renderer-srv"},
        NanoCPUs:         500_000_000,
        MemoryBytes:      512 << 20,
        MountWorkspaceRO: true,
        MountExtensions:  true,
    },
}
```

### 4.4 基于通用镜像的 5 行派生 `Dockerfile`

基于 [`profiles/podruntime/Dockerfile`](../profiles/podruntime/Dockerfile) 或 `COPY --from` 复用静态 `sandbox-pod-runtime` 二进制，按需叠加自定义系统软件、字体与工具链（参考 [`examples/pod-runtime/Dockerfile.custom-example`](../examples/pod-runtime/Dockerfile.custom-example)）。

---

## 5. 可运行示例

查看 [`examples/pod-runtime/README.zh-CN.md`](../examples/pod-runtime/README.zh-CN.md)，一条 `go run` 命令即可端到端体验自定义扩展路由、热安装脚本扩展包、受限文件搜索与跨节点增量同步。
