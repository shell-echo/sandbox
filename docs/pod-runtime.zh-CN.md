# 通用多容器 Pod 运行时与扩展指南（`podruntime/`）

[English](pod-runtime.md)

`podruntime/` 与 [`cmd/sandbox-pod-runtime/`](../cmd/sandbox-pod-runtime/) 为 `sandbox` 提供了一套独立、通用、零外部运行时依赖的**多容器 Pod 内运行时基础设施**，适用于非特权 Kubernetes Pod 与独立容器集群场景（无 Docker Socket、无特权 cgroup 委派、兼容 `readOnlyRootFilesystem: true`）。

> 本能力是面向运行态执行、文件安全、跨节点工作区迁移与自定义能力扩展的内部基础设施库与可执行组件，不改变锁定的 [Provider 契约](../contract/) 与 [Product 契约](../product-contract/)。

## 1. 核心架构：同镜像三容器、全 UID 1000 隔离

在单个 Pod 内（`restartPolicy: Never`、`shareProcessNamespace: false`、`runAsUser: 1000`、`runAsGroup: 1000`、`cap-drop ALL`、`allowPrivilegeEscalation: false`、`readOnlyRootFilesystem: true`），单一可执行文件 `sandbox-pod-runtime` 以三种角色协作运行：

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
│  • 严格受限 /cdp/* 代理（非 /cdp/ 与跨源 Origin 一律 403）         │
└────────────────────────────────────────────────────────────────────┘
```

## 2. 包组织结构

| 包路径 | 职责 |
| :--- | :--- |
| [`podruntime/bootstrap/`](../podruntime/bootstrap/) | 一次性 UDS 握手（`ListenOnce`/`DialOnce`）、覆盖 `Range`/响应元数据的 Ed25519 双向验签与 O(1) FIFO 防重放、三态探针 `ProbeController`。 |
| [`podruntime/rpc/`](../podruntime/rpc/) | 基于单条 UDS 连接的有界异步发送队列、写超时、严格 JSON（`DisallowUnknownFields`）并发 RPC。 |
| [`podruntime/exec/`](../podruntime/exec/) | 非交互脚本执行、硬超时 + 无输出超时（`NoOutputTimeout`）、`WaitDelay` 处理残留管道、`ExecHook` 扩展点、有界同步清理宽限与 fail-closed 隔离。 |
| [`podruntime/files/`](../podruntime/files/) | 基于目录 FD（`openat`/`unlinkat`/`renameat`/`mkdirat` + `O_NOFOLLOW`）的安全读写、路径级写锁、精确字节 `Range` 校验、glob `Find` 与正则 `Search`。 |
| [`podruntime/workspace/`](../podruntime/workspace/) | 工作区隔离代际增量存储（`GenerationalStore`，支持小文件打包、0 字节文件、流式 `WriteGenerationFromDir`、可回滚挂载点 `Materialize`、pin-aware GC）、`DiffManifests`、`Coordinator`（单调 epoch、写租约、封存检查点回执校验）与 `TransferManager`（断点续传会话、载荷绑定幂等）。 |
| [`podruntime/extensions/`](../podruntime/extensions/) | 内容寻址、SHA-256 校验的动态只读用户扩展包管理（`Install`/`List`/`Remove`）。 |
| [`podruntime/browser/`](../podruntime/browser/) | 单飞按需浏览器监管（独立启动上下文、空闲回收、`Close` 回收等待）与严格 `/cdp/*` 代理。 |
| [`podruntime/supervisor/`](../podruntime/supervisor/) | 可嵌入控制面服务器，统一编排探针、鉴权、执行租约、文件、工作区、扩展包与自定义 Go 扩展路由。 |
| [`podruntime/client/`](../podruntime/client/) | 通用 Go 客户端 SDK，封装双向验签、非重放 `Lookup`、流式分块下载、扩展管理与跨节点增量断点续传（`SyncWorkspaceCrossNode`）。 |
| [`podruntime/seccomp/`](../podruntime/seccomp/) | Worker 专用收紧 Seccomp 配置（[`worker-seccomp.json`](../podruntime/seccomp/worker-seccomp.json)）。 |
| [`driver/kubernetes/`](../driver/kubernetes/) | 多容器安全 Pod 规范构建器（`BuildRuntimePodSpec`，支持 `SupervisorTLSSecretName` / `SupervisorTLSRequireClientAuth` 仅向 supervisor 投射 TLS/mTLS Secret、命名 `rpc`/`probe` 端口及单向 HTTPS 探针或 mTLS 专用 `--probe-listen` HTTP 探针）、零外部依赖 K8s REST Client（`RESTClient`）、原子 `preconditions.uid` 删除与世代校验终端态替换。 |

## 3. 核心 HTTP 控制面（经 Ed25519 双向鉴权）

非鉴权探针：`GET /livez`、`GET /restore-ready`、`GET /readyz`。

鉴权控制面（统一经 `bootstrap.Authenticator` 验签，成功与业务错误响应均携带 `X-Sandbox-Response-Signature`）：

- **生命周期与执行**：`POST /v1/state`、`POST /v1/exec`、`POST /v1/exec/cancel`、`GET /v1/exec/lookup`、`GET /v1/worker/status`
- **受限文件操作**：`POST /v1/files/{list,stat,snapshot,find,search}`、`GET /v1/files/stream`（支持 `Range`）、`PUT /v1/files/write`（原子替换/追加）、`DELETE /v1/files/delete`
- **工作区协调与跨节点同步**：`POST /v1/workspace/{epoch,receipt,export/manifest,commit,materialize}`、`GET /v1/workspace/state`、`PUT /v1/workspace/import/chunk`、`GET /v1/workspace/import/progress`、`DELETE /v1/workspace/import/abort`、`POST /v1/workspace/import/commit`
- **动态用户扩展**：`POST /v1/extensions/install`、`GET /v1/extensions`、`DELETE /v1/extensions/remove`、`ANY /v1/ext/<name>/*`

## 4. 如何引入用户自定义脚本、代码、工具与能力

为方便业务用户与下游平台开发者无侵入扩展沙箱能力，`podruntime` 提供 **4 种正交的扩展方式**：

### 方式一：运行时只读扩展包热注入（免重建镜像，推荐给自定义脚本 / Skill / 小型工具）

将自定义脚本、Python/JS 库或工具打包下发到运行中 Pod 的 `/extensions/<name>`：
- `supervisor` 校验包名、路径规范、环境变量白名单（复用 `capabilities.ValidateEnvMap`）与每个文件的 SHA-256，并以只读权限（可执行脚本 `0555`、数据/代码 `0444`）原子发布。
- `worker` 与 `browser` 容器通过内核级 `ReadOnly: true` 挂载读取 `/extensions`，业务命令可直接执行 `/extensions/<name>/...` 且无法篡改。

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

### 方式二：Go 编译期可信扩展路由与执行 Hook（适合下游平台定制控制面）

下游 Go 服务可直接嵌入 `podruntime/supervisor.Server`：
- 通过 `sup.RegisterExtensionHandler("mytool", handler)` 在 `/v1/ext/mytool/*` 注册自定义 HTTP 端点，自动继承 Ed25519 双向验签与防重放，且不会与核心 `/v1/*` 路由冲突。
- 通过 `exec.Config.Hooks`（实现 `exec.ExecHook`）注入命令前后的审计、计费、策略拦截或指标上报。

> 安全边界：`RegisterExtensionHandler` 运行在 `supervisor` 进程空间内，仅应用于编译期审计过的可信平台插件；不可信用户代码应通过方式一或方式三在隔离容器内运行。

### 方式三：Kubernetes 自定义软件 Sidecar（适合独立工具服务 / 专用渲染器 / 语言服务）

在 `driver/kubernetes.RuntimePodPlan` 中配置 `ExtraContainers`，自动继承非 root `1000:1000`、`ReadOnlyRootFilesystem: true`、`AllowPrivilegeEscalation: false`、`CapabilitiesDrop: ["ALL"]`、`Seccomp` 基线，且**禁止挂载 `supervisor` 私有签名密钥卷**：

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

### 方式四：基于通用镜像的 5 行派生 `Dockerfile`（适合系统级软件包、字体、编译工具链）

基于 [`profiles/podruntime/Dockerfile`](../profiles/podruntime/Dockerfile) 或 `COPY --from` 复用静态 `sandbox-pod-runtime` 二进制，按需叠加自定义系统软件与工具（参考 [`examples/pod-runtime/Dockerfile.custom-example`](../examples/pod-runtime/Dockerfile.custom-example)）。

## 5. 可运行示例

查看 [`examples/pod-runtime/README.zh-CN.md`](../examples/pod-runtime/README.zh-CN.md)，一条 `go run` 命令即可端到端体验自定义扩展路由、热安装脚本扩展包、受限文件搜索与跨节点增量同步。
