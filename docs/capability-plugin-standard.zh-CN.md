# 能力开发与开放插件规范（`sandbox.capability/v1`）

[English](capability-plugin-standard.md)

本文档面向**内置能力维护者**与**外部下游项目开发者**，提供严格对齐当前 `main` 源码（`capabilities/`、`internal/composable/`、`config/`、`driver/`、`podruntime/`、`server/api/`、`cmd/`、`contract/`、`product-contract/`）的能力开发、配置、接入与验收规范。**凡属内部 Go 组件或尚未接入 Local HTTP 的能力，文中均明确标注状态，绝不作过度承诺。**

> **状态标签说明**
> - **Local 已开放**：已装配在 `sandbox serve`（`/composable/*` + `sandbox capability` CLI）中，可直接配置和使用。
> - **内部 Go API**：源码中已实现并通过单测的库/装配入口，需由宿主 Go 进程显式集成，当前未在 Local `sandbox serve` 自动装配或开放 HTTP 路由。
> - **部署相关**：可用性取决于宿主机 OS、Docker 拓扑、存储后端或集群配置。

## TL;DR 与阅读导航

```text
插件研发与 CI                         Local 控制面（sandbox serve）
──────────────                       ───────────────────────────────────
capability.yaml + Dockerfile         config.toml（plugins_dir + enabled_plugins）
       │                                              │
       ▼                                              ▼
sandbox capability init              LoadDir（零软链）─► 9 步安全编译
       │                                              │
       ▼                                              ▼
sandbox capability validate          原子切换 Registry（Reload / SIGHUP）
       │                                              │
       ▼                                              ▼
阶段 A（镜像）+ 阶段 B（真机）        槽位 Attach ─► Ready ─► 空闲回收 / Detach
```

| 读者角色 | 推荐阅读路径 |
| :--- | :--- |
| **插件作者**（编写清单与加固镜像） | [§1 范围矩阵](#1-适用范围与实际支持矩阵) → [§2 五分钟插件](#2-五分钟最小可运行外部插件) → [§3 Manifest 规范](#3-manifest-schema-权威规范sandboxcapabilityv1) → [§4 容器安全基线](#4-容器安全基线与镜像工程规范) |
| **平台 / 运维**（配置、热重载与下线 SOP） | [§5 存储与信任域](#5-工作区存储信任域与受控网络) → [§6 编译、热重载与生命周期](#6-配置编译热重载与版本生命周期) |
| **下游应用 / SDK 集成方** | [§7 HTTP 接入契约](#7-下游应用-http-接入契约) → [附录 B 排障速查](#附录-b高频排障速查) |
| **QA / 集群架构师**（CI、传输与 HA 演进） | [§8 CLI 与 CI 验收](#8-开发者-cli-与端到端验收规范) → [§9 高级能力与集群演进](#9-高级能力跨内核传输与集群演进) → [附录 A](#附录-a内置与社区参考实现) |

---

## 1. 适用范围与实际支持矩阵

### 1.1 选择合适的扩展层

| 扩展层 | 状态 | 适用场景 | 交付物 | 关键边界 |
| :--- | :--- | :--- | :--- | :--- |
| **A. 容器能力插件**（`sandbox.capability/v1`，主力） | **Local 已开放** | 语言工具链（Python/Go/Node/Flutter）、Office 套件、隔离 MCP、自定义 Web 工具 | `capability.yaml` + 加固 OCI 镜像（零 Go 改动） | 受控槽位、按需挂载、空闲回收；支持 `exec`/`web-http`/`cdp`/`desktop` |
| **B. 不可变只读扩展包**（`podruntime/extensions`） | **部署相关（Pod Runtime）** | 轻量脚本、CLI 工具、库、Skill（免重建镜像） | 内容寻址包（`POST /v1/extensions/install`） | `worker`/`browser` 以内核 `ReadOnly: true` 挂载 `/extensions`（上限见下） |
| **C. Supervisor 编译期扩展**（Go） | **内部 Go API** | 自定义认证 RPC 端点、执行审计/策略钩子 | 嵌入 `podruntime/supervisor`（`RegisterExtensionHandler` / `ExecHook`） | 继承 Ed25519 双向验签与防重放（仅限可信编译期代码） |
| **D. Kubernetes 加固 Sidecar** | **部署相关（K8s Driver）** | 与 `RuntimePod` 紧耦合的受控辅助容器 | `driver/kubernetes.RuntimePodPlan.ExtraContainers` | 继承非 root、只读 rootfs、`CapDrop: ALL` 与只读挂载；无 Supervisor Ed25519 RPC |

> **扩展层 B（`podruntime/extensions`）落盘与大小上限**：落盘于 `.versions/<name>/<64位sha256>` + 原子符号链接 + 可选 `Provenance` 策略。Manager 允许 1024 文件 / `64 MiB`，但 `podruntime/supervisor` 默认 HTTP JSON 请求体上限为 **`4 MiB`**（认证层上限 `16 MiB`）。

### 1.2 运行面与契约边界（严禁混用）

| 运行面 | 入口与契约 | 外部 `sandbox.capability/v1` 插件支持现状 |
| :--- | :--- | :--- |
| **1. Local 可组合控制面** | `sandbox serve`（`/composable/*` + `sandbox capability` CLI） | **Local 已开放**。支持 `plugins_dir`、`enabled_plugins`、热重载与按需挂载。`application.mode = "production"` 下 fail-closed 拒绝启动。 |
| **2. Provider 生产契约面** | `sandbox provider serve`（`contract/`，Provider `v1`） | **不支持外部插件与多槽位路由**。`providerapi/v1` 强执封闭 `CapabilityID` 枚举；`/v1/sandboxes/{id}/exec` 为异步 `202` 无 `capability`/`slot`；`coding_shell` 运行 SHA-256 锁定镜像（签名校验由独立部署机制负责）。 |
| **3. Product 控制面契约** | `sandbox product serve`（`product-contract/`，Product `v1alpha1`，`/api/v1/*`） | **独立锁定契约，不加载 `plugins_dir`**。未组合的能力启动即 fail-closed 拒绝。 |
| **4. 多副本 HA 可组合路径** | `cmd.NewProductionHAComposableRuntime`（ADR 0066 Phase 4–5） | **内部 Go API**。调用方显式注入编译后 `Registry`、`pgstore.Store`、`k8sruntime.Runtime`、可选 `valkeynotify` 与 `PreviewBroker`；不触碰锁定契约，未作为 `sandbox serve` 默认生产子命令开放。 |

### 1.3 内置能力与外部插件的对等性及 5 处源码差异

在 `/composable/*` 主链路上，外部插件与 **8 个内置能力**（`coding`、`coding-dev`、`coding-data`、`browser`、`desktop`、`full`、`vscode`、`jupyter`）共用同一套解析器、编译器与运行时驱动。以下 **5 处为明确差异**：

1. **永不自动启用**：外部插件的 `default_enabled: true` 会被忽略，必须经 `composable.enabled_plugins` 或 `[capabilities.<id>]` 显式启用。
2. **禁止重名内置 ID**：外部插件不能复用上述 8 个内置 ID；覆写内置能力只能用 TOML `[capabilities.<id>]`。
3. **默认路由回退**：`POST .../exec` 与 `/code/contexts` 省略 `capability` 时默认回退 `coding`；外部能力需显式传入（或经 `provides` 映射）。
4. **发布与更新方式**：内置清单经 `//go:embed` 编进二进制；外部插件置于 `plugins_dir` 并经热重载更新 Registry。
5. **内置专用逻辑**：新增宿主机协议 Adapter（如 `web-vscode`/`web-jupyter`）须改主仓 Go 代码；Docker 自定义 Chromium Seccomp 仅按特定内置 ID 与环境开关触发（见 §4.6）。

---

## 2. 五分钟最小可运行外部插件

在外部仓库中按能力分目录维护（也支持在 `composable.plugins_dir` 顶层平铺 `<plugins_dir>/<id>.yaml` / `.yml` / `.json`）：

```text
your-sandbox-capabilities/
  office/
    capability.yaml        # 必填；metadata.id 必须与目录名 "office" 完全一致
    Dockerfile             # 非 root 加固镜像构建定义
    README.md
  doc-preview/
    capability.yaml
    Dockerfile
    entrypoint.sh          # 可选示例名：任意可执行命令/二进制均可，须在 /run/sandbox-cap/cap.sock 提供 HTTP
    README.md
```

### 目录加载安全红线（`capabilities.LoadDir`）

基于 `os.OpenRoot`（`openat` + `O_NOFOLLOW`）与 `fstat`/`os.SameFile` 校验，违反任一条即 fail-closed 拒绝：

- **零符号链接**：从 `/` 到 `plugins_dir` 的每一级（仅豁免 macOS 根别名 `/var`、`/tmp`）、顶层条目及所有插件子目录内严禁软链。
- **`plugins_dir` 顶层洁净**：顶层只允许插件子目录、`.` 开头隐藏项（跳过）或 `.yaml`/`.yml`/`.json` 文件；**严禁在顶层放 `README.md` / `.sh`**（须移入 `<plugins_dir>/<id>/` 内）。
- **数量与大小上限**：单清单 `<= 256 KiB`，单目录最多 `128` 个清单，禁止重复 `metadata.id`。

### 最小闭环步骤

```bash
# 1. 创建父目录并生成脚手架（显式指定与构建一致的 --image）
mkdir -p ./plugins
sandbox capability init my-tool \
  --adapter exec \
  --dir ./plugins \
  --image registry.example.com/sandbox/my-tool:1.0.0

# 2. 定制 ./plugins/my-tool/Dockerfile 与 capability.yaml 后构建镜像
docker build -t registry.example.com/sandbox/my-tool:1.0.0 ./plugins/my-tool

# 3. 离线静态校验（目录结构、Schema 与指定非 root UID）
sandbox capability validate ./plugins --workload-user 1001:1001

# 4. 首次启动须先配置 [server.api_auth]、[composable] enabled=true、plugins_dir 与 enabled_plugins = ["my-tool"]；
#    在已运行实例新增插件时，向原有 enabled_plugins 追加 "my-tool"（勿覆盖旧条目）后热重载：
curl --fail-with-body -X POST http://127.0.0.1:8080/composable/capabilities/reload \
  -H "Authorization: Bearer <admin-token>"

# 5. 创建轻量 coding Workspace（确认 success=true）
curl --fail-with-body -X POST http://127.0.0.1:8080/composable/workspaces \
  -H "Authorization: Bearer <rw-token>" -H "Content-Type: application/json" \
  -d '{"id":"ws-1","capabilities":["coding"]}'

# 6. 首次 exec 自动热挂载 my-tool 并执行命令
curl --fail-with-body -X POST http://127.0.0.1:8080/composable/workspaces/ws-1/exec \
  -H "Authorization: Bearer <rw-token>" -H "Content-Type: application/json" \
  -d '{"capability":"my-tool","cwd":"/mnt/user-data","command":"id"}'
```

---

## 3. Manifest Schema 权威规范（`sandbox.capability/v1`）

解析采用两阶段严格解码（AST 审查 + `KnownFields(true)`）：
- 仅接受合法 UTF-8；最大嵌套深度 `32`。
- 拒绝未知字段、重复键、YAML Anchor/Alias、`!!merge`/`!!binary` 标签与多文档流。

### 3.1 字段参考

| 字段路径 | 必填 | 核心限制 | 省略或 `0` 有效值 | 影响 `SpecDigest` |
| :--- | :---: | :--- | :--- | :---: |
| `apiVersion` / `kind` | 是 | 固定 `"sandbox.capability/v1"` / `"Capability"` | — | — |
| `metadata.id` | 是 | `^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`；须匹配目录名；禁重名内置 ID | — | 是 |
| `metadata.version` | 是 | 合法 SemVer（如 `1.0.0`、`1.0.0-rc.1`） | — | 否 |
| `metadata.description` | 否 | `<= 512` 字节，无 NUL/CR/LF | `""` | 是 |
| `metadata.category` | 否 | `base \| toolchain \| ide \| browser \| desktop \| notebook \| web \| custom` | `""` | 否 |
| `metadata.tags` | 否 | 最多 `16` 项不重复，`^[a-z0-9][a-z0-9._-]{0,31}$`（每项 `<= 32` 字节） | `[]` | 否 |
| `metadata.maintainer` | 否 | `<= 128` 字节，无 NUL/CR/LF（未进入 `CapabilitySpec`） | `""` | 否 |
| `spec.adapter` | 是 | `exec \| web-http \| web-vscode \| web-jupyter \| cdp \| desktop`（第三方推荐 `exec` / `web-http`） | — | 是（含 `RequiresUDS`） |
| `spec.default_enabled` | 否 | `bool`（仅内置生效；外部插件始终编译为 `false`） | `false` | 最终 `Enabled` |
| `spec.provides` | 否 | 最多 `32` 个 ID；禁自引用、重复、环及启用→禁用引用 | `[]` | 是 |
| `spec.runtime.image` | 是 | 合法 OCI 引用；`require_pinned_images=true` 时须含 `@sha256:` | — | 是 |
| `spec.runtime.command` | 是 | `1..128` 非空参数，单参 `<= 4096` 字节，无 NUL | — | 是 |
| `spec.runtime.working_directory` | 否 | 干净绝对路径，位于 `/mnt/user-data`、`/workspace`、`/home/sandbox` 或 `/tmp`；**推荐 `"/mnt/user-data"`** | `""` | 是 |
| `spec.runtime.user` | 否 | `^[1-9][0-9]{0,9}:[1-9][0-9]{0,9}$`（`1..2147483647`）；挂载工作区须等于 `default_workload_user`，**推荐省略** | `default_workload_user` | 是 |
| `spec.runtime.env` | 否 | 最多 `64` 项，键 `^[A-Z][A-Z0-9_]{0,63}$`，值 `<= 2048` 字节，无 NUL/CR/LF，通过黑名单 | `{}` | 是 |
| `spec.runtime.tmpfs` | 否 | 最多 `16` 项；白名单路径且不重叠；必含 `nosuid,nodev,size=`；细则见下方 | `{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777"}` | 是 |
| `spec.resources.*` | 否 | `memory_bytes <= min(8 GiB, max_workspace_memory_bytes)`；`nano_cpus <= 16e9`；`pids_limit <= 4096`（`0` 回退默认） | `512 MiB` / `1 vCPU` / `256` | 是 |
| `spec.workspace.mount_mode` | 否 | `rw \| ro \| none`（`ro` 禁止包含 `control` 模式） | `rw` | 是 |
| `spec.access` | 否 | `supported_modes`、`default_mode`（`web-http` 默认 fail-closed 为 `view`）、`view_policy`；细则见下方 | 按 adapter/mount 推导 | 是 |
| `spec.lifecycle` | 否 | WarmPool（仅 `mount_mode: none` 非 UDS）、`max_lifetime_seconds`、`idle_detach_ttl_seconds`；细则见下方与 §6.3 | 全 `0` | 是 |

<details>
<summary>展开查看 <code>tmpfs</code>、<code>access.view_policy</code> 与 <code>lifecycle</code> 精确校验细则</summary>

- **`spec.runtime.tmpfs`**：
  - 路径 `<= 128` 字节，选项 `<= 256` 字节；白名单见 §4.3，禁止父子路径重叠。
  - 必含 `nosuid`、`nodev` 与 `size=`（十进制字节或大小写无关 `k`/`m`/`g`，单挂载 `<= 1 GiB`，清单总和 `<= memory_bytes`）。
  - 可选八进制 `mode=` 须 `<= 01777`；禁止 `suid`、`dev` 与显式 `exec`。
- **`spec.access.view_policy`**：
  - `allow_methods`：显式填写时 `1..16` 项，仅允许 `GET`/`HEAD`/`OPTIONS`。
  - `deny_path_prefixes`：最多 `64` 项，每项 `<= 256` 字节且以 `/` 开头。
  - `allow_websocket`：挂载工作区的 Web 能力（`mount_mode != none`）若开启，则编译器强制 `require_readonly_mount = true`。
  - `require_readonly_mount`、`inject_readonly_banner`：布尔值。
- **`spec.lifecycle`**：
  - WarmPool：`0 <= warm_min_ready <= warm_max_idle <= 64`（仅 `mount_mode: none` 且非 UDS 可启用）。
  - `warm_max_age_seconds`：解析校验 `0..31536000`，当 `warm_max_idle > 0` 时编译再校验 `30..3600`。
  - `max_lifetime_seconds`：`<= 86400`；`idle_detach_ttl_seconds`：`<= 86400`（运行时现状见 §6.3）。

</details>

### 3.2 标准清单示例

#### A. 工具链 / 无头处理插件（`adapter: exec`）

```yaml
apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: office
  version: 1.0.0
  description: "On-demand headless Office and document rendering toolchain"
  category: toolchain
  tags: [office, libreoffice, pdftoppm, docx, xlsx, pptx, pdf]
  maintainer: your-team
spec:
  adapter: exec
  default_enabled: false
  runtime:
    image: "registry.example.com/sandbox/office:1.0.0"
    command:
      - "/bin/sh"
      - "-c"
      - "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"
    working_directory: "/mnt/user-data"
    env:
      LANG: "C.UTF-8"
      LC_ALL: "C.UTF-8"
      TMPDIR: "/tmp"
      XDG_CONFIG_HOME: "/home/sandbox/.config"
      XDG_CACHE_HOME: "/home/sandbox/.cache"
      MPLCONFIGDIR: "/home/sandbox/.cache/matplotlib"
      PIP_CACHE_DIR: "/home/sandbox/.cache/pip"
      SAL_USE_VCLPLUGIN: "svp"
      PYTHONDONTWRITEBYTECODE: "1"
      PYTHONUNBUFFERED: "1"
    tmpfs:
      "/tmp": "rw,noexec,nosuid,nodev,size=512m,mode=1777"
      "/home/sandbox/.config": "rw,noexec,nosuid,nodev,size=64m,mode=0700"
      "/home/sandbox/.cache": "rw,noexec,nosuid,nodev,size=256m,mode=0700"
  resources:
    memory_bytes: 2147483648
    nano_cpus: 2000000000
    pids_limit: 512
  workspace:
    mount_mode: rw
  lifecycle:
    warm_min_ready: 0
    warm_max_idle: 0
    idle_detach_ttl_seconds: 600
```

#### B. 交互式 Web 工具插件（`adapter: web-http`）

```yaml
apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: doc-preview
  version: 1.0.0
  description: "Read-only and interactive document web viewer over UDS"
  category: web
  tags: [office, viewer, web]
  maintainer: your-team
spec:
  adapter: web-http
  default_enabled: false
  runtime:
    image: "registry.example.com/sandbox/doc-preview:1.0.0"
    command: ["/usr/local/bin/entrypoint.sh"]
    working_directory: "/mnt/user-data"
    tmpfs:
      "/tmp": "rw,noexec,nosuid,nodev,size=128m,mode=1777"
      "/home/sandbox/.cache": "rw,noexec,nosuid,nodev,size=128m,mode=0700"
  resources:
    memory_bytes: 1073741824
    nano_cpus: 2000000000
    pids_limit: 512
  workspace:
    mount_mode: rw
  access:
    supported_modes: [view, control]
    default_mode: view
    view_policy:
      allow_methods: [GET, HEAD, OPTIONS]
      allow_websocket: false
      deny_path_prefixes: [/admin, /api/write]
      require_readonly_mount: true
      inject_readonly_banner: true
  lifecycle:
    idle_detach_ttl_seconds: 600
```

---

## 4. 容器安全基线与镜像工程规范

### 4.1 运行时容器创建行为

普通 Direct Docker 槽位强制启用 `ReadonlyRootfs = true`、`CapDrop = ["ALL"]`、`no-new-privileges:true`、`Init = true`，默认 `NetworkMode = "none"`（启用受限出口网关时切换为受管内网），共享工作区以 `VolumeOptions{NoCopy: true}` 或 `rprivate` bind-mount 挂载到 `/mnt/user-data`。

**`ENTRYPOINT` 与 `Cmd` 的 3 种模式差异**：
- **普通 Direct Docker 槽位**：直接用 `spec.runtime.command` 覆盖容器 `ENTRYPOINT`，`Cmd` 置空。
- **启用 UDS Egress Bridge 时**：`ENTRYPOINT` 设为 `/run/sandbox-egress-bridge`，原 `spec.runtime.command` 放入 `Cmd`。
- **WarmPool 预热容器**（仅 `mount_mode: none` 且非 UDS）：仅传递 `Cmd`（`command`），**不覆盖镜像自有 `ENTRYPOINT`**；启用 WarmPool 时须核验两者兼容。

### 4.2 任意非 root `uid:gid` 兼容性

宿主机（尤其 POSIX 模式）常将 `composable.default_workload_user` 设为不在容器 `/etc/passwd` 中的数值（如 `501:20`、`1001:1001`）：

1. **省略 `spec.runtime.user`**，自动继承 `composable.default_workload_user`。
2. **`Dockerfile` 显式声明 `ENV HOME=/home/sandbox` 与完整 `ENV PATH=...`**，防止无 `/etc/passwd` 条目时 `$HOME` 回退到只读 `/`。
3. **预建 `0755` tmpfs 挂载点目录**（`/home/sandbox`、`/home/sandbox/.cache`、`/home/sandbox/.config`）；不要指望镜像内 `/mnt/user-data/*` 权限在挂载后生效（`NoCopy: true` 与 bind-mount 会将其遮蔽）。
4. **镜像须包含 `/bin/sh`**（若要经 `POST .../exec` 或 `code/contexts` 执行命令，Docker 执行器通过 `/bin/sh -c` 包装调用，无 shell 的 distroless 镜像会失败）。

### 4.3 `tmpfs` 白名单、属主自动注入与工具链缓存策略

**允许的 `tmpfs` 路径**：
- **固定根**：`/tmp`、`/var/tmp`、`/run`、`/mnt/projected`（以及运维在 `/mnt/<name>` 下配置且不等于 `/mnt/user-data` 的单段 `projected_mount_path`）、`/home/sandbox/.cache`、`/home/sandbox/.config`、`/home/sandbox/.local`、`/home/sandbox/.ipython`、`/home/sandbox/.jupyter`、`/home/sandbox/.vscode`、`/tmp/.X11-unix`。
- **`/home/sandbox/` 下单层点目录**：匹配 `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`（如 `/home/sandbox/.npm`、`/home/sandbox/.gradle`、`/home/sandbox/.cargo`）。
- **缓存子路径**：`/home/sandbox/.cache/` 下 1–2 层同规则子路径。
- **特例**：仅当 `workspace.mount_mode: none` 时，允许将 `/mnt/user-data` 声明为临时 `tmpfs`。

**属主自动注入规则**：Docker 驱动在挂载 `tmpfs` 时，只要选项字符串**不含 `mode=1777`、`uid=` 和 `gid=`**，就会自动追加 `uid=<uid>,gid=<gid>`。把可写缓存挂到 `/home/sandbox/.cache` 与 `/home/sandbox/.config` 可确保启动即具备正确属主。

> **额外内存余量提醒**：`docker_exec_mux` 模式会自动额外挂载一个 `4 MiB` 的 `/run/sandbox-cap` tmpfs（不计入清单校验时的 tmpfs 总和），规划 `memory_bytes` 时请留足余量。

**缓存分离与工具链建议**（严禁将缓存指向 `/mnt/user-data`，以免污染快照并在 `view` 只读挂载下报错）：

| 工具链 / 套件 | 推荐 `env` | 推荐 `tmpfs` 与注意事项 |
| :--- | :--- | :--- |
| **Python** | `PIP_CACHE_DIR=/home/sandbox/.cache/pip`、`UV_CACHE_DIR=/home/sandbox/.cache/uv`、`MPLCONFIGDIR=/home/sandbox/.cache/matplotlib`、`PYTHONDONTWRITEBYTECODE=1` | `/tmp`、`/home/sandbox/.cache`；`tempfile` 受 `TMPDIR` 影响 |
| **Golang** | `GOPATH=/home/sandbox/.cache/go`、`GOCACHE=/home/sandbox/.cache/go-build`、`GOMODCACHE=/home/sandbox/.cache/go-mod` | `/tmp`、`/home/sandbox/.cache`；`go run`/`go test` 会在 `GOTMPDIR`/`TMPDIR` 执行临时二进制，`/tmp` 设 `noexec` 会失败 |
| **Node.js** | `NPM_CONFIG_CACHE=/home/sandbox/.npm`、`PNPM_STORE_DIR=/home/sandbox/.cache/pnpm`、`COREPACK_HOME=/home/sandbox/.cache/corepack` | `/tmp`、`/home/sandbox/.npm`、`/home/sandbox/.cache`；含原生扩展或临时产物需实测 `noexec` |
| **Flutter / Dart** | `PUB_CACHE=/home/sandbox/.cache/pub-cache`、`GRADLE_USER_HOME=/home/sandbox/.gradle` | `/tmp`、`/home/sandbox/.cache`、`/home/sandbox/.gradle`；镜像构建期运行 `flutter precache` |
| **Office**（LibreOffice + PDF + 字体） | `XDG_CONFIG_HOME=/home/sandbox/.config`、`XDG_CACHE_HOME=/home/sandbox/.cache`、`SAL_USE_VCLPLUGIN=svp`、`TMPDIR=/tmp` | `/tmp`（`512m`）、`/home/sandbox/.config`、`/home/sandbox/.cache`；构建期跑 `fc-cache -f`（`/var/cache/fontconfig`），并发 `soffice` 需传独立 `-env:UserInstallation=file:///tmp/...` |

> **`noexec` 例外政策**：默认 `/tmp` 保持 `noexec`。仅当具体镜像工具链（如 `go test` 或 `libffi`/`cffi` 闭包）经评估确需执行临时产物时，才可针对该插件省略 `noexec`（始终强制 `nosuid,nodev`，禁止显式写 `exec`）。

### 4.4 环境变量 4 层边界与静态黑名单

1. **`Dockerfile` `ENV`**：声明 `PATH`、`HOME` 与 SDK 根目录。
2. **Manifest / TOML 静态 `env`**：受下方静态黑名单强约束。
3. **容器启动运行时注入**：注入 `SANDBOX_ACCESS_MODE=view|control`（启用 UDS 代理桥时追加 `SANDBOX_EGRESS_SOCKET` 与 `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/`https_proxy`/`NO_PROXY`/`no_proxy`）。
4. **单次 `exec` / `code/contexts` 请求 `env`**：走独立 POSIX 键名校验（`^[A-Za-z_][A-Za-z0-9_]*$`）。

**静态 `env` 硬拦截黑名单**：
- 前缀：`SANDBOX_*`、`LD_*`、`DYLD_*`
- 精确键名：`PATH`、`HOME`、`USER`、`LOGNAME`、`SHELL`、`BASH_ENV`、`ENV`、`IFS`、`GCONV_PATH`、`NLSPATH`、`LOCPATH`、`HOSTALIASES`、`PYTHONSTARTUP`、`NODE_OPTIONS`、`PERL5OPT`、`RUBYOPT`、`ZDOTDIR`

> **安全提醒**：`SANDBOX_ACCESS_MODE` 仅用于插件内部 UI/行为提示，不可当作最终授权边界；真正强执依赖只读挂载、Gateway 过滤与宿主机 Scope。

### 4.5 入口信号（`exec`）与 Web 插件契约（`web-http`）

- **`adapter: exec`**：入口进程常驻待命，收到 `SIGTERM`/`SIGINT` 后须在 `runtime.docker.stop_timeout_seconds`（默认 `10s`）内优雅退出。
- **`adapter: web-http`**：
  1. 监听 Unix Domain Socket `/run/sandbox-cap/cap.sock`（先清理旧文件，创建后 `chmod 0600`），**禁止监听对外网络端口或发布容器 TCP 端口**。
  2. **必须通过 HTTP Readiness 探针**：`linux_uds` 与 `docker_exec_mux` 在就绪前均向 `/run/sandbox-cap/cap.sock` 发送无用户会话的 `GET http://localhost/`，**要求返回 `200..399`**。切勿让 `/` 返回 `401`/`403`/`404` 或产生写副作用。
  3. 尊重 `SANDBOX_ACCESS_MODE` 与 Gateway 注入的 `X-Sandbox-Access-Mode`（`view`/`control`），在 `view` 模式禁止写操作。

### 4.6 Seccomp 行为现状

Docker 驱动仅在以下条件自动注入内置 `chromium-seccomp.json`：
- `browser`：总是注入。
- `desktop`：除非设置 `DESKTOP_ENABLE_BROWSER=0`。
- `full`：仅当设置 `FULL_ENABLE_CDP=1` 或 `SANDBOX_FULL_ENABLE_CDP=1`。
- **外部自定义 ID**：即使使用 `cdp` 或内嵌 Chromium 也**不会**自动注入，继承宿主机 Docker Daemon 默认安全策略。

---

## 5. 工作区存储、信任域与受控网络

### 5.1 工作区存储后端兼容性（多槽位共享）

| `runtime.docker.workspace_storage.mode` | 共享 `WorkspaceSession` | 目录初始化与约束 |
| :--- | :---: | :--- |
| **`docker_volume`**（默认） | **支持** | 新建命名卷自动以 `uid:gid` 初始化根目录及 `workspace`/`uploads`/`outputs`；已有卷保留原属主。 |
| **`posix`** | **支持** | **仅创建 `/mnt/user-data`**（无子目录）；要求 `composable.default_workload_user == runtime.docker.user`（默认 `65532:65532`）且等于 `sandbox serve` `euid`。 |
| **`s3`** | **不支持** | 保留单实例独占；开启 Composable 共享 Session 即 fail-closed 返回 `400 instance.invalid_spec`（`ErrMultiSlotUnsupported`）。*（ADR 0066 `chunkstore` 为独立组件，非当前 `workspace_storage.mode="s3"`。）* |
| **`mount_mode: none`** | 无需共享 Session | 无持久化共享文件槽位，跳过多槽位存储检查。 |

**`working_directory` 与 POSIX 子目录初始化**：
- 清单统一推荐 `working_directory: "/mnt/user-data"`（设为 `/mnt/user-data/workspace` 在 POSIX 空目录下可能被运行时以非预期属主自动建目录）。
- `exec` / `code/contexts` 的 `cwd` **仅校验并透传路径，绝不自动建目录**。POSIX 下应先显式初始化子目录：
  1. 初始化：`{"capability":"office","cwd":"/mnt/user-data","command":"mkdir -p workspace uploads outputs"}`
  2. 业务执行：`{"capability":"office","cwd":"/mnt/user-data/workspace","command":"soffice --version"}`

### 5.2 权限模式（`view` / `control`）与真实信任域分类

`planner.ClassifyTrustDomain(adapter, accessMode)` **严格仅由 `(adapter, accessMode)` 决定**，**不会**根据插件来源、名称（如 `mcp`）或 `category` 自动降权：

| Adapter | 有效 `access_mode` | 实际分类信任域 |
| :--- | :--- | :--- |
| 任意 | `view` | `view_only`（**挂载共享工作区时**强制 `/mnt/user-data` 只读；`mount_mode: none` 无共享工作区挂载） |
| `exec` / `web-vscode` / `web-jupyter` | `control` | `dev_rw` |
| `web-http` / `cdp` / `desktop` | `control` | `isolated` |

**关键安全警示**：
1. **不可信 `adapter: exec` 插件**：若第三方 MCP 插件声明 `adapter: exec` 且以 `control` 运行，会被归类为 **`dev_rw`**（而非 `isolated`）；须显式配置 `workspace.mount_mode: ro`（或 `none`）+ `access.supported_modes: [view]`，或隔离在独立 Workspace 与出口策略中。
2. **复合复用权限边界**：
   - `POST .../capabilities/:cap/ensure` 省略 `access_mode` 时跳过请求模式匹配。
   - 显式指定时（含 `POST .../exec` 与 `/code/contexts` 默认请求的 `control`），`EnsureCapabilityForTenant` 在检查直接/复合槽位**前**先校验 `targetSpec.SupportsAccessMode(requestedMode)`，且要求复合提供者槽位模式与请求一致（显式 `""`/空白/`null` 返回 `400`）。
   - 两种情况下，直接与复合提供者的当前 Registry 定义均须仍允许其持久化槽位模式（热重载收紧为仅 `view` 后，旧 `control` 槽位会被排除在 `/ensure`、`/exec` 与 `/code/contexts` 复用之外）。请严格审计 `provides`。

### 5.3 受控出网策略（`network_policy_ref`）

容器默认 `NetworkMode = "none"`。如需可控访问依赖源（如 `pypi.org`、`proxy.golang.org`、`registry.npmjs.org`），在 `config.toml` 预定义 `[composable.network_policies.<ref>]`（推荐跨平台 `[composable.egress_gateway]`，或原生 Linux `composable.uds.egress_socket_root`）并在创建 Workspace 时指定 `network_policy_ref`，后续热挂载槽位自动继承。

---

## 6. 配置编译、热重载与版本生命周期

### 6.1 完整编译合并管线（9 步）

`composable.Compile` 按以下顺序在内存中编译不可变 `Registry`（零 Docker/网络调用）：

```text
1. 内置 Presets（profiles/*/capability.yaml，仅 coding 默认启用）
2. blocks_dir 内部模板（ID 已存在则跳过，默认禁用）
3. plugins_dir 外部插件（禁覆写内置 ID，可覆盖同名 Block，强制 Enabled=false）
4. composable.enabled_plugins 白名单（置已有 specs 为 Enabled=true；未知 ID 报错）
5. [capabilities.<id>] TOML 覆写（逐字段覆写，或新建 SourceConfig 能力）
6. Legacy [deployment.warm_pool] 兼容合并与冲突拒绝
7. 推导默认 access_mode / view_policy 并强制不可放宽不变量：
     • web-vscode：禁 WS 且强制 RO 挂载
     • web-jupyter：保留禁止路径 /api/kernels、/api/sessions、/api/terminals、/terminals/
     • 挂载型 Web 能力允许 view WS 时：强制 require_readonly_mount=true
8. 校验所有编译规则、RuntimePolicy 天花板并计算 SpecDigest
9. 复合能力 provides 依赖图与环校验
```

### 6.2 防踩坑 TOML 配置示范

```toml
[server.api_auth]
mode = "bearer_file"
credentials_file = "/run/sandbox/local-auth.json" # 必填，权限须为 0600

[composable]
enabled = true
default_workload_user = "1000:1000"               # 须满足 uid > 0 && gid > 0
plugins_dir = "/opt/sandbox/plugins"              # 绝对路径、零软链、顶层洁净
enabled_plugins = ["office", "golang"]            # 唯一推荐的外部插件启停开关
max_total_slots = 16                              # 硬上限 256
max_total_memory_bytes = 17179869184              # 硬上限 256 GiB
max_workspace_slots = 4                           # 硬上限 32，须 <= max_total_slots
max_workspace_memory_bytes = 6442450944           # 须 <= max_total_memory_bytes
slot_idle_ttl_seconds = 600                       # 0（关闭回收器）或 30..86400
slot_idle_protected_capabilities = ["coding"]     # 省略或空数组 [] 均回退 ["coding", "full"]

# 仅在确实要覆写单个字段（如固定镜像摘要）时再声明 [capabilities.<id>]
[capabilities.office]
image = "registry.example.com/sandbox/office@sha256:<64位摘要>"
```

**4 条配置铁律**：
1. **不要在 `[capabilities.<id>]` 重复写 `enabled = true`**：Step 5 高于 Step 4，会导致从 `enabled_plugins` 移除后仍无法热关闭。
2. **不要在 `[capabilities.<id>]` 局部覆写 `env` 或 `tmpfs`**：TOML 覆写对两者执行**整表替换**，会清空 `capability.yaml` 其余键值。
3. **POSIX 三方 UID 对齐**：`workspace_storage.mode = "posix"` 时，`composable.default_workload_user`、`runtime.docker.user`（默认 `65532:65532`）与 `sandbox serve` 进程 `euid` 须一致。
4. **治理模块各自独立**：`RuntimePolicy`、`[composable.quota]`（四级租户配额）、`[composable.metering]`（WAL 计量）与 Docker 可写层磁盘限制（不约束 `/mnt/user-data` 卷）须按需分别配置。

### 6.3 热重载精确语义与已运行槽位行为矩阵

- **触发方式**：
  - `POST /composable/capabilities/reload`（`instances:admin`）：重读 `config.toml` 的 `enabled_plugins` / `[capabilities.*]` 并重扫 `plugins_dir` / `blocks_dir`，通过校验后原子切换 `Registry`（失败保留旧版）。
  - `SIGHUP`（Unix）：**分别独立触发**本地 API 凭据、Solo Fleet 凭据与能力 `Registry` 重载（无跨子系统原子事务）。
- **启动期不可变项（改动需重启）**：`RuntimePolicy` 上限、`default_workload_user`、`require_pinned_images`、`plugins_dir`/`blocks_dir`、WarmPool 拓扑与摘要（变更拒绝重载）、Web Gateway/UDS 启动状态。

| 操作 | Registry 状态 | 已运行槽位容器 | Web Gateway / 帧缓存 | 既有 Python `code/contexts` |
| :--- | :--- | :--- | :--- | :--- |
| 仅改 `version`/`category`/`tags` | 更新（`SpecDigest` 不变） | 保留运行 | 保留 | 保留 |
| 改 `image`/`env`/`command`/`tmpfs`/`resources`/`view_policy` | 更新（`SpecDigest` 变化），新挂载生效 | **不自动替换旧容器** | 立即吊销流并清缓存 | **不自动销毁**（见下方说明） |
| 禁用能力 | 阻断新发现与新挂载/路由 | **不自动销毁旧容器** | 立即吊销流并清缓存 | **不自动销毁**（需显式删除或卸载槽位） |
| 显式 `DELETE .../slots/:capability_id` | 保留定义 | 停止并销毁（失败标 `outcome_unknown`） | 立即吊销 | 立即终止内核并解绑 |

> **既有 `code/contexts` 热重载注意**：重载或禁用后，现有上下文仍绑定旧槽位，且既有 `ctx_id` 后续 `/execute` 仅核验槽位绑定而不复核收紧后的 Registry 权限；如需彻底阻断，须显式删除上下文或卸载实际提供者槽位。

#### 生命周期字段运行时现状

- **全局空闲回收器开关**：Local Composable 在 `composable.slot_idle_ttl_seconds > 0` 时自动启动自适应回收器（`0` 完全关闭）；HA 构造器 `NewProductionHAComposableRuntime` 不自动启动回收器（由宿主自行调度）。
- **单能力 `idle_detach_ttl_seconds`**：正值覆写全局阈值（可短可长）。已禁用但保留定义的存量槽位沿用其定义 TTL；从 Registry 移除后回退全局 TTL；`slot_idle_protected_capabilities` 豁免回收且不拉高扫描频率。
- **热重载与扫描周期**：成功重载即时更新单能力阈值与扫描周期（按未受保护启用能力的最小有效 TTL 计算 `max(5s, min(minTTL/4, 60s))`）；修改全局 `slot_idle_ttl_seconds` 或 `slot_idle_protected_capabilities` 须重启。
- **`max_lifetime_seconds` 与空闲占用**：`max_lifetime_seconds` 会被解析、计入 `SpecDigest` 并校验 `<= 24h`，但尚无自动强制寿命回收调度。未挂载且无 WarmPool 时零容器占用；挂载后由显式卸载或空闲回收释放。

### 6.4 版本发布、灰度与回滚 SOP

Registry 当前不原生支持同 ID 多版本并存或按比例分流：

| 场景 | 标准操作 |
| :--- | :--- |
| **文档/发现标签更新** | 更新 `version`/`category`/`tags` → reload（不中断已有槽位） |
| **镜像/配置常规升级** | 固定新 `@sha256:` → reload → 排查并显式 `DELETE` 旧槽位后按需重建 |
| **小流量灰度 / A-B 对照** | 发布独立能力 ID（如 `office-canary`）放行到 `enabled_plugins`，显式隔离输出子目录 |
| **快速回滚** | 恢复旧 `@sha256:` → reload → 按需显式卸载并重建槽位 |
| **WarmPool 变更** | 走受控重启流程（热重载会拒绝 WarmPool 集合或摘要变化） |

#### 安全紧急下线 Runbook（6 步闭环，缺一不可）

1. **排查覆写与反向 `provides`**：检查 `[capabilities.<id>]` 显式启用与所有指向目标的复合能力（启用态复合能力指向已禁用目标会导致整个 Registry 编译 fail-closed 失败）。
2. **移除并重载**：从 `enabled_plugins` 移除后触发 reload，确认目标已从 `GET /composable/capabilities` 消失。
3. **跨租户清点存量**：使用覆盖全部相关租户的凭据（单租户 `GET /composable/workspaces` 不可见其他租户），清点所有直接槽位与实际 `provided_by` 复合提供者槽位。
4. **卸载槽位**：确认新挂载已阻断后，逐个调用 `DELETE .../slots/:capability_id`（注意 `DELETE` 按 Workspace Generation 护栏，不按精确 `SlotID`/`SlotGeneration` 护栏）。
5. **核验彻底销毁**：检查每次 `DELETE` 响应，再查 `GET /composable/workspaces/:id` 确认 `data.slots` 已不含原槽位身份（无独立 `GET .../slots/:capability_id` 路由），并确认旧 Python 上下文已从 `GET .../code/contexts` 消失且旧 `ctx_id` 执行返回 `404 instance.not_found`。
6. **未闭环升级处理**：任一槽位进入 `outcome_unknown`、存在未覆盖租户或权限不足时，必须判定为**下线未完成**并转人工/运行时介入。

---

## 7. 下游应用 HTTP 接入契约

### 7.1 认证 Scope 矩阵

| 操作 | 必需 Scope |
| :--- | :--- |
| `GET` `capabilities`、`network-policies`、`workspaces`、`egress/events`、`code/contexts`、`snapshots`、`frame`、`recordings` | `composable:read` |
| 创建/销毁 Workspace、Attach/Detach Slot、`ensure`、`exec`、`code/contexts` 写、Snapshot 写、Recording 写 | `composable:rw` |
| 签发/撤销 `control` Grant 或 Live Connection、操作 `control-leases` | `composable:grant` |
| 签发/撤销 `view` Grant 或 `view` Live Connection | `composable:grant:view` 或 `composable:grant` |
| 签发 Grant 带 `auto_attach: true` | **槽位尚未 Ready 需挂载时**须同时具备 Grant Scope **与 `composable:rw`**（已 Ready 时仅需 Grant Scope） |
| 读取/确认 Metering 事件 | `composable:metering` |
| `POST /composable/capabilities/reload` | `instances:admin` |

> **授权边界**：`composable:rw` 不包含 `composable:read`；`instances:admin` 不包含 Composable Scope；`TenantID` 与归属主体始终来自认证 Principal，不可由请求体伪造。

### 7.2 响应与错误信封（下游 SDK 必须兼容两类错误格式）

1. **标准中间件信封**（绝大多数业务响应，错误时包含 `"data": null`）：
   ```json
   // 成功 (HTTP 200)
   {"code":"ok","message":"success","success":true,"data":{},"time":"2026-12-29T10:00:00Z","latency":12}

   // 业务错误 (HTTP 400 / 404 / 409 / 429 / 501 / 503)
   {"code":"instance.not_found","message":"instance not found","success":false,"data":null,"time":"2026-12-29T10:00:00Z","latency":3}
   ```
2. **直接 JSON 错误**（部分鉴权/网关/帧捕获/网络策略端点直接写出，不含 `success`/`data`/`time`/`latency`）：
   ```json
   {"code":"gateway_unavailable","message":"web gateway is not enabled"}
   ```

### 7.3 乐观并发控制（`ETag` / `If-Match` / `expected_generation`）

Workspace 返回 `ETag: "<gen>"` 与 `data.generation`。非法值（`0`、`null`、错误引号或冲突）返回 `400`；过期 generation 返回 **`409 Conflict`（`code: "instance.workspace_busy"`）**（非 `412`）。`WorkspaceGeneration` 与 `SlotGeneration` 语义独立，不可混用。

| 校验层级 | 覆盖端点 |
| :--- | :--- |
| **Header `If-Match` / Query / Body**（多源须一致） | Attach Slot、Ensure、Exec、Code Context Create、Snapshot Create/Restore |
| **仅 Header `If-Match` 或 Query `?expected_generation=`**（忽略 Body） | `DELETE` Detach Slot、`DELETE` Destroy Workspace、`POST` Grant Issue、`GET` Frame（另可选 `?expected_slot_generation=`） |
| **不做统一 Generation 检查**（忽略 `If-Match`） | `POST .../code/contexts/:id/execute`、`POST .../reset`、`DELETE .../code/contexts/:id`、`DELETE .../snapshots/:id` |

### 7.4 核心端点速查与高频坑点

| 端点 | 契约摘要与常见坑点 |
| :--- | :--- |
| `GET /composable/capabilities` | `data` 仅含已启用能力对象（`id`/`version`/`category`/`tags`/`source`/`adapter`/`workspace_mount_mode`/`supported_access_modes`/`default_access_mode`/`web_accessible`/`composite_provides`/`observation_features`）。**无 `"enabled"` 字段**，出现即启用。 |
| `GET /composable/workspaces/:id` | 返回 `data.slots`（`capability`/`slot_id`/`slot_generation`/`access_mode`/`state`/`web_accessible`/`created_at`）。**无 `data.capabilities` 字段**，判断就绪看 `slot.state == "ready"`。 |
| `POST /composable/workspaces/:id/capabilities/:capability_id/ensure` | 幂等复用或冷挂载，返回 `provided_by`、`reused`、`slot`（错误码细则见下）。 |
| `DELETE /composable/workspaces/:id/slots/:capability_id` | **路径末段是能力 ID（如 `office`），不是容器 `slot_id`！** 立即吊销流与 Python 内核并销毁容器。 |
| `POST /composable/workspaces/:id/exec` | 请求 `AccessModeControl`，缺槽自动冷挂载，输出位于 `data.result.{stdout,stderr,exit_code}`（上限见下）。 |
| `POST /composable/workspaces/:id/code/contexts` & `/execute` | 持久 `language: "python"` 内核，结果平铺在 `data.*`（上限与 `omitempty` 规则见下）。 |

#### `ensure`、`exec` 与 `code/contexts` 精确规则

- **`ensure` 解析与错误码**：
  - 显式传入 `""`/空白/`null`/非法模式或目标不支持的模式 → `400`。
  - 目标支持但与已挂载直接槽位冲突、已挂载槽位因热重载模式不再允许、或存在多个匹配复合提供者歧义 → `409`；活动模式不匹配的复合槽位被跳过。
- **`exec` 资格、上限与输出**：
  - 要求 `adapter: exec` 或 `provides` 含 `coding`；仅支持 `view` 的插件在直接挂载或复合复用前被 fail-closed 拒绝。未命中 Ready 槽位时自动冷挂载（仅实际冷挂载时 `auto_attached: true`，复用为 `false`），不影响 `coding`。
  - 上限：命令 `32 KiB`；`stdout`/`stderr` 各 **`256 KiB`（超长静默截断，响应无 `truncated` 字段）**；env 最多 `64` 项（键 `128B` / 值 `8 KiB` / 总 `32 KiB`）；超时默认 `30s` / 最大 `300s`。
  - HTTP `200` 不等于 `exit_code == 0`；大产物应落盘到 `/mnt/user-data`。
- **`code/contexts` 资格、上限与 `omitempty` 语义**：
  - 仅支持 `language: "python"`，要求执行槽位为可执行 `control`、镜像含 `/bin/sh` + 标准库 `python3` + 可写 `/tmp`（**无需 Jupyter/IPython/ipykernel**）。
  - 上限：代码/输出 `256 KiB`；单 display `512 KiB` / 总 `2 MiB` / `8` 项；帧 `8 MiB`；超时默认 `30s` / 最大 `300s`；**单槽 8 个 / 单 KernelPool 64 个**；启动超时 `10s`；空闲 TTL `15m`（访问时裁剪）。列表项含 `capability` 与 `provided_by`。
  - 响应平铺在 `data` 下：`data.{result,stdout,stderr,error,truncated,timed_out,kernel_restarted,display_data}`。其中 `result`/`truncated`/`timed_out`/`kernel_restarted`/`error`/`display_data` 带 `omitempty`（零值/空值省略；成功执行若有富媒体输出会返回 `display_data`，无表达式返回值时省略 `result`）。SDK 须将缺失布尔值视为 `false`、缺失 `error` 视为无异常；Python 业务异常仍返 HTTP `200` 并填充 `data.error`；硬超时 + `2s` 宽限可返回 `timed_out: true, kernel_restarted: true`。

**请求与响应结构差异示例（切勿共用同一反序列化模型）**：

```json
// POST /composable/workspaces/ws-1/exec -> data（实际冷挂载时 auto_attached=true）
{"workspace_id":"ws-1","workspace_generation":1,"capability":"office","provided_by":"office","slot_id":"slot-...","auto_attached":true,"result":{"stdout":"ok\n","stderr":"","exit_code":0}}

// POST /composable/workspaces/ws-1/code/contexts 请求体
{"language":"python","capability":"office","cwd":"/mnt/user-data"}

// POST /composable/workspaces/ws-1/code/contexts/<ctx_id>/execute 请求体
{"code":"21 * 2","timeout_seconds":30}

// POST /composable/workspaces/ws-1/code/contexts/<ctx_id>/execute -> data（正常成功时 omitempty 零值字段省略）
{"context_id":"ctx-...","workspace_id":"ws-1","capability":"office","provided_by":"office","slot_id":"slot-...","execution_count":1,"result":"42","stdout":"","stderr":"","duration_ms":4}
```

### 7.5 空闲回收与异常后的恢复契约

- **空闲回收与上下文**：空闲态 Python `code/contexts` **不阻止**槽位空闲回收（仅在 `Create`/`Execute`/`Reset` 执行瞬间 pin 槽位；活动探针覆盖 Gateway、Live、Recording 及显式装配的 PreviewBroker）。
- **槽位回收/卸载后**：
  - `POST .../exec`：在能力启用且配额/存储/镜像正常的前提下自动重挂新容器（`auto_attached: true`）；`/mnt/user-data` 保留，`/tmp` 清空。
  - `POST .../code/contexts/:ctx_id/execute`：返回 **`404 instance.not_found`**。下游客户端应同时对 **`404`** 与 **`kernel_restarted: true`** 做上下文重建/状态重放兜底。
- **MCP 动态发现**：`cmd/mcp-server` 每次 `tools/list` 与工具调用均实时探测 `GET /composable/capabilities`，热重载后无需重启 MCP Server。

### 7.6 `web-http` 插件完整浏览器访问流程

1. **启动期配置 Web Gateway**（不可热重载补开；端口须与 API / 已启用 Provider / Live 隔离；跨内核环境见 §9.2 `docker_exec_mux`）：
   ```toml
   [composable.uds]
   socket_root = "/run/sandbox-uds"  # linux_uds 必填，绝对路径长度 <= 64 字节

   [composable.gateway]
   enabled = true
   host = "127.0.0.1"                # 仅限 loopback
   port = 8085
   base_domain = "localhost"         # 仅限 localhost 或其子域
   ```
2. **控制面签发一次性 Grant**（默认 TTL `60s`）：
   ```http
   POST /composable/workspaces/ws-1/slots/doc-preview/grants
   {"access_mode": "view", "auto_attach": true}
   ```
   返回 `grant_id`、`grant_token`、`origin`（每槽/代际/模式独立子域）、`redeem_url`、`access_mode`、`expires_at`。（`view` 槽位不可签 `control` Grant；`require_readonly_mount = true` 时 `control` 槽位不可直接签 `view` Grant。）
3. **浏览器兑换 Grant（同站约束）**：
   - `redeem_url` 仅接受 `POST`（JSON 或 `application/x-www-form-urlencoded`），拒绝 `Origin: null` 与 `Sec-Fetch-Site: cross-site`，且 `OPTIONS` 返回 `405`——因此不同 Origin 前端直接发 `application/json` `fetch` 会因 CORS 预检失败。
   - 应通过**同站**表单 `POST` 导航（同样受 `Sec-Fetch-Site: cross-site` 约束）或受控同源页提交 `grant=<grant_token>`，接收 Host-only `HttpOnly` `SameSite=Lax` Cookie（默认 TTL `3600s`）与 `303` 跳转。
   - 确保浏览器/宿主机支持 `*.localhost` 环回解析。
4. **访问返回的独立 `origin`**：WebSocket 要求精确匹配 `Origin`；变更类 HTTP 要求匹配 `Origin`，或（`Origin` 缺失时）`Sec-Fetch-Site: same-origin`。
5. **结束时调用 `DELETE /composable/grants/:grant_id`** 立即吊销并断流。

---

## 8. 开发者 CLI 与端到端验收规范

### 8.1 离线开发者 CLI 及其真实校验边界

```bash
sandbox capability init my-tool --adapter exec --dir ./plugins
sandbox capability init my-ui   --adapter web-http --dir ./plugins
sandbox capability validate ./plugins --workload-user 1001:1001
sandbox capability validate ./plugins --workload-user 1001:1001 --require-pinned-images
sandbox capability list --plugins-dir ./plugins --json
```

**离线校验边界（3 项已知差异）**（`sandbox capability validate` 对目录内每个清单**独立编译校验**，不含完整 `enabled_plugins` + TOML 合并）：
1. **跨外部插件 `provides` 可能误拒绝**：外部插件 A 的 `provides` 指向外部插件 B 时，独立编译因 B 不在校验 Registry 中而报错。
2. **摘要钉死与启动期差异**：离线校验先禁用无关内置能力，外部插件通过 `--require-pinned-images` 后，实机 `sandbox serve` 启动仍可能因默认启用的 `coding`（`alpine:3.24`）未钉死摘要而失败（反之引用未钉死内置目标的 `provides` 也会导致离线校验失败）。启用 `--require-pinned-images` 前请先将 `init` 默认 `:local` 替换为 `@sha256:`。
3. **单文件 / 单子目录差异**：单文件校验若重名内置 ID 会按预设覆写放行（而放入 `plugins_dir` 启动会被拒）；单插件子目录走 `LoadFile`，不校验目录名匹配与全树软链。**最终验收必须以真实 `sandbox serve` 启动为准。**

### 8.2 插件 CI 两阶段脱机验收模板

#### 阶段 A：加固镜像权限与工具链自检（Fail-Fast，无 `0777`）

```bash
#!/usr/bin/env bash
set -euo pipefail

: "${IMAGE:?Set IMAGE to the locally built plugin image}"

docker run --rm \
  --pull=never \
  --init \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --network=none \
  --user=1001:1001 \
  --memory=2g \
  --cpus=2 \
  --pids-limit=512 \
  --workdir=/mnt/user-data \
  --tmpfs /mnt/user-data:rw,nosuid,nodev,size=128m,mode=0750,uid=1001,gid=1001 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=512m,mode=1777 \
  --tmpfs /home/sandbox/.config:rw,noexec,nosuid,nodev,size=64m,mode=0700,uid=1001,gid=1001 \
  --tmpfs /home/sandbox/.cache:rw,noexec,nosuid,nodev,size=256m,mode=0700,uid=1001,gid=1001 \
  --env SANDBOX_ACCESS_MODE=control \
  --entrypoint /bin/sh \
  "$IMAGE" \
  -ec '
    # 注意：UID 与 GID 必须写成两条独立语句，切勿用 && 合并（避免 errexit 掩盖首条失败）
    test "$(id -u)" = 1001
    test "$(id -g)" = 1001
    test "$HOME" = /home/sandbox
    # 直接核查 /proc/mounts 确认根文件系统挂载属性为 ro（而非仅用非 root touch /）
    awk '"'"'$2 == "/" { found=1; ok=0; split($4, o, ","); for (i in o) if (o[i] == "ro") ok=1 } END { exit !(found && ok) }'"'"' /proc/mounts
    mkdir -p workspace uploads outputs
    touch workspace/.ok "$HOME/.cache/.ok" "$HOME/.config/.ok"
    # 替换为你的工具链核心验证命令（Python 镜像需覆盖标准库 tempfile）：
    python3 -u -c "import ast,json,tempfile; f=tempfile.TemporaryFile(); f.close(); print(\"ok\")"
  '
```

> **测试范围说明**：阶段 A 用私有属主 tmpfs 模拟工作区，仅验证镜像权限与工具链，**不能替代**真实 Docker Volume/POSIX 持久化与真实入口验收。

#### 阶段 B：真实入口、信号与端到端生命周期验收

不覆盖 `--entrypoint`，直接运行清单中的 `spec.runtime.command` 并接入 `sandbox serve` 验证：
- [ ] **`exec` 插件**：常驻存活、`POST .../exec` 首次冷挂载成功（`auto_attached: true`）、`SIGTERM` 在 `stop_timeout_seconds` 内退出；对 `mount_mode != none` 槽位确认 `view` 模式拒绝写入 `/mnt/user-data`。
- [ ] **`web-http` 插件**：创建 `0600` `/run/sandbox-cap/cap.sock`、零对外端口与零容器 TCP 端口、`GET /` 返回 `200..399`、Grant 兑换/只读围栏/吊销正常。
- [ ] **生命周期**：`DELETE /composable/workspaces/:id/slots/:capability_id`（带 `If-Match`）销毁容器并使旧 Python Context 返回 `404`，再次 `exec` 可按需重建。
- 原生 Linux 宿主机可参考运行 [`scripts/linux-composable-smoke.sh`](../scripts/linux-composable-smoke.sh)（CI 见 [`.github/workflows/composable-e2e.yml`](../.github/workflows/composable-e2e.yml)）。

### 8.3 平台验证范围矩阵

| 测试环境 | 可可靠验证 | 不能直接外推 |
| :--- | :--- | :--- |
| **macOS Docker Desktop** | 容器内 UID/RO rootfs/tmpfs/工具链、`docker_exec_mux` | 原生 Linux POSIX 属主、`linux_uds` |
| **原生 Linux 本机 Docker** | 真实 bind/volume 权限、`linux_uds`、PID namespace、完整冒烟 | 远程 Docker daemon 路径共享 |
| **远程 Docker Engine** | 容器工具链、daemon 侧已放置 shim 时的 `docker_exec_mux` | 控制器本机路径可直接 bind-mount |
| **gVisor / Kata** | 对应 OCI 运行时下 `exec` 插件与 `docker_exec_mux` | `linux_uds` 宿主机内核 PID 校验 |
| **Kubernetes** | Pod 安全上下文、K8s Runtime 路径 | Local Docker 脚本可覆盖完整 Pod 身份与挂载模型 |

---

## 9. 高级能力、跨内核传输与集群演进

### 9.1 复合能力（`spec.provides`）规则

- **仅槽位复用**：`provides` 声明已挂载复合槽位可直接满足目标请求（如 `full` 提供 `coding`/`browser`/`desktop`），**不会**安装依赖、拉起多容器或打通跨槽位网络。
- **依赖闭合**：目标 ID 必须存在；启用态复合能力不可指向已禁用目标（启用 `full` 须同步启用目标）。
- **单层解析顺序**：直接 Ready 槽位优先 → 单层复合槽位（不递归传递，且须 `access_mode` 兼容）；多匹配 fail-closed 返回 `409`。
- **执行资格复核**：`exec` 与 `code/contexts` 校验目标与提供者均具备执行资格（`adapter: exec` 或 `provides` 含 `coding`）且当前 Registry 均允许 `control`，并在复用前校验目标 `SupportsAccessMode`（排除热重载收紧后的旧 `control` 槽位）；省略 `access_mode` 的 `ensure` 仍可复用当前定义兼容的 Ready 复合槽位（见 §5.2）。

### 9.2 Web 传输模式精确对比

| 传输模式 | Local TOML | 核心前提 | 身份与安全边界 |
| :--- | :---: | :--- | :--- |
| **`linux_uds`**（默认） | 支持 | 原生 Linux 本机 `unix://` Docker（拒绝 Docker Desktop / Colima / Lima / OrbStack / rootless / userns）；UID/GID 匹配 | `openat(O_PATH\|O_NOFOLLOW)`、inode、`SO_PEERCRED`、双重 PID namespace |
| **`docker_exec_mux`** | 支持 | Docker `ExecAttach` + 静态 Linux ELF64 `sandbox-slot-shim`（匹配容器 `GOARCH`，控制器可校验且 daemon 可只读挂载） | 不可变容器身份 + `SlotGeneration`；零能力容器 TCP 端口（Gateway 自身仍监听配置端口如 `127.0.0.1:8085`） |
| **`pod_mtls`** | **不支持作为 Local 配置** | Kubernetes Runtime + 独立 `supervisor` 密钥域 | TLS 1.3 mTLS + SPKI pin |

构建静态 `sandbox-slot-shim`（按目标容器架构设置 `GOARCH=amd64` 或 `arm64`）：

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
  -o /usr/local/bin/sandbox-slot-shim ./cmd/sandbox-slot-shim
```

```toml
[composable.gateway]
enabled = true
transport = "docker_exec_mux"
slot_shim_binary = "/usr/local/bin/sandbox-slot-shim"
```

### 9.3 ADR 0066 内部能力与集群演进状态（不作过度承诺）

| 能力模块 | 当前状态 | 定位摘要 |
| :--- | :--- | :--- |
| **分级激活规划器**（`internal/composable/planner`） | **内部 Go API** | 纯 6 级规划器（`Reuse → CompositeReuse → Bundle → Process → Prepared → Cold`） |
| **三层存储规划器**（`internal/composable/storage_tiers.go`） | **内部 Go API** | `PlanStorageTiers` 规划工具链/扩展/缓存三层；暂无 Local TOML/HTTP 入口 |
| **跨槽位 L7 预览**（`PreviewGrant` + `PreviewBroker`） | **内部 Go API** | 端口受限、仅 `control` 签发且双端吊销的预览代理；无 Local 公开 HTTP 路由 |
| **HA / Kubernetes 装配**（`cmd/composable_ha.go` + `k8sruntime` + `pgstore` + `valkeynotify`） | **内部 Go API** | 多副本 Go 装配入口，需宿主显式注入与调度 |

**面向外部项目的准确边界**：
- **分级激活规划器**：`Manager.EnsureCapabilityForTenant` 当前仅消费直接复用、复合复用与按需冷挂；`k8sruntime` 另行实现共置 `dev_rw` 进程、外部只读 BFF、Peer Pod 及独立 `Prepared`/`Extension` 入口。
- **三层存储规划器**：规划 Tier 1（`/opt/sandbox-toolchains/<id>` RO）、Tier 2（`/extensions` RO）与 Tier 3（`/var/cache/sandbox` RW `noexec` + 缓存环境变量），但 **Local `sandbox serve` 与 HA 装配尚未自动接线**，外部插件仍须自行声明 `tmpfs` 与 `env`。
- **跨槽位 L7 预览**：使用 `p<port>-<lease8>.preview.sandbox.internal`，保留端口黑名单覆盖 `<1024`、`>65535`、`5900-5999`、`8443-8444`、`9222-9223`、`18080`，仅 `control` 签发与双端吊销；宿主 Go 集成方须注入 `WithPreviewBroker`、拨号器与域名路由。
- **HA / Kubernetes 装配**：调用方显式注入 `Registry`、`pgstore.Store`、`k8sruntime.Runtime`，且**不自动启动空闲回收器**（需宿主自行调度与跨副本活动保护）。**Local Docker 到 K8s 迁移注意**：K8s `RuntimePod` 的 `worker` 运行在 `/workspace` 并由 `sandbox-pod-runtime` 启动，**不直接透传 Local Manifest 的全部 `command`/`tmpfs`/`working_directory`**，不可假定同一镜像零改动迁移。

---

## 附录 A：内置与社区参考实现

| 能力 ID | 清单 | Adapter | 工作区挂载 | 备注 |
| :--- | :--- | :--- | :---: | :--- |
| `coding` | [`profiles/coding/capability.yaml`](../profiles/coding/capability.yaml) | `exec` | `rw` | 唯一默认启用的轻量底座（`alpine:3.24`） |
| `coding-dev` | [`profiles/coding-dev/capability.yaml`](../profiles/coding-dev/capability.yaml) | `exec` | `rw` | 轻量 Alpine 3.24 `bash`/`git`/`python3`/`node` 底座（含 `/mnt/projected` tmpfs） |
| `coding-data` | [`profiles/coding-data/capability.yaml`](../profiles/coding-data/capability.yaml) | `exec` | `rw` | 轻量 Debian Bookworm（`glibc`）Python 3.12 数据/文档 + Node.js 运行时（含 `/mnt/projected` tmpfs） |
| `browser` | [`profiles/browser/capability.yaml`](../profiles/browser/capability.yaml) | `cdp` | `ro` | 加固 Chromium（只读工作区默认） |
| `desktop` | [`profiles/desktop/capability.yaml`](../profiles/desktop/capability.yaml) | `desktop` | `rw` | 隔离 Linux GUI 桌面 |
| `full` | [`profiles/full/capability.yaml`](../profiles/full/capability.yaml) | `desktop` | `rw` | 复合能力（`provides: [coding, browser, desktop]`） |
| `vscode` | [`profiles/vscode/capability.yaml`](../profiles/vscode/capability.yaml) | `web-vscode` | `rw` | UDS `code-server` + 专用只读视图 |
| `jupyter` | [`profiles/jupyter/capability.yaml`](../profiles/jupyter/capability.yaml) | `web-jupyter` | `rw` | UDS `JupyterLab` + 协议级只读围栏 |
| `flutter`（社区范例） | [`examples/plugins/flutter/`](../examples/plugins/flutter/README.md) | `exec` | `rw` | 零 Go 代码外部工具链示例 |
| `mcp-sandbox`（社区范例） | [`examples/plugins/mcp-sandbox/`](../examples/plugins/mcp-sandbox/README.md) | `exec` | **`ro`（仅 `view`）** | 隔离只读 MCP 示例（被 `/exec`、`/code/contexts` 与 `control` `/ensure` fail-closed 拒绝） |

---

## 附录 B：高频排障速查

| 现象 / 错误 | 根因 | 解决方式 |
| :--- | :--- | :--- |
| 启动报错 `unsupported file ... in plugins directory` | `plugins_dir` 顶层放了 `README.md`/`.sh` 等非清单文件 | 移入 `<plugins_dir>/<id>/` 子目录内 |
| 启动报错 `path component ... is a symlink` | `plugins_dir` 路径链或插件子目录中存在软链 | 使用物理真实路径并消除软链 |
| 删掉 `enabled_plugins` 后热重载仍显示已启用 | `[capabilities.<id>]` 里保留了 `enabled = true` | 删除 TOML 中冗余的 `enabled = true` |
| POSIX 模式下启动报错 `must match runtime.docker.user` 或 `workspace UID mismatch` | `default_workload_user`、`runtime.docker.user` 与进程 `euid` 未对齐 | 三者统一为同一非零数值 UID |
| `POST /composable/workspaces` 返回 `400 instance.invalid_spec` | 配置了 `workspace_storage.mode = "s3"` | Composable 多槽位需改用 `docker_volume` 或 `posix` |
| `web-http` 插件挂载超时 / `web capability not ready` | 未在 `/run/sandbox-cap/cap.sock` 监听，或 `GET /` 返回了 `401`/`403`/`404` | 确保 `GET /` 无需登录即可返回 `200..399` |
| `POST .../code/contexts/:id/execute` 返回 `404 instance.not_found` | 槽位已被空闲回收/卸载，或上下文空闲 `15m` 被淘汰 | 捕获 `404` 后调用 `POST .../code/contexts` 重建 |
| `POST .../exec` 偶发截断或 `code/contexts` 变量丢失 | 超过 `256 KiB` 输出上限，或硬超时触发 `kernel_restarted: true` | 大产物落盘 `/mnt/user-data`；检查 `kernel_restarted` 并重放状态 |
