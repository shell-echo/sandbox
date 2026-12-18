# 开放能力插件开发标准（`sandbox.capability/v1`）

[English](capability-plugin-standard.md)

`sandbox` 将每一个可组合能力都建模为**标准化、自包含的插件**。仓库内置的全部 7 个官方能力（`coding`、`coding-dev`、`browser`、`desktop`、`full`、`vscode`、`jupyter`）均直接按照本标准实现为 `profiles/<id>/capability.yaml`，与第三方开发者编写的能力插件（如 `flutter`、`rust`、`storybook`、`tensorboard`）走**完全同一套解析器、安全编译器与运行时驱动**，零特殊后门、零硬编码分叉。

> **范围与契约边界**：本标准仅作用于本地可组合能力层（`/composable/*` 与 `sandbox capability` CLI），不触碰独立锁定的 Provider（`contract/`）与 Product（`product-contract/`）生产契约面，且在 `application.mode = "production"` 下严格 fail-closed 禁用。

---

## 1. 插件目录结构

第三方插件可按以下任一形式放入 `composable.plugins_dir`：

1. **插件子目录（推荐）**：
   ```text
   <plugins_dir>/
     flutter/
       capability.yaml     # 必填；metadata.id 必须与目录名 "flutter" 一致
       Dockerfile          # 推荐：非 root 加固镜像构建定义
       entrypoint.sh       # 可选（web-http UDS 插件必填）
       README.md
   ```
2. **平铺单清单文件**：
   ```text
   <plugins_dir>/
     flutter.yaml          # 支持 .yaml / .yml / .json
   ```

目录加载器基于内核级 `os.OpenRoot`（`openat` + `O_NOFOLLOW`），严禁 `plugins_dir` 本身及其子项中出现任何符号链接。

---

## 2. 标准清单 Schema（`sandbox.capability/v1`）

解析器强制严格 UTF-8 解码：**禁止未知字段、禁止重复键、禁止 YAML Anchor/Alias（防锚点炸弹）、禁止多文档流**，单文件上限 256 KiB。

```yaml
apiVersion: sandbox.capability/v1
kind: Capability
metadata:
  id: flutter                        # 必填：^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$
  version: 1.0.0                     # 必填：SemVer（如 1.0.0 或 1.0.0-rc.1）
  description: "Flutter & Dart SDK build, analyze, and widget-test toolchain"
  category: toolchain                # 可选：base | toolchain | ide | browser | desktop | notebook | web | custom
  tags: [flutter, dart, mobile]      # 可选：最多 16 个小写发现标签（透出到 GET /composable/capabilities）
  maintainer: "community"            # 可选
spec:
  adapter: exec                      # 必填：exec | web-http | web-vscode | web-jupyter | cdp | desktop
  default_enabled: false             # 仅对内置能力生效；外部插件永不自动启用
  provides: []                       # 可选：复合能力映射（禁止自引用、重复与环）
  runtime:
    image: "sandbox/flutter:local"   # 必填：合法 OCI 镜像引用（require_pinned_images=true 时需 @sha256:）
    command:                         # 必填：1..128 个非空参数
      - "/bin/sh"
      - "-c"
      - "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"
    working_directory: "/mnt/user-data" # 可选：必须位于 /mnt/user-data、/workspace、/home/sandbox 或 /tmp
    user: "1000:1000"                # 可选：非 root 数值 uid:gid（挂载工作区时须与 default_workload_user 一致）
    env:                             # 可选：受控静态环境变量（最多 64 项，单值 <= 2048 字节）
      PUB_CACHE: "/home/sandbox/.cache/pub-cache"
      GRADLE_USER_HOME: "/home/sandbox/.gradle"
      FLUTTER_SUPPRESS_ANALYTICS: "true"
    tmpfs:                           # 可选：可写临时目录（最多 16 个，禁止父子重叠，必须带 nosuid,nodev,size=）
      "/tmp": "rw,nosuid,nodev,size=512m,mode=1777"
      "/home/sandbox/.gradle": "rw,nosuid,nodev,size=512m,mode=0700"
      "/home/sandbox/.cache": "rw,nosuid,nodev,size=1024m,mode=0700"
  resources:
    memory_bytes: 4294967296         # 默认 512 MiB，不可突破 RuntimePolicy 上限
    nano_cpus: 4000000000            # 默认 1 vCPU
    pids_limit: 1024                 # 默认 256
  workspace:
    mount_mode: rw                   # rw | ro | none（默认 rw）
  access:                            # 可选：未填时按 adapter 与 mount_mode 自动推导安全默认值
    supported_modes: [view, control]
    default_mode: control            # web-http 默认 fail-closed 为 view
    view_policy:                     # 与适配器安全基线合并（不可放宽 web-vscode / web-jupyter 不变量）
      allow_methods: [GET, HEAD, OPTIONS]
      allow_websocket: false
      deny_path_prefixes: []
      require_readonly_mount: true
      inject_readonly_banner: true
  lifecycle:
    warm_min_ready: 0
    warm_max_idle: 0
    warm_max_age_seconds: 0
    max_lifetime_seconds: 0
    idle_detach_ttl_seconds: 600
```

---

## 3. 容器运行时契约

所有能力插件容器均在统一加固边界内运行：

1. **非 root 数值 UID/GID**：共享 `/mnt/user-data` 的槽位必须使用与 `composable.default_workload_user` 一致的数值 `uid:gid`（默认 `1000:1000`）。
2. **只读根文件系统与零特权**：统一启用 `ReadonlyRootfs=true`、`CapDrop=ALL`、`no-new-privileges` 与 `NetworkMode=none`。
3. **固定共享工作区路径**：工作区统一挂载在 `/mnt/user-data`（按槽位模式与 `view_policy` 自动以 `rw` 或 `ro` 挂载）。
4. **允许的 `tmpfs` 路径白名单**（单能力最多 16 个挂载、禁止父子路径重叠、所有 `size=` 总和不得超过 `memory_bytes`）：
   - 固定安全根目录：`/tmp`、`/var/tmp`、`/run`、`/home/sandbox/.cache`、`/home/sandbox/.config`、`/home/sandbox/.local`、`/home/sandbox/.ipython`、`/home/sandbox/.jupyter`、`/home/sandbox/.vscode`、`/tmp/.X11-unix`；
   - `/home/sandbox/` 下单层点目录：如 `/home/sandbox/.pub-cache`、`/home/sandbox/.gradle`、`/home/sandbox/.cargo`、`/home/sandbox/.rustup`、`/home/sandbox/.npm`；
   - `/home/sandbox/.cache/` 下 1–2 层纯 ASCII 子目录：如 `/home/sandbox/.cache/pub-cache`、`/home/sandbox/.cache/go/build`。
5. **静态 `env` 安全约束**：
   - 键名须满足 `^[A-Z][A-Z0-9_]{0,63}$`；
   - 强拦截保留/高危注入键：`SANDBOX_*`、`LD_*`、`DYLD_*`、`PATH`、`HOME`、`USER`、`LOGNAME`、`SHELL`、`BASH_ENV`、`ENV`、`IFS`、`GCONV_PATH`、`NLSPATH`、`LOCPATH`、`HOSTALIASES`、`PYTHONSTARTUP`、`NODE_OPTIONS`、`PERL5OPT`、`RUBYOPT`、`ZDOTDIR`；
   - 工具链可执行路径（`PATH`、`HOME`）应在镜像 `Dockerfile` 中声明，清单 `env` 用于声明缓存与行为配置（如 `PUB_CACHE`、`GRADLE_USER_HOME`、`CARGO_HOME`）；
   - 运行时始终权威注入 `SANDBOX_ACCESS_MODE=view|control`，插件不可覆盖。
6. **信号退出语义（`adapter = "exec"`）**：入口进程须常驻待命并在收到 `SIGTERM` / `SIGINT` 时优雅退出。
7. **UDS Web 插件契约（`adapter = "web-http"`）**：
   - 在 `/run/sandbox-cap/cap.sock`（`chmod 0600`）监听 Unix Domain Socket HTTP 服务；
   - 读取 `SANDBOX_ACCESS_MODE`（`view` / `control`），在 `view` 模式下遵守只读语义；
   - 严禁暴露 TCP 端口；宿主机 Web Gateway 会通过 `SO_PEERCRED` 校验对端 UID/GID/PID，并自动提供独立回环 Origin、一次性 Grant 兑换、实时流吊销与 `view_policy` 围栏。

---

## 4. 官方内置参考实现（Dogfooding）

仓库全部内置能力均严格按本标准编写，并由 [`profiles/builtin.go`](../profiles/builtin.go) 嵌入编译：

| 能力 ID | 标准清单 | Adapter | 分类 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `coding` | [`profiles/coding/capability.yaml`](../profiles/coding/capability.yaml) | `exec` | `base` | 唯一默认启用的轻量底座（`alpine:3.23`） |
| `coding-dev` | [`profiles/coding-dev/capability.yaml`](../profiles/coding-dev/capability.yaml) | `exec` | `toolchain` | 轻量开发 CLI 底座（`bash`/`git`/`python3`/`node`） |
| `browser` | [`profiles/browser/capability.yaml`](../profiles/browser/capability.yaml) | `cdp` | `browser` | 加固 Chromium 浏览器运行时 |
| `desktop` | [`profiles/desktop/capability.yaml`](../profiles/desktop/capability.yaml) | `desktop` | `desktop` | 隔离 Linux 图形桌面运行时 |
| `full` | [`profiles/full/capability.yaml`](../profiles/full/capability.yaml) | `desktop` | `desktop` | 复合能力（`provides: [coding, browser, desktop]`） |
| `vscode` | [`profiles/vscode/capability.yaml`](../profiles/vscode/capability.yaml) | `web-vscode` | `ide` | UDS `code-server` + 独立只读浏览器 |
| `jupyter` | [`profiles/jupyter/capability.yaml`](../profiles/jupyter/capability.yaml) | `web-jupyter` | `notebook` | UDS `JupyterLab` + 协议级只读围栏 |

社区自定义工具链参考示例：[`examples/plugins/flutter/`](../examples/plugins/flutter/README.md)（零 Go 代码接入 Flutter & Dart SDK）。

---

## 5. 开发者 CLI 工作流

`sandbox capability` 子命令族可完全离线运行，不依赖 `config.toml`：

```bash
# 1. 一键生成符合标准的 exec 或 web-http 插件脚手架
sandbox capability init my-tool --adapter exec --dir ./plugins
sandbox capability init my-ui --adapter web-http --dir ./plugins

# 2. 使用与服务端完全一致的编译器做本地合规校验
sandbox capability validate ./plugins/my-tool
sandbox capability validate ./plugins --require-pinned-images

# 3. 查看全部官方内置能力与外部插件目录
sandbox capability list --plugins-dir ./plugins
sandbox capability list --plugins-dir ./plugins --json
```

---

## 6. 在 `sandbox serve` 中启用与原子热重载

`plugins_dir` 中的外部插件**默认永不自动启用**，且**禁止覆盖内置能力 ID**（如需覆写内置能力请在 TOML `[capabilities.<id>]` 中显式配置）。通过配置显式放行：

```toml
[composable]
enabled = true
plugins_dir = "/opt/sandbox/plugins"
enabled_plugins = ["flutter"]
slot_idle_ttl_seconds = 600
```

新增或更新 `plugins_dir` 中的插件后，在 `--config` 配置文件中更新 `composable.enabled_plugins`（或 `[capabilities.<id>]`），即可**不重启 `sandbox serve` 完成原子热重载**：
- 发送 `SIGHUP`（同时原子热重载 bearer 凭据、`enabled_plugins`/`[capabilities.*]` 与 `plugins_dir`），或
- 调用 `POST /composable/capabilities/reload`（需 `instances:admin` 权限）。

热重载严格遵循 **原子性与 fail-closed**：
- 任意清单或配置语法校验失败时保留旧快照，绝不部分生效；
- 启动期 `RuntimePolicy` 安全上限、`plugins_dir`、`blocks_dir`、Gateway/UDS 启动状态与预热池（WarmPool）拓扑/摘要保持不可变（变更需重启）；
- 启动时未启用 Web Gateway / UDS 时，拒绝热启用 Web/UDS 能力；
- 热重载禁用某能力或收紧其 `view_policy` / 变更 `SpecDigest` 时，立即吊销该槽位上的活跃 Gateway 流与缓存浏览器会话。

---

## 7. 强内核隔离运行时（gVisor / Kata）与原生 Linux 实机验收

- **可选强隔离 OCI 运行时（`runtime.docker.oci_runtime`）**：面向不可信公网 CLI/exec 负载（如 `coding`、`coding-dev`、`flutter`、`rust`），可在配置中启用白名单受控的强隔离运行时（`runc`、gVisor `runsc`、Kata microVM `kata`/`kata-runtime`/`kata-qemu`/`kata-clh`/`kata-fc`、`sysbox-runc`）。启动期自动核验宿主机 Docker Engine 已注册该 runtime，并在非 `runc` 运行时与需要宿主机 PID 命名空间校验的 UDS Web 槽位混用时 fail-closed 拒绝。
- **原生 Linux 一键实机验收与 CI 护航**：可在任意原生 Linux Docker 宿主机运行 [`scripts/linux-composable-smoke.sh`](../scripts/linux-composable-smoke.sh)（同时已接入 [`.github/workflows/composable-e2e.yml`](../.github/workflows/composable-e2e.yml) 在每次 PR/push 上于 `ubuntu-24.04` 自动实跑），完整验证插件脚手架、真实 Docker 构建、自动路由执行、状态化 Python 内核、SHA-256 快照回滚、零重启热重载、以及 UDS Web Gateway `view` 只读围栏与实时吊销，且退出零残留。

- 修改 `version`/`category`/`tags`/`source` 等展示元信息不会触发 `SpecDigest` 变更（不误拆运行中槽位）；修改 `env`/`image`/`command`/`tmpfs`/`resources` 会精确更新 `SpecDigest`。
