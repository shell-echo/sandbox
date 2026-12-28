# Fleet Console Solo 可运行示例

[English](README.md)

本示例同时展示 `sandbox` 的两种运行方式：

1. **纯净 Sandbox Core 模式（默认）**：`fleet.enabled = false`（或使用 `go build -tags nofleet .` 编译裁剪）——零控制台监听器、零路由、零投影状态、零后台协程，且无需任何 Fleet 配置。
2. **Solo 模式按需开启只读 Fleet Console**：使用独立的 `fleet_admin` 凭据在回环地址（`http://127.0.0.1:8088/login`）观测多个可组合工作区的脱敏基础设施元数据。

![Sandbox Fleet Console — 可选只读脱敏 Solo 演示实拍](../../docs/assets/demos/fleet-console-live.zh-CN.png)

---

## 一键体验（零 Docker 内存驱动演示）

运行脚本会清理继承的 `SANDBOX_*` 环境变量，在临时目录中自动生成两份相互隔离且令牌摘要互斥的 mode-`0600` 凭据文件（Local API `local-auth.json` 与 Fleet Console `fleet-admins.json`），启动 `sandbox serve`，创建两个示例工作区，并保持控制台运行直到按 `Ctrl+C` 清理退出（可通过 `API_PORT` / `FLEET_PORT` 覆盖默认端口，Solo HTTP 模式禁止使用 `80` 端口）：

```bash
# 默认：纯只读脱敏元数据模式
./examples/fleet-console/run-solo-fleet-demo.sh

# 可选：同时开启带代际 Fencing 应急操作与审计账本（fleet:ops）
FLEET_ENABLE_OPS=1 ./examples/fleet-console/run-solo-fleet-demo.sh

# 可选：在配置中开启全部可选能力开关（应急操作、按需帧预览、实时画面/接管、录屏回放）
FLEET_ENABLE_ALL=1 ./examples/fleet-console/run-solo-fleet-demo.sh
```

> [!NOTE]
> 一键脚本默认使用零 Docker 的 `runtime.driver = "fake"` 驱动，可直接完整体验 **只读脱敏元数据** 与 **`FLEET_ENABLE_OPS=1`（带代际 Fencing 应急操作 + 审计账本）**。真实的 **按需帧预览**、**实时 Terminal/RFB 画面与接管** 以及 **可拖动 WebM 录屏回放** 需要在 Docker 运行时下同时启用 `[composable.live]` 与 `[composable.recording]`（在 `fake` 驱动下控制台会如实显示这些能力为不可用）。

随后在浏览器打开 `http://127.0.0.1:8088/login`，输入脚本打印的专用 `fleet_admin` 令牌即可登录（切勿将令牌放入 URL）。界面支持中英文实时切换、跟随系统 / 浅色 / 深色三态主题与 `sidebar-08` 可折叠侧栏（`Ctrl/Cmd+B`）。

---

## 真实 Docker 演示：实时 RFB 3.8 画面观看、人工接管与可拖动 WebM 回放

如需在 Fleet Console 中直接体验**真实沙箱桌面实时观看、带 Fencing 鼠标/键盘人工接管、按需 PNG 帧预览与 Seekable WebM 录屏回放**，可一键运行 Docker 演示脚本（自动检测本机 `sandbox/full:local` / `sandbox/full:veronica`，不存在时自动从 `profiles/full` 构建）：

```bash
./examples/fleet-console/run-docker-fleet-live-demo.sh
```

脚本会启动真实的 Docker `full` 桌面工作区（`ws-desktop-live`），同时开启 `[composable.live]`、`[composable.frame_capture]`、`[composable.recording]` 与全部 `[fleet.capabilities.*]`，在容器 `DISPLAY=:99` 中打开交互式演示桌面并预录一段 Seekable WebM 视频，随后打印登录地址（`http://127.0.0.1:18088/login`）与临时 `fleet_admin` 令牌：

| 实时 RFB 3.8 观看与人工接管 | 单槽位按需帧预览 | Seekable WebM HTTP 206 回放 |
| :---: | :---: | :---: |
| ![实时 RFB 接管](../../docs/assets/demos/fleet-live-takeover.png) | ![按需帧预览](../../docs/assets/demos/fleet-frame-preview.png) | ![WebM 录屏回放](../../docs/assets/demos/fleet-webm-playback.png) |

---

### 可选：以纯净 Core 模式运行（关闭或编译期裁剪 Fleet）

```bash
# 默认关闭：fleet.enabled = false（无需任何 Fleet 凭据配置）
./sandbox init --profile dev --out ./local-dev
./sandbox serve --config ./local-dev/config.toml

# 编译期彻底剥离 Fleet 代码与静态前端资源
go build -tags nofleet -o sandbox-core .
```

---

## 目录文件

- [`config.example.toml`](config.example.toml) — Solo 开发最小示例配置，演示 `[server.api_auth]` 与 `[fleet.auth]` 凭据域分离。
- [`enterprise.example.toml`](enterprise.example.toml) — Enterprise 生产态独立进程 `sandbox fleet serve` 示例配置（HTTPS + OIDC JWKS + Kubernetes `k8ssource` + ADR 0065 多集群 `kubernetes_clusters`、搭配 `sandbox fleet peer` 的 Hub-Spoke mTLS `peers`、Ed25519 委托与高可用 Redis/Valkey `session_store` 模板）。
- [`run-solo-fleet-demo.sh`](run-solo-fleet-demo.sh) — 零 Docker（`fake` 驱动）Solo 演示脚本，用于快速体验只读脱敏元数据与应急操作。
- [`run-docker-fleet-live-demo.sh`](run-docker-fleet-live-demo.sh) — 真实 Docker 一键演示脚本，完整演示按需帧预览、实时 RFB 3.8 画面观看、人工接管与可拖动 WebM 录屏回放。

完整安全边界与 API 规范请参阅 [Fleet Console 指南](../../docs/fleet-console.zh-CN.md)、[ADR 0059](../../docs/adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md)、[ADR 0060](../../docs/adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md)、[ADR 0064](../../docs/adr/0064-enterprise-production-fleet-console.md) 与 [ADR 0065](../../docs/adr/0065-distributed-fleet-federation-and-ha-sessions.md)。
