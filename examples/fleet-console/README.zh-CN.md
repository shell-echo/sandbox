# Fleet Console Solo 可运行示例

[English](README.md)

展示 `sandbox` 默认纯净 Core 运行方式（`fleet.enabled = false` 或 `-tags nofleet`），以及按需开启本机回环 Solo Fleet Console 进行脱敏观测、应急操作、实时 RFB 接管与 Seekable WebM 回放的完整示例。

## 快速运行

```bash
# 1. 零 Docker Solo 演示（纯只读脱敏元数据）
./examples/fleet-console/run-solo-fleet-demo.sh

# 2. 零 Docker Solo 演示 + 带 Fencing 应急操作与审计账本（fleet:ops）
FLEET_ENABLE_OPS=1 ./examples/fleet-console/run-solo-fleet-demo.sh

# 3. 真实 Docker 演示：实时 RFB 3.8 接管、按需帧预览与 Seekable WebM 回放
./examples/fleet-console/run-docker-fleet-live-demo.sh
```

![Sandbox Fleet Console — 可选只读脱敏 Solo 演示实拍](../../docs/assets/demos/fleet-console-live.zh-CN.png)

---

## 两种运行方式

1. **纯净 Sandbox Core（默认）**：`fleet.enabled = false`（或 `go build -tags nofleet .` 编译裁剪）——零控制台监听器、零路由、零投影状态、零后台协程，无需任何 Fleet 配置。
2. **Solo 模式 + 可选 Fleet Console**：使用独立 `fleet_admin` 凭据在回环地址（`http://127.0.0.1:8088/login`）观测多个可组合工作区的脱敏基础设施元数据。

---

## 零 Docker Solo 演示说明

`run-solo-fleet-demo.sh` 会自动完成以下准备：

- 清理继承的 `SANDBOX_*` 环境变量。
- 在临时目录生成两份令牌摘要互斥的 mode-`0600` 凭据（Local API `local-auth.json` 与 Fleet Console `fleet-admins.json`）。
- 启动 `sandbox serve` 并创建两个示例工作区，按 `Ctrl+C` 自动清理退出（可用 `API_PORT` / `FLEET_PORT` 覆盖端口；Solo HTTP 模式禁止使用 `80` 端口）。
- 传入 `FLEET_ENABLE_ALL=1` 可在配置中开启全部可选开关（应急操作、按需帧预览、实时画面/接管、录屏回放）。

在浏览器打开 `http://127.0.0.1:8088/login` 并粘贴脚本打印的 `fleet_admin` 令牌（切勿将令牌放入 URL）。
界面支持中英文切换、跟随系统 / 浅色 / 深色主题及 `sidebar-08` 侧栏折叠（`Ctrl/Cmd+B`）。

> [!NOTE]
> 该脚本使用零 Docker 的 `runtime.driver = "fake"`，可完整体验 **只读脱敏元数据** 与 **`FLEET_ENABLE_OPS=1`**。真实的 **按需帧预览**、**实时 Terminal/RFB 接管** 与 **WebM 回放** 需配合 Docker 并开启 `[composable.live]` 与 `[composable.recording]`（`fake` 驱动下界面会如实标示不可用）。

---

## 真实 Docker 演示：实时 RFB 3.8、人工接管与 WebM 回放

`run-docker-fleet-live-demo.sh` 会自动探测 `sandbox/full:local` / `sandbox/full:veronica`（不存在时从 `profiles/full` 构建），随后：

- 启动 Docker `full` 工作区（`ws-desktop-live`），同时开启 `[composable.live]`、`[composable.frame_capture]`、`[composable.recording]` 与全部 `[fleet.capabilities.*]`。
- 在容器 `DISPLAY=:99` 打开交互式目标页面并预录一段 Seekable WebM 视频。
- 打印登录地址（`http://127.0.0.1:18088/login`）与临时 `fleet_admin` 令牌。

| 实时 RFB 3.8 观看与人工接管 | 单槽位按需帧预览 | Seekable WebM HTTP 206 回放 |
| :---: | :---: | :---: |
| ![实时 RFB 接管](../../docs/assets/demos/fleet-live-takeover.png) | ![按需帧预览](../../docs/assets/demos/fleet-frame-preview.png) | ![WebM 录屏回放](../../docs/assets/demos/fleet-webm-playback.png) |

---

## 验证纯净 Core 模式（无 Fleet）

```bash
# 默认关闭：fleet.enabled = false（无需任何 Fleet 凭据）
./sandbox init --profile dev --out ./local-dev
./sandbox serve --config ./local-dev/config.toml

# 编译期彻底剥离 Fleet 代码与静态前端资源
go build -tags nofleet -o sandbox-core .
```

---

## 目录文件

| 文件 | 说明 |
| :--- | :--- |
| [`config.example.toml`](config.example.toml) | Solo 开发最小示例，演示 `[server.api_auth]` 与 `[fleet.auth]` 凭据域分离。 |
| [`enterprise.example.toml`](enterprise.example.toml) | Enterprise 生产态 `sandbox fleet serve` 模板（HTTPS、OIDC JWKS、Kubernetes `k8ssource`，含 ADR 0065 多集群 `kubernetes_clusters`、搭配 `sandbox fleet peer` 的 Hub-Spoke mTLS `peers`、Ed25519 委托与 Redis/Valkey `session_store` 示例）。 |
| [`run-solo-fleet-demo.sh`](run-solo-fleet-demo.sh) | 零 Docker Solo 演示脚本（`runtime.driver = "fake"`），体验脱敏观测与应急操作。 |
| [`run-docker-fleet-live-demo.sh`](run-docker-fleet-live-demo.sh) | 真实 Docker 演示脚本，体验按需帧预览、实时 RFB 3.8 `<canvas>` 接管与 Seekable WebM 回放。 |

## 相关文档

- [Fleet Console 指南](../../docs/fleet-console.zh-CN.md)
- [ADR 0059](../../docs/adr/0059-sandbox-fleet-console-and-layered-core-boundaries.md)（分层内核边界）
- [ADR 0060](../../docs/adr/0060-fleet-console-optional-capabilities-ops-and-breakglass.md)（可选能力、运维操作与应急接管）
- [ADR 0064](../../docs/adr/0064-enterprise-production-fleet-console.md)（Enterprise 生产态 Fleet Console）
- [ADR 0065](../../docs/adr/0065-distributed-fleet-federation-and-ha-sessions.md)（分布式集群联邦与高可用会话）
