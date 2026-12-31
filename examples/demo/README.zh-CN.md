# Sandbox 演示示例

[English](README.md) | 简体中文

提供开箱即用的 30fps 交互式实时工作台、Docker 四形态命令行演示、5 秒零 Docker 冒烟测试、Go 可组合槽位示例以及可选 Fleet Console 演示。

## 快速运行

```bash
# 推荐：30fps 交互式实时工作台（需本地 Docker）
./examples/demo/run-workbench.sh
# 在浏览器打开 http://127.0.0.1:18888

# 可选：自定义虚拟桌面分辨率（默认 1920x1080，范围 800..3840 x 600..2160）：
# SANDBOX_WB_GEOMETRY=1280x720 ./examples/demo/run-workbench.sh

# 最快零 Docker API/SDK 体验（5 秒）：
./examples/demo/run-demo.sh
```

---

## 1. 交互式实时体验工作台（30fps 云桌面 + 完整图形 Chrome + 真 PTY）

拉起真实 Docker 沙箱与零 CDN 的 `shadcn/ui` 工作台（`http://127.0.0.1:18888`），支持浅色 / 纯黑深色主题及 `EN / 中文` 切换（顶部按钮或 `?lang=en` / `?lang=zh`）。

### 核心体验

- **30–60fps 原生云桌面 + 完整图形 Chromium（`TigerVNC` + `noVNC` RFB）**：运行真实 XFCE4 桌面（Mousepad、Thunar、XFCE 终端）与**完整图形版 Chromium 156**（同步开启 CDP）——Agent 与人类同屏共享同一个 Chrome 窗口，支持原生键鼠操作。
- **真实交互式 Linux PTY 终端（`xterm.js 5.5` + WebSocket PTY）**：直连 `/bin/bash -i` 真 TTY，支持 ANSI 彩色、Tab 补全、`vim`、`python3` REPL、`Ctrl+C` 与自适应缩放（静态资源本地打包，零 CDN）。
- **同屏停靠 Chrome DevTools + Tier 1 安全脱敏审计**：
  - **官方完整 DevTools（`devtools_app.html`）**：支持右分屏 / 下分屏停靠，覆盖 `Elements`、`Console`、`Sources`、`Network`、`Performance`、`Memory`、`Application`、`Security`、`Lighthouse`、`Recorder` 全部 10 个面板；吊销时立即触发 `403 SESSION_REVOKED`，手动关闭 Chrome 后支持一键重开。
  - **Tier 1 安全脱敏审计（`browser.inspect.readonly`）**：可切换为网关脱敏只读视图，查看 Console 日志/报错、Network 瀑布流（`Authorization`、`Cookie`、`X-API-Key` 自动脱敏为 `[REDACTED]`）、只读 DOM/CSS 与 `Debugger.getScriptSource`（核心策略位于 `gateway/cdpfence/inspect_policy.go`）。
- **零拷贝 `/mnt/user-data` 文件浏览器**：直接浏览和预览 Coding 与 Full/Desktop 槽位共享产出的 HTML 看板、PNG 截图、JSON 报告与源码。
- **统一能力槽位面板**：
  - 统一展示活跃的 `coding` + `browser` + `desktop` 槽位以及默认 `0/0` 禁用的 `vscode`/`jupyter`（保持 macOS / Linux 零配置开箱即用）。
  - **Opt-in 实连 `/composable/*` 桥接**：`run-workbench.sh` 默认拉起未开启 `[composable]` 的独立 `runtime.toml`。如需实连：
    1. 在原生 Linux 上独立运行启用 `[composable]` 与 `bearer_file` 的 `sandbox serve`（见 [`examples/composable/config.example.toml`](../composable/config.example.toml)）。
    2. **同时传入** `SANDBOX_COMPOSABLE_ENDPOINT` 与 `SANDBOX_COMPOSABLE_TOKEN`（及可选 `SANDBOX_COMPOSABLE_WORKSPACE_ID`）。
    3. 即可带 `ETag`/`If-Match` 热插拔槽位、签发一次性 Grant 并实时吊销。
  - 注意：实连 Composable Workspace 使用服务端 `WorkspaceSession` 存储（`sbx-ws-*` / `posix`），独立于 `run-workbench.sh` 创建的本地演示共享卷。
- **人工接管与 `403` 实时吊销围栏**：随时暂停 Agent 直接操控 Chrome/桌面，随时切换或中止任务；点击 **实时吊销** 后立即返回 `403 SESSION_REVOKED` 阻断 Agent、锁定桌面只读，并在实连模式下即时吊销所有活跃 Grant。

### 实拍预览

![30fps 实时工作台与按需 VS Code 6 场景交互演示](../../docs/assets/demos/workbench-demo.zh-CN.gif)

| 统一可组合能力槽位（`vscode` 实时 Grant · `jupyter` `0/0`） | 真实按需 VS Code Web IDE（`code-server`） |
| :---: | :---: |
| ![统一可组合能力槽位面板实拍](../../docs/assets/demos/capability-slots.zh-CN.png) | ![真实按需 VS Code Web IDE（code-server）](../../docs/assets/demos/vscode-live.png) |

| 真实按需 JupyterLab（`jupyter` UDS 隔离槽位 · UID 1000） | 零依赖 WebRTC 实时接管（`1920×1080` 原生 CDP + 中文直投） |
| :---: | :---: |
| ![真实按需 JupyterLab UDS 隔离运行实拍](../../docs/assets/demos/jupyter-live.png) | ![零依赖 WebRTC 实时接管（SandboxViewer）](../../docs/assets/demos/webrtc-live-viewer.png) |

| 真实 Chrome 公网采集 YouTube | 自动生成 YouTube + GitHub 图文简报 |
| :---: | :---: |
| ![YouTube 实时采集现场](../../docs/assets/demos/youtube-live-capture.png) | ![YouTube + GitHub 调研简报](../../docs/assets/demos/youtube-briefing.png) |

| 全栈 SQLite 微服务 E2E 回归 | 真实 Chrome Q4 商业看板 QA |
| :---: | :---: |
| ![全栈 SQLite 微服务 E2E](../../docs/assets/demos/fullstack-e2e.png) | ![Q4 商业看板验收](../../docs/assets/demos/analytics-chrome.png) |

### 内置 5 个一键端到端任务

任意时刻点击新任务会自动安全中止旧任务：

1. **真实公网调研（`browser` + `coding` + `full`）**：支持自定义主题词。真实 Chrome 156 访问 `youtube.com` 提取 Top 12 视频（标题、频道、播放量、时长、缩略图、链接），联合 GitHub API 拉取热门仓库并在只读 Coding 容器验证零拷贝 CSV 导出，自动生成可交互简报 `youtube_research_briefing.{html,md}` 并在桌面 Chrome 打开（遇到地区弹窗或验证页自动暂停进入 **Human Takeover**）。
2. **全栈 SQLite 微服务与多沙箱并发压测（`coding` + `full` + `browser` + `concurrency`）**：在只读 Coding 槽位脚手架 SQLite REST API + 前端并跑通单测，由真实 Chrome 156 完成创建/勾选/硬刷新持久化 E2E，并并发拉起 **3 个独立 Docker 沙箱**验证命名空间、非 root `1000:1000` 与只读根，1 秒内销毁且 **0 残留**。
3. **全栈数据分析与实时 Chrome 验收（`coding` + `full` + `browser`）**：生成 Q4 业务 CSV，经零拷贝共享卷完成 Python 分析与 `unittest`，生成交互式看板并由 Chrome 156 在 30fps 画面中点击区域筛选断言 KPI 变化。
4. **生产变更审批与同屏人工接管（`browser` + `governance`）**：打开变更审批门户筛选 `Production` 工单、提取结构化 JSON 并填写说明，在高风险单 `CHG-2026-409` 处暂停触发 **Human Takeover**，可直接在 Chrome 内点击 **Approve & Release Change**（或交还 Agent 完成）。
5. **现代 Linux 桌面工作区（`desktop` + `full`）**：在 30fps XFCE4 桌面启动 **Mousepad**、**Thunar** 与 **XFCE 终端**，直接拖拽编辑与浏览 `/mnt/user-data`。

---

## 2. 真实 Docker 四形态命令行演示（`coding` · `browser` · `desktop` · `full`）

依次在真实加固 Docker 容器中运行全部 4 种形态，导出截图到 `demo-artifacts/`，验证 `/mnt/user-data` 跨槽位零拷贝共享，并在退出时自动清理临时容器与卷：

```bash
# 运行全部 4 种形态 + 跨槽位共享卷验证
./examples/demo/run-real-demo.sh all

# 或单独运行某一种形态
./examples/demo/run-real-demo.sh coding
./examples/demo/run-real-demo.sh browser
./examples/demo/run-real-demo.sh desktop
./examples/demo/run-real-demo.sh full
```

- **`coding`**：运行 `sandbox serve`（`runtime.driver = "docker"`），通过 Python SDK 启动非 root（`1000:1000`）只读根容器并验证 `/mnt/user-data/workspace` 读写。
- **`browser`**：在非 root（`1000:1000`）+ `--cap-drop ALL` + `profiles/browser/image/chromium-seccomp.json` 下运行 `chromedp/headless-shell`，经 [cdp_capture.py](cdp_capture.py) 驱动 CDP 输出 `demo-artifacts/browser-demo.png`。
- **`desktop`**：在非 root 只读容器内运行 `Xvfb :99` + `Openbox`，经 `FFmpeg x11grab` 抓取 `1280×720` 帧至 `demo-artifacts/desktop-demo.png`。
- **`full`**：构建并运行 [profiles/full/Dockerfile](../../profiles/full/Dockerfile)（`--network none`、`1000:1000`、定制 seccomp），依次执行 Python/Node、本地 Chromium CDP 截图（`full-browser.png`）与 Xvfb/Openbox 抓帧（`full-desktop.png`）。

---

## 3. 零 Docker 5 秒轻量快速演示

无需 Docker 即可体验控制面 API、Python SDK、路径穿越拦截、W3C `traceparent` 与 `/metrics`：

```bash
./examples/demo/run-demo.sh
```

---

## 4. Workspace 动态槽位热插拔 + Warm Pool 演示（Go）

演示 `internal/composable`（`0/0` 按需 `vscode` 挂载/卸载、默认禁用 `jupyter` fail-closed 拦截）与 `internal/warmpool` 预热领取 `coding`/`browser` 槽位：

```bash
go run ./examples/demo/go_composable_demo.go
```

---

## 5. 统一可组合能力层端到端示例（原生 Linux Docker）

包含可直接套用的 `config.toml`、`curl` 脚本及 Python/TypeScript SDK 演练（`bearer_file` 鉴权、按需 `vscode`/`jupyter`、`If-Match` 代际控制、一次性 Grant 与吊销）：

- [`examples/composable/config.example.toml`](../composable/config.example.toml)
- [`examples/composable/walkthrough.sh`](../composable/walkthrough.sh)
- [可组合能力层指南](../../docs/composable-capabilities.zh-CN.md)

---

## 6. 可选 Sandbox Fleet Console 运维台演示（Solo 与 Enterprise）

体验可选、零 CDN 的 `shadcn/ui` Zinc Neutral Fleet Console（默认纯只读脱敏元数据；可选带 Fencing 应急操作、按需帧预览、实时 Terminal 与原生 RFB 3.8 接管、WebM 回放，或 Enterprise HTTPS `sandbox fleet serve`）：

![Sandbox Fleet Console 实拍预览](../../docs/assets/demos/fleet-console-live.png)

```bash
# 零 Docker Solo 演示（只读脱敏元数据）
./examples/fleet-console/run-solo-fleet-demo.sh

# 同时开启带 Fencing 应急操作与哈希链审计账本
FLEET_ENABLE_OPS=1 ./examples/fleet-console/run-solo-fleet-demo.sh
```

详见 [`examples/fleet-console/README.zh-CN.md`](../fleet-console/README.zh-CN.md)、[`examples/fleet-console/enterprise.example.toml`](../fleet-console/enterprise.example.toml) 与 [Fleet Console 指南](../../docs/fleet-console.zh-CN.md)。
