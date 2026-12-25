# Sandbox 演示示例

[English](README.md) | 简体中文

## 1. 交互式实时体验工作台（推荐 · 30fps 云桌面 + 完整图形 Chrome + 真 PTY）

一键启动真实 Docker 沙箱与 shadcn/ui 风格的交互式 Web 工作台（`http://127.0.0.1:18888`，支持浅色 / 纯黑深色与顶部 `EN / 中文` 一键双语切换，或通过 `?lang=en` / `?lang=zh` 指定语言），直观体验：

- **30–60fps 原生云桌面 + 完整图形 Chromium（`TigerVNC` + `noVNC` RFB）**：运行真实 XFCE4 桌面（顶部任务栏、底部 Dock、Mousepad 代码编辑器、Thunar 文件管理器、XFCE 现代终端）以及**完整图形版 Chromium 156**（同步开启 CDP）——AI Agent 与人类**同屏共享同一个真实 Chrome 窗口**，支持原生鼠标悬停/拖拽/右键/滚轮与直接键盘快捷键输入。
- **真实交互式 Linux PTY 终端（`xterm.js 5.5` + WebSocket PTY）**：直连容器内 `/bin/bash -i` 真 TTY，支持 ANSI 彩色、Tab 补全、`vim`、`python3` 交互 REPL、`Ctrl+C` 与窗口自适应缩放（静态资源本地打包，零外网 CDN 依赖）。
- **同屏停靠 10 面板官方 Chrome DevTools + Tier 1 安全脱敏审计**：
  - **官方完整 DevTools（`devtools_app.html`）**：支持与 30fps 实时浏览器画面**右分屏 / 下分屏同屏停靠**，完整包含 `Elements`、`Console`、`Sources`、`Network`、`Performance`、`Memory`、`Application`、`Security`、`Lighthouse`、`Recorder` 全部 10 大面板；实时吊销时立即触发 `403 SESSION_REVOKED` 断链围栏，手动关闭沙箱 Chrome 后保持云桌面稳定并支持按需一键重开。
  - **Tier 1 安全脱敏审计（`browser.inspect.readonly`）**：可一键切换至网关脱敏只读视图，实时查看 Console 日志/报错、Network 瀑布流（`Authorization`、`Cookie`、`X-API-Key` 等敏感头自动脱敏为 `[REDACTED]`）、只读 Elements DOM/计算样式与 `Debugger.getScriptSource` 源码（核心 Go 策略与脱敏引擎位于 `gateway/cdpfence/inspect_policy.go`）。
- **零拷贝共享卷 `/mnt/user-data` 文件浏览与预览**：在线查看 Coding 与 Full/Desktop 槽位共享产出的 HTML 看板、PNG 截图、JSON 报告与源码。
- **统一能力槽位面板（支持 Opt-in 实连 `/composable/*`）**：在同一工作区视角下统一呈现 `coding` 底座 + `browser` + `desktop` 活跃槽位以及默认 `0/0` 禁用的 `vscode`/`jupyter`（保持 macOS / Linux 零配置开箱即用）。由于 `run-workbench.sh` 默认拉起的是未启用 `[composable]` 的独立 `runtime.toml`，如需启用实连桥接，请先在原生 Linux 上独立运行已启用 `[composable]` 与 `bearer_file` 的 `sandbox serve`（参见 `examples/composable/config.example.toml`），并**同时传入** `SANDBOX_COMPOSABLE_ENDPOINT` 与 `SANDBOX_COMPOSABLE_TOKEN`（及可选 `SANDBOX_COMPOSABLE_WORKSPACE_ID`），即可带 `ETag`/`If-Match` 热插拔槽位、签发一次性 Web Gateway Grant 并实时吊销。注意：Live Composable Workspace 使用服务端托管的 `WorkspaceSession` 存储（`sbx-ws-*` / `posix`），与 `run-workbench.sh` 创建的本地演示共享卷相互独立。
- **人工接管（Human Takeover）与 403 实时吊销围栏**：随时暂停 Agent 直接操控真实 Chrome/桌面，随时无缝切换或中止任务；点击 **实时吊销** 后控制面立即返回 `403 SESSION_REVOKED` 阻断 Agent、同步将 30fps 桌面画面锁定为只读围栏，并在实连模式下即时吊销所有活跃的 Composable Web Gateway Grant。

```bash
./examples/demo/run-workbench.sh
# 然后在浏览器打开 http://127.0.0.1:18888
# 可选：自定义虚拟桌面分辨率（默认 1920x1080，安全范围 800..3840 x 600..2160）：
# SANDBOX_WB_GEOMETRY=1280x720 ./examples/demo/run-workbench.sh
```

### 实拍效果预览（6 场景交互工作台动图、能力槽位、真实 VS Code 与任务产物）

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

内置 5 个一键可触发的完整端到端真实任务（任意时刻点击新任务会自动安全中止旧任务）：

1. **真实公网：YouTube 视频采集 · GitHub 热门检索 · 自动调研简报**（`browser` + `coding` + `full`，支持在侧边栏输入任意自定义关键词）：真实图形 Chrome 156 打开 `youtube.com` 并平滑滚动提取 Top 12 视频（标题、频道、播放量、时长、缩略图与直达链接）→ 联合 GitHub 公开 API 拉取同主题热门仓库并在只读 Coding 容器中零拷贝验证 CSV 导出 → 自动生成带实时搜索与排序功能的图文简报 `youtube_research_briefing.{html,md}` 并在桌面 Chrome 打开（若遇到地区弹窗/验证页会自动暂停进入 **Human Takeover** 由人工处理）。
2. **复杂任务：全栈 SQLite 微服务 · 真实 E2E · 多沙箱并发隔离**（`coding` + `full` + `browser` + `concurrency`）：Coding 只读根容器脚手架真实 SQLite REST API + 前端页面 → 零拷贝共享卷跑通后端测试并拉起真实微服务 → 30fps 图形 Chrome 执行创建/勾选/硬刷新持久化 E2E 回归 → 并发拉起 **3 个独立 Docker 沙箱**验证独立命名空间、非 root `1000:1000` 与只读根，并在 1 秒内全部销毁实现 **0 残留**。
3. **全栈数据分析 · 单测 · 浏览器实时验收**（`coding` + `full` + `browser`）：Coding 只读根容器生成 Q4 业务 CSV → 零拷贝共享卷编写 Python 分析脚本并跑通 `unittest` → 生成可交互商业看板 → 真实图形 Chrome 156 在 30fps 桌面中自动点击区域筛选按钮并断言 KPI 动态变化。
4. **生产工单自动化 · 人工同屏接管审批**（`browser` + `governance`）：桌面真实 Chrome 打开企业变更审批系统，筛选 `Production` 工单并提取结构化 JSON、填写审核说明 → 到达高风险变更 `CHG-2026-409` 时自动暂停并触发 **Human Takeover**，你可以直接在真实 Chrome 中点击绿色 **Approve & Release Change** 按钮（或点「交还 Agent」自动完成并落盘审计回执）。
5. **现代 Linux 桌面工作区**（`desktop` + `full`）：在 30fps XFCE4 桌面中拉起 **Mousepad 代码编辑器**、**Thunar 文件管理器** 与 **XFCE 现代终端**，自由拖拽缩放窗口、编辑代码或浏览 `/mnt/user-data`。

---

## 2. 真实 Docker 四形态命令行演示（`coding` · `browser` · `desktop` · `full`）

在真实加固 Docker 容器中依次运行全部 4 种运行时形态，导出真实截图与产物到 `demo-artifacts/`，验证 `/mnt/user-data` 跨槽位零拷贝共享，并在退出时自动清理所有临时容器与卷：

```bash
# 运行全部 4 种形态 + 跨槽位共享卷零拷贝验证
./examples/demo/run-real-demo.sh all

# 或单独运行某一种形态
./examples/demo/run-real-demo.sh coding
./examples/demo/run-real-demo.sh browser
./examples/demo/run-real-demo.sh desktop
./examples/demo/run-real-demo.sh full
```

各形态真实演示内容：

- **`coding`**：编译并启动真实 `sandbox serve`（`runtime.driver = "docker"`），通过 Python SDK 创建并启动非 root（`1000:1000`）只读根容器，验证只读根拦截与 `/mnt/user-data/workspace` 读写。
- **`browser`**：在非 root（`1000:1000`）+ `--cap-drop ALL` + 仓库定制 `profiles/browser/image/chromium-seccomp.json` 下启动真实 `chromedp/headless-shell`，通过零依赖 CDP 客户端（[cdp_capture.py](cdp_capture.py)）执行 `Page.navigate`、`Runtime.evaluate` 与 `Page.captureScreenshot`，输出 `demo-artifacts/browser-demo.png`。
- **`desktop`**：在非 root + 只读根容器内启动真实 `Xvfb :99` + `Openbox`，通过 `FFmpeg x11grab` 实时抓取 1280×720 桌面帧输出 `demo-artifacts/desktop-demo.png`。
- **`full`**：真实构建并运行 [profiles/full/Dockerfile](../../profiles/full/Dockerfile) 复合镜像，在单个加固容器（`--network none`、`1000:1000`、定制 seccomp）内依次完成 Python/Node 执行、本地 Chromium CDP 截图（`full-browser.png`）与 Xvfb/Openbox 桌面抓帧（`full-desktop.png`）。

---

## 3. 零 Docker 5 秒轻量快速演示

无需 Docker 守护进程即可快速体验控制面 API、Python SDK、路径穿越拦截、W3C `traceparent` 与 `/metrics`：

```bash
./examples/demo/run-demo.sh
```

---

## 4. Workspace 动态槽位热插拔 + Warm Pool 编排演示（Go）

演示声明式 `internal/composable` Capability Registry（`0/0` 纯按需 `vscode` 热挂载/卸载、默认禁用 `jupyter` 零常驻 fail-closed 拦截）与 `internal/warmpool` 预热领取 `coding`/`browser` 槽位：

```bash
go run ./examples/demo/go_composable_demo.go
```

---

## 5. 统一可组合能力层端到端示例（原生 Linux Docker）

如需完整的 `config.toml` 模板、`curl` 实操脚本以及 Python/TypeScript SDK 用法（涵盖 `bearer_file` 鉴权、按需热挂载 `vscode`/`jupyter`、`If-Match` 代际控制、一次性 Web Gateway Grant 签发与实时吊销），请参阅：

- [`examples/composable/config.example.toml`](../composable/config.example.toml)
- [`examples/composable/walkthrough.sh`](../composable/walkthrough.sh)
- [可组合能力层指南](../../docs/composable-capabilities.zh-CN.md)

---

## 6. 可选 Sandbox Fleet Console 运维台演示（Solo 与 Enterprise）

体验严格可选、零 CDN 的 `shadcn/ui` Zinc Neutral Fleet Console（默认纯只读脱敏元数据，支持逐项开启带代际 Fencing 应急操作、单槽位按需帧预览、实时 Terminal 与原生 RFB 3.8 `<canvas>` 接管、Seekable WebM 录屏回放，以及 Enterprise 生产态独立 HTTPS `sandbox fleet serve`）：

![Sandbox Fleet Console 实拍预览](../../docs/assets/demos/fleet-console-live.png)

```bash
# 零 Docker Solo 演示（只读脱敏元数据）
./examples/fleet-console/run-solo-fleet-demo.sh

# 同时开启带代际 Fencing 应急操作与哈希链审计账本
FLEET_ENABLE_OPS=1 ./examples/fleet-console/run-solo-fleet-demo.sh
```

详见 [`examples/fleet-console/README.zh-CN.md`](../fleet-console/README.zh-CN.md)、[`examples/fleet-console/enterprise.example.toml`](../fleet-console/enterprise.example.toml) 与 [Fleet Console 指南](../../docs/fleet-console.zh-CN.md)。
