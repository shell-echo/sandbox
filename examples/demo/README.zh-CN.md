# Sandbox Runtime 演示示例

[English](README.md) | 简体中文

## 1. 交互式实时体验工作台（推荐 · 30fps 云桌面 + 完整图形 Chrome + 真 PTY）

一键启动真实 Docker 沙箱与 shadcn/ui 风格的交互式 Web 工作台（`http://127.0.0.1:18888`，支持浅色 / 纯黑深色切换），直观体验：

- **30–60fps 原生云桌面 + 完整图形 Chromium（`TigerVNC` + `noVNC` RFB）**：运行真实 XFCE4 桌面（顶部任务栏、底部 Dock、Mousepad 代码编辑器、Thunar 文件管理器、XFCE 现代终端）以及**完整图形版 Chromium 156**（同步开启 CDP）——AI Agent 与人类**同屏共享同一个真实 Chrome 窗口**，支持原生鼠标悬停/拖拽/右键/滚轮与直接键盘快捷键输入。
- **真实交互式 Linux PTY 终端（`xterm.js 5.5` + WebSocket PTY）**：直连容器内 `/bin/bash -i` 真 TTY，支持 ANSI 彩色、Tab 补全、`vim`、`python3` 交互 REPL、`Ctrl+C` 与窗口自适应缩放（静态资源本地打包，零外网 CDN 依赖）。
- **零拷贝共享卷 `/mnt/user-data` 文件浏览与预览**：在线查看 Coding 与 Full/Desktop 槽位共享产出的 HTML 看板、PNG 截图、JSON 报告与源码。
- **人工接管（Human Takeover）与 403 实时吊销围栏**：随时暂停 Agent 直接操控真实 Chrome/桌面，随时无缝切换或中止任务；点击 **实时吊销** 后控制面立即返回 `403 SESSION_REVOKED` 阻断 Agent，并同步将 30fps 桌面画面锁定为只读围栏。

```bash
./examples/demo/run-workbench.sh
# 然后在浏览器打开 http://127.0.0.1:18888
```

### 实拍效果预览（真实 30fps 容器录制动图 & 工作台界面）

![30fps 实时云桌面与图形 Chrome 自动执行动图](../../docs/assets/demos/workbench-demo.gif)

![Sandbox Runtime 交互式工作台全貌](../../docs/assets/demos/workbench-ui.png)

| 全栈 SQLite 微服务 E2E 回归 | 真实 Chrome Q4 商业看板 QA |
| :---: | :---: |
| ![全栈 SQLite 微服务 E2E](../../docs/assets/demos/fullstack-e2e.png) | ![Q4 商业看板验收](../../docs/assets/demos/analytics-chrome.png) |

内置 4 个一键可触发的完整端到端真实任务（任意时刻点击新任务会自动安全中止旧任务）：

1. **复杂任务：全栈 SQLite 微服务 · 真实 E2E · 多沙箱并发隔离**（`coding` + `full` + `browser` + `concurrency`）：Coding 只读根容器脚手架真实 SQLite REST API + 前端页面 → 零拷贝共享卷跑通后端测试并拉起真实微服务 → 30fps 图形 Chrome 执行创建/勾选/硬刷新持久化 E2E 回归 → 并发拉起 **3 个独立 Docker 沙箱**验证独立命名空间、非 root `1000:1000` 与只读根，并在 1 秒内全部销毁实现 **0 残留**。
2. **全栈数据分析 · 单测 · 浏览器实时验收**（`coding` + `full` + `browser`）：Coding 只读根容器生成 Q4 业务 CSV → 零拷贝共享卷编写 Python 分析脚本并跑通 `unittest` → 生成可交互商业看板 → 真实图形 Chrome 156 在 30fps 桌面中自动点击区域筛选按钮并断言 KPI 动态变化。
3. **生产工单自动化 · 人工同屏接管审批**（`browser` + `governance`）：桌面真实 Chrome 打开企业变更审批系统，筛选 `Production` 工单并提取结构化 JSON、填写审核说明 → 到达高风险变更 `CHG-2026-409` 时自动暂停并触发 **Human Takeover**，你可以直接在真实 Chrome 中点击绿色 **Approve & Release Change** 按钮（或点「交还 Agent」自动完成并落盘审计回执）。
4. **现代 Linux 桌面工作区**（`desktop` + `full`）：在 30fps XFCE4 桌面中拉起 **Mousepad 代码编辑器**、**Thunar 文件管理器** 与 **XFCE 现代终端**，自由拖拽缩放窗口、编辑代码或浏览 `/mnt/user-data`。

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

- **`coding`**：编译并启动真实 `sandbox-runtime serve`（`runtime.driver = "docker"`），通过 Python SDK 创建并启动非 root（`1000:1000`）只读根容器，验证只读根拦截与 `/mnt/user-data/workspace` 读写。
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

演示 `internal/warmpool` 预热领取与 `internal/composable` 按需懒加载/热卸载 `browser` 槽位：

```bash
go run ./examples/demo/go_composable_demo.go
```
