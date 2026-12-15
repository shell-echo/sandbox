# Sandbox Runtime Demos / 真实端到端演示

## 1. 交互式实时体验工作台（推荐 · 30fps 云桌面 + 图形 Chrome + 真 PTY）

一键启动真实 Docker 沙箱与 shadcn/ui 风格的交互式 Web 工作台（`http://127.0.0.1:18888`，支持浅色/纯黑深色切换），直观体验 **TigerVNC + noVNC 30fps 原生云桌面（XFCE4 + 完整图形 Chromium 156，Agent 与人同屏共享同一个 Chrome 窗口）**、**`xterm.js` 真 Linux PTY 终端**、**共享卷 `/mnt/user-data` 文件在线预览**，以及 **人工接管（Human Takeover）、随时无缝切换/中止任务与 403 实时吊销（桌面只读围栏）**：

```bash
./examples/demo/run-workbench.sh
# 然后在浏览器打开 http://127.0.0.1:18888
```

内置 3 个一键可触发的完整端到端真实任务（任意时刻点击新任务都会自动安全中止旧任务）：
1. **全栈数据分析 · 单测 · 浏览器实时验收**（`Coding` + `Full` + `Browser` 零拷贝联动）：只读根容器生成业务 CSV → Python 编写分析脚本并跑通 `unittest` → 生成可交互商业看板 HTML → 真实图形 Chrome 30fps 自动点击区域筛选按钮断言 KPI 实时变化。
2. **生产工单自动化 · 人工同屏接管审批**（`Browser` + `Governance`）：在桌面真实 Chrome 中打开企业变更审批系统、筛选并结构化提取 Production 工单 → 到达高风险发布节点自动暂停并触发 **Human Takeover**，你可直接移动鼠标在真实 Chrome 里点击绿色 Approve 按钮或交还 Agent 落盘审计回执。
3. **现代 Linux 桌面工作区**（`Desktop` + `Full`）：在 30fps XFCE4 桌面中拉起 **Mousepad 代码编辑器**、**Thunar 文件管理器** 与 **XFCE 现代终端**，自由拖拽缩放窗口、编辑代码或切换标签页。

---

## 2. 真实 Docker 四形态命令行演示（`coding` · `browser` · `desktop` · `full`）

在真实 Docker 容器中端到端运行并产出真实截图与文件产物（默认导出到 `demo-artifacts/`，退出时自动清理所有临时容器与卷）：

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
- **`coding`**：编译并启动真实 `sandbox-runtime serve`（`runtime.driver = "docker"`），通过 Python SDK 创建、启动、在真实非 root（`1000:1000`）只读根容器中执行命令与读写 `/mnt/user-data/workspace`。
- **`browser`**：在非 root（`1000:1000`）+ `--cap-drop ALL` + 仓库定制 `profiles/browser/image/chromium-seccomp.json` 下启动真实 Chromium Headless，并通过零依赖 CDP 客户端（`examples/demo/cdp_capture.py`）实时执行 `Page.navigate`、`Runtime.evaluate` 与 `Page.captureScreenshot`，输出 `demo-artifacts/browser-demo.png`。
- **`desktop`**：在非 root + 只读根容器内启动真实 `Xvfb :99` + `Openbox`，通过 `FFmpeg x11grab` 实时抓取桌面帧输出 `demo-artifacts/desktop-demo.png`。
- **`full`**：真实构建并运行 `profiles/full/Dockerfile` 复合镜像，在单个加固容器内依次完成 Python/Node 代码执行、Chromium 网页截图（`full-browser.png`）与 Xvfb/Openbox 桌面抓帧（`full-desktop.png`）。

---

## 2. 零 Docker 轻量快速演示（5 秒体验）

无需 Docker 守护进程即可快速体验控制面 API、Python SDK、路径穿越拦截、W3C `traceparent` 与 `/metrics`：

```bash
./examples/demo/run-demo.sh
```

## 3. Workspace 动态槽位热插拔 + Warm Pool 编排演示（Go）

演示 `internal/warmpool` + `internal/composable` 的预热领取、按需懒加载 `browser` 槽位与热卸载回收：

```bash
go run ./examples/demo/go_composable_demo.go
```
