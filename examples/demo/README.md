# Sandbox Runtime Demos / 真实端到端演示

## 1. 交互式实时体验工作台（推荐 · 对标 Neko + Agent Infra）

一键启动真实 Docker 沙箱与本地交互式 Web 工作台（`http://127.0.0.1:18888`），直观体验 **实时可点击/可输入的 Chromium 浏览器**、**实时可操控的 Linux X11 桌面（`xclock` + `xcalc` + `xterm`）**、**真实 `sandbox-runtime` Coding 终端**、**共享卷 `/mnt/user-data` 文件在线预览**，以及 **人工接管（Human Takeover）与实时吊销（403 Fencing）**：

```bash
./examples/demo/run-workbench.sh
# 然后在浏览器打开 http://127.0.0.1:18888
```

内置 3 个一键可触发的完整端到端真实任务：
1. **全栈数据分析 → 单测 → 交互看板 → 浏览器自动验收**（`Coding` + `Full` + `Browser` 零拷贝联动）：只读根容器生成业务 CSV → Python 编写分析脚本并跑通 `unittest` → 生成可交互商业看板 HTML → 真实 Chromium 点击区域筛选按钮断言 KPI 实时变化。
2. **Web 生产工单审批自动化 + 人工接管高光演练**（`Browser` + `Governance`）：真实 Chromium 打开企业变更审批系统、筛选并结构化提取 Production 工单 → 到达高风险发布节点自动暂停并触发 **Human Takeover**，你可在实时浏览器画布中亲手点击绿色 Approve 按钮或交还 Agent 落盘审计回执。
3. **真实 Linux 桌面 GUI 操控**（`Desktop` + `Full`）：在 Xvfb `:99` + Openbox 桌面中拉起真实 `xclock`、`xcalc` 与 `xterm` 窗口，Agent 自动操作计算器（`2026 × 2 = 4052`）并在 GUI 终端内运行命令，你随时可直接在画布上点击窗口、输入命令或启动新应用。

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
