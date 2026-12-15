# Sandbox Runtime Demos / 真实端到端演示

## 1. 真实 Docker 四形态演示（`coding` · `browser` · `desktop` · `full`）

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
