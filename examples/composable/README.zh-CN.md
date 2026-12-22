# 统一可组合能力层示例（`coding` + `vscode` / `jupyter` / 自定义能力）

[English](README.md)

- [`config.example.toml`](config.example.toml) — 面向本地 Docker（原生 Linux 或开发模式 macOS Docker Desktop）的 `sandbox serve` 配置模板，在 `coding` 底座（支持可选 `profiles/coding-dev/image` 轻量底座）之外按需启用 `0/0` 零常驻的 `vscode`（`code-server`）与 `jupyter`（`JupyterLab`）独立 Origin UDS Web Gateway，并附带 `1920x1080` `profiles/full` 实时 RFB/WebRTC 接管槽位、按需开启的 `[composable.recording]` Seekable VP8 WebM 旁路录屏模板、跨平台 `[composable.egress_gateway]` / `network_policies` 模板与空闲插件槽位自动回收（`slot_idle_ttl_seconds` / `slot_idle_protected_capabilities`）。
- [`walkthrough.sh`](walkthrough.sh) — 端到端 `curl` 演练脚本：能力发现 → 创建 Workspace → 携带 `expected_generation` 热挂载 `vscode`/`jupyter` → 签发一次性浏览器 Grant → 立即吊销 Grant（断开活跃 WebSocket/HTTP 流）→ 携带 `If-Match` 卸载槽位 → 销毁 Workspace。
- [`python_composable_walkthrough.py`](python_composable_walkthrough.py) — 零依赖 Python SDK 即插即用全链路演练脚本，完整演示能力发现、轻量 `coding` Workspace 创建、自动路由命令执行（`exec_in_workspace`）、Workspace 级状态化 Python 代码解释器、幂等按需插件装载（`ensure_capability`）、一键 `auto_attach` Grant 签发与即时吊销、Workspace 检查点快照，以及 `409 Conflict` 旧代际乐观锁保护（支持 `--mock` 自包含演练或直连 `--endpoint` + `--token`）。
- [`ts_composable_walkthrough.mjs`](ts_composable_walkthrough.mjs) — 零依赖 TypeScript/Node SDK 即插即用全链路演练脚本，覆盖同等 8 步完整链路（支持 `--mock` 或直连真实服务）。

完整文档：
- 简体中文：[docs/composable-capabilities.zh-CN.md](../../docs/composable-capabilities.zh-CN.md)
- English：[docs/composable-capabilities.md](../../docs/composable-capabilities.md)
