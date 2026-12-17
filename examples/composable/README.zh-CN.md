# 统一可组合能力层示例（`coding` + `vscode` / `jupyter` / 自定义能力）

[English](README.md)

- [`config.example.toml`](config.example.toml) — 面向原生 Linux + 本地 rootful Docker 的 `sandbox serve` 配置模板，在 `coding` 底座之外按需启用 `0/0` 零常驻的 `vscode`（`code-server`）与 `jupyter`（`JupyterLab`）独立 Origin UDS Web Gateway。
- [`walkthrough.sh`](walkthrough.sh) — 端到端 `curl` 演练脚本：能力发现 → 创建 Workspace → 携带 `expected_generation` 热挂载 `vscode`/`jupyter` → 签发一次性浏览器 Grant → 立即吊销 Grant（断开活跃 WebSocket/HTTP 流）→ 携带 `If-Match` 卸载槽位 → 销毁 Workspace。
- [`python_composable_walkthrough.py`](python_composable_walkthrough.py) — 零依赖 Python SDK 全链路演练脚本（支持 `--mock` 自包含演练与 `409 Conflict` 旧代际冲突演示，也支持直连 `--endpoint` + `--token`）。
- [`ts_composable_walkthrough.mjs`](ts_composable_walkthrough.mjs) — 零依赖 TypeScript/Node SDK 全链路演练脚本（支持 `--mock` 或直连真实服务）。

完整文档：
- 简体中文：[docs/composable-capabilities.zh-CN.md](../../docs/composable-capabilities.zh-CN.md)
- English：[docs/composable-capabilities.md](../../docs/composable-capabilities.md)
