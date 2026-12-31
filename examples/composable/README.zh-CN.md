# 统一可组合能力层示例

[English](README.md)

面向 Local Composable 框架的配置模板与多语言演练示例，展示以 `coding` / `coding-dev` / `full` 为底座、按需热插拔 `vscode`、`jupyter` 与自定义能力的完整流程。

## 快速体验（零 Docker）

```bash
# 零依赖 Python SDK 8 步全链路演练（Mock 模式）
python3 examples/composable/python_composable_walkthrough.py --mock

# 零依赖 TypeScript/Node SDK 8 步全链路演练（Mock 模式）
node examples/composable/ts_composable_walkthrough.mjs --mock
```

传入 `--endpoint http://127.0.0.1:8080 --token "$SANDBOX_TOKEN"` 即可直连本地运行的 `sandbox serve`。

## 目录文件

| 文件 | 概要 |
| :--- | :--- |
| [`config.example.toml`](config.example.toml) | 本地 Docker `sandbox serve` 配置模板（原生 Linux 或开发态 macOS Docker Desktop）：`0/0` `vscode`/`jupyter`、`coding-dev`/`1920x1080` `full`、录屏、受控出口与空闲回收。 |
| [`walkthrough.sh`](walkthrough.sh) | 端到端 `curl` 演练：能力发现 → 创建 → 挂载（`expected_generation`）→ Grant 签发与吊销 → 卸载（`If-Match`）→ 销毁。 |
| [`python_composable_walkthrough.py`](python_composable_walkthrough.py) | 零依赖 Python SDK 8 步演练（`--mock` 或直连 `--endpoint` + `--token`）。 |
| [`ts_composable_walkthrough.mjs`](ts_composable_walkthrough.mjs) | 零依赖 TypeScript/Node SDK 8 步演练（`--mock` 或直连 `--endpoint` + `--token`）。 |

### 覆盖要点

- **配置模板（`config.example.toml`）**：`0/0` 零常驻 `vscode`（`code-server`）与 `jupyter`（`JupyterLab`）UDS Web Gateway，以及可选 `profiles/coding-dev/image` 与 `profiles/full` RFB/WebRTC 槽位。
  - 另含 `[composable.recording]` VP8 WebM 旁路录屏、`[composable.egress_gateway]` / `network_policies` 与空闲自动回收（`slot_idle_ttl_seconds` / `slot_idle_protected_capabilities`）。
- **SDK 全链路（Python & TypeScript）**：能力发现、`coding` Workspace 创建、`exec_in_workspace`、有状态 Python 代码解释器、幂等 `ensure_capability`、一键 `auto_attach` Grant 与即时吊销（断开活跃 WebSocket/HTTP 流）、检查点快照与 `409 Conflict` 旧代际乐观锁保护。

## 完整文档

- [可组合能力层指南（简体中文）](../../docs/composable-capabilities.zh-CN.md)
- [Composable Capability Layer Guide (English)](../../docs/composable-capabilities.md)
