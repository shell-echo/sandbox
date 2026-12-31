# 客户端 SDK（零第三方运行时依赖）

[English](README.md)

官方维护的零依赖客户端 SDK，用于将 AI Agent、Web 前端与自动化流程接入 `sandbox`。

## 快速测试

```bash
# Python SDK
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v

# TypeScript SDK
cd sdk/typescript && node --test tests/sdk.test.mjs
```

## 目录与包清单

| 路径 | 包名 | 运行环境 | 核心组件 |
| :--- | :--- | :--- | :--- |
| [`python/`](python/) | `sandbox-sdk`（`sandbox`） | Python 3.10+ 标准库 | `SandboxClient`、`SandboxSession`、`SandboxManager`、可选 `sandbox.deerflow:DeerFlowSandboxProvider` |
| [`typescript/`](typescript/) | `@shell-echo/sandbox-sdk` | TypeScript / ES2022 | `SandboxClient`、`SandboxViewer` |
| [`viewer/`](viewer/README.md) | `@shell-echo/sandbox-viewer` | Web Component（零 CDN） | `<sandbox-viewer>`（RFB、WebRTC 与 PTY 实时流） |

### 能力要点

- **Python（`sdk/python/`）**：覆盖 `/instances` 与 `/composable/*`（`ETag`/`If-Match`/`expected_generation`、Grant 签发/吊销）、有界命令执行、分块文件读写（覆盖写使用临时文件原子重命名）及 DeerFlow 适配器。
- **TypeScript（`sdk/typescript/`）**：覆盖 `/instances` 与带严格路径/信封校验的 `/composable/*`、WebRTC 实时桌面/浏览器播放、终端 WebSocket 客户端与零转码 `.webm` 录屏回放。

## 相关指南

- [5 分钟快速上手](../docs/quickstart.zh-CN.md)
- [可组合能力层指南](../docs/composable-capabilities.zh-CN.md)
- [实时视频流与零转码录屏接入指南](../docs/streaming-and-recording.zh-CN.md)
- [DeerFlow 沙箱接入指南](../docs/deerflow-integration.zh-CN.md)
