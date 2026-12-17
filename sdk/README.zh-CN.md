# 客户端 SDK（零第三方运行时依赖）

[English](README.md)

本目录存放官方维护的零依赖客户端 SDK，用于将 AI Agent、Web 前端与自动化流程接入 `sandbox`。

## 目录结构

| 路径 | 包名 | 覆盖范围 |
| :--- | :--- | :--- |
| [`python/`](python/) | `sandbox-sdk`（`sandbox`） | 纯 Python 3.10+ 标准库实现：`SandboxClient`（覆盖 `/instances` 与带 `ETag`/`If-Match`/`expected_generation` 及 Grant 签发/吊销的 `/composable/*`）、`SandboxSession`（有界执行与分块文件读写，覆盖写采用临时文件原子重命名）、`SandboxManager`，以及可选的 `sandbox.deerflow:DeerFlowSandboxProvider`。 |
| [`typescript/`](typescript/) | `@shell-echo/sandbox-sdk` | 零运行时依赖 TypeScript / ES2022 SDK：`SandboxClient`（`/instances` 与严格路径/信封校验的 `/composable/*`）与 `SandboxViewer`（WebRTC 实时桌面/浏览器播放器、终端 WebSocket 客户端与零转码 `.webm` 录屏回放）。 |

## 快速运行测试

```bash
# Python SDK
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v

# TypeScript SDK
cd sdk/typescript && node --test tests/sdk.test.mjs
```

## 相关指南

- [5 分钟快速上手](../docs/quickstart.zh-CN.md)
- [可组合能力层指南](../docs/composable-capabilities.zh-CN.md)
- [实时视频流与零转码录屏接入指南](../docs/streaming-and-recording.zh-CN.md)
- [DeerFlow 沙箱接入指南](../docs/deerflow-integration.zh-CN.md)
