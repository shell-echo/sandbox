# WebRTC 实时播放器与零转码 `.webm` 录屏演示

[English](README.md)

零第三方构建工具依赖的纯浏览器演示页，通过严格白名单回环服务（`serve.py`，仅暴露 `index.html` 与 `sdk/typescript/dist/*.js`，绝不暴露仓库根目录或 `.git`）直接引用 [`sdk/typescript/dist/index.js`](../../sdk/typescript/dist/index.js) 中的 `SandboxViewer`。

## 演示内容

- **`SandboxViewer.fromGrant()` 自动分发**：根据 Product/Gateway 下发的连接授权，一键适配 `desktop`、`browser` WebRTC 实时流或 `terminal` WebSocket 终端会话。
- **控制通道与关键帧重同步**：支持 WebRTC `requestResync()` 与 Terminal WebSocket 交互输入（业务前端可进一步绑定鼠标/键盘事件调用 `viewer.sendControlAction(...)`）。
- **吊销与断链状态回调**：握手期 HTTP `403` 与终端 WebSocket `1008` 吊销会触发 `onRevoked`（`state="revoked"`）；WebRTC 会话中途对端断开会按 `state="disconnected"`（`reason="network"`）上报。
- **零转码 `.webm` 录屏回放**：通过 `SandboxViewer.attachRecording(videoEl, url)` 直接挂载录屏流。

## 本地运行

```bash
python3 examples/streaming-viewer/serve.py --port 18088
# 浏览器打开 http://127.0.0.1:18088/
```

> **Gateway Origin 前置要求**：本地 `http://127.0.0.1:18088` 仅用于本地预览界面与 `.webm` 录屏回放。生产 Product/Gateway WebRTC 接口（`browser_live` / `desktop_live`）的 `AllowedOrigins` 强制要求 **HTTPS** Origin；如需直连真实 Gateway，请将本页面与 Gateway 部署在同一个符合 `AllowedOrigins` 的 **同源 HTTPS 反向代理**下。

完整协议说明请参阅 [`docs/streaming-and-recording.zh-CN.md`](../../docs/streaming-and-recording.zh-CN.md)。
