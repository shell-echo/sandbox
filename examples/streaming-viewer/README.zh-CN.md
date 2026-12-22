# WebRTC 实时播放器与零转码 `.webm` 录屏演示

[English](README.md)

零第三方构建工具依赖的纯浏览器演示页，通过严格白名单回环服务（`serve.py`，仅暴露 `index.html` 与 `sdk/typescript/dist/*.js`，绝不暴露仓库根目录或 `.git`）直接引用 [`sdk/typescript/dist/index.js`](../../sdk/typescript/dist/index.js) 中的 `SandboxViewer`。

![零依赖 WebRTC 实时接管（SandboxViewer）](../../docs/assets/demos/webrtc-live-viewer.png)

## 演示内容

- **`SandboxViewer.fromGrant()` 自动分发**：根据 Product Gateway 或 Local Composable Live Authority 下发的连接授权，一键适配 `desktop`（`product-desktop.v1`）、`browser`（`product-browser-live.v1`）WebRTC 实时流或 `terminal`（`product-terminal.v1`）WebSocket 终端会话。
- **低延迟实时接管与坐标映射**：在 `access_mode: "control"` 下，直接在 `<video>` 画布上绑定鼠标移动/左右键点击/拖拽、带 `(x, y)` 坐标的滚轮、含修饰键的键盘输入以及 UTF-8/中文 `sendTextInput(...)`，按 `object-fit: contain` 精确映射协商视频坐标，并实时展示 `videoWidth×videoHeight`、`sourceWidth×sourceHeight`、`coordinateSpace` 与控制 RTT。
- **关键帧重同步与终端输入**：支持 WebRTC `requestResync()` 与 Terminal WebSocket 交互输入。
- **吊销与断链状态回调**：握手期 HTTP `403` 与终端 WebSocket `1008` 吊销会触发 `onRevoked`（`state="revoked"`）；WebRTC 会话中途对端断开会按 `state="disconnected"`（`reason="network"`）上报。
- **零转码 `.webm` 录屏回放**：通过 `SandboxViewer.attachRecording(videoEl, url)` 直接挂载录屏流。

## 本地运行

```bash
python3 examples/streaming-viewer/serve.py --port 18088
# 浏览器打开 http://127.0.0.1:18088/
```

> **Gateway Origin 前置要求**：本地开发使用 `[composable.live]` 时，将 `http://127.0.0.1:18088` 加入 `composable.live.allowed_origins` 即可直连本机回环端点（`http://127.0.0.1:8086/live/{desktop,browser}`、`ws://127.0.0.1:8086/live/terminal`）。生产 Product/Gateway WebRTC 接口（`browser_live` / `desktop_live`）的 `AllowedOrigins` 强制要求 **HTTPS** Origin；如需直连生产 Gateway，请将本页面与 Gateway 部署在同一个符合 `AllowedOrigins` 的 **同源 HTTPS 反向代理**下。

完整协议、坐标缩放与录屏说明请参阅 [`docs/streaming-and-recording.zh-CN.md`](../../docs/streaming-and-recording.zh-CN.md)。
