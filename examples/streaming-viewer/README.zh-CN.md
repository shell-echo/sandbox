# RFB / WebRTC 实时播放器与零转码 `.webm` 录屏演示

[English](README.md)

生产或多并发桌面观看优先选择 **Native RFB**。页面复用仓库内置的 `sdk/viewer/dist` 和 `sdk/typescript/dist`，无需安装依赖、构建或访问 CDN。启动下方服务，若管理端口不同可加 `--api-port 8080`。使用 [full 示例配置](../deerflow/sandbox-full.toml)，输入工作区 ID 和有权限的本地令牌，依次点击 Watch via RFB、Take control、Return to view。

回环演示服务仅向本机 API 转发两类操作。先 POST `/composable/workspaces/{id}/slots/full/connections`，使用 `product-rfb.v1` 和 `view`，再 POST `/composable/connections/{cid}/mode` 切换 `access_mode`。服务端确认后才启用输入，返回观看时释放租约，全程复用同一 WebSocket。控制租约到期后需重新申请。演示仅供可信本机使用，部署时由鉴权后端持有管理令牌并使用 TLS。

需要视频轨道时启用 `webrtc_enabled`，可将 `[composable.live]` 的 `webrtc_max_fps` 设为 5–30，默认 0 表示上限 30。未请求帧率时服务默认 15，仍受上限约束。VP8 直播编码使用两线程。旁路录屏独立使用 `[composable.recording]` 的帧率和 `encoder_threads`。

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
