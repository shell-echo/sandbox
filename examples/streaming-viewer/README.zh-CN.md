# RFB / WebRTC 实时播放器与 `.webm` 录屏演示

[English](README.md)

面向沙箱桌面、浏览器、终端与零转码 `.webm` 录屏的独立实时播放器。
直接复用仓库内置的 `sdk/viewer/dist` 与 `sdk/typescript/dist`，无需安装依赖、构建或访问外网 CDN。

## 快速运行

```bash
python3 examples/streaming-viewer/serve.py --port 18088
# 若管理 API 端口不同，可加 --api-port 8080
# 在浏览器打开 http://127.0.0.1:18088/
```

![零依赖 WebRTC 实时接管（SandboxViewer）](../../docs/assets/demos/webrtc-live-viewer.png)

---

## 原生 RFB 模式（生产多并发推荐）

生产或多并发桌面观看优先选择 **Native RFB**：

1. 使用 [full 示例配置](../deerflow/sandbox-full.toml)启动 `sandbox serve`。
2. 打开 `http://127.0.0.1:18088/`，填入工作区 ID 与有权限的本地令牌。
3. 依次点击 **Watch via RFB** → **Take control** → **Return to view**。

本地回环转发机制：

- 仅向本机 API 转发两类操作：
  - `POST /composable/workspaces/{id}/slots/full/connections`（请求 `product-rfb.v1` 与 `view`）
  - `POST /composable/connections/{cid}/mode`（切换 `access_mode`）
- 服务端确认后才启用输入；返回观看时释放租约并复用同一 WebSocket，控制租约到期后重新申请即可。
- **安全边界**：本演示仅供可信本机使用；实际部署时由鉴权后端持有管理令牌并启用 TLS。

---

## WebRTC 视频轨模式

需要视频轨道时开启 `webrtc_enabled`：

- 在 `[composable.live]` 中将 `webrtc_max_fps` 设为 `5–30`（默认 `0` 表示上限 `30`）。
- 客户端未指定帧率时服务端默认 `15`，仍受该上限约束。
- VP8 直播编码使用双线程；旁路录屏独立沿用 `[composable.recording]` 的帧率与 `encoder_threads` 配置。

---

## 演示内容

- **`SandboxViewer.fromGrant()` 自动分发**：根据 Product Gateway 或 Local Composable Live Authority 下发的连接授权，一键适配 `desktop`（`product-desktop.v1`）、`browser`（`product-browser-live.v1`）WebRTC 实时流或 `terminal`（`product-terminal.v1`）WebSocket 终端会话。
- **低延迟接管与坐标映射**：在 `access_mode: "control"` 下，经 WebRTC DataChannel 绑定 `<video>`（`object-fit: contain`）键鼠点击/拖拽、带 `(x, y)` 的滚轮、修饰键与 UTF-8/中文 `sendTextInput(...)`，实时显示 `videoWidth×videoHeight`、`sourceWidth×sourceHeight`、`coordinateSpace` 与控制 RTT。
- **关键帧重同步与终端输入**：支持 WebRTC `requestResync()` 与 Terminal WebSocket 交互输入。
- **吊销与断链回调**：握手期 HTTP `403` 与终端 WebSocket `1008` 触发 `onRevoked`（`state="revoked"`）；WebRTC 中途断链上报 `state="disconnected"`（`reason="network"`）。
- **零转码 `.webm` 录屏回放**：通过 `SandboxViewer.attachRecording(videoEl, url)` 直接挂载播放。

---

## Gateway Origin 前置要求

- **本地开发（`[composable.live]`）**：将 `http://127.0.0.1:18088` 加入 `composable.live.allowed_origins` 即可连接本机回环端点（`http://127.0.0.1:8086/live/{desktop,browser}`、`ws://127.0.0.1:8086/live/terminal`）。
- **生产 Product/Gateway**：WebRTC 接口（`browser_live` / `desktop_live`）的 `AllowedOrigins` 强制要求 **HTTPS** Origin，请将页面与 Gateway 部署在符合 `AllowedOrigins` 的**同源 HTTPS 反向代理**下。

完整协议、坐标缩放与录屏说明请参阅 [`docs/streaming-and-recording.zh-CN.md`](../../docs/streaming-and-recording.zh-CN.md)。
