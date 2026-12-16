# 实时视频流与零转码录屏接入指南

[English](streaming-and-recording.md)

`sandbox` 提供生产级的实时画面流（基于 WebRTC 的 `DesktopLive` 与 `BrowserLive`）以及标准 `.webm` 录屏导出能力，整体围绕 **极低服务端 CPU/内存开销** 设计，方便外部平台（如 DeerFlow 或自研 Agent 控制台）开箱即用嵌入。

---

## 低负载架构设计要点

1. **全程零转码（直播与录屏导出均不编解码）**
   - **实时画面**：Gateway（`product/adapter/gateway/`）通过 Pion WebRTC v4 直接透传已编码的 **VP8 RTP** 视频轨道到浏览器原生 `<video>` 标签解码播放，服务端不做任何像素解码、画布渲染或 MJPEG 重编码。
   - **录屏导出**：`GET /web/recordings/{id}/video.webm` 内置纯 Go 流式封装器（`internal/recordingwebm`），将已落盘的加密 VP8 RTP 包（`video.rtp` / `media.rtp`）直接重组并封装（remux）为标准 EBML/Matroska `video/webm`，**不调用 `ffmpeg`、不做任何视频重编码**，CPU 开销接近内存拷贝级别。
2. **O(1) 流式内存与严格并发背压**
   - WebM Cluster 与 `SimpleBlock` 逐帧直接写入 HTTP 响应，内存中同一时刻仅保留单帧 VP8 缓冲（上限 `4 MiB`），不会把整段视频读进内存。
   - `productweb` 对 `.webm` 导出实施硬并发信号量保护（`Options.MaxConcurrentWebMExports`，默认 `4`，上限 `32`）；并发打满时立即返回 `503 Service Unavailable` + `Retry-After: 5`，避免导出洪峰拖垮实时控制面或 WebRTC 会话。
   - 全程感知 `context.Context` 取消（用户关掉页面即刻中止封装），并强制执行单次导出字节上限（`Options.MaxWebMExportBytes`，默认 `64 MiB`）。
3. **不可变缓存与 `304 Not Modified`**
   - 已定稿的录屏输出确定性 `ETag` 与 `Cache-Control: private, max-age=3600, immutable`；前端重复回放直接命中浏览器/代理缓存或返回 `304`，服务端零重复封装消耗。
4. **Gateway 侧旁路录制**
   - 录制发生在 Gateway 侧而非沙箱容器内部：不抢占 Agent 的 CPU/内存/PID 配额，即便沙箱容器 OOM 或崩溃，崩溃前的关键帧也已安全落盘或写入 S3。

---

## 1. 统一实时观看入口（`SandboxViewer.fromGrant`）

任意 Web 前端（如 DeerFlow UI 或自研 Agent 控制台）只需引入零依赖的 `@shell-echo/sandbox-sdk`（`sdk/typescript/`）。**前端无需自己判断当前任务是 Desktop、Browser 还是 Coding**：`SandboxViewer.fromGrant(grant, options)` 会根据 `grant.protocol_profile` 自动选择成本最低的传输通道：

| `grant.protocol_profile` | 沙箱形态 | 自动选择的通道 | 服务端开销 |
| :--- | :--- | :--- | :--- |
| `product-terminal.v1` | Coding / Shell | PTY WebSocket 文本流（不编视频，清晰可复制） | ~KB/s，近 0% CPU |
| `product-browser-live.v1` | 云浏览器 | 按需 WebRTC VP8 `<video>` | 零转码 |
| `product-desktop.v1` | 实时云桌面 | 按需 WebRTC VP8 `<video>`（+ 可选 Opus） | 零转码 |

1. 业务后端调用 Product API 创建会话（`POST /api/v1/workspaces/{id}/sessions`）并签发一次性短效连接票据（`POST /api/v1/workspaces/{id}/sessions/{sid}/connections`，纯旁观使用 `access_mode: "view"`，人工接管使用 `access_mode: "control"` 并附带 `ControlLease`）。
2. 通过反向代理/Ingress 将 Gateway 信令与 WebSocket 路径暴露在与前端**相同的 HTTPS 站点域名**下（与 `productweb` 自身边缘拓扑一致），并在 Gateway 的 `AllowedOrigins` 中登记该 Origin，从而无需额外 CORS 预检。
3. 前端直接把后端返回的 `grant` 交给 `SandboxViewer.fromGrant`：

```ts
import { SandboxViewer } from "@shell-echo/sandbox-sdk";

const videoEl = document.querySelector<HTMLVideoElement>("#sandbox-screen")!;
const termEl = document.querySelector<HTMLPreElement>("#sandbox-terminal")!;

const viewer = SandboxViewer.fromGrant(grant, {
  videoElement: videoEl,      // Desktop / Browser 模式自动挂载实时视频
  terminalElement: termEl,    // Coding 模式自动渲染终端文本（接 xterm.js 可改用 onTerminalData）
  // onTerminalData: (text) => xterm.write(text),
  onStateChange: (state, detail) => {
    console.log("viewer state:", state, detail);
  },
  onRevoked: (reason) => {
    // 401/403 拒绝或会话期内实时吊销时立即触发
    console.warn("session revoked:", reason);
  },
});

const session = await viewer.connect();
console.log("connected:", session.mode, session.connectionId, session.accessMode);

// 页面卸载时释放 WebRTC / WebSocket 连接：
// viewer.disconnect();
```

当 `viewer.mode` 为 `"desktop"` 或 `"browser"` 且 `accessMode` 为 `"control"` 时，`SandboxViewer` 会自动建立有序控制 DataChannel（`product-desktop-control.v1` 或 `product-browser-control.v1`），可通过 `viewer.sendControlAction(...)` 发送受控键鼠动作，或调用 `viewer.requestResync()` 请求刷新关键帧；当 `viewer.mode` 为 `"terminal"` 时，可通过 `viewer.sendTerminalInput(...)` 发送终端输入。

---

## 2. 播放与保存任务录屏（`.webm`）

当会话开启 `recording_policy: "required"` 时，Gateway 会自动完成 KMS 加密分段存储（S3 或本地加密存储）。

录制完成后，已登录的 Web BFF 客户端可直接将录屏作为标准 `video/webm` 挂入 `<video>` 播放或下载保存：

```html
<video id="task-replay" controls playsinline></video>
```

```ts
import { SandboxViewer } from "@shell-echo/sandbox-sdk";

const replayEl = document.querySelector<HTMLVideoElement>("#task-replay")!;
SandboxViewer.attachRecording(replayEl, `/web/recordings/${recordingId}/video.webm`);
```

### Web BFF 录制相关端点（`productweb`）

| 方法与路径 | 用途 |
| :--- | :--- |
| `POST /web/recordings/workspaces/{id}/start` | 为活跃会话开启带授权凭据的录制。 |
| `POST /web/recordings/{id}/finalize` | 结束并封存录制，计算内容摘要。 |
| `GET /web/recordings/{id}/video.webm` | 流式零转码导出标准 VP8 WebM 视频（`video/webm`、支持 `ETag`/`304` 与并发限流）。 |
| `GET /web/recordings/{id}/replay` | 获取原始 base64 审计/事件分段（协议级回放）。 |

---

## 本地验证命令

```bash
# 纯 Go VP8 RTP -> WebM 封装器单元测试
go test -race -v -count=1 ./internal/recordingwebm

# Product Web BFF 的 video.webm 导出、ETag 304 与并发背压测试
go test -race -v -count=1 ./productweb

# 零依赖 TypeScript SDK 与 SandboxViewer 单元测试（Node 22.6+ / 24）
node --test sdk/typescript/tests/sdk.test.mjs
```
