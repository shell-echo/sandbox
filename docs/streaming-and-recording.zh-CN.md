# 实时视频流与零转码录屏接入指南

[English](streaming-and-recording.md)

`sandbox` 提供实时画面流（基于 WebRTC 的 `DesktopLive` 与 `BrowserLive`）、轻量级 Coding 终端流（`product-terminal.v1`）以及零转码 `.webm` 录屏导出能力，整体围绕 **极低服务端 CPU/内存开销** 设计，方便外部平台（如 DeerFlow 或自研 Agent 控制台）开箱即用嵌入。

> [!IMPORTANT]
> **生产装配与能力就绪边界**：
> - **已完成代码实现与竞态验证的模块**：Gateway 实时处理器（`product/adapter/gateway`）、加密 `RecordingService`（`product`）、纯 Go 流式封装器（`internal/recordingwebm`）、Web BFF 录屏路由（`productweb` `GET /web/recordings/{id}/video.webm`）及 `@shell-echo/sandbox-sdk`（`SandboxViewer`）。
> - **独立 CLI 入口边界**：当前独立运行的 `sandbox product serve` 生产入口在 `capabilities.recording = true` 时会刻意 fail-closed 拒绝启动（`cmd/product_serve.go` / `cmd/product_composition.go`），直到宿主应用或生产部署显式将录屏 Catalog、KMS/S3 加密内容存储、Redactor 与 Gateway Recorder 组合接入 `productweb.Options.Recordings`。
> - **播放器拖动说明**：流式 `.webm` 输出采用未知长度的 EBML `Segment`/`Cluster`（VP8 `V_VP8`，不含预计算的 `Cues`/`Duration` 索引）；若业务强依赖任意进度条拖动，请在目标浏览器/播放器（Chromium、Firefox、Safari、VLC）上进行实播验证。

---

## 低负载架构设计要点

1. **全程零转码（直播与录屏导出均不编解码）**
   - **实时画面**：Gateway（`product/adapter/gateway/`）通过 Pion WebRTC v4 直接透传已编码的 **VP8 RTP** 视频轨道到浏览器原生 `<video>` 标签解码播放，服务端不做任何像素解码、画布渲染或 MJPEG 重编码。
   - **录屏导出**：`GET /web/recordings/{id}/video.webm` 内置纯 Go 流式封装器（`internal/recordingwebm`），将已落盘的加密 VP8 RTP 包（`video.rtp` / `media.rtp`）直接重组并封装（remux）为标准 EBML/Matroska `video/webm`，**不调用 `ffmpeg`、不做任何视频重编码**。封装器严格校验帧内 RTP SSRC 与序列号连续性、RFC 6386 关键帧同步头并丢弃乱序迟到帧，避免损坏帧写入容器。
2. **端到端有界 O(1) 流式内存、严格并发背压与异常中止**
   - `productweb` 通过 `RecordingService.StreamSegments` 逐分段解密并直接送入 `recordingwebm.StreamMuxer`；在 PostgreSQL 存储实现 `RecordingStreamingCatalogStore` 下，分段元数据也按固定页大小（每页 `128` 条）分页拉取，内存中同一时刻仅保留单个分段（`<= 64 KiB`）与单帧 VP8 缓冲（上限 `4 MiB`）。
   - `productweb` 对 `.webm` 导出实施硬并发信号量保护（`Options.MaxConcurrentWebMExports`，默认 `4`，上限 `32`）；并发打满时立即返回 `503 Service Unavailable` + `Retry-After: 5`，避免导出洪峰拖垮实时控制面或 WebRTC 会话。
   - 全程感知 `context.Context` 取消、强制执行单次导出字节上限（`Options.MaxWebMExportBytes`，默认 `64 MiB`），且在已提交 HTTP 200 后如遇流内错误会记录 `WebMExportAbortedCount()` 并显式中止 HTTP 传输（`http.ErrAbortHandler`），避免客户端将截断文件误判为完整视频。
3. **元数据前置 `304 Not Modified` 与支持再校验的缓存策略**
   - `handleRecordingWebM` 先执行 Actor 鉴权并仅读取录屏头与分段计数（`GetRecordingSummary` 单次 `SELECT` + `COUNT(*)`）计算 `ETag`，命中 `If-None-Match`（支持 RFC 9110 列表与 `W/` 弱校验器）时直接返回 `304 Not Modified`，**零 KMS 解密、零对象存储读取、零分段列表加载**。
   - 响应使用 `Cache-Control: private, no-cache, must-revalidate` 与 `Vary: Cookie`（不使用 `immutable`），确保每次回放都向服务端重新校验当前 BFF 会话与录屏属主，同时保留 `304` 带宽收益。注：若上游身份凭据被吊销，需同步失效对应的 BFF 浏览器会话（默认 8 小时 TTL）以使既有 Cookie 立即失效。
4. **Gateway 侧旁路录制**
   - 录制发生在 Gateway 侧而非沙箱容器内部：不抢占 Agent 的 CPU/内存/PID 配额，即便沙箱容器 OOM 或崩溃，崩溃前的关键帧也已安全落盘或写入 S3。

---

## 1. 统一实时观看入口（`SandboxViewer.fromGrant`）

任意 Web 前端（如 DeerFlow UI 或自研 Agent 控制台）只需引入零依赖的 `@shell-echo/sandbox-sdk`（`sdk/typescript/`）。**前端无需自己判断当前任务是 Desktop、Browser 还是 Coding**：`SandboxViewer.fromGrant(grant, options)` 会根据 `grant.protocol_profile` 自动选择成本最低的传输通道：

| `grant.protocol_profile` | 沙箱形态 | 自动选择的通道 | 服务端开销 |
| :--- | :--- | :--- | :--- |
| `product-terminal.v1` | Coding / Shell | PTY WebSocket 二进制帧（SDK 解码为 UTF-8 文本，无视频编码） | ~KB/s，近 0% CPU |
| `product-browser-live.v1` | 云浏览器 | 按需 WebRTC VP8 `<video>` | 零转码 |
| `product-desktop.v1` | 实时云桌面 | 按需 WebRTC VP8 `<video>`（+ 可选 Opus） | 零转码 |

1. 业务后端调用 Product API 创建会话（`POST /api/v1/workspaces/{id}/sessions`）并签发一次性短效连接票据（`POST /api/v1/sessions/{sid}/connections`，纯旁观使用 `access_mode: "view"`，人工接管使用 `access_mode: "control"` 并附带 `ControlLease`）。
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
  onStateChange: (state, detail, reason) => {
    console.log("viewer state:", state, detail, reason);
  },
  onRevoked: (reason) => {
    // 信令阶段 401/403 拒绝或 Terminal WebSocket 收到 1008/4401/4403 策略关闭码时触发。
    // 注：WebRTC 会话期内断连表现为 state="disconnected"（reason="network"），
    // 单次票据不可自动重连，重连或核验权限请向业务后端重新申请 ConnectionGrant。
    console.warn("session revoked:", reason);
  },
});

const session = await viewer.connect();
console.log("connected:", session.mode, session.connectionId, session.accessMode);

// 页面卸载时释放 WebRTC / WebSocket 连接：
// viewer.disconnect();
```

当 `viewer.mode` 为 `"desktop"` 或 `"browser"` 且 `accessMode` 为 `"control"` 时，`SandboxViewer` 会自动建立有序控制 DataChannel（`product-desktop-control.v1` 或 `product-browser-control.v1`），可通过 `viewer.sendControlAction(...)` / `viewer.sendTextInput(...)` 发送受控键鼠与 UTF-8/中文文本动作，或调用 `viewer.requestResync()` 请求刷新关键帧；当 `viewer.mode` 为 `"terminal"` 时，可通过 `viewer.sendTerminalInput(...)` 发送终端输入。

### 实时控制通道协议、坐标系与低延迟执行（Local Composable）

1. **双协议按执行面自动对齐**
   - `product-desktop.v1`（`desktop` 与启用 `FULL_ENABLE_X11=1` 的 `full` 槽）：画面来自 `Xvfb :99`（`ffmpeg -f x11grab` 实时编码 VP8 IVF）；控制通道在会话建立时启动单条持久化 `/usr/bin/xdotool -` 标准输入通道（**零按事件 fork `docker exec`**），在会话断开、租约到期或 `ControlFence` 变更时随 stdin EOF 立即终止。
   - `product-browser-live.v1`（`browser` 与启用 `FULL_ENABLE_CDP=1` 的 `full` 槽）：复用单条容器内持久化 CDP WebSocket（`/usr/bin/socat STDIO TCP:127.0.0.1:9222`，零端口暴露），通过 CDP `Page.startScreencast` 实时编码 VP8 IVF 画面，并将控制事件直接映射为原生 CDP `Input.dispatchMouseEvent`、`Input.dispatchKeyEvent` 与 `Input.insertText`（支持移动、悬停、点击、双击、拖拽、滚轮及中文/Unicode 文本输入），`stream.resync` 直接触发一次实时 `Page.captureScreenshot` 刷新。
2. **统一控制动作集合（`ViewerControlAction`）**
   - `pointer`：`event` 支持 `move`、`down`、`up`、`click`、`double_click`，`button` 为 `0`（左）/ `1`（中）/ `2`（右）。
   - `wheel`：支持 `delta_x` / `delta_y`，并支持可选 `(x, y)` 在滚轮前先定位光标。
   - `keyboard`：支持标准 Web DOM `KeyboardEvent.key`（自动映射 `Enter -> Return`、`Backspace -> BackSpace`、`ArrowUp/Down/Left/Right`、`Escape`、`Tab`、`Space`、标点符号及 `Control+c` / `modifiers: ["Control", "Shift"]` 组合快捷键）与原生 X11 keysym。
   - `text`：`{ kind: "text", event: "insert_text", text: "你好，世界" }`，强制校验合法 UTF-8 与 `1..1024` 字节上限、拦截 NUL 与非法控制字符。
3. **统一坐标系与高分屏协商（`1920x1080` -> `1280x720` 无偏移）**
   - 信令响应（`desktopSignalResponseDTO` / `browserSignalResponseDTO`）返回协商视频尺寸（`media.width x height` / `video.width x height`，按源画面宽高比等比对齐）、容器真实源分辨率（`source_width`、`source_height`）以及默认坐标空间 `coordinate_space: "video"`。
   - 服务端默认将入站 `(x, y)` 按协商视频坐标空间校验边界，并**自动等比映射**到容器真实源视口像素（例如源桌面/浏览器为 `1920x1080`、视频协商为 `1280x720` 时，视频中心 `(640, 360)` 自动精确映射到 `(960, 540)`）；若调用方希望直接传入源视口像素坐标，可在单次动作上显式指定 `"coordinate_space": "source"`，越界坐标一律 fail-closed 拒绝。
4. **可运行浏览器参考示例**
   - 详见 [`examples/streaming-viewer/`](../examples/streaming-viewer/README.zh-CN.md)（`python3 examples/streaming-viewer/serve.py --port 18088`）：零依赖完整演示 `SandboxViewer.fromGrant()`、`object-fit: contain` 精确坐标映射、键鼠/滚轮/中文 `sendTextInput()` 实时接管、协商/源分辨率与 Control RTT 观测及 `.webm` 录屏回放。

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
| `DELETE /web/recordings/{id}` | 幂等封禁并永久擦除录制（加密分片 + 分片元数据 + 目录 `deleted` 状态）。 |
| `GET /web/recordings/{id}/video.webm` | 流式零转码导出标准 VP8 WebM 视频（`video/webm`、支持 `ETag`/`304` 与并发限流）。 |
| `GET /web/recordings/{id}/replay` | 获取原始 base64 审计/事件分段（协议级回放）。 |

---

## 3. 公开录制擦除 API（`DELETE /api/v1/recordings/{recording_id}`）与 WebM Seek 边界

### 幂等、带迟到写入 Fencing 的合规擦除（Product API）

- **端点**：`DELETE /api/v1/recordings/{recording_id}`（仅限 Owner 角色；Viewer/Controller 返回 `403`，跨租户或非属主返回 `404`）。
- **两层迟到写入防护（Fencing）与幂等语义**：
  1. 在 PostgreSQL 事务内原子登记擦除意图（`BeginRecordingErasure`）：将任意未删除态（`recording` / `finalizing` / `available` / `failed` / `expired`，覆盖未封存录制）切换至 `expired`、`retention_expires_at <= now` 并写入 `security_audit` 审计事件；并发的 `Append`、`Finalize`、`Replay` 与 `.webm` 导出立即被拒绝，若中途进程崩溃也会由 `CleanupExpired` 自动续做。
  2. 在加密内容存储（`local` / `kms`）中**先**落盘持久化 0 字节 `0600` tombstone（`FenceRecording` + 按录制分片互斥锁），**再**彻底清扫该录制目录下的全部加密分片与未登记孤儿分片，确保重启后迟到 `PutSegment`/`ReadSegment` 仍被 fail-closed 拦截。
  3. 仅当存储层彻底清扫成功后，才在数据库内清理 `recording_segments` 全部元数据行并提交 `state = "deleted"`、`size_bytes = 0`、`digest = NULL`，同步返回 `200 OK` 与权威 `Recording`（`state: "deleted"`）；重复调用 100% 幂等；若存储瞬时失败返回可重试 `503` 且保持 fencing 态。
  4. `recording_type = "audit"` 的审计类录制受保护，拒绝普通用户主动删除（`403`）。
- **Workspace 级联对账与 `ON DELETE RESTRICT` 语义**：
  - 数据库外键（`workspaces ← recordings ← recording_segments`）刻意保持 `ON DELETE RESTRICT` 而非 `ON DELETE CASCADE`（数据库级联无法擦除外部对象存储与 KMS 密钥）。
  - 上游合规全树擦除（如 BP03R2）可通过 `GET /api/v1/workspaces/{workspace_id}/recordings` 枚举残留录制（或调用 `RecordingService.EraseWorkspaceRecordings`），逐一经 `DELETE /api/v1/recordings/{recording_id}` 擦除并核验零残留。Product Workspace 与 Local Composable Workspace 继续保持严格隔离。

### `.webm` 随机 Seek 边界（`Cues` 索引 vs HTTP `Range`）

- `GET /web/recordings/{id}/video.webm` 直接基于加密 RTP 分片动态封装未知长度的 EBML `Segment`/`Cluster`（`V_VP8`），**不包含预计算的 `Cues` 索引与 `Duration`**，且当前**不提供 `206 Partial Content` / HTTP `Range` 随机字节定位**。
- **当前承诺的能力**：可靠的连续播放、文件下载以及元数据前置的 `ETag` / `If-None-Match`（`304 Not Modified`）缓存。
- **当前不承诺的能力**：流式导出上的任意进度条随机拖动（`currentTime` seek）。HTTP `Range` 与 WebM `Cues` 属于两个独立前提，真正的随机定位需要稳定的导出字节表示、索引表与字节范围服务。
- **推荐的事件对齐回放方案**：由上游调用方在关键事件发生时通过 `GET /composable/workspaces/:id/slots/:slot/frame`（`format=webp` + `ETag/304`，Sandbox 侧零落盘）采集当前画面并随上游事件时间线持久化，用于事件对齐预览与跳转；`.webm` 则用于连续播放或合规归档导出。

---

## 4. Composable 槽位级旁路连续录屏与 Seekable WebM 导出（`[composable.recording]`）

与 Product 会话级录制严格解耦，Local Composable（`sandbox serve`）支持按需开启槽位级旁路连续录屏：无需任何观看连接即可直接从 `desktop_display`（`desktop` 与启用 X11 的 `full` 槽）持续采集，在 `finalize` 阶段通过纯 Go `internal/recordingwebm.SeekableWriter` 封装并校验包含完整 **`SeekHead`、`Info.Duration` 与尾部 `Cues` 索引**（首帧为可解码 RFC 6386 VP8 关键帧）的 Seekable WebM 成品，并提供有界内存流式 **`206 Partial Content`** 单段 Range 读取（`GET`/`HEAD /composable/recordings/{id}/video`，支持 `Range`、`If-Range`、强 `ETag`、`416`、`Cache-Control: private, no-store`、`X-Content-Type-Options: nosniff`，严禁动态 gzip 与整文件读入内存）。

- **零依赖 SDK 对接**：
  - **Go（`sdk/go`）**：`StartSlotRecording`、`GetRecording`、`ListWorkspaceRecordings`、`SampleRecordingClock`、`FinalizeRecording`、`OpenRecordingVideo`（流式 `io.ReadCloser` + Range）、`DeleteRecording`。
  - **Python（`sdk/python`）**：`start_slot_recording`、`get_recording`、`list_workspace_recordings`、`sample_recording_clock`、`finalize_recording`、`head_recording_video`、`download_recording_video(..., dest=file_obj)`（O(1) 内存流式落盘）、`delete_recording`。
  - **TypeScript（`sdk/typescript`）**：`startSlotRecording`、`getRecording`、`listWorkspaceRecordings`、`sampleRecordingClock`、`finalizeRecording`、`fetchRecordingVideo`（流式 `Response` + Range）、`deleteRecording`。
- 完整端点、短 TTL 导出缓冲定位与 `[composable.recording]` 配置项参见 [Composable 能力层指南](composable-capabilities.zh-CN.md#槽位级旁路连续录屏与-seekable-webm-导出composablerecording)。

---

## 本地验证命令

```bash
# 纯 Go VP8 RTP -> WebM 封装器单元测试
go test -race -v -count=1 ./internal/recordingwebm

# Product Web BFF 的 video.webm 导出、ETag 304 与并发背压测试
go test -race -v -count=1 ./productweb

# 零依赖 TypeScript SDK 严格类型检查与 SandboxViewer 单元测试（Node 22.6+ / 24）
npx -p typescript tsc -p sdk/typescript/tsconfig.json --noEmit
node --test sdk/typescript/tests/sdk.test.mjs
```
