# 实时视频流与零转码录屏接入指南

[English](streaming-and-recording.md)

`sandbox` 提供实时画面流（基于 WebRTC 的 `DesktopLive` 与 `BrowserLive`）、轻量级 Coding 终端流（`product-terminal.v1`）以及零转码 `.webm` 录屏导出能力，整体围绕 **极低服务端 CPU/内存开销** 设计，方便外部平台（如 DeerFlow 或自研 Agent 控制台）开箱即用嵌入。

> [!IMPORTANT]
> **生产装配与能力就绪边界**
> - **已完成代码实现与竞态验证的模块**：Gateway 实时处理器（`product/adapter/gateway`）、加密 `RecordingService`（`product`）、纯 Go 流式封装器（`internal/recordingwebm`）、Web BFF 录屏路由（`productweb` `GET /web/recordings/{id}/video.webm`）及 `@shell-echo/sandbox-sdk`（`SandboxViewer`）。
> - **独立 CLI 入口边界**：当前独立运行的 `sandbox product serve` 生产入口在 `capabilities.recording = true` 时会刻意 fail-closed 拒绝启动（`cmd/product_serve.go` / `cmd/product_composition.go`），直到宿主应用或生产部署显式将录屏 Catalog、KMS/S3 加密内容存储、Redactor 与 Gateway Recorder 组合接入 `productweb.Options.Recordings`。
> - **播放器拖动说明**：Product 流式 `.webm` 输出采用未知长度的 EBML `Segment`/`Cluster`（VP8 `V_VP8`，不含预计算的 `Cues`/`Duration` 索引）；若业务强依赖任意进度条拖动，请在目标浏览器/播放器（Chromium、Firefox、Safari、VLC）实播验证，或使用第 4 节的 `[composable.recording]` Seekable WebM 方案。

## TL;DR 与快速导航

| 目标 | 跳转章节 |
| :--- | :--- |
| 理解零转码与有界 O(1) 内存流式架构 | [低负载架构设计要点](#低负载架构设计要点) |
| 前端一键接入实时画面与人工接管（`SandboxViewer`） | [1. 统一实时观看入口](#1-统一实时观看入口sandboxviewerfromgrant) |
| 播放或下载 Product 会话录屏（`.webm`） | [2. 播放与保存任务录屏](#2-播放与保存任务录屏webm) |
| 合规擦除录屏并了解 `.webm` 随机 Seek 边界 | [3. 公开录制擦除 API 与 WebM Seek 边界](#3-公开录制擦除-apidelete-apiv1recordingsrecording_id与-webm-seek-边界) |
| 在 Local Composable 中开启旁路录屏 + Seekable WebM | [4. Composable 槽位级旁路录屏](#4-composable-槽位级旁路连续录屏与-seekable-webm-导出composablerecording) |
| 运行封装器、Web BFF 与 TypeScript SDK 本地验证 | [5. 本地验证命令](#5-本地验证命令) |

---

## 低负载架构设计要点

```text
实时观看链路（全程零转码）
  沙箱容器（PTY / Xvfb :99 VP8 / CDP）─► Gateway（Pion WebRTC v4 / WS）─► 浏览器（<video> / 终端）
                                           │
                                           └─► 旁路采集（不占用容器配额）
                                                     ▼
零转码导出链路（O(1) 内存）                 加密 RTP 分段（KMS/S3 或本地存储）
                                                     │
  HTTP 200 video/webm ◄─ recordingwebm.StreamMuxer ◄─┘ RecordingService.StreamSegments
  （或 304 Not Modified） （单帧 <= 4 MiB，无 ffmpeg）   （128 行/页，单段 <= 64 KiB）
```

### 1. 全程零转码（直播与录屏导出均不编解码）

- **实时画面**：Gateway（`product/adapter/gateway/`）经 Pion WebRTC v4 直接透传已编码的 **VP8 RTP** 视频轨道到浏览器原生 `<video>` 解码播放，服务端零像素解码、零画布渲染、零 MJPEG 重编码。
- **录屏导出**：`GET /web/recordings/{id}/video.webm` 使用纯 Go 流式封装器（`internal/recordingwebm`）将已落盘的 VP8 RTP 包（`video.rtp` / `media.rtp`）直接重封装（remux）为标准 EBML/Matroska `video/webm`，**不调用 `ffmpeg`、不做任何视频重编码**。
- **帧完整性校验**：封装器严格校验帧内 RTP SSRC 与序列号连续性、RFC 6386 关键帧同步头并丢弃乱序迟到帧，防止损坏帧写入容器。

### 2. 端到端有界 O(1) 流式内存、严格并发背压与异常中止

- **逐段流式处理**：`productweb` 通过 `RecordingService.StreamSegments` 逐分段解密送入 `recordingwebm.StreamMuxer`。在 PostgreSQL 实现的 `RecordingStreamingCatalogStore` 下，元数据按 `128` 条/页分页拉取，内存中同一时刻仅保留单个分段（`<= 64 KiB`）与单帧 VP8 缓冲（`MaxFrameBytes = 4 MiB`）。
- **硬并发信号量**：`Options.MaxConcurrentWebMExports`（默认 `4`，上限 `32`）保护实时 API 与 WebRTC 会话；并发打满时立即 fail-closed 返回 `503 Service Unavailable` + `Retry-After: 5`。
- **流中错误显式中止**：全程感知 `context.Context` 取消与单次导出字节上限（`Options.MaxWebMExportBytes`，默认 `64 MiB`）；若已提交 HTTP `200` 响应头后发生错误，则递增 `WebMExportAbortedCount()` 并通过 `http.ErrAbortHandler` 中止传输，避免客户端误将截断流视为完整视频。

### 3. 元数据前置 `304 Not Modified` 与可再校验缓存

- **零解密缓存命中**：`handleRecordingWebM` 在读取存储前先执行 Actor 鉴权并调用 `InspectRecording`（`GetRecordingSummary`：单次 `SELECT` + `COUNT(*)`）计算 `ETag`；命中 `If-None-Match`（支持 RFC 9110 列表与 `W/` 弱校验器）时直接返回 `304 Not Modified`，实现**零 KMS 解密、零对象存储读取、零分段行加载**。
- **再校验响应头**：输出 `Cache-Control: private, no-cache, must-revalidate` 与 `Vary: Cookie`（绝不使用 `immutable`），确保每次回放都校验当前 BFF 会话与录屏属主，同时保留 `304` 带宽节省。
- **会话吊销提示**：上游 IdP 凭据被吊销时，需同步失效对应的 BFF 浏览器会话（默认 `8h` TTL）以使既有 Cookie 立即失效。

### 4. Gateway 侧旁路录制

- 录制运行在 Gateway 侧而非沙箱容器内，不抢占 Agent 的 CPU/内存/PID 配额；即便容器 OOM、崩溃或被吊销，此前关键帧也已安全持久化。

---

## 1. 统一实时观看入口（`SandboxViewer.fromGrant`）

任意 Web 前端（如 DeerFlow UI 或自研 Agent 控制台）只需引入零依赖的 `@shell-echo/sandbox-sdk`（`sdk/typescript/`）。**前端无需自行区分 Desktop、Browser 与 Coding**——`SandboxViewer.fromGrant(grant, options)` 会按 `grant.protocol_profile` 自动选择最轻量传输通道：

| `grant.protocol_profile` | 沙箱形态 | 自动选择的通道 | 服务端开销 |
| :--- | :--- | :--- | :--- |
| `product-terminal.v1` | Coding / Shell | PTY WebSocket 二进制帧（SDK 解码为 UTF-8 文本，无视频编码） | ~KB/s，近 0% CPU |
| `product-browser-live.v1` | 云浏览器 | 按需 WebRTC VP8 `<video>` | 零转码 |
| `product-desktop.v1` | 实时云桌面 | 按需 WebRTC VP8 `<video>`（+ 可选 Opus） | 零转码 |

### 三步集成流程

1. **业务后端签发 `ConnectionGrant`**：调用 Product API 创建会话（`POST /api/v1/workspaces/{id}/sessions`）并签发一次性短效票据（`POST /api/v1/sessions/{sid}/connections`）；纯旁观传 `access_mode: "view"`，人工接管传 `"control"` 并附带 `ControlLease`。
2. **与前端共享同源 HTTPS 入口**：经反向代理/Ingress 将 Gateway 信令与 WebSocket 暴露在与前端相同的 HTTPS Origin 下（与 `productweb` 边缘拓扑一致），并在 Gateway `AllowedOrigins` 中登记，消除 CORS 预检。
3. **浏览器调用 `SandboxViewer.fromGrant`**：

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

在 `"control"` 模式下：
- **`viewer.mode` 为 `"desktop"` 或 `"browser"`**：`SandboxViewer` 自动建立有序控制 DataChannel（`product-desktop-control.v1` 或 `product-browser-control.v1`），可调用 `viewer.sendControlAction(...)`、`viewer.sendTextInput(...)`（UTF-8 / 中文）或 `viewer.requestResync()`（请求关键帧刷新）。
- **`viewer.mode` 为 `"terminal"`**：调用 `viewer.sendTerminalInput(...)` 发送终端输入。

### 实时控制通道协议、坐标系与低延迟执行（Local Composable）

#### 双协议按执行面自动对齐

| 协议 Profile | 适用槽位 | 画面采集源 | 控制派发通道 |
| :--- | :--- | :--- | :--- |
| **`product-desktop.v1`** | `desktop`；启用 `FULL_ENABLE_X11=1` 的 `full` | `Xvfb :99` 经 `ffmpeg -f x11grab` → VP8 IVF | 单条持久化 `/usr/bin/xdotool -` stdin 管道（**零按事件 fork `docker exec`**）；断连、租约过期或 `ControlFence` 变更时经 stdin EOF 立即终止。 |
| **`product-browser-live.v1`** | `browser`；启用 `FULL_ENABLE_CDP=1` 的 `full` | 容器内持久化 CDP WS（`/usr/bin/socat STDIO TCP:127.0.0.1:9222`，零端口暴露）→ `Page.startScreencast` → VP8 IVF | 复用同一 CDP WS 直派 `Input.dispatchMouseEvent` / `Input.dispatchKeyEvent` / `Input.insertText`；`stream.resync` 触发 `Page.captureScreenshot`。 |

#### 统一控制动作集合（`ViewerControlAction`）

| 动作 `kind` | 支持事件与约束 |
| :--- | :--- |
| `pointer` | `move`、`down`、`up`、`click`、`double_click`；`button` 为 `0`（左）/ `1`（中）/ `2`（右）。 |
| `wheel` | `delta_x`、`delta_y`，支持可选 `(x, y)` 在滚动前先定位光标。 |
| `keyboard` | 标准 Web DOM `KeyboardEvent.key`（自动映射 `Enter -> Return`、`Backspace -> BackSpace`、`ArrowUp/Down/Left/Right`、`Escape`、`Tab`、`Space`、标点与 `Control+c` / `modifiers: ["Control", "Shift"]` 组合键）及原生 X11 keysym。 |
| `text` | `{ kind: "text", event: "insert_text", text: "你好，世界" }` — 强校验合法 UTF-8、`1..1024` 字节上限，拦截 NUL 与非法控制字符。 |

#### 统一坐标系与高分屏协商（`1920x1080` → `1280x720` 无偏移）

- 信令响应（`desktopSignalResponseDTO` / `browserSignalResponseDTO`）返回协商视频尺寸（`media.width x height` / `video.width x height`，按源比例对齐）、容器真实源分辨率（`source_width`、`source_height`）及默认 `coordinate_space: "video"`。
- 服务端按协商视频坐标空间校验入站 `(x, y)` 并**自动等比映射**到真实源视口像素（如 `1920x1080` 源协商为 `1280x720` 时，`(640, 360)` 精确映射到 `(960, 540)`）。
- 单次动作可显式传 `"coordinate_space": "source"` 直接输入源像素坐标；越界坐标一律 fail-closed 拒绝。

#### 可运行浏览器参考示例

详见 [`examples/streaming-viewer/`](../examples/streaming-viewer/README.zh-CN.md)（`python3 examples/streaming-viewer/serve.py --port 18088`）：零依赖完整演示 `SandboxViewer.fromGrant()`、`object-fit: contain` 坐标映射、键鼠/滚轮/中文 `sendTextInput()`、分辨率与 Control RTT 观测及 `.webm` 回放。

---

## 2. 播放与保存任务录屏（`.webm`）

当 Product 会话开启 `recording_policy: "required"` 时，Gateway 自动完成 KMS 加密分段存储（S3 或本地加密存储）。封存后，已登录的 Web BFF 客户端可直接播放或下载标准 `video/webm`：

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
| `GET /web/recordings/{id}/video.webm` | 流式零转码导出标准 VP8 WebM 视频（`video/webm`、`ETag`/`304` 与并发限流）。 |
| `GET /web/recordings/{id}/replay` | 获取原始 base64 审计/事件分段（协议级回放）。 |

---

## 3. 公开录制擦除 API（`DELETE /api/v1/recordings/{recording_id}`）与 WebM Seek 边界

### 幂等、带迟到写入 Fencing 的合规擦除（Product API）

- **端点与权限**：`DELETE /api/v1/recordings/{recording_id}` — 仅限 Owner 角色（Viewer/Controller 返回 `403`，跨租户或非属主返回 `404`）。`recording_type = "audit"` 的审计录制禁止用户主动删除（`403`）。

```text
1. PG 事务栅栏（BeginRecordingErasure）─► 2. 存储墓碑（0600 + 锁）─► 3. 清扫分片 ─► 4. PG 提交（state="deleted"）
```

1. **PostgreSQL 迟到写入栅栏**：`BeginRecordingErasure` 在事务内原子将任意未删除态（`recording`、`finalizing`、`available`、`failed`、`expired`）切换至 `expired`、`retention_expires_at <= now` 并写入 `security_audit` 事件；并发 `Append`/`Finalize`/`Replay`/`.webm` 导出立即被拒，中途崩溃由 `CleanupExpired` 自动续做。
2. **存储层 Tombstone 与清扫**：在加密存储（`local` / `kms`）中**先**持久化 0 字节 `0600` tombstone（`FenceRecording` + 按录制互斥锁），**再**清扫全部加密分片与未登记孤儿分片，保证重启后迟到 `PutSegment`/`ReadSegment` 仍被 fail-closed 拦截。
3. **最终状态提交**：存储清扫成功后删除 `recording_segments` 全部元数据行并提交 `state = "deleted"`、`size_bytes = 0`、`digest = NULL`，返回 `200 OK` 与权威 `Recording`。重复调用 100% 幂等；存储瞬时失败返回可重试 `503` 且保持 fencing 态。

### Workspace 级联对账与 `ON DELETE RESTRICT`

- 数据库外键（`workspaces ← recordings ← recording_segments`）刻意保持 `ON DELETE RESTRICT` 而非 `ON DELETE CASCADE`（SQL 级联无法擦除外部对象存储与 KMS 密钥）。
- 上游合规全树擦除（如 BP03R2）可通过 `GET /api/v1/workspaces/{workspace_id}/recordings`（或 `RecordingService.EraseWorkspaceRecordings`）枚举录制，逐一经 `DELETE /api/v1/recordings/{recording_id}` 擦除并核验零残留。Product Workspace 与 Local Composable Workspace 保持严格隔离。

### `.webm` 随机 Seek 边界（`Cues` 索引 vs HTTP `Range`）

| 能力模式 | 索引表（`Cues` + `Duration`） | HTTP `206 Range` | 适用场景 |
| :--- | :---: | :---: | :--- |
| **Product 流式导出**（`GET /web/recordings/{id}/video.webm`） | 否（未知长度 EBML `Segment`/`Cluster`） | 否（仅 `200` / `304`） | 连续播放、合规归档下载、`ETag`/`304` 缓存 |
| **Local Composable 录制**（`GET /composable/recordings/{id}/video`） | **是**（`SeekHead` + `Info.Duration` + `Cues`） | **是**（单段 `206`） | 任意进度条拖动与槽位级旁路连续录屏 |
| **事件对齐关键帧**（`GET /composable/workspaces/:id/slots/:slot/frame`） | 不适用（`webp`/`png`，`ETag`/`304`，零落盘） | 不适用 | 调用方事件时间线上的瞬时预览与跳转 |

> **为什么 Product 流式 `.webm` 不承诺任意拖动**：HTTP `Range` 与 WebM `Cues` 索引是两个独立前提，真正的 `currentTime` 随机定位需要稳定的索引化字节表示与范围服务。推荐由上游在关键事件节点经 `/frame`（`format=webp` + `ETag/304`）采集关键帧并随事件时间线存储，同时用 `.webm` 提供连续回放或归档导出。

---

## 4. Composable 槽位级旁路连续录屏与 Seekable WebM 导出（`[composable.recording]`）

与 Product 会话录制严格解耦，Local Composable（`sandbox serve`）支持按需开启针对 `desktop_display`（`desktop` 与启用 X11 的 `full` 槽）的槽位级旁路连续录屏：

- **独立于观看连接**：无人观看时持续采集，跨越前端刷新、断连与 RFB/WebRTC `view`/`control` 切换不中断。
- **已校验 Seekable VP8 WebM**：`finalize` 阶段由纯 Go `internal/recordingwebm.SeekableWriter` 封装并验证完整 `SeekHead`、`Info.Duration`、尾部 `Cues` 与可解码首帧 RFC 6386 VP8 关键帧。
- **有界内存 HTTP `206` 读取**：`GET` / `HEAD /composable/recordings/{id}/video` 支持单段 `206 Partial Content`、`Range`、`If-Range`、强 `ETag`、`416`、`Cache-Control: private, no-store` 与 `X-Content-Type-Options: nosniff`（严禁动态 gzip 与整文件读入内存）。

### 零依赖 SDK 方法清单

| SDK | 录制接口 |
| :--- | :--- |
| **Go**（`sdk/go`） | `StartSlotRecording`、`GetRecording`、`ListWorkspaceRecordings`、`SampleRecordingClock`、`FinalizeRecording`、`OpenRecordingVideo`（流式 `io.ReadCloser` + Range）、`DeleteRecording` |
| **Python**（`sdk/python`） | `start_slot_recording`、`get_recording`、`list_workspace_recordings`、`sample_recording_clock`、`finalize_recording`、`head_recording_video`、`download_recording_video(..., dest=file_obj)`（O(1) 内存）、`delete_recording` |
| **TypeScript**（`sdk/typescript`） | `startSlotRecording`、`getRecording`、`listWorkspaceRecordings`、`sampleRecordingClock`、`finalizeRecording`、`fetchRecordingVideo`（流式 `Response` + Range）、`deleteRecording` |

完整端点、短 TTL 导出缓冲定位与 `[composable.recording]` 配置参见 [Composable 能力层指南](composable-capabilities.zh-CN.md#槽位级旁路连续录屏与-seekable-webm-导出composablerecording)。

---

## 5. 本地验证命令

```bash
# 纯 Go VP8 RTP -> WebM 封装器单元测试
go test -race -v -count=1 ./internal/recordingwebm

# Product Web BFF 的 video.webm 导出、ETag 304 与并发背压测试
go test -race -v -count=1 ./productweb

# 零依赖 TypeScript SDK 严格类型检查与 SandboxViewer 单元测试（Node 22.6+ / 24）
npx -p typescript tsc -p sdk/typescript/tsconfig.json --noEmit
node --test sdk/typescript/tests/sdk.test.mjs
```
