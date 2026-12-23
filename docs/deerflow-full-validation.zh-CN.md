# DeerFlow 2.3 与 full 槽位验收

2026-12-23 在 macOS arm64、Docker Desktop 29.9.2 上验证实时画面与多轮复用。在独立 Ubuntu 24.04 arm64 虚拟机内运行同内核 Docker Engine 和控制面，验证 Linux UDS Web 槽位。使用官方仓库的 `deerflow-harness 2.3.0-dev`、Python 3.12.16 和真实线程目录，直接调用 Provider。没有发起模型对话。示例配置通过该版本的 SandboxConfig 和 PromptOverlay 校验。

## 结果

| 指标 | 原版 | 本次 |
| --- | ---: | ---: |
| full 解压大小 | 2,460,430,025 B（2.29 GiB） | 3,091,314,610 B（2.88 GiB） |
| Docker Desktop 首轮 acquire 样本 | 1,838 ms | 1,915 ms |
| Docker Desktop 第二轮 acquire | 1,661 ms（重建） | 21 ms（复用） |
| 导入数据包前空闲内存 | 235.5 MiB | 235.3 MiB |
| 原生 RFB 观看 CPU | 0.20% | 0.18% |
| WebRTC 桌面 30 fps 观看 CPU | 201.69% | 27.65% |
| WebRTC 桌面 30 fps 内存 | 450.2 MiB | 339.1 MiB |

镜像用 Docker inspect 的 Size 除以 2³⁰，原版的 2.46 GB 是十进制大小。首轮为缓存镜像创建工作区、受控出口和 bootstrap 的耗时。表中冷启是单次样本，受机器负载影响明显。原版第二次冷启另一次为 2,988 ms。本次五次无新增上传的热命中为 21.24、18.34、16.74、18.18、16.07 ms，中位数 18.18 ms。启用代次校验后的复测为 37.03、24.74、24.05、24.09、25.59 ms，中位数 24.74 ms。新增一个小 CSV 时为 94 ms。并行运行全量竞态测试期间也观察到 103 ms 的热命中，不能将 50 或 100 ms 当作高负载下的上界。

观看测试使用 1920×1080 的静态 Chromium 桌面、单个本机 Chrome 客户端、2 核与 2 GiB 容器上限。每种状态稳定后采集三次 `docker stats --no-stream`，取 full 容器中位数，100% 代表一个逻辑核，不含网关和观看端。WebRTC 请求 1280×720，30 fps 对照组保留默认上限。另配置 15 fps 上限，客户端请求 30 fps，4 秒实测播放 15 fps。导入数据包后空闲内存约 282.5 MiB。静态桌面结果不覆盖视频播放和密集滚动。

## 操作与断言

1. 按[接入指南](deerflow-integration.zh-CN.md)构建镜像和启动服务，使用 `full`、`public-web` 和 120 秒停泊。Docker inspect 确认只读根、丢弃全部能力和定制 seccomp。容器 UID 为 1000，CapEff 为零，X11 :99 可用，CDP 9222 返回 Chromium 版本。五个 Python 包均能导入，Matplotlib 在可写临时目录生成非空 PNG。
2. 同一用户和线程执行两轮 acquire、写入 outputs、release。每次 release 返回后立即读取对应宿主机文件。第二轮同时核验对象身份与容器临时目录标记。新增上传能读到，停泊时删除后再进入已不可见。删除线程后工作区列表为空。
3. 用[播放器](../examples/streaming-viewer/README.zh-CN.md)验证浅色、深色、无效令牌失败、重新进入、RFB 观看与控制往返、WebRTC 播放。通过 CDP 打开本地测试页面，按键交替切换黑白底色，浏览器逐帧读取 RFB 画布中心颜色。五次输入到画面变化的中位数为 28.8 ms，并行旁路录屏时为 32.2 ms。两者不包含真实跨网延迟。
4. 开启独立录屏，设为 1280×720、15 fps、单编码线程。RFB 与录屏并行时 CPU 中位数 17.42%，内存 346.6 MiB。发起 finalize 后轮询至 ready，约 0.49 秒，playable 和 complete 均为真，字节范围请求返回 206。Docker 录屏集成测试另验证开头、中段、尾部 seek 解码和崩溃恢复。低于 10% 的目标适用于本次单独观看 RFB。
5. Linux 初始仅运行 full 及出口。分别按需挂载 vscode、jupyter，双向检查同一工作目录的文件。签发并兑换一次性 Grant 返回 303，携带 Cookie 访问返回 302，撤销后同一 Cookie 返回 401。逐一 detach 后对应容器消失。再同时挂载两者，把服务端空闲 TTL 临时缩短到 30 秒，约 34 秒后两槽消失，full 热命中约 35 ms。关闭后虚拟机内容器数为零。正式示例保留 600 秒 TTL。
