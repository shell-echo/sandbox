# Product Phase 6 接手续办与 DeepSeek Harness

更新于 2026-12-01。先读 [PROJECT_CONTEXT](../PROJECT_CONTEXT.md) 和
[STATUS 的 Phase 6 当前状态](../STATUS.md#phase-6-current-handoff)。
项目目前正式验收 5/15，从 Slice 6 step 2 继续。既有规则和顺序见
[交付计划](product-v1-phase-6-delivery-and-handoff.md)。

## 第一次接手

1. 打开实际的 `sandbox-runtime-phase6` checkout，核对分支
   `codex/product-v1-phase-6-hardening`、HEAD、工作区差异和上游。
   项目导航用的 `sandbox-runtime` checkout 可能在较老版本。
2. 把下面的本机证据目录配置为单独的只读输入。同一台机器上它是
   checkout 的兄弟目录 `sandbox-runtime-recovery-20261008`。
   其他机器从 Git 可以接到计划和状态，真实原件要通过用户认可的私人渠道取得。
   原件缺失时把对应验收记为待验证，并继续可独立推进的工作。
3. 先从 [Slice 6 阻塞表](product-v1-phase-6-delivery-and-handoff.md#minimal-blocker-and-action-table)
   选一个有真实完成条件的工作项。本机已有匹配的 amd64 镜像，Python、SSL
   和默认 CA 启动观察已通过。继续核对 sys 完整运行材料和实际准入条件。
   Control C2 可在自己的材料与授权齐备时独立推进。
4. 每次交付注明原始验收项、实际结果、证据定位和接下来可执行的动作。
   风险较高的变更找未参与设计或实现的复核者。Harness 缺少独立复核能力时，
   可以交给独立会话或人工按项目规则复核，其他可推进的工作照常继续。

## 私有证据入口

下列路径相对 `sandbox-runtime-recovery-20261008`。先读结果和复核记录，
原件仅在当前步骤需要时按记录核对。不要把私有证据上传到 Git，也不要将
凭据或未脱敏的 daemon、网络和进程输出发送给模型服务。

| 证据 | 私有路径 |
| --- | --- |
| C2 独立复核及全仓验证 | `slice6-control-base-integration-20261116-v1/`，包括 `STATIC-REVIEWS-v2.json`、`root-race-v3/RESULT-v1.json`、`vet-v2/RESULT-v1.json`。`root-race-v2/` 保留 600s 失败。 |
| 现有 Docker 操作方授权 | `slice6-control-base-integration-20261116-v1/DOCKER-OPERATOR-APPROVAL-v1.json` |
| OCI 原件与对应性 | `slice6-docker-cached-node-amd64-export-staging-20261118-v1/image.oci.tar` 和同目录 `ACTUAL-REVIEW-v1.json`。原件 SHA-256 为 `d159f5d13bdbdfb79d4ccddfc8263630595796c34de2ab287f3913506ab2c347`。 |
| 当前提交的真实 OCI 预检 | `slice6-oci-containerd-preflight-20261130T103000Z/` 的 `result/preflight-result.json` 和 `ACTUAL-REVIEW-v1.json`。此归档用于 amd64 sys。 |
| C2 同修订三份 ARM64 ELF | `slice6-c2-current-build-20261130-v1/` 的 `RESULT-v1.json`、`ACTUAL-REVIEW-v1.json` 和 `bin/`。候选 OCI 之前先补基座供应链证据。 |
| C2 基底发布记录、配方和漏洞报告 | 固定 3.23.5 基底有 5 条 High。历史 3.23.6 的三个镜像 blob 仍保存在 `vault-rebuild-inputs-20261013/base-scan/input.oci/`，用 11 月 30 日数据库复扫后还有 3 条 High。两份扫描分别在 `slice6-c2-fixed-base-trivy-20261130-v1/` 和 `slice6-c2-retained-alpine3236-scan-20261130-v1/`。3.23.8 官方 rootfs 原件已通过 SHA-256、分离签名诊断及 16 个 APK 的独立复核，五条原 High 所涉包均达到修复版本。实际 index、manifest、config 和 layer 核对通过，官方签名源与镜像层共有 514 路径逐项一致。新鲜 Trivy 扫描覆盖全部 16 APK，0 High/Critical/Unknown。独立复核通过，证据在 `slice6-c2-alpine3238-source-20261130-v1/` 和 `slice6-c2-alpine3238-scan-20261130-v1/`。已获本地替换授权并完成导入回读，原件提取记录见 `slice6-c2-alpine3238-docker-import-20261201-v1/`。12 月 1 日使用新鲜 DB 离线复扫覆盖全部 16 APK，0 Critical/High/Unknown，见 slice6-c2-alpine3238-rescan-20261201-v1/。限定新基底作用范围的修正已通过全仓 race 和 vet，见 slice6-c2-trust-arm64-validation-20261201-v2/。已授权的一次 C2 构建完成，原件和结果在 `slice6-c2-local-oci-build-inputs-20261201-v1/`。继承层和三个有效 ELF 比对通过。完整候选扫描有 12 条 High，对应 Go 1.26.8 标准库 4 个 CVE。原有预检拒绝 BuildKit 导出的无 platform 顶层描述符。新 buildkit-oci-export 格式已对同一原件验证全部 10 个 blob 和 4 层摘要，结果见 slice6-c2-buildkit-preflight-20261201-v2/。旧候选的失败原件保留。 |
| C2 当前 Go 1.26.10 候选 | `slice6-c2-go12610-build-20261201-v1/` 保留实际 OCI、完整预检、继承层、三个 ELF 和离线复扫回执。复扫覆盖 16 个 APK 和三个 Go 二进制，0 Critical/High/Unknown。工具链来源与全仓验证见 `slice6-c2-go12610-origin-20261201-v1/` 和 `slice6-c2-go12610-validation-20261201-v1/`。继续完成实际 Profile、源码对应性及 ImageSupply 和运行准入。 |
| Scanner x/sys 材料 | ZIP 准备件见 `slice6-c2-scanner-sys035-zip-preparation-20261130-v3/`。固定来宾实测见 `slice6-c2-scanner-sys035-runtime-inputs-20261201-v3/INDEPENDENT-READBACK-v2.json`。8 个文件、19 个导入来源和精确清理通过独立事后回读。启动早于独立入口复核回传，结果仅作为组件证据。继续补齐获取入口的运行时绑定和 NETTEST。 |
| 默认 CA/TLS 探针 | v7 已在当前干净 checkout 上完成，并通过独立 readback。证据在 `slice6-sys-guest-default-ca-20261130-v7/`。直接映射文件摘要、Rosetta、动态导入和实际 peer 获取仍待验证。 |
| Scanner 依赖传输的 Linux TLS 适配 | `slice6-sys-linux-tls-adapter-20261130-v2/` 的源码和 `ACTUAL-REVIEW-v1.json`，已通过 6 项检查和 52 个 transport/HTTP 模型及独立复核。默认 CA/context 已通过。Rosetta 主机原件和映射核验准备在 `slice6-sys-rosetta-correspondence-20261201-v1/`，23 项离线检查通过。现有外层仍绑定 macOS，目标来宾为 Linux amd64。来宾前置载荷已组合 Rosetta、默认 CA 和 OneScope 拒绝检查。存档回放模型为 64,724 字节，完整测试包超过现有 16 KiB 启动参数上限。见 `slice6-scanner-linux-nettest-runtime-preparation-20261201-v2/`。一次禁网来宾验证的 owner、worker 和清理入口已绑定，准备见 `slice6-scanner-linux-runtime-owner-preparation-20261201-v1/`。本次经批准并在启动前通过独立入口复核。Docker wait 返回响应头后读取超时，已停止并精确删除，同一 ID 返回 404。授权和失败身份已封存。先定位等待边界和来宾进度，再准备新的实测和完整 NETTEST。 |
| Python、SSL、CA 离线候选 | `slice6-cached-python-runtime-offline-staging-20261118-v1/RESULT-v1.json` 和同目录 `ACTUAL-REVIEW-v1.json` |
| 真实 Python/SSL/CA 启动及清理 | `slice6-existing-image-python-owner-readback-20261128T122201Z/` 的 `RESULT-v1.json`、`READBACK-v1.json` 和 `ACTUAL-REVIEW-v1.json`。一次性启动授权已消耗。 |
| 真实固定 guest TLS 1.2/完整验证链 | `slice6-fixed-guest-tls-20261129-v1/` 的 `RESULT-v1.json`、`READBACK-v1.json`、`ACTUAL-REVIEW-v1.json`。该次授权已消耗。 |
| 新本机非生产 Control 信任根与 ARM64 role | `slice6-control-local-root-20261129-v1/` 的 `ACTUAL-REVIEW-v1.json`、`BUILD-RESULT-v1.json`、`ELF-PIN-READBACK-v1.json`、`BUILD-ACTUAL-REVIEW-v1.json`。私钥仅保留在本机受限目录。 |
| 运行材料与 CA 目录离线对应性 | `slice6-python-offline-runtime-closure-20261129T093430Z/RESULT-v1.json` 和同目录 `ACTUAL-REVIEW-v1.json`。 |
| 当前 Docker forwarder 当时的签名核验 | `slice6-current-docker-publisher-receipt-20261127-v1/RECEIPT-v1.json` 和固定两条原始流。切换机器、进程或端点后需核对实际绑定。 |
| 历史探针和标签查询失败 | `slice6-cached-python-runtime-startup-20261127-v4/SEALED-OUTCOME-v1.json`、`slice6-current-node-tag-inspect-20261127-v1/OFFLINE-READBACK-v1.json` |
| 最近材料与失败历史 | `slice6-sys-python-materials-20261116-v2/PROGRESS-v1.md` |
| 上一 Git 交付回执 | `slice6-docker-material-checkpoint-20261127-v1/FINAL-CHECKPOINT.json` |

Control C2 已从实际构建提交使用空缓存重建，三件 ELF 逐字节匹配 OCI。
独立复核见 `slice6-c2-go12610-source-reopen-20261201-v1/`。后续用完整
Profile 和现有准入工具复用这些实际输入。

Scanner 获批的禁网观测已执行并完成独立复核，回执位于
`slice6-scanner-guest-progress-20261201-v1/`。来宾完成审计和默认 CA
上下文检查，随后在打开已解析映射的 Rosetta 文件时收到 `ENOENT`。
精确删除和同一 ID 的 404 已核对。先确定映射路径与来宾文件视图的关系，
然后完成完整 NETTEST 和固定模块获取。宿主已用原始文件校验逻辑通过
66 项，固定七文件夹具和测量结果见
`slice6-scanner-nettest-offline-assembly-20261201-v2/`。

## DeepSeek Harness 配置建议

截至 2026-11-28，官方推荐用 `deepseek-flash` 调用
DeepSeek-V4.1-Flash-1017，用 `deepseek-v4-pro` 调用 DeepSeek-V4-Pro-0813。
两者支持工具调用和 thinking，官方标注上下文为 1M。以下分工是本项目的建议，
模型切换与档位以用户和实际 Harness 配置为准。
[Models & Pricing](https://api-docs.deepseek.com/quick_start/pricing) ·
[Release Notes](https://api-docs.deepseek.com/updates/)

| 模式 | 建议用法 |
| --- | --- |
| **V4.1 Flash** | 默认处理明确、短反馈的工作，例如定位代码、对照文档、核验证据摘要、局部修复和定向测试。一次给一个验收点，以及需要阅读的入口、可写范围和完成条件。可用 `low` 处理机械任务，普通实现从 `high` 开始。 |
| **V4 Pro** | 优先用于跨包或跨进程推理、证据矛盾、权限和清理边界、真实验收设计、复杂根因分析。通常从 `high` 开始，只有在明确难点仍无法收敛时才考虑 `max`。独立复核者要另开上下文并从原始需求推导场景。 |

- **推荐主会话使用 Pro high。** 本项目当前需要跨模块整合和长期证据判断，
  主会话由 Pro 负责选择任务、关键设计、整合和最终验收。Flash high 负责边界
  明确的局部实现、代码调查和定向测试，机械工作可以用 Flash low。
  普通任务由主会话直接完成。如果重视成本，也可以用 Flash 作为默认主模型，
  到下面的升级条件再切换 Pro。
- **升级和独立复核。** 遇到涉及多个模块的关键设计、相互冲突的证据、
  无法解释的故障、资源归属不明或重大验收判断时，交给 Pro 处理。
  需要独立复核的任务优先用另一个 Pro high 会话，从原始需求推导预期，
  核对实际改动、正常及失败边界和证据。普通局部任务沿用项目原有复核要求。
  如果 Harness 无法切换模型或创建独立上下文，记录实际能力，按项目要求
  采用独立会话或人工复核。模型名以 Harness 真实调用为准。
- **委派具体工作。** 给 Flash 明确目标、原始规则、相关入口、唯一可写范围、
  完成条件和必要测试。接手者返回改动及证据位置，主会话负责最终集成。
  对单项有明确依据的工作完成后继续下一项，避免为每一步重复建计划和审查。
- **按阶段管理提交和 PR。** 形成可审查的阶段成果并完成当阶段所需验证后，
  只提交本阶段改动。按授权正常推送并读回目标分支 SHA。需要团队审查时先查已有
  PR，确认仓库、head 和 base，再更新对应 PR 或创建草稿。跟进当前提交对应的
  CI 和评审，修复有效问题后验证并更新同一 PR，交由人工审查和合并。

- **缩小输入范围。** 每次给当前 Slice/step、原始规则的路径、要改的文件、
  相关证据和要验证的预期。读状态入口和对应章节即可开始。长日志先在本地
  筛选，保留原始位置。跨会话用 STATUS、提交 SHA 和实际工具回执恢复。
- **先验证 Harness 工具往返和重连。** 可用一次只读 `git status --short`
  检查工具调用、结果回传和重连后的续办。Chat Completions 保留 assistant 的
  `tool_calls` 与对应 `tool_call_id`，thinking 工具轮按官方规则回传
  `reasoning_content`。Responses 使用原 `call_id` 绑定
  `function_call_output`，按该接口规则保留所需推理项，工具调用与结果之间
  不插入普通消息。恢复失败时先查命令或资源的真实状态，再从最后一个已确认
  的边界续办。写入命令的重复执行需要按项目规则重新判定。
  [Thinking Mode](https://api-docs.deepseek.com/guides/thinking_mode) ·
  [Tool Calls](https://api-docs.deepseek.com/guides/tool_calls)
- **将权限交给 Harness 执行。** 首轮以实际工作区和只读证据路径为限，对
  Docker 写入、Git 推送、部署和凭据访问设置明确范围。把操作批准保存在本地，
  任务中只携带必要的决定和证据位置。模型自报的能力、授权、测试通过或
  外部工具输出不能扩大操作范围。
- **按证据收尾。** 模型给出论断时附对应文件或命令结果。改动后先做定向
  检查，再在稳定候选上跑项目要求的整体验证。文档交接沿用仍适用的
  Go race/vet 证据。失败保留原身份、真实退出和清理状态。

## 可直接粘贴的续办 prompt

```text
接手 sandbox-runtime Product Phase 6，用中文持续完成 Slice 6–15。按项目定义的
实现、测试、独立复核和真实验收门禁交付。遇到单条路线阻塞时继续其他有依据的工作。

工作区与起点
- 在 /Users/echo/Projects/shell-echo/sandbox-runtime-phase6 工作。
  初始分支为 codex/product-v1-phase-6-hardening。先核对实际目录、HEAD、上游、
  工作区差异和已有 PR，保留用户改动。先读 AGENTS.md 和 docs/PROJECT_CONTEXT.md，
  再读 docs/STATUS.md 的 Phase 6 current handoff，以及当步适用的交付计划、ADR 和审计。
  修改行为前读 README.md、docs/architecture.md 和 docs/development.md。
- 私有证据在兄弟目录 sandbox-runtime-recovery-20261008，位置见
  docs/plan/product-v1-phase-6-deepseek-handoff.md。只读取当步需要的证据，
  凭据和原始私有日志留在本机。换机器或环境变化时复核受影响的绑定。

模型与分工
- Harness 主会话推荐 deepseek-v4-pro / high，负责关键设计、跨模块整合、复杂故障
  和最终验收。边界清楚且值得委派的局部实现、代码调查、定向测试用
  deepseek-flash / high，机械任务可用 low。遇到证据矛盾、关键跨进程问题、
  资源归属或清理不明、重大验收判断时用 Pro。max 留给明确难点。
- 委派时给目标、原始规则、相关文件、独占写入范围、验收和返回证据。
  需要独立复核时，按项目规则交给未参与设计或实现的适任复核者，推荐单独的
  Pro high 会话或人工。复核者从原始要求推导正常、边界和失败场景。
  无法按要求切换模型或取得独立复核时，如实报告并推进其他工作。

当前工作和验收
- 已知进度 5/15，Slice 6 step 1 已关闭，从 step 2 继续。本机已有匹配的 amd64
  镜像，2026-11-29 的一次性容器启动、Python/SSL/默认 CA 观察及精确清理
  已通过独立复核，随后 11 个镜像映射文件和 297 个 CA 目录条目的离线对应性
  也通过复核。固定 guest 的另一次独立复核验证了显式 TLS 1.2 最低版本、完整三证书验证链及错误主机名和未知根拒绝。继续完成运行依赖、默认 CA 真实验证和 sys 准入。C2 的新本机非生产信任根及同修订 ARM64 role、loader、probe 已通过独立复核。先补固定基座供应链，再生成新候选并比对三个有效可执行文件。具体以 STATUS 当前记录为准。
  历史失败保持封存。涉及新 Docker 操作时按既有授权范围执行。
- 从交付计划现行阻塞表选一个具备前置条件的工作项并实际推进。Control C2 固定
  基座供应链、Scanner 验证器材料可在各自条件齐备时独立推进。
- 保留材料准入、权限、真实执行、失败身份封存和精确清理门禁。真实 sys 使用
  capture 10s / worker 88s / owner 90s。失败身份不得重放，不擅自放宽预算。
  按 AGENTS.md 完成适用验证。已有证据按覆盖范围复用，组件、模拟和离线证据
  各自保留范围。Slice 6 用新的 run ID 和同一次完整拓扑的原始证据验证固定
  16 场景，正式接受并完成交接后，再按顺序做 Slice 7–15。保持定时任务关闭。

提交、推送和 PR
- 我授权你在此项目范围内提交可审查的阶段成果，正常推送到已确认的项目工作分支，
  并在需要团队审查时创建或更新对应 PR，跟进其 CI 和评审。只暂存本阶段文件，
  完成适用验证后主动提交。推送前确认远端、目标分支和远端变动，推送后读回
  远端分支，核对完整 SHA。
- 创建 PR 前查当前分支已有的 PR 和项目的目标分支约定，按仓库、head、base
  确认对应关系。已有对应 PR 就更新。需要提前审查而仍有明确缺口时用 Draft。
  描述写最终改动、验证、证据范围和待完成门禁。跟进当前 SHA 对应的 CI 和评审，
  修复有效问题后定向验证并更新同一个 PR。按授权回复评审意见。必需检查或评审
  仍未完成时标明真实状态。等待 CI 或人工评审期间继续可独立推进的工作。
- 保留用户工作和远端其他人的提交，禁止强制推送、绕过分支保护、代为合并、
  启用自动或定时合并。最终由人工审查并合并。报告提交 SHA、远端读回 SHA、
  PR 链接、检查和评审状态，以及尚需人工处理的事项。

续接与汇报
- Harness 按所用 API 保存工具调用与结果的对应 ID 和必要的 thinking 状态。
  重连或超时先查原工具句柄、仓库或资源的真实状态，再决定下一动作。对尚未确认
  结果的写入先做核对。同一阻塞两次实质尝试都未推进时，换诊断方法或报告缺口。
- 在既有 STATUS 和 PROJECT_CONTEXT 记录实质变化。每次回报已证实结果、
  改动、验证、证据位置、未验证项和下一项可执行动作。
```
