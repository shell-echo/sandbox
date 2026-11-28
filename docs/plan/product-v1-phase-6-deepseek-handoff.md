# Product Phase 6 接手续办与 DeepSeek Harness

更新于 2026-11-28。先读 [PROJECT_CONTEXT](../PROJECT_CONTEXT.md) 和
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
   选一个有真实完成条件的工作项。现成 OCI 可以支持恢复方案审查。
   Control C2 也可在自己的材料与授权齐备时独立推进。旧的镜像索引和两个标签
   已有 404 证据，仅在现场出现足以改变判断的新信息时再查询。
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
| Python、SSL、CA 离线候选 | `slice6-cached-python-runtime-offline-staging-20261118-v1/RESULT-v1.json` 和同目录 `ACTUAL-REVIEW-v1.json` |
| 当前 Docker forwarder 当时的签名核验 | `slice6-current-docker-publisher-receipt-20261127-v1/RECEIPT-v1.json` 和固定两条原始流。切换机器、进程或端点后需核对实际绑定。 |
| 真实探针和标签查询失败 | `slice6-cached-python-runtime-startup-20261127-v4/SEALED-OUTCOME-v1.json`、`slice6-current-node-tag-inspect-20261127-v1/OFFLINE-READBACK-v1.json` |
| 最近材料与失败历史 | `slice6-sys-python-materials-20261116-v2/PROGRESS-v1.md` |
| 上一 Git 交付回执 | `slice6-docker-material-checkpoint-20261127-v1/FINAL-CHECKPOINT.json` |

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
接手 sandbox-runtime Product Phase 6，完成 Slice 6–15。请用中文工作。
推荐 Harness 主会话配置 deepseek-v4-pro / high，负责关键设计、跨模块整合、取舍和最终验收。
将明确的局部实现、代码调查及定向测试交给 deepseek-flash / high，机械任务用 low。
出现在已有调查后仍无法解释的故障、证据矛盾、关键跨模块设计或重大验收判断时，
由 Pro 处理。仅在明确难点需要额外推理时使用 max。项目要求的独立复核使用另一
Pro high 上下文或适任人工，复核者从原始要求出发，核对实际行为与必要证据。
普通局部任务直接完成。以 Harness 实际支持的模型、档位和独立会话能力为准，
无法切换时如实报告，继续已有授权且不依赖该复核的工作。
使用 sandbox-runtime-phase6 checkout，分支 codex/product-v1-phase-6-hardening。
先核对 HEAD、工作区差异和上游，读 AGENTS.md、docs/PROJECT_CONTEXT.md，
然后读 docs/STATUS.md 的 Phase 6 current handoff 和当前工作所需的 ADR、交付计划及审计。
私有证据通常位于 checkout 的兄弟目录 sandbox-runtime-recovery-20261008，
定位见 docs/plan/product-v1-phase-6-deepseek-handoff.md。

正式进度 5/15，Slice 6 step 1 已关闭，从 step 2 继续。先选一个能实质推进的原始工作项，
写清它的完成条件并实际推进。当前 Docker 镜像索引和两个已知标签查询均返回 404，
真实探针停在创建容器之前，失败身份已封存。完整 OCI 和离线 Python/CA 证据仍可复用。
准备镜像恢复方案时要明确目标存储、摘要与平台、空间和冲突、部分写入和精确清理。
共享镜像导入或启用新运行环境前，需要相应范围的操作方决定。与此同时，按现有阻塞表
继续独立可行的 C2 固定基座供应链或 Scanner 验证器材料工作，保留正式准入门禁。

沿用项目验收、超时、失败封存和精确清理要求。真实 sys 保持 capture10/worker88/owner90。
高风险变更与正式实际结果请按项目规则做独立复核。旧失败不重放，不提高超时，
不把组件、模拟或离线证据当成真实运行验收。用新 run ID 和同次完整拓扑原始证据
完成固定 16 场景，正式接受后交付 Slice 6 checkpoint，再按顺序完成 Slice 7–15。
保持定时任务关闭。按当前明确授权提交和普通推送阶段成果，推送后核对精确远端 SHA，
不 force push、不代合并。保留用户改动，私有证据和凭据留在本机。

每次更新说明已证实的结果、改动及测试、未验证项、当前阻塞、下一项可执行动作，
并附文件或实际命令回执。更新已有 STATUS 和 PROJECT_CONTEXT 入口，避免重复调查
没有发生变化的证据。同一阻塞的两次实质尝试都没有推进时，改诊断方法或报告具体缺口。
某条路线缺少外部输入时继续其他有依据的工作。
工具调用中断后先核对原工具句柄、工作区和操作结果，依据实际状态续办。
Harness 需按所用 API 格式保留匹配的工具调用 ID 及必要的 thinking 状态。
委派时指定目标、相关输入、写入归属、验收和返回证据，主会话负责整合。
```
