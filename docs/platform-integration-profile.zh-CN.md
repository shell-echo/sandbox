# Provider 集成指南

[English](platform-integration-profile.md) | 简体中文

本文档为外部控制面或集成适配层对接 `sandbox` Provider API 的非规范性指南。
调用方需主动适配本仓库拥有的 MIT Provider 契约；本仓库不内置面向特定消费者的私有适配层。

> [!IMPORTANT]
> **契约权威性**：本文档不是第二份契约。请先阅读规范性文档 [`Sandbox Provider Calling Standard`](../contract/specification/provider-calling-standard-v1.md)。
> 调用规范、OpenAPI、JSON Schemas、语义规则、夹具、一致性测试套件与契约锁的优先级均高于本文档摘要。

## 快速校验

对接前先验证契约锁并运行仓库级检查：

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
go run ./cmd/verify-contract -source-root .
```

运行带干净 VCS 构建信息的 71 用例本地一致性 Runner（必须先用 `-buildvcs=true` 编译二进制，请勿直接用 `go run` 执行 `./cmd/run-conformance`，后者不会嵌入所需的 VCS 构建信息）：

```bash
runner_dir="$(mktemp -d)"
go build -buildvcs=true -o "$runner_dir/run-conformance" ./cmd/run-conformance
"$runner_dir/run-conformance" -source-root . -race -shuffle
```

---

## 权威依据与契约身份

请联合使用以下契约文件：

| 输入文件 | 职责 |
| :--- | :--- |
| [`contract/specification/provider-calling-standard-v1.md`](../contract/specification/provider-calling-standard-v1.md) | 规范性调用顺序、权责边界与一致性义务 |
| [`contract/openapi/sandbox-provider-v1.yaml`](../contract/openapi/sandbox-provider-v1.yaml) | Provider HTTP 接口面（终端与浏览器交接句柄单独投影） |
| [`contract/schemas/`](../contract/schemas/) | 封闭式请求、响应、操作与证据结构定义 |
| [`contract/semantic-rules/provider-v1.json`](../contract/semantic-rules/provider-v1.json) | 跨字段、所有权、准入与生命周期语义规则 |
| [`contract/fixtures/`](../contract/fixtures/) | 标准正例与负例夹具 |
| [`contract/conformance/provider-v1/suite.json`](../contract/conformance/provider-v1/suite.json) | 锁定的 Provider 一致性测试套件 |
| [`compatibility/sandbox/contract.lock.json`](../compatibility/sandbox/contract.lock.json) | 权威契约版本、目录树、清单与套件摘要锁 |
| [`docs/architecture.zh-CN.md`](architecture.zh-CN.md) | 权责边界与系统架构 |

请直接从 [`compatibility/sandbox/contract.lock.json`](../compatibility/sandbox/contract.lock.json) 读取锁定的契约命名空间、版本、修订号与 SHA-256 摘要，并用 `go run ./cmd/verify-contract` 校验。
外部集成必须锁定该契约锁身份、所选 Provider 修订版本及依赖的运行时形态；单次仓库提交或本地测试通过不能替代契约锁。

### 监听器级本地调用方信任域（ADR 0038）

当前实现将一个受保护的 Provider 监听器绑定到**单一**调用方信任域。启用监听器必须提供以下全部本地启动配置：

- 唯一且精确的 issuer（无默认值、别名、回退或规范化）
- 唯一的 Provider 实例 audience 与不可变的本地声明 Provider revision
- 该 issuer 对应的已准入 mTLS URI SAN 身份列表
- `1..32` 把具有唯一 `kid` 的公钥验签密钥

运行约束：

- Provider 在服务流量前冻结上述配置，绝不依据请求中的 `iss`、`aud`、`provider_revision_id`、`kid`、`sub` 或 Admission Context 动态选择信任域。
- 签名令牌与 Admission Context 必须各自独立匹配 Provider 本地 audience 与 revision。
- 不支持远程 JWKS 自动拉取，也不支持单监听器混用多个 issuer；多信任域场景需部署独立监听器。

密钥轮换采用显式重叠窗口加重启流程：

1. 同时部署新旧 `kid` 公钥（总数不超过 32 把）。
2. 重启 Provider 监听器冻结重叠密钥集。
3. 切换调用方使用新私钥签名并等待 `300` 秒。
4. 移除旧公钥并再次重启监听器。

---

## 权责边界

Provider 只负责本地执行与证据沉淀；调用方（控制面/业务平台）是业务状态与终端用户权限的唯一权威。

| 关注点 | Provider 负责 | 调用方（Caller）负责 |
| :--- | :--- | :--- |
| 能力发现 | 不可变能力快照与限额声明 | 选择兼容的 Provider 版本与形态 |
| 沙箱执行 | Provider 本地沙箱状态、租约、运行时资源、操作记录与有界证据 | 工单/运行态业务真相与期望状态策略 |
| 授权准入 | 对调用方上下文执行受保护准入校验 | 终端用户身份、租户策略、用户鉴权与网关策略 |
| 操作语义 | 操作受理、幂等、尝试次数、围栏校验、取消意图与对账 | 聚合操作台账与产品级状态机流转 |
| 终端访问 | 不透明的短期交接句柄与私有解析器 | 公网网关、授权签发、吊销策略与审计落盘 |
| 浏览器访问 | 不透明的浏览器交接句柄、私有解析器、运行时资源与受限出口绑定 | 公网网关、终端用户授权、吊销、滥用防护与审计策略 |
| 产物与用量 | 本地暂存与关联到操作的执行证据 | 产物公开发布、元数据、计费核算与保留策略 |
| 密钥与端点 | 稳定 API 不暴露后端 ID、宿主机路径、守护进程细节或原始端点 | 公网端点与凭据生命周期管理 |

本地 `/instances` 管理 API 仅用于本服务实现与单机开发，不是 Provider API 的替代品，其 DTO 严禁混入 Provider 协议面。

---

## Provider 路由族

精确的请求与响应字段由 OpenAPI 与 JSON Schemas 定义，主要路由族如下：

| 方法与路由 | 用途 | 调用方预期 |
| :--- | :--- | :--- |
| `GET /v1/capabilities` | 读取不可变 Provider 能力快照 | 仅使用 mTLS；禁止携带请求体、查询参数或 Bearer Token |
| `POST /v1/sandboxes` | 受理异步沙箱创建 | 绑定到已准入上下文与幂等键 |
| `GET /v1/sandboxes/{sandbox_id}` | 读取 Provider 本地沙箱状态 | 按契约处理过渡态与未知结果 |
| `POST /v1/sandboxes/{sandbox_id}/exec` | 受理有界异步命令执行 | 保持 operation、attempt、generation 与 fencing 关联 |
| `POST /v1/sandboxes/{sandbox_id}/exec:cancel` | 受理执行取消意图 | 不应假定外部进程已同步终止 |
| `POST /v1/sandboxes/{sandbox_id}/runtime-sessions` | 受理终端会话打开请求 | 必须精确匹配已声明的终端/运行时形态 |
| `POST /v1/sandboxes/{sandbox_id}/browser-sessions` | 受理浏览器会话打开请求 | 必须精确匹配已声明的浏览器能力与运行时形态 |
| `GET /v1/operations/{operation_id}` | 读取操作投影状态 | 轮询或对账，不自行臆造平台状态 |
| `GET /v1/operations/{operation_id}/exec-result` | 读取命令执行结果投影 | 显式处理结果过期与未知状态 |
| `GET /v1/operations/{operation_id}/runtime-session` | 读取终端会话交接句柄 | 视为不透明且短期过期的凭证 |
| `GET /v1/operations/{operation_id}/browser-session` | 读取浏览器会话交接句柄 | 仅传递给调用方自有的浏览器网关 |
| `POST /v1/sandboxes/{sandbox_id}/artifacts:stage` | 受理本地产物暂存 | 保持返回引用私有；公开发布归属调用方 |
| `GET /v1/operations/{operation_id}/artifact-staging-evidence` | 读取产物暂存证据 | 与具体操作和沙箱尝试关联校验 |
| `GET /v1/operations/{operation_id}/usage-evidence` | 读取用量证据 | 仅作为 Provider 执行证据，不直接等同于账单 |

---

## 准入与操作规则

受保护的变更路由必须依次通过六层校验：

1. 已准入调用方身份的双向 TLS（mTLS）连接；
2. 针对监听器本地 issuer 与冻结验签密钥集的精确认证；
3. 针对本地 audience/revision、mTLS subject、Admission Context、操作与策略绑定的授权校验；
4. 契约定义的请求元数据与描述摘要校验；
5. 重放、幂等、attempt、generation、lease 与 fencing 校验；
6. 变更前严格的 Schema 与语义预检。

被受理的变更请求会返回异步 Provider Operation。
调用方必须持久化自身业务意图与 Provider Operation 的映射关系，按契约与平台策略执行受控重试，并对未知结果执行对账，避免无边界重复下发。

---

## 运行形态与产物边界

### Coding/Shell 形态

- 仅当不可变能力快照显式声明且全部依赖通过就绪检查时才可使用。
- 终端交接句柄必须由调用方自有网关执行二次鉴权、实时吊销、并发准入与录制。
- Provider 绝不透出 Docker Socket、宿主机路径或内网地址。

### Browser 形态

- 作为可选原子能力形态，调用方不得凭路由存在推断可用性，而必须依据能力快照与独立就绪门禁判断。
- 浏览器网关需将交接句柄精确绑定到调用方、租户、会话、授权与实时解析端点，落实共享容量、持久化吊销与下游围栏，且不得录制 CDP 原始报文。

### 产物与用量边界

- 产物暂存属于 Provider 本地证据生成（含生命周期检查、租户/代次/围栏绑定、输出目录限制与扫描），返回的引用仅供私密取回。
- 公网命名发布、用户可见元数据、保留期、计费配额与跨 Provider 汇总均由调用方负责。

---

## 外部调用方集成清单

宣称完成集成前，请逐项核对：

- 锁定契约命名空间、修订版本、目录树摘要、一致性套件与目标 Provider 形态；
- 与 Provider 运维方对齐唯一 issuer、audience、revision、URI SAN 与独立 `kid` 密钥；
- 实现基于自有凭据的 mTLS 与 JWS/摘要准入及重叠重启轮换流程；
- 持久化保存 Provider operation ID、幂等键、attempt、generation 与 fencing 关联；
- 实现面向 `pending`、`unknown`、`expired`、`rejected` 与 `unavailable` 的有界轮询与对账；
- 为终端与浏览器会话提供独立网关的鉴权、吊销、录制与公网入口治理；
- 在启用 Browser 前补齐共享容量、持久化吊销、下游围栏、独立见证恢复域及 fail-closed 隔离恢复控制；
- 运行契约锁定校验器、本地一致性测试 Runner、6 用例远程发现测试，以及面向独立外部调用方的黑盒认证验证。

---

## 证据边界与变更协议

- **端到端证据边界**：`e2e/` 模块维护 8 套相互独立的端到端验证配置（详见 [`e2e/README.zh-CN.md`](../e2e/README.zh-CN.md)）；远程发现测试参数见 [`compatibility/sandbox/README.md`](../compatibility/sandbox/README.md)。同仓参考调用方不等价于独立第三方黑盒调用方互操作认证，也不替代独立故障域、高可用或生产就绪验收。
- **变更协议**：当 Provider 协议行为变化时，必须先更新契约文件与契约锁，再在同一次评审切片中同步更新投影、夹具、一致性用例、调用方与本文档。禁止为了简化映射而将业务字段塞入 Provider DTO。稳定架构说明请参阅 [`docs/architecture.zh-CN.md`](architecture.zh-CN.md)。
