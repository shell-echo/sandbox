# 安全模型与可复现验证矩阵

[English](security.md)

## 这里的“零信任”指什么？

在 `sandbox` 中，“零信任”意味着**永不默认信任，始终显式验证，并假定容器随时可能被攻破**——不会因为代码跑在容器里、请求来自内网、或之前登录过一次就放松检查：

- **不信任沙箱内代码**：强制非 root、只读根文件系统、清除全部 Linux 能力、限制系统调用，并用目录文件描述符阻断符号链接越权读写。
- **不信任内网位置**：默认阻断未知出网与云元数据地址，真实 API 密钥不放入容器，而是由容器外的受控网关代理转发。
- **不信任静态凭据与复用 IP**：每次内部控制调用均要求双向验签/mTLS 与 Pod 身份绑定；实时连接票据一次有效，当权限吊销生效或见证新鲜度退化时 fail-closed 断开活跃会话。
- **不信任用过的容器仍然干净**：预热容器领取前必须无租户且断网，分配后严格一次性使用，用完即销毁、绝不回池复用。
- **不信任异常会“安全降级”**：危险配置、缺失校验或审计账本异常一律拒绝执行（fail-closed），绝不静默放行。

---

## 容器与运行时隔离层级

所有加固后的运行时容器均遵循最小权限默认策略：

- **非 root 执行**：加固运行时容器均以非 root 身份运行（默认 Docker、Composable、Browser 与 Desktop 形态为 UID/GID `1000:1000`，`profiles/coding-shell/image/Dockerfile` 为 `65532:65532`；`runAsNonRoot: true`、`allowPrivilegeEscalation: false`）。
- **只读根文件系统**：根文件系统只读挂载，可写空间严格限定在有容量上限的 `tmpfs` / `emptyDir` 或专属 Workspace 数据卷。
- **清除全部 Linux Capabilities**：默认 `--cap-drop ALL`，配合 `RuntimeDefault` 或按工作负载裁剪的定制 seccomp（例如浏览器沙箱采用定制 `chromium-seccomp.json`，无需 `seccomp=unconfined`）。
- **资源与进程数上限**：显式限制 CPU、内存与 PIDs（`--pids-limit`）。
- **显式 OCI 运行时与 Kubernetes `RuntimeClass` 分级**：
  - **Docker Engine（`driver/docker/`）**：默认运行加固共享内核容器；同时原生支持显式配置已注册在 Docker Engine 中的 OCI 运行时（`runsc`、`kata`、`kata-runtime`、`kata-clh`、`kata-qemu`、`kata-fc`、`sysbox-runc`），并在启动期校验注册状态。
  - **Kubernetes `RuntimePod`（`driver/kubernetes/`）**：已实现多容器 Pod 规格与在线 `RuntimeClass` 发现及 handler 白名单校验（`standard` / `hardened`（`gvisor`） / `microvm`（`kata-clh`）），防止配置错误时静默降级。当前装配于 Enterprise Fleet（`sandbox fleet serve` / `sandbox fleet peer`）；`sandbox serve` 装配 Docker/`fake`，`sandbox provider serve` 在生产模式下装配 Docker 生命周期驱动，`sandbox product serve` 组合 Provider、Gateway、PostgreSQL 与 S3。

---

## 透明出站网关、镜像摘要锁定与监听边界

- **统一透明出站网关与密钥注入中继（`internal/egressgateway/`、`internal/egressproxy/`、`internal/egressrelay/`，ADR 0056）**：
  - **跨运行面统一内核**：Local Composable（`[composable.egress_gateway]`）、生产 Provider Browser/Desktop（支持单控制器多策略）与按需开启的非 v3 生产 Coding（`[provider_process.coding.restricted_network]`；Phase 6 v3 Coding 始终保持严格断网 `NetworkMode = "none"`）共用同一套 `internal/egresscore` 策略编译器与 `internal/egressgateway` 运行时（在 Kubernetes 下支持解耦的 `listen_address`/`advertised_address` 与非特权高端口 `5353/8080/8443`）。
  - **DNS（`:53` 或自定义 `dns_port`，`dns.go`）**：在 UDP/TCP 路径上执行编译后域名策略（精确域名、PSL 校验的 `*.example.com` 通配及 `allowlist`/`public_web` 双模式 `denied_hosts`）与每租约 DNS QPS 限流（`dnsLimiter`）。
  - **HTTP（`:80` 或自定义 `http_port`，`server.go`）**：校验明文 `Host` 头与明文 `3xx` 重定向目标，拒绝 HTTP `Upgrade` 与重复 `Location` 走私，清理 RFC 7230 `Connection` 指定的逐跳头，对入站 HTTP 连接施加并发上限（默认 `64`），并执行连接 QPS（`connLimit`）与每隧道/每槽位累计字节（`SlotByteBudget`）、时长及并发隧道配额。
  - **TLS（`:443` 或自定义 `https_port`，`server.go`）**：在拨号上游之前解析 `ClientHello` SNI 校验策略，单次 DNS 解析并拒绝 RFC1918/回环/链路本地/云元数据（`169.254.169.254`）/IPv6 ULA/站点本地（`fec0::/10`）/IPv4 兼容与映射 IPv6（`::/96`、`::ffff:0:0:0/96`）/NAT64（`64:ff9b::/96`）/组播/非公网地址后直连已校验公网 IP（或经 `internal/egressproxy` 走企业 `upstream_proxy`，通过 `O_NOFOLLOW` 安全加载只读凭据/CA 文件、严禁直连降级且禁止 SOCKS5 `0x00` 降级）；对握手前 pending TLS 连接施加有界上限（默认 `32`）且在停机时立即关闭未完成握手连接，随后端到端透传 TLS 密文（不做 TLS MITM 解密）。
  - **密钥注入出站中继（`internal/egressrelay/`）**：支持显式端口（`1..65535`）、运维钉死私网服务（`PinnedPrivateIP`/`AllowInternalHostname` + 自定义 CA）、企业 `UpstreamProxy` 以及互斥的三种凭据来源（`secret_file`、`oauth2_m2m`、`sigv4`），确保全部上游密钥不进入沙箱容器。
  - **显式 L7 边界**：由于 `:443` 采用 SNI 级透传而非 TLS MITM，网关无法读取或校验密文内部的 HTTP `Host` / HTTP/2 `:authority`、路径或加密重定向是否与 SNI 一致。如需防御共享 IP CDN 上的 Domain Fronting 并强制精确 L7 域名授权，应配合独立的 L7 终结代理。
- **镜像摘要锁定（Digest Pinning）边界**：
  - 生产态 `sandbox serve` 的 Docker 运行时（`cmd/serve.go`）强制要求 `runtime.docker.image` 使用 `@sha256:` 摘要钉死，生产 Provider/Product/Browser 角色同样强制摘要校验。
  - 本地 Composable（`config/composable.go`）为兼顾本地开箱体验默认 `require_pinned_images = false`，可显式开启 `composable.require_pinned_images = true` 或使用 `sandbox capability validate --require-pinned-images`。需注意：开启镜像摘要锁定**并不会**允许在 `application.mode = "production"` 下启用 Local Composable，后者在生产模式下始终无条件 fail-closed 拒绝启动（`cmd/composable.go`）。
- **进程内连接上限**：
  - 公共 Browser Gateway（`gateway/edge/server.go`）强制 TLS 1.3 HTTP/1.1 与显式 `MaxConnections` 上限。
  - Product 公共 HTTP/TLS 监听（`productapi/process/server.go`）已加入进程内并发连接上限（默认 `256`，与 `/api/`、Web BFF 及 `/livez` / `/readyz` 探针共享）；`PrivateGuestServer`（`productapi/process/private_guest.go`）运行在物理分离的有界 mTLS 监听上。

---

## 身份认证、内部 mTLS、密钥与应急 Break-Glass

- **前置鉴权与输入收敛**：Provider 与 Product API 均在解析请求体之前完成鉴权，并严格限制请求体大小与拒绝未知 JSON 字段（`DisallowUnknownFields()`）。
- **内部 mTLS / PKI**：服务间通信使用内部证书控制器签发的短时工作负载证书，通过本地 Unix Socket TLS Agent 提供轮换。
- **CRL、会话期吊销与操作历史见证**：浏览器动作入口、CDP 围栏与流式网关持续校验吊销状态与租约新鲜度；PostgreSQL 操作历史见证运行角色（`sandbox_witness`）严格限制仅可 `SELECT` 与按列 `UPDATE`，显式回收 `INSERT`、`CREATE`、`TEMPORARY` 与 `SET ROLE` 权限并在启动期强制校验。
- **私有凭据文件、KMS 与 Break-Glass**：本地凭据文件经 `internal/secretfile` 读取时严格要求权限等于 `0600`（拒绝组/全局可读），Kubernetes/容器内挂载的只读密钥卷另采用 `0400`/`0440` 只读权限或分域 KMS 引用（`internal/secretref`）；错误信息、日志、指标与 API 投影均严格脱敏；应急接管经 `break-glass-controller` / `break-glass-operator`（及 Enterprise Fleet ADR 0054 双人审批）显式授权并审计留痕。

---

## 供应链与 CI 姿态校验（按发布流水线区分）

- **双架构可复现构建**：根目录 `Dockerfile` 基于固定摘要的基础镜像构建静态 Go 二进制（`linux/amd64`、`linux/arm64/v8`）。
- **应用制品供应链流水线（`.github/workflows/application-image.yml`，手动触发）**：生成 CycloneDX SBOM、SLSA 溯源、许可证合规清单、签名证据包并执行篡改负向校验；生产角色支持启动期 fail-closed 制品预检（`internal/artifactverify`）。
- **Profile 镜像发布流水线（`.github/workflows/dockerhub.yml`，Tag 推送 / 手动验证）**：构建并校验多架构 Profile 镜像（`full`、`coding-dev`、`egress-gateway`、`vscode`、`jupyter`）；手动触发仅执行本地构建与烟测验证，符合条件的 Tag 推送才发布至 Docker Hub 并校验摘要，配置了 `provenance: false`（**不宣称**与 `application-image.yml` 同等的 SLSA 溯源证据包）。
- **自动 CI 与手动 E2E 区分**：
  - **PR / `main` push 自动执行**：`.github/workflows/ci.yml`（Provider/Product 契约锁与一致性套件、`go test -race -shuffle=on`、`go vet`、`go run ./cmd/verify-posture -root .`、SDK/示例测试、PostgreSQL、Docker 与真实双进程 `product-execution-integration` 端到端测试）以及 `.github/workflows/composable-e2e.yml`（Linux `scripts/linux-composable-smoke.sh`）。
  - **手动触发 E2E 工作流**：`browser-e2e.yml`、`reference-e2e.yml`、`platform-candidate-e2e.yml`、`shared-capacity-e2e.yml`、`durable-revocation-e2e.yml`、`downstream-fencing-e2e.yml`、`downstream-fencing-v2-e2e.yml`、`postgres-controlled-restore-e2e.yml`、`application-image.yml`。存在工作流文件不代表每次 PR 均已执行对应套件。

---

## 可复现安全与故障验证矩阵（L1–L4）

为避免用单元测试替代真实主机或集群隔离验证，所有证据按四个级别严格分层：

- **L1（单测 / 组件 / 静态姿态）**：带 `-race` 的进程内 Go 测试与确定性静态姿态校验（`verify-posture` 校验 YAML/清单结构，不等同于集群在线强制拦截）。
- **L2（单机 Docker / PostgreSQL 集成）**：真实 Docker Engine / PostgreSQL 容器集成测试（`-tags=integration` 或 Linux 烟测脚本）。
- **L3（独立多进程 `e2e/` 模块）**：独立 Go 模块（[`e2e/go.mod`](../e2e/go.mod)，详见 [`e2e/README.zh-CN.md`](../e2e/README.zh-CN.md)；**不被**根目录 `go test ./...` 自动覆盖），拉起真实 Valkey、PostgreSQL、Provider、Gateway 与 Browser 进程协同验证。
- **L4（目标生产主机 / 多节点集群）**：真实宿主机网络路由/抓包验证与多节点 Kubernetes CNI / 节点级 gVisor/Kata / 准入控制器验证，必须在目标部署环境完成验收。

| 风险域 | 防护机制与断言 | 级别 | 复现命令 | 剩余边界与限制 |
| :--- | :--- | :---: | :---: | :--- |
| **E-01 · DNS Rebinding 与私网/元数据出网** | 单次解析后 `ValidateResolvedIPs` 通过 `To4()` 规范化 IPv4 表示并阻断私网/回环/链路本地/IMDS/组播/非公网地址后直连校验后 IP（`ValidateResolvedAddr` 亦直接拒绝 IPv4 映射 IPv6） | **L1** | [E-01](#verify-e01) | 不能替代真实宿主机 Docker Bridge 路由与 `iptables`/`nftables` 抓包验证（L4） |
| **E-04 / E-06 · TLS 慢连接、Pending 上限、停机排空与真实网关进程** | 握手前 pending TLS 有界上限（`32`）、停机即时关闭未完成握手连接、HTTP 监听有界上限（`64`）、DNS/连接 QPS、隧道字节配额，以及真实无特权 `sandbox-egress-gateway` 二进制/容器实测（`:53`/`:80`/`:443`、`healthcheck`、`SIGTERM` 排空与 stderr JSON 审计刷盘） | **L1 / L2** | [E-04 / E-06](#verify-e04-e06) | 默认上限为保守工程初值，尚未经过集群级大规模流量压测；L2 容器实测验证策略拒绝、pending 饱和恢复与 `SIGTERM` 排空，不等同于真实宿主机桥接绕过验证（L4） |
| **E-05 · 出站凭据轮换与吊销排空** | 检测到凭据/见证漂移或租约吊销后锁存并 fail-closed 排空活跃隧道 | **L1** | [E-05](#verify-e05) | 当前仅覆盖 L1 进程内守卫与策略控制器测试；跨进程出站凭据轮换与真实隧道排空的 L3 自动化尚未纳入（`durable-revocation-e2e` 仅覆盖 Browser Gateway 持久化吊销，而非出站凭据轮换） |
| **T-01 / T-03 / T-04 · 跨租户隔离、五元组围栏与快照完整性** | 跨租户同名 Workspace 映射不同物理目录；跨租户/过期代际变更与篡改快照均被拒绝 | **L1** | [T-01 / T-03 / T-04](#verify-t01-t04) | Local Composable 仅限本地开发（生产 fail-closed）；真实宿主机挂载隔离需 L2/L4 验证 |
| **T-02 / S-05 · Provider/Product 鉴权顺序、重放拦截与公共监听限流** | 解析 Body 前完成 mTLS/JWS 与 Ed25519 鉴权、阻断变更 JTI 重放；Product 公共监听在明文与 TLS 1.3 下均强制并发上限 | **L1** | [T-02 / S-05](#verify-t02-s05) | `/livez` 与 `/readyz` 与业务流量共享公共监听配额；生产部署仍应配合 Ingress/LB 限流 |
| **P-01 · 按需开启的 Product -> Provider Coding 执行闭环与有界对账** | 按需开启的 v2 `provider_execution` 强制 TLS 1.3 mTLS + Ed25519 准入、单绑定退役、预序列化幂等派发、封闭 `(status, code, retryable)` 错误分类、Schema 校验销毁接口与零容器残留验证 | **L1 / L2** | [P-01](#verify-p01) | 仅覆盖按需开启的 v2 `coding_shell` 执行垂直链路（CI `product-execution-integration` 覆盖原生 `amd64`，本地验证原生 `arm64`）；Browser/Desktop 执行与多节点 K8s 调度分属独立范围 |
| **G-01..G-09 / T-05 · Browser CDP 围栏、会话期吊销与边缘 TLS** | 旧上游关闭前禁止新激活建连；每条 CDP 动作复验授权；吊销传播到达或权威新鲜度检查失败后断开双端流 | **L1 / L3** | [G-01..G-09 / T-05](#verify-g01-g09) | 完整 L3 套件需手动触发工作流，依赖外部 Docker/Valkey/PostgreSQL 及符合 `e2e/internal/lock` 规则的锁定 checkout |
| **L-01..L-10 · 生产 Fail-Closed 门禁、停机顺序与物理擦除** | 生产模式拒绝 fake 驱动、Local Composable 与未装配 Product 能力；崩溃幂等物理擦除回执与防孤儿守卫 | **L1 / L2 / L3** | [L-01..L-10](#verify-l01-l10) | Docker 守护进程异常重启与 100+ 并发集群故障注入仍属 L4 |
| **K-05..K-09 · K8s `RuntimeClass` Handler 白名单、Pod 安全与静态姿态** | 校验 `gvisor`/`kata-clh` handler 白名单、`preconditions.uid` 原子替换、PVC 归属及 Kyverno/Tetragon/NetworkPolicy YAML 结构 | **L1** | [K-05..K-09](#verify-k05-k09) | 仅覆盖静态 YAML 与模拟客户端校验；真实 CNI NetworkPolicy、Kyverno 拦截与节点 microVM 执行需在 L4 集群验证 |
| **E-02 / K-01..K-04 · 真实 Docker Bridge 绕过与集群网络隔离** | 验证工作负载容器无法绕过 Egress Gateway 直连宿主机端口、Docker API、云元数据或其他租户网络 | **L4** | 目标环境实测验收 | **单元测试无法替代**；用于多租户敌对负载前必须在目标环境中动态验证 |

### 可直接复制的验证命令

以下所有命令均放在表格外的代码块中，使用原生未转义正则语法，无论在渲染网页还是直接阅读原始 Markdown 文件均可一键复制执行：

<a id="verify-e01"></a>
#### E-01 · DNS Rebinding 与私网/元数据出网

```bash
go test -race -v -count=1 ./internal/egresscore -run '^TestDialContextSingleResolutionAndBlockedIPRanges$'
go test -race -v -count=1 ./internal/egressrelay -run '^TestRelayEndToEndHeadersSecretsRedirectsAndDNSBlocking$'
```

<a id="verify-e04-e06"></a>
#### E-04 / E-06 · TLS 慢连接、Pending 上限、停机排空与真实网关进程

```bash
# L1：进程内网关并发、pending TLS 饱和恢复、排空预算与低基数指标归类
go test -race -v -count=1 ./internal/egressgateway -run '^TestGateway'
go test -race -v -count=1 ./internal/telemetry -run '^TestEgressMetricsRecorderLowCardinalityAndExposition$'
go test -race -v -count=1 ./cmd/sandbox-egress-gateway

# L2：真实编译的 sandbox-egress-gateway 无特权 scratch 容器实测（:53/:80/:443、healthcheck、32 连接 Slowloris 上限与恢复、SIGTERM 排空与 stderr JSON 审计刷盘）
SANDBOX_DOCKER_INTEGRATION=1 go test -tags=integration -v -count=1 ./cmd/sandbox-egress-gateway
```

<a id="verify-e05"></a>
#### E-05 · 出站凭据轮换与吊销排空

```bash
go test -race -v -count=1 ./internal/egress -run '^Test(CredentialGuard|PostgresOwnGuard|WitnessRoleGuard)'
go test -race -v -count=1 ./internal/egresscore -run '^Test(QPSLimiterAndTunnelRegistryRevocation|DynamicPolicyControllerPhaseTighteningDrainsViolatingTunnels)$'
```

<a id="verify-t01-t04"></a>
#### T-01 / T-03 / T-04 · 跨租户隔离与快照完整性

```bash
go test -race -v -count=1 ./internal/composable -run '^Test(MultiTenantSameWorkspaceIDIsolationAndNoGenerationOracle|TenantOwnershipAndFiveTupleFencingPreventCrossTenantOrStaleMutation|PlatformNegativeSecurityAcceptanceMatrix|WorkspaceSnapshotsRollbackCloneTenantIsolationAndTamperDetection)$'
```

<a id="verify-t02-s05"></a>
#### T-02 / S-05 · Provider/Product 鉴权、重放拦截与公共监听限流

```bash
go test -race -v -count=1 ./provider/admission -run '^TestProtectedOperationGate'
go test -race -v -count=1 ./productapi/tokenidentity -run '^TestProductionIdentity'
go test -race -v -count=1 ./productapi/v1 -run '^TestHandler(AuthenticatesBeforeBodyAuthority|RejectsDuplicateSecurityHeaders|AcceptsStrictBrowserSessionAuthorityRequest)$'
go test -race -v -count=1 ./productapi/process -run '^Test(PublicListenerCapacityRecoveryAndCancel|PublicListenerGracefulShutdownWhileOccupied|PrivateGuestServerCapacityClosesExcessAndReopensAfterClose)$'
```

<a id="verify-p01"></a>
#### P-01 · 按需开启的 Product -> Provider Coding 执行闭环与有界对账

> **材料失效与重载策略（v2）**：Product 执行组件在启动时会固定记录全部 4 项 Provider 执行材料绑定的摘要（digest）、revision 与版本。运行期任意绑定不可用、过期、吊销或轮换为新摘要/新 revision 时，Product 依赖监控会将 `/readyz` 翻转为 `503`，并同步熔断 Provider 准入签名与后台执行 Worker（fail-closed）。若仅是材料代理短暂不可用且原固定绑定恢复健康，将自动恢复；若静态 v2 密钥已轮换，则保持阻塞直至进程重启重新加载新绑定。

```bash
# L1：真实 providerapi + admission.Gate 互操作、Coding 创建参数一致性校验、严格 DTO 解码与封闭错误分类矩阵、有界对账矩阵、Schema 校验销毁接口与 /readyz 材料熔断检测
go test -race -v -count=1 ./product -run '^Test(PrimaryReconcilerCompleteObservationMatrix|ApplicationCreateIdempotencyBeforePolicyAndDesiredState)$'
go test -race -v -count=1 ./product/adapter/provider -run '^TestPrimaryClient'
go test -race -v -count=1 ./productapi/v1 -run '^TestDesiredStateRoute'
go test -race -v -count=1 ./cmd -run '^TestProviderExecution'

# L2：真实 PostgreSQL CTE 隔离、租约与行影响数校验与预序列化状态机 + 真实双进程二进制 Provider/Product/Docker 端到端测试（CI 覆盖 amd64，本地覆盖 arm64）
SANDBOX_PRODUCT_POSTGRES_URL="<postgres-dsn>" go test -tags=integration -race -v -count=1 ./product/adapter/postgres -run '^TestIntegrationPrimary'
SANDBOX_PRODUCT_EXECUTION_INTEGRATION=1 go test -tags=integration -race -v -count=1 ./cmd -run '^TestProductProductionCodingExecutionEndToEnd$'
```

<a id="verify-g01-g09"></a>
#### G-01..G-09 / T-05 · Browser CDP 围栏、会话期吊销与边缘 TLS

```bash
# L1
go test -race -v -count=1 ./gateway -run '^TestGateway(Revocation|DownstreamFence|AuthenticatedCapacity|PreRevokedGrantStopsBeforeResolution)'
go test -race -v -count=1 ./gateway/cdpfence -run '^Test(OpenRejectsDuplicateActiveClaimWithoutSecondDial|SendAuthorizesEveryCompleteBufferedAction|HigherActivationDoesNotDialUntilOldUpstreamCloses|AuthorizeCDPFrameFailClosed|BrowserV2Network)'
go test -race -v -count=1 ./gateway/edge -run '^TestNewTLSServer'

# L3（完整多进程运行需锁定基线 checkout 与外部 Valkey/PostgreSQL/Docker；加 -check 仅执行锁与输入预检）
(cd e2e && go run ./cmd/durable-revocation-e2e)
# 其余 L3 套件：downstream-fencing-v2-e2e、shared-capacity-e2e、browser-e2e
```

<a id="verify-l01-l10"></a>
#### L-01..L-10 · 生产 Fail-Closed 门禁、停机顺序与物理擦除

```bash
# L1
go test -race -v -count=1 ./cmd -run '^Test(NewComposableRuntimeFailClosedGuards|ValidateServeConfigurationProductionBoundaries|ValidateProductProductionCapabilitiesFailsClosedWhenUncomposed|ProductionBrowserShutdownRevokesBeforeExactAllocationCleanup)$'
go test -race -v -count=1 ./internal/erasure -run '^Test(VerifiableErasureLifecycleRetryAndOrphanGuard|ErasureCrashIdempotentPendingReceiptImmutableKMSAndTruncatedLedger)$'

# L2（单机 Docker 集成）
SANDBOX_DOCKER_INTEGRATION=1 go test -tags=integration -v -count=1 ./cmd ./cmd/sandbox-egress-gateway ./driver/docker ./provider/lifecycle/driver/docker

# L3（完整多进程运行需锁定基线 checkout 与 PostgreSQL；加 -check 仅执行锁与输入预检）
(cd e2e && go run ./cmd/postgres-controlled-restore-e2e)
```

<a id="verify-k05-k09"></a>
#### K-05..K-09 · K8s `RuntimeClass`、Pod 安全与静态姿态

```bash
go test -race -v -count=1 ./driver/kubernetes -run '^Test(BatchCK8sHandlerAllowlistAnchorMonotonicityAndQuantityGrammar|KubernetesPodSchedulingSecurityContextAndLiveRouting|KubernetesUIDPreconditionedDeleteRestartPolicyAndTerminalReplacement|KubernetesAnchorEnforcementPruningAndProductionTLS)$'
go run ./cmd/verify-posture -root .
```

> **防误绿提示**：运行任何 `go test -run` 命令时，请确认输出中包含真实的 `--- PASS:` 用例（而非 `[no tests to run]`），且关键集成测试未被 `SKIP`。

---

## 显式非声明边界（Non-Claims）

`sandbox` 明确**不声明**以下能力：

- **`hostile_workload_isolation`**：共享宿主机 Linux 内核的容器隔离（namespace / cgroup / seccomp / cap-drop）不等价于硬件虚拟化 VM/microVM 对恶意内核攻击负载的硬隔离。
- **透明 `:443` 网关上的 L7 HTTPS `Host` 检查**：透明 TLS 出站仅执行 SNI 级放行与公网 IP 钉死，不做 TLS MITM 解密。
- **跨网络分区的零延迟全局瞬时吊销**：当吊销传播或见证新鲜度退化时系统以 fail-closed 方式终止会话，但不承诺在任意网络分区下的 0ms 全局瞬时性。
- **自动云 IAM / HSM 初始化**：首次部署的根 PKI / KMS 引导仍由运维方在各自环境中显式完成。
