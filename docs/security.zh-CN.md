# 安全模型

[English](security.md)

## 这里的“零信任”指什么？

在 `sandbox` 中，“零信任”意味着**永不默认信任，始终显式验证，并假定容器随时可能被攻破**——不会因为代码跑在容器里、请求来自内网、或之前登录过一次就放松检查：

- **不信任沙箱内代码**：强制非 root、只读根文件系统、清除全部 Linux 能力、限制系统调用，并用目录文件描述符阻断符号链接越权读写。
- **不信任内网位置**：默认阻断未知出网与云元数据地址，真实 API 密钥不放入容器，而是由容器外的受控网关代理转发。
- **不信任静态凭据与复用 IP**：每次内部控制调用均要求双向验签/mTLS 与 Pod 身份绑定；实时连接票据一次有效，权限撤销后立即断连。
- **不信任用过的容器仍然干净**：预热容器领取前必须无租户且断网，分配后严格一次性使用，用完即销毁、绝不回池复用。
- **不信任异常会“安全降级”**：危险配置、缺失校验或审计账本异常一律拒绝执行（fail-closed），绝不静默放行。

---

## 容器与运行时隔离基线

所有加固后的运行时容器均遵循最小权限默认策略：

- **非 root 执行**：强制以 UID/GID `1000:1000` 运行（`runAsNonRoot: true`、`allowPrivilegeEscalation: false`）。
- **只读根文件系统**：根文件系统只读挂载，可写空间严格限定在有容量上限的 `tmpfs` / `emptyDir` 或专属 Workspace 数据卷。
- **清除全部 Linux Capabilities**：默认 `--cap-drop ALL`，配合 `RuntimeDefault` 或按工作负载裁剪的定制 seccomp（例如浏览器沙箱采用定制 `chromium-seccomp.json`，无需 `seccomp=unconfined`）。
- **资源与进程数上限**：显式限制 CPU、内存与 PIDs（`--pids-limit`）。
- **网络与预热池隔离**：沙箱网络默认阻断环境出口，浏览器经专用出口代理出网；预热池（`internal/warmpool`）空闲容器强制 `--network none`、无租户状态，且领取后严格**一次性使用、用完销毁、永不回池复用**。

---

## 身份认证、内部 mTLS 与实时吊销

- **前置鉴权与输入收敛**：Provider 与 Product API 均在解析请求体之前完成鉴权，并严格限制请求体大小与拒绝未知 JSON 字段（`DisallowUnknownFields()`）。
- **内部 mTLS / PKI**：服务间通信使用内部证书控制器签发的短时工作负载证书，通过本地 Unix Socket TLS Agent 提供轮换。
- **CRL 与操作历史见证护栏**：浏览器动作入口与流式网关持续校验吊销状态与租约新鲜度；PostgreSQL 操作历史见证运行角色（`sandbox_witness`）严格限制仅可 `SELECT` 与按列 `UPDATE`，显式回收 `INSERT`、`CREATE`、`TEMPORARY` 与 `SET ROLE` 权限并在启动期强制校验。

---

## 分域密钥、KMS 与应急 Break-Glass

- **私有凭据文件与分域注册表**：密钥与 TURN 凭据文件强制 `0600` 权限读取（`internal/secretfile`），拒绝全局可读文件，绝不在配置文件或日志中明文回显。
- **敏感脱敏**：错误响应、日志字段、低基数指标与 API 投影均不暴露凭据、宿主机路径或底层容器 ID。
- **应急接管（Break-Glass）**：应急操作通过 `break-glass-controller` 与 `break-glass-operator` 显式授权，受时效与审计约束。

---

## 供应链与启动期制品校验

- **双架构可复现构建**：根目录 `Dockerfile` 基于固定摘要的基础镜像构建静态 Go 二进制（`linux/amd64`、`linux/arm64/v8`）。
- **SBOM、溯源与启动自检**：发布流水线生成 CycloneDX SBOM、SLSA 溯源、许可证合规清单与签名证据包；生产角色支持启动期 fail-closed 制品预检（`internal/artifactverify`）。
- **确定性安全姿态校验**：`go run ./cmd/verify-posture` 对插件清单、Kyverno 准入锁定策略（同时覆盖 Kata RuntimeClass 与 `isolation-profile=microvm` 标签）、命名空间级 Tetragon kprobe 策略以及默认拒绝 + 云元数据（`169.254.169.254`）CIDR 结构化排除 NetworkPolicy 执行确定性 YAML 结构校验。

---

## 显式非声明边界（Non-Claims）

`sandbox` 明确**不声明**以下能力：

- **`hostile_workload_isolation`**：共享宿主机 Linux 内核的容器隔离（namespace / cgroup / seccomp / cap-drop）不等价于硬件虚拟化 VM/microVM 对恶意内核攻击负载的硬隔离。
- **自动云 IAM / HSM 初始化**：首次部署的根 PKI / KMS 引导仍由运维方在各自环境中显式完成。
