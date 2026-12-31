# 运维与支持范围

[English](operations.md)

本文档定义 `sandbox` 经过验证的部署范围、显式安全与 SLO 非声明边界、生产启停排空顺序、PostgreSQL PITR 恢复演练，以及可观测与发布治理要求。

## 支持范围（Supported Scope）

当前版本面向以下经过验证的部署范围：

1. **经过认证的可信多租户 Linux 生产部署**（`linux/amd64` 与 `linux/arm64/v8`）：
   - **Compact 精简生产模式**（`deploy/docker-compose.prod.yml`）：2–4 GiB 控制面底噪，适合 4C8G / 8C16G 云主机或中小规模集群。
   - **Strict 严格分离模式与 Kubernetes 生产部署**（`deploy/kubernetes/production`）：配套 PostgreSQL 18、Valkey/Redis 9 与 S3 兼容对象存储。
2. **有界单机 macOS 开发**：基于 Apple Container CLI 应用镜像烟测工作流（`./scripts/apple-container-smoke.sh`）与本地 `sandbox serve` 开发模式。

> **显式非声明边界**
>
> - **不声明硬件级恶意负载隔离**：共享内核容器加固**不宣称** VM / microVM 级的 `hostile_workload_isolation`。如需运行高度敌对负载，请在经验证节点上搭配 gVisor 或 Kata / Firecracker。
> - **长期 SLO 达成需靠线上持续观测**：内置可观测与告警模型提供确定性 burn-rate 校验与非声明窗口凭证，生产长期 SLO 达标仅能由真实线上观测窗口确立。

---

## 启停与优雅排空顺序

### 启动顺序

1. **核心数据底座**：PostgreSQL、Valkey/Redis、S3 兼容对象存储与 Vault/KMS。
2. **PKI 与策略控制面（Strict 模式）**：`certificate-controller`、`workload-credential-controller` 与 `egress-policy-state-authority`。
3. **本地代理与上线前门禁**：启动 `workload-tls-agent` 与各角色隔离的 `workload-material-agent` 套接字，并对每个角色配置执行 `sandbox doctor --strict` 验收（见 [`examples/production-coding/README.zh-CN.md`](../examples/production-coding/README.zh-CN.md)）。
4. **一次性数据库迁移**：依次运行 `sandbox provider migrate` 与 `sandbox product migrate`。
5. **执行面与流式网关**：启动 `provider serve`、`gateway serve`、`browser-action-ingress` 与 `product serve`。

### 优雅排空顺序

严格按启动相反顺序执行排空：

1. 停止 `product serve`、`gateway serve` 与 `browser-action-ingress` 接收新外部流量。
2. 等待活跃会话与操作历史见证在排空预算内完成落盘。
3. 静默排空并停止 `provider serve`。
4. 最后停止本地工作负载代理与控制面控制器。

---

## 备份、PITR 恢复与容灾

- **PostgreSQL 备份**：执行一致性物理基备（`pg_basebackup`）并开启持续 WAL 归档。
- **隔离 PITR 演练（`internal/backup`）**：始终在独立隔离目标实例上恢复演练（绝不覆盖线上主库），校验基备摘要、篡改拒绝与命名恢复点 PITR，实测 RTO/RPO 后再切换生产流量。
- **离线录屏密钥迁移**：将历史录屏密钥切换至 KMS 托管句柄时，先完成离线迁移并核验文件校验和，再切换活跃写入密钥。

---

## 可观测性、WebRTC 穿透与发布治理

- **指标与追踪（`internal/telemetry`）**：所有 HTTP 入口统一挂载低基数 Prometheus `GET /metrics`、W3C `traceparent` 传播中间件、日志字段脱敏与多窗口 SLO burn-rate 告警建模。
- **WebRTC NAT 穿透（`[webrtc]`）**：跨公网或严格企业防火墙提供 BrowserLive / DesktopLive 时，在 `config.toml` 配置 STUN/TURN（`credential_file` 强制 `0600` 权限）、`ice_lite`、固定 UDP 端口范围以及 `max_fps` / `max_bitrate_kbps` 上限。
- **升级与金丝雀回滚（`internal/rollout`）**：遵循 expand / migrate / contract 数据库演进纪律以兼容 N/N-1 版本混布，以错误率与延迟预算卡控金丝雀放量，并在回滚时强制有界排空。
