# 运维与支持范围

[English](operations.md)

## 支持范围（Supported Scope）

当前版本面向以下经过验证的部署范围：

1. **经过认证的可信多租户 Linux 生产部署**（`linux/amd64` 与 `linux/arm64/v8`）：
   - **Compact 精简生产模式**（`deploy/docker-compose.prod.yml`，2–4 GiB 控制面底噪，适合普通 4C8G / 8C16G 云主机或中小集群）；
   - **Strict 严格分离模式**与 **Kubernetes 生产配置**（`deploy/kubernetes/production`），搭配 PostgreSQL 18、Valkey 8 与 S3 兼容对象存储。
2. **有界单机 macOS 开发**：基于 Apple Container CLI 应用镜像烟测工作流（`./scripts/apple-container-smoke.sh`）。

### 显式非声明

- **不声明硬件级恶意负载隔离**：共享内核的容器加固不宣称 `hostile_workload_isolation`。
- **长期 SLO 达成需靠线上持续观测**：内置可观测与告警模型提供确定性 burn-rate 校验，线上长期 SLO 达标需由真实生产观测窗口确立。

---

## 启停与排空顺序

### 启动顺序

1. 核心数据底座：PostgreSQL、Valkey/Redis、S3 兼容对象存储与 Vault/KMS。
2. PKI 与策略控制面（Strict 模式）：`certificate-controller`、`workload-credential-controller`、`egress-policy-state-authority`。
3. 本地材料/TLS 代理与上线前自检：启动 `workload-tls-agent` 与各角色隔离的 `workload-material-agent` 套接字，并对每个角色配置执行 `sandbox doctor --strict` 门禁验收（见 [`examples/production-coding/README.zh-CN.md`](../examples/production-coding/README.zh-CN.md)）。
4. 一次性数据库迁移：`sandbox provider migrate` 与 `sandbox product migrate`。
5. 业务与流式网关：`provider serve`、`gateway serve`、`browser-action-ingress`、`product serve`。

### 优雅排空顺序

按相反顺序排空：先停止 `product serve` / `gateway serve` / `browser-action-ingress` 接新流量，等待活跃会话与操作历史见证在排空预算内落盘，再静默停止 `provider serve` 与辅助控制器。

---

## 备份、PITR 恢复与容灾

- **PostgreSQL 备份**：执行一致性物理基备（`pg_basebackup`）并开启持续 WAL 归档。
- **隔离 PITR 演练（`internal/backup`）**：始终在独立隔离目标实例上验证基备完整性、篡改拒绝与命名恢复点 PITR，实测 RTO/RPO 后再切换生产流量。

---

## 可观测性、WebRTC 穿透与发布治理

- **指标与追踪（`internal/telemetry`）**：所有 HTTP 入口统一挂载 W3C `traceparent` 传播中间件与低基数计数器，提供 `GET /metrics` Prometheus 导出与多窗口 SLO burn-rate 告警建模。
- **WebRTC NAT 穿透（`[webrtc]`）**：跨公网或严格企业防火墙部署 BrowserLive / DesktopLive 时，在 `config.toml` 配置 STUN/TURN（`credential_file` 权限强制 `0600`）、`ice_lite`、固定 UDP 端口范围与 `max_fps`/`max_bitrate_kbps` 上限。
- **升级与金丝雀回滚（`internal/rollout`）**：遵循 expand / migrate / contract 数据库演进纪律以兼容 N/N-1 版本混布，并设置受控回滚排空边界。
