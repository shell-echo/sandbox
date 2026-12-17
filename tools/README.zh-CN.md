# 运维与供应链诊断工具（`tools/`）

[English](README.md)

本目录存放面向运维与发布审计的离线/宿主机专用辅助工具，用于供应链固定值核验、OCI 基础镜像归档检查、溯源诊断与受控排障。

> **与 `cmd/` 的职责区分**：`cmd/` 存放 `sandbox` 主 CLI、各运行时角色服务进程（`product`、`provider`、`gateway`、`guest`）与契约校验工具；`tools/` 仅包含**运维专用离线/诊断辅助工具**，均不是常驻生产守护进程或运行时准入权威。

## 目录结构

| 路径 | 职责 |
| :--- | :--- |
| [`control-delivery-sign/`](control-delivery-sign/) | 宿主机专用交付签名记录辅助命令（输入与记录保持私有）。 |
| [`control-pin/`](control-pin/) | 生成独立提供的公钥承诺，不接触私钥或运行时环境固定值。 |
| [`control-process-observe/`](control-process-observe/) | 运维探针，用于采集指定容器的私有进程证据。 |
| [`control-source-review/`](control-source-review/) | 离线源码构建与基础镜像固定值核验规划工具。 |
| [`control-storage-backend/`](control-storage-backend/) | Linux 运维专用存储设备诊断辅助工具（非运行时自动恢复服务）。 |
| [`oci-base-extract/`](oci-base-extract/) | 离线核验 OCI-layout 归档固定值并按 `0600` 权限提取 manifest/config。 |
| [`oci-recovery-preflight/`](oci-recovery-preflight/) | 面向 Phase 6 留存 OCI 归档的离线预检工具。 |
| [`pbs-attestation-diagnostic/`](pbs-attestation-diagnostic/) | 零依赖 Python Cosign 溯源诊断组件（详见局部 [`README.md`](pbs-attestation-diagnostic/README.md)）。 |
| [`tuf-diagnostic-policy/`](tuf-diagnostic-policy/) | 零依赖 Python Cosign TUF 诊断采集策略校验器（详见局部 [`README.md`](tuf-diagnostic-policy/README.md)）。 |
