# 端到端验证模块（`e2e/`）

[English](README.md) | 简体中文

独立 Go 模块（`e2e/go.mod`），存放面向 `sandbox` Provider、Gateway 与 Browser 形态的多进程端到端验证套件。
由于模块独立，根目录执行 `go test ./...` **不会**自动运行 `e2e/` 下的测试。

## 快速运行

```bash
# 1. 模块单测与静态检查（无需外部进程）
cd e2e && go vet ./... && go test ./...

# 2. 锁与输入预检（要求父仓库干净且符合 e2e/internal/lock 规则）
cd e2e && go run ./cmd/e2e -check
```

去掉 `-check` 即执行完整多进程 L3 运行。

## 三类校验层次

- **模块单测**（`cd e2e && go vet ./... && go test ./...`）：校验编排逻辑、配置约束与替身实现，不依赖外部集群。
- **套件预检**（`go run ./cmd/<suite> -check`）：校验锁定 Provider 基线、允许变更路径（`e2e/internal/lock`）与输入契约，校验后即退出。
- **完整多进程 E2E**（`go run ./cmd/<suite>`）：在满足 `e2e/internal/lock` 的干净锁定 checkout 上拉起真实 Provider、Gateway、Browser、Valkey/Redis 与 PostgreSQL 进程（通过 `.github/workflows/*-e2e.yml` 手动触发，不在每次 PR 自动运行）。

## 可用套件（`e2e/cmd/`）

| 命令 | 验证范围 | 对应手动工作流 |
| :--- | :--- | :--- |
| `e2e` | 参考外部调用方对接 Coding/Shell Provider 全流程 | `reference-e2e.yml` |
| `platform-e2e` | 平台候选外部调用方对接 Provider 流程 | `platform-candidate-e2e.yml` |
| `browser-e2e` | Browser 运行时参考端到端流程 | `browser-e2e.yml` |
| `shared-capacity-e2e` | 基于 Valkey/Redis 的 Browser 共享容量协调（暂停/恢复与 Gateway 崩溃） | `shared-capacity-e2e.yml` |
| `durable-revocation-e2e` | 跨网关重启的持久化会话吊销执行 | `durable-revocation-e2e.yml` |
| `downstream-fencing-e2e` | Browser 下游 CDP 动作围栏 | `downstream-fencing-e2e.yml` |
| `downstream-fencing-v2-e2e` | 带见证的 Browser 下游 CDP 围栏 | `downstream-fencing-v2-e2e.yml` |
| `postgres-controlled-restore-e2e` | PostgreSQL 动作历史见证与受控恢复 | `postgres-controlled-restore-e2e.yml` |

L1–L4 安全验证映射见 [安全模型与可复现验证矩阵](../docs/security.zh-CN.md#可复现安全与故障验证矩阵l1l4)，模块边界规则见 `e2e/AGENTS.md`。
