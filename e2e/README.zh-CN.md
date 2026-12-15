# 端到端验证模块（`e2e/`）

[English](README.md) | 简体中文

`e2e/` 是独立的 Go 模块，包含面向 `sandbox-runtime` Provider、Gateway 与 Browser 形态的端到端验证套件。

## 可用套件（`e2e/cmd/`）

| 命令 | 验证范围 |
| :--- | :--- |
| `reference-e2e` | 参考外部调用方对接 Coding/Shell Provider 全流程 |
| `platform-candidate-e2e` | 平台候选外部调用方对接 Provider 流程 |
| `browser-e2e` | Browser 运行时参考端到端流程 |
| `shared-capacity-e2e` | 基于 Valkey/Redis 的 Browser 共享容量协调 |
| `durable-revocation-e2e` | 跨网关持久化会话吊销执行 |
| `downstream-fencing-e2e` | Browser 下游 CDP 动作围栏 |
| `downstream-fencing-v2-e2e` | 带见证的 Browser 下游 CDP 围栏 |
| `postgres-controlled-restore-e2e` | PostgreSQL 动作历史见证与受控恢复 |

## 运行校验

```bash
cd e2e
go vet ./...
go test ./...
```

执行单个套件预检（以 `reference-e2e` 为例）：

```bash
cd e2e
go run ./cmd/reference-e2e -check
```

模块边界规则请参阅 `e2e/AGENTS.md`。
