# 外部调用方准入认证（Qualification）

[English](README.md)

本目录存放**受摘要锁定、按主版本管理的黑盒准入认证规范**，用于验证独立实现的第三方调用方是否严格符合仓库自有的 Provider Calling Standard（`contract/`）。

## 目录结构

| 路径 | 定位与职责 |
| :--- | :--- |
| [`external-caller-coding-shell-v1/`](external-caller-coding-shell-v1/) | 锁定的 `v1` 准入认证 Profile（`sandbox-external-caller-coding-shell-v1`，`1.0.0`），面向 `Provider v1` 的 Coding/Shell 能力（`exec-v1` + `terminal-v1`），包含封闭的 Profile / Report / Adapter 协议 / Transcript JSON Schema、语义规则与契约锁。 |

## 为什么带 `v1` 且必须保留

- 每个认证目录都按内容摘要封存并绑定特定 Provider 契约主版本（`provider-v1`）。未来引入不兼容的新规范（如 `v2` 或 Browser 认证）时，可直接在 `qualification/` 下并列新增目录，不会破坏已封存的 `v1` 历史认证基线。
- CI（`provider-contract` 与 `qualification-supervisor-runtime`）以及 Go 包（`internal/qualification*`）直接校验 `external-caller-coding-shell-v1/` 下的精确路径与摘要。**请勿删除、重命名或手工修改锁定版本目录内的文件。**

## 校验命令与文档

```bash
go run ./cmd/verify-qualification-profile -source-root .
go run ./cmd/verify-qualification-adapter-protocol -source-root .
go test -count=1 ./cmd/verify-qualification-report ./internal/evidencefiles ./internal/qualificationreport
```

- 认证规范与范围说明：[`docs/qualification/external-caller-coding-shell-v1.md`](../docs/qualification/external-caller-coding-shell-v1.md)
- 架构决策记录：[`docs/adr/0040-independent-external-caller-qualification.md`](../docs/adr/0040-independent-external-caller-qualification.md)
