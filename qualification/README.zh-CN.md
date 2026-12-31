# 外部调用方准入认证（Qualification）

[English](README.md)

存放**受摘要锁定、按主版本管理的黑盒准入认证规范**，用于验证独立实现的第三方调用方是否严格符合仓库自有的 Provider Calling Standard（`contract/`）。

## 快速校验

```bash
go run ./cmd/verify-qualification-profile -source-root .
go run ./cmd/verify-qualification-adapter-protocol -source-root .
go test -count=1 ./cmd/verify-qualification-report ./internal/evidencefiles ./internal/qualificationreport
```

## 目录结构

| 路径 | Profile ID 与版本 | 目标与内容 |
| :--- | :--- | :--- |
| [`external-caller-coding-shell-v1/`](external-caller-coding-shell-v1/) | `sandbox-external-caller-coding-shell-v1` (`1.0.0`) | 面向 `Provider v1` Coding/Shell（`exec-v1` + `terminal-v1`）：封闭的 Profile / Report / Adapter 协议 / Transcript JSON Schema、语义规则与契约锁。 |

## 为什么 `v1` 必须保持不变

- 每个认证目录均按内容摘要封存并绑定特定 Provider 契约主版本（`provider-v1`）；未来引入不兼容新规范（如 `v2` 或 Browser）时在 `qualification/` 下并列新增目录，不影响已封存的 `v1` 证据。
- CI（`provider-contract`、`qualification-supervisor-runtime`）及 Go 包（`internal/qualification*`）直接校验 `external-caller-coding-shell-v1/` 下的精确路径与摘要。

> [!CAUTION]
> **请勿**删除、重命名或手工修改锁定版本目录内的文件。

## 相关文档

- 认证规范与范围说明：[`docs/qualification/external-caller-coding-shell-v1.md`](../docs/qualification/external-caller-coding-shell-v1.md)
- 架构决策记录：[`docs/adr/0040-independent-external-caller-qualification.md`](../docs/adr/0040-independent-external-caller-qualification.md)
