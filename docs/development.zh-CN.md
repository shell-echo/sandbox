# 开发指南

[English](development.md)

## 工具链要求

- **Go**：Go 1.26+（`go.mod` 指定最低版本，CI 统一使用 Go `1.26.8`）。
- **Docker**：用于容器驱动、PostgreSQL、Valkey 与烟测集成测试。
- **kubectl**：用于校验 Kubernetes Kustomize 配置。
- **Python 3.14+**（可选；CI 使用 Python `3.15`，已验证 `3.14.8` 与 `3.15.3`）：用于运行 `sdk/python/` 单元测试。
- **Node.js 24+ / 26 LTS**（可选；CI 使用 Node `26`，已验证 `26.15.1` 与 `24.21.0`）：用于构建与测试 `sdk/typescript/`。
- **Apple Container CLI**（macOS 可选）：仅在执行 Apple Container 烟测（`./scripts/apple-container-smoke.sh`）时需要。

---

## 格式化与构建

提交代码前请先格式化并确认全仓编译通过：

```bash
gofmt -w .
go build ./...
```

---

## 核心校验命令

每次改动后必须执行：

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
```

### 契约锁与一致性测试

涉及兼容性元数据、DTO、Provider/Product API 或一致性套件改动时执行：

```bash
go run ./cmd/verify-contract
go run ./cmd/verify-product-contract
go run ./cmd/verify-posture
tmp="$(mktemp -d)" && go build -buildvcs=true -o "$tmp/run-conformance" ./cmd/run-conformance && "$tmp/run-conformance" -source-root . -race -shuffle
```

> **契约不可变原则**：除非有意升级契约锁版本，否则不要修改、移动或重排 `contract/` 与 `product-contract/` 下被锁定的文件（未锁定的 README 除外）。

---

## 集成测试与基准脚本

### Docker 驱动与生命周期集成测试

```bash
go test -tags integration -race -shuffle=on -count=1 ./driver/docker ./provider/lifecycle/driver/docker ./provider/network/restricted/docker
```

### PostgreSQL 与 Valkey/Redis 适配器集成测试

```bash
go test -tags integration -race -shuffle=on -count=1 ./product/adapter/postgres ./provider/adapter/postgres ./gateway/revocation/redis ./gateway/capacity/redis
```

### 烟测与冷启动基准

```bash
./scripts/docker-smoke.sh
./scripts/kubernetes-smoke.sh
./scripts/apple-container-smoke.sh
./scripts/bench-startup.sh
```

### 多语言 SDK、Workbench 与 `e2e/` 模块

```bash
PYTHONPATH=sdk/python python3 -W error -m unittest discover -s sdk/python/tests -v
(cd sdk/typescript && npm run typecheck && npm run build && npm test)
(cd sdk/viewer && npm run typecheck && npm run build && npm test)
python3 -W error -m unittest discover -s examples/demo/workbench -p 'test_*.py' -v
(cd e2e && go vet ./...)
```

---

## 工程规范

- 保持传输层、领域策略、仓储与驱动分层清晰，依赖方向向内收敛。
- API 输入强制启用 `json.Decoder.DisallowUnknownFields()` 与请求体上限校验。
- 测试与脚本中禁止硬编码个人路径（统一使用 `t.TempDir()` 或显式环境变量）。
- 禁止提交私钥、凭据、原始证据包或临时构建产物。
- 文档保持面向人类可读：不在 Markdown 正文中堆砌原始 SHA-256 哈希、Commit SHA 或会话流水账（机器校验摘要统一保存在锁文件与清单中）。
- **统一 Web UI 设计规范（`shadcn/ui`）**：仓库内所有面向浏览器的 Web UI（`server/fleet/assets/`、`productweb/assets/`、`examples/demo/workbench/`、`examples/streaming-viewer/` 及后续所有控制台/工作台页面）统一采用 **[shadcn/ui](https://ui.shadcn.com)** Zinc Neutral 设计体系——默认浅色（`#fafafa` / `#ffffff` / `#e4e4e7` / `#18181b`）+ 纯净深色切换（`#09090b` / `#0c0c0e` / `#27272a` / `#fafafa`）、克制的 `1px` 细线边框、`Geist`/`Inter` + `Geist Mono`/`JetBrains Mono` 字体栈以及 Card / Badge / Button / Input / Select / DataTable / Alert / Sheet 组件语义，同时严格保持零外部 CDN 请求、严格 CSP 与零 `innerHTML` 拼接。
