# 开发指南

[English](development.md)

本指南适用于配置贡献者开发环境、运行单元测试与集成测试、校验锁定契约，以及开发仓库内的浏览器端 Web UI。

## 工具链要求

| 工具 | 版本要求 | 用途 |
| :--- | :--- | :--- |
| **Go** | `1.26+`（见 `go.mod`；CI 统一使用 `1.26.8`） | 核心二进制、服务进程与 Go 测试套件 |
| **Docker** | 当前稳定版 Engine / Desktop | 容器驱动、PostgreSQL、Valkey 与烟测集成测试 |
| **`kubectl`** | 当前稳定版 | 校验 Kubernetes Kustomize 编排清单 |
| **Python** *(可选)* | `3.14+`（CI 运行 `3.15`；已验证 `3.14.8`、`3.15.3`） | 运行 `sdk/python/` 与工作台单元测试 |
| **Node.js** *(可选)* | `24+` / `26 LTS`（CI 运行 `26`；已验证 `24.21.0`、`26.15.1`） | 构建与测试 `sdk/typescript/` 及 `sdk/viewer/` |
| **Apple Container CLI** *(macOS 可选)* | 当前 macOS 发行版 | 执行 Apple Container 应用镜像烟测（`./scripts/apple-container-smoke.sh`） |

---

## 格式化与构建

提交代码前先格式化并确认全仓编译通过：

```bash
gofmt -w .
go build ./...
```

---

## 核心校验命令

每次提交或合并前务必执行：

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
go build -tags nofleet -o /dev/null .
```

### 契约锁与一致性测试

涉及兼容性元数据、DTO、Provider/Product API、插件清单、安全策略或一致性套件改动时执行：

```bash
go run ./cmd/verify-contract
go run ./cmd/verify-product-contract
go run ./cmd/verify-posture -root .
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

更多端到端测试选项请参阅 [`e2e/README.zh-CN.md`](../e2e/README.zh-CN.md)。

---

## 工程规范

- **清晰分层**：保持传输层、领域策略、仓储与驱动独立分包，依赖方向始终向内收敛。
- **严格输入校验**：API 解析强制开启 `json.Decoder.DisallowUnknownFields()` 与请求体大小上限。
- **可移植测试**：禁止硬编码个人目录路径或工具目录，统一使用 `t.TempDir()` 或显式环境变量。
- **干净提交**：禁止提交私钥、凭据、原始证据包或临时构建产物。
- **面向人类的文档**：不在 Markdown 正文中堆砌原始 SHA-256 哈希、Commit SHA 或会话流水账（机器校验摘要统一写入锁文件与清单）。

### 统一 Web UI 设计规范（`shadcn/ui`）

仓库内所有面向浏览器的 Web UI 统一遵循 **[shadcn/ui](https://ui.shadcn.com)** Zinc Neutral 设计体系：

- **覆盖范围**：`server/fleet/assets/`、`productweb/assets/`、`examples/demo/workbench/`、`examples/streaming-viewer/` 及后续所有控制台与工作台页面。
- **主题色阶**：默认浅色（`#fafafa` / `#ffffff` / `#e4e4e7` / `#18181b`）+ 纯净深色切换（`#09090b` / `#0c0c0e` / `#27272a` / `#fafafa`），搭配克制的 `1px` 细线边框。
- **字体与组件原语**：采用 `Geist`/`Inter` + `Geist Mono`/`JetBrains Mono` 字体栈，统一使用 Card、Badge、Button、Input、Select、DataTable、Alert 与 Sheet 组件语义。
- **硬性安全红线**：静态资源 100% 自包含，严格保持零外部 CDN 请求、严格 CSP 与零 `innerHTML` 字符串拼接。
