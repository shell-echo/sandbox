# Development Guide

[简体中文](development.zh-CN.md)

## Toolchain

- **Go**: Go 1.26+ (`go.mod` specifies the minimum version; CI runs Go `1.26.8`).
- **Docker**: Required for container driver, PostgreSQL, Valkey, and smoke integration tests.
- **kubectl**: Required for validating Kubernetes Kustomize overlays.
- **Python 3.14+** (optional; CI runs Python `3.15`, verified on `3.14.8` and `3.15.3`): Required for running `sdk/python/` unit tests.
- **Node.js 24+ / 26 LTS** (optional; CI runs Node `26`, verified on `26.15.1` and `24.21.0`): Required for building and testing `sdk/typescript/`.
- **Apple Container CLI** (macOS optional): Required only for Apple Container app-image smoke verification (`./scripts/apple-container-smoke.sh`).

---

## Building and Formatting

Format all Go code before running tests or committing:

```bash
gofmt -w .
go build ./...
```

---

## Core Verification Commands

Run these checks before opening or merging any change:

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
```

### Contract Lock & Conformance Checks

Whenever touching compatibility metadata, DTOs, Provider/Product APIs, or conformance suites:

```bash
go run ./cmd/verify-contract
go run ./cmd/verify-product-contract
go run ./cmd/verify-posture
tmp="$(mktemp -d)" && go build -buildvcs=true -o "$tmp/run-conformance" ./cmd/run-conformance && "$tmp/run-conformance" -source-root . -race -shuffle
```

> **Immutability Rule**: Do not edit, move, or reformat locked files under `contract/` or `product-contract/` (except unlocked READMEs) without intentionally bumping the corresponding contract lock.

---

## Integration Tests

### Docker Driver & Lifecycle

```bash
go test -tags integration -race -shuffle=on -count=1 ./driver/docker ./provider/lifecycle/driver/docker ./provider/network/restricted/docker
```

### PostgreSQL & Redis/Valkey Adapters

```bash
go test -tags integration -race -shuffle=on -count=1 ./product/adapter/postgres ./provider/adapter/postgres ./gateway/revocation/redis ./gateway/capacity/redis
```

### Smoke Scripts

```bash
./scripts/docker-smoke.sh
./scripts/kubernetes-smoke.sh
./scripts/apple-container-smoke.sh
./scripts/bench-startup.sh
```

### Python, TypeScript, Viewer SDK & Workbench Tests

```bash
PYTHONPATH=sdk/python python3 -W error -m unittest discover -s sdk/python/tests -v
(cd sdk/typescript && npm run typecheck && npm run build && npm test)
(cd sdk/viewer && npm run typecheck && npm run build && npm test)
python3 -W error -m unittest discover -s examples/demo/workbench -p 'test_*.py' -v
```

### End-to-End Module (`e2e/`)

The `e2e/` directory is a separate Go module:

```bash
cd e2e
go vet ./...
```

See [`e2e/README.md`](../e2e/README.md) for E2E suite options.

---

## Engineering Conventions

- Keep transport, domain policy, repositories, and drivers in separate packages with inward-pointing dependencies.
- Use `json.Decoder.DisallowUnknownFields()` and strict body size limits on API inputs.
- Never hardcode personal filesystem paths or tool-specific directories (use `t.TempDir()` or explicit environment variables in tests).
- Never commit private keys, credentials, raw evidence bundles, or temporary build outputs.
- Keep documentation human-readable: avoid embedding raw SHA-256 hashes, git commit SHAs, or session logs in Markdown files (pin machine-checked digests in lockfiles or manifests instead).
- **Unified Web UI Design System (`shadcn/ui`)**: All browser-facing Web UIs in this repository (`server/fleet/assets/`, `productweb/assets/`, `examples/demo/workbench/`, `examples/streaming-viewer/`, and any future operator/developer UIs) must follow the shared **shadcn/ui** Zinc Neutral design system ([ui.shadcn.com](https://ui.shadcn.com))—Light default (`#fafafa` / `#ffffff` / `#e4e4e7` / `#18181b`) with True Neutral Dark (`#09090b` / `#0c0c0e` / `#27272a` / `#fafafa`), crisp `1px` borders, `Geist`/`Inter` + `Geist Mono`/`JetBrains Mono` typography, and restrained Card, Badge, Button, Input, Select, DataTable, Alert, and Sheet primitives—while remaining 100% self-contained (zero external CDN requests, strict CSP, and zero `innerHTML`).
