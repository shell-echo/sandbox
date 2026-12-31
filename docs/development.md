# Development Guide

[简体中文](development.zh-CN.md)

Use this guide when setting up a contributor environment, running unit or integration suites, verifying locked contracts, or building browser-facing UIs in `sandbox`.

## Toolchain

| Tool | Version | Used For |
| :--- | :--- | :--- |
| **Go** | `1.26+` (see `go.mod`; CI runs `1.26.8`) | Core binary, services, and Go test suites |
| **Docker** | Current Engine / Desktop | Container driver, PostgreSQL, Valkey, and smoke integration tests |
| **`kubectl`** | Current stable | Validating Kubernetes Kustomize overlays |
| **Python** *(optional)* | `3.14+` (CI runs `3.15`; verified `3.14.8`, `3.15.3`) | `sdk/python/` and workbench unit tests |
| **Node.js** *(optional)* | `24+` / `26 LTS` (CI runs `26`; verified `24.21.0`, `26.15.1`) | Building and testing `sdk/typescript/` and `sdk/viewer/` |
| **Apple Container CLI** *(macOS optional)* | Current macOS release | Apple Container app-image smoke checks (`./scripts/apple-container-smoke.sh`) |

---

## Building & Formatting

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
go build -tags nofleet -o /dev/null .
```

### Contract Lock & Conformance Checks

Whenever touching compatibility metadata, DTOs, Provider/Product APIs, plugin manifests, security policies, or conformance suites:

```bash
go run ./cmd/verify-contract
go run ./cmd/verify-product-contract
go run ./cmd/verify-posture -root .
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

### Smoke & Startup Scripts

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

- **Layering**: Keep transport, domain policy, repositories, and drivers in separate packages with inward-pointing dependencies.
- **Strict API Inputs**: Enforce `json.Decoder.DisallowUnknownFields()` and strict request body size limits.
- **Portable Tests**: Never hardcode personal filesystem paths or tool-specific directories; use `t.TempDir()` or explicit environment variables.
- **Clean Commits**: Never commit private keys, credentials, raw evidence bundles, or temporary build outputs.
- **Human-Readable Docs**: Keep Markdown prose clean—do not paste raw SHA-256 digests, git commit SHAs, or session logs into documentation (pin machine-checked digests in lockfiles or manifests instead).

### Web UI Design System (`shadcn/ui`)

All browser-facing Web UIs in this repository follow the unified **[shadcn/ui](https://ui.shadcn.com)** Zinc Neutral design system:

- **Scope**: Applies to `server/fleet/assets/`, `productweb/assets/`, `examples/demo/workbench/`, `examples/streaming-viewer/`, and any future operator or developer UIs.
- **Theme Tokens**: Light default (`#fafafa` / `#ffffff` / `#e4e4e7` / `#18181b`) with True Neutral Dark (`#09090b` / `#0c0c0e` / `#27272a` / `#fafafa`) and crisp `1px` hairline borders.
- **Typography & Primitives**: `Geist`/`Inter` + `Geist Mono`/`JetBrains Mono` typography with restrained Card, Badge, Button, Input, Select, DataTable, Alert, and Sheet primitives.
- **Hard Security Rules**: 100% self-contained assets with zero external CDN requests, strict CSP headers, and zero `innerHTML` string interpolation.
