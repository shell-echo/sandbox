# Contributing to Sandbox

Thank you for your interest in contributing to `sandbox`. This guide summarizes the repository's architecture boundaries, engineering conventions, and local verification steps.

For the full repository ruleset, also read [AGENTS.md](AGENTS.md) and [docs/development.md](docs/development.md).

## Architecture & Core Invariants

1. **Contract-First Separation (Local vs. Provider vs. Product)**
   - Keep the locked Provider Contract (`contract/`, `compatibility/`) and Product Contract (`product-contract/`) strictly separate from the local `/instances` and `/composable/*` management APIs.
   - Provider wire DTOs must never reuse `instance` or Docker engine structs, and consumer-specific wire behavior or platform adapters must not be added to the Provider surface.
   - Do not edit, move, or reformat locked files under `contract/` or `product-contract/` without intentionally updating and verifying the corresponding contract lock.

2. **Layered Unidirectional Boundaries (`internal/archguard`)**
   - **Sandbox Core** (`driver/`, `podruntime/`, `guestagent/`, `storage/`, `capabilities/`, `blocks/`, `instance/`, `internal/composable/`, `internal/egresscore/`, `internal/warmpool/`, `server/api/`) must remain standalone and compilable without optional Fleet addons (`go build -tags nofleet .`).
   - Keep transport, application policy, repositories, and runtime drivers in separate packages with inward-pointing dependencies.

3. **Fail-Closed Security & Input Validation**
   - Preserve `context.Context` deadlines and cancellation for external work.
   - Reject unknown fields (`json.Decoder.DisallowUnknownFields()`) and oversized inputs, and fail closed on unsafe production configuration.
   - Never expose backend IDs, host paths, raw endpoints, daemon diagnostics, secrets, or credentials through stable APIs.

4. **Zero-CDN Web UI Standard (`shadcn/ui`)**
   - All browser-facing Web UIs (`server/fleet/assets/`, `productweb/assets/`, `examples/demo/workbench/`, `examples/streaming-viewer/`) follow the unified **shadcn/ui** Zinc Neutral design system (Light default + True Neutral Dark, `1px` hairline borders, zero external CDN requests, strict CSP, and zero `innerHTML`).

5. **Clean Repository & Documentation Hygiene**
   - Fix issues in place rather than creating version-suffixed duplicate files.
   - Keep human-facing documentation free of raw commit or SHA-256 digests (pin machine-checked digests in lockfiles or manifests instead), local absolute paths, private keys, or credentials.

## Local Development Setup

### Toolchain Prerequisites

- **Go**: `1.26+` (`go.mod` specifies the minimum version; CI uses Go `1.26.8`).
- **Docker** (optional for unit tests; required for Docker driver, PostgreSQL, Valkey, and smoke integration tests) or **Apple Container CLI** (macOS optional).
- **Python 3.14+** (optional; required for `sdk/python/` unit tests and workbench bridge tests).
- **Node.js 24+ / 26 LTS** (optional; required for `sdk/typescript/` and `sdk/viewer/` builds and tests).

### Fast Local Smoke Check

```bash
go build -o sandbox .
./sandbox init --profile dev --out ./local-dev
./sandbox doctor --config ./local-dev/config.toml
```

Zero-Docker SDK verification:

```bash
python3 examples/sdk-quickstart/python_quickstart.py --mock
node examples/composable/ts_composable_walkthrough.mjs --mock
```

## Verification Before Opening a Pull Request

1. **Format and whitespace check**

   ```bash
   gofmt -w .
   git diff --check
   ```

2. **Core Go tests, vet, `nofleet` build, and posture check**

   ```bash
   go test -race -shuffle=on -count=1 ./...
   go vet ./...
   go vet -tags nofleet ./...
   go test -tags nofleet -count=1 ./internal/archguard ./cmd/...
   go build -tags nofleet -o /dev/null .
   go run ./cmd/verify-posture -root .
   ```

3. **Contract locks & conformance (required when touching contracts, DTOs, APIs, or compatibility metadata)**

   ```bash
   go run ./cmd/verify-contract -source-root .
   go run ./cmd/verify-product-contract
   tmp="$(mktemp -d)" && go build -buildvcs=true -o "$tmp/run-conformance" ./cmd/run-conformance && "$tmp/run-conformance" -source-root .
   ```

4. **SDK & example checks (when touching `sdk/` or `examples/`)**

   ```bash
   PYTHONPATH=sdk/python python3 -B -W error -m unittest discover -s sdk/python/tests -v
   (cd sdk/typescript && npm run typecheck && npm run build && git diff --exit-code dist/ && npm test)
   python3 -B -W error -m unittest discover -s examples/demo/workbench -p 'test_*.py' -v
   ```

See [docs/development.md](docs/development.md) for tagged Docker, PostgreSQL, Valkey, Kubernetes, and `e2e/` integration suites.

## Pull Request Guidelines

- Keep pull requests focused on a single concern with clear motivation and test coverage.
- Update bilingual documentation (`README.md` / `README.zh-CN.md` and `docs/*.md` / `docs/*.zh-CN.md`) when changing user-facing CLI flags, configuration keys, APIs, or capabilities.
- Report security vulnerabilities privately per [SECURITY.md](SECURITY.md) rather than opening a public issue or PR.
