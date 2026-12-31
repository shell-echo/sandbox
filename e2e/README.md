# End-to-End Verification Module (`e2e/`)

English | [简体中文](README.zh-CN.md)

Standalone Go module (`e2e/go.mod`) containing multi-process end-to-end verification harnesses for `sandbox` Provider, Gateway, and Browser profiles.
Because it is an independent module, root `go test ./...` does **not** run `e2e/` tests automatically.

## Quick Run

```bash
# 1. Module unit & static checks (no external processes)
cd e2e && go vet ./... && go test ./...

# 2. Lock & input preflight check (requires a clean parent checkout matching e2e/internal/lock)
cd e2e && go run ./cmd/e2e -check
```

Omit `-check` to run a full multi-process L3 suite.

## Evidence Levels

- **Module unit checks** (`cd e2e && go vet ./... && go test ./...`): Verifies orchestration logic, config validation, and fakes without external infrastructure.
- **Suite preflight** (`go run ./cmd/<suite> -check`): Checks the locked Provider baseline, allowed change paths (`e2e/internal/lock`), and input contracts, then exits.
- **Full multi-process E2E** (`go run ./cmd/<suite>`): Launches real Provider, Gateway, Browser, Valkey/Redis, and PostgreSQL processes on a clean checkout satisfying `e2e/internal/lock` (triggered via manual `.github/workflows/*-e2e.yml` workflows, not on every PR).

## Available Suites (`e2e/cmd/`)

| Command | Scope | Manual CI Workflow |
| :--- | :--- | :--- |
| `e2e` | Reference external caller against Coding/Shell Provider | `reference-e2e.yml` |
| `platform-e2e` | Platform candidate external caller against Provider | `platform-candidate-e2e.yml` |
| `browser-e2e` | Browser runtime reference end-to-end flow | `browser-e2e.yml` |
| `shared-capacity-e2e` | Browser shared capacity (Valkey/Redis pause/resume & Gateway crash) | `shared-capacity-e2e.yml` |
| `durable-revocation-e2e` | Durable revocation enforcement across Gateway restarts | `durable-revocation-e2e.yml` |
| `downstream-fencing-e2e` | Browser downstream CDP fencing | `downstream-fencing-e2e.yml` |
| `downstream-fencing-v2-e2e` | Witnessed Browser downstream CDP fencing | `downstream-fencing-v2-e2e.yml` |
| `postgres-controlled-restore-e2e` | PostgreSQL action-history witness controlled restore | `postgres-controlled-restore-e2e.yml` |

See [Security Model & Verification Matrix](../docs/security.md#reproducible-security--fault-verification-matrix-l1l4) for L1–L4 mapping and `e2e/AGENTS.md` for module boundary rules.
