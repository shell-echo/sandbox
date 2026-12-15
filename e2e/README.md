# End-to-End Verification Module (`e2e/`)

English | [简体中文](README.zh-CN.md)

`e2e/` is a standalone Go module containing end-to-end verification harnesses for `sandbox-runtime` Provider, Gateway, and Browser profiles.

## Available Suites (`e2e/cmd/`)

| Command | Scope |
| :--- | :--- |
| `reference-e2e` | Reference external caller against Coding/Shell Provider |
| `platform-candidate-e2e` | Platform candidate external caller against Provider |
| `browser-e2e` | Browser runtime reference end-to-end flow |
| `shared-capacity-e2e` | Browser shared capacity coordination (Valkey/Redis) |
| `durable-revocation-e2e` | Durable revocation enforcement across Gateway |
| `downstream-fencing-e2e` | Browser downstream CDP fencing |
| `downstream-fencing-v2-e2e` | Witnessed Browser downstream CDP fencing |
| `postgres-controlled-restore-e2e` | PostgreSQL action-history witness controlled restore |

## Running Checks

```bash
cd e2e
go vet ./...
go test ./...
```

Run a specific suite preflight check (for example `reference-e2e`):

```bash
cd e2e
go run ./cmd/reference-e2e -check
```

See `e2e/AGENTS.md` for module boundary rules.
