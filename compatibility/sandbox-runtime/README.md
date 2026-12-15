# Provider Contract Compatibility

This directory pins the repository-owned Provider Contract (`contract/`) used by `sandbox-runtime`.

- **Lock file**: `compatibility/sandbox-runtime/contract.lock.json`
- **Normative specification**: `contract/specification/provider-calling-standard-v1.md`
- **OpenAPI, schemas, semantic rules, and fixtures**: `contract/`

## Verification Commands

Verify the pinned contract lock and resource tree:

```bash
go run ./cmd/verify-contract
```

Run the Provider Contract conformance suite:

```bash
go run ./cmd/run-conformance
```

Run the remote Provider Contract conformance suite against a live endpoint:

```bash
go run ./cmd/run-remote-conformance
```

All cryptographic digests and exact revision pins live in `contract.lock.json` and `contract/compatibility/contract-manifest.json`; do not duplicate them in prose.
