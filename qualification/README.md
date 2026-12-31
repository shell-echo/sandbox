# External Caller Qualification

[简体中文](README.zh-CN.md)

Stores the **locked, versioned black-box qualification authorities** used to verify that an independently implemented external caller conforms to the repository-owned Provider Calling Standard (`contract/`).

## Quick Verification

```bash
go run ./cmd/verify-qualification-profile -source-root .
go run ./cmd/verify-qualification-adapter-protocol -source-root .
go test -count=1 ./cmd/verify-qualification-report ./internal/evidencefiles ./internal/qualificationreport
```

## Layout

| Path | Profile ID & Version | Target & Contents |
| :--- | :--- | :--- |
| [`external-caller-coding-shell-v1/`](external-caller-coding-shell-v1/) | `sandbox-external-caller-coding-shell-v1` (`1.0.0`) | `Provider v1` Coding/Shell (`exec-v1` + `terminal-v1`): closed profile, report, adapter-protocol, and transcript JSON Schemas, semantics, and contract lock. |

## Why `v1` Must Stay Intact

- Each qualification directory is content-addressed and pinned to a specific Provider Contract major version (`provider-v1`). Future incompatible profiles (e.g., `v2` or Browser) live in sibling directories without invalidating sealed `v1` evidence.
- CI (`provider-contract` and `qualification-supervisor-runtime` jobs) and Go packages (`internal/qualification*`) verify exact paths and digests under `external-caller-coding-shell-v1/`.

> [!CAUTION]
> Do **not** delete, rename, or hand-edit files inside locked version directories.

## Related Documentation

- Specification & recorded scope: [`docs/qualification/external-caller-coding-shell-v1.md`](../docs/qualification/external-caller-coding-shell-v1.md)
- Architecture decision: [`docs/adr/0040-independent-external-caller-qualification.md`](../docs/adr/0040-independent-external-caller-qualification.md)
