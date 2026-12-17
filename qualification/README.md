# External Caller Qualification

[简体中文](README.zh-CN.md)

This directory stores the **locked, versioned black-box qualification authorities** used to verify that an independently implemented external caller conforms to the repository-owned Provider Calling Standard (`contract/`).

## Layout

| Path | Role & Positioning |
| :--- | :--- |
| [`external-caller-coding-shell-v1/`](external-caller-coding-shell-v1/) | Locked `v1` qualification profile (`sandbox-external-caller-coding-shell-v1`, `1.0.0`) targeting `Provider v1` Coding/Shell (`exec-v1` + `terminal-v1`). Contains the closed profile, report, adapter-protocol, and transcript JSON schemas, semantics, and contract lock. |

## Why `v1` Is Versioned & Must Stay Intact

- Each qualification directory is content-addressed and pinned to a specific Provider Contract major version (`provider-v1`). Future incompatible qualification profiles (e.g. a `v2` or a Browser profile) live side by side as new directories without invalidating sealed `v1` evidence.
- CI (`provider-contract` and `qualification-supervisor-runtime` jobs) and Go packages (`internal/qualification*`) directly verify the exact paths and digests under `external-caller-coding-shell-v1/`. **Do not delete, rename, or hand-edit files inside locked version directories.**

## Verification & Docs

```bash
go run ./cmd/verify-qualification-profile -source-root .
go run ./cmd/verify-qualification-adapter-protocol -source-root .
go test -count=1 ./cmd/verify-qualification-report ./internal/evidencefiles ./internal/qualificationreport
```

- Specification & recorded scope: [`docs/qualification/external-caller-coding-shell-v1.md`](../docs/qualification/external-caller-coding-shell-v1.md)
- Architecture decision: [`docs/adr/0040-independent-external-caller-qualification.md`](../docs/adr/0040-independent-external-caller-qualification.md)
