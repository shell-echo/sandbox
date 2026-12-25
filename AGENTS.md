# Repository Guidelines

## Authority and Scope

Read `README.md`, `docs/architecture.md`, the applicable ADRs in `docs/adr/`,
and `docs/development.md` before changing behavior. For Provider compatibility,
the locked repository-owned calling standard, OpenAPI, JSON Schemas, semantic
rules, fixtures, and Conformance Suite under `contract/` outrank narrative text.

Keep the Provider API separate from the local `/instances` management API.
Provider wire DTOs must not reuse `instance` or Docker engine structs. A calling
service must adapt to the repository-owned Provider Contract and owns business
truth, desired state, end-user authorization, and its aggregate operation
ledger; this service owns provider-local execution and evidence only. Do not add
consumer-specific wire behavior or an in-repository platform adapter to the
Provider surface.

## Engineering Rules

- Keep transport, application policy, repositories, and runtime drivers in
  separate packages with inward-pointing dependencies.
- Preserve `context.Context` deadlines and cancellation for external work.
- Reject unknown or oversized input and fail closed on unsafe production
  configuration.
- Do not expose backend IDs, host paths, raw endpoints, daemon diagnostics,
  secrets, or credentials through stable APIs.
- Use focused optional capability interfaces rather than expanding every
  driver for features it cannot support.
- All Web UIs across this repository (consoles, workbenches, viewers, and BFF
  pages) must follow the unified **shadcn/ui** Zinc Neutral design system
  (`ui.shadcn.com`: Light default + True Neutral Dark theme tokens, crisp
  1px hairline borders, restrained Card/Badge/Button/Input/Table/Sheet
  primitives, zero external CDN requests, strict CSP, and zero `innerHTML`).
- Preserve unrelated worktree changes and avoid broad refactors in feature
  slices.

## Required Validation

Format Go changes with `gofmt`, then run:

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
```

Run the tagged Docker integration tests for driver or lifecycle changes. Run the
Provider and Product contract lock verifiers for compatibility metadata, DTO,
API, or conformance changes:

```bash
go run ./cmd/verify-contract
go run ./cmd/verify-product-contract
```
