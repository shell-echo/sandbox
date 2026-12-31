## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] Feature / enhancement
- [ ] Security / hardening
- [ ] Documentation / examples
- [ ] Deployment / CI / DX
- [ ] Refactor / test improvement

## Affected Layers

- [ ] Sandbox Core (`driver/`, `podruntime/`, `guestagent/`, `storage/`, `capabilities/`, `instance/`, `internal/composable/`, `server/api/`)
- [ ] Enterprise Control Plane (`provider/`, `providerapi/`, `product/`, `productapi/`, `gateway/`, `roleprocess/`)
- [ ] Contracts & Conformance (`contract/`, `product-contract/`, `compatibility/`)
- [ ] Optional Addons (`server/fleet/`, `internal/fleet/`, `productweb/`)
- [ ] Runtime Profiles & Deployment (`profiles/`, `deploy/`, `.github/`)
- [ ] SDKs & MCP (`sdk/python/`, `sdk/typescript/`, `sdk/viewer/`, `cmd/mcp-server/`)
- [ ] Documentation & Examples (`README*.md`, `docs/`, `examples/`, `benchmarks/`)

## Verification

<!-- List exact commands run and summarize results. -->

```bash
git diff --check
go test -race -shuffle=on -count=1 ./...
go vet ./...
```

## Compliance Checklist

- [ ] Go files are formatted with `gofmt` and `git diff --check` passes with zero whitespace errors.
- [ ] Layered Core vs. Optional Addon boundaries remain intact (`go vet -tags nofleet ./...` and `go build -tags nofleet -o /dev/null .` pass).
- [ ] Provider and Product contract locks remain intact (`go run ./cmd/verify-contract -source-root .` and `go run ./cmd/verify-product-contract`), and no consumer-specific wire behavior was added to the Provider surface.
- [ ] Security posture gate passes (`go run ./cmd/verify-posture -root .`), unknown/oversized inputs fail closed, and no secrets, host paths, or credentials leak into APIs or logs.
- [ ] Any Web UI changes follow the zero-CDN, strict-CSP, zero-`innerHTML` `shadcn/ui` Zinc Neutral standard.
- [ ] Human-facing docs contain no raw commit/artifact digests, no local absolute paths, and all relative links resolve.
