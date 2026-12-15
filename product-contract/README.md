# Product Contract

This directory holds the repository-owned Product Contract (`product-contract/`) covering workspace, sandbox, and operation semantics.

- **Lock file**: `product-contract/compatibility/contract.lock.json`
- **Manifest**: `product-contract/compatibility/contract-manifest.json`
- **Normative specification**: `product-contract/specification/product-contract-v1alpha1.md`
- **OpenAPI, schema, semantic rules, fixtures, and conformance suite**: `product-contract/`

## Verification

Verify the Product Contract lock and all pinned resource digests:

```bash
go run ./cmd/verify-product-contract
```

All authoritative resource digests are stored in `product-contract/compatibility/contract.lock.json`.
