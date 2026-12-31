# Provider Integration Guide

English | [简体中文](platform-integration-profile.zh-CN.md)

This non-normative handoff guide explains how an external control plane or adapter integrates with the `sandbox` Provider API.
Callers adapt to the repository-owned MIT Provider Contract—this repository does not implement consumer-specific wire adapters.

> [!IMPORTANT]
> **Contract authority**: This guide is not a second contract. Start with the normative [`Sandbox Provider Calling Standard`](../contract/specification/provider-calling-standard-v1.md).
> The calling standard, OpenAPI spec, JSON Schemas, semantic rules, fixtures, Conformance Suite, and Contract lock always take precedence over this summary.

## Quick Verification

Verify the pinned Contract lock and run the repository-level checks before integrating:

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
go run ./cmd/verify-contract -source-root .
```

To run the clean VCS-built 71-case local Conformance Suite Runner (always compile with `-buildvcs=true` rather than invoking `./cmd/run-conformance` via `go run`, which does not embed the required VCS settings):

```bash
runner_dir="$(mktemp -d)"
go build -buildvcs=true -o "$runner_dir/run-conformance" ./cmd/run-conformance
"$runner_dir/run-conformance" -source-root . -race -shuffle
```

---

## Authority and Identity

Use these Contract artifacts together:

| Artifact | Role |
| :--- | :--- |
| [`contract/specification/provider-calling-standard-v1.md`](../contract/specification/provider-calling-standard-v1.md) | Normative caller sequence, ownership, and conformance obligations |
| [`contract/openapi/sandbox-provider-v1.yaml`](../contract/openapi/sandbox-provider-v1.yaml) | Provider HTTP wire surface (terminal and Browser handoffs projected separately) |
| [`contract/schemas/`](../contract/schemas/) | Closed request, response, operation, and evidence schemas |
| [`contract/semantic-rules/provider-v1.json`](../contract/semantic-rules/provider-v1.json) | Cross-field, ownership, admission, and lifecycle semantics |
| [`contract/fixtures/`](../contract/fixtures/) | Canonical positive and negative wire examples |
| [`contract/conformance/provider-v1/suite.json`](../contract/conformance/provider-v1/suite.json) | Locked Provider Conformance Suite |
| [`compatibility/sandbox/contract.lock.json`](../compatibility/sandbox/contract.lock.json) | Authoritative Contract revision, tree, manifest, and Suite digest lock |
| [`docs/architecture.md`](architecture.md) | Ownership boundaries and system architecture |

Read the pinned Contract namespace, version, revision, and SHA-256 digests directly from [`compatibility/sandbox/contract.lock.json`](../compatibility/sandbox/contract.lock.json) and verify them with `go run ./cmd/verify-contract`.
Every integration must pin that lock identity, its selected Provider revision, and the runtime/profile identifiers it relies on—a commit hash or passing local test does not replace the Contract lock.

### Listener-Local Caller Trust (ADR 0038)

One protected Provider listener binds to exactly **one** caller trust domain.
Starting the listener requires all of the following local values:

- One exact issuer (no default, alias, fallback, or normalization)
- One Provider-instance audience and the immutable locally advertised Provider revision
- The admitted mTLS URI SAN identities for that issuer
- `1..32` public verification keys with distinct `kid` values

Runtime rules:

- The Provider freezes this bundle before serving traffic and never selects a trust domain from request claims (`iss`, `aud`, `provider_revision_id`, `kid`, `sub`, or Admission Context).
- Both the signed token and Admission Context must independently match the Provider-local audience and revision.
- A token signed by a trusted key for a different configured issuer is rejected as unauthenticated; a verified token with the wrong local audience or revision is forbidden before request digest verification or mutation reservation.
- There is no remote JWKS refresh or multi-issuer listener. Multi-issuer deployments must run separate listeners rather than combining key or identity bundles informally.

Rotate signing keys with explicit overlap and restart:

1. Add the new public key alongside the old key under a distinct `kid` (within the 32-key limit).
2. Restart the Provider listener to freeze the overlap bundle.
3. Stop signing with the old key, switch the caller to the new key, and wait `300` seconds.
4. Remove the old key and restart the listener again.

> [!NOTE]
> Repository-local Contract, projection, configuration, conformance, E2E lock, and same-repository reference gates pass, but the same-repository reference caller does **not** prove independent external-caller interoperability. Each deployment and external caller needs its own pinned qualification evidence.

---

## Ownership Boundary

The Provider owns provider-local execution and evidence. The caller owns business truth and end-user concerns.

| Concern | Provider Owns | Caller Owns |
| :--- | :--- | :--- |
| Capability discovery | Immutable capability snapshot and limits | Selecting a compatible Provider revision/profile |
| Sandbox execution | Provider-local sandbox state, leases, runtime resources, operations, and bounded evidence | WorkOrder/Run business state and desired-state policy |
| Authorization | Protected admission checks for the caller-supplied request context | End-user identity, tenant policy, user authorization, and Gateway policy |
| Operations | Operation acceptance, idempotency, attempts, fencing, cancellation, and reconciliation | Aggregate operation ledger and product-level state transitions |
| Terminal access | Opaque session handoff and private provider-side resolver | Public Gateway, grant issuance, revocation policy, and audit sink |
| Browser access | Opaque Browser-session handoff, private resolver, runtime resources, and restricted-egress binding | Public Gateway, end-user grants, revocation, abuse controls, and audit policy |
| Artifacts and usage | Staging and provider-local evidence correlated to an operation | Artifact publication, metadata, billing, accounting, and retention policy |
| Secrets and endpoints | Never exposes backend IDs, host paths, daemon details, or raw endpoints | Public endpoint and credential lifecycle |

The local `/instances` management API is an internal/local surface—not a substitute for the Provider API—and its DTOs must never be reused as Provider wire models.

---

## Provider Surface

Exact request/response shapes live in OpenAPI and JSON Schemas. The route families are:

| Method & Route | Purpose | Caller Expectation |
| :--- | :--- | :--- |
| `GET /v1/capabilities` | Read immutable Provider capability snapshot | mTLS only; send no body, query string, or bearer token |
| `POST /v1/sandboxes` | Accept asynchronous sandbox creation | Bind to an admitted context and idempotency key |
| `GET /v1/sandboxes/{sandbox_id}` | Read provider-local sandbox state | Handle transitional and unknown outcomes per Contract |
| `POST /v1/sandboxes/{sandbox_id}/exec` | Accept bounded asynchronous execution | Preserve operation, attempt, generation, and fencing correlation |
| `POST /v1/sandboxes/{sandbox_id}/exec:cancel` | Accept execution cancellation intent | Do not assume the external process has already stopped |
| `POST /v1/sandboxes/{sandbox_id}/runtime-sessions` | Accept terminal-session open request | Match an advertised terminal/runtime profile exactly |
| `POST /v1/sandboxes/{sandbox_id}/browser-sessions` | Accept Browser-session open request | Match the advertised Browser capability and profile exactly |
| `GET /v1/operations/{operation_id}` | Read provider operation projection | Poll or reconcile without inventing platform state |
| `GET /v1/operations/{operation_id}/exec-result` | Read execution result projection | Handle result expiry and unknown outcomes explicitly |
| `GET /v1/operations/{operation_id}/runtime-session` | Read terminal session handoff projection | Treat handoff as opaque and expiring |
| `GET /v1/operations/{operation_id}/browser-session` | Read Browser session handoff projection | Pass only to the caller-owned Browser Gateway |
| `POST /v1/sandboxes/{sandbox_id}/artifacts:stage` | Accept provider-local artifact staging | Keep returned reference private; publication is caller-owned |
| `GET /v1/operations/{operation_id}/artifact-staging-evidence` | Read artifact staging evidence | Correlate with the exact operation and sandbox attempt |
| `GET /v1/operations/{operation_id}/usage-evidence` | Read usage evidence | Treat as provider evidence, not billing truth |

Handle unsupported profiles, stale generations, replayed or conflicting attempts, invalid digests, expired leases, unavailable capacity, and out-of-graph requests as typed Provider outcomes rather than parsing implementation diagnostics.

---

## Admission and Operation Rules

Protected operation routes enforce six sequential checks:

1. Mutually authenticated TLS (mTLS) connection with an admitted caller identity.
2. Exact authentication against the listener's configured issuer and frozen verification-key bundle.
3. Authorization against Provider-local audience/revision, mTLS subject, Admission Context, operation, request, and policy bindings.
4. Contract-defined request metadata and descriptor digest verification.
5. Replay, idempotency, attempt, generation, lease, and fencing checks.
6. Strict schema and semantic preflight validation before any mutation.

`GET /v1/capabilities` is mTLS-only with its own empty-request rules—never substitute bearer auth for the client certificate identity.

Accepted mutating requests return an asynchronous Provider operation.
Persist your own mapping between platform intent and Provider operation, retry only within Contract and platform policy, and reconcile unknown outcomes instead of issuing unbounded duplicate requests.

---

## Profiles & Boundaries

### Coding / Shell Profile

- Usable only when advertised in the immutable capability snapshot and all configured dependencies pass named readiness checks.
- Empty or default-disabled advertisements are intentional—do not send operations for unadvertised capabilities.
- Terminal sessions return an opaque, expiring handoff that must pass through a caller-owned Gateway (owning authorization, revocation, connection admission, and recording). The Provider never exposes Docker sockets, host paths, internal endpoints, or public Gateway URLs.

### Browser Profile

- Optional, atomic capability profile. Never infer support from route presence; open a session only when the capability snapshot advertises the complete locked Browser shape and deployment readiness gates pass.
- The caller-owned Browser Gateway must bind the opaque handoff to the exact caller, tenant, Browser-session, grant, and freshly resolved endpoint; enforce authorization, revocation, capacity, and audit policy; and never record CDP payloads.
- Reference profiles prove signed real-Chromium execution, restricted egress, Gateway denial/recovery, shared capacity, durable exact-grant revocation, downstream action fencing, and controlled-restore ordering within their named topologies.
- The production command still exposes no public Browser Gateway and does not advertise Browser. Independent PostgreSQL/Valkey failure/backup domains, HA/failover, operator controls, hostile-tenant evidence, deployment, and production readiness remain separate gates.

### Artifact and Usage Boundary

- Artifact staging produces provider-local evidence (lifecycle readiness, tenant/generation/fencing bindings, output-file confinement, scanning, and operation correlation) and returns a private reference/evidence projection.
- The caller remains authoritative for:
  - Public artifact naming and publication
  - User-visible metadata and retention
  - Billing, quotas, and accounting
  - Cross-Provider aggregate usage semantics
  - Product-level success or failure decisions
- Never treat a staging reference as a public download URL or a Provider usage record as a billing invoice.

---

## Caller Implementation Checklist

Complete these items before claiming an integration:

- Pin the Contract namespace, revision, tree digest, Suite, and selected `ProviderRevision`/profile.
- Align with the Provider operator on one exact issuer, Provider-instance audience, Provider revision, admitted URI SAN identity, and distinct `kid` keys (no default or fallback issuer).
- Implement mTLS identity validation, JWS/digest admission with caller-owned credentials, and overlap/restart key rotation.
- Map caller intent to Provider requests without moving business truth into the Provider.
- Persist Provider operation IDs, idempotency keys, attempts, generations, and fencing values in a caller-owned correlation store.
- Implement bounded polling and reconciliation for pending, unknown, expired, rejected, and unavailable outcomes.
- Operate caller-owned Gateways for terminal and Browser authorization, revocation, recording, and public endpoints.
- Before advertising Browser, provide deployment-owned shared capacity, durable revocation, downstream fencing, independent witness/restore domains, and fail-closed quarantine/resume controls.
- Keep artifact publication and billing outside Provider evidence routes.
- Run the locked Contract verifier, the clean VCS-built 71-case local Suite Runner, the 6-case remote discovery profile against a separately started Provider, and a separately implemented black-box caller qualification gate.
- Own consumer-side rollout, shadow, canary, rollback, drain, and metric comparison processes.

---

## Evidence Boundary

The `e2e/` module maintains eight intentionally separate profiles (documented in [`e2e/README.md`](../e2e/README.md)):

- **Coding/shell**: Reference and historical Platform Candidate (real processes, sockets, mTLS/JWS, WebSocket, Docker; Candidate models platform bindings/migration policy but is not a separately owned production platform).
- **Browser Reference**: Signed real-Browser path.
- **Browser distributed authority**: Shared capacity and durable exact-grant revocation (narrower fixtures for named authority properties).
- **Browser fencing & restore**: Downstream fencing v1, witnessed v2, and PostgreSQL controlled-restore (real Chromium, with `suite_exercised=false`).
- The PostgreSQL witness workflow is a separate component/integration track, not a ninth E2E profile.

### Runner & Scope Constraints

- **Local Runner (`cmd/run-conformance`)**: Rejects missing/dirty VCS build info and explicit `GOROOT`, resolves Git once to an absolute path, and runs from a bounded read-only Git archive.
  - Every case declares an exact mapped-test count and requires distinct, started, non-skipped passes. Host OS, filesystem, initial Git selection, and Go/Git binaries remain trusted local inputs.
- **Remote discovery CLI**: Requires HTTPS origin, server CA, client CA, admitted client cert/key, same-CA denied client cert/key, TLS server name, and expected Provider revision.
  - Its unsafe-method flag flips true only after a `POST`/`PUT`/`PATCH`/`DELETE` discovery probe is actually written. See [`compatibility/sandbox/README.md`](../compatibility/sandbox/README.md).
- **No synthetic aggregation**: Never merge partial E2E artifacts across profiles.
  - The same-repository reference caller, local suite, and remote discovery profile (no protected/mutating routes) do not prove external-caller interoperability, multi-issuer admission, multi-controller reliability, multi-tenant isolation, HA, deployment qualification, or production readiness.

---

## Change Protocol

1. When Provider wire behavior changes, update Contract resources and the lock **first**, then update projections, fixtures, conformance cases, callers, and this guide in one reviewed slice.
2. When a caller needs a new business field, decide whether it belongs to the caller or the Contract—never add caller-owned fields to Provider DTOs just to simplify mapping.
3. Update this guide whenever Contract identity, ownership boundaries, route families, the caller checklist, or evidence boundaries change. Stable architecture belongs in [`docs/architecture.md`](architecture.md).
