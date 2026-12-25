# ADR 0058: Agent Sandbox Community Architecture Evolution (Execution Hygiene, Snapshot Security, Electronic Identity, Harness Ergonomics & Cluster Storage)

- Status: Accepted — Implementing P0–P2 slices incrementally
- Date: 2026-12-22

## Context

Production adoption of AI Agent Sandboxes across coding, browser automation,
desktop computer-use, and multi-agent harnesses exposes six recurring failure
modes that go beyond basic container isolation:

1. **Process-Tree & FD Leakage**: Closing an attach stream on exec timeout or
   cancellation leaves orphaned child/grandchild processes burning CPU/RAM;
   long-lived in-sandbox interpreters without `execve` risk inheriting open FDs;
   OOM kills can terminate supervisory daemons before user commands.
2. **State-Boundary Snapshot / Clone / Rollback Threats**: Moving workspace
   state into persistent snapshots turns archives into privileged assets.
   Unquiesced archiving creates torn state; rollback without generation fencing
   leaves live memory/contexts out of sync; unencrypted archives, orphaned
   snapshots after workspace deletion, uncleaned credentials during cloning
   (`.git-credentials`, `.aws/`, browser cookies), and missing rollback audit
   markers create timeline fractures and credential amplification.
3. **Harness Integration Friction**: Modern Agent Harnesses (MCP clients,
   durable crash-recoverable loops, multi-agent `EXPLORE`/`MODIFY` teams) need
   MCP tool annotations (`readOnlyHint`, `idempotentHint`, `destructiveHint`),
   bounded context-safe output truncation + spill paths, cancellation
   propagation (`notifications/cancelled`), idempotent `client_call_id` exec
   lookup, read-only (`:ro`) `coding` slots, workspace change summaries,
   human-vs-agent (`actor_type`) attribution, and a clean 5-primitive
   `ExecutionEnv` SDK.
4. **Outbound Electronic Identity & Dynamic Egress**: Static file-backed API
   keys are insufficient for enterprise SaaS/cloud access. Workloads need
   secret-free **OAuth 2.0 M2M** auto-refresh, **Cloud SigV4 request
   re-signing** with per-task session-policy intersection, **OAuth 2.0 3LO**
   (PKCE + session binding + RFC 8628 `DeviceCode`), **monotonic phase-based
   egress tightening** (e.g., package install -> airgapped analysis), and
   optional **HITL suspend-for-approval** on unknown domains.
5. **Cluster Storage & Cache Lifecycle**: Monolithic `.tar` S3 sync scales
   poorly for engineering trees; automated node-cache eviction without active
   `pin` refcounting risks deleting live data; enterprise workloads need
   independent `/volumes` (external to compute snapshots) and declarative
   per-node mount reconciliation.
6. **Enterprise Governance & Runtime Posture**: Single god-mode API keys break
   template boundaries; operators need **Restricted API Keys** (action scopes +
   template config-override locks + caller CIDR allowlists + TTL + policy-
   preserving rotation), Team sub-quotas/billing tags, OWASP Agentic Top 10
   (2026) posture/drift verification, and Kubernetes kernel-level telemetry
   (Cilium Tetragon + Kyverno Kata annotation lockdown).

## Decision

Keep the locked Provider (`contract/`) and Product (`product-contract/`) wire
contracts strictly unchanged and isolated. Deliver the evolution across focused,
inward-dependency packages:

### 1. Execution Hygiene & FD Isolation (P0)
- `driver/docker/exec.go`: Tag every Docker exec process tree with a unique
  `SANDBOX_EXEC_TAG`, apply best-effort `oom_score_adj=+100` to user commands,
  and on `ctx.Done()` sweep and terminate the entire tagged process tree
  (`SIGTERM` -> bounded grace -> `SIGKILL`) before returning.
- `instance/code_interpreter.go`: Close all inherited non-stdio file
  descriptors (`os.closerange(3, ...)`) during Python kernel bootstrap before
  accepting user code cells; verify with regression tests.
- `instance/exec_stream.go`: Support optional `client_call_id` idempotency keys
  so callers can deterministically reconcile crashed/retried exec jobs without
  duplicate execution.

### 2. Snapshot, Clone & Rollback Security (P0)
- `storage/workspace/snapshot/archive.go`: Support optional pre-clone sensitive
  artifact scrubbing (`ScrubCredentials`) excluding well-known credential/cookie
  paths (`.git-credentials`, `.netrc`, `.aws`, `.ssh`, `.kube`, `.npmrc`,
  `.pypirc`, `.env`, browser cookie DBs) during cross-workspace clones.
- `internal/composable/snapshots.go`:
  - Enforce slot quiescing (reject snapshot/restore with `ErrWorkspaceBusy` when
    active writable slots are attached unless explicitly quiesced).
  - Increment `ws.Generation` and reset/invalidate all active workspace Python
    code contexts on `RestoreSnapshotForTenant`.
  - Support envelope AES-256-GCM encryption at rest via a dedicated snapshot
    key domain (`SnapshotEncryptor`, canonical AAD binding
    `tenant_id|snapshot_id|workspace_id|sha256`).
  - Persist `ExpiresAt` TTL, `ParentSnapshotID` / `SourceWorkspaceID` lineage,
    cascade-delete workspace-owned snapshots on `DestroyWorkspaceForTenant`, and
    emit immutable `SnapshotAuditEvent` records (`actor_id`, `actor_type`,
    `old_gen -> new_gen`, `action`).
- `internal/composable/workspace.go`: Expose `GET /composable/workspaces/:id/changes`
  (workspace file manifest / diff against a snapshot) and enforce `:ro` mount
  for `coding` / `coding-dev` slots attached with `access_mode: "view"`.

### 3. Harness Ecosystem: MCP, SDKs & Sandboxed MCP Plugin (P0/P1)
- `cmd/mcp-server/`: Emit MCP `annotations` on every tool, bound output size
  with structured truncation + spill metadata, wire `notifications/cancelled`
  to active backend job cancellation, and expose first-class read-only/write
  workspace file tools (`sandbox_workspace_file_read`,
  `sandbox_workspace_file_grep`, `sandbox_workspace_file_write`,
  `sandbox_workspace_changes`).
- `sdk/typescript/` & `sdk/python/`: Ship a 5-primitive `ExecutionEnv` wrapper
  (`readFile`/`writeFile`, streaming `exec` with abort + `client_call_id`,
  `changes`, `pty`, chunked transfer) and stateful Python CodeMode helper.
- `examples/plugins/mcp-sandbox/`: Reference `sandbox.capability/v1` plugin for
  running untrusted third-party MCP servers inside an isolated capability slot.

### 4. Electronic Identity & Dynamic HITL Egress (P1)
- `internal/egressrelay/`: Add `OAuth2M2MSecretSource` (`client_credentials`
  with single-flight bounded cache), `SigV4Signer` (AWS/OSS v4 request
  re-signing with session-policy bucket/prefix/method intersection), and
  `internal/egressrelay/oauth3lo` (PKCE + mandatory `CompleteResourceTokenAuth`
  session-binding anti-CSRF + RFC 8628 `DeviceCode` + structured `403
  ResourceAuthorizationRequired`).
- `internal/egresscore/` & `internal/composable/egress/`: Add monotonic
  versioned `UpdatePolicy` (narrowing-only live transitions draining violating
  tunnels) and optional `UnknownDomainApprover` (`suspend_for_approval` with
  bounded fail-closed timeout and Workbench approval endpoints).

### 5. Cluster Storage, Enterprise Governance & K8s Security (P2)
- `storage/workspace/chunkstore/`: Content-addressed `4 MiB` chunking + local
  cache enforcing `85%` watermark, TTL, active-use `pin` refcounting, and
  coldest-artifact-first eviction.
- `storage/workspace/volumes/`: First-class independent `/volumes` registry
  (`read_only`, `pin_to_origin`, per-node `ref_count`, `409` delete guard,
  declarative node mount reconciliation); volumes remain external references and
  never enter compute snapshots.
- `internal/governance/`: Restricted API Keys (role scopes + template
  `config_override_locks` + caller CIDR allowlists + TTL + policy-preserving key
  rotation), Team sub-quotas, and billing tags.
- `cmd/verify-posture` & `deploy/kubernetes/security/`: Automated OWASP Agentic
  Top 10 (2026) posture/drift verifier, namespace-scoped Cilium Tetragon
  `TracingPolicyNamespaced`, Kyverno
  Kata annotation lockdown, and `kata-clh-runtime-rs` `RuntimeClass` manifests.

## Consequences

- Provider and Product contract locks remain 100% backward compatible.
- Local Composable gains zero-orphan exec reaping, cryptographically hardened
  snapshots, first-class Harness/MCP ergonomics, and live HITL egress approvals.
- Enterprise K8s and multi-tenant surfaces gain production-aligned Kata/gVisor
  routing, `4 MiB` chunked storage, independent `/volumes`, dynamic electronic
  identity, and automated posture governance.
